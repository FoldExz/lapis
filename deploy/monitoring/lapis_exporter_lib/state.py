# SPDX-License-Identifier: BSD-2-Clause
"""Thread-safe metrics state, host proc/sysfs readers, and Prometheus text renderer."""

import collections
import json
import math
import pathlib
import threading
import time

from .eval_collect import _facade_attr, _find_summary_files, collect_eval_dataset

CLASSES = ("arp", "icmp", "tcp", "udp", "dns")
MODES = ("normal", "suspect", "attack")
MODEL_NAMES = ("Rule", "PC-DT", "PC-RF", "PC-MLP", "WM-DT", "WM-RF", "WM-MLP")
NODE_ROLES = {
    "node1": "Generator",
    "node2": "LAPIS NIPS",
    "node3": "Server",
}
ACTIONS = ("rx", "pass", "drop", "tx", "aborted", "redirect")
DELTA_ACTIONS = ("pass", "drop", "tx", "aborted", "redirect")
ACL_DIRECTIONS = frozenset({"ingress", "egress"})
ACL_STAGES = frozenset({"pre", "post", "ingress", "egress"})
HEALTH_STATES = frozenset({"INIT", "OK", "DEGRADED", "ERROR", "STANDBY", "WARMING", "UNKNOWN"})
MAX_MODE_TRANSITION_SERIES = 64
MAX_ACL_LOG_SERIES = 64
MAX_HOST_NODES = 16
MAX_EVAL_SERIES = 256
MAX_LABEL_LEN = 48
RAW_FEATURE_INDEX = {
    "pps": 0,
    "pps_unver": 1,
    "unver_ratio_pm": 2,
    "verif_success_pm": 3,
    "new_src": 4,
    "unique_sources": 5,
    "top1_pm": 6,
    "top8_pm": 7,
    "avg_len": 8,
    "szmode_pm": 9,
    "burst_pm": 10,
    "baseline_ratio_pm": 11,
    "pool_util_pm": 12,
    "drop_ratio_pm": 13,
}


def _prom_escape(val):
    return str(val).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _fmt_labels(labels):
    if not labels:
        return ""
    parts = [f'{k}="{_prom_escape(v)}"' for k, v in labels.items()]
    return "{" + ",".join(parts) + "}"


def _bound_label(val, allowlist=None, default="other"):
    text = str(val).strip()
    if not text or len(text) > MAX_LABEL_LEN:
        return default
    if allowlist is not None and text not in allowlist:
        return default
    return text


def _increment_bounded(counter, key, limit, overflow_key):
    if key in counter or len(counter) < limit:
        counter[key] += 1
    else:
        counter[overflow_key] += 1


def _parse_proc_cpu_line(line):
    try:
        parts = [int(x) for x in line.split()[1:9]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        return sum(parts), idle
    except (IndexError, ValueError):
        return None


def _parse_meminfo_lines(lines):
    info = {}
    for line in lines:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        try:
            info[k.strip()] = int(v.strip().split()[0])
        except (IndexError, ValueError):
            continue
    tot = info.get("MemTotal", 0)
    if tot <= 0:
        return None
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    return max(0.0, min(1.0, (tot - avail) / tot))


def _read_proc_cpu_sample():
    try:
        return _parse_proc_cpu_line(pathlib.Path("/proc/stat").read_text().splitlines()[0])
    except (OSError, IndexError):
        return None


def _read_mem_used_ratio():
    try:
        return _parse_meminfo_lines(pathlib.Path("/proc/meminfo").read_text().splitlines())
    except OSError:
        return None


def _read_conntrack():
    try:
        cur = int(pathlib.Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text().strip())
    except (OSError, ValueError):
        cur = None
    try:
        mx = int(pathlib.Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text().strip())
    except (OSError, ValueError):
        mx = None
    return cur, mx


def _read_nic_counters(ifaces):
    net_dir = pathlib.Path("/sys/class/net")
    out = {}
    if not ifaces:
        try:
            ifaces = sorted(p.name for p in net_dir.iterdir() if p.name != "lo")
        except OSError:
            return out
    for iface in ifaces:
        base = net_dir / iface / "statistics"
        if not base.is_dir():
            continue
        vals = {}
        for key in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_dropped"):
            try:
                vals[key] = int((base / key).read_text().strip())
            except (OSError, ValueError):
                pass
        if vals:
            out[iface] = vals
    return out


def _finite_json_number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite telemetry number")
    return number


def _decode_event(line):
    try:
        event = json.loads(
            line.strip(),
            parse_float=_finite_json_number,
            parse_constant=_finite_json_number,
        )
    except (ValueError, RecursionError):
        return None
    return event if isinstance(event, dict) else None


class LapisMetricsState:
    """Thread-safe container accumulating LAPIS JSONL events into Prometheus series."""

    def __init__(self, ifaces=(), watch_dir=None, eval_dir=None):
        self.lock = threading.Lock()
        self._eval_summary_flight_lock = threading.Lock()
        self._eval_detail_flight_lock = threading.Lock()
        self.ifaces = tuple(ifaces)
        self.watch_dir = pathlib.Path(watch_dir) if watch_dir else None
        eval_root = eval_dir if eval_dir is not None else watch_dir
        self.eval_dir = pathlib.Path(eval_root) if eval_root else None
        self._eval_cache_sig = None
        self._eval_cache_rows = []
        self._eval_cache_text = ""
        self._eval_cache_checked_ts = 0.0
        self._eval_detail_cache_sig = None
        self._eval_detail_cache_body = b""
        self._eval_detail_cache_ts = 0.0

        self.active_source = ""
        self.active_run = ""
        self.events_processed = 0
        self.tail_permission_denied = 0
        self.epoch = 0
        self.enforce = 0
        self.model_id = 0
        self.model_name = None
        self.last_event_ts = 0.0

        self.verdict_totals = {a: 0 for a in ACTIONS}
        self._last_raw_verdict = None
        self.verdict_delta = {a: 0 for a in DELTA_ACTIONS}
        self.challenge_totals = {"tx": 0, "ok": 0}
        self._last_raw_chal = None

        self.class_state = {
            c: {
                "mode": 0,
                "valid": 1,
                "off_pkts": 0,
                "off_unver": 0,
                "would_drop": 0,
                "cb_ns": 0,
                "raw": [0] * 14,
            }
            for c in CLASSES
        }
        self.mode_transitions = collections.Counter()
        self.blocks_total = {c: 0 for c in CLASSES}
        self.acl_log_events = collections.Counter()
        self.acl_rl_drops_total = 0

        self.health_ok = 1
        self.health_state = "INIT"
        self.health_event_drops = 0
        self.health_invalid_windows = 0

        self._prev_cpu = _read_proc_cpu_sample()
        self._last_cpu_sample_ts = time.monotonic()
        self.cpu_util_ratio = 0.0
        self.host_stats = {}

    def update_host_sample(self, node, cpu_sample, mem_ratio=None):
        """Update CPU & memory utilization for any testbed node (node1/node2/node3)."""
        with self.lock:
            node_key = _bound_label(node, default="other")
            if node_key not in self.host_stats and len(self.host_stats) >= MAX_HOST_NODES:
                node_key = "other"
            entry = self.host_stats.setdefault(
                node_key,
                {"prev_cpu": None, "cpu_ratio": None, "mem_ratio": None},
            )
            if cpu_sample is not None:
                prev = entry["prev_cpu"]
                if prev is not None:
                    dt = cpu_sample[0] - prev[0]
                    di = cpu_sample[1] - prev[1]
                    if dt > 0:
                        entry["cpu_ratio"] = max(0.0, min(1.0, (dt - di) / dt))
                entry["prev_cpu"] = cpu_sample
            if mem_ratio is not None:
                entry["mem_ratio"] = mem_ratio

    def _empty_class_state(self):
        return {
            c: {
                "mode": 0,
                "valid": 1,
                "off_pkts": 0,
                "off_unver": 0,
                "would_drop": 0,
                "cb_ns": 0,
                "raw": [0] * 14,
            }
            for c in CLASSES
        }

    @staticmethod
    def _checkpoint_counters(raw, keys):
        if isinstance(raw, dict) and all(type(raw.get(k)) is int and 0 <= raw[k] < 2**64 for k in keys):
            return {k: raw[k] for k in keys}
        return None

    def stream_baseline(self):
        with self.lock:
            return {"verdict": self._last_raw_verdict, "challenge": self._last_raw_chal}

    def reset_run_stream(self, source_path, baseline=None):
        """Reset per-run gauges/deltas when switching files or looping replay, keeping monotonic counters."""
        with self.lock:
            self.active_source = str(source_path)
            p = pathlib.Path(source_path)
            raw_run = p.parent.name if p.parent else p.name
            self.active_run = _bound_label(raw_run, default="other")
            baseline = baseline if isinstance(baseline, dict) else {}
            self._last_raw_verdict = self._checkpoint_counters(baseline.get("verdict"), ACTIONS)
            self._last_raw_chal = self._checkpoint_counters(baseline.get("challenge"), ("tx", "ok"))
            self.epoch = 0
            self.enforce = 0
            self.model_id = 0
            self.model_name = None
            self.verdict_delta = {a: 0 for a in DELTA_ACTIONS}
            self.class_state = self._empty_class_state()
            self.health_ok = 1
            self.health_state = "INIT"
            self.health_event_drops = 0
            self.health_invalid_windows = 0

    @staticmethod
    def _as_int(val, default=0):
        try:
            return int(val) if val is not None else default
        except (ValueError, TypeError):
            return default

    def _add_monotonic(self, totals, last_raw, new_raw):
        if last_raw is None:
            for k, v in new_raw.items():
                totals[k] += max(0, int(v))
        else:
            for k, v in new_raw.items():
                iv = int(v)
                prev = last_raw.get(k, 0)
                totals[k] += (iv - prev) if iv >= prev else max(0, iv)
        return dict(new_raw)

    def ingest_line(self, line):
        event = _decode_event(line)
        if event is not None:
            return self.ingest_event(event)

    def ingest_event(self, ev):
        kind = ev.get("ev")
        as_int = self._as_int
        with self.lock:
            self.events_processed += 1
            self.last_event_ts = time.time()
            if kind == "verdict":
                self.epoch = as_int(ev.get("epoch"), self.epoch)
                cur = {a: as_int(ev.get(a), 0) for a in ACTIONS}
                self._last_raw_verdict = self._add_monotonic(
                    self.verdict_totals, self._last_raw_verdict, cur
                )
                for a in DELTA_ACTIONS:
                    self.verdict_delta[a] = as_int(ev.get(f"d_{a}"), 0)
                chal = {
                    "tx": as_int(ev.get("challenge_tx"), 0),
                    "ok": as_int(ev.get("challenge_ok"), 0),
                }
                self._last_raw_chal = self._add_monotonic(
                    self.challenge_totals, self._last_raw_chal, chal
                )
            elif kind == "window":
                cls_idx = as_int(ev.get("cls"), -1)
                if 0 <= cls_idx < len(CLASSES):
                    cname = CLASSES[cls_idx]
                    self.enforce = as_int(ev.get("enforce"), self.enforce)
                    macro_map = {
                        "rule": (0, "Rule"), "r-plus": (0, "Rule"),
                        "dt": (1, "DT"), "rf": (2, "RF"), "mlp": (3, "MLP"),
                        "hst": (4, "HST"), "loda": (5, "LODA"),
                    }
                    macro_eng = ev.get("macro_engine")
                    if isinstance(macro_eng, str) and macro_eng in macro_map:
                        self.model_id, self.model_name = macro_map[macro_eng]
                    else:
                        self.model_id = as_int(ev.get("model_sel"), self.model_id)
                        self.model_name = None
                    self.epoch = as_int(ev.get("epoch"), self.epoch)
                    raw_val = ev.get("raw")
                    raw = list(raw_val) if isinstance(raw_val, list) else []
                    if len(raw) < 14:
                        raw.extend([0] * (14 - len(raw)))
                    self.class_state[cname] = {
                        "mode": as_int(ev.get("mode"), 0),
                        "valid": as_int(ev.get("valid"), 0),
                        "off_pkts": as_int(ev.get("off_pkts"), 0),
                        "off_unver": as_int(ev.get("off_unver"), 0),
                        "would_drop": as_int(ev.get("would_drop"), 0),
                        "cb_ns": as_int(ev.get("cb_ns"), 0),
                        "raw": [as_int(x, 0) for x in raw[:14]],
                    }
            elif kind == "mode":
                cls_idx = as_int(ev.get("cls"), -1)
                if 0 <= cls_idx < len(CLASSES):
                    cname = CLASSES[cls_idx]
                    prev_raw = ev.get("prev_mode", 0)
                    cur_raw = ev.get("mode", 0)
                    prev_i = as_int(prev_raw, -1)
                    cur_i = as_int(cur_raw, -1)
                    prev_m = MODES[prev_i] if 0 <= prev_i < len(MODES) else "other"
                    cur_m = MODES[cur_i] if 0 <= cur_i < len(MODES) else "other"
                    _increment_bounded(
                        self.mode_transitions,
                        (cname, prev_m, cur_m),
                        MAX_MODE_TRANSITION_SERIES,
                        (cname, "other", "other"),
                    )
                    self.class_state[cname]["mode"] = as_int(cur_raw, 0)
            elif kind == "block":
                cls_idx = as_int(ev.get("cls"), -1)
                if 0 <= cls_idx < len(CLASSES):
                    cname = CLASSES[cls_idx]
                    self.blocks_total[cname] += 1
            elif kind == "acl_log":
                act = _bound_label(ev.get("action", "0"), default="other")
                direction = _bound_label(ev.get("dir", "ingress"), allowlist=ACL_DIRECTIONS, default="other")
                stage = _bound_label(ev.get("stage", "pre"), allowlist=ACL_STAGES, default="other")
                enforced = "1" if as_int(ev.get("enforced"), 0) else "0"
                rl_ex = as_int(ev.get("rl_exceeded"), 0)
                _increment_bounded(
                    self.acl_log_events,
                    (act, direction, stage, enforced),
                    MAX_ACL_LOG_SERIES,
                    ("other", "other", "other", "other"),
                )
                if rl_ex:
                    self.acl_rl_drops_total += 1
            elif kind == "health":
                st = _bound_label(ev.get("state", "UNKNOWN"), allowlist=HEALTH_STATES, default="other")
                self.health_state = st
                self.health_ok = 1 if st == "OK" else 0
                self.health_event_drops = as_int(ev.get("event_drops"), 0)
                self.health_invalid_windows = as_int(ev.get("invalid"), 0)
        return ev

    def _sample_host_cpu(self):
        now = time.monotonic()
        if now - self._last_cpu_sample_ts < 0.5:
            return self.cpu_util_ratio
        cur = _read_proc_cpu_sample()
        if cur is not None and self._prev_cpu is not None:
            dt = cur[0] - self._prev_cpu[0]
            di = cur[1] - self._prev_cpu[1]
            if dt > 0:
                self.cpu_util_ratio = max(0.0, min(1.0, (dt - di) / dt))
        if cur is not None:
            self._prev_cpu = cur
            self._last_cpu_sample_ts = now
        return self.cpu_util_ratio

    def _eval_summary_sig(self):
        sig = []
        for path in _find_summary_files(self.eval_dir):
            try:
                st = path.stat()
                sig.append((str(path), st.st_mtime_ns, st.st_size))
            except OSError:
                continue
        return tuple(sig)

    def _read_eval_summaries(self):
        if not self.eval_dir or not self.eval_dir.is_dir():
            return []
        now = time.monotonic()
        with self.lock:
            if self._eval_cache_sig is not None and (now - self._eval_cache_checked_ts) < 5.0:
                return self._eval_cache_rows
        with self._eval_summary_flight_lock:
            now = time.monotonic()
            with self.lock:
                if self._eval_cache_sig is not None and (now - self._eval_cache_checked_ts) < 5.0:
                    return self._eval_cache_rows
            sig_tuple = self._eval_summary_sig()
            with self.lock:
                self._eval_cache_checked_ts = now
                if sig_tuple == self._eval_cache_sig:
                    return self._eval_cache_rows
            collect_fn = _facade_attr("collect_eval_dataset", collect_eval_dataset)
            _, rows = collect_fn(self.eval_dir)
            text = self._render_eval_block(rows)
            with self.lock:
                self._eval_cache_sig = sig_tuple
                self._eval_cache_rows = rows
                self._eval_cache_text = text
                self._eval_cache_checked_ts = time.monotonic()
                return rows

    def cached_eval_dataset_json(self):
        if not self.eval_dir:
            return None
        now = time.monotonic()
        with self.lock:
            if self._eval_detail_cache_sig is not None and (now - self._eval_detail_cache_ts) < 5.0:
                return self._eval_detail_cache_body
        with self._eval_detail_flight_lock:
            now = time.monotonic()
            with self.lock:
                if self._eval_detail_cache_sig is not None and (now - self._eval_detail_cache_ts) < 5.0:
                    return self._eval_detail_cache_body
            sig_tuple = self._eval_summary_sig()
            with self.lock:
                self._eval_detail_cache_ts = now
                if sig_tuple == self._eval_detail_cache_sig:
                    return self._eval_detail_cache_body
            collect_fn = _facade_attr("collect_eval_dataset", collect_eval_dataset)
            ds, _ = collect_fn(self.eval_dir, include_compare_detail=True)
            body = (json.dumps(ds, indent=2) + "\n").encode("utf-8")
            with self.lock:
                self._eval_detail_cache_sig = sig_tuple
                self._eval_detail_cache_body = body
                self._eval_detail_cache_ts = time.monotonic()
                return body

    def _render_eval_block(self, eval_rows):
        if not eval_rows:
            return ""
        out = []

        def emit(name, mtype, help_text, samples):
            out.append(f"# HELP {name} {help_text}")
            out.append(f"# TYPE {name} {mtype}")
            for labels, value in samples:
                out.append(f"{name}{_fmt_labels(labels)} {value}")

        suite_counts = collections.Counter()
        eval_specs = [
            ("lapis_eval_mitigation_ratio", "gauge", "Completed evaluation mitigation/drop ratio (0..1)", "mitigation_ratio", "{:.4f}"),
            ("lapis_eval_forwarded_ratio", "gauge", "Completed evaluation forwarded traffic ratio (0..1)", "forwarded_ratio", "{:.4f}"),
            ("lapis_eval_benign_min_sr", "gauge", "Completed evaluation minimum benign success rate (0..1)", "benign_min_sr", "{:.4f}"),
            ("lapis_eval_benign_mean_dp95_ms", "gauge", "Completed evaluation mean benign P95 latency delta (ms)", "benign_mean_dp95_ms", "{:.3f}"),
            ("lapis_eval_benign_max_dp95_ms", "gauge", "Completed evaluation max benign P95 latency delta (ms)", "benign_max_dp95_ms", "{:.3f}"),
            ("lapis_eval_benign_max_p95_ms", "gauge", "Completed evaluation max benign P95 latency (ms)", "benign_max_p95_ms", "{:.3f}"),
            ("lapis_eval_node1_cpu_pct", "gauge", "Completed evaluation Node 1 (Generator/Client) CPU %", "node1_cpu_pct", "{:.3f}"),
            ("lapis_eval_node2_cpu_pct", "gauge", "Completed evaluation Node 2 (LAPIS NIPS) avg CPU %", "node2_cpu_pct", "{:.3f}"),
            ("lapis_eval_node2_cpu_peak_pct", "gauge", "Completed evaluation Node 2 (LAPIS NIPS) peak CPU %", "node2_cpu_peak_pct", "{:.3f}"),
            ("lapis_eval_node3_cpu_pct", "gauge", "Completed evaluation Node 3 (Server) CPU %", "node3_cpu_pct", "{:.3f}"),
            ("lapis_eval_engine_rss_mb", "gauge", "Completed evaluation engine resident memory (MB)", "engine_rss_mb", "{:.2f}"),
            ("lapis_eval_cb_ns_p95", "gauge", "Completed evaluation BPF timer callback P95 runtime (ns)", "cb_ns_p95", "{:.1f}"),
            ("lapis_eval_ttm_ms", "gauge", "Completed evaluation time-to-mitigation (ms)", "ttm_ms", "{:.3f}"),
            ("lapis_eval_tx_pps_avg", "gauge", "Completed evaluation generator TX PPS", "tx_pps_avg", "{:.1f}"),
            ("lapis_eval_rx_pps_avg", "gauge", "Completed evaluation Node 2 ingress RX PPS", "rx_pps_avg", "{:.1f}"),
            ("lapis_eval_fwd_pps_avg", "gauge", "Completed evaluation Node 2 forwarded PPS", "fwd_pps_avg", "{:.1f}"),
            ("lapis_eval_softnet_drop_total", "gauge", "Completed evaluation Node 2 softnet drop count", "softnet_drop_total", "{:d}"),
            ("lapis_eval_n2_rx_drop_total", "gauge", "Completed evaluation Node 2 XDP/RX drop count", "n2_rx_drop_total", "{:d}"),
        ]
        buckets = {spec[0]: [] for spec in eval_specs}
        for idx, r in enumerate(eval_rows):
            suite_counts[(r["suite"], r["step"])] += 1
            if idx >= MAX_EVAL_SERIES:
                continue
            lbl = {
                "suite": r["suite"],
                "step": r["step"],
                "run_id": r["run_id"],
                "engine": r["engine"],
                "model": r["model"],
                "scenario": r["scenario"],
                "target_pps": r["target_pps"],
                "window_ms": r["window_ms"],
                "netem": r["netem"],
            }
            for mname, _, _, field, fmt in eval_specs:
                val = r.get(field)
                if val is not None:
                    buckets[mname].append((lbl, fmt.format(val)))
        emit(
            "lapis_eval_runs_total",
            "gauge",
            "Number of completed evaluation runs per suite/step",
            [({"suite": s, "step": st}, cnt) for (s, st), cnt in sorted(suite_counts.items())],
        )
        for mname, mtype, mhelp, _, _ in eval_specs:
            if buckets[mname]:
                emit(mname, mtype, mhelp, buckets[mname])
        return "\n".join(out)

    def render_prometheus(self):
        lines = []

        def emit(name, mtype, help_text, samples):
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} {mtype}")
            for labels, value in samples:
                lines.append(f"{name}{_fmt_labels(labels)} {value}")

        with self.lock:
            cpu_ratio = self._sample_host_cpu()
            run_label = self.active_run or "none"
            model_name = self.model_name or (
                MODEL_NAMES[self.model_id] if 0 <= self.model_id < len(MODEL_NAMES) else "other"
            )
            emit(
                "lapis_exporter_info",
                "gauge",
                "Active LAPIS stream metadata",
                [({"run": run_label, "health": self.health_state, "model": model_name}, 1)],
            )
            emit(
                "lapis_exporter_tail_permission_denied_total",
                "counter",
                "Telemetry path permission errors encountered by the JSONL tailer",
                [({}, self.tail_permission_denied)],
            )
            emit(
                "lapis_exporter_events_processed_total",
                "counter",
                "Total LAPIS JSONL events ingested by exporter",
                [({}, self.events_processed)],
            )
            emit(
                "lapis_epoch",
                "gauge",
                "Current LAPIS timer window epoch",
                [({}, self.epoch)],
            )
            emit(
                "lapis_enforce",
                "gauge",
                "Whether LAPIS enforce mode is active (1) or observe (0)",
                [({}, self.enforce)],
            )
            emit(
                "lapis_model_id",
                "gauge",
                "Active LAPIS model selector (0=Rule,1=PC-DT,2=PC-RF,3=PC-MLP,4=WM-DT,5=WM-RF,6=WM-MLP)",
                [({}, self.model_id)],
            )
            emit(
                "lapis_verdict_packets_total",
                "counter",
                "Monotonic XDP verdict packet counts across stream",
                [({"action": a}, self.verdict_totals[a]) for a in ACTIONS],
            )
            emit(
                "lapis_verdict_window_delta_packets",
                "gauge",
                "Per-window XDP packet verdict delta from latest epoch",
                [({"action": a}, self.verdict_delta[a]) for a in DELTA_ACTIONS],
            )
            emit(
                "lapis_syn_challenge_total",
                "counter",
                "SYN-cookie challenge packets transmitted and verified",
                [({"stage": k}, self.challenge_totals[k]) for k in ("tx", "ok")],
            )
            emit(
                "lapis_class_mode",
                "gauge",
                "Detection state per protocol class (0=NORMAL,1=SUSPECT,2=ATTACK)",
                [({"class": c}, self.class_state[c]["mode"]) for c in CLASSES],
            )
            emit(
                "lapis_class_valid",
                "gauge",
                "Window validity flag per class (1=valid,0=invalid)",
                [({"class": c}, self.class_state[c]["valid"]) for c in CLASSES],
            )
            emit(
                "lapis_class_offered_packets",
                "gauge",
                "Offered packets in latest window per class",
                [({"class": c}, self.class_state[c]["off_pkts"]) for c in CLASSES],
            )
            emit(
                "lapis_class_unverified_packets",
                "gauge",
                "Unverified packets in latest window per class",
                [({"class": c}, self.class_state[c]["off_unver"]) for c in CLASSES],
            )
            emit(
                "lapis_class_would_drop_packets",
                "gauge",
                "Packets dropped (or would_drop in observe) in latest window per class",
                [({"class": c}, self.class_state[c]["would_drop"]) for c in CLASSES],
            )
            emit(
                "lapis_class_timer_cb_ns",
                "gauge",
                "LAPIS periodic BPF timer callback runtime in nanoseconds",
                [({"class": c}, self.class_state[c]["cb_ns"]) for c in CLASSES],
            )
            for fname, fidx in (
                ("pps", 0),
                ("pps_unver", 1),
                ("verif_success_permille", 3),
                ("unique_sources", 5),
                ("pool_util_permille", 12),
            ):
                emit(
                    f"lapis_class_feature_{fname}",
                    "gauge",
                    f"Latest raw window feature {fname} per protocol class",
                    [({"class": c}, self.class_state[c]["raw"][fidx]) for c in CLASSES],
                )
            emit(
                "lapis_class_mode_transitions_total",
                "counter",
                "Number of mode transitions observed per class",
                [
                    ({"class": c, "from": f, "to": t}, cnt)
                    for (c, f, t), cnt in sorted(self.mode_transitions.items())
                ],
            )
            emit(
                "lapis_blocks_total",
                "counter",
                "Total heavy-hitter IP/MAC block events per class",
                [({"class": c}, self.blocks_total[c]) for c in CLASSES],
            )
            emit(
                "lapis_health_ok",
                "gauge",
                "LAPIS ringbuffer/controller health status (1=OK,0=DEGRADED)",
                [({}, self.health_ok)],
            )
            emit(
                "lapis_health_event_drops_total",
                "gauge",
                "Ringbuffer event drops reported by latest health record",
                [({}, self.health_event_drops)],
            )
            emit(
                "lapis_health_invalid_windows_total",
                "gauge",
                "Invalid windows reported by latest health record",
                [({}, self.health_invalid_windows)],
            )
            if self.acl_log_events:
                emit(
                    "lapis_acl_log_events_total",
                    "counter",
                    "ACL audit ringbuf log events observed by action/direction/stage/enforced",
                    [
                        ({"action": a, "dir": d, "stage": s, "enforced": enf}, cnt)
                        for (a, d, s, enf), cnt in sorted(self.acl_log_events.items())
                    ],
                )
            emit(
                "lapis_acl_rl_drops_total",
                "counter",
                "ACL rate-limit drops observed in ACL audit logs",
                [({}, self.acl_rl_drops_total)],
            )

        mem_ratio = _read_mem_used_ratio()
        ct_cur, ct_max = _read_conntrack()
        nics = _read_nic_counters(self.ifaces)
        emit("lapis_node2_cpu_util_ratio", "gauge", "Node 2 total CPU utilization (0..1)", [({}, f"{cpu_ratio:.4f}")])
        if mem_ratio is not None:
            emit("lapis_node2_mem_used_ratio", "gauge", "Node 2 memory utilization (0..1)", [({}, f"{mem_ratio:.4f}")])

        with self.lock:
            host_snapshot = {
                k: (v.get("cpu_ratio"), v.get("mem_ratio"))
                for k, v in self.host_stats.items()
            }
        host_cpu_samples = [({"node": "node2", "role": NODE_ROLES["node2"]}, f"{cpu_ratio:.4f}")]
        host_mem_samples = []
        if mem_ratio is not None:
            host_mem_samples.append(({"node": "node2", "role": NODE_ROLES["node2"]}, f"{mem_ratio:.4f}"))
        for node_name in ("node1", "node3"):
            cr, mr = host_snapshot.get(node_name, (None, None))
            role = NODE_ROLES.get(node_name, node_name)
            if cr is not None:
                host_cpu_samples.append(({"node": node_name, "role": role}, f"{cr:.4f}"))
            if mr is not None:
                host_mem_samples.append(({"node": node_name, "role": role}, f"{mr:.4f}"))
        emit("lapis_host_cpu_util_ratio", "gauge", "Per-node CPU utilization (0..1)", host_cpu_samples)
        if host_mem_samples:
            emit("lapis_host_mem_used_ratio", "gauge", "Per-node memory utilization (0..1)", host_mem_samples)
        if ct_cur is not None:
            emit("lapis_node2_conntrack_entries", "gauge", "Node 2 nf_conntrack active entries", [({}, ct_cur)])
        if ct_max is not None:
            emit("lapis_node2_conntrack_max", "gauge", "Node 2 nf_conntrack_max", [({}, ct_max)])
        if nics:
            emit(
                "lapis_node2_nic_packets_total",
                "counter",
                "Node 2 NIC packet counters",
                [({"iface": i, "dir": "rx"}, v["rx_packets"]) for i, v in nics.items() if "rx_packets" in v]
                + [({"iface": i, "dir": "tx"}, v["tx_packets"]) for i, v in nics.items() if "tx_packets" in v],
            )
            emit(
                "lapis_node2_nic_bytes_total",
                "counter",
                "Node 2 NIC byte counters",
                [({"iface": i, "dir": "rx"}, v["rx_bytes"]) for i, v in nics.items() if "rx_bytes" in v]
                + [({"iface": i, "dir": "tx"}, v["tx_bytes"]) for i, v in nics.items() if "tx_bytes" in v],
            )
            emit(
                "lapis_node2_nic_rx_dropped_total",
                "counter",
                "Node 2 NIC rx_dropped counters",
                [({"iface": i}, v["rx_dropped"]) for i, v in nics.items() if "rx_dropped" in v],
            )

        self._read_eval_summaries()
        with self.lock:
            eval_text = self._eval_cache_text
        if eval_text:
            lines.append(eval_text)

        return "\n".join(lines) + "\n"

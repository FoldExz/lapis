#!/usr/bin/env python3
"""Lightweight zero-dependency Prometheus exporter for LAPIS eBPF/XDP JSONL telemetry.

Supports three input modes:
  1. --watch-dir DIR : automatically tails the newest `lapis-events.jsonl` under DIR
  2. --jsonl FILE    : tails a single live `lapis-events.jsonl`
  3. --replay FILE   : replays a recorded `lapis-events.jsonl` epoch-by-epoch (with optional --loop)

Also reads lightweight Node 2 host stats (/proc/stat, /proc/meminfo, nf_conntrack_count, NIC sysfs)
so no separate node_exporter installation is required during live benchmarks.
"""
import argparse
import collections
import http.server
import json
import os
import pathlib
import socketserver
import sys
import threading
import time

CLASSES = ("arp", "icmp", "tcp", "udp", "dns")
MODES = ("normal", "suspect", "attack")
ACTIONS = ("rx", "pass", "drop", "tx", "aborted", "redirect")
DELTA_ACTIONS = ("pass", "drop", "tx", "redirect")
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


def _read_proc_cpu_sample():
    try:
        line = pathlib.Path("/proc/stat").read_text().splitlines()[0]
        parts = [int(x) for x in line.split()[1:9]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        return sum(parts), idle
    except (OSError, IndexError, ValueError):
        return None


def _read_mem_used_ratio():
    try:
        info = {}
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            k, v = line.split(":", 1)
            info[k] = int(v.strip().split()[0])
        tot = info.get("MemTotal", 0)
        avail = info.get("MemAvailable", info.get("MemFree", 0))
        return max(0.0, min(1.0, (tot - avail) / tot)) if tot > 0 else 0.0
    except (OSError, ValueError):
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
    out = {}
    for iface in ifaces:
        base = pathlib.Path(f"/sys/class/net/{iface}/statistics")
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


class LapisMetricsState:
    """Thread-safe container accumulating LAPIS JSONL events into Prometheus series."""

    def __init__(self, ifaces=("ens18", "ens20"), watch_dir=None, max_blocks=64):
        self.lock = threading.Lock()
        self.ifaces = tuple(ifaces)
        self.watch_dir = pathlib.Path(watch_dir) if watch_dir else None
        self.max_blocks = max_blocks

        self.active_source = ""
        self.active_run = ""
        self.events_processed = 0
        self.epoch = 0
        self.enforce = 0
        self.model_id = 0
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
        self.recent_blocks = collections.OrderedDict()

        self.health_ok = 1
        self.health_state = "INIT"
        self.health_event_drops = 0
        self.health_invalid_windows = 0

        self._prev_cpu = _read_proc_cpu_sample()
        self.cpu_util_ratio = 0.0

    def reset_run_stream(self, source_path):
        """Reset per-stream raw verdict baseline when switching files or looping replay."""
        with self.lock:
            self.active_source = str(source_path)
            p = pathlib.Path(source_path)
            self.active_run = p.parent.name if p.parent else p.name
            self._last_raw_verdict = None
            self._last_raw_chal = None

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
        line = line.strip()
        if not line:
            return None
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            return None
        kind = ev.get("ev")
        with self.lock:
            self.events_processed += 1
            self.last_event_ts = time.time()
            if kind == "verdict":
                self.epoch = int(ev.get("epoch", self.epoch) or self.epoch)
                cur = {a: int(ev.get(a, 0) or 0) for a in ACTIONS}
                self._last_raw_verdict = self._add_monotonic(
                    self.verdict_totals, self._last_raw_verdict, cur
                )
                for a in DELTA_ACTIONS:
                    self.verdict_delta[a] = int(ev.get(f"d_{a}", 0) or 0)
                chal = {
                    "tx": int(ev.get("challenge_tx", 0) or 0),
                    "ok": int(ev.get("challenge_ok", 0) or 0),
                }
                self._last_raw_chal = self._add_monotonic(
                    self.challenge_totals, self._last_raw_chal, chal
                )
            elif kind == "window":
                cls_idx = int(ev.get("cls", -1))
                if 0 <= cls_idx < len(CLASSES):
                    cname = CLASSES[cls_idx]
                    self.enforce = int(ev.get("enforce", self.enforce) or 0)
                    self.model_id = int(ev.get("model_sel", self.model_id) or 0)
                    self.epoch = int(ev.get("epoch", self.epoch) or self.epoch)
                    raw = list(ev.get("raw") or [])
                    if len(raw) < 14:
                        raw.extend([0] * (14 - len(raw)))
                    self.class_state[cname] = {
                        "mode": int(ev.get("mode", 0) or 0),
                        "valid": int(ev.get("valid", 0) or 0),
                        "off_pkts": int(ev.get("off_pkts", 0) or 0),
                        "off_unver": int(ev.get("off_unver", 0) or 0),
                        "would_drop": int(ev.get("would_drop", 0) or 0),
                        "cb_ns": int(ev.get("cb_ns", 0) or 0),
                        "raw": [int(x) for x in raw[:14]],
                    }
            elif kind == "mode":
                cls_idx = int(ev.get("cls", -1))
                if 0 <= cls_idx < len(CLASSES):
                    cname = CLASSES[cls_idx]
                    prev_m = MODES[int(ev.get("prev_mode", 0))] if 0 <= int(ev.get("prev_mode", 0)) < 3 else str(ev.get("prev_mode"))
                    cur_m = MODES[int(ev.get("mode", 0))] if 0 <= int(ev.get("mode", 0)) < 3 else str(ev.get("mode"))
                    self.mode_transitions[(cname, prev_m, cur_m)] += 1
                    self.class_state[cname]["mode"] = int(ev.get("mode", 0) or 0)
            elif kind == "block":
                cls_idx = int(ev.get("cls", -1))
                if 0 <= cls_idx < len(CLASSES):
                    cname = CLASSES[cls_idx]
                    self.blocks_total[cname] += 1
                    entity = ev.get("ip") or ev.get("mac") or "unknown"
                    key = (cname, str(entity))
                    self.recent_blocks[key] = time.time()
                    self.recent_blocks.move_to_end(key)
                    while len(self.recent_blocks) > self.max_blocks:
                        self.recent_blocks.popitem(last=False)
            elif kind == "health":
                st = str(ev.get("state", "UNKNOWN"))
                self.health_state = st
                self.health_ok = 1 if st == "OK" else 0
                self.health_event_drops = int(ev.get("event_drops", 0) or 0)
                self.health_invalid_windows = int(ev.get("invalid", 0) or 0)
        return ev

    def _sample_host_cpu(self):
        cur = _read_proc_cpu_sample()
        if cur is not None and self._prev_cpu is not None:
            dt = cur[0] - self._prev_cpu[0]
            di = cur[1] - self._prev_cpu[1]
            if dt > 0:
                self.cpu_util_ratio = max(0.0, min(1.0, (dt - di) / dt))
        if cur is not None:
            self._prev_cpu = cur
        return self.cpu_util_ratio

    def _read_eval_summaries(self):
        if not self.watch_dir or not self.watch_dir.is_dir():
            return []
        rows = []
        for summary_name in ("comparison_summary.json", "sweep_summary.json"):
            for path in sorted(self.watch_dir.rglob(summary_name)):
                try:
                    data = json.loads(path.read_text())
                    suite = path.parent.name
                    for r in data.get("runs", []):
                        rows.append((suite, r))
                except (OSError, ValueError):
                    continue
        return rows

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
            emit(
                "lapis_exporter_info",
                "gauge",
                "Active LAPIS stream metadata",
                [({"run": run_label, "health": self.health_state}, 1)],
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
                "Active LAPIS model selector (0=R,1=DT,2=RF,3=MLP,4=PROP-DT,5=PROP-RF,6=PROP-MLP)",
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
                "lapis_blocked_entity_info",
                "gauge",
                "Recently blocked attacker IP or MAC addresses (value=epoch age order 1)",
                [({"class": c, "entity": ent}, 1) for (c, ent) in self.recent_blocks],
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

        mem_ratio = _read_mem_used_ratio()
        ct_cur, ct_max = _read_conntrack()
        nics = _read_nic_counters(self.ifaces)
        emit("lapis_node2_cpu_util_ratio", "gauge", "Node 2 total CPU utilization (0..1)", [({}, f"{cpu_ratio:.4f}")])
        if mem_ratio is not None:
            emit("lapis_node2_mem_used_ratio", "gauge", "Node 2 memory utilization (0..1)", [({}, f"{mem_ratio:.4f}")])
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

        eval_rows = self._read_eval_summaries()
        if eval_rows:
            mit_samples = []
            sr_samples = []
            dp95_samples = []
            for suite, r in eval_rows:
                lbl = {
                    "suite": suite,
                    "run_id": r.get("run_id", ""),
                    "engine": r.get("engine") or r.get("model") or "unknown",
                    "profile": r.get("profile") or "unknown",
                }
                if r.get("mitigation_ratio") is not None:
                    mit_samples.append((lbl, f"{float(r['mitigation_ratio']):.4f}"))
                bi = r.get("benign_impact") or {}
                if bi.get("min_target_success_rate") is not None:
                    sr_samples.append((lbl, f"{float(bi['min_target_success_rate']):.4f}"))
                if bi.get("max_delta_p95_ms") is not None:
                    dp95_samples.append((lbl, f"{float(bi['max_delta_p95_ms']):.3f}"))
            if mit_samples:
                emit("lapis_eval_mitigation_ratio", "gauge", "Completed evaluation mitigation ratio (0..1)", mit_samples)
            if sr_samples:
                emit("lapis_eval_benign_min_sr", "gauge", "Completed evaluation minimum benign success rate (0..1)", sr_samples)
            if dp95_samples:
                emit("lapis_eval_benign_max_dp95_ms", "gauge", "Completed evaluation max benign P95 latency delta (ms)", dp95_samples)

        return "\n".join(lines) + "\n"


def _find_latest_jsonl(watch_dir):
    candidates = []
    root = pathlib.Path(watch_dir)
    if not root.is_dir():
        return None
    for p in root.rglob("lapis-events.jsonl"):
        try:
            candidates.append((p.stat().st_mtime, p))
        except OSError:
            continue
    return max(candidates)[1] if candidates else None


def tail_worker(state, stop_event, jsonl_path=None, watch_dir=None, poll_s=0.25):
    """Continuously tail a single JSONL file or automatically follow newest JSONL in watch_dir."""
    current_path = None
    fp = None
    last_scan = 0.0
    try:
        while not stop_event.is_set():
            target = pathlib.Path(jsonl_path) if jsonl_path else None
            if watch_dir and time.monotonic() - last_scan >= 1.0:
                latest = _find_latest_jsonl(watch_dir)
                last_scan = time.monotonic()
                if latest and latest != current_path:
                    target = latest
            if target and target != current_path and target.is_file():
                if fp:
                    fp.close()
                current_path = target
                state.reset_run_stream(current_path)
                fp = current_path.open("r", encoding="utf-8", errors="replace")
            if fp:
                while not stop_event.is_set():
                    line = fp.readline()
                    if not line:
                        break
                    state.ingest_line(line)
            stop_event.wait(poll_s)
    finally:
        if fp:
            fp.close()


def replay_worker(state, stop_event, replay_path, speed=1.0, loop=True):
    """Replay a recorded lapis-events.jsonl epoch-by-epoch for live demo / presentation."""
    path = pathlib.Path(replay_path)
    step_s = max(0.05, 1.0 / max(0.1, speed))
    while not stop_event.is_set():
        state.reset_run_stream(path)
        prev_epoch = None
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if stop_event.is_set():
                break
            try:
                ev = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            ep = ev.get("epoch")
            if ev.get("ev") == "verdict" and ep and prev_epoch is not None and ep != prev_epoch:
                stop_event.wait(step_s)
            if ev.get("ev") == "verdict" and ep:
                prev_epoch = ep
            state.ingest_line(raw_line)
        if not loop:
            break
        stop_event.wait(2.0)


def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/metrics"):
                body = state.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path.startswith("/healthz"):
                with state.lock:
                    payload = json.dumps({
                        "status": "ok",
                        "active_run": state.active_run,
                        "epoch": state.epoch,
                        "events_processed": state.events_processed,
                        "health": state.health_state,
                    }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            elif self.path.startswith("/dashboard.json"):
                dash_path = pathlib.Path(__file__).resolve().with_name("grafana-lapis-dashboard.json")
                if dash_path.is_file():
                    body = dash_path.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            return

    return Handler


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def build_parser():
    p = argparse.ArgumentParser(description="LAPIS Prometheus Exporter (zero-dependency stdlib)")
    p.add_argument("--host", default="100.111.15.8", help="Bind IP (default: Node 2 Tailscale IP)")
    p.add_argument("--port", type=int, default=9108, help="Listen port (default: 9108)")
    p.add_argument("--watch-dir", default="/home/fxz/lapis/eval_results",
                   help="Directory tree to auto-follow latest lapis-events.jsonl")
    p.add_argument("--jsonl", default=None, help="Explicit live lapis-events.jsonl path to tail")
    p.add_argument("--replay", default=None, help="Recorded lapis-events.jsonl to replay epoch-by-epoch")
    p.add_argument("--speed", type=float, default=1.0, help="Replay speed multiplier (default: 1.0)")
    p.add_argument("--no-loop", action="store_true", help="Do not loop when using --replay")
    p.add_argument("--ifaces", nargs="+", default=["ens18", "ens20"], help="Node 2 NICs to export")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    watch_dir = None if (args.jsonl or args.replay) else args.watch_dir
    state = LapisMetricsState(ifaces=args.ifaces, watch_dir=watch_dir or args.watch_dir)
    stop_event = threading.Event()
    if args.replay:
        worker = threading.Thread(
            target=replay_worker,
            args=(state, stop_event, args.replay),
            kwargs={"speed": args.speed, "loop": not args.no_loop},
            daemon=True,
        )
    else:
        worker = threading.Thread(
            target=tail_worker,
            args=(state, stop_event),
            kwargs={"jsonl_path": args.jsonl, "watch_dir": watch_dir},
            daemon=True,
        )
    worker.start()
    server = ReusableThreadingHTTPServer((args.host, args.port), make_handler(state))
    print(f"LAPIS Prometheus exporter listening on http://{args.host}:{args.port}/metrics", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

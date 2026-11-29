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
from fnmatch import fnmatchcase
import gzip
import http.server
import json
import math
import os
import pathlib
import re
import signal
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

CLASSES = ("arp", "icmp", "tcp", "udp", "dns")
MODES = ("normal", "suspect", "attack")
MODEL_NAMES = ("Rule", "PC-DT", "PC-RF", "PC-MLP", "WM-DT", "WM-RF", "WM-MLP")
NODE_ROLES = {
    "node1": "Generator",
    "node2": "LAPIS NIPS",
    "node3": "Server",
}
ENGINE_DISPLAY_MAP = {
    "lapis-r": "Rule",
    "r": "Rule",
    "lapis-dt": "PC-DT",
    "dt": "PC-DT",
    "lapis-rf": "PC-RF",
    "rf": "PC-RF",
    "lapis-mlp": "PC-MLP",
    "mlp": "PC-MLP",
    "lapis-prop-dt": "WM-DT",
    "prop-dt": "WM-DT",
    "lapis-prop-rf": "WM-RF",
    "prop-rf": "WM-RF",
    "lapis-prop-mlp": "WM-MLP",
    "prop-mlp": "WM-MLP",
    "none": "No Defense",
    "observe": "Observe",
    "xdp-filter": "xdp-filter",
    "ebpf-firewall": "Bit-Warrior-X",
    "xdpfw": "xdpfw",
    "nftables": "nftables",
    "suricata": "Suricata",
    "snort3": "Snort 3",
}
SUITE_META = {
    "compare_v2": ("step1_compare", "Step 1: Perbandingan 13 skenario x 12 engine (--with-benign)"),
    "sweep_pps": ("step2_sweep_pps", "Step 2: Sweep laju PPS 1k..64k (syn/udp/dns x 6 engine)"),
    "sweep_window": ("step3_sweep_window", "Step 3: Sweep ukuran window 500/1000/2000 ms (7 selector)"),
    "sweep_netem_rf": ("step4_sweep_netem", "Step 4: Sweep WAN latency/jitter netem (PC-RF)"),
    "sweep_netem_prop_rf": ("step4_sweep_netem", "Step 4: Sweep WAN latency/jitter netem (WM-RF)"),
    "breaking_point": ("step5_breaking_point", "Step 5: Breaking point saturasi 64k..wire-max (60s/run)"),
    "soak_600s": ("step5_soak_600s", "Step 5+: Uji stabilitas soak 600s (PC-RF, SYN 150k PPS)"),
    "multi_attack_10m": ("step6_multi_attack_10m", "Step 6: Multi-attack 5 vektor acak serentak (600s x 11 engine)"),
}
DEFAULT_WATCH_PATTERN = "lapis*.jsonl"
SUMMARY_FILENAMES = ("comparison_summary.json", "sweep_summary.json", "breaking_summary.json", "multi5_summary.json")
ACTIONS = ("rx", "pass", "drop", "tx", "aborted", "redirect")
DELTA_ACTIONS = ("pass", "drop", "tx", "aborted", "redirect")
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


def _normalize_eval_run(suite, r):
    """Normalize a run record from comparison_summary, sweep_summary, or breaking_summary."""
    step, _ = SUITE_META.get(suite, (suite, suite))
    run_id = str(r.get("run_id") or "")
    raw_engine = str(r.get("engine") or r.get("model") or "unknown")
    scenario = str(r.get("arm") or r.get("profile") or ("multi5" if run_id.startswith("multi5-") else "unknown"))
    target_pps = r.get("target_pps")
    window_ms = ""
    netem = ""

    if suite == "sweep_window":
        m = re.search(r"-(prop-dt|prop-rf|prop-mlp|dt|rf|mlp|r)-w(\d+)ms-", run_id)
        if m:
            raw_engine = f"lapis-{m.group(1)}"
            window_ms = m.group(2)
    elif suite == "sweep_netem_rf":
        raw_engine = "lapis-rf"
    elif suite == "sweep_netem_prop_rf":
        raw_engine = "lapis-prop-rf"

    if netem == "" and "netem" in suite:
        m = re.search(r"-netem-([a-z_]+)-r\d+", run_id)
        if m:
            netem = m.group(1)

    if target_pps is None:
        m = re.search(r"-pps(\d+)-", run_id)
        if m:
            target_pps = int(m.group(1))

    if target_pps is None:
        target_pps_lbl = ""
    elif int(target_pps) == 0:
        target_pps_lbl = "max"
    else:
        target_pps_lbl = str(int(target_pps))

    model_label = ENGINE_DISPLAY_MAP.get(raw_engine, raw_engine)
    is_bp = "n2_rx_pps_avg" in r or "tx_achieved_pps" in r

    if is_bp:
        rx_pps = float(r.get("n2_rx_pps_avg") or 0.0)
        fwd_pps = float(r.get("n2_fwd_pps_avg") or 0.0)
        fwd_ratio = max(0.0, min(1.0, fwd_pps / rx_pps)) if rx_pps > 0 else None
        mit_ratio = max(0.0, min(1.0, 1.0 - fwd_ratio)) if fwd_ratio is not None else None
        bi = r.get("benign") or {}
        min_sr = (float(bi["min_sr_pct"]) / 100.0) if bi.get("min_sr_pct") is not None else None
        max_p95_ms = float(bi["max_p95_ms"]) if bi.get("max_p95_ms") is not None else None
        mean_dp95_ms = None
        max_dp95_ms = None
        n1_cpu = None
        n2_cpu = float(r["n2_cpu_avg"]) if r.get("n2_cpu_avg") is not None else None
        n2_cpu_peak = float(r["n2_cpu_peak"]) if r.get("n2_cpu_peak") is not None else None
        n3_cpu = float(r["n3_cpu_pct"]) if r.get("n3_cpu_pct") is not None else None
        ep = r.get("engine_proc") or {}
        rss_val = r.get("eng_rss_mb")
        if rss_val is None:
            rss_val = ep.get("hwm_mb") if ep.get("hwm_mb") is not None else ep.get("rss_mb")
        rss_mb = float(rss_val) if rss_val is not None else None
        lp = r.get("lapis") or {}
        cb_ns_p95 = float(lp["cb_ns_p95"]) if lp.get("cb_ns_p95") is not None else None
        ttm_ms = None
        tx_raw = r.get("tx_achieved_pps") if r.get("tx_achieved_pps") is not None else r.get("raw_tx_pps")
        tx_pps = float(tx_raw) if tx_raw is not None else None
        softnet_drop = int(r["n2_softnet_drop_tot"]) if r.get("n2_softnet_drop_tot") is not None else None
        n2_rx_drop = int(r["n2_rx_drop_tot"]) if r.get("n2_rx_drop_tot") is not None else None
        raw_status = r.get("status")
        if raw_status:
            status = str(raw_status)
        elif (tx_pps is not None and tx_pps <= 0) or (min_sr is not None and min_sr <= 0):
            status = "FAIL"
        else:
            status = "OK"
    else:
        mit_val = r.get("xdp_removed_ratio") if r.get("xdp_removed_ratio") is not None else r.get("mitigation_ratio")
        mit_ratio = float(mit_val) if mit_val is not None else None
        fwd_ratio = float(r["forwarded_ratio"]) if r.get("forwarded_ratio") is not None else None
        bi = r.get("benign_impact") or {}
        min_sr = float(bi["min_target_success_rate"]) if bi.get("min_target_success_rate") is not None else None
        mean_dp95_ms = float(bi["mean_p95_delta_ms"]) if bi.get("mean_p95_delta_ms") is not None else None
        protos = (bi.get("protocols") or {}).values()
        dp95_list = [float(p["p95_delta_ms"]) for p in protos if p.get("p95_delta_ms") is not None]
        tp95_list = [float(p["target_p95_ms"]) for p in protos if p.get("target_p95_ms") is not None]
        if dp95_list:
            max_dp95_ms = max(dp95_list)
        elif bi.get("max_delta_p95_ms") is not None:
            max_dp95_ms = float(bi["max_delta_p95_ms"])
        else:
            max_dp95_ms = None
        max_p95_ms = max(tp95_list) if tp95_list else None
        n1_host = r.get("node1_host_target") or {}
        n3_host = r.get("node3_host_target") or {}
        n1_cpu = float(n1_host["cpu_util_pct"]) if n1_host.get("cpu_util_pct") is not None else None
        n2_cpu = float(r["target_cpu_util_pct"]) if r.get("target_cpu_util_pct") is not None else None
        n2_cpu_peak = None
        n3_cpu = float(n3_host["cpu_util_pct"]) if n3_host.get("cpu_util_pct") is not None else None
        ep = r.get("engine_proc") or {}
        rss_val = ep.get("hwm_mb") if ep.get("hwm_mb") is not None else ep.get("rss_mb")
        rss_mb = float(rss_val) if rss_val is not None else None
        le = r.get("lapis_events") or {}
        cb_ns_p95 = float(le["cb_ns_p95"]) if le.get("cb_ns_p95") is not None else None
        ttm_ms = float(le["ttm_ms"]) if le.get("ttm_ms") is not None else None
        tx_pps = None
        rx_pps = None
        fwd_pps = None
        softnet_drop = None
        n2_rx_drop = None
        status = str(r.get("status") or "UNKNOWN")

    return {
        "suite": suite,
        "step": step,
        "run_id": run_id,
        "engine": raw_engine,
        "model": model_label,
        "scenario": scenario,
        "target_pps": target_pps_lbl,
        "window_ms": window_ms,
        "netem": netem,
        "status": status,
        "mitigation_ratio": mit_ratio,
        "forwarded_ratio": fwd_ratio,
        "benign_min_sr": min_sr,
        "benign_mean_dp95_ms": mean_dp95_ms,
        "benign_max_dp95_ms": max_dp95_ms,
        "benign_max_p95_ms": max_p95_ms,
        "node1_cpu_pct": n1_cpu,
        "node2_cpu_pct": n2_cpu,
        "node2_cpu_peak_pct": n2_cpu_peak,
        "node3_cpu_pct": n3_cpu,
        "engine_rss_mb": rss_mb,
        "cb_ns_p95": cb_ns_p95,
        "ttm_ms": ttm_ms,
        "tx_pps_avg": tx_pps,
        "rx_pps_avg": rx_pps,
        "fwd_pps_avg": fwd_pps,
        "softnet_drop_total": softnet_drop,
        "n2_rx_drop_total": n2_rx_drop,
    }


def _load_run_compare_detail(suite_dir, r):
    """Load per-run compare.json details and PCAP file inventory when available."""
    try:
        base_dir = suite_dir.resolve()
    except OSError:
        return None, []
    raw_dir = r.get("run_dir")
    run_dir = pathlib.Path(raw_dir) if raw_dir else (suite_dir / str(r.get("run_id") or ""))
    try:
        resolved = run_dir.resolve()
        if not resolved.is_relative_to(base_dir) or not resolved.is_dir():
            resolved = (suite_dir / str(r.get("run_id") or "")).resolve()
        if not resolved.is_relative_to(base_dir) or not resolved.is_dir():
            return None, []
    except OSError:
        return None, []
    run_dir = resolved
    compare_detail = None
    cmp_path = run_dir / "compare.json"
    if cmp_path.is_file():
        try:
            compare_detail = json.loads(cmp_path.read_text())
        except (OSError, ValueError):
            compare_detail = None
    pcaps = []
    for p in sorted(_bounded_glob(run_dir, "*.pcap*", 2)):
        if p.is_file():
            try:
                pcaps.append({
                    "rel_path": str(p.relative_to(run_dir)),
                    "path": str(p),
                    "bytes": p.stat().st_size,
                })
            except OSError:
                continue
    return compare_detail, pcaps


def _bounded_glob(root, pattern, depth):
    directories = [root]
    for level in range(depth + 1):
        children = []
        for directory in directories:
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        if level < depth and entry.is_dir(follow_symlinks=False):
                            children.append(entry.path)
                        elif fnmatchcase(entry.name, pattern) and entry.is_file(follow_symlinks=False):
                            yield pathlib.Path(entry.path)
            except OSError:
                continue
        directories = children


def _find_summary_files(root):
    return sorted(p for name in SUMMARY_FILENAMES
                  for p in _bounded_glob(root, name, 3) if p.is_file())

def collect_eval_dataset(eval_dir, include_compare_detail=False):
    """Load and normalize all step summaries under eval_dir."""
    root = pathlib.Path(eval_dir)
    steps = {}
    all_rows = []
    seen = set()
    if not root.is_dir():
        return {"eval_root": str(root), "total_runs": 0, "steps": {}}, []
    for path in _find_summary_files(root):
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        suite = path.parent.name
        step, desc = SUITE_META.get(suite, (suite, suite))
        raw_runs = data.get("runs", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        step_bucket = steps.setdefault(
            step,
            {
                "step": step,
                "description": desc,
                "suites": [],
                "source_files": [],
                "count": 0,
                "engines": set(),
                "models": set(),
                "scenarios": set(),
                "runs": [],
            },
        )
        if suite not in step_bucket["suites"]:
            step_bucket["suites"].append(suite)
        rel_path = str(path)
        if rel_path not in step_bucket["source_files"]:
            step_bucket["source_files"].append(rel_path)
        for r in raw_runs:
            norm = _normalize_eval_run(suite, r)
            key = (norm["suite"], norm["run_id"])
            if key in seen:
                continue
            seen.add(key)
            all_rows.append(norm)
            step_bucket["count"] += 1
            step_bucket["engines"].add(norm["engine"])
            step_bucket["models"].add(norm["model"])
            step_bucket["scenarios"].add(norm["scenario"])
            entry = {"normalized": norm, "raw": r}
            if include_compare_detail:
                compare_detail, pcaps = _load_run_compare_detail(path.parent, r)
                if compare_detail is not None:
                    entry["compare_detail"] = compare_detail
                if pcaps:
                    entry["pcap_files"] = pcaps
            step_bucket["runs"].append(entry)

    for b in steps.values():
        b["engines"] = sorted(b["engines"])
        b["models"] = sorted(b["models"])
        b["scenarios"] = sorted(b["scenarios"])

    dataset = {
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "eval_root": str(root),
        "total_runs": len(all_rows),
        "model_name_map": {
            "0": "Rule",
            "1": "PC-DT",
            "2": "PC-RF",
            "3": "PC-MLP",
            "4": "WM-DT",
            "5": "WM-RF",
            "6": "WM-MLP",
        },
        "steps": dict(sorted(steps.items())),
    }
    return dataset, all_rows


def _finite_json_number(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite telemetry number")
    return number


def _decode_event(line):
    try:
        event = json.loads(line.strip(), parse_float=_finite_json_number,
                           parse_constant=_finite_json_number)
    except (ValueError, RecursionError):
        return None
    return event if isinstance(event, dict) else None


class LapisMetricsState:
    """Thread-safe container accumulating LAPIS JSONL events into Prometheus series."""

    def __init__(self, ifaces=(), watch_dir=None, eval_dir=None):
        self.lock = threading.Lock()
        self.ifaces = tuple(ifaces)
        self.watch_dir = pathlib.Path(watch_dir) if watch_dir else None
        eval_root = eval_dir if eval_dir is not None else watch_dir
        self.eval_dir = pathlib.Path(eval_root) if eval_root else None
        self._eval_cache_sig = None
        self._eval_cache_rows = []
        self._eval_cache_text = ""
        self._eval_cache_checked_ts = 0.0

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
            entry = self.host_stats.setdefault(
                node,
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
            self.active_run = p.parent.name if p.parent else p.name
            baseline = baseline if isinstance(baseline, dict) else {}
            self._last_raw_verdict = self._checkpoint_counters(baseline.get("verdict"), ACTIONS)
            self._last_raw_chal = self._checkpoint_counters(baseline.get("challenge"), ("tx", "ok"))
            self.epoch = 0
            self.enforce = 0
            self.model_id = 0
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
                    self.model_id = as_int(ev.get("model_sel"), self.model_id)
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
                    prev_m = MODES[prev_i] if 0 <= prev_i < 3 else str(prev_raw)
                    cur_m = MODES[cur_i] if 0 <= cur_i < 3 else str(cur_raw)
                    self.mode_transitions[(cname, prev_m, cur_m)] += 1
                    self.class_state[cname]["mode"] = as_int(cur_raw, 0)
            elif kind == "block":
                cls_idx = as_int(ev.get("cls"), -1)
                if 0 <= cls_idx < len(CLASSES):
                    cname = CLASSES[cls_idx]
                    self.blocks_total[cname] += 1
            elif kind == "health":
                st = str(ev.get("state", "UNKNOWN"))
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

    def _read_eval_summaries(self):
        if not self.eval_dir or not self.eval_dir.is_dir():
            return []
        now = time.monotonic()
        with self.lock:
            if self._eval_cache_sig is not None and (now - self._eval_cache_checked_ts) < 5.0:
                return self._eval_cache_rows
        sig = []
        for path in _find_summary_files(self.eval_dir):
            try:
                st = path.stat()
                sig.append((str(path), st.st_mtime_ns, st.st_size))
            except OSError:
                continue
        sig_tuple = tuple(sig)
        with self.lock:
            self._eval_cache_checked_ts = now
            if sig_tuple == self._eval_cache_sig:
                return self._eval_cache_rows
        _, rows = collect_eval_dataset(self.eval_dir)
        text = self._render_eval_block(rows)
        with self.lock:
            self._eval_cache_sig = sig_tuple
            self._eval_cache_rows = rows
            self._eval_cache_text = text
            return rows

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
        for r in eval_rows:
            suite_counts[(r["suite"], r["step"])] += 1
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
            model_name = MODEL_NAMES[self.model_id] if 0 <= self.model_id < len(MODEL_NAMES) else str(self.model_id)
            emit(
                "lapis_exporter_info",
                "gauge",
                "Active LAPIS stream metadata",
                [({"run": run_label, "health": self.health_state, "model": model_name}, 1)],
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


def _find_latest_jsonl(watch_dir, watch_pattern=DEFAULT_WATCH_PATTERN):
    candidates = []
    root = pathlib.Path(watch_dir)
    if not root.is_dir():
        return None
    for p in _bounded_glob(root, watch_pattern, 2):
        try:
            if p.is_file():
                candidates.append((p.stat().st_mtime_ns, p))
        except OSError:
            continue
    return max(candidates)[1] if candidates else None


def _tail_anchor(fp, offset):
    size = min(offset, 128)
    return os.pread(fp.fileno(), size, offset - size).hex() if size else ""


def _read_tail_checkpoint(path):
    try:
        with path.open(encoding="utf-8") as stream:
            return json.loads(stream.read(8192))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError) as exc:
        print(f"[exporter] invalid tail checkpoint {path}: {exc}", file=sys.stderr)
        return None


def _save_tail_checkpoint(path, checkpoint):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=f".{path.name}.", delete=False) as stream:
            temp = pathlib.Path(stream.name)
            json.dump(checkpoint, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temp.replace(path)
        temp = None
        return True
    except OSError as exc:
        print(f"[exporter] cannot save tail checkpoint {path}: {exc}", file=sys.stderr)
        return False
    finally:
        if temp is not None:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass


def tail_worker(state, stop_event, jsonl_path=None, watch_dir=None, poll_s=0.25,
                watch_pattern=DEFAULT_WATCH_PATTERN, state_file=None):
    """Continuously tail a single JSONL file or automatically follow newest JSONL in watch_dir."""
    explicit = pathlib.Path(jsonl_path) if jsonl_path else None
    target = explicit
    current_path = None
    current_identity = None
    offset = 0
    anchor = ""
    discarding = False
    fp = None
    checkpoint_path = pathlib.Path(state_file) if state_file else None
    saved = _read_tail_checkpoint(checkpoint_path) if checkpoint_path else None
    next_checkpoint = 0.0
    next_scan = 0.0
    max_record_bytes = 64 * 1024

    def save_cursor():
        nonlocal saved
        checkpoint = {"path": str(current_path.absolute()), "identity": list(current_identity),
                      "offset": offset, "anchor": anchor, "discarding": discarding,
                      "baseline": state.stream_baseline()}
        if checkpoint != saved and _save_tail_checkpoint(checkpoint_path, checkpoint):
            saved = checkpoint

    try:
        while not stop_event.is_set():
            if explicit is None and watch_dir and time.monotonic() >= next_scan:
                target = _find_latest_jsonl(watch_dir, watch_pattern) or target
                next_scan = time.monotonic() + 3.0
            reopen = fp is None or target != current_path
            if fp and not reopen:
                try:
                    info = current_path.stat()
                    reopen = ((info.st_dev, info.st_ino) != current_identity or
                              info.st_size < offset or _tail_anchor(fp, offset) != anchor)
                except OSError:
                    pass
            if target and reopen:
                next_fp = None
                try:
                    next_fp = open(target, "rb", opener=lambda name, flags: os.open(
                        name, flags | os.O_NONBLOCK | os.O_NOCTTY))
                    info = os.fstat(next_fp.fileno())
                    if not stat.S_ISREG(info.st_mode):
                        raise OSError("Telemetry source must be a regular file")
                    identity = (info.st_dev, info.st_ino)
                    if checkpoint_path and target.resolve() == checkpoint_path.resolve():
                        print("[exporter] tail checkpoint path matches the input file", file=sys.stderr)
                        checkpoint_path = None
                        saved = None
                    resume = (fp is None and target == current_path and identity == current_identity
                              and info.st_size >= offset and _tail_anchor(next_fp, offset) == anchor)
                    baseline = None
                    if checkpoint_path and target == current_path:
                        baseline = state.stream_baseline()
                    if current_path is None and isinstance(saved, dict):
                        pos = saved.get("offset")
                        same_path = saved.get("path") == str(target.absolute())
                        if same_path:
                            baseline = saved.get("baseline")
                        resume = (same_path and saved.get("identity") == list(identity) and
                                  type(pos) is int and 0 <= pos <= info.st_size and
                                  saved.get("anchor") == _tail_anchor(next_fp, pos))
                        if resume:
                            offset, anchor = pos, saved["anchor"]
                            discarding = saved.get("discarding") is True
                    if resume:
                        next_fp.seek(offset)
                except OSError:
                    if next_fp:
                        next_fp.close()
                else:
                    if fp:
                        fp.close()
                    if not resume or current_path is None:
                        state.reset_run_stream(target, baseline)
                    current_path = target
                    current_identity = identity
                    if not resume:
                        offset = 0
                        anchor = ""
                        discarding = False
                    fp = next_fp
            more = False
            if fp:
                read_failed = False
                try:
                    for _ in range(4096):
                        if stop_event.is_set():
                            break
                        line = fp.readline(max_record_bytes + 1)
                        if not line:
                            break
                        terminated = line.endswith(b"\n")
                        if discarding or len(line) > max_record_bytes:
                            offset += len(line)
                            discarding = not terminated
                        elif terminated:
                            state.ingest_line(line.decode("utf-8", errors="replace"))
                            offset += len(line)
                        else:
                            # A writer can append the rest of this record after this poll.
                            fp.seek(offset)
                            break
                    else:
                        more = True
                except OSError as exc:
                    read_failed = True
                    print(f"[exporter] tail read error on {current_path}: {exc}", file=sys.stderr)
                try:
                    anchor = _tail_anchor(fp, offset)
                except OSError:
                    anchor = None
                if anchor is None:
                    fp.close()
                    fp = None
                elif checkpoint_path and time.monotonic() >= next_checkpoint:
                    save_cursor()
                    next_checkpoint = time.monotonic() + 1.0
                if fp and read_failed:
                    fp.close()
                    fp = None
            stop_event.wait(0 if more else poll_s)
    finally:
        if fp:
            if checkpoint_path and anchor is not None:
                save_cursor()
            fp.close()


def replay_worker(state, stop_event, replay_path, speed=1.0, loop=True):
    """Replay a recorded lapis-events.jsonl epoch-by-epoch for live demo / presentation."""
    path = pathlib.Path(replay_path)
    step_s = max(0.05, 1.0 / max(0.1, speed))
    while not stop_event.is_set():
        try:
            raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            print(f"[exporter] replay read error on {path}: {exc}", file=sys.stderr)
            if not loop:
                break
            stop_event.wait(2.0)
            continue
        state.reset_run_stream(path)
        prev_epoch = None
        for raw_line in raw_lines:
            if stop_event.is_set():
                break
            ev = _decode_event(raw_line)
            if ev is None:
                continue
            ep = ev.get("epoch")
            if ev.get("ev") == "verdict" and ep:
                if prev_epoch is not None and ep != prev_epoch:
                    stop_event.wait(step_s)
                prev_epoch = ep
            state.ingest_event(ev)
        if not loop:
            break
        stop_event.wait(2.0)


def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def _send_bytes(self, status, content_type, body):
            try:
                accept_enc = self.headers.get("Accept-Encoding", "")
                use_gzip = "gzip" in accept_enc.lower() and len(body) >= 512
                out = gzip.compress(body, compresslevel=4) if use_gzip else body
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                if use_gzip:
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Vary", "Accept-Encoding")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            except (BrokenPipeError, ConnectionResetError):
                return

        def do_GET(self):
            req_path = urllib.parse.urlsplit(self.path).path
            if req_path == "/metrics":
                self._send_bytes(200, "text/plain; version=0.0.4; charset=utf-8", state.render_prometheus().encode("utf-8"))
            elif req_path == "/healthz":
                with state.lock:
                    model_name = MODEL_NAMES[state.model_id] if 0 <= state.model_id < len(MODEL_NAMES) else str(state.model_id)
                    payload = json.dumps({
                        "status": "ok",
                        "active_run": state.active_run,
                        "model": model_name,
                        "epoch": state.epoch,
                        "events_processed": state.events_processed,
                        "health": state.health_state,
                    }).encode("utf-8")
                self._send_bytes(200, "application/json", payload)
            elif req_path == "/dashboard.json":
                dash_path = pathlib.Path(__file__).resolve().with_name("grafana-lapis-dashboard.json")
                if dash_path.is_file():
                    self._send_bytes(200, "application/json", dash_path.read_bytes())
                else:
                    self.send_response(404)
                    self.end_headers()
            elif req_path in ("/all_steps_eval_complete.json", "/eval-summary.json"):
                if state.eval_dir:
                    static_path = state.eval_dir / "all_steps_eval_complete.json"
                    if static_path.is_file():
                        body = static_path.read_bytes()
                    else:
                        ds, _ = collect_eval_dataset(state.eval_dir, include_compare_detail=True)
                        body = (json.dumps(ds, indent=2) + "\n").encode("utf-8")
                    self._send_bytes(200, "application/json", body)
                else:
                    self.send_response(404)
                    self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):
            return

    return Handler


def _poll_remote_node(ssh_target):
    if not isinstance(ssh_target, str) or not ssh_target or ssh_target.startswith("-"):
        return None, None
    key_args = []
    user_ssh = pathlib.Path.home() / ".ssh"
    id_key = user_ssh / "id_ed25519"
    known_hosts = user_ssh / "known_hosts"
    if id_key.is_file():
        key_args.extend(["-i", str(id_key)])
    if known_hosts.is_file():
        key_args.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=2",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        *key_args,
        "--",
        ssh_target,
        "head -n1 /proc/stat && grep -E '^(MemTotal|MemAvailable|MemFree):' /proc/meminfo",
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=4.0, check=False)
    except (OSError, subprocess.SubprocessError):
        return None, None
    if res.returncode != 0 or not res.stdout:
        return None, None
    lines = res.stdout.splitlines()
    cpu_sample = _parse_proc_cpu_line(lines[0]) if lines else None
    mem_ratio = _parse_meminfo_lines(lines[1:]) if len(lines) > 1 else None
    return cpu_sample, mem_ratio


def remote_host_worker(state, stop_event, targets, poll_s=2.0):
    """Periodically poll /proc/stat & /proc/meminfo from Node 1 and Node 3 over SSH."""
    while not stop_event.is_set():
        for node_name, ssh_target in targets.items():
            if stop_event.is_set():
                break
            if not ssh_target:
                continue
            cpu_sample, mem_ratio = _poll_remote_node(ssh_target)
            if cpu_sample is not None or mem_ratio is not None:
                state.update_host_sample(node_name, cpu_sample, mem_ratio)
        stop_event.wait(max(0.5, poll_s))


class ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    max_workers = 12
    request_timeout = 15

    def __init__(self, *args, tls_context=None, **kwargs):
        self._tls_context = tls_context
        self._active_requests = {}
        self._requests_lock = threading.Lock()
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        with self._requests_lock:
            if len(self._active_requests) >= self.max_workers:
                self.shutdown_request(request)
                return
            request.settimeout(self.request_timeout)
            if self._tls_context:
                request = self._tls_context.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
            self._active_requests[request] = time.monotonic() + self.request_timeout
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._requests_lock:
                self._active_requests.pop(request, None)
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            if self._tls_context:
                try:
                    request.do_handshake()
                except OSError:
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            with self._requests_lock:
                self._active_requests.pop(request, None)

    def service_actions(self):
        now = time.monotonic()
        with self._requests_lock:
            for request, deadline in self._active_requests.items():
                if deadline is not None and now >= deadline:
                    # Free the socket I/O, retaining the slot until the worker exits.
                    self._active_requests[request] = None
                    try:
                        request.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass


def build_parser():
    p = argparse.ArgumentParser(description="LAPIS Prometheus Exporter (zero-dependency stdlib)")
    p.add_argument("--host", default="127.0.0.1", help="Metrics bind IP (default: loopback)")
    p.add_argument("--port", type=int, default=9108, help="Listen port (default: 9108)")
    p.add_argument("--tls-cert", help="PEM server certificate chain for mutual TLS")
    p.add_argument("--tls-key", help="PEM server private key")
    p.add_argument("--tls-client-ca", help="PEM CA bundle that authorizes scrape clients")
    p.add_argument("--watch-dir", help="Directory to follow the newest LAPIS JSONL file (up to two levels deep)")
    p.add_argument("--watch-pattern", default=DEFAULT_WATCH_PATTERN,
                   help="Filename glob inside --watch-dir (default: %(default)s)")
    p.add_argument("--eval-dir", help="Optional directory tree of completed evaluation summaries")
    p.add_argument("--dump-json", default=None,
                   help="Write consolidated multi-step evaluation JSON to PATH and exit")
    p.add_argument("--jsonl", default=None, help="Explicit live lapis-events.jsonl path to tail")
    p.add_argument("--state-file", help="Checkpoint the live JSONL offset across exporter restarts")
    p.add_argument("--replay", default=None, help="Recorded lapis-events.jsonl to replay epoch-by-epoch")
    p.add_argument("--speed", type=float, default=1.0, help="Replay speed multiplier (default: 1.0)")
    p.add_argument("--no-loop", action="store_true", help="Do not loop when using --replay")
    p.add_argument("--ifaces", nargs="+", default=[], help="Interfaces to export (default: discover local interfaces except lo)")
    p.add_argument("--node1-ssh", default=os.environ.get("LAPIS_NODE1_SSH", ""),
                   help="Optional testbed SSH target for generator CPU and memory")
    p.add_argument("--node3-ssh", default=os.environ.get("LAPIS_NODE3_SSH", ""),
                   help="Optional testbed SSH target for server CPU and memory")
    p.add_argument("--remote-poll-s", type=float, default=2.0, help="Remote node polling interval in seconds")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.watch_pattern or pathlib.Path(args.watch_pattern).name != args.watch_pattern:
        parser.error("--watch-pattern must be a filename glob")
    if args.watch_pattern != DEFAULT_WATCH_PATTERN and (not args.watch_dir or args.jsonl or args.replay):
        parser.error("--watch-pattern requires live --watch-dir mode")
    if args.state_file and (args.replay or args.dump_json or not (args.jsonl or args.watch_dir)):
        parser.error("--state-file requires live --jsonl or --watch-dir mode")
    if args.state_file and args.jsonl and pathlib.Path(args.state_file).resolve() == pathlib.Path(args.jsonl).resolve():
        parser.error("--state-file and --jsonl must refer to different files")
    if args.dump_json:
        if not (args.eval_dir or args.watch_dir):
            parser.error("--dump-json requires --eval-dir or --watch-dir")
        dataset, rows = collect_eval_dataset(args.eval_dir or args.watch_dir, include_compare_detail=True)
        out_path = pathlib.Path(args.dump_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(dataset, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {len(rows)} evaluation runs across {len(dataset['steps'])} steps to {out_path}", flush=True)
        return 0
    tls_context = None
    tls_args = (args.tls_cert, args.tls_key, args.tls_client_ca)
    if any(tls_args):
        if not all(tls_args):
            parser.error("mutual TLS requires --tls-cert, --tls-key and --tls-client-ca")
        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        tls_context.verify_mode = ssl.CERT_REQUIRED
        try:
            tls_context.load_cert_chain(args.tls_cert, args.tls_key, password="")
            tls_context.load_verify_locations(cafile=args.tls_client_ca)
        except (OSError, ValueError) as error:
            parser.error(f"cannot initialize mutual TLS: {error}")
    watch_dir = None if (args.jsonl or args.replay) else args.watch_dir
    state = LapisMetricsState(ifaces=args.ifaces, watch_dir=watch_dir, eval_dir=args.eval_dir)
    server = ReusableThreadingHTTPServer((args.host, args.port), make_handler(state), tls_context=tls_context)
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
            kwargs={"jsonl_path": args.jsonl, "watch_dir": watch_dir,
                    "watch_pattern": args.watch_pattern, "state_file": args.state_file},
            daemon=True,
        )
    worker.start()
    remote_targets = {
        k: v for k, v in (("node1", args.node1_ssh), ("node3", args.node3_ssh)) if v
    }
    if remote_targets:
        remote_thread = threading.Thread(
            target=remote_host_worker,
            args=(state, stop_event, remote_targets),
            kwargs={"poll_s": args.remote_poll_s},
            daemon=True,
        )
        remote_thread.start()
    scheme = "https" if tls_context else "http"
    print(f"LAPIS Prometheus exporter listening on {scheme}://{args.host}:{server.server_port}/metrics", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()
        worker.join(timeout=2)
    return 0


def _terminate(_signum, _frame):
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _terminate)
    sys.exit(main())

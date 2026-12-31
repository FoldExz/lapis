# SPDX-License-Identifier: BSD-2-Clause
"""Evaluation summary discovery, normalization, and dataset collection for LAPIS exporter."""

from fnmatch import fnmatchcase
import json
import math
import os
import pathlib
import re
import stat
import sys
import time

_MAX_EVAL_JSON_BYTES = 16 * 1024 * 1024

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

SUMMARY_FILENAMES = ("comparison_summary.json", "sweep_summary.json", "breaking_summary.json", "multi5_summary.json")


def _facade_attr(name, default):
    """Resolve optional monkeypatches applied to the lapis_exporter facade module."""
    for mod_name in ("lapis_exporter", "deploy.monitoring.lapis_exporter", "__main__"):
        mod = sys.modules.get(mod_name)
        if mod is not None and name in vars(mod):
            val = vars(mod)[name]
            if val is not default:
                return val
    return default


def _finite_json_number(tok):
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON number: {tok}")
    return val


def _read_regular_file_bounded(path, max_bytes=_MAX_EVAL_JSON_BYTES):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _bounded_glob(root, pattern, depth, on_error=None):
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
            except OSError as exc:
                if on_error is not None:
                    on_error(directory, exc)
                continue
        directories = children


def _find_summary_files(root):
    return sorted(
        p for name in SUMMARY_FILENAMES
        for p in _bounded_glob(root, name, 3) if p.is_file()
    )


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
        rx_pps = _finite_json_number(r.get("n2_rx_pps_avg") or 0.0)
        fwd_pps = _finite_json_number(r.get("n2_fwd_pps_avg") or 0.0)
        fwd_ratio = max(0.0, min(1.0, fwd_pps / rx_pps)) if rx_pps > 0 else None
        mit_ratio = max(0.0, min(1.0, 1.0 - fwd_ratio)) if fwd_ratio is not None else None
        bi = r.get("benign") or {}
        min_sr = (_finite_json_number(bi["min_sr_pct"]) / 100.0) if bi.get("min_sr_pct") is not None else None
        max_p95_ms = _finite_json_number(bi["max_p95_ms"]) if bi.get("max_p95_ms") is not None else None
        mean_dp95_ms = None
        max_dp95_ms = None
        n1_cpu = None
        n2_cpu = _finite_json_number(r["n2_cpu_avg"]) if r.get("n2_cpu_avg") is not None else None
        n2_cpu_peak = _finite_json_number(r["n2_cpu_peak"]) if r.get("n2_cpu_peak") is not None else None
        n3_cpu = _finite_json_number(r["n3_cpu_pct"]) if r.get("n3_cpu_pct") is not None else None
        ep = r.get("engine_proc") or {}
        rss_val = r.get("eng_rss_mb")
        if rss_val is None:
            rss_val = ep.get("hwm_mb") if ep.get("hwm_mb") is not None else ep.get("rss_mb")
        rss_mb = _finite_json_number(rss_val) if rss_val is not None else None
        lp = r.get("lapis") or {}
        cb_ns_p95 = _finite_json_number(lp["cb_ns_p95"]) if lp.get("cb_ns_p95") is not None else None
        ttm_ms = None
        tx_raw = r.get("tx_achieved_pps") if r.get("tx_achieved_pps") is not None else r.get("raw_tx_pps")
        tx_pps = _finite_json_number(tx_raw) if tx_raw is not None else None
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
        mit_ratio = _finite_json_number(mit_val) if mit_val is not None else None
        fwd_ratio = _finite_json_number(r["forwarded_ratio"]) if r.get("forwarded_ratio") is not None else None
        bi = r.get("benign_impact") or {}
        min_sr = _finite_json_number(bi["min_target_success_rate"]) if bi.get("min_target_success_rate") is not None else None
        mean_dp95_ms = _finite_json_number(bi["mean_p95_delta_ms"]) if bi.get("mean_p95_delta_ms") is not None else None
        protos = (bi.get("protocols") or {}).values()
        dp95_list = [_finite_json_number(p["p95_delta_ms"]) for p in protos if p.get("p95_delta_ms") is not None]
        tp95_list = [_finite_json_number(p["target_p95_ms"]) for p in protos if p.get("target_p95_ms") is not None]
        if dp95_list:
            max_dp95_ms = max(dp95_list)
        elif bi.get("max_delta_p95_ms") is not None:
            max_dp95_ms = _finite_json_number(bi["max_delta_p95_ms"])
        else:
            max_dp95_ms = None
        max_p95_ms = max(tp95_list) if tp95_list else None
        n1_host = r.get("node1_host_target") or {}
        n3_host = r.get("node3_host_target") or {}
        n1_cpu = _finite_json_number(n1_host["cpu_util_pct"]) if n1_host.get("cpu_util_pct") is not None else None
        n2_cpu = _finite_json_number(r["target_cpu_util_pct"]) if r.get("target_cpu_util_pct") is not None else None
        n2_cpu_peak = None
        n3_cpu = _finite_json_number(n3_host["cpu_util_pct"]) if n3_host.get("cpu_util_pct") is not None else None
        ep = r.get("engine_proc") or {}
        rss_val = ep.get("hwm_mb") if ep.get("hwm_mb") is not None else ep.get("rss_mb")
        rss_mb = _finite_json_number(rss_val) if rss_val is not None else None
        le = r.get("lapis_events") or {}
        cb_ns_p95 = _finite_json_number(le["cb_ns_p95"]) if le.get("cb_ns_p95") is not None else None
        ttm_ms = _finite_json_number(le["ttm_ms"]) if le.get("ttm_ms") is not None else None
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
    raw_cmp = _read_regular_file_bounded(cmp_path)
    if raw_cmp is not None:
        try:
            compare_detail = json.loads(raw_cmp.decode("utf-8"), parse_float=_finite_json_number, parse_constant=_finite_json_number)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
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


def collect_eval_dataset(eval_dir, include_compare_detail=False):
    """Load and normalize all step summaries under eval_dir."""
    root = pathlib.Path(eval_dir)
    steps = {}
    all_rows = []
    seen = set()
    if not root.is_dir():
        return {"eval_root": str(root), "total_runs": 0, "steps": {}}, []
    for path in _find_summary_files(root):
        raw_summary = _read_regular_file_bounded(path)
        if raw_summary is None:
            continue
        try:
            data = json.loads(raw_summary.decode("utf-8"), parse_float=_finite_json_number, parse_constant=_finite_json_number)
        except (OSError, ValueError, UnicodeDecodeError, RecursionError):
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
            if not isinstance(r, dict):
                continue
            try:
                norm = _normalize_eval_run(suite, r)
            except (TypeError, ValueError):
                continue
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

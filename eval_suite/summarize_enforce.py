#!/usr/bin/env python3
"""Aggregate LAPIS enforce/baseline/sweep evidence runs: TTM, mitigation, RFC 9411 benign impact, and CPU%."""
import argparse
import json
import math
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "testbed" / "node2"))
sys.path.insert(0, str(ROOT / "testbed" / "common"))
import lapis_campaign  # noqa: E402


def _read_json(path):
    p = Path(path)
    return json.loads(p.read_text()) if p.is_file() else None


def _percentile(values, pct):
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(float(s[int(k)]), 3)
    return round(float(s[f] * (c - k) + s[c] * (k - f)), 3)


def analyze_lapis_events(jsonl_path, client_json=None, offset_ns=0):
    """Extract cb_ns percentiles and first M_ATTACK / EV_BLOCK timestamps from lapis-events.jsonl."""
    p = Path(jsonl_path)
    if not p.is_file():
        return None
    parsed = lapis_campaign.parse_lapis_jsonl(p)
    cb_ns = [w["cb_ns"] for w in parsed.get("windows", []) if isinstance(w.get("cb_ns"), (int, float))]
    attack_ts = []
    block_ts = []
    traffic_ts = []
    for line in p.read_text().splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev = obj.get("ev")
        ts = obj.get("end_ns") if isinstance(obj.get("end_ns"), int) else obj.get("ts")
        if not isinstance(ts, int):
            continue
        if ev in ("win", "window"):
            if isinstance(obj.get("off_unver"), int) and obj["off_unver"] >= 50:
                s_ns = obj.get("start_ns")
                traffic_ts.append(s_ns if isinstance(s_ns, int) and s_ns > 0 else ts)
            elif isinstance(obj.get("off_pkts"), int) and obj["off_pkts"] >= 100:
                s_ns = obj.get("start_ns")
                traffic_ts.append(s_ns if isinstance(s_ns, int) and s_ns > 0 else ts)
            if obj.get("mode", 0) >= 2:  # M_ATTACK (2) or M_RECOVER (3)
                attack_ts.append(ts)
        elif ev == "mode" and obj.get("mode", 0) >= 2:
            attack_ts.append(ts)
        elif ev == "block":
            block_ts.append(ts)

    combined = block_ts + attack_ts
    first_mit_ns = min(combined) if combined else None
    ttm_ms = None
    client = _read_json(client_json) if client_json else None
    if first_mit_ns is not None:
        if traffic_ts and min(traffic_ts) <= first_mit_ns:
            # Both timestamps are from Node 2's bpf_ktime_get_ns() monotonic clock (zero cross-host drift)
            ttm_ms = round((first_mit_ns - min(traffic_ts)) / 1e6, 3)
        elif client:
            t0 = client.get("tx_t0_ns") or client.get("t0_ns") or client.get("start_ns")
            if isinstance(t0, int) and first_mit_ns >= t0 + int(offset_ns):
                ttm_ms = round((first_mit_ns - (t0 + int(offset_ns))) / 1e6, 3)

    return {
        "evidence_valid": parsed.get("evidence_valid"),
        "enforce": parsed.get("enforce"),
        "native_xdp": parsed.get("native_xdp"),
        "windows": len(parsed.get("windows", [])),
        "cb_ns_mean": round(statistics.mean(cb_ns), 1) if cb_ns else None,
        "cb_ns_p95": _percentile(cb_ns, 95),
        "cb_ns_max": max(cb_ns) if cb_ns else None,
        "first_attack_epoch_ts_ns": min(attack_ts) if attack_ts else None,
        "first_block_ts_ns": min(block_ts) if block_ts else None,
        "ttm_ms": ttm_ms,
        "verdict_totals": parsed.get("verdict_totals"),
    }


def summarize_benign_impact(cal_benign_path, tgt_benign_path):
    """Compare RFC 9411 7-protocol benign success rate and p95 latency between calibrate and target passes."""
    cal = _read_json(cal_benign_path)
    tgt = _read_json(tgt_benign_path)
    if not cal and not tgt:
        return None
    out = {"protocols": {}}
    protos = set()
    if cal and isinstance(cal.get("protocols"), dict):
        protos.update(cal["protocols"].keys())
    if tgt and isinstance(tgt.get("protocols"), dict):
        protos.update(tgt["protocols"].keys())
    def _success_rate(d):
        # node1_gen.py benign reports outcomes{success,timeout,...}/requested, not a ready-made rate.
        if isinstance(d.get("success_rate"), (int, float)):
            return d["success_rate"]
        req = d.get("requested")
        outc = d.get("outcomes")
        if isinstance(req, int) and req > 0 and isinstance(outc, dict):
            return outc.get("success", 0) / req
        return None

    deltas_p95 = []
    tgt_srs = []
    for proto in sorted(protos):
        c_dur = ((cal or {}).get("protocols") or {}).get(proto, {}).get("during") or {}
        t_dur = ((tgt or {}).get("protocols") or {}).get(proto, {}).get("during") or {}
        c_sr = _success_rate(c_dur)
        t_sr = _success_rate(t_dur)
        c_p95 = c_dur.get("p95_success_ms")
        t_p95 = t_dur.get("p95_success_ms")
        if isinstance(t_sr, (int, float)):
            tgt_srs.append(t_sr)
        p95_delta = (round(t_p95 - c_p95, 3) if isinstance(c_p95, (int, float)) and isinstance(t_p95, (int, float))
                     else None)
        # SSH p95 comes from only 8 handshakes (hundreds of ms of run-to-run jitter): keep it per-protocol but
        # do not let it dominate the aggregate latency delta.
        if p95_delta is not None and proto != "ssh":
            deltas_p95.append(p95_delta)
        out["protocols"][proto] = {
            "cal_success_rate": c_sr,
            "target_success_rate": t_sr,
            "cal_p95_ms": c_p95,
            "target_p95_ms": t_p95,
            "p95_delta_ms": p95_delta,
        }
    out["min_target_success_rate"] = min(tgt_srs) if tgt_srs else None
    out["mean_p95_delta_ms"] = round(statistics.mean(deltas_p95), 3) if deltas_p95 else None
    return out


def summarize_run_dir(run_dir):
    """Extract unified metrics dictionary from one run directory."""
    d = Path(run_dir)
    res = _read_json(d / "result.json") or {}
    cmp_rep = _read_json(d / "compare.json") or {}
    target_phase = res.get("target_phase") or ("baseline" if (d / "baseline").exists() else "lapis")
    offset_ns = (res.get("clock") or {}).get("offset_ns") or 0

    cal_pass = (res.get("passes") or {}).get("calibrate") or {}
    tgt_pass = (res.get("passes") or {}).get(target_phase) or (res.get("passes") or {}).get("lapis") or {}
    cal_imp = cal_pass.get("impact") or {}
    tgt_imp = tgt_pass.get("impact") or {}

    lapis_info = analyze_lapis_events(
        d / "lapis-events.jsonl",
        client_json=d / f"{target_phase}-client.json",
        offset_ns=offset_ns,
    )
    # Pure-benign arms (control/flash) have no concurrent stimulus: their probe report is the pass client report.
    def _benign_path(phase, with_stimulus_name):
        p = d / f"{phase}-benign.json"
        if p.is_file():
            return p
        alt = d / f"{phase}-client.json"
        rep = _read_json(alt)
        return alt if rep and isinstance(rep.get("protocols"), dict) else p

    benign_info = summarize_benign_impact(
        _benign_path("calibrate", False),
        _benign_path(target_phase, False),
    )

    ids_alerts = analyze_ids_alerts(d / "baseline-cfg")

    return {
        "run_dir": str(d),
        "run_id": res.get("run_id") or d.name,
        "engine": res.get("engine") or target_phase,
        "arm": res.get("arm"),
        "profile": res.get("profile"),
        "enforce": res.get("enforce"),
        "status": res.get("status"),
        "offered": cmp_rep.get("offered"),
        "post_xdp_ingress": cmp_rep.get("post_xdp_ingress"),
        "forwarded": cmp_rep.get("forwarded"),
        "xdp_removed_ratio": cmp_rep.get("xdp_removed_ratio"),
        "forwarded_ratio": cmp_rep.get("forwarded_ratio"),
        "cal_cpu_util_pct": cal_imp.get("node2_cpu_util_pct"),
        "target_cpu_util_pct": tgt_imp.get("node2_cpu_util_pct"),
        "target_softirq_pct": tgt_imp.get("node2_softirq_pct"),
        "cal_steal_pct": cal_imp.get("node2_steal_pct"),
        "target_steal_pct": tgt_imp.get("node2_steal_pct"),
        "cal_mem_used_mb": cal_imp.get("node2_mem_used_mb_after"),
        "target_mem_used_mb": tgt_imp.get("node2_mem_used_mb_after"),
        "target_mem_used_pct": tgt_imp.get("node2_mem_used_pct_after"),
        "target_load1": tgt_imp.get("node2_load1_after"),
        "engine_proc": tgt_imp.get("engine_proc"),
        "node1_host_cal": cal_imp.get("node1_host"),
        "node1_host_target": tgt_imp.get("node1_host"),
        "node3_host_cal": cal_imp.get("node3_host"),
        "node3_host_target": tgt_imp.get("node3_host"),
        "node3_udp_drops_cal": (cal_imp.get("node3_udp_drops_delta") or {}).get("total_drops"),
        "node3_udp_drops_target": (tgt_imp.get("node3_udp_drops_delta") or {}).get("total_drops"),
        "lapis_events": lapis_info,
        "benign_impact": benign_info,
        "ids_alerts": ids_alerts,
    }


def analyze_ids_alerts(cfg_dir):
    """Parse Suricata fast.log or Snort alert_fast.txt / alert if present in `cfg_dir`."""
    import subprocess
    d = Path(cfg_dir)
    for fname in ("fast.log", "alert_fast.txt", "alert"):
        p = d / fname
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_size == 0:
            return {"alert_log": fname, "alert_count": 0, "drop_alert_count": 0, "would_drop_alert_count": 0}
        try:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                return _count_ids_lines(fname, fh)
        except PermissionError:
            res = subprocess.run(["sudo", "-n", "cat", str(p)], capture_output=True, text=True, errors="replace", timeout=15)
            if res.returncode == 0:
                return _count_ids_lines(fname, (res.stdout or "").splitlines())
            return {"alert_log": fname, "alert_count": None, "drop_alert_count": None,
                    "would_drop_alert_count": None, "permission_denied": True}
    return {}


# Enforced actions only. Suricata fast.log writes "[Drop]" when the packet was dropped inline and "[wDrop]"
# ("would drop") when the engine is not in IPS mode; Snort 3 alert_fast writes the IPS action ("[drop]",
# "[block]") or a "would_"/"cant_" variant when it could not enforce it. Would-drops are detect-only and
# must not be reported as mitigation.
_IDS_DROP_TAGS = ("[drop]", "[block]", "[reject]")
_IDS_WOULD_TAGS = ("[wdrop]", "[would_drop]", "[would_block]", "[would_reject]", "[cant_drop]", "[cant_block]")


def _count_ids_lines(fname, lines):
    alerts = drops = would = 0
    for line in lines:
        s = line.strip()
        if not s:
            continue
        alerts += 1
        sl = s.lower()
        if any(t in sl for t in _IDS_WOULD_TAGS):
            would += 1
        elif any(t in sl for t in _IDS_DROP_TAGS):
            drops += 1
    return {"alert_log": fname, "alert_count": alerts, "drop_alert_count": drops, "would_drop_alert_count": would}


def summarize_runs_tree(runs_dir):
    """Discover and summarize every run directory containing result.json under `runs_dir`."""
    root = Path(runs_dir)
    rows = []
    for rfile in sorted(root.glob("*/result.json")):
        rows.append(summarize_run_dir(rfile.parent))
    return {"runs_dir": str(root), "count": len(rows), "runs": rows}


def render_markdown_table(summary):
    """Render concise Markdown comparison table for paper/proposal reporting."""
    lines = [
        "| Run ID | Engine | Profile | Status | Mitigation (1-fwd/off) | TTM (ms) | Benign Min SR | Benign dP95 (ms) | N2 CPU% (Cal -> Tgt) | Steal% | Eng RSS (MB) | N2 Mem% | N1 CPU/Mem% | N3 CPU/Mem% | cb_ns P95 | IDS Alerts |",
        "|---|---|---|---|---:|---:|---:|---:|---|---:|---:|---:|---|---|---:|---:|",
    ]
    for r in summary.get("runs", []):
        # ARP is never routed (L2), so "forwarded" is always 0 even without protection: for ARP the meaningful
        # mitigation is the share removed before the stack (post-XDP ingress vs offered).
        if r.get("profile") == "arp" and isinstance(r.get("xdp_removed_ratio"), (int, float)):
            mit = f"{r['xdp_removed_ratio'] * 100:.2f}%*"
        else:
            fwd_r = r.get("forwarded_ratio")
            mit = f"{(1.0 - fwd_r) * 100:.2f}%" if isinstance(fwd_r, (int, float)) else "-"
        ttm = (r.get("lapis_events") or {}).get("ttm_ms")
        ttm_s = f"{ttm:.1f}" if isinstance(ttm, (int, float)) else "-"
        b = r.get("benign_impact") or {}
        bsr = f"{b['min_target_success_rate'] * 100:.1f}%" if isinstance(b.get("min_target_success_rate"), (int, float)) else "-"
        bd = f"{b['mean_p95_delta_ms']:+.2f}" if isinstance(b.get("mean_p95_delta_ms"), (int, float)) else "-"
        cc, tc = r.get("cal_cpu_util_pct"), r.get("target_cpu_util_pct")
        cpu_s = f"{cc if cc is not None else '-'} -> {tc if tc is not None else '-'}"
        st = r.get("target_steal_pct")
        st_s = f"{st:.2f}%" if isinstance(st, (int, float)) else "-"
        ep = r.get("engine_proc") or {}
        hwm = ep.get("hwm_mb")
        rss_s = f"{hwm:.1f}" if isinstance(hwm, (int, float)) else "-"
        m2 = r.get("target_mem_used_pct")
        m2_s = f"{m2:.1f}%" if isinstance(m2, (int, float)) else "-"
        n1 = r.get("node1_host_target") or {}
        n1_s = (f"{n1['cpu_util_pct']:.1f}% / {n1['mem_used_pct_after']:.1f}%"
                if isinstance(n1.get("cpu_util_pct"), (int, float)) and isinstance(n1.get("mem_used_pct_after"), (int, float))
                else "-")
        n3 = r.get("node3_host_target") or {}
        n3_s = (f"{n3['cpu_util_pct']:.1f}% / {n3['mem_used_pct_after']:.1f}%"
                if isinstance(n3.get("cpu_util_pct"), (int, float)) and isinstance(n3.get("mem_used_pct_after"), (int, float))
                else "-")
        cbp95 = (r.get("lapis_events") or {}).get("cb_ns_p95")
        cb_s = f"{cbp95:.0f}" if isinstance(cbp95, (int, float)) else "-"
        alerts = (r.get("ids_alerts") or {}).get("alert_count")
        al_s = str(alerts) if isinstance(alerts, int) else "-"
        lines.append(
            f"| {r['run_id']} | {r['engine']} | {r['profile']} | {r['status']} | {mit} | {ttm_s} | {bsr} | {bd} | {cpu_s} | {st_s} | {rss_s} | {m2_s} | {n1_s} | {n3_s} | {cb_s} | {al_s} |"
        )
    return "\n".join(lines) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runs-dir", type=Path, required=True)
    p.add_argument("--out-json", type=Path, default=None)
    p.add_argument("--out-md", type=Path, default=None)
    args = p.parse_args(argv)
    summary = summarize_runs_tree(args.runs_dir)
    md = render_markdown_table(summary)
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(summary, indent=2) + "\n")
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())


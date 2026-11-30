#!/usr/bin/env python3
"""Multi-engine benchmark runner for the 5-vector adaptive randomized generator (`multi_attack_gen.py`).

Reuses `eval_suite.breaking_point` telemetry helpers and `eval_suite.baselines` lifecycle managers
to evaluate all 12 engines (`none`, `observe`, `lapis-*`, `nftables`, `suricata`, `snort3`) under
simultaneous randomized ARP/ICMP/TCP/UDP/DNS floods + concurrent 7-protocol benign probes.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shlex
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
from labutil import read_host_metrics, read_proc_tree_stats, save  # noqa: E402
from eval_suite import baselines, breaking_point as bp  # noqa: E402

DEFAULT_ENGINES = (
    "none",
    "xdp-filter", "ebpf-firewall", "xdpfw",
    "lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp",
    "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp",
    "nftables", "suricata", "snort3",
)
GENERIC_ENGINES = (
    "lapis-generic-r", "lapis-generic-dt", "lapis-generic-rf", "lapis-generic-mlp",
    "lapis-generic-prop-dt", "lapis-generic-prop-rf", "lapis-generic-prop-mlp",
)
ALL_ENGINES = ("observe", *GENERIC_ENGINES, *DEFAULT_ENGINES)
CLS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")


@contextmanager
def _activate_engine(engine, run_dir, outside_if, inside_if, runner, lapis_obj, lapis_run, seconds):
    """Start the selected defense engine (or observe/none) cleanly and tear it down on exit."""
    if engine == "none":
        yield None, None
        return
    if engine == "observe" or engine.startswith("lapis-"):
        is_obs = (engine == "observe" or engine == "lapis-observe")
        is_generic = "generic-" in engine
        model = "r" if is_obs else engine.replace("lapis-generic-", "").replace("lapis-", "")
        log_path = Path(run_dir) / "lapis-events.jsonl"
        log_path.unlink(missing_ok=True)
        import tempfile
        ctl_dir = Path(tempfile.mkdtemp(prefix="lapis-ctl-"))
        ctl_sock = ctl_dir / "ctl.sock"
        cmd = [
            "/usr/bin/timeout", "-s", "INT", str(int(seconds + 12)),
            "sudo", "-n", lapis_run, lapis_obj, outside_if, inside_if, str(log_path),
            "--model", model, "--seconds", str(int(seconds + 5)),
            "--control-socket", str(ctl_sock),
        ]
        if not is_obs:
            cmd.append("--enforce")
        if is_generic:
            cmd.append("--generic")
        stderr_path = Path(run_dir) / "lapis-stderr.txt"
        proc = runner.popen(cmd, stderr_path=stderr_path)
        pstats = None
        try:
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err = stderr_path.read_text(errors="replace") if stderr_path.exists() else ""
                    raise RuntimeError(f"lapis_run exited early ({proc.returncode}): {err}")
                if log_path.exists() and log_path.stat().st_size > 0:
                    break
                time.sleep(0.2)
            time.sleep(0.5)
            yield proc, log_path
            pstats = read_proc_tree_stats(proc.pid)
        finally:
            if pstats:
                save(Path(run_dir) / "engine-proc.json", pstats)
            if proc.poll() is None:
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    bp._stop_proc(runner, proc)
            if log_path.exists():
                runner.run(["sudo", "-n", "chmod", "a+r", str(log_path)], timeout=5)
            for p in ctl_dir.glob("*"):
                p.unlink(missing_ok=True)
            ctl_dir.rmdir()
        return

    with baselines.activate_baseline(
        engine, Path(run_dir) / "baseline-cfg", outside_if, inside_if, runner,
        protected_ip=env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"), ips_mode="nfq",
        duration_s=seconds + 8,
    ):
        yield None, None


def _parse_lapis_5class(log_path):
    """Parse LAPIS JSONL log including per-class detection modes and drops across all 5 classes."""
    base = bp._parse_lapis_jsonl(log_path)
    per_cls = {c: {"max_mode": 0, "attack_windows": 0, "suspect_windows": 0, "off_pkts": 0, "would_drop": 0}
               for c in CLS_NAMES}
    blocks = 0
    if log_path and Path(log_path).exists():
        for line in Path(log_path).read_text().splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev = rec.get("ev")
            if ev == "window" and rec.get("valid") == 1:
                cid = rec.get("cls")
                if isinstance(cid, int) and 0 <= cid < len(CLS_NAMES):
                    cinfo = per_cls[CLS_NAMES[cid]]
                    mode = int(rec.get("mode") or 0)
                    cinfo["max_mode"] = max(cinfo["max_mode"], mode)
                    if mode == 2:
                        cinfo["attack_windows"] += 1
                    elif mode == 1:
                        cinfo["suspect_windows"] += 1
                    cinfo["off_pkts"] += int(rec.get("off_pkts") or 0)
                    cinfo["would_drop"] += int(rec.get("would_drop") or 0)
            elif ev == "block":
                blocks += 1
    base["per_class"] = per_cls
    base["block_events"] = blocks
    return base


def _sync_node1_generator(cfg, runner):
    local_gen = ROOT / "testbed" / "node1" / "multi_attack_gen.py"
    remote_gen = f"{cfg['remote_dir']}/multi_attack_gen.py"
    res = runner.put(cfg["node1"], local_gen, remote_gen)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to sync multi_attack_gen.py to Node 1: {res.stderr}")


def _summarize_node3_delta(before, after):
    """Compute packets/requests reaching Node 3 services between before/after snapshots."""
    if not before or not after:
        return None
    svc_before = before.get("services") or {}
    svc_after = after.get("services") or {}
    svc_deltas = {}
    total_rx = 0
    for svc_name in sorted(set(svc_before) | set(svc_after)):
        b_peers = svc_before.get(svc_name) or {}
        a_peers = svc_after.get(svc_name) or {}
        agg = {}
        for metric in ("received", "replied", "served", "connections", "rejected", "aborted", "send_errors"):
            b_sum = sum(int(p.get(metric) or 0) for p in b_peers.values() if isinstance(p, dict))
            a_sum = sum(int(p.get(metric) or 0) for p in a_peers.values() if isinstance(p, dict))
            delta = max(0, a_sum - b_sum)
            if delta:
                agg[metric] = delta
        if agg:
            svc_deltas[svc_name] = agg
            total_rx += agg.get("received", 0) + agg.get("connections", 0)

    udp_b = before.get("kernel_udp_drops") or {}
    udp_a = after.get("kernel_udp_drops") or {}
    udp_drops = {
        port: max(0, int(udp_a[port]) - int(udp_b.get(port) or 0))
        for port in udp_a
        if udp_a[port] is not None and udp_b.get(port) is not None
    }
    tcp_b = before.get("kernel_tcp_stats") or {}
    tcp_a = after.get("kernel_tcp_stats") or {}
    tcp_delta = {
        k: max(0, int(tcp_a[k]) - int(tcp_b.get(k) or 0))
        for k in ("PassiveOpens", "AttemptFails", "ListenDrops", "SyncookiesSent")
        if k in tcp_a and k in tcp_b
    }
    return {
        "service_events_total": total_rx,
        "services": svc_deltas,
        "kernel_udp_drops": udp_drops,
        "kernel_tcp_stats": tcp_delta,
    }


def _run_id(tag, engine, rep_idx=None, repeats=1):
    base = f"multi5-{tag}-{engine}"
    return f"{base}-r{rep_idx}" if repeats > 1 and rep_idx is not None else base


def run_one(cfg, engine, target_pps, seconds, runs_dir, *,
            morph_min_s=5.0, morph_max_s=10.0, ip_rot_min_s=0.3, ip_rot_max_s=1.8,
            with_benign=True, no_dns=False, seed=None, rep_idx=1, repeats=1):
    runner = lc.Runner()
    tag = "max" if target_pps <= 0 else f"pps{target_pps}"
    run_id = _run_id(tag, engine, rep_idx=rep_idx, repeats=repeats)
    run_dir = Path(runs_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    outside_if = cfg["outside"]
    inside_if = cfg["inside"]
    node1_ssh = cfg["node1"]
    node3_ssh = cfg["node3"]
    remote_dir = cfg["remote_dir"]

    lc.recover_between_passes(cfg, runner, cooldown_s=1.0)
    runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, "sudo -n ip neigh flush all || true"], timeout=8)
    time.sleep(1.5)

    n3_before = bp._node3_snapshot(runner, node3_ssh, cfg["node3_state"])

    remote_job = f"/tmp/multi5-benign-{run_id}.json"
    remote_ben_out = f"/tmp/multi5-benign-out-{run_id}.json"
    remote_atk_out = f"/tmp/multi5-atk-out-{run_id}.json"
    if with_benign:
        ben_seconds = max(1, int(seconds))
        benign_job = {
            "id": run_id, "arm": "control", "profile": "control",
            "phase_seconds": ben_seconds, "benign_pattern": "burst", "benign_scale": 1, "benign_sources": 8,
            **({"seed": int(seed)} if seed is not None else {}),
        }
        local_job = run_dir / "benign-job.json"
        save(local_job, benign_job)
        runner.put(node1_ssh, local_job, remote_job)

    timeseries = []
    with _activate_engine(engine, run_dir, outside_if, inside_if, runner, cfg["lapis_obj"], cfg["lapis_run"], seconds) as (_, lapis_log):
        p_ben = None
        if with_benign:
            ben_remote = shlex.join([
                "sudo", "-n", "python3", f"{remote_dir}/node1_gen.py", "benign",
                "--job", remote_job, "--out", remote_ben_out, "--isolated-confirmed",
            ])
            p_ben = subprocess.Popen(
                ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, ben_remote],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            # Allow probes.launch() preflight READY checks to complete before saturating Node 1 TX
            time.sleep(2.5)
        atk_argv = [
            "sudo", "-n", "python3", f"{remote_dir}/multi_attack_gen.py",
            "--iface", cfg["node1_iface"], "--dst-mac", cfg["dst_mac"],
            "--seconds", str(float(seconds)), "--pps", str(int(target_pps)),
            "--morph-min-s", str(float(morph_min_s)), "--morph-max-s", str(float(morph_max_s)),
            "--ip-rot-min-s", str(float(ip_rot_min_s)), "--ip-rot-max-s", str(float(ip_rot_max_s)),
        ]
        if no_dns:
            atk_argv.append("--no-dns")
        if seed is not None:
            atk_argv += ["--seed", str(int(seed))]
        atk_argv += ["--isolated-confirmed", "--out", remote_atk_out]
        p_atk = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, shlex.join(atk_argv)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

        prev_h = read_host_metrics()
        prev_out = bp._read_iface_stats(outside_if)
        prev_in = bp._read_iface_stats(inside_if)
        prev_sn = bp._read_softnet()
        t0 = time.monotonic()
        prev_mono = t0
        t_stop = t0 + seconds + 2.0
        sec_idx = 0
        try:
            while time.monotonic() < t_stop:
                if p_atk.poll() is not None and (p_ben is None or p_ben.poll() is not None):
                    break
                time.sleep(1.0)
                cur_mono = time.monotonic()
                dt = max(1e-3, cur_mono - prev_mono)
                sec_idx += 1
                cur_h = read_host_metrics()
                cur_out = bp._read_iface_stats(outside_if)
                cur_in = bp._read_iface_stats(inside_if)
                cur_sn = bp._read_softnet()
                cd = bp._cpu_delta_pct(prev_h["cpu"], cur_h["cpu"])
                timeseries.append({
                    "t_s": sec_idx,
                    "n2_cpu_pct": cd["cpu_pct"],
                    "n2_softirq_pct": cd["softirq_pct"],
                    "n2_steal_pct": cd["steal_pct"],
                    "n2_mem_pct": bp._mem_used_pct(cur_h["mem"]),
                    "outside_rx_pps": round((cur_out["rx_packets"] - prev_out["rx_packets"]) / dt, 1),
                    "outside_rx_drop_s": cur_out["rx_dropped"] - prev_out["rx_dropped"],
                    "inside_tx_pps": round((cur_in["tx_packets"] - prev_in["tx_packets"]) / dt, 1),
                    "softnet_drop_s": cur_sn["dropped"] - prev_sn["dropped"],
                    "softnet_squeeze_s": cur_sn["time_squeeze"] - prev_sn["time_squeeze"],
                })
                prev_h, prev_out, prev_in, prev_sn, prev_mono = cur_h, cur_out, cur_in, cur_sn, cur_mono

            atk_out, atk_err = p_atk.communicate(timeout=30)
            (run_dir / "atk-stdout.log").write_text(atk_out or "")
            if atk_err:
                (run_dir / "atk-stderr.log").write_text(atk_err)
            if p_ben is not None:
                ben_out, ben_err = p_ben.communicate(timeout=60)
                (run_dir / "ben-stdout.log").write_text(ben_out or "")
                if ben_err:
                    (run_dir / "ben-stderr.log").write_text(ben_err)
                if p_ben.returncode not in (0, 1):
                    print(f"[WARN] benign rc={p_ben.returncode}: {(ben_err or '')[-200:]}", file=sys.stderr)
        finally:
            for p in (p_atk, p_ben):
                if p is not None and p.poll() is None:
                    p.terminate()
            if (p_atk.poll() is None) or (p_ben is not None and p_ben.poll() is None):
                runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                            "sudo -n pkill -TERM -f multi_attack_gen.py || true; sudo -n pkill -TERM -f node1_gen.py || true"], timeout=8)

    n3_after = bp._node3_snapshot(runner, node3_ssh, cfg["node3_state"])
    with (run_dir / "timeseries.jsonl").open("w") as f:
        for row in timeseries:
            f.write(json.dumps(row) + "\n")

    local_atk = run_dir / "attack.json"
    runner.get(node1_ssh, remote_atk_out, local_atk)
    atk_data = json.loads(local_atk.read_text()) if local_atk.exists() else {}

    benign_summary = {"min_sr_pct": None, "max_p95_ms": None, "max_p99_ms": None, "per_proto": {}}
    if with_benign:
        local_ben = run_dir / "benign.json"
        b_get = runner.get(node1_ssh, remote_ben_out, local_ben)
        if b_get.returncode == 0 and local_ben.exists():
            benign_summary = bp._summarize_benign(local_ben)
        else:
            print(f"[WARN] failed to fetch {remote_ben_out}: rc={b_get.returncode} {b_get.stderr}", file=sys.stderr)

    is_lapis = (engine == "observe" or engine.startswith("lapis-"))
    lapis_stats = _parse_lapis_5class(lapis_log) if is_lapis else None
    eng_proc = {}
    for pfile in (run_dir / "engine-proc.json", run_dir / "baseline-cfg" / "engine-proc.json"):
        if pfile.exists():
            eng_proc = json.loads(pfile.read_text())
            break

    core = timeseries[1:-1] if len(timeseries) > 4 else timeseries
    n2_cpu_avg = round(sum(r["n2_cpu_pct"] for r in core) / max(1, len(core)), 2)
    n2_cpu_peak = max((r["n2_cpu_pct"] for r in core), default=0.0)
    rx_pps_avg = round(sum(r["outside_rx_pps"] for r in core) / max(1, len(core)), 1)
    fwd_pps_avg = round(sum(r["inside_tx_pps"] for r in core) / max(1, len(core)), 1)
    n3_cpu_pct = None
    if n3_before and n3_after and "cpu" in n3_before and "cpu" in n3_after:
        n3_cpu_pct = bp._cpu_delta_pct(n3_before["cpu"], n3_after["cpu"])["cpu_pct"]

    summary = {
        "run_id": run_id,
        "engine": engine,
        "repeat": rep_idx,
        "target_pps": target_pps,
        "seconds": seconds,
        "seed": atk_data.get("seed", seed),
        "raw_tx_packets": atk_data.get("raw_tx_packets"),
        "raw_tx_pps": atk_data.get("raw_achieved_pps"),
        "dns_queries_tx": (atk_data.get("dns") or {}).get("dns_queries_tx"),
        "morph_epochs": atk_data.get("morph_epochs"),
        "ip_rotations": atk_data.get("ip_rotations"),
        "n2_rx_pps_avg": rx_pps_avg,
        "n2_fwd_pps_avg": fwd_pps_avg,
        "n2_rx_drop_tot": sum(r["outside_rx_drop_s"] for r in timeseries),
        "n2_softnet_drop_tot": sum(r["softnet_drop_s"] for r in timeseries),
        "n2_cpu_avg": n2_cpu_avg,
        "n2_cpu_peak": n2_cpu_peak,
        "n3_cpu_pct": n3_cpu_pct,
        "n3_service": _summarize_node3_delta(n3_before, n3_after),
        "eng_rss_mb": round(eng_proc.get("hwm_kb", 0) / 1024.0, 1) if eng_proc else None,
        "benign": benign_summary,
        "lapis": lapis_stats,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    save(run_dir / "summary.json", summary)
    return summary


def _mean_sd(values):
    vals = [float(v) for v in values if v is not None]
    if not vals:
        return None
    sd = statistics.stdev(vals) if len(vals) >= 2 else 0.0
    return {"n": len(vals), "mean": round(statistics.mean(vals), 2), "sd": round(sd, 2),
            "min": round(min(vals), 2), "max": round(max(vals), 2)}


def aggregate_repeats(rows):
    """Aggregate per-repeat multi_attack_bench summaries into mean ± sd per (engine, target_pps)."""
    grouped = {}
    for r in rows:
        grouped.setdefault((r["engine"], r.get("target_pps", 0)), []).append(r)
    agg = []
    for (engine, target_pps), grp in sorted(
        grouped.items(),
        key=lambda item: (item[0][1], ALL_ENGINES.index(item[0][0]) if item[0][0] in ALL_ENGINES else 99),
    ):
        agg.append({
            "engine": engine,
            "target_pps": target_pps,
            "repeats": len(grp),
            "raw_tx_pps": _mean_sd([r.get("raw_tx_pps") for r in grp]),
            "n2_rx_pps_avg": _mean_sd([r.get("n2_rx_pps_avg") for r in grp]),
            "n2_fwd_pps_avg": _mean_sd([r.get("n2_fwd_pps_avg") for r in grp]),
            "n2_cpu_avg": _mean_sd([r.get("n2_cpu_avg") for r in grp]),
            "benign_min_sr_pct": _mean_sd([(r.get("benign") or {}).get("min_sr_pct") for r in grp]),
            "benign_max_p99_ms": _mean_sd([(r.get("benign") or {}).get("max_p99_ms") for r in grp]),
        })
    return agg


def render_agg_markdown(agg_rows):
    lines = [
        "| Engine | Target PPS | Runs | Raw TX PPS (mean ± sd) | N2 RX PPS (mean ± sd) | N2 Fwd PPS (mean ± sd) | N2 CPU% (mean ± sd) | Benign Min SR% (mean ± sd) | Max P99 ms (mean ± sd) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    def fmt_ms(stat):
        return f"{stat['mean']} ± {stat['sd']}" if stat else "-"
    for r in agg_rows:
        tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
        lines.append(
            f"| {r['engine']} | {tgt} | {r['repeats']} | {fmt_ms(r['raw_tx_pps'])} | "
            f"{fmt_ms(r['n2_rx_pps_avg'])} | {fmt_ms(r['n2_fwd_pps_avg'])} | {fmt_ms(r['n2_cpu_avg'])} | "
            f"{fmt_ms(r['benign_min_sr_pct'])} | {fmt_ms(r['benign_max_p99_ms'])} |"
        )
    return "\n".join(lines) + "\n"


def render_markdown(rows):
    lines = [
        "| Run ID | Engine | Raw TX PPS | DNS Q | Morphs/IPRot | N2 RX PPS | N2 Fwd PPS | N2 CPU Avg/Peak | N3 CPU% | Benign Min SR | Max P95 (ms) | Max P99 (ms) | Classes ATK (A/I/T/U/D) |",
        "|---|---|---:|---:|---|---:|---:|---|---:|---:|---:|---:|---|",
    ]
    for r in rows:
        n3c = f"{r['n3_cpu_pct']:.2f}%" if r.get("n3_cpu_pct") is not None else "-"
        ben = r.get("benign") or {}
        bsr = f"{ben['min_sr_pct']:.1f}%" if ben.get("min_sr_pct") is not None else "-"
        bp95 = f"{ben['max_p95_ms']:.2f}" if ben.get("max_p95_ms") is not None else "-"
        bp99 = f"{ben['max_p99_ms']:.2f}" if ben.get("max_p99_ms") is not None else "-"
        mrot = f"{r.get('morph_epochs') or '-'} / {r.get('ip_rotations') or '-'}"
        lap = r.get("lapis") or {}
        pc = lap.get("per_class") or {}
        cls_modes = "/".join(str((pc.get(c) or {}).get("max_mode", "-")) for c in CLS_NAMES) if pc else "-"
        lines.append(
            f"| {r['run_id']} | {r['engine']} | {r.get('raw_tx_pps') or '-'} | "
            f"{r.get('dns_queries_tx') or '-'} | {mrot} | {r['n2_rx_pps_avg']} | {r['n2_fwd_pps_avg']} | "
            f"{r['n2_cpu_avg']}% / {r['n2_cpu_peak']}% | {n3c} | {bsr} | {bp95} | {bp99} | {cls_modes} |"
        )
    return "\n".join(lines) + "\n"


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engines", nargs="+", choices=ALL_ENGINES, default=list(DEFAULT_ENGINES))
    p.add_argument("--seconds", type=float, default=60.0, help="Duration per engine in seconds")
    p.add_argument("--pps", type=int, default=0, help="Target raw-TX PPS (0 = wire max)")
    p.add_argument("--repeats", type=int, default=1, help="Independent repetitions per engine (>=3 recommended)")
    p.add_argument("--seed-base", type=int, default=None, help="Base deterministic seed; repeat r uses seed_base + r - 1 across all engines")
    p.add_argument("--morph-min-s", type=float, default=5.0)
    p.add_argument("--morph-max-s", type=float, default=10.0)
    p.add_argument("--ip-rot-min-s", type=float, default=0.3)
    p.add_argument("--ip-rot-max-s", type=float, default=1.8)
    p.add_argument("--no-benign", action="store_true")
    p.add_argument("--no-dns", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--runs-dir", type=Path, default=ROOT / "eval_results_v2" / "multi_attack_bench")
    p.add_argument("--isolated-confirmed", action="store_true")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.repeats < 1:
        raise SystemExit("--repeats must be >= 1")
    if os.geteuid() == 0:
        raise SystemExit("Run as a normal unprivileged user with passwordless sudo, not `sudo python3`.")
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to run without --isolated-confirmed")

    lock_f = open("/tmp/lapis_multi_attack_bench.lock", "a")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another multi_attack_bench.py sweep is already running on the testbed.")

    cfg = lc.validate_cfg({
        "node1": env.get_env("LAPIS_NODE1_SSH"),
        "node3": env.get_env("LAPIS_NODE3_SSH"),
        "node1_iface": env.get_env("LAPIS_NODE1_IFACE"),
        "outside": env.get_env("LAPIS_NODE2_OUTSIDE_IF"),
        "inside": env.get_env("LAPIS_NODE2_INSIDE_IF"),
        "dst_mac": env.get_env("LAPIS_NODE2_OUTSIDE_MAC"),
        "remote_dir": env.get_env("LAPIS_REMOTE_DIR"),
        "lapis_obj": env.get_env("LAPIS_OBJ"),
        "lapis_run": env.get_env("LAPIS_RUN_BIN"),
        "node3_state": env.get_env("LAPIS_NODE3_STATE", "/run/lapis-node3.json"),
    })

    if any(e in ("nftables", "suricata", "snort3") for e in args.engines):
        if subprocess.run(["sudo", "-n", "true"]).returncode != 0:
            raise SystemExit("Baseline engines require passwordless sudo (`sudo -n true`).")

    _sync_node1_generator(cfg, lc.Runner())
    args.runs_dir.mkdir(parents=True, exist_ok=True)
    summary_json = args.runs_dir / "multi5_summary.json"
    existing = {}
    if summary_json.exists():
        for row in json.loads(summary_json.read_text()):
            if row.get("raw_tx_packets") is not None:
                existing[row["run_id"]] = row

    seed_base = args.seed_base if args.seed_base is not None else (5001 if args.repeats > 1 else None)
    tag = "max" if args.pps <= 0 else f"pps{args.pps}"
    for rep_idx in range(1, args.repeats + 1):
        rep_seed = (seed_base + rep_idx - 1) if seed_base is not None else None
        for eng in args.engines:
            rid = _run_id(tag, eng, rep_idx=rep_idx, repeats=args.repeats)
            if args.resume and rid in existing:
                continue
            row = run_one(
                cfg, eng, args.pps, args.seconds, args.runs_dir,
                morph_min_s=args.morph_min_s, morph_max_s=args.morph_max_s,
                ip_rot_min_s=args.ip_rot_min_s, ip_rot_max_s=args.ip_rot_max_s,
                with_benign=not args.no_benign, no_dns=args.no_dns,
                seed=rep_seed, rep_idx=rep_idx, repeats=args.repeats,
            )
            existing[row["run_id"]] = row
            rows = sorted(
                existing.values(),
                key=lambda r: (
                    ALL_ENGINES.index(r["engine"]) if r["engine"] in ALL_ENGINES else 99,
                    r.get("repeat") or 1,
                ),
            )
            save(summary_json, rows)
            (args.runs_dir / "multi5_summary.md").write_text(render_markdown(rows))
            if args.repeats > 1:
                agg = aggregate_repeats(rows)
                save(args.runs_dir / "multi5_agg_summary.json", agg)
                (args.runs_dir / "multi5_agg_summary.md").write_text(render_agg_markdown(agg))
            print(json.dumps({
                "run_id": row["run_id"],
                "repeat": rep_idx,
                "seed": row.get("seed"),
                "raw_tx_pps": row["raw_tx_pps"],
                "dns_q": row["dns_queries_tx"],
                "rx_pps": row["n2_rx_pps_avg"],
                "fwd_pps": row["n2_fwd_pps_avg"],
                "n2_cpu": row["n2_cpu_avg"],
                "benign_sr": row["benign"]["min_sr_pct"],
                "benign_p99_ms": row["benign"].get("max_p99_ms"),
                "cls_modes": {c: (row["lapis"]["per_class"][c]["max_mode"]) for c in CLS_NAMES} if row.get("lapis") else None,
            }), flush=True)


if __name__ == "__main__":
    sys.exit(main())

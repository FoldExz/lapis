#!/usr/bin/env python3
"""Zero-PCAP wire breaking-point stress suite recording 1 Hz kernel/host/benign historical telemetry."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
from labutil import read_host_metrics, read_proc_softnet, read_proc_tree_stats, save  # noqa: E402
from eval_suite import baselines  # noqa: E402


def _read_iface_stats(iface):
    base = Path("/sys/class/net", iface, "statistics")
    out = {}
    for k in ("rx_packets", "rx_bytes", "rx_dropped", "rx_missed_errors", "tx_packets", "tx_dropped"):
        try:
            out[k] = int((base / k).read_text().strip())
        except OSError:
            out[k] = 0
    return out


def _read_softnet():
    return read_proc_softnet() or {"processed": 0, "dropped": 0, "time_squeeze": 0}


def _cpu_delta_pct(a, b):
    tot = max(1, b["total"] - a["total"])
    return {
        "cpu_pct": round(100.0 * (b["active"] - a["active"]) / tot, 2),
        "softirq_pct": round(100.0 * (b["softirq"] - a["softirq"]) / tot, 2),
        "steal_pct": round(100.0 * (b["steal"] - a["steal"]) / tot, 2),
    }


def _mem_used_pct(m):
    tot = max(1, m.get("mem_total_kb", 1))
    return round(100.0 * m.get("mem_used_kb", 0) / tot, 2)


def _node3_snapshot(runner, node3_ssh, state_path="/run/lapis-node3.json"):
    runner.run(["ssh", "-o", "BatchMode=yes", "--", node3_ssh, "sudo -n pkill -USR1 -f node3_service.py || true"], timeout=8)
    time.sleep(0.15)
    r = runner.run(["ssh", "-o", "BatchMode=yes", "--", node3_ssh, f"cat {shlex.quote(state_path)}"], timeout=8)
    if r.returncode != 0 or not r.stdout.strip():
        return None
    return json.loads(r.stdout)


def _stop_proc(runner, proc):
    if proc is None or proc.poll() is not None:
        return
    pid = getattr(proc, "pid", None)
    try:
        proc.terminate()
    except PermissionError:
        if isinstance(pid, int) and pid > 0:
            runner.run(["sudo", "-n", "pkill", "-TERM", "-P", str(pid)], timeout=10)
            runner.run(["sudo", "-n", "kill", "-TERM", str(pid)], timeout=10)
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except PermissionError:
            if isinstance(pid, int) and pid > 0:
                runner.run(["sudo", "-n", "pkill", "-KILL", "-P", str(pid)], timeout=10)
                runner.run(["sudo", "-n", "kill", "-KILL", str(pid)], timeout=10)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


@contextmanager
def _activate_defense(engine, run_dir, outside_if, inside_if, runner, lapis_obj, lapis_run, seconds):
    if engine == "none":
        yield None, None
        return
    if engine.startswith("lapis-"):
        is_generic = "generic-" in engine
        model = engine.replace("lapis-generic-", "").replace("lapis-", "")
        if model == "observe":
            model = "r"
        log_path = Path(run_dir) / "lapis-events.jsonl"
        log_path.unlink(missing_ok=True)
        cmd = [
            "sudo", "-n", lapis_run, lapis_obj, outside_if, inside_if, str(log_path),
            "--enforce", "--model", model, "--seconds", str(int(seconds + 5)),
        ]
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
            _stop_proc(runner, proc)
        return

    with baselines.activate_baseline(
        engine, Path(run_dir) / "baseline-cfg", outside_if, inside_if, runner,
        protected_ip=env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"), ips_mode="nfq",
    ):
        yield None, None


def _parse_lapis_jsonl(log_path):
    verdicts = []
    cb_ns = []
    if not log_path or not Path(log_path).exists():
        return {"verdicts": [], "cb_ns_p95": None, "xdp_pass": 0, "xdp_drop": 0, "xdp_tx": 0}
    for line in Path(log_path).read_text().splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("ev") == "verdict":
            verdicts.append(rec)
        elif rec.get("ev") == "window" and rec.get("cb_ns") is not None:
            cb_ns.append(int(rec["cb_ns"]))
    cb_sorted = sorted(cb_ns)
    p95 = cb_sorted[int(0.95 * (len(cb_sorted) - 1))] if cb_sorted else None
    last = verdicts[-1] if verdicts else {}
    return {
        "verdict_count": len(verdicts),
        "cb_ns_p95": p95,
        "xdp_rx": last.get("rx", 0),
        "xdp_pass": last.get("pass", 0),
        "xdp_drop": last.get("drop", 0),
        "xdp_tx": last.get("tx", 0),
        "challenge_tx": last.get("challenge_tx", 0),
    }


def _summarize_benign(benign_json):
    if not benign_json or not Path(benign_json).exists():
        return {"min_sr_pct": None, "max_p95_ms": None, "max_p99_ms": None, "per_proto": {}}
    d = json.loads(Path(benign_json).read_text())
    protos = d.get("protocols") or {}
    per_proto = {}
    srs = []
    max_p95 = 0.0
    max_p99 = None
    for pname, info in protos.items():
        dur = (info or {}).get("during") or {}
        req = int(dur.get("requested") or 0)
        succ = int((dur.get("outcomes") or {}).get("success") or 0)
        sr = round(100.0 * succ / req, 1) if req > 0 else None
        p95 = dur.get("p95_success_ms")
        p99 = dur.get("p99_success_ms")
        if sr is not None:
            srs.append(sr)
        if p95 is not None:
            max_p95 = max(max_p95, float(p95))
        if p99 is not None:
            max_p99 = float(p99) if max_p99 is None else max(max_p99, float(p99))
        per_proto[pname] = {
            "success": succ,
            "requested": req,
            "sr_pct": sr,
            "p95_ms": round(float(p95), 2) if p95 is not None else None,
            "p99_ms": round(float(p99), 2) if p99 is not None else None,
            **{k: dur[k] for k in ("p99_right_censored", "p99_lower_bound_ms",
                                  "blackout_duration_ms", "blackout_observed_seconds") if k in dur},
            "censored_p99_ms": dur.get("p99_ms"),
        }
    return {
        "min_sr_pct": min(srs) if srs else None,
        "max_p95_ms": round(max_p95, 2) if srs else None,
        "max_p99_ms": round(max_p99, 2) if max_p99 is not None else None,
        "per_proto": per_proto,
    }


def run_one(cfg, engine, profile, target_pps, seconds, runs_dir, with_benign=True):
    runner = lc.Runner()
    tag = "max" if target_pps <= 0 else f"pps{target_pps}"
    run_id = f"bp-{profile}-{tag}-{engine}"
    run_dir = Path(runs_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    outside_if = cfg["outside"]
    inside_if = cfg["inside"]
    node1_ssh = cfg["node1"]
    node3_ssh = cfg["node3"]
    remote_dir = cfg["remote_dir"]

    # Clean old state between steps (note: ssh to node1, local recover best-effort)
    runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, "sudo -n ip neigh flush all || true"], timeout=8)
    time.sleep(2.0)

    n3_before = _node3_snapshot(runner, node3_ssh, cfg["node3_state"])

    remote_job = f"/tmp/bp-benign-{run_id}.json"
    remote_ben_out = f"/tmp/bp-benign-out-{run_id}.json"
    remote_blast_out = f"/tmp/bp-blast-out-{run_id}.json"
    if with_benign:
        benign_job = {"id": run_id, "arm": "control", "profile": "control", "phase_seconds": int(seconds), "benign_pattern": "burst", "benign_scale": 1, "benign_sources": 8}
        local_job = run_dir / "benign-job.json"
        save(local_job, benign_job)
        runner.put(node1_ssh, local_job, remote_job)

    timeseries = []
    with _activate_defense(engine, run_dir, outside_if, inside_if, runner, cfg["lapis_obj"], cfg["lapis_run"], seconds) as (_, lapis_log):
        # Launch concurrent blast + optional benign on Node 1
        blast_remote = shlex.join([
            "sudo", "-n", "python3", f"{remote_dir}/burst_sender.py",
            "--iface", cfg["node1_iface"], "--dst-mac", cfg["dst_mac"],
            "--profile", profile, "--pps", str(int(target_pps)), "--seconds", str(float(seconds)),
            "--isolated-confirmed", "--out", remote_blast_out,
        ])
        blast_cmd = ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, blast_remote]
        p_blast = subprocess.Popen(blast_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p_ben = None
        if with_benign:
            ben_remote = shlex.join([
                "sudo", "-n", "python3", f"{remote_dir}/node1_gen.py", "benign",
                "--job", remote_job, "--out", remote_ben_out, "--isolated-confirmed",
            ])
            ben_cmd = ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, ben_remote]
            p_ben = subprocess.Popen(ben_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        # Sample 1 Hz historical telemetry on Node 2 while burst runs (zero pcap)
        prev_h = read_host_metrics()
        prev_out = _read_iface_stats(outside_if)
        prev_in = _read_iface_stats(inside_if)
        prev_sn = _read_softnet()
        t0 = time.monotonic()
        prev_mono = t0
        t_stop = t0 + seconds + 1.0
        sec_idx = 0
        try:
            while time.monotonic() < t_stop:
                if p_blast.poll() is not None and (p_ben is None or p_ben.poll() is not None):
                    break
                time.sleep(1.0)
                cur_mono = time.monotonic()
                dt = max(1e-3, cur_mono - prev_mono)
                sec_idx += 1
                cur_h = read_host_metrics()
                cur_out = _read_iface_stats(outside_if)
                cur_in = _read_iface_stats(inside_if)
                cur_sn = _read_softnet()
                cd = _cpu_delta_pct(prev_h["cpu"], cur_h["cpu"])
                rec = {
                    "t_s": sec_idx,
                    "n2_cpu_pct": cd["cpu_pct"],
                    "n2_softirq_pct": cd["softirq_pct"],
                    "n2_steal_pct": cd["steal_pct"],
                    "n2_mem_pct": _mem_used_pct(cur_h["mem"]),
                    "outside_rx_pps": round((cur_out["rx_packets"] - prev_out["rx_packets"]) / dt, 1),
                    "outside_rx_drop_s": cur_out["rx_dropped"] - prev_out["rx_dropped"],
                    "outside_rx_miss_s": cur_out["rx_missed_errors"] - prev_out["rx_missed_errors"],
                    "inside_tx_pps": round((cur_in["tx_packets"] - prev_in["tx_packets"]) / dt, 1),
                    "softnet_proc_s": cur_sn["processed"] - prev_sn["processed"],
                    "softnet_drop_s": cur_sn["dropped"] - prev_sn["dropped"],
                    "softnet_squeeze_s": cur_sn["time_squeeze"] - prev_sn["time_squeeze"],
                }
                timeseries.append(rec)
                prev_h, prev_out, prev_in, prev_sn, prev_mono = cur_h, cur_out, cur_in, cur_sn, cur_mono

            p_blast.communicate(timeout=20)
            if p_ben is not None:
                p_ben.communicate(timeout=20)
        finally:
            for p in (p_blast, p_ben):
                if p is not None and p.poll() is None:
                    p.terminate()
            if (p_blast.poll() is None) or (p_ben is not None and p_ben.poll() is None):
                runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                            "sudo -n pkill -TERM -f burst_sender.py || true; sudo -n pkill -TERM -f node1_gen.py || true"], timeout=8)

    n3_after = _node3_snapshot(runner, node3_ssh, cfg["node3_state"])
    with (run_dir / "timeseries.jsonl").open("w") as f:
        for row in timeseries:
            f.write(json.dumps(row) + "\n")

    # Fetch blast & benign JSONs
    local_blast = run_dir / "blast.json"
    runner.get(node1_ssh, remote_blast_out, local_blast)
    blast_data = json.loads(local_blast.read_text()) if local_blast.exists() else {}
    benign_summary = {"min_sr_pct": None, "max_p95_ms": None, "per_proto": {}}
    if with_benign:
        local_ben = run_dir / "benign.json"
        try:
            runner.get(node1_ssh, remote_ben_out, local_ben)
            benign_summary = _summarize_benign(local_ben)
        except Exception:
            pass

    lapis_stats = _parse_lapis_jsonl(lapis_log) if engine.startswith("lapis-") else None
    eng_proc = {}
    for pfile in (run_dir / "engine-proc.json", run_dir / "baseline-cfg" / "engine-proc.json"):
        if pfile.exists():
            eng_proc = json.loads(pfile.read_text())
            break

    # Aggregate 1s timeseries peaks/averages during steady window (exclude partial edge sec if >3s)
    core = timeseries[1:-1] if len(timeseries) > 4 else timeseries
    n2_cpu_avg = round(sum(r["n2_cpu_pct"] for r in core) / max(1, len(core)), 2)
    n2_cpu_peak = max((r["n2_cpu_pct"] for r in core), default=0.0)
    n2_sirq_peak = max((r["n2_softirq_pct"] for r in core), default=0.0)
    n2_steal_peak = max((r["n2_steal_pct"] for r in core), default=0.0)
    rx_pps_avg = round(sum(r["outside_rx_pps"] for r in core) / max(1, len(core)), 1)
    fwd_pps_avg = round(sum(r["inside_tx_pps"] for r in core) / max(1, len(core)), 1)
    rx_drop_tot = sum(r["outside_rx_drop_s"] for r in timeseries)
    softnet_drop_tot = sum(r["softnet_drop_s"] for r in timeseries)
    softnet_sq_tot = sum(r["softnet_squeeze_s"] for r in timeseries)

    n3_cpu_pct = None
    if n3_before and n3_after and "cpu" in n3_before and "cpu" in n3_after:
        n3_cpu_pct = _cpu_delta_pct(n3_before["cpu"], n3_after["cpu"])["cpu_pct"]

    summary = {
        "run_id": run_id,
        "engine": engine,
        "profile": profile,
        "target_pps": target_pps,
        "seconds": seconds,
        "tx_packets": blast_data.get("tx_packets"),
        "tx_achieved_pps": blast_data.get("achieved_pps"),
        "n2_rx_pps_avg": rx_pps_avg,
        "n2_fwd_pps_avg": fwd_pps_avg,
        "n2_rx_drop_tot": rx_drop_tot,
        "n2_softnet_drop_tot": softnet_drop_tot,
        "n2_softnet_squeeze_tot": softnet_sq_tot,
        "n2_cpu_avg": n2_cpu_avg,
        "n2_cpu_peak": n2_cpu_peak,
        "n2_softirq_peak": n2_sirq_peak,
        "n2_steal_peak": n2_steal_peak,
        "n3_cpu_pct": n3_cpu_pct,
        "eng_rss_mb": round(eng_proc.get("hwm_kb", 0) / 1024.0, 1) if eng_proc else None,
        "benign": benign_summary,
        "lapis": lapis_stats,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    save(run_dir / "summary.json", summary)
    return summary


def render_markdown(rows):
    lines = [
        "| Run ID | Engine | Target PPS | TX PPS | N2 RX PPS | N2 Fwd PPS | N2 RX Drop | Softnet Drop | N2 CPU Avg/Peak | Steal Peak | Eng RSS (MB) | N3 CPU% | Benign Min SR | Benign Max P95 (ms) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
        rss = f"{r['eng_rss_mb']:.1f}" if r.get("eng_rss_mb") is not None else "-"
        n3c = f"{r['n3_cpu_pct']:.2f}%" if r.get("n3_cpu_pct") is not None else "-"
        bsr = f"{r['benign']['min_sr_pct']:.1f}%" if r["benign"]["min_sr_pct"] is not None else "-"
        bp95 = f"{r['benign']['max_p95_ms']:.2f}" if r["benign"]["max_p95_ms"] is not None else "-"
        lines.append(
            f"| {r['run_id']} | {r['engine']} | {tgt} | {r.get('tx_achieved_pps') or '-'} | "
            f"{r['n2_rx_pps_avg']} | {r['n2_fwd_pps_avg']} | {r['n2_rx_drop_tot']} | {r['n2_softnet_drop_tot']} | "
            f"{r['n2_cpu_avg']}% / {r['n2_cpu_peak']}% | {r['n2_steal_peak']}% | {rss} | {n3c} | {bsr} | {bp95} |"
        )
    return "\n".join(lines) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engines", nargs="+", default=["none", "lapis-rf", "lapis-prop-rf"])
    p.add_argument("--pps-list", nargs="+", type=int, default=[64000, 100000, 150000, 200000, 0])
    p.add_argument("--profile", choices=("syn", "udp"), default="syn")
    p.add_argument("--seconds", type=float, default=15.0)
    p.add_argument("--no-benign", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--runs-dir", type=Path, default=ROOT / "eval_results" / "eval_breaking_point")
    p.add_argument("--isolated-confirmed", action="store_true")
    args = p.parse_args()
    if os.geteuid() == 0:
        raise SystemExit(
            "Do NOT run with `sudo python3` (root lacks SSH keys to Node 1/3 and creates root-owned files). "
            "Run `sudo -v && python3 ...` as a normal unprivileged user instead."
        )
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to run without --isolated-confirmed")

    lock_f = open("/tmp/lapis_breaking_point.lock", "a")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Another breaking_point.py sweep is already running on the testbed! Refusing to collide.")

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

    if any(e in ("nftables", "suricata", "snort", "snort3") for e in args.engines):
        if subprocess.run(["sudo", "-n", "true"]).returncode != 0:
            raise SystemExit("Baseline engines require cached sudo (`sudo -v` first, then run `python3 ...` as fxz).")

    args.runs_dir.mkdir(parents=True, exist_ok=True)
    summary_json = args.runs_dir / "breaking_summary.json"
    existing = {}
    if summary_json.exists():
        for row in json.loads(summary_json.read_text()):
            if row.get("tx_achieved_pps") is not None:
                existing[row["run_id"]] = row

    for pps in args.pps_list:
        for eng in args.engines:
            tag = "max" if pps <= 0 else f"pps{pps}"
            rid = f"bp-{args.profile}-{tag}-{eng}"
            if args.resume and rid in existing:
                continue
            row = run_one(cfg, eng, args.profile, pps, args.seconds, args.runs_dir, with_benign=not args.no_benign)
            existing[row["run_id"]] = row
            rows = sorted(existing.values(), key=lambda r: (r["profile"], 10**9 if r["target_pps"] <= 0 else r["target_pps"], r["engine"]))
            save(summary_json, rows)
            (args.runs_dir / "breaking_summary.md").write_text(render_markdown(rows))
            print(json.dumps({
                "run_id": row["run_id"], "tx_pps": row["tx_achieved_pps"],
                "rx_pps": row["n2_rx_pps_avg"], "fwd_pps": row["n2_fwd_pps_avg"],
                "n2_cpu": row["n2_cpu_avg"], "benign_sr": row["benign"]["min_sr_pct"],
            }), flush=True)


if __name__ == "__main__":
    main()

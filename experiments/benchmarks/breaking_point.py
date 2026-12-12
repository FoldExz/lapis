#!/usr/bin/env python3
"""Zero-PCAP wire breaking-point stress suite recording 1 Hz kernel/host/benign historical telemetry."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import random
import shlex
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
from labutil import read_host_metrics, read_proc_softnet, read_proc_tree_stats, save  # noqa: E402
from experiments.benchmarks import baselines  # noqa: E402
from experiments.benchmarks import engine_names  # noqa: E402
from experiments.benchmarks import paced_eval as v4pe  # noqa: E402

TESTBED_LOCK_PATH = "/tmp/lapis_testbed.lock"
MONITORING_SERVICES = ("grafana-server", "prometheus", "prometheus-node-exporter")
CLS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")
V4_ENGINE_CLI_MAP = {
    "lapis-r-plus": "r-plus",
    "lapis-v4-dt": "dt",
    "lapis-v4-rf": "rf",
    "lapis-v4-mlp": "mlp",
    "lapis-v4a-hst": "hst",
    "lapis-v4a-loda": "loda",
}
V5_ENGINE_CLI_MAP = engine_names.LAPIS_ENGINE_SPECS_WITH_ALIASES
_T_CRIT_95 = {
    1: 12.7062, 2: 4.3027, 3: 3.1824, 4: 2.7764, 5: 2.5706,
    6: 2.4469, 7: 2.3646, 8: 2.3060, 9: 2.2622, 10: 2.2281,
}
BENIGN_PROTOS = ("arp", "dns", "http", "https", "icmp", "ssh", "udp")
TWOTIER_WARMUP_ENGINES = (
    *engine_names.TWOTIER_READINESS_ENGINES,
    *(alias for alias, canonical in engine_names.LEGACY_LAPIS_ENGINE_ALIASES.items()
      if canonical in engine_names.TWOTIER_READINESS_ENGINES),
)


def _resume_gate_ok(row, run_dir, args):
    """Verify per-run summary.json and ml_ready gate fields before reusing a resumed row."""
    per_run = None
    per_run_path = Path(run_dir) / "summary.json"
    if per_run_path.exists():
        try:
            per_run = json.loads(per_run_path.read_text())
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return False
        if not isinstance(per_run, dict) or per_run.get("ml_ready_gate_ok") is False:
            return False
    if "ml_ready_gate_ok" in row:
        return bool(row["ml_ready_gate_ok"])
    gate_req = bool(args.require_ml_ready) if args.require_ml_ready is not None else (float(args.warmup_s) > 0)
    if row.get("engine") in TWOTIER_WARMUP_ENGINES and gate_req:
        v5_st = row.get("v5_status") or (per_run.get("v5_status") if isinstance(per_run, dict) else None) or {}
        pre_st = v5_st.get("pre_attack_status") if isinstance(v5_st, dict) else None
        ml_ready = row.get("warmup_ml_ready")
        if ml_ready is None and isinstance(v5_st, dict):
            ml_ready = v5_st.get("ml_ready")
        pop_obs = row.get("warmup_pop_ready_obs")
        if pop_obs is None and isinstance(v5_st, dict):
            pop_obs = v5_st.get("pop_ready_obs")
            if pop_obs is None and isinstance(pre_st, dict):
                pop_obs = pre_st.get("pop_ready_obs")
        try:
            if ml_ready is None or int(ml_ready) != 1:
                return False
            if pop_obs is None or int(pop_obs) < 128:
                return False
        except (TypeError, ValueError):
            return False
    return True


def _resume_row_valid(row, run_dir, args):
    if not isinstance(row, dict) or not row.get("run_id"):
        return False
    ben_ok = args.no_benign or (
        bool(row.get("benign_valid", True))
        and (row.get("benign") or {}).get("min_sr_pct") is not None
    )
    if row.get("tx_achieved_pps") is None or not ben_ok:
        return False
    return _resume_gate_ok(row, run_dir, args)


def check_monitoring_stopped(allow_monitoring=False):
    """Verify monitoring daemons are stopped during benchmarks to avoid scrape/CPU noise (W1-15)."""
    states = {}
    active = []
    for svc in MONITORING_SERVICES:
        try:
            r = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, timeout=5)
            st = (r.stdout or "").strip() or "inactive"
        except (OSError, subprocess.SubprocessError):
            st = "unknown"
        states[svc] = st
        if st == "active":
            active.append(svc)
    if active and not allow_monitoring:
        raise SystemExit(
            f"Monitoring services still active: {', '.join(active)}. "
            f"Stop them first (`sudo systemctl stop {' '.join(active)}`) or pass --allow-monitoring."
        )
    return states


def capture_ethtool_snapshot(ifaces):
    """Capture `ethtool -k` offloads and `ethtool -l` channels per interface for reproducibility."""
    out = {}
    for iface in ifaces:
        if not iface:
            continue
        entry = {"offloads": {}, "channels": {}}
        try:
            rk = subprocess.run(["ethtool", "-k", iface], capture_output=True, text=True, timeout=5)
            if rk.returncode == 0:
                entry["offloads_raw"] = rk.stdout
                for line in rk.stdout.splitlines():
                    if ":" in line and not line.startswith("Features for"):
                        k, _, v = line.partition(":")
                        k = k.strip()
                        if k in (
                            "rx-checksumming", "tx-checksumming", "scatter-gather",
                            "tcp-segmentation-offload", "generic-segmentation-offload",
                            "generic-receive-offload", "large-receive-offload",
                            "receive-hashing", "ntuple-filters",
                        ):
                            entry["offloads"][k] = v.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            rl = subprocess.run(["ethtool", "-l", iface], capture_output=True, text=True, timeout=5)
            if rl.returncode == 0:
                entry["channels_raw"] = rl.stdout
                section = None
                for line in rl.stdout.splitlines():
                    s = line.strip()
                    if s.startswith("Pre-set maximums:"):
                        section = "max"
                    elif s.startswith("Current hardware settings:"):
                        section = "current"
                    elif section and ":" in s:
                        k, _, v = s.partition(":")
                        entry["channels"][f"{section}_{k.strip().lower()}"] = v.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        out[iface] = entry
    return out


def _sample_v4_state(runner, engine):
    """Read live v4_state BPF map entries for the active v4 engine (including ready_wins and override flag)."""
    v4_cli = V4_ENGINE_CLI_MAP.get(engine)
    if v4_cli is None:
        return None
    dump = runner.run(["sudo", "-n", "/usr/sbin/bpftool", "map", "dump", "name", "v4_state", "-j"], timeout=5)
    if dump.returncode != 0 or not dump.stdout.strip():
        return None
    try:
        entries = json.loads(dump.stdout)
    except json.JSONDecodeError:
        return None
    eng_idx = list(V4_ENGINE_CLI_MAP.values()).index(v4_cli)
    out = {}
    for item in entries:
        if "formatted" in item and isinstance(item["formatted"], dict) and "value" in item["formatted"]:
            idx = int(item["formatted"]["key"])
            if idx // 5 != eng_idx:
                continue
            val = item["formatted"]["value"]
            norm = val.get("norm") or {}
            diag = val.get("diag") or {}
            z10 = list(diag.get("z10", [0] * 10))
            out[CLS_NAMES[idx % 5]] = {
                "ready_wins": int(norm.get("ready_wins", 0)),
                "r_pps": int(diag.get("r_pps", 0)),
                "z3_pool_unv": int(z10[3]) if len(z10) > 3 else 0,
                "r_score": int(diag.get("r_score", 0)),
                "a_score": int(diag.get("a_score", 0)),
                "fused": int(diag.get("fused", 0)),
                "cusum": int(diag.get("cusum", 0)),
                "mode": int(diag.get("mode", 0)),
                "allow_attack": int(diag.get("allow_attack", 0)),
                "hard_override": int((z10[3] if len(z10) > 3 else 0) >= 13107),
            }
        else:
            key_b = v4pe._decode_bpftool_bytes(item["key"])
            idx = int.from_bytes(key_b[:4], "little") if len(key_b) >= 4 else key_b[0]
            if idx // 5 != eng_idx:
                continue
            val_b = v4pe._decode_bpftool_bytes(item["value"])
            dec = v4pe.unpack_v4_cls_state(val_b)
            d = dec["diag"]
            z3 = int(d["z10"][3])
            out[CLS_NAMES[idx % 5]] = {
                "ready_wins": int(dec["norm"]["ready_wins"]),
                "r_pps": int(d["r_pps"]),
                "z3_pool_unv": z3,
                "r_score": int(d["r_score"]),
                "a_score": int(d["a_score"]),
                "fused": int(d["fused"]),
                "cusum": int(d["cusum"]),
                "mode": int(d["mode"]),
                "allow_attack": int(d["allow_attack"]),
                "hard_override": int(z3 >= 13107),
            }
    return out or None


def _summarize_v4_diag(pre_snap, samples):
    """Aggregate v4_state diagnostic snapshots into ML-active vs Hard-Override attribution."""
    if not samples and not pre_snap:
        return None
    pre_ready = {}
    if pre_snap:
        pre_ready = {c: pre_snap.get(c, {}).get("ready_wins", 0) for c in CLS_NAMES}
    per_cls = {}
    for c in CLS_NAMES:
        rows = [s["classes"][c] for s in samples if c in (s.get("classes") or {})]
        if not rows:
            continue
        atk_rows = [r for r in rows if r["mode"] == 2]
        per_cls[c] = {
            "samples": len(rows),
            "ready_wins_max": max(r["ready_wins"] for r in rows),
            "ml_ready_samples": sum(1 for r in rows if r["ready_wins"] >= 3),
            "atk_samples": len(atk_rows),
            "atk_override_samples": sum(1 for r in atk_rows if r["hard_override"] == 1),
            "r_score_mean": round(sum(r["r_score"] for r in rows) / len(rows), 1),
            "a_score_mean": round(sum(r["a_score"] for r in rows) / len(rows), 1),
            "fused_mean": round(sum(r["fused"] for r in rows) / len(rows), 1),
        }
    return {"pre_attack_ready_wins": pre_ready, "samples": len(samples), "per_class": per_cls}


def _parse_kv_line(text):
    """Parse `OK k=v k2=v2 ...` line from lapisctl into a typed dict."""
    out = {}
    for tok in (text or "").strip().split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        try:
            out[k] = int(v)
        except ValueError:
            out[k] = v
    return out


def _sample_v5_status(runner, lapis_run, ctl_sock):
    """Query live ABI 15 `GET v5-status` via lapisctl."""
    if not ctl_sock or not Path(ctl_sock).exists():
        return None
    lapisctl = str(Path(lapis_run).resolve().parent / "lapisctl")
    res = runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "GET", "v5-status"], timeout=5)
    if res.returncode != 0:
        return None
    txt = (res.stdout or "").strip()
    if not txt.startswith("OK "):
        return None
    return _parse_kv_line(txt[3:])


def _sample_v5_sources(runner, lapis_run, ctl_sock):
    """Query live ABI 15 `GET v5-sources` via lapisctl."""
    if not ctl_sock or not Path(ctl_sock).exists():
        return None
    lapisctl = str(Path(lapis_run).resolve().parent / "lapisctl")
    res = runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "GET", "v5-sources"], timeout=5)
    if res.returncode != 0:
        return None
    lines = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("OK"):
        return None
    rows = []
    for ln in lines[1:]:
        if ln in ("(none)", "(truncated)"):
            continue
        rec = _parse_kv_line(ln)
        if "ip" in rec:
            rows.append(rec)
    return rows


def _benign_ip_set():
    raw = env.get_env("LAPIS_BENIGN_SOURCES", "192.168.10.100,192.168.10.101,192.168.10.102,192.168.10.103,192.168.10.104,192.168.10.105,192.168.10.106,192.168.10.107")
    return {s.strip() for s in (raw or "").split(",") if s.strip()}


def _summarize_v5_status(engine, pre_snap, status_samples, sources_samples, lapis_stats=None, benign_ips=None):
    """Aggregate ABI 15 v5_status telemetry, EV_WINDOW, EV_V5_SRC, and benign false-block verification."""
    if engine not in V5_ENGINE_CLI_MAP and not pre_snap and not status_samples:
        return None
    v5_mode, macro_eng = V5_ENGINE_CLI_MAP.get(engine, (None, None))
    b_ips = set(benign_ips) if benign_ips is not None else _benign_ip_set()
    all_snaps = ([pre_snap] if pre_snap else []) + [s["status"] for s in (status_samples or []) if isinstance(s.get("status"), dict)]
    lap = lapis_stats or {}
    v5_log = lap.get("v5") or {}

    ml_ready = max(
        [int(s.get("ml_ready", 0)) for s in all_snaps] + [int(v5_log.get("ml_ready_max", 0))],
        default=0,
    )
    override_trig = max(
        [int(s.get("override_triggered", 0)) for s in all_snaps] + [int(v5_log.get("override_triggered_max", 0))],
        default=0,
    )
    pop_ready_obs_max = max([int(s.get("pop_ready_obs", 0)) for s in all_snaps], default=0)
    pop_total_ref_max = max([int(s.get("pop_total_ref", 0)) for s in all_snaps], default=0)
    micro_prob_max = max(
        [int(s.get("micro_probation_cnt", 0)) for s in all_snaps] + [int(v5_log.get("micro_probation_max", 0))],
        default=0,
    )
    micro_blk_max = max(
        [int(s.get("micro_blocked_cnt", 0)) for s in all_snaps] + [int(v5_log.get("micro_blocked_max", 0))],
        default=0,
    )
    rebaseline_seq = max([int(s.get("rebaseline_seq", 0)) for s in all_snaps], default=0)

    blocked_ips = set(v5_log.get("v5_src_blocked_ips") or []) | set(lap.get("block_ips") or [])
    prob_ips = set(v5_log.get("v5_src_probation_ips") or [])
    for sample in (sources_samples or []):
        for row in (sample.get("sources") or []):
            ip = row.get("ip")
            act = str(row.get("action") or "")
            if ip and act == "block":
                blocked_ips.add(ip)
            elif ip and act == "probation":
                prob_ips.add(ip)
    benign_false_blk_ips = sorted(blocked_ips & b_ips)
    benign_false_prob_ips = sorted(prob_ips & b_ips)

    return {
        "v5_mode": (all_snaps[-1].get("v5_mode") if all_snaps else None) or v5_mode,
        "macro_engine": (all_snaps[-1].get("macro_engine") if all_snaps else None) or macro_eng,
        "ml_ready": int(ml_ready),
        "override_triggered": int(override_trig),
        "override_windows": int(v5_log.get("override_windows", 0)),
        "pop_ready_obs_max": int(pop_ready_obs_max),
        "pop_total_ref_max": int(pop_total_ref_max),
        "micro_probation_max": int(micro_prob_max),
        "micro_blocked_max": int(micro_blk_max),
        "rebaseline_seq": int(rebaseline_seq),
        "v5_src_events": int(v5_log.get("v5_src_events", 0)),
        "v5_src_probation_events": int(v5_log.get("v5_src_probation_events", 0)),
        "v5_src_block_events": int(v5_log.get("v5_src_block_events", 0)),
        "ml_block_drop": int(lap.get("ml_block_drop", 0)),
        "ml_probation_drop": int(lap.get("ml_probation_drop", 0)),
        "benign_false_blk": len(benign_false_blk_ips),
        "benign_false_blk_ips": benign_false_blk_ips,
        "benign_false_prob": len(benign_false_prob_ips),
        "benign_false_prob_ips": benign_false_prob_ips,
        "pre_attack_status": pre_snap,
        "samples": len(status_samples or []),
    }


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
        "source": after.get("source", "node3_service"),
        "service_events_total": total_rx,
        "services": svc_deltas,
        "kernel_udp_drops": udp_drops,
        "kernel_tcp_stats": tcp_delta,
    }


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


def _node3_procfs_fallback(runner, node3_ssh):
    """Unprivileged /proc fallback when /run/lapis-node3.json is root-only (0600)."""
    py = "\n".join((
        "import json",
        "from pathlib import Path",
        "st = Path('/proc/stat').read_text().splitlines()[0].split()[1:]",
        "v = [int(x) for x in st[:8]]",
        "tot = sum(v)",
        "idle = v[3] + (v[4] if len(v) > 4 else 0)",
        "cpu = {'total': tot, 'active': tot - idle, 'softirq': v[6] if len(v) > 6 else 0, 'steal': v[7] if len(v) > 7 else 0}",
        "kt = {}",
        "for path, prefix, keys in (('/proc/net/snmp', 'Tcp:', ('PassiveOpens', 'AttemptFails')), ('/proc/net/netstat', 'TcpExt:', ('ListenDrops', 'SyncookiesSent'))):",
        "    lines = [l for l in Path(path).read_text().splitlines() if l.startswith(prefix)]",
        "    if len(lines) >= 2:",
        "        m = dict(zip(lines[0].split()[1:], lines[1].split()[1:]))",
        "        for k in keys:",
        "            if k in m: kt[k] = int(m[k])",
        "ud = {}",
        "for ln in Path('/proc/net/udp').read_text().splitlines()[1:]:",
        "    parts = ln.split()",
        "    if len(parts) >= 13:",
        "        p = int(parts[1].split(':')[1], 16)",
        "        if p in (53, 9000, 9001, 9002): ud[str(p)] = ud.get(str(p), 0) + int(parts[12])",
        "print(json.dumps({'cpu': cpu, 'services': {}, 'kernel_tcp_stats': kt, 'kernel_udp_drops': ud, 'source': 'procfs_fallback'}))",
    ))
    r = runner.run(["ssh", "-o", "BatchMode=yes", "--", node3_ssh, f"python3 -c {shlex.quote(py)}"], timeout=8)
    if r.returncode != 0 or not r.stdout.strip():
        return None
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return None


def _node3_snapshot(runner, node3_ssh, state_path="/run/lapis-node3.json"):
    n3_script = str(ROOT / "experiments" / "testbed" / "node3" / "node3_service.py")
    flush_cmd = (
        f"sudo -n /usr/bin/python3 {shlex.quote(n3_script)} --flush 2>/dev/null "
        f"|| sudo -n pkill -USR1 -f node3_service.py 2>/dev/null || true"
    )
    runner.run(["ssh", "-o", "BatchMode=yes", "--", node3_ssh, flush_cmd], timeout=8)
    time.sleep(0.15)
    qpath = shlex.quote(state_path)
    r = runner.run(
        ["ssh", "-o", "BatchMode=yes", "--", node3_ssh, f"sudo -n cat {qpath} 2>/dev/null || cat {qpath}"],
        timeout=8,
    )
    if r.returncode == 0 and r.stdout.strip():
        try:
            data = json.loads(r.stdout)
            data.setdefault("source", "node3_service")
            return data
        except json.JSONDecodeError:
            pass
    return _node3_procfs_fallback(runner, node3_ssh)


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


def _configure_lapis_disjoint_allow(runner, lapis_run, ctl_sock):
    lapisctl = str(Path(lapis_run).resolve().parent / "lapisctl")
    is_dry = isinstance(runner, lc.DryRunner)
    if not is_dry:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not Path(ctl_sock).exists():
            runner.sleep(0.1)
    res_set = runner.run(
        ["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "SET", "allow", "0", "198.18.0.0", "255.255.0.0"],
        timeout=10,
    )
    if res_set.returncode != 0:
        raise RuntimeError(f"lapisctl SET allow failed: {res_set.stdout} {res_set.stderr}")
    res_com = runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "COMMIT"], timeout=10)
    if res_com.returncode != 0:
        raise RuntimeError(f"lapisctl COMMIT failed: {res_com.stdout} {res_com.stderr}")
    if is_dry:
        runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "CONFIRM"], timeout=10)
        runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "GET", "running-config"], timeout=10)
        return
    cfm_deadline = time.monotonic() + 10.0
    confirmed = False
    last_cfm = ""
    while time.monotonic() < cfm_deadline:
        res_cfm = runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "CONFIRM"], timeout=10)
        last_cfm = f"{(res_cfm.stdout or '').strip()} {(res_cfm.stderr or '').strip()}".strip()
        if res_cfm.returncode == 0:
            confirmed = True
            break
        runner.sleep(0.15)
    if not confirmed:
        raise RuntimeError(f"lapisctl CONFIRM never succeeded after COMMIT: {last_cfm}")
    res_rc = runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "GET", "running-config"], timeout=10)
    rc_txt = res_rc.stdout or ""
    if res_rc.returncode != 0 or "198.18.0.0" not in rc_txt or "255.255.0.0" not in rc_txt:
        raise RuntimeError(f"allow_0 198.18.0.0/255.255.0.0 missing from running-config after CONFIRM: {rc_txt[:300]}")


@contextmanager
def _activate_defense(engine, run_dir, outside_if, inside_if, runner, lapis_obj, lapis_run, seconds,
                      *, ip_mode="shared24", xdp_filter_mode="oracle", nfq_queues=2, nfq_fail_open=False,
                      ctl_info=None):
    if engine == "none":
        yield None, None
        return
    if engine.startswith("lapis-"):
        is_generic = "generic-" in engine
        v5_spec = V5_ENGINE_CLI_MAP.get(engine)
        v4_cli = V4_ENGINE_CLI_MAP.get(engine)
        log_path = Path(run_dir) / "lapis-events.jsonl"
        log_path.unlink(missing_ok=True)
        ctl_dir = Path(tempfile.mkdtemp(prefix="lapis-bp-ctl-"))
        ctl_sock = ctl_dir / "ctl.sock"
        if ctl_info is not None:
            ctl_info["ctl_sock"] = ctl_sock
        if v5_spec is not None:
            v5_mode, macro_eng = v5_spec
            cmd = [
                "sudo", "-n", lapis_run, lapis_obj, outside_if, inside_if, str(log_path),
                "--enforce", "--v5-mode", v5_mode, "--macro-engine", macro_eng,
                "--seconds", str(int(seconds + 8)),
                "--control-socket", str(ctl_sock),
            ]
        else:
            if v4_cli is not None:
                model = "r"
            else:
                model = engine.replace("lapis-generic-", "").replace("lapis-", "")
                if model == "observe":
                    model = "r"
            cmd = [
                "sudo", "-n", lapis_run, lapis_obj, outside_if, inside_if, str(log_path),
                "--enforce", "--model", model, "--seconds", str(int(seconds + 8)),
                "--control-socket", str(ctl_sock),
            ]
            if v4_cli is not None:
                cmd += ["--v4-engine", v4_cli]
        if ip_mode == "disjoint" or v5_spec is not None:
            cmd += ["--config", str(ctl_dir / "lapis.conf"), "--audit", str(ctl_dir / "audit.log")]
        if is_generic:
            cmd.append("--generic")
        stderr_path = Path(run_dir) / "lapis-stderr.txt"
        proc = runner.popen(cmd, stderr_path=stderr_path)
        pstats = None
        try:
            deadline = time.monotonic() + 10.0
            polls = 0
            while time.monotonic() < deadline and polls < 50:
                polls += 1
                if proc is None:
                    break
                if proc.poll() is not None:
                    err = stderr_path.read_text(errors="replace") if stderr_path.exists() else ""
                    raise RuntimeError(f"lapis_run exited early ({proc.returncode}): {err}")
                if log_path.exists() and log_path.stat().st_size > 0:
                    break
                runner.sleep(0.2)
            runner.sleep(0.5)
            if ip_mode == "disjoint":
                _configure_lapis_disjoint_allow(runner, lapis_run, ctl_sock)
                runner.sleep(0.3)
            yield proc, log_path
            pstats = read_proc_tree_stats(proc.pid) if proc is not None and isinstance(getattr(proc, "pid", None), int) else None
        finally:
            if pstats:
                save(Path(run_dir) / "engine-proc.json", pstats)
            _stop_proc(runner, proc)
            if log_path.exists():
                runner.run(["sudo", "-n", "chmod", "a+r", str(log_path)], timeout=5)
            runner.run(["sudo", "-n", "rm", "-rf", str(ctl_dir)], timeout=5)
        return

    with baselines.activate_baseline(
        engine, Path(run_dir) / "baseline-cfg", outside_if, inside_if, runner,
        protected_ip=env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"), ips_mode="nfq",
        duration_s=seconds + 8, xdp_filter_mode=xdp_filter_mode,
        queue_count=nfq_queues, fail_open=nfq_fail_open,
    ):
        yield None, None


def _parse_lapis_jsonl(log_path):
    verdicts = []
    cb_ns = []
    block_ips = set()
    v5_src_events = 0
    v5_src_prob_events = 0
    v5_src_blk_events = 0
    v5_src_blocked_ips = set()
    v5_src_probation_ips = set()
    ml_ready_max = 0
    override_max = 0
    override_windows = 0
    micro_prob_max = 0
    micro_blk_max = 0
    macro_r_score_max = 0
    macro_cusum_max = 0
    v5_abi = None
    v5_mode = None
    macro_engine = None
    if not log_path or not Path(log_path).exists():
        return {"verdicts": [], "cb_ns_p95": None, "xdp_pass": 0, "xdp_drop": 0, "xdp_tx": 0}
    for line in Path(log_path).read_text().splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev = rec.get("ev")
        if ev == "verdict":
            verdicts.append(rec)
        elif ev == "window":
            if rec.get("cb_ns") is not None:
                cb_ns.append(int(rec["cb_ns"]))
            if rec.get("abi") is not None:
                v5_abi = int(rec["abi"])
            if rec.get("v5_mode") is not None:
                v5_mode = rec["v5_mode"]
            if rec.get("macro_engine") is not None:
                macro_engine = rec["macro_engine"]
            if rec.get("ml_ready") is not None:
                ml_ready_max = max(ml_ready_max, int(rec["ml_ready"]))
            if rec.get("override_triggered") is not None:
                ov = int(rec["override_triggered"])
                override_max = max(override_max, ov)
                if ov:
                    override_windows += 1
            if rec.get("micro_probation_cnt") is not None:
                micro_prob_max = max(micro_prob_max, int(rec["micro_probation_cnt"]))
            if rec.get("micro_blocked_cnt") is not None:
                micro_blk_max = max(micro_blk_max, int(rec["micro_blocked_cnt"]))
            if rec.get("macro_r_score") is not None:
                macro_r_score_max = max(macro_r_score_max, int(rec["macro_r_score"]))
            if rec.get("macro_cusum") is not None:
                macro_cusum_max = max(macro_cusum_max, int(rec["macro_cusum"]))
        elif ev == "v5_src":
            v5_src_events += 1
            act = str(rec.get("src_action") or "")
            sip = rec.get("src_ip")
            if act == "block":
                v5_src_blk_events += 1
                if sip:
                    v5_src_blocked_ips.add(sip)
            elif act == "probation":
                v5_src_prob_events += 1
                if sip:
                    v5_src_probation_ips.add(sip)
        elif ev == "block":
            ip = rec.get("ip")
            if ip:
                block_ips.add(ip)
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
        "ml_block_drop": last.get("ml_block_drop", 0),
        "ml_probation_drop": last.get("ml_probation_drop", 0),
        "block_ips": sorted(block_ips),
        "v5": {
            "abi": v5_abi,
            "v5_mode": v5_mode,
            "macro_engine": macro_engine,
            "ml_ready_max": ml_ready_max,
            "override_triggered_max": override_max,
            "override_windows": override_windows,
            "micro_probation_max": micro_prob_max,
            "micro_blocked_max": micro_blk_max,
            "macro_r_score_max": macro_r_score_max,
            "macro_cusum_max": macro_cusum_max,
            "v5_src_events": v5_src_events,
            "v5_src_probation_events": v5_src_prob_events,
            "v5_src_block_events": v5_src_blk_events,
            "v5_src_blocked_ips": sorted(v5_src_blocked_ips),
            "v5_src_probation_ips": sorted(v5_src_probation_ips),
        },
    }


def _empty_benign_summary():
    return {
        "min_sr_pct": None,
        "min_scheduled_sr_pct": None,
        "min_submitted_sr_pct": None,
        "max_p95_ms": None,
        "max_p99_ms": None,
        "max_censored_p95_ms": None,
        "max_censored_p99_ms": None,
        "any_p95_censored": False,
        "any_p99_censored": False,
        "max_p95_success_ms": None,
        "max_p99_success_ms": None,
        "total_requested": 0,
        "total_submitted": 0,
        "generator_miss": 0,
        "generator_miss_pct": 0.0,
        "per_proto": {},
    }


def _summarize_benign(benign_json):
    """Summarize benign probes with deadline-censored P95/P99 (anti-survivorship bias) and scheduled vs submitted SR."""
    if not benign_json or not Path(benign_json).exists():
        return _empty_benign_summary()
    d = json.loads(Path(benign_json).read_text())
    protos = d.get("protocols") or {}
    per_proto = {}
    sched_srs = []
    sub_srs = []
    max_p95_cens = None
    max_p99_cens = None
    any_p95_cens = False
    any_p99_cens = False
    max_p95_succ = None
    max_p99_succ = None
    tot_req = 0
    tot_sub = 0
    tot_miss = 0
    for pname, info in protos.items():
        dur = (info or {}).get("during") or {}
        req = int(dur.get("requested") or 0)
        outcomes = dur.get("outcomes") or {}
        succ = int(outcomes.get("success") or 0)
        gmiss = int(outcomes.get("generator_miss") or 0)
        sub = int(dur["submitted"]) if dur.get("submitted") is not None else max(0, req - gmiss)
        deadline_ms = float(dur.get("deadline_ms") or 3000.0)
        tot_req += req
        tot_sub += sub
        tot_miss += gmiss

        sched_sr = round(100.0 * succ / req, 2) if req > 0 else None
        sub_sr = round(100.0 * succ / sub, 2) if sub > 0 else None
        p95_succ = dur.get("p95_success_ms")
        p99_succ = dur.get("p99_success_ms")

        # Deadline-censored P95 (right-censored at >= deadline_ms when submitted SR < 95%)
        p95_rc = bool(dur.get("p95_right_censored")) or (sub > 0 and (succ / sub) < 0.95)
        if sub <= 0:
            cens_p95 = None
            p95_rc = False
        elif p95_rc:
            cens_p95 = float(dur.get("p95_lower_bound_ms") or deadline_ms)
        elif dur.get("p95_ms") is not None:
            cens_p95 = float(dur["p95_ms"])
        elif p95_succ is not None:
            cens_p95 = float(p95_succ)
        else:
            cens_p95 = None

        # Deadline-censored P99 (right-censored at >= deadline_ms when submitted SR < 99%)
        p99_rc = bool(dur.get("p99_right_censored")) or (sub > 0 and (succ / sub) < 0.99)
        if sub <= 0:
            cens_p99 = None
            p99_rc = False
        elif p99_rc:
            cens_p99 = float(dur.get("p99_lower_bound_ms") or deadline_ms)
        elif dur.get("p99_ms") is not None:
            cens_p99 = float(dur["p99_ms"])
        elif p99_succ is not None:
            cens_p99 = float(p99_succ)
        else:
            cens_p99 = None

        if sched_sr is not None:
            sched_srs.append(sched_sr)
        if sub_sr is not None:
            sub_srs.append(sub_sr)
        if cens_p95 is not None:
            max_p95_cens = cens_p95 if max_p95_cens is None else max(max_p95_cens, cens_p95)
        if cens_p99 is not None:
            max_p99_cens = cens_p99 if max_p99_cens is None else max(max_p99_cens, cens_p99)
        if p95_rc:
            any_p95_cens = True
        if p99_rc:
            any_p99_cens = True
        if p95_succ is not None:
            max_p95_succ = float(p95_succ) if max_p95_succ is None else max(max_p95_succ, float(p95_succ))
        if p99_succ is not None:
            max_p99_succ = float(p99_succ) if max_p99_succ is None else max(max_p99_succ, float(p99_succ))

        per_proto[pname] = {
            "success": succ,
            "requested": req,
            "submitted": sub,
            "generator_miss": gmiss,
            "sr_pct": sched_sr,
            "scheduled_sr_pct": sched_sr,
            "submitted_sr_pct": sub_sr,
            "p95_ms": round(cens_p95, 2) if cens_p95 is not None else None,
            "p99_ms": round(cens_p99, 2) if cens_p99 is not None else None,
            "censored_p95_ms": round(cens_p95, 2) if cens_p95 is not None else None,
            "censored_p99_ms": round(cens_p99, 2) if cens_p99 is not None else None,
            "p95_right_censored": p95_rc,
            "p99_right_censored": p99_rc,
            "p95_success_ms": round(float(p95_succ), 2) if p95_succ is not None else None,
            "p99_success_ms": round(float(p99_succ), 2) if p99_succ is not None else None,
            "deadline_ms": deadline_ms,
            **{k: dur[k] for k in ("p95_lower_bound_ms", "p99_lower_bound_ms",
                                  "blackout_duration_ms", "blackout_observed_seconds") if k in dur},
        }
    min_sched = min(sched_srs) if sched_srs else None
    min_sub = min(sub_srs) if sub_srs else None
    return {
        "min_sr_pct": min_sched,
        "min_scheduled_sr_pct": min_sched,
        "min_submitted_sr_pct": min_sub,
        "max_p95_ms": round(max_p95_cens, 2) if max_p95_cens is not None else None,
        "max_p99_ms": round(max_p99_cens, 2) if max_p99_cens is not None else None,
        "max_censored_p95_ms": round(max_p95_cens, 2) if max_p95_cens is not None else None,
        "max_censored_p99_ms": round(max_p99_cens, 2) if max_p99_cens is not None else None,
        "any_p95_censored": any_p95_cens,
        "any_p99_censored": any_p99_cens,
        "max_p95_success_ms": round(max_p95_succ, 2) if max_p95_succ is not None else None,
        "max_p99_success_ms": round(max_p99_succ, 2) if max_p99_succ is not None else None,
        "total_requested": tot_req,
        "total_submitted": tot_sub,
        "generator_miss": tot_miss,
        "generator_miss_pct": round(100.0 * tot_miss / tot_req, 2) if tot_req > 0 else 0.0,
        "per_proto": per_proto,
    }


def format_censored_ms(val, censored):
    if val is None:
        return "-"
    return f">={int(round(float(val)))}" if censored else f"{float(val):.2f}"


def _bp_run_id(profile, ip_mode, seconds, tag, engine, rep_idx=1, repeats=1):
    sec_tag = f"{int(round(float(seconds)))}s"
    base_id = f"bp-{profile}-{ip_mode}-{sec_tag}-{tag}-{engine}"
    return f"{base_id}-r{rep_idx}" if repeats > 1 else base_id


def _run_recovery_phase(
    runner,
    cfg,
    engine,
    run_dir,
    node1_ssh,
    ctl_info,
    *,
    recovery_s,
    with_benign,
    seed,
    v5_status_samples,
    v5_sources_samples,
):
    """Run post-attack clean recovery window to verify mode return & zero stuck blocks."""
    rec_s = float(recovery_s or 0.0)
    if rec_s <= 0.0:
        return {
            "recovery_s": 0.0,
            "recovery_benign_sr_pct": None,
            "recovery_final_mode": None,
            "recovery_stuck_blocks": None,
        }

    ben_sr = None
    p_rec = None
    remote_rec_job = f"/tmp/lapis_rec_job_{os.getpid()}.json"
    remote_rec_out = f"/tmp/lapis_rec_ben_{os.getpid()}.json"
    if with_benign:
        rec_job = {
            "id": f"{run_dir.name}-rec",
            "arm": "control",
            "profile": "control",
            "phase_seconds": max(1, int(rec_s)),
            "benign_pattern": "burst",
            "benign_scale": 1,
            "benign_sources": 8,
            **({"seed": int(seed) + 9001} if seed is not None else {}),
        }
        rec_job_local = run_dir / "rec-benign-job.json"
        save(rec_job_local, rec_job)
        runner.put(node1_ssh, rec_job_local, remote_rec_job)
        rec_remote = shlex.join([
            "sudo", "-n", "python3", f"{cfg['remote_dir']}/node1_gen.py",
            "benign", "--job", remote_rec_job, "--out", remote_rec_out, "--isolated-confirmed",
        ])
        p_rec = subprocess.Popen(
            ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, rec_remote],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

    final_mode = None
    final_stuck = None
    try:
        n_ticks = max(1, int(math.ceil(rec_s)))
        for sec_idx in range(1, n_ticks + 1):
            time.sleep(min(1.0, max(0.05, rec_s - (sec_idx - 1))))
            if engine in V5_ENGINE_CLI_MAP and ctl_info:
                st = _sample_v5_status(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                if st:
                    v5_status_samples.append({"t_s": sec_idx, "phase": "recovery", "status": st})
                    if "mode" in st:
                        final_mode = st["mode"]
                srcs = _sample_v5_sources(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                if srcs is not None:
                    v5_sources_samples.append({"t_s": sec_idx, "phase": "recovery", "sources": srcs})
                    final_stuck = sum(1 for r in srcs if r.get("act") in (2, "BLOCK"))
        if p_rec is not None:
            p_rec.communicate(timeout=30)
            local_rec = run_dir / "recovery_benign.json"
            runner.run(
                ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                 f"sudo -n chmod 644 {shlex.quote(remote_rec_out)} 2>/dev/null || true"],
                timeout=8,
            )
            r_get = runner.get(node1_ssh, remote_rec_out, local_rec)
            if r_get.returncode == 0 and local_rec.exists():
                ben_sum = _summarize_benign(local_rec)
                ben_sr = ben_sum.get("min_scheduled_sr_pct")
    finally:
        if p_rec is not None and p_rec.poll() is None:
            p_rec.terminate()
        if with_benign:
            runner.run(
                ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                 f"sudo -n rm -f {shlex.quote(remote_rec_job)} {shlex.quote(remote_rec_out)} 2>/dev/null || true"],
                timeout=8,
            )

    return {
        "recovery_s": rec_s,
        "recovery_benign_sr_pct": ben_sr,
        "recovery_final_mode": final_mode,
        "recovery_stuck_blocks": final_stuck,
    }


def run_one(cfg, engine, profile, target_pps, seconds, runs_dir, with_benign=True,
            *, ip_mode="shared24", rep_idx=1, repeats=1, seed=None, xdp_filter_mode=None,
            warmup_s=0.0, max_warmup_s=None, require_ml_ready=None,
            nfq_queues=2, nfq_fail_open=False, recovery_s=0.0, runner=None):
    runner = runner or lc.Runner()
    tag = "max" if target_pps <= 0 else f"pps{target_pps}"
    run_id = _bp_run_id(profile, ip_mode, seconds, tag, engine, rep_idx=rep_idx, repeats=repeats)
    run_dir = Path(runs_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    outside_if = cfg["outside"]
    inside_if = cfg["inside"]
    node1_ssh = cfg["node1"]
    node3_ssh = cfg["node3"]
    remote_dir = cfg["remote_dir"]
    eff_xdp_mode = xdp_filter_mode or ("static_ports" if ip_mode == "disjoint" else "oracle")
    is_twotier_gate = engine in TWOTIER_WARMUP_ENGINES
    eff_max_warmup_s = max(float(warmup_s), float(max_warmup_s) if max_warmup_s is not None else 60.0) if warmup_s > 0 else 0.0
    if warmup_s > 0:
        eng_seconds = seconds + float(recovery_s or 0.0) + (eff_max_warmup_s + 12.0 if is_twotier_gate else warmup_s + 8.0)
    else:
        eng_seconds = seconds + float(recovery_s or 0.0) + 4.0

    ethtool_snap = capture_ethtool_snapshot((outside_if, inside_if))
    save(run_dir / "ethtool.json", ethtool_snap)

    # Clean old state between steps (including Node 3 SIGUSR2 counter reset)
    lc.recover_between_passes(cfg, runner, cooldown_s=1.0)
    runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, "sudo -n ip neigh flush all || true"], timeout=8)
    runner.sleep(1.5)

    remote_job = f"/tmp/bp-benign-{run_id}.json"
    remote_ben_out = f"/tmp/bp-benign-out-{run_id}.json"
    remote_blast_out = f"/tmp/bp-blast-out-{run_id}.json"
    remote_warm_job = f"/tmp/bp-warm-{run_id}.json"
    remote_warm_out = f"/tmp/bp-warm-out-{run_id}.json"
    remote_warm_ext_job = f"/tmp/bp-warm-ext-{run_id}.json"
    remote_warm_ext_out = f"/tmp/bp-warm-ext-out-{run_id}.json"
    if with_benign:
        benign_job = {
            "id": run_id, "arm": "control", "profile": "control",
            "phase_seconds": max(1, int(seconds)), "benign_pattern": "burst", "benign_scale": 1, "benign_sources": 8,
            **({"seed": int(seed)} if seed is not None else {}),
        }
        local_job = run_dir / "benign-job.json"
        save(local_job, benign_job)
        runner.put(node1_ssh, local_job, remote_job)
        if warmup_s > 0:
            warm_job = {
                "id": f"{run_id}-warm", "arm": "control", "profile": "control",
                "phase_seconds": max(5, int(warmup_s)), "benign_pattern": "burst", "benign_scale": 1, "benign_sources": 8,
                **({"seed": int(seed) + 9999} if seed is not None else {}),
            }
            local_warm = run_dir / "warmup-job.json"
            save(local_warm, warm_job)
            runner.put(node1_ssh, local_warm, remote_warm_job)

    timeseries = []
    v4_pre_snap = None
    v4_diag_samples = []
    v5_pre_snap = None
    v5_status_samples = []
    v5_sources_samples = []
    ctl_info = {}
    n3_before = None
    benign_rc = None
    recovery_summary = _run_recovery_phase(
        runner, cfg, engine, run_dir, node1_ssh, ctl_info,
        recovery_s=0.0, with_benign=with_benign, seed=seed,
        v5_status_samples=v5_status_samples, v5_sources_samples=v5_sources_samples,
    )
    warmup_actual_s = 0.0
    warmup_ml_ready = 0 if engine in V5_ENGINE_CLI_MAP else None
    warmup_pop_ready_obs = 0 if engine in V5_ENGINE_CLI_MAP else None
    gate_enabled = is_twotier_gate and (bool(require_ml_ready) if require_ml_ready is not None else (warmup_s > 0))
    ml_ready_gate_ok = True
    gate_failed = False
    lapis_log_path = None
    with _activate_defense(
        engine, run_dir, outside_if, inside_if, runner, cfg["lapis_obj"], cfg["lapis_run"], eng_seconds,
        ip_mode=ip_mode, xdp_filter_mode=eff_xdp_mode, nfq_queues=nfq_queues, nfq_fail_open=nfq_fail_open,
        ctl_info=ctl_info,
    ) as (_, lapis_log):
        lapis_log_path = lapis_log
        if with_benign and warmup_s > 0:
            t_warm0 = time.monotonic()
            warm_remote = shlex.join([
                "sudo", "-n", "python3", f"{remote_dir}/node1_gen.py", "benign",
                "--job", remote_warm_job, "--out", remote_warm_out, "--isolated-confirmed",
            ])
            runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, warm_remote], timeout=int(warmup_s) + 45)
            runner.sleep(0.5)
            sim_elapsed = float(warmup_s)
            if engine in V5_ENGINE_CLI_MAP:
                st = _sample_v5_status(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                if st:
                    v5_pre_snap = st
                    warmup_ml_ready = int(st.get("ml_ready", 0))
                    warmup_pop_ready_obs = int(st.get("pop_ready_obs", 0))
                    v5_status_samples.append({"t_s": round(time.monotonic() - t_warm0, 2), "phase": "warmup", "status": st})
                if is_twotier_gate and not isinstance(runner, lc.DryRunner):
                    ext_idx = 0
                    while (
                        (warmup_ml_ready != 1 or warmup_pop_ready_obs < 128)
                        and sim_elapsed < eff_max_warmup_s
                        and (time.monotonic() - t_warm0) < eff_max_warmup_s
                    ):
                        ext_idx += 1
                        cur_elapsed = max(sim_elapsed, time.monotonic() - t_warm0)
                        slice_s = max(1, min(5, int(round(eff_max_warmup_s - cur_elapsed))))
                        ext_job = {
                            "id": f"{run_id}-warm-ext-{ext_idx}", "arm": "control", "profile": "control",
                            "phase_seconds": slice_s, "benign_pattern": "burst", "benign_scale": 1, "benign_sources": 8,
                            **({"seed": int(seed) + 10000 + ext_idx} if seed is not None else {}),
                        }
                        local_warm_ext = run_dir / "warmup-ext-job.json"
                        save(local_warm_ext, ext_job)
                        runner.put(node1_ssh, local_warm_ext, remote_warm_ext_job)
                        ext_remote = shlex.join([
                            "sudo", "-n", "python3", f"{remote_dir}/node1_gen.py", "benign",
                            "--job", remote_warm_ext_job, "--out", remote_warm_ext_out, "--isolated-confirmed",
                        ])
                        runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, ext_remote], timeout=slice_s + 45)
                        runner.sleep(0.5)
                        sim_elapsed += slice_s
                        st = _sample_v5_status(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                        if st:
                            v5_pre_snap = st
                            warmup_ml_ready = int(st.get("ml_ready", 0))
                            warmup_pop_ready_obs = int(st.get("pop_ready_obs", 0))
                            v5_status_samples.append({"t_s": round(time.monotonic() - t_warm0, 2), "phase": "warmup", "status": st})
            warmup_actual_s = round(time.monotonic() - t_warm0, 2)
        if engine in V4_ENGINE_CLI_MAP:
            v4_pre_snap = _sample_v4_state(runner, engine)
        if engine in V5_ENGINE_CLI_MAP and v5_pre_snap is None:
            v5_pre_snap = _sample_v5_status(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
            if v5_pre_snap:
                warmup_ml_ready = int(v5_pre_snap.get("ml_ready", 0))
                warmup_pop_ready_obs = int(v5_pre_snap.get("pop_ready_obs", 0))
        if gate_enabled and not isinstance(runner, lc.DryRunner) and (
            warmup_ml_ready != 1 or (warmup_pop_ready_obs or 0) < 128
        ):
            ml_ready_gate_ok = False
            gate_failed = True
        if not gate_failed:
            # Snapshot Node 3 AFTER defense activation + warmup so delta reflects measurement window only (W1-08)
            n3_before = _node3_snapshot(runner, node3_ssh, cfg["node3_state"])

            # Launch benign first so preflight READY checks settle cleanly before wire-rate burst
            p_ben = None
            if with_benign:
                ben_remote = shlex.join([
                    "sudo", "-n", "python3", f"{remote_dir}/node1_gen.py", "benign",
                    "--job", remote_job, "--out", remote_ben_out, "--isolated-confirmed",
                ])
                ben_cmd = ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, ben_remote]
                p_ben = subprocess.Popen(ben_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                time.sleep(2.5)
            blast_argv = [
                "sudo", "-n", "python3", f"{remote_dir}/burst_sender.py",
                "--iface", cfg["node1_iface"], "--dst-mac", cfg["dst_mac"],
                "--profile", profile, "--ip-mode", ip_mode,
                "--pps", str(int(target_pps)), "--seconds", str(float(seconds)),
            ]
            if seed is not None:
                blast_argv += ["--seed", str(int(seed))]
            blast_argv += ["--isolated-confirmed", "--out", remote_blast_out]
            blast_cmd = ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, shlex.join(blast_argv)]
            p_blast = subprocess.Popen(blast_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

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
                    if engine in V4_ENGINE_CLI_MAP and (sec_idx in (5, 10) or sec_idx % 15 == 0):
                        snap = _sample_v4_state(runner, engine)
                        if snap:
                            v4_diag_samples.append({"t_s": sec_idx, "classes": snap})
                    if engine in V5_ENGINE_CLI_MAP and (sec_idx in (5, 10, 15, 20) or sec_idx % 10 == 0):
                        st = _sample_v5_status(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                        if st:
                            v5_status_samples.append({"t_s": sec_idx, "status": st})
                        srcs = _sample_v5_sources(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                        if srcs is not None:
                            v5_sources_samples.append({"t_s": sec_idx, "sources": srcs})
                    prev_h, prev_out, prev_in, prev_sn, prev_mono = cur_h, cur_out, cur_in, cur_sn, cur_mono

                if engine in V5_ENGINE_CLI_MAP:
                    st = _sample_v5_status(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                    if st:
                        v5_status_samples.append({"t_s": sec_idx + 1, "phase": "post_attack", "status": st})
                    srcs = _sample_v5_sources(runner, cfg["lapis_run"], ctl_info.get("ctl_sock"))
                    if srcs is not None:
                        v5_sources_samples.append({"t_s": sec_idx + 1, "phase": "post_attack", "sources": srcs})

                blast_out, blast_err = p_blast.communicate(timeout=30)
                (run_dir / "blast-stdout.log").write_text(blast_out or "")
                if blast_err:
                    (run_dir / "blast-stderr.log").write_text(blast_err)
                if p_ben is not None:
                    ben_out, ben_err = p_ben.communicate(timeout=60)
                    benign_rc = p_ben.returncode
                    (run_dir / "ben-stdout.log").write_text(ben_out or "")
                    if ben_err:
                        (run_dir / "ben-stderr.log").write_text(ben_err)
                    if benign_rc != 0:
                        print(f"[WARN] benign exited rc={benign_rc}: {(ben_err or '')[-240:]}", file=sys.stderr)
                if float(recovery_s or 0.0) > 0.0:
                    recovery_summary = _run_recovery_phase(
                        runner, cfg, engine, run_dir, node1_ssh, ctl_info,
                        recovery_s=recovery_s, with_benign=with_benign, seed=seed,
                        v5_status_samples=v5_status_samples, v5_sources_samples=v5_sources_samples,
                    )
            finally:
                for p in (p_blast, p_ben):
                    if p is not None and p.poll() is None:
                        p.terminate()
                if (p_blast.poll() is None) or (p_ben is not None and p_ben.poll() is None):
                    runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                                "sudo -n pkill -TERM -f burst_sender.py || true; sudo -n pkill -TERM -f node1_gen.py || true"], timeout=8)

    if gate_failed:
        if v5_status_samples or v5_pre_snap or v5_sources_samples:
            with (run_dir / "v5-diag.jsonl").open("w") as f:
                if v5_pre_snap:
                    f.write(json.dumps({"t_s": 0, "phase": "pre_attack", "status": v5_pre_snap}) + "\n")
                for row in v5_status_samples:
                    f.write(json.dumps({"phase": "warmup", **row}) + "\n")
        rm_warm = ([remote_job] if with_benign else []) + ([remote_warm_job, remote_warm_out, remote_warm_ext_job, remote_warm_ext_out] if with_benign and warmup_s > 0 else [])
        if rm_warm:
            runner.run(
                ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                 "sudo -n rm -f " + " ".join(shlex.quote(p) for p in rm_warm) + " 2>/dev/null || true"],
                timeout=8,
            )
        lapis_stats = _parse_lapis_jsonl(lapis_log_path) if engine.startswith("lapis-") else None
        fail_summary = {
            "run_id": run_id,
            "engine": engine,
            "v4_engine": V4_ENGINE_CLI_MAP.get(engine),
            "profile": profile,
            "ip_mode": ip_mode,
            "warmup_s": warmup_s,
            "max_warmup_s": eff_max_warmup_s,
            "warmup_actual_s": warmup_actual_s,
            "warmup_ml_ready": warmup_ml_ready,
            "warmup_pop_ready_obs": warmup_pop_ready_obs,
            "ml_ready_gate_ok": False,
            "repeat": rep_idx,
            "seed": seed,
            "target_pps": target_pps,
            "seconds": seconds,
            "benign_valid": False,
            "benign_degraded": True,
            "benign": _empty_benign_summary(),
            "lapis": lapis_stats,
            "v5_status": _summarize_v5_status(engine, v5_pre_snap, v5_status_samples, v5_sources_samples, lapis_stats),
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        save(run_dir / "summary.json", fail_summary)
        raise RuntimeError(
            f"{engine} failed ml_ready==1 warmup gate after {warmup_actual_s}s "
            f"(ml_ready={warmup_ml_ready}, pop_ready_obs={warmup_pop_ready_obs}, max_warmup_s={eff_max_warmup_s})"
        )

    n3_after = _node3_snapshot(runner, node3_ssh, cfg["node3_state"])
    with (run_dir / "timeseries.jsonl").open("w") as f:
        for row in timeseries:
            f.write(json.dumps(row) + "\n")
    if v4_diag_samples or v4_pre_snap:
        with (run_dir / "v4-diag.jsonl").open("w") as f:
            if v4_pre_snap:
                f.write(json.dumps({"t_s": 0, "phase": "pre_attack", "classes": v4_pre_snap}) + "\n")
            for row in v4_diag_samples:
                f.write(json.dumps({"phase": "attack", **row}) + "\n")
    if v5_status_samples or v5_pre_snap or v5_sources_samples:
        with (run_dir / "v5-diag.jsonl").open("w") as f:
            if v5_pre_snap:
                f.write(json.dumps({"t_s": 0, "phase": "pre_attack", "status": v5_pre_snap}) + "\n")
            for row in v5_status_samples:
                f.write(json.dumps({"phase": "attack", **row}) + "\n")
            for row in v5_sources_samples:
                f.write(json.dumps({"kind": "sources", **row}) + "\n")

    # Fetch blast & benign JSONs (ensure root-owned remote outputs are readable)
    remote_outs = [remote_blast_out] + ([remote_ben_out] if with_benign else [])
    runner.run(
        ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
         "sudo -n chmod 644 " + " ".join(shlex.quote(p) for p in remote_outs) + " 2>/dev/null || true"],
        timeout=8,
    )
    local_blast = run_dir / "blast.json"
    runner.get(node1_ssh, remote_blast_out, local_blast)
    blast_data = json.loads(local_blast.read_text()) if local_blast.exists() else {}
    benign_summary = _empty_benign_summary()
    benign_error = None
    benign_valid = not with_benign
    if with_benign:
        local_ben = run_dir / "benign.json"
        b_get = runner.get(node1_ssh, remote_ben_out, local_ben)
        if b_get.returncode == 0 and local_ben.exists():
            try:
                benign_summary = _summarize_benign(local_ben)
                benign_valid = benign_summary.get("min_scheduled_sr_pct") is not None
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                benign_error = f"parse_benign_failed: {exc}"
                print(f"[WARN] {benign_error}", file=sys.stderr)
        else:
            benign_error = f"fetch_benign_failed: rc={b_get.returncode} {(b_get.stderr or '').strip()}"
            print(f"[WARN] {benign_error}", file=sys.stderr)

    rm_paths = (
        [remote_blast_out]
        + ([remote_job, remote_ben_out] if with_benign else [])
        + ([remote_warm_job, remote_warm_out, remote_warm_ext_job, remote_warm_ext_out] if with_benign and warmup_s > 0 else [])
    )
    runner.run(
        ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
         "sudo -n rm -f " + " ".join(shlex.quote(p) for p in rm_paths) + " 2>/dev/null || true"],
        timeout=8,
    )

    lapis_stats = _parse_lapis_jsonl(lapis_log) if engine.startswith("lapis-") else None
    baseline_diag = baselines.collect_baseline_diag(engine, run_dir / "baseline-cfg") if not engine.startswith("lapis-") and engine != "none" else None
    eng_proc = {}
    for pfile in (run_dir / "engine-proc.json", run_dir / "baseline-cfg" / "engine-proc.json"):
        if pfile.exists():
            eng_proc = json.loads(pfile.read_text())
            break

    # Aggregate 1s timeseries peaks/averages during steady window (exclude partial edge sec if >4s)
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

    offered_tx_pps = blast_data.get("achieved_pps")
    offered_l3_tx_pps = offered_tx_pps  # burst_sender sends L3 IPv4 only (0 ARP)
    rx_gap_pct = (
        round(100.0 * (float(offered_tx_pps) - rx_pps_avg) / float(offered_tx_pps), 2)
        if offered_tx_pps and float(offered_tx_pps) > 0 else None
    )
    l3_red_pct = round(100.0 * max(0.0, rx_pps_avg - fwd_pps_avg) / rx_pps_avg, 2) if rx_pps_avg > 0 else None

    ben_miss = int(benign_summary.get("generator_miss") or 0)
    ben_miss_pct = float(benign_summary.get("generator_miss_pct") or 0.0)
    benign_degraded = bool(with_benign and (not benign_valid or (benign_rc not in (None, 0)) or ben_miss_pct > 1.0))

    n3_cpu_pct = None
    if n3_before and n3_after and "cpu" in n3_before and "cpu" in n3_after:
        n3_cpu_pct = _cpu_delta_pct(n3_before["cpu"], n3_after["cpu"])["cpu_pct"]

    summary = {
        "run_id": run_id,
        "engine": engine,
        "v4_engine": V4_ENGINE_CLI_MAP.get(engine),
        "profile": profile,
        "ip_mode": ip_mode,
        "warmup_s": warmup_s,
        "max_warmup_s": eff_max_warmup_s,
        "warmup_actual_s": warmup_actual_s,
        "warmup_ml_ready": warmup_ml_ready,
        "warmup_pop_ready_obs": warmup_pop_ready_obs,
        "ml_ready_gate_ok": ml_ready_gate_ok,
        "xdp_filter_mode": eff_xdp_mode if engine == "xdp-filter" else None,
        "repeat": rep_idx,
        "seed": seed,
        "target_pps": target_pps,
        "seconds": seconds,
        "tx_packets": blast_data.get("tx_packets"),
        "tx_achieved_pps": offered_tx_pps,
        "offered_tx_pps": offered_tx_pps,
        "offered_l3_tx_pps": offered_l3_tx_pps,
        "n2_rx_pps": rx_pps_avg,
        "n2_rx_pps_avg": rx_pps_avg,
        "n2_fwd_pps_avg": fwd_pps_avg,
        "rx_gap_pct": rx_gap_pct,
        "l3_attack_reduction_pct": l3_red_pct,
        "attack_reduction_pct": l3_red_pct,
        "n2_rx_drop_virtio_incl_xdp": rx_drop_tot,
        "n2_rx_drop_tot": rx_drop_tot,
        "n2_softnet_drop_tot": softnet_drop_tot,
        "n2_softnet_squeeze_tot": softnet_sq_tot,
        "n2_cpu_avg": n2_cpu_avg,
        "n2_cpu_peak": n2_cpu_peak,
        "n2_softirq_peak": n2_sirq_peak,
        "n2_steal_peak": n2_steal_peak,
        "n3_cpu_pct": n3_cpu_pct,
        "n3_service": _summarize_node3_delta(n3_before, n3_after),
        "eng_rss_mb": round(eng_proc.get("hwm_kb", 0) / 1024.0, 1) if eng_proc else None,
        "benign_rc": benign_rc,
        "benign_valid": benign_valid,
        "benign_degraded": benign_degraded,
        "benign_error": benign_error,
        "benign_generator_miss": ben_miss,
        "benign_generator_miss_pct": ben_miss_pct,
        "benign": benign_summary,
        "lapis": lapis_stats,
        "v4_diag": _summarize_v4_diag(v4_pre_snap, v4_diag_samples),
        "v5_status": _summarize_v5_status(engine, v5_pre_snap, v5_status_samples, v5_sources_samples, lapis_stats),
        "recovery": recovery_summary,
        "baseline_diag": baseline_diag,
        "ethtool": {k: {"offloads": v.get("offloads"), "channels": v.get("channels")} for k, v in ethtool_snap.items()},
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    save(run_dir / "summary.json", summary)
    return summary


def render_markdown(rows):
    lines = [
        "| Run ID | Engine | Target PPS | Offered L3 PPS | rx_gap% | L3 Red% | N2 RX Drop (virtio+XDP) | Softnet Drop | N2 CPU Avg/Peak | N3 CPU% | Gen Miss | Sched/Sub SR% | Censored P95/P99 (ms) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|---:|---:|---|---|",
    ]
    for r in rows:
        tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
        n3c = f"{r['n3_cpu_pct']:.2f}%" if r.get("n3_cpu_pct") is not None else "-"
        rxg = f"{r['rx_gap_pct']:.2f}%" if r.get("rx_gap_pct") is not None else "-"
        l3r = f"{r['l3_attack_reduction_pct']:.2f}%" if r.get("l3_attack_reduction_pct") is not None else "-"
        ben = r.get("benign") or {}
        s_sr = ben.get("min_scheduled_sr_pct", ben.get("min_sr_pct"))
        b_sr = ben.get("min_submitted_sr_pct", s_sr)
        sr_str = f"{s_sr:.1f}%/{b_sr:.1f}%" if s_sr is not None and b_sr is not None else "-"
        p95s = format_censored_ms(ben.get("max_censored_p95_ms", ben.get("max_p95_ms")), ben.get("any_p95_censored"))
        p99s = format_censored_ms(ben.get("max_censored_p99_ms", ben.get("max_p99_ms")), ben.get("any_p99_censored"))
        gmiss = r.get("benign_generator_miss", ben.get("generator_miss", 0))
        rxd = r.get("n2_rx_drop_virtio_incl_xdp", r.get("n2_rx_drop_tot", 0))
        lines.append(
            f"| {r['run_id']} | {r['engine']} | {tgt} | {r.get('offered_l3_tx_pps', r.get('tx_achieved_pps')) or '-'} | "
            f"{rxg} | {l3r} | {rxd} | {r['n2_softnet_drop_tot']} | "
            f"{r['n2_cpu_avg']}% / {r['n2_cpu_peak']}% | {n3c} | {gmiss} | {sr_str} | {p95s} / {p99s} |"
        )
    return "\n".join(lines) + "\n"


def _mean_ci95(values):
    vals = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    if not vals:
        return None
    n = len(vals)
    sd = statistics.stdev(vals) if n >= 2 else 0.0
    t_crit = _T_CRIT_95.get(n - 1, 1.96) if n >= 2 else 0.0
    ci95 = (t_crit * sd / (n ** 0.5)) if n >= 2 else 0.0
    return {
        "n": n, "mean": round(statistics.mean(vals), 2), "median": round(statistics.median(vals), 2),
        "sd": round(sd, 2), "ci95": round(ci95, 2), "min": round(min(vals), 2), "max": round(max(vals), 2),
    }


def _aggregate_benign_per_proto(grp, stat_fn):
    extra_protos = set()
    for r in grp:
        pp = (r.get("benign") or {}).get("per_proto") or {}
        extra_protos.update(k for k in pp.keys() if k not in BENIGN_PROTOS)
    out = {}
    for proto in (*BENIGN_PROTOS, *sorted(extra_protos)):
        p_rows = []
        for r in grp:
            pr = ((r.get("benign") or {}).get("per_proto") or {}).get(proto)
            if isinstance(pr, dict):
                p_rows.append(pr)
        if not p_rows:
            continue
        out[proto] = {
            "sr_pct": stat_fn([pr.get("sr_pct", pr.get("scheduled_sr_pct")) for pr in p_rows]),
            "p99_success_ms": stat_fn([pr.get("p99_success_ms") for pr in p_rows]),
            "censored_p99_ms": stat_fn([pr.get("censored_p99_ms", pr.get("p99_ms")) for pr in p_rows]),
            "p99_censored_runs": sum(1 for pr in p_rows if pr.get("p99_right_censored")),
        }
    return out


def aggregate_breaking_repeats(rows):
    grouped = {}
    for r in rows:
        grouped.setdefault((r["profile"], r["engine"], r["target_pps"]), []).append(r)
    agg = []
    for (prof, eng, tgt), grp in sorted(grouped.items(), key=lambda it: (it[0][0], it[0][1], 10**9 if it[0][2] <= 0 else it[0][2])):
        agg.append({
            "profile": prof,
            "engine": eng,
            "target_pps": tgt,
            "repeats": len(grp),
            "tx_achieved_pps": _mean_ci95([r.get("tx_achieved_pps") for r in grp]),
            "offered_l3_tx_pps": _mean_ci95([r.get("offered_l3_tx_pps", r.get("tx_achieved_pps")) for r in grp]),
            "rx_gap_pct": _mean_ci95([r.get("rx_gap_pct") for r in grp]),
            "n2_rx_pps_avg": _mean_ci95([r.get("n2_rx_pps_avg") for r in grp]),
            "n2_fwd_pps_avg": _mean_ci95([r.get("n2_fwd_pps_avg") for r in grp]),
            "l3_attack_reduction_pct": _mean_ci95([r.get("l3_attack_reduction_pct", r.get("attack_reduction_pct")) for r in grp]),
            "attack_reduction_pct": _mean_ci95([r.get("attack_reduction_pct") for r in grp]),
            "n2_cpu_avg": _mean_ci95([r.get("n2_cpu_avg") for r in grp]),
            "n3_cpu_pct": _mean_ci95([r.get("n3_cpu_pct") for r in grp]),
            "benign_min_sr_pct": _mean_ci95([(r.get("benign") or {}).get("min_sr_pct") for r in grp]),
            "benign_min_submitted_sr_pct": _mean_ci95([(r.get("benign") or {}).get("min_submitted_sr_pct") for r in grp]),
            "benign_max_p95_ms": _mean_ci95([(r.get("benign") or {}).get("max_p95_ms") for r in grp]),
            "benign_max_p99_ms": _mean_ci95([(r.get("benign") or {}).get("max_p99_ms") for r in grp]),
            "benign_max_success_p99_ms": _mean_ci95([(r.get("benign") or {}).get("max_p99_success_ms") for r in grp]),
            "benign_any_p99_censored_runs": sum(1 for r in grp if (r.get("benign") or {}).get("any_p99_censored")),
            "per_proto": _aggregate_benign_per_proto(grp, _mean_ci95),
            "n2_softnet_drop_tot": _mean_ci95([r.get("n2_softnet_drop_tot") for r in grp]),
        })
    return agg


def render_agg_markdown(agg_rows):
    lines = [
        "| Profile | Engine | Target PPS | Runs | Offered L3 PPS | rx_gap% | L3 Red.% | N2 CPU% | N3 CPU% | Sched SR% (Mean±CI95) | Success P99 ms | Censored P99 ms | Censored Runs |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    def f(st):
        return f"{st['mean']}±{st['ci95']}" if st else "-"
    for r in agg_rows:
        tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
        cens_runs = r.get("benign_any_p99_censored_runs", 0)
        lines.append(
            f"| {r['profile']} | {r['engine']} | {tgt} | {r['repeats']} | {f(r['offered_l3_tx_pps'])} | "
            f"{f(r['rx_gap_pct'])} | {f(r['l3_attack_reduction_pct'])} | "
            f"{f(r['n2_cpu_avg'])} | {f(r['n3_cpu_pct'])} | {f(r['benign_min_sr_pct'])} | "
            f"{f(r.get('benign_max_success_p99_ms'))} | {f(r['benign_max_p99_ms'])} | {cens_runs}/{r['repeats']} |"
        )
    if any(r.get("per_proto") for r in agg_rows):
        lines.extend([
            "",
            "### Per-Protocol Benign Summary",
            "",
            "| Profile | Engine | Target PPS | Proto | SR% (Mean±CI95) | Success P99 ms | Censored P99 ms | Censored Runs |",
            "|---|---|---:|---|---:|---:|---:|---:|",
        ])
        for r in agg_rows:
            tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
            for proto, pr in (r.get("per_proto") or {}).items():
                lines.append(
                    f"| {r['profile']} | {r['engine']} | {tgt} | {proto} | {f(pr.get('sr_pct'))} | "
                    f"{f(pr.get('p99_success_ms'))} | {f(pr.get('censored_p99_ms'))} | "
                    f"{pr.get('p99_censored_runs', 0)}/{r['repeats']} |"
                )
    return "\n".join(lines) + "\n"


def _sync_node1_burst_sender(cfg, runner):
    local_gen = ROOT / "experiments" / "testbed" / "node1" / "burst_sender.py"
    remote_gen = f"{cfg['remote_dir']}/burst_sender.py"
    res = runner.put(cfg["node1"], local_gen, remote_gen)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to sync burst_sender.py to Node 1: {res.stderr}")
    local_bm = ROOT / "experiments" / "testbed" / "common" / "benchmark_metrics.py"
    remote_bm = f"{Path(cfg['remote_dir']).parent}/common/benchmark_metrics.py"
    runner.put(cfg["node1"], local_bm, remote_bm)


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engines", nargs="+", type=engine_names.normalize_lapis_engine_name,
                   default=["none", "lapis-rf", "lapis-prop-rf"])
    p.add_argument("--pps-list", nargs="+", type=int, default=[64000, 100000, 150000, 200000, 0])
    p.add_argument("--profile", choices=("syn", "udp", "mix"), default="syn")
    p.add_argument("--ip-mode", choices=("shared24", "disjoint"), default="shared24")
    p.add_argument("--xdp-filter-mode", choices=("oracle", "static_ports"), default=None)
    p.add_argument("--warmup-s", type=float, default=0.0, help="Pre-attack clean benign warmup seconds (RFC 9411)")
    p.add_argument("--max-warmup-s", type=float, default=None,
                   help="Maximum pre-attack warmup seconds for ML readiness polling (default: max(warmup_s, 60.0) when warmup_s > 0, else 0.0)")
    gate_grp = p.add_mutually_exclusive_group()
    gate_grp.add_argument("--require-ml-ready", dest="require_ml_ready", action="store_true", default=None,
                          help="Fail closed if lapis-two-tier-rule/shadow does not reach ml_ready==1 during warmup (default: auto when warmup_s > 0)")
    gate_grp.add_argument("--no-require-ml-ready", dest="require_ml_ready", action="store_false",
                          help="Disable fail-closed ml_ready==1 warmup gate")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--seed-base", type=int, default=None)
    p.add_argument("--seconds", type=float, default=15.0)
    p.add_argument("--recovery-s", type=float, default=0.0, help="Post-attack clean recovery seconds (RFC 9411 ramp-down/recovery)")
    p.add_argument("--shuffle-engines", action="store_true", help="Randomize engine order per repeat (seeded)")
    p.add_argument("--nfq-queues", type=int, default=2, help="NFQ queue count for Suricata/Snort3 fanout")
    p.add_argument("--nfq-fail-open", action="store_true", help="Enable NFQ fail-open/bypass (default: fail-closed)")
    p.add_argument("--allow-monitoring", action="store_true", help="Bypass monitoring-stopped preflight check")
    p.add_argument("--no-benign", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--runs-dir", type=Path, default=ROOT / "eval_results" / "eval_breaking_point")
    p.add_argument("--isolated-confirmed", action="store_true")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.repeats < 1:
        raise SystemExit("--repeats must be >= 1")
    if os.geteuid() == 0:
        raise SystemExit(
            "Do NOT run with `sudo python3` (root lacks SSH keys to Node 1/3 and creates root-owned files). "
            "Run `sudo -v && python3 ...` as a normal unprivileged user instead."
        )
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to run without --isolated-confirmed")

    if subprocess.run(["sudo", "-n", "true"]).returncode != 0:
        raise SystemExit("All engines require passwordless sudo (`sudo -n true`).")
    check_monitoring_stopped(allow_monitoring=args.allow_monitoring)

    lock_fd = os.open(TESTBED_LOCK_PATH, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    lock_f = os.fdopen(lock_fd, "a")
    try:
        try:
            fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(f"Another LAPIS testbed benchmark is already running ({TESTBED_LOCK_PATH})! Refusing to collide.")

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

        _sync_node1_burst_sender(cfg, lc.Runner())
        args.runs_dir = args.runs_dir.resolve()
        args.runs_dir.mkdir(parents=True, exist_ok=True)
        summary_json = args.runs_dir / "breaking_summary.json"
        existing = {}
        if args.resume and summary_json.exists():
            for row in json.loads(summary_json.read_text()):
                old_rid = row.get("run_id") if isinstance(row, dict) else None
                if old_rid and _resume_row_valid(row, args.runs_dir / old_rid, args):
                    existing[engine_names.canonicalize_lapis_run_id(old_rid)] = row

        seed_base = args.seed_base if args.seed_base is not None else (6001 if args.repeats > 1 else None)
        for rep_idx in range(1, args.repeats + 1):
            rep_seed = (seed_base + rep_idx - 1) if seed_base is not None else None
            eng_order = list(args.engines)
            if args.shuffle_engines:
                random.Random((rep_seed or 7000) + rep_idx * 97).shuffle(eng_order)
            for pps in args.pps_list:
                for eng in eng_order:
                    tag = "max" if pps <= 0 else f"pps{pps}"
                    rid = _bp_run_id(args.profile, args.ip_mode, args.seconds, tag, eng, rep_idx=rep_idx, repeats=args.repeats)
                    if args.resume and rid in existing:
                        continue
                    row = run_one(
                        cfg, eng, args.profile, pps, args.seconds, args.runs_dir,
                        with_benign=not args.no_benign, ip_mode=args.ip_mode,
                        rep_idx=rep_idx, repeats=args.repeats, seed=rep_seed,
                        xdp_filter_mode=args.xdp_filter_mode, warmup_s=args.warmup_s,
                        max_warmup_s=args.max_warmup_s, require_ml_ready=args.require_ml_ready,
                        nfq_queues=args.nfq_queues, nfq_fail_open=args.nfq_fail_open,
                        recovery_s=args.recovery_s,
                    )
                    existing[row["run_id"]] = row
                    rows = sorted(
                        existing.values(),
                        key=lambda r: (r["profile"], 10**9 if r["target_pps"] <= 0 else r["target_pps"], r["engine"], r.get("repeat") or 1),
                    )
                    save(summary_json, rows)
                    (args.runs_dir / "breaking_summary.md").write_text(render_markdown(rows))
                    if args.repeats > 1:
                        agg = aggregate_breaking_repeats(rows)
                        save(args.runs_dir / "breaking_agg_summary.json", agg)
                        (args.runs_dir / "breaking_agg_summary.md").write_text(render_agg_markdown(agg))
                    print(json.dumps({
                        "run_id": row["run_id"], "repeat": rep_idx, "offered_l3_pps": row["offered_l3_tx_pps"],
                        "rx_gap_pct": row["rx_gap_pct"], "l3_red_pct": row["l3_attack_reduction_pct"],
                        "n2_cpu": row["n2_cpu_avg"], "benign_sr": row["benign"]["min_scheduled_sr_pct"],
                        "benign_censored_p99_ms": row["benign"]["max_censored_p99_ms"],
                        "benign_max_success_p99_ms": row["benign"].get("max_p99_success_ms"),
                        "benign_degraded": row["benign_degraded"],
                    }), flush=True)
    finally:
        lock_f.close()


if __name__ == "__main__":
    main()

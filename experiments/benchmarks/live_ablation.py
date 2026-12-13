#!/usr/bin/env python3
"""Phase 3 Live 3-VM Targeted Ablation Harness for LAPIS v5 (ABI 15).

Compares 3 engines apples-to-apples over real 3-VM traffic (Node 1 -> Node 2 -> Node 3):
  - lapis-macro-only-rule : --v5-mode macro-only --macro-engine rule
  - lapis-two-tier-rule   : --v5-mode two-tier --macro-engine rule (plus per-source LODA)
  - xdpfw            : external XDP per-IP static rate limiter (ip_pps=100, no_stats=true)

Scenarios (paired seeds 8001..8003, n=3 repeats):
  - s1_lowrate_pulsing : 16 verified low-rate pulsing bots (<= Power User rate) + 16 benign IPs
  - s2_shared24_mixed  : 16 verified bots + 16 benign IPs colocated in 192.168.10.0/24
  - s3_benign_stress   : 0 bots; Power User 4x + Cron Size Shift + Diurnal Ramp + Flash Crowd (90s)

Supports `--dry-run`, `--resume`, dynamic `ml_ready == 1` (`pop_ready_obs >= 128`) warmup gate,
1 Hz `lapisctl` + `bpftool v5_src_state` telemetry, and automatic monitoring stop/restore.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node1"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
import ablation_gen as v5gen  # noqa: E402
from experiments.benchmarks import engine_names  # noqa: E402
from experiments.benchmarks import baselines  # noqa: E402
from labutil import read_proc_stat, save  # noqa: E402

ENGINES = ("none", "lapis-macro-only-rule", "lapis-two-tier-rule", "xdpfw")
DEFAULT_ENGINES = ("lapis-macro-only-rule", "lapis-two-tier-rule", "xdpfw")
SCENARIOS = v5gen.SCENARIOS
MONITORING_SERVICES = ("grafana-server", "prometheus", "prometheus-node-exporter")
TESTBED_LOCK_PATH = "/tmp/lapis_testbed.lock"


@contextmanager
def _acquire_testbed_lock(lock_path: str | Path | None = None):
    path = str(lock_path if lock_path is not None else TESTBED_LOCK_PATH)
    lock_fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    lock_f = os.fdopen(lock_fd, "a")
    try:
        try:
            fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(
                f"Another LAPIS testbed benchmark is already running ({path})! Refusing to collide."
            )
        yield lock_f
    finally:
        try:
            fcntl.flock(lock_f, fcntl.LOCK_UN)
        finally:
            lock_f.close()

# struct v5_src_state (16 bytes): cusum(u32), wins_seen(u32), last_score(u16), last_max_z(u16),
# action(u8), calm(u8), abstained(u8), updated_pop(u8)
_V5_SRC_STATE_STRUCT = struct.Struct("<IIHHBBBB")
_ACTION_NAMES = {0: "pass", 1: "probation", 2: "block"}

BENIGN_IP_SET = set(v5gen.ALL_BENIGN_16_IPS) | set(v5gen.FLASH_CROWD_IPS)
BOT_IP_SET = set(v5gen.BOT_IPS)


def parse_v5_status(text: str) -> dict:
    out = {"raw": text.strip()}
    if not text or not text.strip().startswith("OK"):
        return out
    for tok in text.strip().split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            if v.isdigit():
                out[k] = int(v)
            else:
                out[k] = v
    return out


def parse_v5_sources(text: str) -> list[dict]:
    rows = []
    if not text or not text.strip().startswith("OK"):
        return rows
    for line in text.splitlines()[1:]:
        line = line.strip()
        if not line or line in ("(none)", "(truncated)"):
            continue
        item = {}
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                item[k] = int(v) if v.isdigit() else v
        if "ip" in item:
            rows.append(item)
    return rows


def _decode_bpftool_bytes(val) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, list):
        return bytes(int(x, 16) if isinstance(x, str) else (int(x) & 0xFF) for x in val)
    return b""


def parse_bpftool_v5_src_state(json_text: str) -> dict[str, dict]:
    """Decode `bpftool map dump name v5_src_state -j` into {ip_str: state_dict}."""
    if not json_text or not json_text.strip():
        return {}
    try:
        entries = json.loads(json_text)
    except json.JSONDecodeError:
        return {}
    out: dict[str, dict] = {}
    for item in entries:
        if not isinstance(item, dict):
            continue
        if "formatted" in item and isinstance(item["formatted"], dict):
            fmt = item["formatted"]
            k_int = int(fmt.get("key", 0))
            ip_str = socket.inet_ntoa(struct.pack("<I", k_int))
            val = fmt.get("value") or {}
            act_i = int(val.get("action", 0))
            out[ip_str] = {
                "cusum": int(val.get("cusum", 0)),
                "wins_seen": int(val.get("wins_seen", 0)),
                "last_score": int(val.get("last_score", 0)),
                "last_max_z": int(val.get("last_max_z", 0)),
                "action": _ACTION_NAMES.get(act_i, str(act_i)),
                "action_id": act_i,
                "calm": int(val.get("calm", 0)),
                "abstained": int(val.get("abstained", 0)),
                "updated_pop": int(val.get("updated_pop", 0)),
            }
        else:
            kb = _decode_bpftool_bytes(item.get("key"))
            vb = _decode_bpftool_bytes(item.get("value"))
            if len(kb) < 4 or len(vb) < _V5_SRC_STATE_STRUCT.size:
                continue
            ip_str = socket.inet_ntoa(kb[:4])
            cusum, wins, score, max_z, act_i, calm, abst, upd = _V5_SRC_STATE_STRUCT.unpack_from(vb, 0)
            out[ip_str] = {
                "cusum": cusum,
                "wins_seen": wins,
                "last_score": score,
                "last_max_z": max_z,
                "action": _ACTION_NAMES.get(act_i, str(act_i)),
                "action_id": act_i,
                "calm": calm,
                "abstained": abst,
                "updated_pop": upd,
            }
    return out


def cpu_busy_pct(before: dict | None, after: dict | None) -> float | None:
    if not before or not after:
        return None
    b_tot = sum(int(v) for v in before.values() if isinstance(v, (int, float)))
    a_tot = sum(int(v) for v in after.values() if isinstance(v, (int, float)))
    dt = a_tot - b_tot
    if dt <= 0:
        return None
    b_idle = int(before.get("idle", 0)) + int(before.get("iowait", 0))
    a_idle = int(after.get("idle", 0)) + int(after.get("iowait", 0))
    d_idle = max(0, a_idle - b_idle)
    return round(100.0 * max(0.0, (dt - d_idle) / dt), 2)


def _node3_bot_rx(snap: dict | None) -> int:
    if not snap:
        return 0
    total = 0
    for svc, peers in (snap.get("services") or {}).items():
        if not isinstance(peers, dict):
            continue
        for ip, cnts in peers.items():
            if ip in BOT_IP_SET and isinstance(cnts, dict):
                total += int(cnts.get("received", 0)) + int(cnts.get("served", 0))
    return total


def _lapisctl(runner: lc.Runner, ctl_bin: str, sock_path: str, *cmd_args: str) -> str:
    r = runner.run(["sudo", "-n", ctl_bin, "--socket", sock_path, "--timeout", "3000", *cmd_args], timeout=6)
    return r.stdout if r.returncode == 0 else ""


def _cleanup_node2_engines(runner: lc.Runner, outside_if: str, pin_dir: str):
    runner.run(["sudo", "-n", "pkill", "-TERM", "-f", "build/lapis_run"], timeout=10)
    runner.run(["sudo", "-n", "pkill", "-TERM", "-f", "loader/xdpfw"], timeout=10)
    runner.sleep(0.5)
    runner.run(["sudo", "-n", "pkill", "-KILL", "-f", "build/lapis_run"], timeout=10)
    runner.run(["sudo", "-n", "pkill", "-KILL", "-f", "loader/xdpfw"], timeout=10)
    xdp_loader = ROOT / "third_party" / "xdp_tools" / "xdp-loader" / "xdp-loader"
    if xdp_loader.is_file():
        runner.run(["sudo", "-n", str(xdp_loader), "unload", "-a", outside_if], timeout=10)
    runner.run(["sudo", "-n", "ip", "link", "set", "dev", outside_if, "xdp", "off"], timeout=10)
    runner.run(["sudo", "-n", "rm", "-rf", pin_dir], timeout=10)


def _set_monitoring(runner: lc.Runner, action: str, dry_run: bool = False):
    if dry_run:
        return
    runner.run(["sudo", "-n", "systemctl", action, *MONITORING_SERVICES], timeout=30)


def _node3_reset_and_snap(cfg: dict, runner: lc.Runner, dest: Path, reset: bool = False) -> dict | None:
    if reset:
        runner.ssh(cfg["node3"], ["sudo", "-n", "pkill", "-USR2", "-f", "node3_service.py"], timeout=10)
        runner.sleep(0.3)
    runner.ssh(cfg["node3"], ["sudo", "-n", "pkill", "-USR1", "-f", "node3_service.py"], timeout=10)
    runner.sleep(0.25)
    r = runner.get(cfg["node3"], cfg["node3_state"], str(dest))
    if r.returncode != 0 or not dest.is_file():
        return None
    try:
        return json.loads(dest.read_text(encoding="utf-8"))
    except Exception:
        return None


def _parse_lapis_events(jsonl_path: Path, sustain_start_t: float | None) -> dict:
    """Parse EV_V5_SRC and EV_WINDOW events from lapis.jsonl."""
    bots_prob: set[str] = set()
    bots_blk: set[str] = set()
    bot_first_blk_t: dict[str, float] = {}
    benign_prob: set[str] = set()
    benign_blk: set[str] = set()
    benign_fp_events: list[dict] = []
    window_events = 0
    invalid_windows = 0
    first_t = None

    if not jsonl_path.is_file():
        return {
            "bots_probation": 0, "bots_blocked": 0, "bot_ttd_median_s": None, "bot_ttd_first_s": None,
            "benign_false_prob": 0, "benign_false_blk": 0, "benign_fp_events": [],
            "window_events": 0, "invalid_windows": 0,
        }

    for line in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        et = ev.get("ev")
        t_val = ev.get("t")
        if first_t is None and isinstance(t_val, (int, float)):
            first_t = float(t_val)
        if et == "window":
            window_events += 1
            if int(ev.get("valid", 1)) == 0:
                invalid_windows += 1
        elif et == "v5_src":
            ip = ev.get("src_ip", "")
            act = ev.get("src_action", "")
            if ip in BOT_IP_SET:
                if act in ("probation", "block"):
                    bots_prob.add(ip)
                if act == "block":
                    bots_blk.add(ip)
                    if ip not in bot_first_blk_t and isinstance(t_val, (int, float)):
                        bot_first_blk_t[ip] = float(t_val)
            elif ip in BENIGN_IP_SET:
                if act in ("probation", "block"):
                    benign_prob.add(ip)
                    benign_fp_events.append(ev)
                if act == "block":
                    benign_blk.add(ip)

    ttds = []
    if sustain_start_t is not None:
        for ip, bt in bot_first_blk_t.items():
            dt = bt - sustain_start_t
            if dt >= -1.0:
                ttds.append(max(0.0, dt))
    return {
        "bots_probation": len(bots_prob),
        "bots_blocked": len(bots_blk),
        "bot_ttd_median_s": round(statistics.median(ttds), 2) if ttds else None,
        "bot_ttd_first_s": round(min(ttds), 2) if ttds else None,
        "benign_false_prob": len(benign_prob),
        "benign_false_blk": len(benign_blk),
        "benign_fp_events": benign_fp_events,
        "window_events": window_events,
        "invalid_windows": invalid_windows,
    }


def _run_single(
    cfg: dict,
    scenario: str,
    engine: str,
    repeat: int,
    seed: int,
    args,
    run_dir: Path,
    runner: lc.Runner,
) -> dict:
    engine = engine_names.canonical_lapis_engine_name(engine)
    run_dir.mkdir(parents=True, exist_ok=True)
    run_id = f"{scenario}__{engine}__r{repeat}_s{seed}"
    sustain_s = args.s3_sustain_s if scenario == "s3_benign_stress" else args.sustain_s
    recovery_s = args.recovery_s

    if args.dry_run:
        res = {
            "run_id": run_id,
            "scenario": scenario,
            "engine": engine,
            "repeat": repeat,
            "seed": seed,
            "dry_run": True,
            "valid": True,
            "gen_miss": 0,
            "sustain_s": sustain_s,
            "recovery_s": recovery_s,
        }
        save(run_dir / "result.json", res)
        return res

    outside_if = cfg["outside"]
    inside_if = cfg["inside"]
    pin_dir = "/sys/fs/bpf/lapis/abi15"
    ctl_dir = Path(tempfile.mkdtemp(prefix="lapis-p3-ctl-"))
    ctl_sock = str(ctl_dir / "ctl.sock")
    lapis_log = run_dir / "lapis.jsonl"
    ctl_bin = str(ROOT / "build" / "lapisctl")

    _cleanup_node2_engines(runner, outside_if, pin_dir)

    # Reset Node 3 counters before run
    _node3_reset_and_snap(cfg, runner, run_dir / "node3_init.json", reset=True)

    # Remove stale trigger file on Node 1
    remote_trigger = f"/tmp/v5_ablation_{run_id}.go"
    remote_out = f"/tmp/v5_ablation_{run_id}.json"
    runner.ssh(cfg["node1"], ["rm", "-f", remote_trigger, remote_out], timeout=10)

    engine_proc = None
    xdpfw_cm = None
    n1_proc = None
    status_samples = []
    sources_samples = []
    max_benign_loda = 0
    max_benign_detail: dict | None = None
    src_state_peak: dict[str, dict] = {}
    warmup_ml_ready = 0
    warmup_pop_ready_obs = 0
    warmup_actual_s = 0.0
    sustain_start_mono_lapis: float | None = None
    n2_cpu_start = None
    n2_cpu_end = None
    n3_sustain_start = None
    n3_sustain_end = None

    try:
        # 1. Start engine on Node 2
        if engine in ("lapis-macro-only-rule", "lapis-two-tier-rule"):
            v5_mode = "two-tier" if engine == "lapis-two-tier-rule" else "macro-only"
            cmd = [
                "sudo", "-n", cfg["lapis_run"], cfg["lapis_obj"], outside_if, inside_if, str(lapis_log),
                "--enforce", "--v5-mode", v5_mode, "--macro-engine", "rule", "--replace-log",
                "--control-socket", ctl_sock, "--pin-dir", pin_dir,
            ]
            engine_proc = runner.popen(cmd, stderr_path=run_dir / "lapis_stderr.txt")
            # Wait for control socket to respond
            ready = lc.wait_for(
                lambda: _lapisctl(runner, ctl_bin, ctl_sock, "GET", "v5-status").startswith("OK"),
                timeout=15.0, runner=runner, step=0.25,
            )
            if not ready:
                raise RuntimeError(f"{engine} failed to start or answer GET v5-status")
            # Ensure fresh baseline
            if engine == "lapis-two-tier-rule":
                _lapisctl(runner, ctl_bin, ctl_sock, "SET", "v5-rebaseline")
        elif engine == "xdpfw":
            xdpfw_cm = baselines.activate_baseline(
                "xdpfw", run_dir, outside_if, inside_if, runner,
                protected_ip=cfg["protected_ip"], dry_run=False,
            )
            xdpfw_cm.__enter__()
        elif engine == "none":
            pass
        else:
            raise ValueError(f"unsupported engine: {engine}")

        # 2. Launch Node 1 generator asynchronously (starts benign immediately, waits for trigger)
        n1_cmd = [
            "sudo", "-n", "python3", f"{cfg['remote_dir']}/ablation_gen.py", "run",
            "--scenario", scenario,
            "--dst-ip", cfg["protected_ip"],
            "--seed", str(seed),
            "--max-warmup-s", str(args.max_warmup_s),
            "--sustain-s", str(sustain_s),
            "--recovery-s", str(recovery_s),
            "--s1-bot-pps", str(args.s1_bot_pps),
            "--s2-bot-pps", str(args.s2_bot_pps),
            "--trigger-file", remote_trigger,
            "--out", remote_out,
        ]
        n1_ssh_argv = ["ssh", *runner.SSH_OPTS, "--", cfg["node1"], shlex.join(n1_cmd)]
        n1_proc = runner.popen(n1_ssh_argv, stdout_path=run_dir / "n1_stdout.txt", stderr_path=run_dir / "n1_stderr.txt")

        # 3. Dynamic Pre-Attack Warmup Gate
        t_warm0 = time.monotonic()
        if engine == "lapis-two-tier-rule":
            while (time.monotonic() - t_warm0) < args.max_warmup_s:
                st = parse_v5_status(_lapisctl(runner, ctl_bin, ctl_sock, "GET", "v5-status"))
                warmup_ml_ready = int(st.get("ml_ready", 0))
                warmup_pop_ready_obs = int(st.get("pop_ready_obs", 0))
                status_samples.append({"t_rel": round(time.monotonic() - t_warm0, 2), "phase": "warmup", **st})
                if warmup_ml_ready == 1 and warmup_pop_ready_obs >= 128 and (time.monotonic() - t_warm0) >= args.min_warmup_s:
                    break
                runner.sleep(1.0)
        else:
            # Paired warmup duration for macro-only and xdpfw
            while (time.monotonic() - t_warm0) < args.min_warmup_s:
                if engine == "lapis-macro-only-rule":
                    st = parse_v5_status(_lapisctl(runner, ctl_bin, ctl_sock, "GET", "v5-status"))
                    status_samples.append({"t_rel": round(time.monotonic() - t_warm0, 2), "phase": "warmup", **st})
                runner.sleep(1.0)
        warmup_actual_s = round(time.monotonic() - t_warm0, 2)

        # 4. Snapshot pre-sustain state & trigger sustain phase on Node 1
        n3_sustain_start = _node3_reset_and_snap(cfg, runner, run_dir / "node3_sustain_start.json", reset=False)
        n2_cpu_start = read_proc_stat()
        # Capture lapis monotonic clock timestamp right at sustain start
        if engine in ("lapis-macro-only-rule", "lapis-two-tier-rule"):
            sustain_start_mono_lapis = time.clock_gettime(time.CLOCK_MONOTONIC)
        runner.ssh(cfg["node1"], ["touch", remote_trigger], timeout=10)
        t_sus0 = time.monotonic()

        # 5. Poll 1 Hz telemetry during sustain + recovery
        total_post_warm = sustain_s + recovery_s
        sustain_snapped = False
        poll_idx = 0
        while True:
            elapsed = time.monotonic() - t_sus0
            if not sustain_snapped and elapsed >= sustain_s:
                n2_cpu_end = read_proc_stat()
                n3_sustain_end = _node3_reset_and_snap(cfg, runner, run_dir / "node3_sustain_end.json", reset=False)
                sustain_snapped = True

            if n1_proc.poll() is not None and elapsed >= total_post_warm - 1.0:
                break
            if elapsed > total_post_warm + 30.0:
                break

            ph = "sustain" if elapsed < sustain_s else "recovery"
            # Poll every 5s during sustain/recovery to avoid inflating Node 2 CPU% with sudo forks
            # (exact millisecond transitions are recorded in lapis.jsonl via BPF ringbuf).
            if poll_idx % 5 == 0 and engine in ("lapis-macro-only-rule", "lapis-two-tier-rule"):
                st = parse_v5_status(_lapisctl(runner, ctl_bin, ctl_sock, "GET", "v5-status"))
                status_samples.append({"t_rel": round(elapsed, 2), "phase": ph, **st})
                if engine == "lapis-two-tier-rule":
                    srcs = parse_v5_sources(_lapisctl(runner, ctl_bin, ctl_sock, "GET", "v5-sources"))
                    if srcs:
                        sources_samples.append({"t_rel": round(elapsed, 2), "phase": ph, "sources": srcs})
                    dump = runner.run(["sudo", "-n", "/usr/sbin/bpftool", "-j", "map", "dump", "pinned", f"{pin_dir}/v5_src_state"], timeout=5)
                    if dump.returncode != 0:
                        dump = runner.run(["sudo", "-n", "/usr/sbin/bpftool", "-j", "map", "dump", "name", "v5_src_state"], timeout=5)
                    if dump.returncode == 0:
                        smap = parse_bpftool_v5_src_state(dump.stdout)
                        for ip_s, st_d in smap.items():
                            prev = src_state_peak.get(ip_s)
                            if prev is None or st_d["last_score"] > prev["last_score"] or st_d["action_id"] > prev["action_id"]:
                                src_state_peak[ip_s] = {**st_d, "t_rel": round(elapsed, 2), "phase": ph}
                            if ip_s in BENIGN_IP_SET and st_d["last_score"] > max_benign_loda:
                                max_benign_loda = st_d["last_score"]
                                max_benign_detail = {"ip": ip_s, "t_rel": round(elapsed, 2), "phase": ph, **st_d}
            poll_idx += 1
            runner.sleep(1.0)

        if not sustain_snapped:
            n2_cpu_end = read_proc_stat()
            n3_sustain_end = _node3_reset_and_snap(cfg, runner, run_dir / "node3_sustain_end.json", reset=False)

        # Wait for Node 1 process to exit cleanly
        try:
            n1_rc = n1_proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            n1_proc.terminate()
            n1_rc = -1

        # Fetch Node 1 output JSON
        n1_local = run_dir / "node1_gen.json"
        get_r = runner.get(cfg["node1"], remote_out, str(n1_local))
        gen_miss = 0 if (n1_rc == 0 and get_r.returncode == 0 and n1_local.is_file()) else 1
        n1_data = json.loads(n1_local.read_text(encoding="utf-8")) if n1_local.is_file() else {}
    finally:
        if n1_proc is not None and n1_proc.poll() is None:
            n1_proc.terminate()
        if xdpfw_cm is not None:
            try:
                xdpfw_cm.__exit__(None, None, None)
            except Exception:
                pass
        if engine_proc is not None and engine_proc.poll() is None:
            runner.run(["sudo", "-n", "kill", "-TERM", str(engine_proc.pid)], timeout=5)
            try:
                engine_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                runner.run(["sudo", "-n", "kill", "-KILL", str(engine_proc.pid)], timeout=5)
        _cleanup_node2_engines(runner, outside_if, pin_dir)
        runner.run(["sudo", "-n", "chmod", "-R", "a+rX", str(run_dir)], timeout=10)
        runner.ssh(cfg["node1"], ["rm", "-f", remote_trigger, remote_out], timeout=10)
        shutil.rmtree(ctl_dir, ignore_errors=True)
        if ctl_dir.exists():
            runner.run(["sudo", "-n", "rm", "-rf", str(ctl_dir)], timeout=5)

    # Save telemetry artifacts
    save(run_dir / "v5_status_1hz.json", status_samples)
    save(run_dir / "v5_sources_1hz.json", sources_samples)
    save(run_dir / "v5_src_state_peak.json", src_state_peak)

    # Parse lapis.jsonl events
    ev_stats = _parse_lapis_events(lapis_log, sustain_start_mono_lapis)

    # Extract benign sustain metrics
    ben_sustain = ((n1_data.get("benign") or {}).get("by_phase") or {}).get("sustain") or {}
    ben_normal = ben_sustain.get("normal") or {}
    ben_power = ben_sustain.get("power_user") or {}
    ben_all = ben_sustain.get("all_benign") or {}

    # Bot reduction % from Node 3 victim-side ground truth
    bot_info = n1_data.get("bots") or {}
    bot_tx = int(bot_info.get("total_tx_pkts", 0))
    n3_bot_delta = max(0, _node3_bot_rx(n3_sustain_end) - _node3_bot_rx(n3_sustain_start))
    bot_red_pct = round(100.0 * max(0.0, 1.0 - n3_bot_delta / bot_tx), 2) if bot_tx > 0 else None

    # CPU % on Node 2 and Node 3 during sustain
    n2_cpu = cpu_busy_pct(n2_cpu_start, n2_cpu_end)
    n3_cpu = cpu_busy_pct(
        (n3_sustain_start or {}).get("cpu"),
        (n3_sustain_end or {}).get("cpu"),
    )

    # Validity check
    valid_reasons = []
    if gen_miss:
        valid_reasons.append("gen_miss=1")
    if engine == "lapis-two-tier-rule" and warmup_ml_ready != 1:
        valid_reasons.append(f"ml_ready={warmup_ml_ready} (pop={warmup_pop_ready_obs})")
    if not ben_all or int(ben_all.get("attempted", 0)) < 50:
        valid_reasons.append("insufficient_benign_ops")

    result = {
        "run_id": run_id,
        "scenario": scenario,
        "engine": engine,
        "repeat": repeat,
        "seed": seed,
        "valid": len(valid_reasons) == 0,
        "invalid_reasons": valid_reasons,
        "gen_miss": gen_miss,
        "warmup": {
            "actual_s": warmup_actual_s,
            "ml_ready": warmup_ml_ready,
            "pop_ready_obs": warmup_pop_ready_obs,
        },
        "bots": {
            "count": int(bot_info.get("count", 0)),
            "verified_handshake_count": int(bot_info.get("verified_handshake_count", 0)),
            "n1_tx_pkts": bot_tx,
            "n3_rx_pkts": n3_bot_delta,
            "bot_red_pct": bot_red_pct,
            "client_drop_pct": bot_info.get("client_drop_pct"),
            "bots_probation": ev_stats["bots_probation"],
            "bots_blocked": ev_stats["bots_blocked"],
            "bot_ttd_median_s": ev_stats["bot_ttd_median_s"],
            "bot_ttd_first_s": ev_stats["bot_ttd_first_s"],
        },
        "benign_sustain": {
            "normal_sr_pct": ben_normal.get("sr_pct"),
            "power_user_sr_pct": ben_power.get("sr_pct"),
            "all_benign_sr_pct": ben_all.get("sr_pct"),
            "censored_p95_ms": ben_all.get("censored_p95_ms"),
            "censored_p99_ms": ben_all.get("censored_p99_ms"),
            "by_group": ben_sustain,
            "benign_false_prob": ev_stats["benign_false_prob"],
            "benign_false_blk": ev_stats["benign_false_blk"],
            "max_loda_score_benign": max_benign_loda if engine == "lapis-two-tier-rule" else None,
            "max_loda_benign_detail": max_benign_detail,
            "benign_fp_events": ev_stats["benign_fp_events"],
        },
        "resources": {
            "n2_cpu_pct": n2_cpu,
            "n3_cpu_pct": n3_cpu,
            "window_events": ev_stats["window_events"],
            "invalid_windows": ev_stats["invalid_windows"],
        },
    }
    save(run_dir / "result.json", result)
    return result


def _stat_agg(vals: list[float]) -> dict | None:
    clean = [float(v) for v in vals if v is not None and math.isfinite(float(v))]
    if not clean:
        return None
    n = len(clean)
    mean = statistics.mean(clean)
    sd = statistics.stdev(clean) if n > 1 else 0.0
    med = statistics.median(clean)
    # 95% CI (t_{0.975, df=n-1} approx: 4.303 for n=3, 12.706 for n=2, 1.96 for large n)
    t_crit = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776}.get(n, 1.96)
    ci95 = (t_crit * sd / math.sqrt(n)) if n > 1 else 0.0
    return {
        "n": n,
        "mean": round(mean, 2),
        "sd": round(sd, 2),
        "ci95": round(ci95, 2),
        "median": round(med, 2),
        "min": round(min(clean), 2),
        "max": round(max(clean), 2),
    }


def aggregate_results(rows: list[dict]) -> dict:
    grouped: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        grouped.setdefault((r["scenario"], r["engine"]), []).append(r)

    summary = {}
    for (sc, eng), items in sorted(grouped.items()):
        valid_items = [x for x in items if x.get("valid")]
        summary[f"{sc}__{eng}"] = {
            "scenario": sc,
            "engine": eng,
            "total_runs": len(items),
            "valid_runs": len(valid_items),
            "gen_miss_total": sum(int(x.get("gen_miss", 0)) for x in items),
            "warmup_s": _stat_agg([(x.get("warmup") or {}).get("actual_s") for x in valid_items]),
            "warmup_pop_obs": _stat_agg([(x.get("warmup") or {}).get("pop_ready_obs") for x in valid_items]),
            "bots_probation": _stat_agg([(x.get("bots") or {}).get("bots_probation") for x in valid_items]),
            "bots_blocked": _stat_agg([(x.get("bots") or {}).get("bots_blocked") for x in valid_items]),
            "bot_ttd_median_s": _stat_agg([(x.get("bots") or {}).get("bot_ttd_median_s") for x in valid_items]),
            "bot_red_pct": _stat_agg([(x.get("bots") or {}).get("bot_red_pct") for x in valid_items]),
            "benign_normal_sr_pct": _stat_agg([(x.get("benign_sustain") or {}).get("normal_sr_pct") for x in valid_items]),
            "benign_power_sr_pct": _stat_agg([(x.get("benign_sustain") or {}).get("power_user_sr_pct") for x in valid_items]),
            "benign_all_sr_pct": _stat_agg([(x.get("benign_sustain") or {}).get("all_benign_sr_pct") for x in valid_items]),
            "benign_false_prob": _stat_agg([(x.get("benign_sustain") or {}).get("benign_false_prob") for x in valid_items]),
            "benign_false_blk": _stat_agg([(x.get("benign_sustain") or {}).get("benign_false_blk") for x in valid_items]),
            "max_loda_score_benign": _stat_agg([(x.get("benign_sustain") or {}).get("max_loda_score_benign") for x in valid_items]),
            "censored_p99_ms": _stat_agg([(x.get("benign_sustain") or {}).get("censored_p99_ms") for x in valid_items]),
            "n2_cpu_pct": _stat_agg([(x.get("resources") or {}).get("n2_cpu_pct") for x in valid_items]),
            "n3_cpu_pct": _stat_agg([(x.get("resources") or {}).get("n3_cpu_pct") for x in valid_items]),
        }
    return summary


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="LAPIS v5 Phase 3 Live 3-VM Targeted Ablation Harness")
    p.add_argument("--out-dir", default=str(ROOT / "experiments/results/final_eval" / "phase3_live_ablation"))
    p.add_argument("--scenarios", default=",".join(SCENARIOS))
    p.add_argument("--engines", default=",".join(DEFAULT_ENGINES))
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--base-seed", type=int, default=8001)
    p.add_argument("--min-warmup-s", type=float, default=12.0)
    p.add_argument("--max-warmup-s", type=float, default=60.0)
    p.add_argument("--sustain-s", type=float, default=60.0)
    p.add_argument("--s3-sustain-s", type=float, default=90.0)
    p.add_argument("--recovery-s", type=float, default=20.0)
    p.add_argument("--s1-bot-pps", type=int, default=28)
    p.add_argument("--s2-bot-pps", type=int, default=180)
    p.add_argument("--resume", action="store_true")
    p.add_argument("--manage-monitoring", action="store_true", default=True)
    p.add_argument("--no-manage-monitoring", dest="manage_monitoring", action="store_false")
    p.add_argument("--dry-run", action="store_true")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    engines = [
        engine_names.normalize_lapis_engine_name(e.strip())
        for e in args.engines.split(",")
        if e.strip()
    ]
    for s in scenarios:
        if s not in SCENARIOS:
            raise SystemExit(f"unknown scenario: {s}")
    for e in engines:
        if e not in ENGINES:
            raise SystemExit(f"unknown engine: {e}")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    runner = lc.DryRunner() if args.dry_run else lc.Runner()
    raw_env = env.load_env(str(ROOT / "experiments" / "testbed" / "config.env"))
    cfg = {
        "node1": raw_env.get("LAPIS_NODE1_SSH", "fxz@10.0.0.101"),
        "node3": raw_env.get("LAPIS_NODE3_SSH", "fxz@10.0.0.103"),
        "node1_iface": raw_env.get("LAPIS_NODE1_IFACE", "ens21"),
        "outside": raw_env.get("LAPIS_NODE2_OUTSIDE_IF", "ens18"),
        "inside": raw_env.get("LAPIS_NODE2_INSIDE_IF", "ens20"),
        "protected_ip": raw_env.get("LAPIS_PROTECTED_IP", "192.168.20.3"),
        "remote_dir": raw_env.get("LAPIS_REMOTE_DIR", str(ROOT / "experiments" / "testbed" / "node1")),
        "lapis_obj": raw_env.get("LAPIS_OBJ", str(ROOT / "build" / "lapis.bpf.o")),
        "lapis_run": raw_env.get("LAPIS_RUN_BIN", str(ROOT / "build" / "lapis_run")),
        "node3_state": raw_env.get("LAPIS_NODE3_STATE", "/run/lapis-node3.json"),
    }

    print(f"[{datetime.now(timezone.utc).isoformat()}] Phase 3 Live Ablation starting: "
          f"scenarios={scenarios} engines={engines} repeats={args.repeats} dry_run={args.dry_run}", flush=True)

    rows = []
    with _acquire_testbed_lock():
        try:
            if not args.dry_run:
                # Sync generator to Node 1 and setup IP aliases idempotently
                runner.put(cfg["node1"], str(ROOT / "experiments" / "testbed" / "node1" / "ablation_gen.py"),
                           f"{cfg['remote_dir']}/ablation_gen.py")
                r_up = runner.ssh(cfg["node1"], [
                    "python3", f"{cfg['remote_dir']}/ablation_gen.py", "setup-ips", "--iface", cfg["node1_iface"],
                ], timeout=30)
                if r_up.returncode != 0:
                    raise RuntimeError(f"Node 1 setup-ips failed: {r_up.stderr.strip()}")
                print(f"[setup-ips] {r_up.stdout.strip()}", flush=True)

                if args.manage_monitoring:
                    print("[monitoring] stopping grafana-server, prometheus, prometheus-node-exporter", flush=True)
                    _set_monitoring(runner, "stop", dry_run=False)

            for repeat in range(1, args.repeats + 1):
                seed = args.base_seed + (repeat - 1)
                for sc in scenarios:
                    for eng in engines:
                        run_id = f"{sc}__{eng}__r{repeat}_s{seed}"
                        run_dir = out_dir / "runs" / run_id
                        res_path = run_dir / "result.json"
                        if args.resume and res_path.is_file():
                            try:
                                prev = json.loads(res_path.read_text(encoding="utf-8"))
                                if prev.get("valid"):
                                    print(f"[resume-skip] {run_id} (valid=True)", flush=True)
                                    rows.append(prev)
                                    continue
                            except Exception:
                                pass
                        print(f"[run] {run_id} ...", flush=True)
                        t0 = time.monotonic()
                        res = _run_single(cfg, sc, eng, repeat, seed, args, run_dir, runner)
                        dt = round(time.monotonic() - t0, 1)
                        rows.append(res)
                        print(f"[done] {run_id} ({dt}s) valid={res.get('valid')} "
                              f"bots_blk={(res.get('bots') or {}).get('bots_blocked')} "
                              f"bot_red={(res.get('bots') or {}).get('bot_red_pct')}% "
                              f"ben_sr={(res.get('benign_sustain') or {}).get('all_benign_sr_pct')}% "
                              f"fb={(res.get('benign_sustain') or {}).get('benign_false_blk')}", flush=True)
                        # Write incremental summary after each run
                        save(out_dir / "summary.json", {
                            "generated_at": datetime.now(timezone.utc).isoformat(),
                            "config": vars(args),
                            "runs": rows,
                            "aggregate": aggregate_results(rows),
                        })
                        if not args.dry_run:
                            runner.sleep(3.0)
        finally:
            if not args.dry_run:
                runner.ssh(cfg["node1"], [
                    "python3", f"{cfg['remote_dir']}/ablation_gen.py", "cleanup-ips", "--iface", cfg["node1_iface"],
                ], timeout=30)
                if args.manage_monitoring:
                    print("[monitoring] restoring grafana-server, prometheus, prometheus-node-exporter", flush=True)
                    _set_monitoring(runner, "start", dry_run=False)

    agg = aggregate_results(rows)
    final_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": vars(args),
        "runs": rows,
        "aggregate": agg,
    }
    save(out_dir / "summary.json", final_payload)
    print(f"[{datetime.now(timezone.utc).isoformat()}] Phase 3 Live Ablation finished: "
          f"{sum(1 for r in rows if r.get('valid'))}/{len(rows)} valid", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

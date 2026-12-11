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
import math
import os
from pathlib import Path
import random
import shlex
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
from labutil import read_host_metrics, read_proc_tree_stats, save  # noqa: E402
from experiments.benchmarks import baselines, breaking_point as bp  # noqa: E402
from experiments.benchmarks import paced_eval as v4pe  # noqa: E402

DEFAULT_ENGINES = (
    "none",
    "xdp-filter", "ebpf-firewall", "xdpfw",
    "lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp",
    "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp",
    "nftables", "suricata", "snort3",
)
V4_ENGINE_CLI_MAP = {
    "lapis-r-plus": "r-plus",
    "lapis-v4-dt": "dt",
    "lapis-v4-rf": "rf",
    "lapis-v4-mlp": "mlp",
    "lapis-v4a-hst": "hst",
    "lapis-v4a-loda": "loda",
}
V4_ENGINES = tuple(V4_ENGINE_CLI_MAP.keys())
V5_ENGINE_CLI_MAP = bp.V5_ENGINE_CLI_MAP
V5_ENGINES = tuple(bp.engine_names.LAPIS_ENGINE_SPECS)
GENERIC_ENGINES = (
    "lapis-generic-r", "lapis-generic-dt", "lapis-generic-rf", "lapis-generic-mlp",
    "lapis-generic-prop-dt", "lapis-generic-prop-rf", "lapis-generic-prop-mlp",
)
ALL_ENGINES = ("observe", *V5_ENGINES, *V4_ENGINES, *GENERIC_ENGINES, *DEFAULT_ENGINES)
CLS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")

# Two-sided Student-t 95% critical values by degrees of freedom (df = n - 1).
_T_CRIT_95 = {
    1: 12.7062, 2: 4.3027, 3: 3.1824, 4: 2.7764, 5: 2.5706,
    6: 2.4469, 7: 2.3646, 8: 2.3060, 9: 2.2622, 10: 2.2281,
}


def _build_lapis_cmd(engine, outside_if, inside_if, lapis_obj, lapis_run, log_path, ctl_sock, seconds,
                     *, cfg_path=None, audit_path=None):
    """Build the `lapis_run` command line for LAPIS v5 (ABI 15) or legacy v2/v3/v4 engines."""
    is_obs = (engine == "observe" or engine == "lapis-observe")
    is_generic = "generic-" in engine
    v5_spec = V5_ENGINE_CLI_MAP.get(engine)
    if v5_spec is not None:
        v5_mode, macro_eng = v5_spec
        cmd = [
            "/usr/bin/timeout", "-s", "INT", str(int(seconds + 15)),
            "sudo", "-n", lapis_run, lapis_obj, outside_if, inside_if, str(log_path),
            "--v5-mode", v5_mode, "--macro-engine", macro_eng,
            "--seconds", str(int(seconds + 8)),
            "--control-socket", str(ctl_sock),
        ]
        if cfg_path is not None:
            cmd += ["--config", str(cfg_path)]
        if audit_path is not None:
            cmd += ["--audit", str(audit_path)]
        if not is_obs:
            cmd.append("--enforce")
        if is_generic:
            cmd.append("--generic")
        return cmd
    v4_cli = V4_ENGINE_CLI_MAP.get(engine)
    if v4_cli is not None:
        model = "r"
    else:
        model = "r" if is_obs else engine.replace("lapis-generic-", "").replace("lapis-", "")
    cmd = [
        "/usr/bin/timeout", "-s", "INT", str(int(seconds + 15)),
        "sudo", "-n", lapis_run, lapis_obj, outside_if, inside_if, str(log_path),
        "--model", model, "--seconds", str(int(seconds + 8)),
        "--control-socket", str(ctl_sock),
    ]
    if cfg_path is not None:
        cmd += ["--config", str(cfg_path)]
    if audit_path is not None:
        cmd += ["--audit", str(audit_path)]
    if v4_cli is not None:
        cmd += ["--v4-engine", v4_cli]
    if not is_obs:
        cmd.append("--enforce")
    if is_generic:
        cmd.append("--generic")
    return cmd


def _configure_lapis_disjoint_allow(runner, lapis_run, ctl_sock):
    """Allow RFC 6890/2544 198.18.0.0/16 through LAPIS bogon_src via async COMMIT+CONFIRM (ABI 10 intact)."""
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
        raise RuntimeError(f"lapisctl SET allow failed: {(res_set.stdout or '').strip()} {(res_set.stderr or '').strip()}")
    res_com = runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "COMMIT"], timeout=10)
    if res_com.returncode != 0:
        raise RuntimeError(f"lapisctl COMMIT failed: {(res_com.stdout or '').strip()} {(res_com.stderr or '').strip()}")
    if is_dry:
        runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "CONFIRM"], timeout=10)
        runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "GET", "running-config"], timeout=10)
        return
    # COMMIT may run asynchronously ("OK preparing-commit"): poll CONFIRM until the trial activates and confirms.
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
        raise RuntimeError(f"lapisctl CONFIRM never succeeded after COMMIT ({res_com.stdout.strip()}): {last_cfm}")
    res_rc = runner.run(["sudo", "-n", lapisctl, "--socket", str(ctl_sock), "GET", "running-config"], timeout=10)
    rc_txt = res_rc.stdout or ""
    if res_rc.returncode != 0 or "198.18.0.0" not in rc_txt or "255.255.0.0" not in rc_txt:
        raise RuntimeError(f"allow_0 198.18.0.0/255.255.0.0 missing from running-config after CONFIRM: {rc_txt[:300]}")


_sample_v4_state = bp._sample_v4_state
_summarize_v4_diag = bp._summarize_v4_diag
_sample_v5_status = bp._sample_v5_status
_sample_v5_sources = bp._sample_v5_sources
_summarize_v5_status = bp._summarize_v5_status
_summarize_node3_delta = bp._summarize_node3_delta


@contextmanager
def _activate_engine(engine, run_dir, outside_if, inside_if, runner, lapis_obj, lapis_run, seconds,
                     *, ip_mode="shared24", xdp_filter_mode="oracle", nfq_queues=2, nfq_fail_open=False,
                     ctl_info=None):
    """Start the selected defense engine (or observe/none) cleanly and tear it down on exit."""
    if engine == "none":
        yield None, None
        return
    if engine == "observe" or engine.startswith("lapis-"):
        log_path = Path(run_dir) / "lapis-events.jsonl"
        log_path.unlink(missing_ok=True)
        import tempfile
        ctl_dir = Path(tempfile.mkdtemp(prefix="lapis-ctl-"))
        ctl_sock = ctl_dir / "ctl.sock"
        if ctl_info is not None:
            ctl_info["ctl_sock"] = ctl_sock
        use_tmp_cfg = (ip_mode == "disjoint") or (engine in V5_ENGINE_CLI_MAP)
        cfg_path = (ctl_dir / "lapis.conf") if use_tmp_cfg else None
        audit_path = (ctl_dir / "audit.log") if use_tmp_cfg else None
        cmd = _build_lapis_cmd(
            engine, outside_if, inside_if, lapis_obj, lapis_run, log_path, ctl_sock, seconds,
            cfg_path=cfg_path, audit_path=audit_path,
        )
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
            bp._stop_proc(runner, proc)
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
    local_gen = ROOT / "experiments" / "testbed" / "node1" / "multi_attack_gen.py"
    remote_gen = f"{cfg['remote_dir']}/multi_attack_gen.py"
    res = runner.put(cfg["node1"], local_gen, remote_gen)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to sync multi_attack_gen.py to Node 1: {res.stderr}")
    local_bm = ROOT / "experiments" / "testbed" / "common" / "benchmark_metrics.py"
    remote_bm = f"{Path(cfg['remote_dir']).parent}/common/benchmark_metrics.py"
    runner.put(cfg["node1"], local_bm, remote_bm)


def _resume_row_valid(row, run_dir, args):
    if not isinstance(row, dict) or not row.get("run_id"):
        return False
    ben_ok = args.no_benign or (
        bool(row.get("benign_valid", True))
        and (row.get("benign") or {}).get("min_sr_pct") is not None
    )
    if row.get("raw_tx_packets") is None or not ben_ok:
        return False
    return bp._resume_gate_ok(row, run_dir, args)


def _run_id(tag, engine, rep_idx=None, repeats=1):
    base = f"multi5-{tag}-{engine}"
    return f"{base}-r{rep_idx}" if repeats > 1 and rep_idx is not None else base


def run_one(cfg, engine, target_pps, seconds, runs_dir, *,
            morph_min_s=5.0, morph_max_s=10.0, ip_rot_min_s=0.3, ip_rot_max_s=1.8,
            with_benign=True, no_dns=False, seed=None, rep_idx=1, repeats=1,
            ip_mode="shared24", disjoint_ips=4096, warmup_s=0.0, max_warmup_s=None,
            require_ml_ready=None, xdp_filter_mode=None,
            nfq_queues=2, nfq_fail_open=False, recovery_s=0.0, runner=None):
    runner = runner or lc.Runner()
    tag = "max" if target_pps <= 0 else f"pps{target_pps}"
    run_id = _run_id(tag, engine, rep_idx=rep_idx, repeats=repeats)
    run_dir = Path(runs_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    outside_if = cfg["outside"]
    inside_if = cfg["inside"]
    node1_ssh = cfg["node1"]
    node3_ssh = cfg["node3"]
    remote_dir = cfg["remote_dir"]
    eff_xdp_mode = xdp_filter_mode or ("static_ports" if ip_mode == "disjoint" else "oracle")
    is_twotier_gate = engine in bp.TWOTIER_WARMUP_ENGINES
    eff_max_warmup_s = max(float(warmup_s), float(max_warmup_s) if max_warmup_s is not None else 60.0) if warmup_s > 0 else 0.0
    if warmup_s > 0:
        eng_seconds = seconds + float(recovery_s or 0.0) + (eff_max_warmup_s + 12.0 if is_twotier_gate else warmup_s + 8.0)
    else:
        eng_seconds = seconds + float(recovery_s or 0.0)

    ethtool_snap = bp.capture_ethtool_snapshot((outside_if, inside_if))
    save(run_dir / "ethtool.json", ethtool_snap)

    lc.recover_between_passes(cfg, runner, cooldown_s=1.0)
    runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh, "sudo -n ip neigh flush all || true"], timeout=8)
    runner.sleep(1.5)

    remote_job = f"/tmp/multi5-benign-{run_id}.json"
    remote_ben_cfg = f"/tmp/multi5-benign-cfg-{run_id}.json"
    remote_ben_out = f"/tmp/multi5-benign-out-{run_id}.json"
    remote_atk_out = f"/tmp/multi5-atk-out-{run_id}.json"
    remote_warm_job = f"/tmp/multi5-warm-{run_id}.json"
    remote_warm_out = f"/tmp/multi5-warm-out-{run_id}.json"
    remote_warm_ext_job = f"/tmp/multi5-warm-ext-{run_id}.json"
    remote_warm_ext_out = f"/tmp/multi5-warm-ext-out-{run_id}.json"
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
        benign_cfg = {
            "server": env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3"),
            "iface": env.get_env("LAPIS_NODE1_BENIGN_IFACE", cfg["node1_iface"]),
            "ssh_key": env.get_env("LAPIS_BENIGN_SSH_KEY", str(Path.home() / ".ssh/xdp_lab_ed25519")),
            "known_hosts": env.get_env("LAPIS_BENIGN_KNOWN_HOSTS", str(Path.home() / ".ssh/known_hosts")),
            "cafile": env.get_env("LAPIS_BENIGN_CAFILE", str(Path.home() / "lapis-lab/cert.pem")),
        }
        local_ben_cfg = run_dir / "benign-cfg.json"
        save(local_ben_cfg, benign_cfg)
        runner.put(node1_ssh, local_ben_cfg, remote_ben_cfg)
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
    recovery_summary = bp._run_recovery_phase(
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
    with _activate_engine(
        engine, run_dir, outside_if, inside_if, runner, cfg["lapis_obj"], cfg["lapis_run"], eng_seconds,
        ip_mode=ip_mode, xdp_filter_mode=eff_xdp_mode, nfq_queues=nfq_queues, nfq_fail_open=nfq_fail_open,
        ctl_info=ctl_info,
    ) as (_, lapis_log):
        lapis_log_path = lapis_log
        if with_benign and warmup_s > 0:
            t_warm0 = time.monotonic()
            warm_remote = shlex.join([
                "sudo", "-n", "python3", f"{remote_dir}/node1_gen.py", "benign",
                "--job", remote_warm_job, "--benign-cfg", remote_ben_cfg,
                "--out", remote_warm_out, "--isolated-confirmed",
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
                            "--job", remote_warm_ext_job, "--benign-cfg", remote_ben_cfg,
                            "--out", remote_warm_ext_out, "--isolated-confirmed",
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
            n3_before = bp._node3_snapshot(runner, node3_ssh, cfg["node3_state"])

            p_ben = None
            if with_benign:
                ben_remote = shlex.join([
                    "sudo", "-n", "python3", f"{remote_dir}/node1_gen.py", "benign",
                    "--job", remote_job, "--benign-cfg", remote_ben_cfg,
                    "--out", remote_ben_out, "--isolated-confirmed",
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
                "--ip-mode", ip_mode, "--disjoint-ips", str(int(disjoint_ips)),
                "--morph-min-s", str(float(morph_min_s)), "--morph-max-s", str(float(morph_max_s)),
                "--ip-rot-min-s", str(float(ip_rot_min_s)), "--ip-rot-max-s", str(float(ip_rot_max_s)),
            ]
            if no_dns:
                atk_argv.append("--no-dns")
            else:
                # W1-06: require live DNS reflectors by default so silent dns_direct fallback never occurs
                atk_argv.append("--require-dns")
            if seed is not None:
                atk_argv += ["--seed", str(int(seed))]
            atk_argv += ["--isolated-confirmed", "--out", remote_atk_out]
            p_atk = subprocess.Popen(
                ["ssh", "-o", "BatchMode=yes", "--", node1_ssh, shlex.join(atk_argv)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )

            prev_h = read_host_metrics()
            first_out = prev_out = bp._read_iface_stats(outside_if)
            first_in = prev_in = bp._read_iface_stats(inside_if)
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

                atk_out, atk_err = p_atk.communicate(timeout=30)
                (run_dir / "atk-stdout.log").write_text(atk_out or "")
                if atk_err:
                    (run_dir / "atk-stderr.log").write_text(atk_err)
                if p_atk.returncode != 0:
                    raise RuntimeError(f"multi_attack_gen.py failed (rc={p_atk.returncode}): {(atk_err or '')[-300:]}")
                if p_ben is not None:
                    ben_out, ben_err = p_ben.communicate(timeout=60)
                    benign_rc = p_ben.returncode
                    (run_dir / "ben-stdout.log").write_text(ben_out or "")
                    if ben_err:
                        (run_dir / "ben-stderr.log").write_text(ben_err)
                    if benign_rc != 0:
                        print(f"[WARN] benign exited rc={benign_rc}: {(ben_err or '')[-240:]}", file=sys.stderr)
                if float(recovery_s or 0.0) > 0.0:
                    recovery_summary = bp._run_recovery_phase(
                        runner, cfg, engine, run_dir, node1_ssh, ctl_info,
                        recovery_s=recovery_s, with_benign=with_benign, seed=seed,
                        v5_status_samples=v5_status_samples, v5_sources_samples=v5_sources_samples,
                    )
            finally:
                for p in (p_atk, p_ben):
                    if p is not None and p.poll() is None:
                        p.terminate()
                if (p_atk.poll() is None) or (p_ben is not None and p_ben.poll() is None):
                    runner.run(["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
                                "sudo -n pkill -TERM -f multi_attack_gen.py || true; sudo -n pkill -TERM -f node1_gen.py || true"], timeout=8)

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
        is_lapis = (engine == "observe" or engine.startswith("lapis-"))
        lapis_stats = _parse_lapis_5class(lapis_log_path) if is_lapis else None
        fail_summary = {
            "run_id": run_id,
            "engine": engine,
            "v4_engine": V4_ENGINE_CLI_MAP.get(engine),
            "v5_mode": V5_ENGINE_CLI_MAP[engine][0] if engine in V5_ENGINE_CLI_MAP else None,
            "macro_engine": V5_ENGINE_CLI_MAP[engine][1] if engine in V5_ENGINE_CLI_MAP else None,
            "ip_mode": ip_mode,
            "disjoint_ips": disjoint_ips if ip_mode == "disjoint" else len(range(10, 60)) + len(range(120, 255)),
            "warmup_s": warmup_s,
            "max_warmup_s": eff_max_warmup_s,
            "warmup_actual_s": warmup_actual_s,
            "warmup_ml_ready": warmup_ml_ready,
            "warmup_pop_ready_obs": warmup_pop_ready_obs,
            "ml_ready_gate_ok": False,
            "repeat": rep_idx,
            "target_pps": target_pps,
            "seconds": seconds,
            "seed": seed,
            "benign_valid": False,
            "benign_degraded": True,
            "benign": bp._empty_benign_summary(),
            "lapis": lapis_stats,
            "v5_status": _summarize_v5_status(engine, v5_pre_snap, v5_status_samples, v5_sources_samples, lapis_stats),
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        save(run_dir / "summary.json", fail_summary)
        raise RuntimeError(
            f"{engine} failed ml_ready==1 warmup gate after {warmup_actual_s}s "
            f"(ml_ready={warmup_ml_ready}, pop_ready_obs={warmup_pop_ready_obs}, max_warmup_s={eff_max_warmup_s})"
        )

    n3_after = bp._node3_snapshot(runner, node3_ssh, cfg["node3_state"])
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

    remote_outs = [remote_atk_out] + ([remote_ben_out] if with_benign else [])
    runner.run(
        ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
         "sudo -n chmod 644 " + " ".join(shlex.quote(p) for p in remote_outs) + " 2>/dev/null || true"],
        timeout=8,
    )

    local_atk = run_dir / "attack.json"
    runner.get(node1_ssh, remote_atk_out, local_atk)
    atk_data = json.loads(local_atk.read_text()) if local_atk.exists() else {}
    if not no_dns and atk_data.get("dns_direct"):
        raise RuntimeError("Unexpected dns_direct=true fallback despite --require-dns")

    benign_summary = bp._empty_benign_summary()
    benign_error = None
    benign_valid = not with_benign
    if with_benign:
        local_ben = run_dir / "benign.json"
        b_get = runner.get(node1_ssh, remote_ben_out, local_ben)
        if b_get.returncode == 0 and local_ben.exists():
            try:
                benign_summary = bp._summarize_benign(local_ben)
                benign_valid = benign_summary.get("min_scheduled_sr_pct") is not None
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                benign_error = f"parse_benign_failed: {exc}"
                print(f"[WARN] {benign_error}", file=sys.stderr)
        else:
            benign_error = f"fetch_benign_failed: rc={b_get.returncode} {(b_get.stderr or '').strip()}"
            print(f"[WARN] {benign_error}", file=sys.stderr)

    # Clean up Node 1 temporary run files after fetching
    rm_paths = (
        [remote_atk_out]
        + ([remote_job, remote_ben_out] if with_benign else [])
        + ([remote_warm_job, remote_warm_out, remote_warm_ext_job, remote_warm_ext_out] if with_benign and warmup_s > 0 else [])
    )
    runner.run(
        ["ssh", "-o", "BatchMode=yes", "--", node1_ssh,
         "sudo -n rm -f " + " ".join(shlex.quote(p) for p in rm_paths) + " 2>/dev/null || true"],
        timeout=8,
    )

    is_lapis = (engine == "observe" or engine.startswith("lapis-"))
    lapis_stats = _parse_lapis_5class(lapis_log) if is_lapis else None
    baseline_diag = baselines.collect_baseline_diag(engine, run_dir / "baseline-cfg") if (not is_lapis and engine != "none") else None
    eng_proc = {}
    for pfile in (run_dir / "engine-proc.json", run_dir / "baseline-cfg" / "engine-proc.json"):
        if pfile.exists():
            eng_proc = json.loads(pfile.read_text())
            break

    core = timeseries[1:-1] if len(timeseries) > 4 else timeseries
    n2_cpu_avg = round(sum(r["n2_cpu_pct"] for r in core) / max(1, len(core)), 2)
    n2_cpu_peak = max((r["n2_cpu_pct"] for r in core), default=0.0)
    n2_softirq_avg = round(sum(r["n2_softirq_pct"] for r in core) / max(1, len(core)), 2)
    n2_steal_avg = round(sum(r["n2_steal_pct"] for r in core) / max(1, len(core)), 2)
    n2_mem_pct_avg = round(sum(r["n2_mem_pct"] for r in core) / max(1, len(core)), 2)
    rx_pps_avg = round(sum(r["outside_rx_pps"] for r in core) / max(1, len(core)), 1)
    fwd_pps_avg = round(sum(r["inside_tx_pps"] for r in core) / max(1, len(core)), 1)
    n2_rx_packets_tot = max(0, prev_out["rx_packets"] - first_out["rx_packets"])
    n2_fwd_packets_tot = max(0, prev_in["tx_packets"] - first_in["tx_packets"])
    rx_drop_tot = sum(r["outside_rx_drop_s"] for r in timeseries)
    softnet_drop_tot = sum(r["softnet_drop_s"] for r in timeseries)

    # W1-04: Separate total offered, L3-only offered (excluding L2 non-routable ARP per RFC 826),
    # pre-DUT rx_gap_pct (RFC 9411 §4), and L3-only attack reduction (so engine=none is ~0%).
    dur_s = float(atk_data.get("duration_s") or seconds or 1.0)
    raw_tx_pkts = atk_data.get("raw_tx_packets")
    raw_cls_exact = atk_data.get("raw_class_exact") or {}
    arp_tx_pkts = int(
        (raw_cls_exact.get("arp") or {}).get("packets")
        or (atk_data.get("raw_class_counts_approx") or {}).get("arp")
        or 0
    )
    dns_q_tx = int((atk_data.get("dns") or {}).get("dns_queries_tx") or 0)
    dns_refl_pkts = dns_q_tx if not atk_data.get("dns_direct") else 0
    offered_tx_pkts = (int(raw_tx_pkts) + dns_refl_pkts) if raw_tx_pkts is not None else None
    offered_tx_pps = round(offered_tx_pkts / max(1e-9, dur_s), 1) if offered_tx_pkts is not None else None
    arp_tx_pps = round(arp_tx_pkts / max(1e-9, dur_s), 1)
    offered_l3_tx_pkts = max(0, offered_tx_pkts - arp_tx_pkts) if offered_tx_pkts is not None else None
    offered_l3_tx_pps = round(offered_l3_tx_pkts / max(1e-9, dur_s), 1) if offered_l3_tx_pkts is not None else None
    rx_gap_pct = (
        round(100.0 * (offered_tx_pps - rx_pps_avg) / offered_tx_pps, 2)
        if offered_tx_pps and offered_tx_pps > 0 else None
    )
    l3_frac = (offered_l3_tx_pkts / offered_tx_pkts) if (offered_tx_pkts and offered_tx_pkts > 0) else 1.0
    n2_rx_l3_pps = round(rx_pps_avg * l3_frac, 1)
    l3_attack_reduction_pct = (
        round(100.0 * max(0.0, n2_rx_l3_pps - fwd_pps_avg) / n2_rx_l3_pps, 2)
        if n2_rx_l3_pps > 0 else None
    )
    attack_reduction_pct = round(100.0 * max(0.0, rx_pps_avg - fwd_pps_avg) / rx_pps_avg, 2) if rx_pps_avg > 0 else None

    ben_miss = int(benign_summary.get("generator_miss") or 0)
    ben_miss_pct = float(benign_summary.get("generator_miss_pct") or 0.0)
    benign_degraded = bool(with_benign and (not benign_valid or (benign_rc not in (None, 0)) or ben_miss_pct > 1.0))

    n3_cpu_pct = None
    if n3_before and n3_after and "cpu" in n3_before and "cpu" in n3_after:
        n3_cpu_pct = bp._cpu_delta_pct(n3_before["cpu"], n3_after["cpu"])["cpu_pct"]

    summary = {
        "run_id": run_id,
        "engine": engine,
        "v4_engine": V4_ENGINE_CLI_MAP.get(engine),
        "v5_mode": V5_ENGINE_CLI_MAP[engine][0] if engine in V5_ENGINE_CLI_MAP else None,
        "macro_engine": V5_ENGINE_CLI_MAP[engine][1] if engine in V5_ENGINE_CLI_MAP else None,
        "ip_mode": ip_mode,
        "disjoint_ips": disjoint_ips if ip_mode == "disjoint" else len(range(10, 60)) + len(range(120, 255)),
        "warmup_s": warmup_s,
        "max_warmup_s": eff_max_warmup_s,
        "warmup_actual_s": warmup_actual_s,
        "warmup_ml_ready": warmup_ml_ready,
        "warmup_pop_ready_obs": warmup_pop_ready_obs,
        "ml_ready_gate_ok": ml_ready_gate_ok,
        "xdp_filter_mode": eff_xdp_mode if engine == "xdp-filter" else None,
        "repeat": rep_idx,
        "target_pps": target_pps,
        "seconds": seconds,
        "seed": atk_data.get("seed", seed),
        "raw_tx_packets": raw_tx_pkts,
        "raw_tx_pps": atk_data.get("raw_achieved_pps"),
        "arp_tx_packets": arp_tx_pkts,
        "arp_tx_pps": arp_tx_pps,
        "offered_tx_packets": offered_tx_pkts,
        "offered_tx_pps": offered_tx_pps,
        "offered_l3_tx_packets": offered_l3_tx_pkts,
        "offered_l3_tx_pps": offered_l3_tx_pps,
        "dns_direct": bool(atk_data.get("dns_direct")),
        "dns_queries_tx": dns_q_tx,
        "morph_epochs": atk_data.get("morph_epochs"),
        "ip_rotations": atk_data.get("ip_rotations"),
        "n2_rx_packets_tot": n2_rx_packets_tot,
        "n2_fwd_packets_tot": n2_fwd_packets_tot,
        "n2_rx_pps": rx_pps_avg,
        "n2_rx_pps_avg": rx_pps_avg,
        "n2_rx_l3_pps": n2_rx_l3_pps,
        "n2_fwd_pps_avg": fwd_pps_avg,
        "rx_gap_pct": rx_gap_pct,
        "l3_attack_reduction_pct": l3_attack_reduction_pct,
        "attack_reduction_pct": attack_reduction_pct,
        "n2_rx_drop_virtio_incl_xdp": rx_drop_tot,
        "n2_rx_drop_tot": rx_drop_tot,
        "n2_softnet_drop_tot": softnet_drop_tot,
        "n2_cpu_avg": n2_cpu_avg,
        "n2_cpu_peak": n2_cpu_peak,
        "n2_softirq_avg": n2_softirq_avg,
        "n2_steal_avg": n2_steal_avg,
        "n2_mem_pct_avg": n2_mem_pct_avg,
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


def _mean_sd(values):
    vals = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    if not vals:
        return None
    n = len(vals)
    sd = statistics.stdev(vals) if n >= 2 else 0.0
    t_crit = _T_CRIT_95.get(n - 1, 1.96) if n >= 2 else 0.0
    ci95 = (t_crit * sd / (n ** 0.5)) if n >= 2 else 0.0
    return {
        "n": n,
        "mean": round(statistics.mean(vals), 2),
        "median": round(statistics.median(vals), 2),
        "sd": round(sd, 2),
        "ci95": round(ci95, 2),
        "min": round(min(vals), 2),
        "max": round(max(vals), 2),
    }


def aggregate_repeats(rows):
    """Aggregate per-repeat multi_attack_bench summaries into mean ± sd / median / 95% CI per (engine, target_pps)."""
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
            "offered_l3_tx_pps": _mean_sd([r.get("offered_l3_tx_pps") for r in grp]),
            "rx_gap_pct": _mean_sd([r.get("rx_gap_pct") for r in grp]),
            "n2_rx_pps_avg": _mean_sd([r.get("n2_rx_pps_avg") for r in grp]),
            "n2_fwd_pps_avg": _mean_sd([r.get("n2_fwd_pps_avg") for r in grp]),
            "l3_attack_reduction_pct": _mean_sd([r.get("l3_attack_reduction_pct", r.get("attack_reduction_pct")) for r in grp]),
            "attack_reduction_pct": _mean_sd([r.get("attack_reduction_pct") for r in grp]),
            "n2_cpu_avg": _mean_sd([r.get("n2_cpu_avg") for r in grp]),
            "n2_softirq_avg": _mean_sd([r.get("n2_softirq_avg") for r in grp]),
            "n2_mem_pct_avg": _mean_sd([r.get("n2_mem_pct_avg") for r in grp]),
            "n3_cpu_pct": _mean_sd([r.get("n3_cpu_pct") for r in grp]),
            "benign_min_sr_pct": _mean_sd([(r.get("benign") or {}).get("min_sr_pct") for r in grp]),
            "benign_min_submitted_sr_pct": _mean_sd([(r.get("benign") or {}).get("min_submitted_sr_pct") for r in grp]),
            "benign_max_p95_ms": _mean_sd([(r.get("benign") or {}).get("max_p95_ms") for r in grp]),
            "benign_max_p99_ms": _mean_sd([(r.get("benign") or {}).get("max_p99_ms") for r in grp]),
            "benign_max_success_p99_ms": _mean_sd([(r.get("benign") or {}).get("max_p99_success_ms") for r in grp]),
            "benign_any_p99_censored_runs": sum(1 for r in grp if (r.get("benign") or {}).get("any_p99_censored")),
            "per_proto": bp._aggregate_benign_per_proto(grp, _mean_sd),
        })
    return agg


def render_agg_markdown(agg_rows):
    lines = [
        "| Engine | Target PPS | Runs | Offered L3 PPS (mean ± sd) | rx_gap% (mean ± sd) | L3 Red% (mean ± sd) | N2 CPU% (mean ± sd) | Sched SR% (mean ± sd) | Success P99 ms (mean ± sd) | Censored P99 ms (mean ± sd) | Censored Runs |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    def fmt_ms(stat):
        return f"{stat['mean']} ± {stat['sd']}" if stat else "-"
    for r in agg_rows:
        tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
        cens_runs = r.get("benign_any_p99_censored_runs", 0)
        lines.append(
            f"| {r['engine']} | {tgt} | {r['repeats']} | {fmt_ms(r.get('offered_l3_tx_pps') or r['raw_tx_pps'])} | "
            f"{fmt_ms(r.get('rx_gap_pct'))} | {fmt_ms(r.get('l3_attack_reduction_pct'))} | {fmt_ms(r['n2_cpu_avg'])} | "
            f"{fmt_ms(r['benign_min_sr_pct'])} | {fmt_ms(r.get('benign_max_success_p99_ms'))} | "
            f"{fmt_ms(r['benign_max_p99_ms'])} | {cens_runs}/{r['repeats']} |"
        )
    if any(r.get("per_proto") for r in agg_rows):
        lines.extend([
            "",
            "### Per-Protocol Benign Summary",
            "",
            "| Engine | Target PPS | Proto | SR% (mean ± sd) | Success P99 ms (mean ± sd) | Censored P99 ms (mean ± sd) | Censored Runs |",
            "|---|---:|---|---:|---:|---:|---:|",
        ])
        for r in agg_rows:
            tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
            for proto, pr in (r.get("per_proto") or {}).items():
                lines.append(
                    f"| {r['engine']} | {tgt} | {proto} | {fmt_ms(pr.get('sr_pct'))} | "
                    f"{fmt_ms(pr.get('p99_success_ms'))} | {fmt_ms(pr.get('censored_p99_ms'))} | "
                    f"{pr.get('p99_censored_runs', 0)}/{r['repeats']} |"
                )
    return "\n".join(lines) + "\n"


def render_markdown(rows):
    lines = [
        "| Run ID | Engine | Offered L3 PPS | rx_gap% | L3 Red% | DNS Q | N2 CPU Avg/Peak | N3 CPU% | Gen Miss | Sched/Sub SR% | Censored P95/P99 (ms) | Classes ATK (A/I/T/U/D) |",
        "|---|---|---:|---:|---:|---:|---|---:|---:|---|---|---|",
    ]
    for r in rows:
        n3c = f"{r['n3_cpu_pct']:.2f}%" if r.get("n3_cpu_pct") is not None else "-"
        rxg = f"{r['rx_gap_pct']:.2f}%" if r.get("rx_gap_pct") is not None else "-"
        l3r = f"{r['l3_attack_reduction_pct']:.2f}%" if r.get("l3_attack_reduction_pct") is not None else "-"
        ben = r.get("benign") or {}
        s_sr = ben.get("min_scheduled_sr_pct", ben.get("min_sr_pct"))
        b_sr = ben.get("min_submitted_sr_pct", s_sr)
        sr_str = f"{s_sr:.1f}%/{b_sr:.1f}%" if s_sr is not None and b_sr is not None else "-"
        p95s = bp.format_censored_ms(ben.get("max_censored_p95_ms", ben.get("max_p95_ms")), ben.get("any_p95_censored"))
        p99s = bp.format_censored_ms(ben.get("max_censored_p99_ms", ben.get("max_p99_ms")), ben.get("any_p99_censored"))
        gmiss = r.get("benign_generator_miss", ben.get("generator_miss", 0))
        lap = r.get("lapis") or {}
        pc = lap.get("per_class") or {}
        cls_modes = "/".join(str((pc.get(c) or {}).get("max_mode", "-")) for c in CLS_NAMES) if pc else "-"
        lines.append(
            f"| {r['run_id']} | {r['engine']} | {r.get('offered_l3_tx_pps', r.get('raw_tx_pps')) or '-'} | "
            f"{rxg} | {l3r} | {r.get('dns_queries_tx') or 0} | "
            f"{r['n2_cpu_avg']}% / {r['n2_cpu_peak']}% | {n3c} | {gmiss} | {sr_str} | {p95s} / {p99s} | {cls_modes} |"
        )
    return "\n".join(lines) + "\n"


def build_parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--engines", nargs="+", type=bp.engine_names.normalize_lapis_engine_name,
        choices=ALL_ENGINES, default=list(DEFAULT_ENGINES),
    )
    p.add_argument("--seconds", type=float, default=60.0, help="Duration per engine in seconds")
    p.add_argument("--recovery-s", type=float, default=0.0, help="Post-attack clean recovery seconds (RFC 9411 ramp-down/recovery)")
    p.add_argument("--pps", type=int, default=0, help="Target raw-TX PPS (0 = wire max)")
    p.add_argument("--repeats", type=int, default=1, help="Independent repetitions per engine (>=3 recommended)")
    p.add_argument("--seed-base", type=int, default=None, help="Base deterministic seed; repeat r uses seed_base + r - 1 across all engines")
    p.add_argument("--morph-min-s", type=float, default=5.0)
    p.add_argument("--morph-max-s", type=float, default=10.0)
    p.add_argument("--ip-rot-min-s", type=float, default=0.3)
    p.add_argument("--ip-rot-max-s", type=float, default=1.8)
    p.add_argument("--ip-mode", choices=("shared24", "disjoint"), default="shared24",
                   help="Attack source topology: shared24 (legacy 192.168.10.x) or disjoint (198.18.1..254.x)")
    p.add_argument("--disjoint-ips", type=int, default=4096,
                   help="Unique spoofed source IPs in disjoint mode (default 4096 across 254 /24s)")
    p.add_argument("--warmup-s", type=float, default=0.0,
                   help="Pre-attack clean benign warmup seconds (RFC 9411; e.g. 15s so LAPIS v4 reaches ready_wins>=3)")
    p.add_argument("--max-warmup-s", type=float, default=None,
                   help="Maximum pre-attack warmup seconds for ML readiness polling (default: max(warmup_s, 60.0) when warmup_s > 0, else 0.0)")
    gate_grp = p.add_mutually_exclusive_group()
    gate_grp.add_argument("--require-ml-ready", dest="require_ml_ready", action="store_true", default=None,
                          help="Fail closed if lapis-two-tier-rule/shadow does not reach ml_ready==1 during warmup (default: auto when warmup_s > 0)")
    gate_grp.add_argument("--no-require-ml-ready", dest="require_ml_ready", action="store_false",
                          help="Disable fail-closed ml_ready==1 warmup gate")
    p.add_argument("--xdp-filter-mode", choices=("oracle", "static_ports"), default=None,
                   help="Override xdp-filter mode (default: oracle in shared24, static_ports in disjoint)")
    p.add_argument("--shuffle-engines", action="store_true", help="Randomize engine order per repeat (seeded)")
    p.add_argument("--nfq-queues", type=int, default=2, help="NFQ queue count for Suricata/Snort3 fanout")
    p.add_argument("--nfq-fail-open", action="store_true", help="Enable NFQ fail-open/bypass (default: fail-closed)")
    p.add_argument("--allow-monitoring", action="store_true", help="Bypass monitoring-stopped preflight check")
    p.add_argument("--no-benign", action="store_true")
    p.add_argument("--no-dns", action="store_true")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--runs-dir", type=Path, default=ROOT / "experiments/results" / "multi_attack_bench")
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

    if subprocess.run(["sudo", "-n", "true"]).returncode != 0:
        raise SystemExit("All engines require passwordless sudo (`sudo -n true`).")
    bp.check_monitoring_stopped(allow_monitoring=args.allow_monitoring)

    lock_fd = os.open(bp.TESTBED_LOCK_PATH, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    lock_f = os.fdopen(lock_fd, "a")
    try:
        try:
            fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another LAPIS testbed benchmark is already running (/tmp/lapis_testbed.lock).")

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

        _sync_node1_generator(cfg, lc.Runner())
        args.runs_dir = args.runs_dir.resolve()
        args.runs_dir.mkdir(parents=True, exist_ok=True)
        summary_json = args.runs_dir / "multi5_summary.json"
        existing = {}
        if args.resume and summary_json.exists():
            for row in json.loads(summary_json.read_text()):
                old_rid = row.get("run_id") if isinstance(row, dict) else None
                if old_rid and _resume_row_valid(row, args.runs_dir / old_rid, args):
                    existing[bp.engine_names.canonicalize_lapis_run_id(old_rid)] = row

        seed_base = args.seed_base if args.seed_base is not None else (5001 if args.repeats > 1 else None)
        tag = "max" if args.pps <= 0 else f"pps{args.pps}"
        for rep_idx in range(1, args.repeats + 1):
            rep_seed = (seed_base + rep_idx - 1) if seed_base is not None else None
            eng_order = list(args.engines)
            if args.shuffle_engines:
                random.Random((rep_seed or 5000) + rep_idx * 97).shuffle(eng_order)
            for eng in eng_order:
                rid = _run_id(tag, eng, rep_idx=rep_idx, repeats=args.repeats)
                if args.resume and rid in existing:
                    continue
                row = run_one(
                    cfg, eng, args.pps, args.seconds, args.runs_dir,
                    morph_min_s=args.morph_min_s, morph_max_s=args.morph_max_s,
                    ip_rot_min_s=args.ip_rot_min_s, ip_rot_max_s=args.ip_rot_max_s,
                    with_benign=not args.no_benign, no_dns=args.no_dns,
                    seed=rep_seed, rep_idx=rep_idx, repeats=args.repeats,
                    ip_mode=args.ip_mode, disjoint_ips=args.disjoint_ips,
                    warmup_s=args.warmup_s, max_warmup_s=args.max_warmup_s,
                    require_ml_ready=args.require_ml_ready, xdp_filter_mode=args.xdp_filter_mode,
                    nfq_queues=args.nfq_queues, nfq_fail_open=args.nfq_fail_open,
                    recovery_s=args.recovery_s,
                )
                existing[row["run_id"]] = row
                rows = sorted(
                    existing.values(),
                    key=lambda r: (
                        ALL_ENGINES.index(bp.engine_names.canonical_lapis_engine_name(r["engine"]))
                        if bp.engine_names.canonical_lapis_engine_name(r["engine"]) in ALL_ENGINES else 99,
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
                    "offered_l3_pps": row["offered_l3_tx_pps"],
                    "rx_gap_pct": row["rx_gap_pct"],
                    "l3_red_pct": row["l3_attack_reduction_pct"],
                    "dns_q": row["dns_queries_tx"],
                    "n2_cpu": row["n2_cpu_avg"],
                    "benign_sr_sched": row["benign"]["min_scheduled_sr_pct"],
                    "benign_sr_sub": row["benign"]["min_submitted_sr_pct"],
                    "benign_censored_p99_ms": row["benign"]["max_censored_p99_ms"],
                    "benign_max_success_p99_ms": row["benign"].get("max_p99_success_ms"),
                    "benign_degraded": row["benign_degraded"],
                    "cls_modes": {c: (row["lapis"]["per_class"][c]["max_mode"]) for c in CLS_NAMES} if row.get("lapis") else None,
                }), flush=True)

    finally:
        lock_f.close()

if __name__ == "__main__":
    sys.exit(main())

"""Base executor protocol, RunContext, probe loop, generator reporting, and ML warmup helpers."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .runtime import (
    _BURST_MAX_DRIFT_PCT,
    _BURST_MAX_SEND_ERR_FRAC,
    _MODE_NUM_TO_STATE,
    _MORPH_MAX_DRIFT_PCT,
    _SEEDED_GENERATORS,
    _TRAFFIC_UNSEEDED_MODES,
    DryRunner,
    EngineHandle,
    Runner,
    _extract_daemon_window_records,
    _read_jsonl_lines,
    parse_ddos_status,
    run_lapisctl,
    terminate_process,
    wait_for,
)

def _wait_lapis_ml_warmup(runner: Runner, cfg: dict, handle: EngineHandle, engine: str, *,
                          work_dir: Path, min_obs: int = 128, timeout_s: float = 60.0) -> dict:
    """Warm up Tier-2B Micro-LODA population baseline (>=128 obs) with representative multi-protocol benign traffic.

    Uses a randomized mix of HTTP, HTTPS, DNS, and steady-size UDP echo across 16 disjoint
    pre-configured /32 benign IPs (198.18.10.21..36, strictly excluding the primary probe host
    198.18.10.10) so micro_pop_state matches actual serving traffic without data snooping or
    training-serving skew (Arp et al., USENIX Security 2022).
    """
    st0 = parse_ddos_status(run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=True).stdout)
    pop_obs = int(st0.get("pop_ready_obs", 0))
    ml_ready = int(st0.get("ml_ready", 0)) == 1
    if ml_ready and pop_obs >= min_obs:
        return {
            "ml_ready": True, "pop_ready_obs": pop_obs, "required_obs": min_obs,
            "warmup_used_aliases": False, "warmup_profile": "already_warm",
        }

    vip_v4 = cfg["vip_v4"]
    http_port = int(cfg.get("http_port", 8080))
    https_port = int(cfg.get("https_port", 8443))
    dns_port = int(cfg.get("dns_port", 53))
    udp_ports = [int(p) for p in (cfg.get("udp_echo_ports") or (9000, 9001, 9002))]
    tag = f"{os.getpid()}_{int(time.time() * 1000)}"
    stop_flag = f"/tmp/lapis_ml_warmup_stop_{tag}"
    pause_udp_flag = f"/tmp/lapis_ml_warmup_pause_udp_{tag}"
    # Disjoint benign warmup cohort (198.18.10.21..36 ONLY): keeps primary probe host (198.18.10.10)
    # 100% unseen during warmup to avoid P3 data snooping (Arp et al., USENIX Security 2022).
    warmup_ips = [f"198.18.10.{21 + i}" for i in range(16)]
    remote_duration_s = max(float(timeout_s) + 10.0, 70.0)
    warmup_argv = [
        "python3", "-m", "experiments.testbed.node1.ml_warmup",
        "--dst", str(vip_v4),
        "--ips", ",".join(warmup_ips),
        "--http-port", str(http_port),
        "--https-port", str(https_port),
        "--dns-port", str(dns_port),
        "--udp-ports", ",".join(str(p) for p in udp_ports),
        "--duration-s", f"{remote_duration_s:.1f}",
        "--stop-flag", stop_flag,
        "--pause-udp-flag", pause_udp_flag,
    ]
    remote_shell = f"cd {shlex.quote(cfg['remote_repo'])} && {shlex.join(warmup_argv)}"
    remote_py_cmd = shlex.join(["bash", "-lc", remote_shell])
    runner.ssh(cfg["node1_ssh"], ["rm", "-f", stop_flag, pause_udp_flag], timeout=10)
    warm_proc = None
    try:
        warm_cmd = ["ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"], remote_py_cmd]
        warm_proc = runner.popen(warm_cmd, stderr_path=work_dir / "ml_warmup_stderr.log")
        stall_polls = 0
        last_pop = pop_obs
        udp_paused = False

        def _poll_ready():
            nonlocal pop_obs, ml_ready, stall_polls, last_pop, udp_paused
            st = parse_ddos_status(run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=True).stdout)
            cur_pop = int(st.get("pop_ready_obs", 0))
            pop_obs = max(pop_obs, cur_pop)
            ml_ready = int(st.get("ml_ready", 0)) == 1
            if ml_ready and pop_obs >= min_obs:
                return True
            if pop_obs > last_pop:
                last_pop = pop_obs
                stall_polls = 0
            else:
                stall_polls += 1
            return False

        wait_for(_poll_ready, timeout=float(timeout_s), runner=runner, step=1.0)
    finally:
        runner.ssh(cfg["node1_ssh"], ["touch", stop_flag], timeout=10)
        if warm_proc is not None:
            with suppress(subprocess.TimeoutExpired, OSError):
                warm_proc.wait(timeout=5)
        terminate_process(runner, warm_proc)
        runner.ssh(cfg["node1_ssh"], ["rm", "-f", stop_flag, pause_udp_flag], timeout=10)
        runner.sleep(1.0)
    return {
        "ml_ready": ml_ready, "pop_ready_obs": pop_obs, "required_obs": min_obs,
        "warmup_used_aliases": True, "warmup_profile": "multi_protocol_benign",
    }


def _build_remote_probe_argv(cfg: dict, families: list[str], duration_s: float, seed: int,
                             remote_out: str) -> list[str]:
    return [
        "python3", "-m", "experiments.benchmarks.campaign.traffic",
        "--mode", "probe-loop",
        "--families", ",".join(families),
        "--duration-s", str(max(1.0, float(duration_s))),
        "--interval-s", "1.0",
        "--seed", str(seed),
        "--ssh-user", cfg["ssh_user"],
        "--ssh-key", str(cfg.get("benign_ssh_key") or cfg["ssh_key"]),
        "--known-hosts", str(cfg["known_hosts"]),
        "--src-v4", str(cfg["benign_primary_v4"]),
        "--src-v6", str(cfg["benign_primary_v6"]),
        "--dst-v4", str(cfg["vip_v4"]),
        "--dst-v6", str(cfg["vip_v6"]),
        "--iperf-port", str(cfg.get("iperf_port", 5201)),
        "--out", remote_out,
    ]


def _parse_probe_output(stdout: str, local_json: Path | None = None, *, returncode: int = 0) -> dict:
    if returncode != 0:
        raise RuntimeError(f"benign probe-loop exited with rc={returncode}")
    parsed = None
    if local_json is not None and local_json.is_file():
        try:
            parsed = json.loads(local_json.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise RuntimeError(f"corrupt probe JSON file {local_json}: {exc}") from exc
    if parsed is None:
        for line in reversed((stdout or "").splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    parsed = json.loads(line)
                    break
                except ValueError:
                    continue
    if not isinstance(parsed, dict) or int(parsed.get("attempted", 0)) <= 0:
        raise RuntimeError("benign probe-loop produced no valid measurements")
    return parsed


@dataclass
class _RemoteProbeHandle:
    proc: object
    remote_out: str
    local_out: Path
    stdout_path: Path
    duration_s: float


def _ssh_popen_opts(runner: Runner) -> tuple[str, ...]:
    return tuple(getattr(runner, "SSH_POPEN_OPTS", runner.SSH_OPTS))


def _start_remote_probe_loop(runner: Runner, cfg: dict, families: list[str], duration_s: float,
                             seed: int, work_dir: Path, tag: str) -> _RemoteProbeHandle:
    """Launch concurrent 6-service benign probe loop on node1 via async Popen (RFC 9411)."""
    run_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", work_dir.parent.name or "run")
    remote_out = f"/tmp/lapis_probe_{run_tag}_{tag}_{seed}.json"
    local_out = work_dir / f"probe_{tag}.json"
    stdout_path = work_dir / f"probe_{tag}_stdout.log"
    stderr_path = work_dir / f"probe_{tag}_stderr.log"
    argv = _build_remote_probe_argv(cfg, families, duration_s, seed, remote_out)
    shell_cmd = f"cd {shlex.quote(cfg['remote_repo'])} && {shlex.join(argv)}"
    ssh_cmd = ["ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"], shlex.join(["bash", "-lc", shell_cmd])]
    proc = runner.popen(ssh_cmd, stderr_path=stderr_path, stdout_path=stdout_path)
    return _RemoteProbeHandle(
        proc=proc,
        remote_out=remote_out,
        local_out=local_out,
        stdout_path=stdout_path,
        duration_s=float(duration_s),
    )


def _abort_remote_popen(runner: Runner, cfg: dict, proc, remote_match: str | None = None) -> None:
    """Terminate a local SSH popen and best-effort terminate its remote node1 process if still alive."""
    if proc is None:
        return
    was_alive = proc.poll() is None
    terminate_process(runner, proc)
    if was_alive and remote_match and not isinstance(runner, DryRunner) and cfg.get("node1_ssh"):
        pat = f"[{remote_match[0]}]{re.escape(remote_match[1:])}" if len(remote_match) > 1 else re.escape(remote_match)
        with suppress(Exception):
            runner.ssh(cfg["node1_ssh"], ["sudo", "-n", "pkill", "-TERM", "-f", pat], timeout=10)


def _abort_remote_probe_loop(runner: Runner, cfg: dict, probe_handle: _RemoteProbeHandle | None) -> None:
    """Abort an in-flight remote probe loop cleanly without blocking or masking primary exceptions."""
    if probe_handle is None:
        return
    _abort_remote_popen(runner, cfg, probe_handle.proc, probe_handle.remote_out)


def _finish_remote_probe_loop(runner: Runner, cfg: dict, probe_handle: _RemoteProbeHandle) -> dict:
    rc = 0
    if probe_handle.proc is not None:
        try:
            rc = int(probe_handle.proc.wait(timeout=int(max(45, probe_handle.duration_s + 45))))
        except subprocess.TimeoutExpired as exc:
            _abort_remote_probe_loop(runner, cfg, probe_handle)
            raise RuntimeError(f"concurrent benign probe-loop timed out after {probe_handle.duration_s}s") from exc
    runner.get(cfg["node1_ssh"], probe_handle.remote_out, probe_handle.local_out)
    stdout = probe_handle.stdout_path.read_text(encoding="utf-8", errors="replace") if probe_handle.stdout_path.is_file() else ""
    return _parse_probe_output(stdout, probe_handle.local_out, returncode=rc)


def _run_remote_probe_loop(runner: Runner, cfg: dict, families: list[str], duration_s: float,
                           seed: int, work_dir: Path, tag: str) -> dict:
    run_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", work_dir.parent.name or "run")
    remote_out = f"/tmp/lapis_probe_{run_tag}_{tag}_{seed}.json"
    local_out = work_dir / f"probe_{tag}.json"
    argv = _build_remote_probe_argv(cfg, families, duration_s, seed, remote_out)
    res = runner.ssh(cfg["node1_ssh"], ["bash", "-lc", f"cd {shlex.quote(cfg['remote_repo'])} && {shlex.join(argv)}"],
                     timeout=int(max(45, duration_s + 45)))
    runner.get(cfg["node1_ssh"], remote_out, local_out)
    return _parse_probe_output(res.stdout, local_out, returncode=res.returncode)


def _require_iperf_report(probe_data: dict) -> dict:
    report = probe_data.get("iperf_report")
    if not isinstance(report, dict) or "end" not in report or "error" in report:
        raise RuntimeError("missing valid iperf3 probe report (zero-fabrication gate)")
    return report


def _require_service_latency(probe_data: dict) -> dict:
    """Connect successful RTTs, censored deadline latencies, and attempt/complete/timeout counts (S07)."""
    lat = probe_data.get("service_latency")
    censored = probe_data.get("censored_latency_ms")
    per_service = probe_data.get("per_service")
    if isinstance(per_service, dict) or isinstance(censored, dict):
        lat_map = lat if isinstance(lat, dict) else {}
        cens_map = censored if isinstance(censored, dict) else {}
        svc_map = per_service if isinstance(per_service, dict) else {}
        all_svcs = sorted(set(lat_map) | set(cens_map) | set(svc_map))
        structured = {}
        for svc in all_svcs:
            samples = [float(v) for v in (lat_map.get(svc) or ())]
            cens_vals = [float(v) for v in (cens_map.get(svc) or ())]
            counts = svc_map.get(svc) if isinstance(svc_map.get(svc), dict) else {}
            attempted = int(counts.get("attempted", len(samples) + len(cens_vals)))
            completed = int(counts.get("completed", len(samples)))
            timeouts = int(counts.get("timeouts", len(cens_vals)))
            if samples or cens_vals or attempted > 0:
                structured[svc] = {
                    "samples_ms": samples,
                    "censored_latency_ms": cens_vals,
                    "attempted": attempted,
                    "completed": completed,
                    "timeouts": timeouts,
                }
        if structured:
            return structured
    if not isinstance(lat, dict) or not any(bool(v) for v in lat.values()):
        raise RuntimeError("missing benign service latency samples (zero-fabrication gate)")
    return lat


def _run_node1_script(runner: Runner, cfg: dict, script_name: str, args: list[str],
                      *, sudo: bool = True, timeout: int = 180, is_wire_max: bool = False):
    script_path = f"{cfg['remote_node1_dir']}/{script_name}"
    cmd = (["sudo", "-n"] if sudo else []) + ["python3", script_path, *args]
    needs_seed = (
        script_name in _SEEDED_GENERATORS
        or (script_name == "ablation_gen.py" and "run" in args)
    )
    if needs_seed and "--seed" not in args:
        # Audit F25 / B10: an OS-entropy seed makes the run irreproducible.
        raise RuntimeError(f"{script_name} must be invoked with an explicit --seed")
    res = runner.ssh(cfg["node1_ssh"], cmd, timeout=timeout)
    if script_name in _SEEDED_GENERATORS:
        _record_generator_report(cfg, script_name, res, is_wire_max=is_wire_max)
    return res


def _record_generator_output_text(cfg: dict, script_name: str, out: str, *,
                                  expected_target_pps: float | None = None,
                                  returncode: int = 0,
                                  is_wire_max: bool = False) -> None:
    """Parse and append a generator's JSON report (used for both sync runs and runner.popen streams)."""
    if returncode != 0:
        return
    parsed_rep = None
    for line in reversed(str(out or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            rep = json.loads(line)
        except ValueError:
            continue
        if isinstance(rep, dict):
            parsed_rep = rep
            break
    if parsed_rep is None:
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "report_missing": True,
            "tx_packets": 0,
            "send_errors": 0,
        })
        return
    rep = parsed_rep
    if "offered_pps_drift_pct" in rep and script_name == "paced_gen.py":
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "tx_packets": int(rep.get("tx_packets", 0)),
            "offered_pps_drift_pct": float(rep["offered_pps_drift_pct"]),
            "max_abs_drift_pct": float(rep.get("max_abs_drift_pct", 0.0)),
            "send_errors": int(rep.get("send_errors") or 0),
        })
    elif "raw_achieved_pps" in rep or "achieved_pps" in rep or "raw_tx_packets" in rep or "tx_packets" in rep:
        ach = float(rep.get("raw_achieved_pps", rep.get("achieved_pps", 0.0)) or 0.0)
        tgt = float(rep.get("target_pps", 0) or 0)
        if tgt <= 0 and expected_target_pps and expected_target_pps > 0:
            tgt = float(expected_target_pps)
        tx = int(rep.get("raw_tx_packets", rep.get("tx_packets", 0)) or 0)
        errs = int(rep.get("raw_send_errors") or rep.get("send_errors") or 0)
        max_drift = _MORPH_MAX_DRIFT_PCT if "multi_attack_gen" in script_name else _BURST_MAX_DRIFT_PCT
        drift = (
            float(rep["offered_pps_drift_pct"])
            if ("offered_pps_drift_pct" in rep and float(rep.get("target_pps", 0) or 0) > 0)
            else (round(100.0 * (ach - tgt) / tgt, 3) if tgt > 0 else 0.0)
        )
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "tx_packets": tx,
            "achieved_pps": ach,
            "target_pps": tgt,
            "is_wire_max": bool(is_wire_max),
            "require_target_pps": bool(expected_target_pps and expected_target_pps > 0),
            "offered_pps_drift_pct": drift,
            "max_drift_pct": max_drift,
            "max_send_error_frac": _BURST_MAX_SEND_ERR_FRAC,
            "send_errors": errs,
        })
    else:
        cfg.setdefault("_gen_reports", []).append({
            "script": script_name,
            "gated": True,
            "report_missing": True,
            "tx_packets": 0,
            "send_errors": 0,
        })


def _record_generator_report(cfg: dict, script_name: str, res, *, expected_target_pps: float | None = None,
                             is_wire_max: bool = False) -> None:
    """Keep the generator's self-reported drift/send_errors so validity can gate on them (audit F13 / B10)."""
    _record_generator_output_text(
        cfg, script_name, getattr(res, "stdout", "") or "",
        expected_target_pps=expected_target_pps,
        returncode=int(getattr(res, "returncode", 0) or 0),
        is_wire_max=is_wire_max,
    )


def _run_node1_traffic(runner: Runner, cfg: dict, args: list[str], *, sudo: bool = True,
                          timeout: int = 180):
    mode = None
    if "--mode" in args:
        idx = args.index("--mode")
        if idx + 1 < len(args):
            mode = args[idx + 1]
    if mode not in _TRAFFIC_UNSEEDED_MODES and "--seed" not in args:
        raise RuntimeError(f"traffic.py (mode={mode}) must be invoked with an explicit --seed")
    prefix = "sudo -n " if sudo else ""
    shell_cmd = (
        f"cd {shlex.quote(cfg['remote_repo'])} && "
        f"{prefix}python3 -m experiments.benchmarks.campaign.traffic {shlex.join(args)}"
    )
    res = runner.ssh(cfg["node1_ssh"], ["bash", "-lc", shell_cmd], timeout=timeout)
    if mode not in _TRAFFIC_UNSEEDED_MODES and mode != "probe-loop":
        _record_generator_report(cfg, f"traffic.py:{mode or 'default'}", res)
    return res


def _collect_security_timing(handle: EngineHandle, *, attack_onset_s: float, attack_stop_s: float,
                             probe_data: dict, run_start_mono: float,
                             runner: Runner | None = None,
                             target_cls: int | None = None,
                             clock_offset_s: float = 0.0,
                             lookahead_s: float = 0.25,
                             max_age_s: float = 2.0) -> dict:
    """Build synchronized per-second TTD/TTM/TTR samples with fresh state matching and honest comparator TTR."""
    buckets = probe_data.get("buckets") or []
    if not buckets:
        raise RuntimeError("missing per-second probe buckets for security_timing")
    win_records = (
        _extract_daemon_window_records(
            _read_jsonl_lines(handle.log_path, runner=runner),
            target_cls=target_cls,
        )
        if handle.is_lapis
        else []
    )
    if handle.is_lapis and not win_records:
        raise RuntimeError("empty daemon JSONL telemetry for security_timing")

    probe_wall_start = probe_data.get("start_wall_s")
    bucket_times = [float(b["time_s"]) for b in buckets]
    min_bt, max_bt = min(bucket_times), max(bucket_times)
    timed_wins: list[tuple[float, dict]] = []
    if win_records:
        use_wall = (
            isinstance(probe_wall_start, (int, float))
            and all(r.get("wall_ms") is not None for r in win_records)
        )
        wall_aligned: list[tuple[float, dict]] = []
        if use_wall:
            for r in win_records:
                rel_t = (float(r["wall_ms"]) / 1000.0) - float(probe_wall_start) - float(clock_offset_s)
                wall_aligned.append((rel_t, r))
            wall_overlaps = any((min_bt - max_age_s) <= wt <= (max_bt + lookahead_s) for wt, _ in wall_aligned)
            if wall_overlaps:
                timed_wins = wall_aligned
        if not timed_wins and any(r["t"] is not None for r in win_records):
            t_vals = [r["t"] for r in win_records if r["t"] is not None]
            t_base = run_start_mono if (t_vals and t_vals[0] >= run_start_mono - 5.0) else t_vals[0]
            for r in win_records:
                if r["t"] is not None:
                    timed_wins.append((r["t"] - t_base, r))
        elif not timed_wins and wall_aligned:
            timed_wins = wall_aligned
        elif not timed_wins:
            for idx, r in enumerate(win_records):
                timed_wins.append((float(idx), r))
        timed_wins.sort(key=lambda item: item[0])

    samples = []
    for b in buckets:
        t = float(b["time_s"])
        bsr = float(b["bsr_pct"])
        if handle.is_lapis:
            # Require a fresh daemon window covering this bucket with calibrated NTP/jitter tolerance (B17).
            matched = None
            for wt, rec in timed_wins:
                if wt <= t + lookahead_s:
                    if t - wt <= max_age_s:
                        matched = rec
                else:
                    break
            state = matched["state"] if matched else None
            state_fresh = matched is not None
            cur_adr = (
                matched["adr_pct"]
                if (matched and matched["state"] in {"SUSPECT", "ATTACK"} and matched.get("enforce", 1))
                else None
            )
            samples.append({
                "time_s": t,
                "state": state,
                "state_fresh": state_fresh,
                "adr_pct": cur_adr,
                "bsr_pct": bsr,
            })
        else:
            samples.append({"time_s": t, "state": None, "state_fresh": False, "adr_pct": None, "bsr_pct": bsr})
    return {
        "samples": samples,
        "attack_onset_s": attack_onset_s,
        "attack_stop_s": attack_stop_s,
        "stateful": handle.is_lapis,
    }


@contextmanager
def remote_probe_loop(runner: Runner, cfg: dict, families: list[str], duration_s: float,
                      seed: int, work_dir: Path, tag: str):
    """Context manager wrapper around async node1 benign probe loop."""
    handle = _start_remote_probe_loop(runner, cfg, families, duration_s, seed, work_dir, tag)
    finished = False
    try:
        yield handle
        finished = True
    finally:
        if not finished:
            _abort_remote_probe_loop(runner, cfg, handle)


@dataclass
class RunContext:
    """Shared execution context passed across ScenarioExecutor Template Method hooks."""

    protocol: dict
    run: dict
    cfg: dict
    runner: Runner
    work_dir: Path
    hardware_profile: str
    monotonic: Any = time.monotonic
    soak_options: dict | None = None
    topology: str = ""
    is_lapis: bool = False
    handle: EngineHandle | None = None
    ethtool_k: dict[str, str] = field(default_factory=dict)
    linear_pass: dict | None = None
    s6_2_preloaded: bool = False
    extra_state: dict[str, Any] = field(default_factory=dict)


class ScenarioExecutor:
    """GoF Template Method base class for live S1-S11 scenario executors."""

    scenario_id: str = ""
    needs_ml_warmup: bool = False
    skip_static_neighbors: bool = False
    l2_local_scenario: bool = False
    l2_local_arp_fraction: float | None = None
    l2_use_why_arp: bool = True
    rfc_kernel_drop_fraction: float | None = None
    check_parasitic_arp: bool = False
    layer_comparable: bool = True
    segmentation_note: str | None = None
    check_ml_ready_post: bool = False

    def pre_activate(self, ctx: RunContext) -> None:
        """Hook invoked before activate_engine() context opens."""

    def pre_snapshot(self, ctx: RunContext) -> None:
        """Hook invoked after engine activation and before boundary 'before' snapshots."""

    def execute(self, ctx: RunContext) -> dict:
        """Run the scenario workload and return payload dict."""
        raise NotImplementedError(f"{type(self).__name__} must implement execute()")

    def post_snapshot(self, ctx: RunContext, payload: dict) -> None:
        """Hook invoked after boundary 'after' snapshots."""

    def cleanup(self, ctx: RunContext) -> None:
        """Hook invoked in finally after engine teardown."""

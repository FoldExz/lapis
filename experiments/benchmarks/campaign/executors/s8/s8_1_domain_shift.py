"""S8.1 domain-shift and S8.1b in-domain retrain executors."""

from __future__ import annotations

import json
import shlex
import time

from experiments.benchmarks import engine_names
from experiments.benchmarks.campaign import manifest, scenarios, traffic

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_popen,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _run_node1_script,
    _ssh_popen_opts,
    _start_remote_probe_loop,
)
from ..runtime import (
    _build_disjoint_attacker_pool,
    _extract_daemon_window_records,
    _extract_generator_attacker_ips,
    _extract_tx_packets,
    _hw_spec,
    _is_macro_only_engine,
    _read_jsonl_lines,
    fetch_all_ddos_sources,
    parse_ddos_status,
    run_lapisctl,
    wait_for,
)


def _audit_spoofed_attack_micro_na(ddos_srcs: list[dict], ev_micro_src: list[dict],
                                   benign_roster: set[str], *, truncated: bool,
                                   attacker_roster_size: int) -> dict:
    """Report Tier-2B micro_source as N/A for unverified/spoofed attacks while auditing benign FPs.

    By LAPIS architectural invariant (Wang et al. 2022 zero-spoofed-LRU-allocation), spoofed IPs are
    mitigated at Tier-1/Tier-2A and never enter Tier-2B micro_src_state; evaluating Tier-2B recall against
    spoofed IPs is structurally invalid, whereas benign false-block/probation auditing remains meaningful.
    """
    _act_rank = {"pass": 0, "probation": 1, "block": 2}
    detections: dict[str, str] = {}
    for row in ddos_srcs:
        ip_s = str(row.get("ip") or "").strip()
        act = str(row.get("action") or "pass").strip()
        if ip_s and act in _act_rank:
            if _act_rank[act] > _act_rank.get(detections.get(ip_s, "pass"), 0) or ip_s not in detections:
                detections[ip_s] = act
    for row in ev_micro_src:
        ip_s = str(row.get("src_ip") or row.get("ip") or "").strip()
        act = str(row.get("src_action") or row.get("action") or "").strip()
        if ip_s and act in _act_rank:
            if _act_rank[act] > _act_rank.get(detections.get(ip_s, "pass"), 0) or ip_s not in detections:
                detections[ip_s] = act
    benign_false_blocks = sum(1 for ip_s in benign_roster if detections.get(ip_s) == "block")
    benign_false_probations = sum(1 for ip_s in benign_roster if detections.get(ip_s) == "probation")
    unattributed = sorted(ip_s for ip_s in detections if ip_s not in benign_roster)
    return {
        "status": "N/A",
        "applicable": False,
        "reason": "unverified_spoofed_attack_tier2a_only",
        "attacker_roster_size": int(attacker_roster_size),
        "benign_sources_evaluated": len(benign_roster),
        "benign_false_blocks": benign_false_blocks,
        "benign_false_probations": benign_false_probations,
        "unattributed_sources": unattributed,
        "truncated": bool(truncated),
    }



def _s8_benign_roster(families: list[str]) -> set[str]:
    """Complete benign source IP roster active across S8.1/S8.3 (probes + ablation warmup + CROWD_BENIGN_IPS)."""
    roster = {traffic.BENIGN_SOURCE[f] for f in families if f in traffic.BENIGN_SOURCE}
    if "ipv4" in families:
        # C2-P0-4: Full Node 1 benign pools from setup_testbed_v2.sh:
        # pure benign + paced_gen CROWD_BENIGN_IPS (198.18.10.10..73) and CGNAT/flash-crowd (100.64.24.10..41).
        roster.update(f"198.18.10.{i}" for i in range(10, 74))
        roster.update(f"100.64.24.{i}" for i in range(10, 42))
    if "ipv6" in families:
        roster.update(f"2001:2:0:10::{i:x}" for i in range(10, 74))
        roster.update(f"2001:2:0:64::{i:x}" for i in range(10, 42))
    return roster



def _exec_s8_1b(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    dataset = cfg.get("in_domain_manifest")
    if dataset is None:
        raise ValueError("S8.1b requires --in-domain-manifest with disjoint labeled captures")
    report_path = work_dir / "in_domain_retrain.json"
    proc = runner.run([
        "python3", str(manifest.ROOT / "ml/pipelines/macro/train_supervised.py"),
        "--in-domain-manifest", str(dataset), "--in-domain-report", str(report_path),
    ], timeout=3600)
    if proc.returncode != 0:
        raise RuntimeError(f"S8.1b retraining failed: {(proc.stderr or '')[-2000:]}")
    report = manifest.read_json(report_path)
    model = engine_names.LAPIS_ENGINE_SPECS[run["engine"]][1]
    return {
        "observations": {"model_evaluation": report["evaluation"],
                         "model_bundle_sha256": report["model_bundle_sha256"],
                         "manifest_sha256": report["manifest_sha256"]},
        "extra_measurements": {"classification": {
            "macro_epoch": report["test"][model],
            "micro_source": {"status": "N/A", "applicable": False, "reason": "macro_only_engine"},
        }},
        "omit_default_packet_security": True,
    }


def _exec_s8_1(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    families = scenarios.supported_families(run)
    sched = run["schedule"]
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    total_s = baseline_s + sustain_s + recovery_s

    spec_s81 = protocol["scenarios"].get("S8.1") or {}
    spec_s71 = protocol["scenarios"].get("S7.1") or {}
    min_obs = int(
        (spec_s81.get("micro_readiness") or spec_s71.get("micro_readiness") or {}).get("observations", 128)
    )
    warmup_limit_s = (
        max(45, baseline_s)
        if run["engine"].startswith("lapis-two-tier-")
        else max(10, baseline_s // 5)
    )
    # AUD-S81-SYM-RECOVERY: Keep total probe duration symmetric across macro-only and two-tier
    # (>= 45 + sustain + recovery) so macro-only gets full post-attack recovery (>15s cls=2
    # active CUSUM decay) and CPU% is apples-to-apples without wall-time dilution.
    s81_probe_s = float(max(45, baseline_s) + sustain_s + recovery_s)
    trigger_path = f"/tmp/lapis_s81_warmup_trigger_{run['run_id']}"
    remote_warmup_out = f"/tmp/lapis_s81_warmup_out_{run['run_id']}.json"
    warmup_pop_obs = 0
    warmup_ml_ready = False

    up_res = _run_node1_script(
        runner, cfg, "ablation_gen.py",
        ["setup-ips", "--iface", cfg["node1_if"], "--isolated-confirmed"],
        timeout=30,
    )
    if up_res.returncode != 0:
        raise RuntimeError(f"{scenario} ablation_gen setup-ips failed (rc={up_res.returncode})")

    probe_h = _start_remote_probe_loop(runner, cfg, families, s81_probe_s, run["seed"], work_dir, "s8_1")
    probe = None
    warmup_proc = None
    t_atk_start = 0.0
    t_atk_end = 0.0
    try:
        # Phase 1: Domain A benign warmup (fulfill micro_readiness >= 128 diverse benign obs
        # before Phase 2 flash_crowd so micro_pop_state never locks onto the domain shift itself).
        runner.ssh(cfg["node1_ssh"], ["rm", "-f", trigger_path], timeout=10)
        warmup_cmd = [
            "ssh", *_ssh_popen_opts(runner), "--", cfg["node1_ssh"],
            shlex.join([
                "sudo", "-n", "python3", f"{cfg['remote_node1_dir']}/ablation_gen.py", "run",
                "--scenario", "s3_benign_stress",
                "--iface", cfg["node1_if"],
                "--dst-ip", cfg["vip_v4"],
                "--seed", str(run["seed"]),
                "--max-warmup-s", str(warmup_limit_s),
                "--sustain-s", "1",
                "--recovery-s", "0",
                "--trigger-file", trigger_path,
                "--out", remote_warmup_out,
                "--isolated-confirmed",
            ]),
        ]
        warmup_proc = runner.popen(warmup_cmd, stderr_path=work_dir / "s81_warmup_stderr.log")
        if handle.is_lapis and run["engine"].startswith("lapis-two-tier-"):
            def _check_s81_ready():
                nonlocal warmup_pop_obs, warmup_ml_ready
                st_res = run_lapisctl(runner, cfg, "inspect", "ddos", "status", check=True)
                st = parse_ddos_status(st_res.stdout)
                warmup_pop_obs = max(warmup_pop_obs, int(st.get("pop_ready_obs", 0)))
                warmup_ml_ready = int(st.get("ml_ready", 0)) == 1
                return warmup_ml_ready and warmup_pop_obs >= min_obs

            wait_for(_check_s81_ready, timeout=float(warmup_limit_s), runner=runner, step=0.5)
        else:
            runner.sleep(max(1.0, baseline_s / 5.0))
        trig = runner.ssh(cfg["node1_ssh"], ["touch", trigger_path], timeout=10)
        if trig.returncode != 0:
            raise RuntimeError(f"{scenario} could not finish Domain A warmup trigger")
        wrc = warmup_proc.wait(timeout=30) if warmup_proc is not None else 0
        warmup_proc = None
        if wrc != 0:
            raise RuntimeError(f"{scenario} Domain A warmup ablation_gen.py failed (rc={wrc})")

        # Phase 2: Sudden Benign Domain Shift / Flash Crowd (0 attackers)
        hw_spec = _hw_spec(protocol, cfg)
        flash_pps = int(hw_spec.get("flash_crowd_pps", 1000))
        shift_pps = int(hw_spec.get("domain_shift_pps", 5000))
        attack_pps = int(hw_spec.get("attack_pps", 50000))
        phase_s = max(2, sustain_s // 3)
        p2 = _run_node1_script(
            runner, cfg, "paced_gen.py",
            [
                "--regime", "flash_crowd",
                "--pps", str(flash_pps),
                "--warmup-s", "1",
                "--sustain-s", str(phase_s),
                "--recovery-s", "1",
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ],
            timeout=int(max(60, sustain_s + 30)),
        )
        if p2.returncode != 0:
            raise RuntimeError(f"{scenario} flash_crowd paced_gen.py failed (rc={p2.returncode})")
        # C2-P0-4: Use genuine bidirectional TCP keep-alive size shift (legitimate_cron_size_shift)
        # instead of unestablished raw UDP domain_b, avoiding synthetic X_UNVR/one-way UDP confounding.
        cron_pps = max(100, min(shift_pps, 450))
        p2b = _run_node1_script(
            runner, cfg, "paced_gen.py",
            [
                "--regime", "legitimate_cron_size_shift",
                "--pps", str(cron_pps),
                "--warmup-s", "1",
                "--sustain-s", str(phase_s),
                "--recovery-s", "1",
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--seed", str(run["seed"] + 1),
                "--isolated-confirmed",
            ],
            timeout=int(max(60, sustain_s + 30)),
        )
        if p2b.returncode != 0:
            raise RuntimeError(f"{scenario} legitimate_cron_size_shift paced_gen.py failed (rc={p2b.returncode})")
        # Phase 3: Post-shift attack on top of Domain B
        t_atk_start = monotonic()
        p3 = _run_node1_script(
            runner, cfg, "multi_attack_gen.py",
            [
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--seconds", str(max(2, sustain_s // 3)),
                "--pps", str(attack_pps),
                "--ip-mode", "disjoint",
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ],
            timeout=int(max(60, sustain_s + 30)),
        )
        t_atk_end = monotonic()
        if p3.returncode != 0:
            raise RuntimeError(f"{scenario} post-shift multi_attack_gen.py failed (rc={p3.returncode})")
        if _extract_tx_packets(p3.stdout, "multi_attack_gen.py") <= 0:
            raise RuntimeError(f"{scenario} post-shift multi_attack_gen.py sent 0 packets")
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        if warmup_proc is not None:
            _abort_remote_popen(runner, cfg, warmup_proc, remote_warmup_out)
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)
        _run_node1_script(
            runner, cfg, "ablation_gen.py",
            ["cleanup-ips", "--iface", cfg["node1_if"], "--isolated-confirmed"],
            timeout=30,
        )

    raw_tel_lines = _read_jsonl_lines(handle.log_path, runner=runner)
    win_records = _extract_daemon_window_records(raw_tel_lines)
    if not win_records:
        raise RuntimeError(f"{scenario} empty daemon JSONL telemetry (zero-fabrication gate)")
    timed_records = [rec for rec in win_records if rec["t"] is not None]
    if not timed_records:
        raise RuntimeError(f"{scenario} missing timestamped daemon windows (no ordinal 50/50 fallback)")
    labels = [1 if (t_atk_start <= rec["t"] <= t_atk_end) else 0 for rec in timed_records]
    preds = [rec["pred"] for rec in timed_records]
    scores = [rec["score"] for rec in timed_records]
    ev_micro_src = []
    for raw_ln in raw_tel_lines:
        try:
            e = json.loads(raw_ln)
        except ValueError:
            continue
        if isinstance(e, dict) and e.get("ev") == "v5_src":
            ev_micro_src.append(e)
    actual_attacker_ips = _extract_generator_attacker_ips(
        p3.stdout, fallback_ips=_build_disjoint_attacker_pool(4096)
    )
    if _is_macro_only_engine(run["engine"]):
        micro_cls = {"status": "N/A", "applicable": False, "reason": "macro_only_engine"}
    else:
        ddos_srcs, srcs_truncated = (
            fetch_all_ddos_sources(runner, cfg)
            if handle.is_lapis
            else ([], False)
        )
        micro_cls = _audit_spoofed_attack_micro_na(
            ddos_srcs, ev_micro_src, _s8_benign_roster(families),
            truncated=srcs_truncated,
            attacker_roster_size=len(actual_attacker_ips),
        )
    return {
        "probe": probe,
        "observations": {
            "phases": ["domain_a", "flash_crowd_domain_b", "post_shift_attack"],
            "attack_start_monotonic_s": t_atk_start,
            "attack_end_monotonic_s": t_atk_end,
            "attacker_roster_size": len(actual_attacker_ips),
            "warmup_population_observations": warmup_pop_obs,
            "warmup_ml_ready": warmup_ml_ready,
        },
        "extra_measurements": {
            "classification": {
                "macro_epoch": {"labels": labels, "predictions": preds, "scores": scores},
                "micro_source": micro_cls,
            },
        },
        "omit_default_packet_security": True,
    }



class S81DomainShiftExecutor(ScenarioExecutor):
    scenario_id = "S8.1"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s8_1(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )


class S81bInDomainRetrainExecutor(ScenarioExecutor):
    scenario_id = "S8.1b"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s8_1b(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

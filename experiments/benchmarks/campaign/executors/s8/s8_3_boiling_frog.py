"""S8.3 boiling-frog gradual drift executor."""

from __future__ import annotations

import json
import threading
import time

from experiments.benchmarks.campaign import metrics, scenarios, traffic

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _run_node1_script,
    _run_node1_traffic,
    _start_remote_probe_loop,
)
from ..runtime import (
    _CLS_INDEX,
    _CLS_NAMES,
    _MICRO_MAX_MAD,
    _extract_daemon_window_records,
    _extract_generator_attacker_ips,
    _hw_spec,
    _is_macro_only_engine,
    _read_jsonl_lines,
    ensure_static_neighbors,
    fetch_all_ddos_sources,
    read_macro_baseline_state,
    read_micro_pop_norm,
    read_ml_window_gen_id,
)
from .s8_1_domain_shift import _audit_spoofed_attack_micro_na, _s8_benign_roster


def _exec_s8_3(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    families = scenarios.supported_families(run)
    sched = run["schedule"]
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(20, int(sched["recovery_s"]))
    # R1 (`paced_gen.py --regime low_and_slow_ramp`) generates TCP traffic; align target_class
    # with the gradual ramp traffic so macro_drift tracks the active ramping class rather than idle UDP.
    target_class = "tcp"
    r1_warmup_s = 1
    r1_recovery_s = 0
    total_s = min(15, baseline_s) + r1_warmup_s + sustain_s + r1_recovery_s + recovery_s
    t_exec_start = monotonic()


    # S8.3 Boiling-Frog gradual drift (PLAN Butir 2 / B05)
    static_neigh = ensure_static_neighbors(runner, cfg, run["topology"])
    baseline_samples: list[dict] = []
    per_class_samples: dict[str, list[dict]] = {name: [] for name in _CLS_NAMES}
    micro_samples: list[dict] = []
    stop_sampling = threading.Event()

    def _capture_drift_point():
        if not handle.is_lapis:
            return
        sampled_at = monotonic()
        win_gen = read_ml_window_gen_id(runner, cfg, log_path=handle.log_path)
        for cls_name in _CLS_NAMES:
            cls_idx = _CLS_INDEX[cls_name]
            cls_st = read_macro_baseline_state(runner, cfg, run["engine"], cls_idx=cls_idx)
            if cls_st is None:
                continue
            sample = {
                "monotonic_s": sampled_at,
                "window_gen_id": win_gen,
                "cls": cls_name,
                "mu": cls_st["mu"],
                "normalizer_count": cls_st["normalizer_count"],
                "initialized": cls_st["initialized"],
                "eval_count": cls_st["eval_count"],
            }
            per_class_samples[cls_name].append(sample)
            if cls_idx == _CLS_INDEX[target_class]:
                baseline_samples.append(sample)
        if run["engine"].startswith("lapis-two-tier-"):
            pop = read_micro_pop_norm(runner, cfg)
            if pop and pop.get("mu") and pop.get("anchor_mu") and pop.get("mad") and pop.get("anchor_mad"):
                locked = int(pop.get("anchor_locked", 0))
                initialized = int(pop.get("initialized", 0))
                ready_obs = int(pop.get("ready_obs", 0))
                for feature, values in enumerate(zip(pop["mu"], pop["anchor_mu"], pop["mad"], pop["anchor_mad"])):
                    mu_v, amu_v, mad_v, amad_v = values
                    micro_samples.append({
                        "monotonic_s": sampled_at,
                        "feature": feature,
                        "anchor_locked": locked,
                        "initialized": initialized,
                        "ready_obs": ready_obs,
                        "mu": int(mu_v),
                        "anchor_mu": int(amu_v),
                        "mad": int(mad_v),
                        "anchor_mad": int(amad_v),
                    })

    def _sample_drift_until_stopped():
        next_tick = time.monotonic() + 1.0
        while not stop_sampling.wait(max(0.0, next_tick - time.monotonic())):
            _capture_drift_point()
            now = time.monotonic()
            next_tick += 1 + max(0, int(now - next_tick))

    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, "s8_3")
    probe = None
    t_ramp_start = monotonic()
    t_post_ramp_start = t_ramp_start
    t_ramp_end = t_ramp_start
    r1_stdout = ""
    r2_stdout = ""
    sampler = threading.Thread(target=_sample_drift_until_stopped) if handle.is_lapis else None
    try:
        _capture_drift_point()
        if sampler is not None:
            sampler.start()
        if baseline_s > 0:
            runner.sleep(min(15, baseline_s))
        t_r1_call_start = monotonic()
        hw_spec = _hw_spec(protocol, cfg)
        low_slow_pps = int(hw_spec.get("low_slow_ramp_pps", 600))
        bf_pps = int(hw_spec.get("boiling_frog_pps", 1500))
        half_s = max(2, sustain_s // 2)
        r1 = _run_node1_script(
            runner, cfg, "paced_gen.py",
            [
                "--regime", "low_and_slow_ramp",
                "--pps", str(low_slow_pps),
                "--warmup-s", str(r1_warmup_s),
                "--sustain-s", str(half_s),
                "--recovery-s", str(r1_recovery_s),
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ],
            timeout=int(max(60, sustain_s + 30)),
        )
        if r1.returncode != 0:
            raise RuntimeError(f"S8.3 paced_gen.py failed (rc={r1.returncode})")
        r1_stdout = r1.stdout or ""
        t_post_ramp_start = monotonic()
        # Exclude r1's benign warmup-s from positive attack labels; r1_recovery_s=0 avoids an inter-phase gap.
        t_ramp_start = min(t_post_ramp_start, t_r1_call_start + float(r1_warmup_s))
        r2 = _run_node1_traffic(
            runner, cfg,
            [
                "--mode", "domain-shift", "--subcase", "boiling_frog",
                "--families", ",".join(families), "--pps", str(bf_pps), "--duration-s", str(half_s),
                "--iface", cfg["node1_if"], "--dst-mac", cfg["node2_outside_mac"],
                "--dst-v4", cfg["vip_v4"], "--dst-v6", cfg["vip_v6"],
                "--seed", str(run["seed"]), "--isolated-confirmed",
            ],
            timeout=int(max(30, half_s + 25)),
        )
        t_ramp_end = monotonic()
        if r2.returncode != 0:
            raise RuntimeError(f"S8.3 boiling_frog traffic failed (rc={r2.returncode})")
        r2_stdout = r2.stdout or ""
        # Wait full post-attack recovery (>=20s) so daemon hysteresis decays and recovery windows are captured.
        runner.sleep(recovery_s)
        stop_sampling.set()
        if sampler is not None and sampler.ident is not None:
            sampler.join()
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        stop_sampling.set()
        if sampler is not None and sampler.ident is not None and sampler.is_alive():
            sampler.join(timeout=5.0)
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)
    _capture_drift_point()

    raw_tel_lines = _read_jsonl_lines(handle.log_path, runner=runner)
    win_records = _extract_daemon_window_records(raw_tel_lines)
    if not win_records:
        raise RuntimeError("S8.3 empty daemon JSONL telemetry (zero-fabrication gate)")
    timed_records = [rec for rec in win_records if rec["t"] is not None and rec["t"] >= t_exec_start]
    if not timed_records:
        raise RuntimeError("S8.3 missing timestamped daemon windows after t_exec_start (no ml_warmup/ordinal fallback)")
    baseline = [sample["mu"] for sample in baseline_samples]
    if len(baseline_samples) < 2:
        raise RuntimeError("S8.3 insufficient real macro baseline samples (zero-fabrication gate)")
    normalizer_frozen_by_detector = False
    if handle.is_lapis:
        drift_summary = metrics.macro_drift(
            samples=baseline_samples,
            target_class=target_class,
            per_class_samples=per_class_samples,
        )
        normalizer_frozen_by_detector = bool(drift_summary.get("normalizer_frozen_by_detector", False))
        any_init = bool(drift_summary.get("any_initialized", False))
        eval_delta = int(drift_summary.get("eval_delta", 0))
        if not any_init or eval_delta <= 0:
            raise RuntimeError(
                f"S8.3 macro_drift vacuous for target_class={target_class!r} "
                f"(any_initialized={any_init}, eval_delta={eval_delta}; fail-closed)"
            )

    # B05: report ramp_tpr (low_and_slow_ramp) separately from post_ramp_tpr (boiling_frog),
    # and label both gradual attack phases as positive instead of marking the ramp phase as benign (0).
    ramp_records = [rec for rec in timed_records if t_ramp_start <= rec["t"] < t_post_ramp_start]
    post_ramp_records = [rec for rec in timed_records if t_post_ramp_start <= rec["t"] <= t_ramp_end]
    ramp_tpr = (
        sum(1 for rec in ramp_records if rec["pred"] == 1) / len(ramp_records)
        if ramp_records else None
    )
    post_ramp_tpr = (
        sum(1 for rec in post_ramp_records if rec["pred"] == 1) / len(post_ramp_records)
        if post_ramp_records else None
    )
    labels = [1 if (t_ramp_start <= rec["t"] <= t_ramp_end) else 0 for rec in timed_records]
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
    r1_fallback_ips = tuple(f"198.19.1.{i}" for i in range(1, 25))
    r2_fallback_ips = tuple(
        ip_s
        for fam in families
        for ip_s in (traffic.BOTNET_V6_SAMPLE[:32] if fam == "ipv6" else traffic.BOTNET_V4_SAMPLE[:32])
    )
    r1_ips = _extract_generator_attacker_ips(r1_stdout, fallback_ips=r1_fallback_ips)
    r2_ips = _extract_generator_attacker_ips(r2_stdout, fallback_ips=r2_fallback_ips)
    actual_attacker_ips = tuple(dict.fromkeys((*r1_ips, *r2_ips)))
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

    extra = {
        "classification": {
            "macro_epoch": {"labels": labels, "predictions": preds, "scores": scores},
            "micro_source": micro_cls,
        },
        "macro_drift": {
            "baseline": baseline,
            "samples": baseline_samples,
            "ramp_tpr": ramp_tpr,
            "post_ramp_tpr": post_ramp_tpr,
            "in_domain_recall": None,
            "ood_recall": None,
            "target_class": target_class,
            "per_class_samples": per_class_samples,
        },
    }
    if run["engine"].startswith("lapis-two-tier-"):
        if not micro_samples:
            raise RuntimeError("S8.3 missing real micro_pop_state micro_drift samples (zero-fabrication gate)")
        extra["micro_drift"] = {
            "samples": micro_samples,
            "max_mad": _MICRO_MAX_MAD,
        }
    return {
        "probe": probe,
        "observations": {
            "drift_pattern": "boiling_frog",
            "macro_drift_target_class": target_class,
            "normalizer_frozen_by_detector": normalizer_frozen_by_detector,
            "macro_baseline_samples": baseline_samples,
            "exec_start_monotonic_s": t_exec_start,
            "ramp_start_monotonic_s": t_ramp_start,
            "post_ramp_start_monotonic_s": t_post_ramp_start,
            "ramp_end_monotonic_s": t_ramp_end,
            "recovery_s": recovery_s,
            "ramp_windows": len(ramp_records),
            "post_ramp_windows": len(post_ramp_records),
            "attacker_roster_size": len(actual_attacker_ips),
            "static_neighbors": static_neigh,
        },
        "extra_measurements": extra,
        "omit_default_packet_security": True,
    }


class S83BoilingFrogExecutor(ScenarioExecutor):
    scenario_id = "S8.3"
    needs_ml_warmup = True

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s8_3(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

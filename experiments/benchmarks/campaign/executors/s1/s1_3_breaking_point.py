"""S1.3 breaking-point stress executor."""

from __future__ import annotations

import threading
import time

from experiments.benchmarks.campaign import scenarios

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _run_node1_script,
    _start_remote_probe_loop,
)
from ..runtime import _hw_spec, _hw_tx_threads, _parse_json_stdout, probe_oob_management


def _exec_s1_3(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    variant = run["variant"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    sustain_s = max(1, sched["sustain_s"])
    families = scenarios.supported_families(run)
    if variant.isdigit():
        rates = [int(variant)]
        wire_max_mode = None
    elif variant == "msr_confirmation":
        rates = [int(r) for r in (hw_spec.get("msr_rates_pps") or hw_spec.get("search_rates_pps") or (25000,))]
        wire_max_mode = None
    else:
        wire_max_pps = int(hw_spec.get("wire_max_pps", 0) or 0)
        rates = [wire_max_pps]
        wire_max_mode = "virtio_fabric_ceiling" if wire_max_pps > 0 else "unpaced_wire_max"

    bp_samples = []
    last_probe = None
    total_attack_offered = 0
    total_step_s = 0
    step_drain_s = float(cfg.get("step_drain_s", 2.0))
    for idx, rate in enumerate(rates):
        if idx > 0 and step_drain_s > 0:
            runner.sleep(step_drain_s)
        step_s = sustain_s if len(rates) == 1 else max(1, sustain_s // len(rates))
        total_step_s += step_s
        probe_h = _start_remote_probe_loop(
            runner, cfg, families, float(step_s), run["seed"] + idx, work_dir, f"s1_3_{idx}",
        )
        probe = None
        try:
            tx_threads = _hw_tx_threads(protocol, cfg)
            s13_args = [
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--profile", "mix",
                "--dport", "9999",
                "--ip-mode", "disjoint",
                "--backend", "auto",
                "--pps", str(rate),
                "--seconds", str(step_s),
                "--seed", str(run["seed"] + idx),
                "--isolated-confirmed",
            ]
            if tx_threads > 0:
                s13_args.extend(["--threads", str(tx_threads)])
            # AUD-OOB-01: Probe OOB management periodically DURING active burst_sender load.
            oob_box: dict = {"timeouts": 0, "alive": True, "samples": 0}
            oob_stop = threading.Event()

            def _mid_burst_oob():
                first_wait = min(5.0, max(1.0, step_s / 3.0))
                interval_s = max(10.0, min(30.0, step_s / 3.0))
                if oob_stop.wait(first_wait):
                    return
                while not oob_stop.is_set():
                    res_oob = probe_oob_management(
                        runner, cfg, is_lapis=handle.is_lapis, samples=2, monotonic=monotonic,
                    )
                    oob_box["oob"] = res_oob
                    oob_box["timeouts"] += int(res_oob.get("timeouts", 0))
                    oob_box["samples"] += 1
                    if not handle.check_alive():
                        oob_box["alive"] = False
                    if oob_stop.wait(interval_s):
                        break

            oob_thread = threading.Thread(target=_mid_burst_oob, daemon=True)
            oob_thread.start()
            res = _run_node1_script(
                runner, cfg, "burst_sender.py",
                s13_args,
                timeout=int(max(60, step_s + 45)),
                is_wire_max=(wire_max_mode is not None),
            )
            oob_stop.set()
            oob_thread.join(timeout=30.0)
            if res.returncode != 0:
                raise RuntimeError(f"S1.3 burst_sender.py failed at rate={rate} (rc={res.returncode})")
            info = _parse_json_stdout(res.stdout, "burst_sender.py")
            tx_pkts = int(info.get("tx_packets", 0))
            if tx_pkts <= 0:
                raise RuntimeError(f"S1.3 burst_sender.py sent 0 packets at rate={rate}")
            total_attack_offered += tx_pkts
            raw_ach = float(info.get("achieved_pps", 0) or 0)
            achieved_pps = int(round(raw_ach)) if raw_ach > 0 else rate
            if achieved_pps <= 0:
                raise RuntimeError(f"S1.3 burst_sender.py reported non-positive achieved_pps at rate={rate}")
            if oob_box["samples"] == 0:
                oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=2, monotonic=monotonic)
                oob_box["timeouts"] += int(oob.get("timeouts", 0))
            control_stable = oob_box["timeouts"] == 0 and bool(oob_box["alive"]) and handle.check_alive()
            probe = _finish_remote_probe_loop(runner, cfg, probe_h)
        finally:
            if probe is None:
                _abort_remote_probe_loop(runner, cfg, probe_h)
        last_probe = probe
        bp_samples.append({
            "pps": achieved_pps,
            "bsr_pct": float(probe["bsr_pct"]),
            "control_stable": control_stable,
        })
    obs_s1_3 = {"variant": variant, "sustain_s": sustain_s, "target_pps": rates[-1]}
    if wire_max_mode is not None:
        obs_s1_3["wire_max_mode"] = wire_max_mode
    return {
        "probe": last_probe,
        "observations": obs_s1_3,
        "extra_measurements": {"breaking_point": {"samples": bp_samples}},
        "attack_offered": total_attack_offered,
        "attack_onset_s": 0.0,
        "attack_stop_s": float(total_step_s),
        "attack_sustain_s": float(total_step_s),
    }



class S13BreakingPointExecutor(ScenarioExecutor):
    scenario_id = "S1.3"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s1_3(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

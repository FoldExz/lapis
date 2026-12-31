"""Base executor for S5 IPv6 scenarios."""

from __future__ import annotations

import time

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _run_node1_traffic,
    _start_remote_probe_loop,
)
from ..runtime import _extract_tx_packets, _hw_spec, _hw_tx_threads


def _exec_s5(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    baseline_s = max(0, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(0, int(sched["recovery_s"]))
    total_s = max(1, baseline_s + sustain_s + recovery_s + 4)
    subcase = "volumetric" if scenario == "S5.1" else "torture"
    v6_pps = int(hw_spec.get("ipv6_volumetric_pps", 20000) if subcase == "volumetric" else hw_spec.get("ipv6_torture_pps", 500))
    probe_h = _start_remote_probe_loop(runner, cfg, ["ipv6"], float(total_s), run["seed"], work_dir, scenario)
    probe = None
    try:
        if baseline_s > 0:
            runner.sleep(baseline_s)
        s5_args = [
            "--mode", "ipv6-suite",
            "--subcase", subcase,
            "--family", "ipv6",
            "--pps", str(v6_pps),
            "--duration-s", str(sustain_s),
            "--iface", cfg["node1_if"],
            "--dst-mac", cfg["node2_outside_mac"],
            "--dst-v6", cfg["vip_v6"],
            "--seed", str(run["seed"]),
            "--isolated-confirmed",
        ]
        tx_threads = _hw_tx_threads(protocol, cfg)
        if tx_threads > 0:
            s5_args.extend(["--threads", str(tx_threads)])
        res = _run_node1_traffic(
            runner, cfg,
            s5_args,
            timeout=int(max(45, sustain_s + 30)),
        )
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} ipv6-suite failed (rc={res.returncode})")
        attack_offered = _extract_tx_packets(res.stdout, f"traffic({subcase})")
        if recovery_s > 0:
            runner.sleep(recovery_s)
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)
    return {
        "probe": probe,
        "observations": {"family": "ipv6", "subcase": subcase, "sustain_s": sustain_s, "pps": v6_pps},
        "attack_offered": attack_offered,
    }



class BaseIpv6Executor(ScenarioExecutor):
    def execute(self, ctx: RunContext) -> dict:
        return _exec_s5(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

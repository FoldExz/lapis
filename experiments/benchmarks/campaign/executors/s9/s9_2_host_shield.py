"""S9.2 host-2vm shield executor."""

from __future__ import annotations

import re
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
from ..runtime import (
    DryRunner,
    _extract_tx_packets,
    _hw_spec,
    _parse_ok_json,
    probe_oob_management,
    run_lapisctl,
)


def _parse_sock_ops_established(status_text: str) -> int | None:
    m = re.search(r"\bsk_established_cnt=(\d+)\b", status_text or "")
    return int(m.group(1)) if m else None



def _exec_s9_2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    variant = run["variant"]
    families = scenarios.supported_families(run)
    sched = run["schedule"]
    obs = {"topology": "host-2vm", "variant": variant}
    sockops_before_cnt: int | None = None
    if handle.is_lapis:
        kern_json = _parse_ok_json(run_lapisctl(runner, cfg, "inspect", "kernel", check=True).stdout, "inspect kernel")
        sockops_before = (run_lapisctl(runner, cfg, "inspect", "tcp-observer", check=True).stdout or "").strip()
        obs["tcx_egress_present"] = bool((kern_json.get("hook_capabilities") or {}).get("tc_egress", False))
        obs["sock_ops_before"] = sockops_before[:200]
        sockops_before_cnt = _parse_sock_ops_established(sockops_before)
        obs["sock_ops_status"] = sockops_before[:200]
    attack_offered = 0
    attack_pps = int(_hw_spec(protocol, cfg).get("attack_pps", 50000))
    sustain_s = max(2, int(sched["sustain_s"]))
    h1_dur = 3.0 if isinstance(runner, DryRunner) else float(min(30, max(3, int(sched.get("baseline_s", 15)))))
    probe_dur = float(sustain_s) if variant == "H2_H3" else h1_dur
    probe_h = _start_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"], work_dir, f"s9_2_{variant}")
    probe = None
    oob_box: dict = {}
    try:
        if variant == "H2_H3":
            def _probe_oob_under_attack():
                runner.sleep(min(5.0, sustain_s / 2.0))
                oob_box["oob"] = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)

            oob_thread = threading.Thread(target=_probe_oob_under_attack)
            oob_thread.start()
            try:
                res = _run_node1_script(
                    runner, cfg, "multi_attack_gen.py",
                    [
                        "--iface", cfg["node1_if"],
                        "--dst-mac", cfg["node2_outside_mac"],
                        "--dst-ip", cfg["vip_v4"],
                        "--seconds", str(sustain_s),
                        "--pps", str(attack_pps),
                        "--ip-mode", "disjoint",
                        "--seed", str(run["seed"]),
                        "--isolated-confirmed",
                    ],
                    timeout=int(max(60, sustain_s + 45)),
                )
            finally:
                oob_thread.join(timeout=30.0)
            if res.returncode != 0:
                raise RuntimeError(f"S9.2 H2_H3 multi_attack_gen.py failed (rc={res.returncode})")
            attack_offered = _extract_tx_packets(res.stdout, "multi_attack_gen.py")
            if attack_offered <= 0:
                raise RuntimeError("S9.2 H2_H3 multi_attack_gen.py transmitted 0 packets")
        oob = oob_box.get("oob") or probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=5, monotonic=monotonic)
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)
    if handle.is_lapis:
        sockops_after = (run_lapisctl(runner, cfg, "inspect", "tcp-observer", check=True).stdout or "").strip()
        obs["sock_ops_status"] = sockops_after[:200]
        after_cnt = _parse_sock_ops_established(sockops_after)
        if sockops_before_cnt is not None and after_cnt is not None:
            obs["sk_established_cnt_before"] = sockops_before_cnt
            obs["sk_established_cnt_after"] = after_cnt
            obs["sk_established_cnt_delta"] = after_cnt - sockops_before_cnt
    res_s92 = {
        "probe": probe,
        "observations": obs,
        "extra_measurements": {"oob": oob},
        "attack_offered": attack_offered,
    }
    if variant == "H2_H3":
        res_s92["attack_onset_s"] = 0.0
        res_s92["attack_stop_s"] = float(sustain_s)
    return res_s92



class S92HostShieldExecutor(ScenarioExecutor):
    scenario_id = "S9.2"
    skip_static_neighbors = True
    l2_local_scenario = True

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s9_2(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

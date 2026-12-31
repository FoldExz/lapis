"""Base executor for S2 single-vector flood scenarios."""

from __future__ import annotations

import time

from experiments.benchmarks.campaign import scenarios

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _run_node1_script,
    _run_node1_traffic,
    _start_remote_probe_loop,
)
from ..runtime import _extract_tx_packets, _hw_spec, _hw_tx_threads


def _exec_s2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    scenario = run["scenario"]
    sched = run["schedule"]
    hw_spec = _hw_spec(protocol, cfg)
    attack_pps = int(hw_spec.get("ntp_amp_pps", hw_spec.get("attack_pps", 50000))) if scenario == "S2.6" else int(hw_spec.get("attack_pps", 50000))
    baseline_s = max(1, int(sched["baseline_s"]))
    sustain_s = max(1, int(sched["sustain_s"]))
    recovery_s = max(1, int(sched["recovery_s"]))
    # Pad probe duration slightly so SSH generator spawn never truncates the recovery tail.
    total_s = baseline_s + sustain_s + recovery_s + 4
    families = scenarios.supported_families(run)
    vector_map = {
        "S2.1": "arp",
        "S2.2": "icmp",
        "S2.3": "syn",
        "S2.4": "udp",
        "S2.4b": "udp_responder_poison",
        "S2.5": "dns_amp",
        "S2.6": "ntp_amp",
    }
    vec = vector_map[scenario]
    t0 = monotonic()
    probe_h = _start_remote_probe_loop(runner, cfg, families, float(total_s), run["seed"], work_dir, scenario)
    probe = None
    attack_onset_s = float(baseline_s)
    attack_stop_s = float(baseline_s + sustain_s)
    attack_offered = 0
    try:
        runner.sleep(baseline_s)
        attack_onset_s = round(max(0.0, monotonic() - t0), 3)
        if vec in {"syn", "udp", "udp_responder_poison"}:
            burst_prof = "udp" if vec == "udp_responder_poison" else vec
            burst_args = [
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-ip", cfg["vip_v4"],
                "--profile", burst_prof,
                "--ip-mode", "disjoint",
                "--backend", "auto",
                "--pps", str(attack_pps),
                "--seconds", str(sustain_s),
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ]
            if vec == "udp":
                burst_args.extend(["--dport", "9999"])
            elif vec == "udp_responder_poison":
                burst_args.extend(["--dport", "9000"])
            tx_threads = _hw_tx_threads(protocol, cfg)
            if tx_threads > 0:
                burst_args.extend(["--threads", str(tx_threads)])
            res = _run_node1_script(
                runner, cfg, "burst_sender.py",
                burst_args,
                timeout=int(max(60, sustain_s + 45)),
            )
            label = "burst_sender.py"
        elif vec == "dns_amp":
            # Pure DNS amplification via traffic.py does not use node1 reflector namespaces; avoid
            # unnecessary reflector setup/ip_forward toggle and +2-5s TTD/TTM timing inflation.
            s2_dns_args = [
                "--mode", "single-vector",
                "--vector", "dns_amp",
                "--subcase", "default",
                "--pps", str(attack_pps),
                "--duration-s", str(sustain_s),
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-v4", cfg["vip_v4"],
                "--backend", "auto",
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ]
            tx_threads = _hw_tx_threads(protocol, cfg)
            if tx_threads > 0:
                s2_dns_args.extend(["--threads", str(tx_threads)])
            res = _run_node1_traffic(
                runner, cfg,
                s2_dns_args,
                timeout=int(max(60, sustain_s + 45)),
            )
            label = "traffic(dns_amp)"
        else:
            subcase = "1400B" if vec == "icmp" else "default"
            s2_vec_args = [
                "--mode", "single-vector",
                "--vector", vec,
                "--subcase", subcase,
                "--pps", str(attack_pps),
                "--duration-s", str(sustain_s),
                "--iface", cfg["node1_if"],
                "--dst-mac", cfg["node2_outside_mac"],
                "--dst-v4", cfg["vip_v4"],
                "--backend", "auto",
                "--seed", str(run["seed"]),
                "--isolated-confirmed",
            ]
            tx_threads = _hw_tx_threads(protocol, cfg)
            if tx_threads > 0:
                s2_vec_args.extend(["--threads", str(tx_threads)])
            res = _run_node1_traffic(
                runner, cfg,
                s2_vec_args,
                timeout=int(max(60, sustain_s + 45)),
            )
            label = f"traffic({vec})"
        attack_stop_s = round(max(attack_onset_s + 0.001, monotonic() - t0), 3)
        if res.returncode != 0:
            raise RuntimeError(f"{scenario} generator {label} failed (rc={res.returncode})")
        attack_offered = _extract_tx_packets(res.stdout, label)
        if attack_offered <= 0:
            raise RuntimeError(f"{scenario} generator {label} transmitted 0 packets")
        runner.sleep(recovery_s)
        probe = _finish_remote_probe_loop(runner, cfg, probe_h)
    finally:
        if probe is None:
            _abort_remote_probe_loop(runner, cfg, probe_h)
    target_cls_map = {
        "S2.1": 0,  # C_ARP
        "S2.2": 1,  # C_ICMP
        "S2.3": 2,  # C_TCP
        "S2.4": 3,  # C_UDP
        "S2.4b": 3,  # C_UDP (Blind-UDP responder poisoning)
        "S2.5": 4,  # C_DNS
        "S2.6": 3,  # C_UDP (NTP amp)
    }
    return {
        "probe": probe,
        "observations": {"vector": vec, "attack_pps": attack_pps, "target_cls": target_cls_map[scenario]},
        "needs_security_timing": True,
        "target_cls": target_cls_map[scenario],
        "attack_onset_s": attack_onset_s,
        "attack_stop_s": attack_stop_s,
        "run_start_mono": t0,
        "attack_offered": attack_offered,
    }



class BaseFloodExecutor(ScenarioExecutor):
    """Shared execution engine for S2.1..S2.6 (incl. S2.4b)."""

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s2(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

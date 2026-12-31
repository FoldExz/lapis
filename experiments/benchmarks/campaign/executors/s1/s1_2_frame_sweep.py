"""S1.2 RFC 2544 frame-size sweep executor."""

from __future__ import annotations

import time
from contextlib import suppress

from experiments.benchmarks.campaign import scenarios, traffic

from ..base import (
    RunContext,
    ScenarioExecutor,
    _require_service_latency,
    _run_node1_traffic,
    _run_remote_probe_loop,
)
from ..runtime import (
    _hook,
    _hw_tx_threads,
    _parse_json_stdout,
    read_node1_tx_snapshot,
    read_node3_snapshot,
)


def _exec_s1_2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    spec = protocol["scenarios"]["S1.2"]
    hw_profile = cfg.get("hardware_profile") or "virtio_single_queue"
    search_rates = list(scenarios.profile_search_rates(protocol, hw_profile))
    families = scenarios.supported_families(run)
    rate_search = {}
    trial_s, _ = scenarios.frame_sweep_trial_seconds(
        spec, families, run["profile"], run["schedule"]["sustain_s"], rates=search_rates,
    )
    for fam in families:
        rate_search[fam] = {}
        for size in spec["frames"][fam]:
            size_key = str(size)
            if size_key == "IMIX":
                weights = traffic.IMIX_WEIGHTS_V6 if fam == "ipv6" else traffic.IMIX_WEIGHTS
                frame_bytes = sum(size_bytes * weight for size_bytes, weight in weights) / sum(
                    weight for _, weight in weights
                )
            else:
                frame_bytes = int(size_key)
            samples = []
            step_drain_s = float(cfg.get("step_drain_s", 2.0))
            for pps in search_rates:
                n1_b = _hook("read_node1_tx_snapshot", read_node1_tx_snapshot)(runner, cfg)
                n3_b = _hook("read_node3_snapshot", read_node3_snapshot)(runner, cfg, run["topology"])
                t_trial_b = monotonic()
                tx_threads = _hw_tx_threads(protocol, cfg)
                s12_args = [
                    "--mode", "frame-sweep",
                    "--family", fam,
                    "--frame-size", size_key,
                    "--pps", str(pps),
                    "--duration-s", str(trial_s),
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-v4", cfg["vip_v4"],
                    "--dst-v6", cfg["vip_v6"],
                    "--backend", "auto",
                    "--seed", str(run["seed"]),
                    "--isolated-confirmed",
                ]
                if tx_threads > 0:
                    s12_args.extend(["--threads", str(tx_threads)])
                res = _run_node1_traffic(
                    runner, cfg,
                    s12_args,
                    timeout=trial_s + 30,
                )
                t_trial_a = monotonic()
                if res.returncode != 0:
                    raise RuntimeError(f"S1.2 frame-sweep failed for {fam}/{size_key}@{pps} (rc={res.returncode})")
                n1_a = _hook("read_node1_tx_snapshot", read_node1_tx_snapshot)(runner, cfg)
                # RFC 2544 Section 23(d): wait for residual in-flight frames to arrive before reading final RX counters.
                if step_drain_s > 0:
                    runner.sleep(step_drain_s)
                n3_a = _hook("read_node3_snapshot", read_node3_snapshot)(runner, cfg, run["topology"])
                n1_tx_delta = n1_a["tx_packets"] - n1_b["tx_packets"]
                if n1_tx_delta <= 0:
                    raise RuntimeError(f"S1.2 frame-sweep observed offered=0 for {fam}/{size_key}@{pps}")
                gen_info = {}
                with suppress(RuntimeError):
                    gen_info = _parse_json_stdout(res.stdout, f"S1.2 {fam}/{size_key}@{pps}")
                gen_tx = int(gen_info.get("raw_tx_packets", gen_info.get("tx_packets", 0)))
                offered = gen_tx if (gen_tx > 0 and gen_tx <= n1_tx_delta) else n1_tx_delta
                gen_elapsed = float(gen_info.get("elapsed_s") or gen_info.get("duration_s") or 0.0)
                wall_elapsed = max(0.0, t_trial_a - t_trial_b)
                actual_s = gen_elapsed if gen_elapsed > 0.05 else (wall_elapsed if wall_elapsed > 0.05 else float(trial_s))
                fwd_raw = max(0, n3_a["nic"]["rx_packets"] - n3_b["nic"]["rx_packets"])
                forwarded = min(offered, fwd_raw)
                samples.append({
                    "target_pps": pps,
                    "pps": round(forwarded / actual_s, 3),
                    "offered_pps": round(offered / actual_s, 3),
                    "mbps": round(forwarded * frame_bytes * 8 / (actual_s * 1e6), 3),
                    "elapsed_s": round(actual_s, 3),
                    "offered": offered,
                    "forwarded": forwarded,
                    "raw_n3_rx_delta": fwd_raw,
                })
            rate_search[fam][size_key] = samples
    probe_dur = float(max(2, int(run["schedule"].get("baseline_s", 5))))
    probe = _run_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"], work_dir, "s1_2")
    return {
        "probe": probe,
        "observations": {
            "ipv6_minimum_frames": spec["ipv6_minimum_frames"],
            "search_rates_pps": search_rates,
            "s1_2_policy_mode": "inspect_no_drop_rfc2544",
            **({"lapis_mode": "observe"} if handle.is_lapis else {}),
        },
        "extra_measurements": {
            "rate_search": rate_search,
            "service_latency": _require_service_latency(probe),
        },
        "omit_default_packet_security": True,
    }



class S12FrameSweepExecutor(ScenarioExecutor):
    scenario_id = "S1.2"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s1_2(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

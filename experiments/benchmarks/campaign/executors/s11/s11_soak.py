"""S11 long-duration soak executor."""

from __future__ import annotations

import sys
import time

from experiments.benchmarks.campaign import latency_history, metrics, scenarios

from ..base import (
    RunContext,
    ScenarioExecutor,
    _abort_remote_probe_loop,
    _finish_remote_probe_loop,
    _run_node1_script,
    _run_remote_probe_loop,
    _start_remote_probe_loop,
)
from ..runtime import (
    EngineHandle,
    Runner,
    _commit_and_confirm,
    _extract_cb_jsonl_lines,
    _extract_tx_packets,
    _find_child_pids,
    _hook,
    _hw_spec,
    _hw_tx_threads,
    _parse_ok_json,
    labutil,
    probe_oob_management,
    read_node2_snapshot,
    run_lapisctl,
)


def _sample_process_resources(runner: Runner, handle: EngineHandle, elapsed_s: float) -> dict:
    pid = getattr(handle.proc, "pid", None)
    rss_bytes = 0
    fds = 0
    if isinstance(pid, int) and pid > 0:
        children = _find_child_pids(runner, pid)
        target_pid = children[-1] if children else pid
        stats = labutil.read_proc_tree_stats(target_pid)
        if stats:
            rss_bytes = int(stats.get("rss_kb", 0)) * 1024
        else:
            ps_res = runner.run(["ps", "-o", "rss=", "-p", str(target_pid)], timeout=5)
            if ps_res.returncode == 0 and (ps_res.stdout or "").strip().isdigit():
                rss_bytes = int(ps_res.stdout.strip()) * 1024
        fd_res = runner.run(["sudo", "-n", "ls", "-1", f"/proc/{target_pid}/fd"], timeout=5)
        if fd_res.returncode == 0:
            fds = len([ln for ln in (fd_res.stdout or "").splitlines() if ln.strip()])
    return {"time_s": round(elapsed_s, 3), "rss_bytes": rss_bytes, "fds": fds}



def _sample_map_entries(runner: Runner, cfg: dict) -> tuple[int, int, int, dict]:
    res = run_lapisctl(runner, cfg, "inspect", "kernel", check=True)
    kern = _parse_ok_json(res.stdout, "inspect kernel")
    bpf_maps = kern.get("bpf_maps")
    if not isinstance(bpf_maps, list) or not bpf_maps:
        raise ValueError("inspect kernel JSON missing non-empty bpf_maps")
    observed = {
        row["name"]: {"entries": row["entries"], "max_entries": row["max_entries"]}
        for row in bpf_maps
        if isinstance(row, dict) and type(row.get("entries")) is int and type(row.get("max_entries")) is int
        and 0 <= row["entries"] <= row["max_entries"] and row["max_entries"] > 0
    }
    if not observed:
        raise ValueError("inspect kernel JSON contains no measured map occupancy")
    entries = sum(row["entries"] for row in observed.values())
    max_entries = sum(row["max_entries"] for row in observed.values())
    evictions = int(kern.get("map_full_errors", 0))
    return entries, max_entries, evictions, observed



def _exec_s11(protocol, run, handle, cfg, runner, work_dir, *,
              tx_interval_s: float = 300.0, wave_interval_s: float = 180.0,
              sample_interval_s: float = 60.0, monotonic=time.monotonic):
    sustain_s = max(1, int(run["schedule"]["sustain_s"]))
    families = scenarios.supported_families(run)
    start = monotonic()
    deadline = start + sustain_s
    next_tx = start + tx_interval_s
    next_wave = start + min(wave_interval_s, max(1.0, sustain_s / 3.0))

    process_samples = []
    occupancy_samples = []
    oob_samples = []
    oob_timeouts = 0
    latency_replay = {
        "run_id": run["run_id"],
        "engine": run["engine"],
        "scenario": run.get("scenario"),
        "group": run.get("group"),
        "variant": run.get("variant"),
        "intervals": [],
    }
    latency_artifact = work_dir / "benchmark_latency.json"
    shared_latency = None
    if handle.log_path and handle.log_path.parent != work_dir:
        candidate = handle.log_path.parent / "latency" / f"{handle.log_path.stem}.json"
        if candidate.parent.is_dir():
            shared_latency = candidate
    benign_att = 0
    benign_ok = 0
    atk_drop_total = 0
    atk_tx_total = 0
    atk_att_total = 0
    tx_count = 0
    wave_count = 0
    entries = 0
    max_entries = 0
    evictions = 0
    per_map = {}

    iteration = 0
    while True:
        now = monotonic()
        elapsed = max(0.0, now - start)
        if iteration > 0 and now >= deadline:
            break
        probe_dur = min(5.0, max(1.0, deadline - now))
        do_wave = monotonic() >= next_wave and monotonic() < deadline
        if do_wave:
            wave_count += 1
            n2_wb = _hook("read_node2_snapshot", read_node2_snapshot)(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
            probe_h = _start_remote_probe_loop(
                runner, cfg, families, max(5.0, probe_dur), run["seed"] + iteration, work_dir, f"s11_{iteration}",
            )
            probe = None
            hw_spec = _hw_spec(protocol, cfg)
            wave_pps = int(hw_spec.get("s11_wave_pps", hw_spec.get("attack_pps", 30000)))
            wave_s = max(1, int(hw_spec.get("s11_wave_s", 5)))
            try:
                tx_threads = _hw_tx_threads(protocol, cfg)
                s11_args = [
                    "--iface", cfg["node1_if"],
                    "--dst-mac", cfg["node2_outside_mac"],
                    "--dst-ip", cfg["vip_v4"],
                    "--profile", "mix",
                    "--dport", "9999",
                    "--ip-mode", "disjoint",
                    "--backend", "auto",
                    "--pps", str(wave_pps),
                    "--seconds", str(wave_s),
                    "--seed", str(run["seed"] + wave_count),
                    "--isolated-confirmed",
                ]
                if tx_threads > 0:
                    s11_args.extend(["--threads", str(tx_threads)])
                res = _run_node1_script(
                    runner, cfg, "burst_sender.py",
                    s11_args,
                    timeout=int(max(30, wave_s + 25)),
                )
                if res.returncode != 0:
                    raise RuntimeError(f"S11 wave {wave_count} burst_sender.py failed (rc={res.returncode})")
                wave_pkts = _extract_tx_packets(res.stdout, f"s11_wave_{wave_count}")
                if wave_pkts <= 0:
                    raise RuntimeError(f"S11 wave {wave_count} sent 0 packets")
                probe = _finish_remote_probe_loop(runner, cfg, probe_h)
            finally:
                if probe is None:
                    _abort_remote_probe_loop(runner, cfg, probe_h)
            n2_wa = _hook("read_node2_snapshot", read_node2_snapshot)(runner, cfg, is_lapis=handle.is_lapis, topology=run["topology"])
            side = "outside" if run["topology"] == "inline" else "total"
            vb_all, va_all = n2_wb.get("verdict") or {}, n2_wa.get("verdict") or {}
            use_side = side if (va_all.get(side, {}).get("rx", 0) > 0 or va_all.get(side, {}).get("drop", 0) > 0) else "total"
            vb, va = vb_all.get(use_side, vb_all), va_all.get(use_side, va_all)
            wave_drop = max(0, int(va.get("drop", 0)) - int(vb.get("drop", 0))) if handle.is_lapis else 0
            wave_tx = max(0, int(va.get("tx", 0)) - int(vb.get("tx", 0))) if handle.is_lapis else 0
            atk_att_total += wave_pkts
            atk_drop_total += min(wave_pkts, wave_drop)
            atk_tx_total += min(wave_pkts, wave_tx)
            next_wave += wave_interval_s
        else:
            probe = _run_remote_probe_loop(runner, cfg, families, probe_dur, run["seed"] + iteration, work_dir, f"s11_{iteration}")

        benign_att += int(probe["attempted"])
        benign_ok += int(probe["completed"])

        process_samples.append(_sample_process_resources(runner, handle, elapsed))
        if handle.is_lapis:
            entries, max_entries, evictions, per_map = _sample_map_entries(runner, cfg)
            occupancy_samples.append([round(elapsed, 3), entries])

        oob = probe_oob_management(runner, cfg, is_lapis=handle.is_lapis, samples=2, monotonic=monotonic)
        oob_samples.extend(oob["samples_ms"])
        oob_timeouts += oob["timeouts"]
        phase = "wave_overlap" if do_wave else "between_waves" if wave_count else "before_first_wave"
        interval = latency_history.probe_interval(probe, phase=phase)
        if interval is not None:
            interval["oob_time_ms"] = round(time.time() * 1000)
            interval["oob"] = latency_history.summarize(
                oob["samples_ms"], len(oob["samples_ms"]) + oob["timeouts"], len(oob["samples_ms"]),
            )
            latency_replay["intervals"].append(interval)
            latency_replay["oob_summary"] = metrics.oob_latency(oob_samples, timeouts=oob_timeouts)
            latency_history.write_replay(latency_artifact, latency_replay)
            if shared_latency:
                try:
                    latency_history.write_replay(shared_latency, latency_replay, shared=True)
                except OSError as error:
                    print(f"Benchmark latency publish failed: {error}", file=sys.stderr)

        if handle.is_lapis and monotonic() >= next_tx:
            tx_count += 1
            _commit_and_confirm(runner, cfg, f"soak-tx-{tx_count}", timeout_s=15)
            next_tx += tx_interval_s

        handle.check_alive()
        iteration += 1
        rem = deadline - monotonic()
        if rem <= 0:
            break
        runner.sleep(min(sample_interval_s, rem))

    if len(process_samples) < 2:
        process_samples.append(_sample_process_resources(runner, handle, max(1.0, monotonic() - start)))
    if handle.is_lapis and len(occupancy_samples) < 2:
        entries, max_entries, evictions, per_map = _sample_map_entries(runner, cfg)
        occupancy_samples.append([round(max(1.0, monotonic() - start), 3), entries])

    cb_lines = _extract_cb_jsonl_lines(handle.log_path, runner=runner)
    if handle.is_lapis and not cb_lines:
        raise RuntimeError("S11 missing real daemon cb_ns telemetry in lapis_telemetry.jsonl")
    if benign_att <= 0:
        raise RuntimeError("S11 recorded zero benign probe attempts")
    return {
        "observations": {
            "soak_seconds": sustain_s,
            "tx_cycles": tx_count,
            "attack_waves": wave_count,
        },
        "extra_measurements": {
            "security": {
                "pure_benign": [benign_ok, benign_att],
                "cgnat_benign": [0, 0],
                "attack": [atk_drop_total, atk_att_total],
                "collateral": [0, 0],
                "attack_attribution": "pooled_diagnostic",
                "challenged_tx": atk_tx_total,
            },
            "callbacks": {"lines": cb_lines},
            "process": {"samples": process_samples},
            "map": {
                "entries": entries,
                "max_entries": max_entries,
                "evictions": evictions,
                "seconds": max(1.0, float(sustain_s)),
                "occupancy_samples": occupancy_samples,
                "per_map": per_map,
            },
            "oob": {"samples_ms": oob_samples, "timeouts": oob_timeouts},
        },
        "omit_default_packet_security": True,
    }



class S11SoakExecutor(ScenarioExecutor):
    scenario_id = "S11"

    def execute(self, ctx: RunContext) -> dict:
        opts = dict(ctx.soak_options or {})
        return _exec_s11(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic, **opts,
        )

"""S1.1 benign baseline executor."""

from __future__ import annotations

import json
import time
from contextlib import suppress

from experiments.benchmarks.campaign import scenarios

from ..base import (
    RunContext,
    ScenarioExecutor,
    _require_iperf_report,
    _require_service_latency,
    _run_remote_probe_loop,
)
from ..runtime import _parse_json_stdout


def _exec_s1_1(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    sched = run["schedule"]
    total_s = max(1, sched["baseline_s"] + sched["sustain_s"] + sched["recovery_s"])
    families = scenarios.supported_families(run)
    probe = _run_remote_probe_loop(runner, cfg, families, total_s, run["seed"], work_dir, "s1_1")
    # AUD-S1-BULK: Probe loop paces iperf3 at 1 Mbps (--fq-rate 1M) to measure availability without
    # starving latency probes; run a short unthrottled bulk TCP iperf3 stream per family to capture
    # true dataplane bulk goodput (Mbps) and retransmit rate alongside the 6-service BSR/latency loop.
    bulk_s = min(5, max(2, int(sched.get("sustain_s", 5))))
    iperf_port = int(cfg.get("iperf_port", 5201))
    bulk_reports: dict[str, dict] = {}
    for family in families:
        suffix = "v6" if family == "ipv6" else "v4"
        src_ip = cfg.get(f"benign_primary_{suffix}")
        dst_ip = cfg.get(f"vip_{suffix}")
        if not src_ip or not dst_ip:
            continue
        res = runner.ssh(
            cfg["node1_ssh"],
            [
                "iperf3", "-6" if family == "ipv6" else "-4",
                "-B", src_ip, "-c", dst_ip, "-p", str(iperf_port),
                "-t", str(bulk_s), "-P", "16", "-J",
            ],
            timeout=bulk_s + 25,
        )
        if res.returncode == 0 and (res.stdout or "").strip().startswith("{"):
            with suppress(RuntimeError):
                rep = _parse_json_stdout(res.stdout, f"S1.1 bulk {family} iperf3")
                end_rx = (rep.get("end", {}).get("sum_received") or {}).get("bits_per_second", 0)
                if not rep.get("error") and float(end_rx or 0) > 0:
                    bulk_reports[family] = rep
                    (work_dir / f"iperf_bulk_{family}.json").write_text(
                        json.dumps(rep, indent=2, sort_keys=True), encoding="utf-8",
                    )
    primary_iperf = bulk_reports.get("ipv4") or next(iter(bulk_reports.values()), None) or _require_iperf_report(probe)
    return {
        "probe": probe,
        "observations": {
            "attackers": 0,
            "per_service_bsr": probe.get("per_service") or {},
            **(
                {"iperf_reports_by_family": probe["iperf_reports_by_family"]}
                if probe.get("iperf_reports_by_family")
                else {}
            ),
            **(
                {"iperf_bulk_reports_by_family": bulk_reports}
                if bulk_reports
                else {}
            ),
        },
        "extra_measurements": {
            "service_latency": _require_service_latency(probe),
            "iperf": {"report": primary_iperf},
        },
        "attack_offered": 0,
    }



class S11BenignExecutor(ScenarioExecutor):
    scenario_id = "S1.1"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s1_1(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

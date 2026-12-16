"""Build and inspect per-run latency replay from campaign probe artifacts."""
from __future__ import annotations

import argparse
import json
import math
import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

from . import metrics_v2

RUN_KEY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")
PROBE_FILE = re.compile(r"probe_.+_[0-9]+\.json|probe_[a-zA-Z0-9._-]+\.json")


def summarize(samples, attempted, completed):
    values = [float(value) for value in samples
              if type(value) in (int, float) and math.isfinite(value) and value >= 0]
    return {
        "attempted": attempted,
        "completed": completed,
        "samples": len(values),
        "p50_ms": metrics_v2.percentile(values, 50),
        "p95_ms": metrics_v2.percentile(values, 95),
        "p99_ms": metrics_v2.percentile(values, 99),
    }


def probe_interval(probe, phase=None):
    stamp = probe.get("start_wall_s")
    if type(stamp) not in (int, float) or not math.isfinite(stamp) or stamp <= 0:
        return None
    services = {}
    latencies = probe.get("service_latency", {})
    timings = probe.get("http_timings", {})
    for service, counts in probe.get("per_service", {}).items():
        attempted, completed = counts["attempted"], counts["completed"]
        if type(attempted) is int and type(completed) is int and 0 <= completed <= attempted:
            services[service] = summarize(latencies.get(service, []), attempted, completed)
            if type(counts.get("timeouts")) is int and 0 <= counts["timeouts"] <= attempted - completed:
                services[service]["timeouts"] = counts["timeouts"]
            for metric, samples in timings.get(service, {}).items():
                if metric in ("ttfb", "transfer"):
                    derived = summarize(samples, attempted, completed)
                    if "timeouts" in services[service]:
                        derived["timeouts"] = services[service]["timeouts"]
                    services[f"{service}_{metric}"] = derived
    return {"time_ms": round(stamp * 1000), "phase": phase, "services": services} if services else None


def write_replay(path, replay, *, shared=False):
    path = Path(path)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            json.dump(replay, stream, allow_nan=False, separators=(",", ":"))
            stream.flush()
            if shared:
                os.fchmod(stream.fileno(), 0o640)
            os.fsync(stream.fileno())
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def _traffic_summary(manifest):
    metrics = manifest.get("metrics") or {}
    pkt = (metrics.get("packet") or {}).get("pps") or {}
    sec = metrics.get("security") or {}
    cpu = ((metrics.get("cpu") or {}).get("node2") or {}).get("cpu") or {}
    bsr = sec.get("pure_benign_bsr_pct")
    if bsr is None:
        bsr = sec.get("cgnat_benign_bsr_pct")
    summary = {
        "offered_pps": pkt.get("offered"),
        "rx_pps": pkt.get("rx"),
        "forwarded_pps": pkt.get("forwarded"),
        "dropped_pps": pkt.get("dut_dropped"),
        "bsr_pct": bsr,
        "adr_pct": sec.get("adr_pct"),
        "cpu_pct": cpu.get("total"),
    }
    return summary if any(v is not None for v in summary.values()) else None


def read_run(run_dir):
    manifest = json.loads((run_dir / "run_manifest.json").read_text())
    run = manifest["run"]
    saved = run_dir / "work" / "benchmark_latency.json"
    if saved.is_file():
        replay = json.loads(saved.read_text())
    else:
        intervals = []
        for path in (run_dir / "work").glob("probe_*.json"):
            if not PROBE_FILE.fullmatch(path.name):
                continue
            interval = probe_interval(json.loads(path.read_text()))
            if interval:
                intervals.append(interval)
        replay = {"run_id": run["run_id"], "engine": run["engine"],
                  "intervals": sorted(intervals, key=lambda item: item["time_ms"])}
    replay["scenario"] = run.get("scenario")
    replay["group"] = run.get("group")
    replay["variant"] = run.get("variant")
    replay["status"] = manifest.get("status")
    sched = run.get("schedule") or {}
    dur_s = sum(int(sched.get(k) or 0) for k in ("baseline_s", "sustain_s", "recovery_s"))
    if dur_s > 0:
        replay["duration_ms"] = dur_s * 1000
    summary = _traffic_summary(manifest)
    if summary is not None:
        replay["traffic_summary"] = summary
    replay["oob_summary"] = manifest.get("metrics", {}).get("oob")
    return replay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--publish", type=Path, metavar="LATENCY_DIR",
                        help="Publish replay in the configured WebUI latency directory")
    args = parser.parse_args()
    replay = read_run(args.run_dir)
    if not RUN_KEY.fullmatch(replay["run_id"]):
        parser.error("invalid run ID")
    if args.publish:
        write_replay(args.publish / f"{replay['run_id']}.json", replay, shared=True)
    else:
        print(json.dumps(replay, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()

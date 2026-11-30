#!/usr/bin/env python3
"""Summarize archived mixed-load measurements and their evidence limits."""

import argparse
import hashlib
import json
import math
from collections import Counter
from pathlib import Path

NS = 10**9


def json_file(path):
    return json.loads(path.read_text())


def json_lines(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if line.lstrip().startswith("{")]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def probe_observations(operations, duration_s):
    grouped = {}
    for op in operations:
        grouped.setdefault(op["kind"], []).append(op)
    results = {}
    for service, rows in grouped.items():
        successes = [row for row in rows if row["outcome"] == "success"]
        latencies = sorted(row["latency_ns"] / 1e6 for row in successes if row["latency_ns"] is not None)
        results[service] = {
            "outcomes": dict(Counter(row["outcome"] for row in rows)),
            "success_rate": len(successes) / len(rows),
            "successful_response_bytes_s": sum(row["response_bytes"] or 0 for row in successes) / duration_s,
            "p95_success_ms": latencies[math.ceil(0.95 * len(latencies)) - 1] if latencies else None,
            "p99_success_ms": latencies[math.ceil(0.99 * len(latencies)) - 1] if latencies else None,
        }
    return results


def audit_run(directory):
    summary, generator, job, benign = (
        json_file(directory / f"{name}.json") for name in ("summary", "attack", "benign-job", "benign")
    )
    samples = json_lines(directory / "timeseries.jsonl")
    origin = generator["host_before"]["wall_ns"]
    probe_seconds = (benign["mono_end_ns"] - benign["mono_start_ns"]) / NS
    event_file = directory / "lapis-events.jsonl"
    event_modes = None
    if event_file.is_file():
        events = json_lines(event_file)
        windows = [ev for ev in events if ev.get("ev") == "window"]
        starts = [ev for ev in events if ev.get("ev") == "start"]
        event_modes = {
            "start": starts,
            "model_selectors": dict(Counter(ev["model_sel"] for ev in windows)),
            "enforce": dict(Counter(ev["enforce"] for ev in windows)),
            "format_markers": dict(Counter(ev["enc"][14] for ev in windows)),
            "valid": dict(Counter(ev["valid"] for ev in windows)),
        }
    return {
        "run": summary["run_id"],
        "engine": summary["engine"],
        "requested_s": summary["seconds"],
        "generator": {key: generator[key] for key in (
            "mode", "seed", "target_pps", "duration_s", "raw_achieved_pps", "raw_tx_packets", "raw_send_errors",
        )} | {
            "wall_snapshot_span_s": (generator["host_after"]["wall_ns"] - origin) / NS,
            "dns_queries_tx": generator["dns"]["dns_queries_tx"],
            "dns_send_errors": generator["dns"]["dns_send_errors"],
            "source_records": dict(Counter(event["event"] for event in generator["history"])),
        },
        "benign": {
            "job": job,
            "duration_s": probe_seconds,
            "node1_wall_s_relative_to_generator_snapshot": [(benign[key] - origin) / NS for key in ("start_ns", "end_ns")],
            "complete": benign["complete"],
            "timing_ok": benign["timing_ok"],
            "operation_count": len(benign["operations"]),
            "per_proto_archived": summary["benign"]["per_proto"],
            "per_proto_probe_only": probe_observations(benign["operations"], probe_seconds),
        },
        "node2_samples": {"count": len(samples), "fields": sorted(samples[0])},
        "measurement_summary": {key: summary[key] for key in (
            "n2_rx_pps_avg", "n2_fwd_pps_avg", "n2_cpu_avg", "n2_cpu_peak", "n3_cpu_pct",
            "n2_rx_drop_tot", "n2_softnet_drop_tot",
        )},
        "lapis": event_modes,
        "sha256": {path.name: digest(path) for path in sorted(directory.iterdir()) if path.is_file()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    log = args.archive / "bench.log"
    order = [row["run_id"] for row in json_lines(log)]
    print(json.dumps({
        "bench_log_sha256": digest(log),
        "runs": [audit_run(args.archive / "runs" / run_id) for run_id in order],
    }, indent=2))


if __name__ == "__main__":
    main()

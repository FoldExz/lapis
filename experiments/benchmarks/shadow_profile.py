"""Compute a read-only floor recommendation from one labelled benign interval."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import sys

if __package__ in (None, ""):
    _ROOT = str(Path(__file__).resolve().parents[2])
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)
    from experiments.benchmarks.release_gates import NS, decode_json, integer, require
else:
    from .release_gates import NS, decode_json, integer, require


CLASSES = ("arp", "icmp", "tcp", "udp", "dns")


def rows(stream, checksum):
    for raw in stream:
        checksum.update(raw)
        if raw.strip():
            yield decode_json(raw)


def recommend(events, plan):
    gen = integer(plan["gen_id"], "gen_id", 1)
    start = integer(plan["start_ns"], "start_ns")
    end = integer(plan["end_ns"], "end_ns", start + 1)
    min_windows = integer(plan["min_windows"], "min_windows", 1)
    prev = {}
    for name in CLASSES:
        bounds = plan["classes"][name]
        floor = integer(bounds["floor_min_abs"], f"{name} minimum")
        ceil = integer(bounds["ceil_max_abs"], f"{name} maximum", floor)
        require(ceil <= 0xFFFFFFFF, f"{name} maximum exceeds floor_pps ABI range")
        prev[name] = integer(bounds["previous_pps"], f"{name} previous_pps", floor)
        require(prev[name] <= ceil, f"{name} previous recommendation exceeds its bound")
    result = {"gen_id": gen, "start_ns": start, "end_ns": end, "status": "frozen", "floor_pps": prev}
    if plan["benign_label_verified"] is not True or plan["egress_observation_complete"] is not True:
        return {**result, "reason": "benign labels or egress observation are incomplete"}

    # Both window boundaries and health sample_ns use CLOCK_BOOTTIME. A health
    # record after the interval can expose a lost final class or block event.
    windows = {}
    before, after = None, None
    health_between = []
    for row in events:
        if row.get("ev") == "health" and type(row.get("sample_ns")) is int:
            at = row["sample_ns"]
            if at <= start and (before is None or at > before["sample_ns"]):
                before = row
            if at >= end and (after is None or at < after["sample_ns"]):
                after = row
            if start < at < end:
                health_between.append(row)
        if row.get("ev") != "window":
            continue
        left = integer(row["start_ns"], "window start")
        right = integer(row["end_ns"], "window end")
        if left >= end or right <= start:
            continue
        if left < start or right > end or right <= left:
            return {**result, "reason": "interval must include whole windows"}
        key = (left, right, integer(row["epoch"], "window epoch"))
        cls = integer(row["cls"], "window class")
        window = windows.setdefault(key, {})
        if cls >= len(CLASSES) or cls in window:
            return {**result, "reason": "duplicate or unknown window class"}
        window[cls] = row

    if not before or not after:
        return {**result, "reason": "missing health samples before and after the interval"}
    loss = before.get("event_drops")
    if type(loss) is not int or loss < 0 or any(
        row.get("state") != "OK" or row.get("event_drops") != loss or row.get("state_update_failures") != 0 or
        row.get("confirmed_gen_id") != gen or any(
            type(row.get(key, 0)) is not int or row.get(key, 0) != 0
            for key in ("log_write_errors", "audit_write_errors", "log_dropped_records", "audit_dropped_records")
        )
        for row in [before, *health_between, after]
    ):
        return {**result, "reason": "health, confirmed generation or event loss changed"}

    if len(windows) < min_windows:
        return {**result, "reason": "too few complete windows"}
    samples = {name: [] for name in CLASSES}
    edge = start
    previous_epoch = None
    for (left, right, epoch), window in sorted(windows.items()):
        if left != edge or (previous_epoch is not None and epoch != ((previous_epoch + 1) & 0xFFFFFFFF)):
            return {**result, "reason": "missing or overlapping window"}
        edge, previous_epoch = right, epoch
        if len(window) != len(CLASSES):
            return {**result, "reason": "incomplete class set"}
        for cls, name in enumerate(CLASSES):
            row = window[cls]
            if (row.get("version") != 1 or row.get("window_gen_id") != gen or row.get("valid") != 1 or
                    row.get("event_drops") != loss):
                return {**result, "reason": "window generation, validity or event loss mismatch"}
            if (row.get("sketch_factor", 1) != 1 or row.get("sampled_cpus", 0) != 0 or
                    row.get("sketch_history_sampled", 0) != 0):
                return {**result, "reason": "sketch sampling indicates CPU overload"}
            off = integer(row["off_ver"], "offered verified packets")
            passed = integer(row["pass_ver"], "admitted verified packets")
            if passed > off or off > integer(row["off_pkts"], "offered packets"):
                return {**result, "reason": "inconsistent verified packet counters"}
            samples[name].append((off * NS + right - left - 1) // (right - left))
    if edge != end:
        return {**result, "reason": "missing final window"}

    floors = {}
    for name, measured in samples.items():
        bounds = plan["classes"][name]
        if not any(measured):
            floors[name] = prev[name]
            continue
        p95 = sorted(measured)[math.ceil(.95 * len(measured)) - 1]
        floors[name] = min(bounds["ceil_max_abs"], max(bounds["floor_min_abs"], p95))
    return {**result, "status": "recommendation", "floor_pps": floors, "windows": len(windows)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("events", type=Path)
    args = parser.parse_args(argv)
    try:
        raw_plan = args.plan.read_bytes()
        checksum = hashlib.sha256()
        with args.events.open("rb") as source:
            events = rows(source, checksum)
            result = recommend(events, decode_json(raw_plan))
            for _ in events:  # Finish hashing if an early decision froze the estimate.
                pass
        result["events_sha256"] = checksum.hexdigest()
        result["plan_sha256"] = hashlib.sha256(raw_plan).hexdigest()
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError, OSError) as exc:
        parser.exit(2, f"shadow profile: {exc}\n")
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if result["status"] == "recommendation" else 2


if __name__ == "__main__":
    raise SystemExit(main())

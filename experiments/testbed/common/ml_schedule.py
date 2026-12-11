"""Ground truth and CV groups shared by the offline LAPIS model pipelines."""

NS = 1_000_000_000

_BASE_ARMS = {
    "single": "ramp", "matched": "ramp",
    "morearp": "arp", "moreicmp": "icmp", "moresyn": "syn", "moredns": "dns",
    "single_arp": "arp", "single_icmp": "icmp", "single_syn": "syn",
}


def base_arm(arm: str) -> str:
    arm = arm.removeprefix("calibrate_")
    return _BASE_ARMS.get(arm, arm)


def scheduled_intervals(client: dict, offset_ns: int) -> list[tuple[int, int]]:
    """Build the union of generator-on intervals on the capture host's clock."""
    intervals = []
    if "reflection" in client:
        reflection = client["reflection"]
        for segment in reflection.get("segments") or [reflection]:
            if segment["scheduled_queries"] > 0:
                intervals.append((int(segment["start_ns"]) - offset_ns,
                                  int(segment["end_ns"]) - offset_ns))
    elif "start_ns" in client:
        start = int(client["start_ns"]) - offset_ns
        for slot in client.get("variable_schedule", ()):
            if slot["packets"] > 0:
                begin = int(slot["offset_us"]) * 1_000
                end = begin + int(slot["span_us"]) * 1_000
                intervals.append((start + begin, start + end))
    merged: list[tuple[int, int]] = []
    for begin, end in sorted(set(intervals)):
        if end <= begin:
            continue
        if merged and begin <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((begin, end))
    return merged


def schedule_overlap(start: int, end: int, intervals: list[tuple[int, int]]) -> int:
    return sum(max(0, min(end, stop) - max(start, begin)) for begin, stop in intervals)

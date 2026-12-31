"""Service completion and packet accounting for a single measurement phase."""

from collections import defaultdict
import math


def latency_p99(success_ms: list[float], submitted: int, deadline_ms: float) -> dict:
    """Completion P95 and P99 under a common deadline. Missed submissions stay separate."""
    completed = sorted(v for v in success_ms if 0 <= v <= deadline_ms)
    rank95 = math.ceil(0.95 * submitted)
    id95 = bool(rank95 and rank95 <= len(completed))
    rank99 = math.ceil(0.99 * submitted)
    id99 = bool(rank99 and rank99 <= len(completed))
    return {
        "submitted": submitted,
        "completed_by_deadline": len(completed),
        "deadline_ms": deadline_ms,
        "p95_ms": completed[rank95 - 1] if id95 else None,
        "p95_right_censored": bool(rank95 and not id95),
        "p95_lower_bound_ms": deadline_ms if rank95 and not id95 else None,
        "p99_ms": completed[rank99 - 1] if id99 else None,
        "p99_right_censored": bool(rank99 and not id99),
        "p99_lower_bound_ms": deadline_ms if rank99 and not id99 else None,
    }


def benign_completion(rows: list[dict], begin_ns: int, end_ns: int,
                      deadline_ms: float = 3000) -> dict:
    """Count consecutive complete seconds with submitted probes and zero successes."""
    second = 1_000_000_000
    buckets = defaultdict(list)
    sample = [r for r in rows if begin_ns <= r["scheduled_ns"] < end_ns and
              r["outcome"] != "generator_miss"]
    for r in sample:
        buckets[(r["scheduled_ns"] - begin_ns) // second].append(r)
    longest = current = covered = 0
    for i in range((end_ns - begin_ns) // second):
        probes = buckets.get(i, [])
        covered += bool(probes)
        current = (current + 1 if probes and not any(r["outcome"] == "success" for r in probes) else 0)
        longest = max(longest, current)
    success = [r["latency_ns"] / 1e6 for r in sample if r["outcome"] == "success"]
    return {
        **latency_p99(success, len(sample), deadline_ms),
        "blackout_duration_ms": 1000 * longest if covered else None,
        "blackout_observed_seconds": covered,
    }


def delta_wire(ingress: int | None, forwarded: int | None, dropped: int | None) -> int | None:
    """Signed packet difference for aligned ingress, forward and verdict counters."""
    if any(value is None or value < 0 for value in (ingress, forwarded, dropped)):
        return None
    return ingress - forwarded - dropped

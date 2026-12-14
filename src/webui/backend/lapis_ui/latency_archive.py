"""Persist timestamped passive and active daemon histogram slices."""
import argparse
import json
import os
import sqlite3
import time
from pathlib import Path
from tempfile import NamedTemporaryFile


SOURCES = ("passive", "active")
BOUNDS_MS = (1, 2, 5, 10, 25, 50, 100, 250, 1000)
SCHEMA = """CREATE TABLE IF NOT EXISTS latency_slices (
    source TEXT NOT NULL, wall_s INTEGER NOT NULL, buckets TEXT NOT NULL,
    PRIMARY KEY (source, wall_s)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS latency_slice_wall ON latency_slices(wall_s);
CREATE TABLE IF NOT EXISTS latency_totals (
    source TEXT PRIMARY KEY, buckets TEXT NOT NULL
) WITHOUT ROWID;"""


def parse_slices(response, now_s):
    if not response.startswith("OK "):
        return {}
    slices = {}
    for line in response.splitlines()[1:]:
        try:
            stamp, buckets = line.split()
            if not stamp.startswith("t=") or not buckets.startswith("b="):
                continue
            wall_s = int(stamp[2:])
            counts = tuple(map(int, buckets[2:].split(",")))
        except ValueError:
            continue
        if not (0 < wall_s <= now_s + 5 and len(counts) == 10
                and all(0 <= count <= 2**63 - 1 for count in counts)):
            continue
        slices[wall_s] = counts
    return slices


def capture(store, client, metrics_file=None):
    now_s = int(time.time())
    rows = [
        (source, stamp, json.dumps(buckets))
        for source in SOURCES
        for stamp, buckets in parse_slices(client.send(f"GET latency-history {source}"), now_s).items()
    ]
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        totals = {source: json.loads(raw) for source, raw in db.execute("SELECT source, buckets FROM latency_totals")}
        changed = set()
        cutoff = now_s - store.retention_ms // 1000
        for source, stamp, raw in rows:
            if stamp < cutoff:
                continue
            inserted = db.execute("INSERT OR IGNORE INTO latency_slices VALUES (?, ?, ?)", (source, stamp, raw))
            if inserted.rowcount:
                counts = totals.setdefault(source, [0] * 10)
                for index, count in enumerate(json.loads(raw)):
                    counts[index] += count
                changed.add(source)
        db.executemany("INSERT OR REPLACE INTO latency_totals VALUES (?, ?)",
                       ((source, json.dumps(totals[source])) for source in changed))
        db.execute("DELETE FROM latency_slices WHERE wall_s < ?", (cutoff,))
    if metrics_file:
        _write_metrics(metrics_file, totals, {source for source, stamp, _ in rows if stamp >= now_s - 45})


def _write_metrics(path, totals, fresh_sources):
    # We have bucket counts, but no exact sum of observed RTTs.
    metric = "lapis_daemon_latency_seconds_bucket"
    path = Path(path)
    with NamedTemporaryFile(mode="w", encoding="ascii", dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(f"# HELP {metric} Cumulative LAPIS daemon RTT observations by upper bound.\n")
            stream.write(f"# TYPE {metric} counter\n")
            for source in sorted(fresh_sources):
                cumulative = 0
                for bound, count in zip((*BOUNDS_MS, None), totals.get(source, [0] * 10)):
                    cumulative += count
                    label = "+Inf" if bound is None else f"{bound / 1000:g}"
                    stream.write(f'{metric}{{source="{source}",le="{label}"}} {cumulative}\n')
            stream.flush()
            os.fchmod(stream.fileno(), 0o640)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _quantile(buckets, percentile):
    rank = sum(buckets) * percentile
    if not rank:
        return None
    total = 0
    for index, count in enumerate(buckets):
        if count and total + count >= rank:
            if index == len(BOUNDS_MS):
                return None
            lower = BOUNDS_MS[index - 1] if index else 0
            return lower + (rank - total) * (BOUNDS_MS[index] - lower) / count
        total += count
    return None


def replay(db, source, span_s, end_s=None, *, heatmap=False):
    end_s = min(end_s, int(time.time())) if end_s else int(time.time())
    start_s = end_s - span_s
    if heatmap:
        step_s = next((seconds for seconds in (30, 60, 300, 1200, 7200) if span_s // seconds < 90),
                      (span_s + 88) // 89)
    else:
        step_s = max(30, (span_s + 239) // 240)
    bucket_totals = {}
    for stamp, raw in db.execute(
        "SELECT wall_s, buckets FROM latency_slices WHERE source=? AND wall_s BETWEEN ? AND ?",
        (source, start_s, end_s),
    ):
        slot = (stamp - start_s) // step_s
        destination = bucket_totals.setdefault(slot, [0] * 10)
        for index, count in enumerate(json.loads(raw)):
            destination[index] += count
    if heatmap:
        slices = [
            {"t": start_s + slot * step_s, "buckets": bucket_totals.get(slot, [0] * 10),
             "observed": slot in bucket_totals}
            for slot in range(span_s // step_s + 1)
        ] if bucket_totals else []
        return {"slices": slices, "bucket_mode": "interval", "step_s": step_s,
                "start_ms": start_s * 1000, "end_ms": end_s * 1000}
    points = []
    if bucket_totals:
        for slot in range(min(bucket_totals), max(bucket_totals) + 1):
            buckets = bucket_totals.get(slot, [0] * 10)
            points.append({"time_ms": (start_s + slot * step_s) * 1000,
                           "samples": sum(buckets), "p50_ms": _quantile(buckets, 0.50),
                           "p95_ms": _quantile(buckets, 0.95), "p99_ms": _quantile(buckets, 0.99)})
    return {"start_ms": start_s * 1000, "end_ms": end_s * 1000, "step_s": step_s,
            "series": points}


def main():
    parser = argparse.ArgumentParser(description="Read the local LAPIS latency archive as JSON.")
    parser.add_argument("--db", type=Path, default=Path("/var/lib/lapis-webui/operations.sqlite3"))
    parser.add_argument("--source", choices=SOURCES, default="passive")
    parser.add_argument("--range", choices=("15m", "1h", "6h", "24h", "7d"), default="15m")
    parser.add_argument("--end", type=int, metavar="UNIX_SECONDS")
    args = parser.parse_args()
    from .operations import RANGES

    with sqlite3.connect(args.db.absolute().as_uri() + "?mode=ro", uri=True) as db:
        print(json.dumps(replay(db, args.source, RANGES[args.range], args.end), indent=2))


if __name__ == "__main__":
    main()

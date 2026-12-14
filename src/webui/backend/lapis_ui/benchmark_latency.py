"""Read published campaign latency replays without exposing arbitrary files."""
import json
import re
import stat
from pathlib import Path

from .telemetry_log import _open_regular

RUN_KEY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")
MAX_REPLAY_BYTES = 2 * 1024 * 1024


def read_replay(path):
    with _open_regular(path, follow_symlinks=False) as (stream, info):
        if info.st_nlink != 1 or info.st_size > MAX_REPLAY_BYTES:
            raise ValueError("invalid replay file")
        replay = json.loads(stream.read(MAX_REPLAY_BYTES + 1))
    intervals = replay["intervals"]
    if not isinstance(intervals, list) or not all(type(row["time_ms"]) is int for row in intervals):
        raise ValueError("invalid replay intervals")
    return replay


def benchmark_latency(directory, key):
    if not directory:
        return {"runs": []}
    directory = Path(directory) / "latency"
    if key:
        return {"replay": read_replay(directory / f"{key}.json")}
    runs = []
    candidates = []
    for path in directory.glob("*.json"):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            candidates.append((info.st_mtime, path))
    for _, path in sorted(candidates, reverse=True)[:100]:
        if not RUN_KEY.fullmatch(path.stem):
            continue
        try:
            replay = read_replay(path)
            times = [row["time_ms"] for row in replay["intervals"]]
            if times:
                runs.append({"key": path.stem, "run_id": replay["run_id"], "engine": replay["engine"],
                             "start_ms": min(times), "end_ms": max(times)})
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return {"runs": sorted(runs, key=lambda run: run["start_ms"], reverse=True)}

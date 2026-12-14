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


def _infer_scenario(replay):
    scenario = replay.get("scenario")
    if scenario:
        return scenario
    run_id = str(replay.get("run_id") or "")
    return run_id.split("-", 1)[0] if "-" in run_id else None


def _run_summary(path, replay):
    times = [row["time_ms"] for row in replay["intervals"]]
    if not times:
        return None
    item = {
        "key": path.stem,
        "run_id": replay["run_id"],
        "engine": replay["engine"],
        "scenario": _infer_scenario(replay),
        "variant": replay.get("variant"),
        "status": replay.get("status"),
        "start_ms": min(times),
        "end_ms": max(times),
    }
    if replay.get("traffic_summary") is not None:
        item["traffic_summary"] = replay["traffic_summary"]
    return item


def _scan_runs(directory):
    runs = []
    candidates = []
    for path in directory.glob("*.json"):
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISREG(info.st_mode):
            candidates.append((info.st_mtime, path))
    for _, path in sorted(candidates, reverse=True)[:500]:
        if not RUN_KEY.fullmatch(path.stem):
            continue
        try:
            replay = read_replay(path)
            item = _run_summary(path, replay)
            if item is not None:
                runs.append(item)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return sorted(runs, key=lambda run: run["start_ms"], reverse=True)


def benchmark_latency(directory, key, store=None):
    if not directory:
        return {"runs": []}
    directory = Path(directory) / "latency"
    if not directory.is_dir():
        return {"runs": []}
    if key:
        replay = read_replay(directory / f"{key}.json")
        scenario = _infer_scenario(replay)
        variant = replay.get("variant")
        if scenario and not replay.get("scenario"):
            replay["scenario"] = scenario
        times = [row["time_ms"] for row in replay["intervals"]]
        traffic_series = []
        if store is not None and times:
            try:
                t0 = min(times) - 5000
                dur_ms = replay.get("duration_ms") or (180000 if len(times) == 1 else 0)
                t1 = max(max(times) + 5000, min(times) + int(dur_ms) + 25000)
                traffic_series = store.verdict_series_range(t0, t1)
            except (OSError, ValueError, KeyError, TypeError):
                traffic_series = []
        scenario_runs = [
            item for item in _scan_runs(directory)
            if item.get("scenario") == scenario and item.get("variant") == variant
        ]
        return {"replay": replay, "traffic_series": traffic_series, "scenario_runs": scenario_runs}
    return {"runs": _scan_runs(directory)}

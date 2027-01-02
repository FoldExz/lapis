"""Telemetry JSONL log discovery and bounded downsampling reader."""

from contextlib import contextmanager
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

from .daemon_client import CLASSES

_MAX_PROBE_BYTES = 4 * 1024 * 1024
# Operational freshness budget for the live Overview. Historical results remain
# available, but must not be presented as evidence of current service health.
_PROBE_MAX_AGE_S = 60
_BOOT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@contextmanager
def _open_regular(path: Path, *, follow_symlinks: bool):
    flags = os.O_NONBLOCK | os.O_NOCTTY
    if not follow_symlinks:
        flags |= os.O_NOFOLLOW
    with open(path, "rb", opener=lambda name, mode: os.open(name, mode | flags)) as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("Telemetry source must be a regular file")
        if not follow_symlinks and not _is_safe_autodiscovery_file(path, info):
            raise OSError("Telemetry source failed ownership check in world-writable directory")
        yield fh, info


def _is_safe_autodiscovery_file(path: Path, info: os.stat_result) -> bool:
    """Reject auto-discovered files in world-writable dirs not owned by root or current euid (W4-06)."""
    try:
        parent_info = path.parent.stat()
    except OSError:
        return False
    if parent_info.st_mode & stat.S_IWOTH:
        if info.st_uid not in (0, os.geteuid()):
            return False
    return True


def _find_telemetry_log(explicit_path: str = "") -> Path | None:
    """Locate active LAPIS JSONL telemetry log for native History views."""
    if explicit_path:
        p = Path(explicit_path)
        try:
            return p if p.is_file() else None
        except OSError:
            return None
    repo_root = next((p for p in Path(__file__).resolve().parents if (p / "Makefile").is_file()), Path(__file__).resolve().parents[4])
    candidates = [
        Path("/run/lapis/lapis.jsonl"),
        Path("/var/log/lapis/lapis.jsonl"),
    ]
    for log_dir in (Path("/run/lapis"), Path("/var/log/lapis")):
        try:
            candidates.extend(log_dir.glob("lapis.*.jsonl"))
        except OSError:
            continue
    demo_dir = repo_root / "build" / "demo"
    if demo_dir.is_dir():
        candidates.append(demo_dir / "live-background" / "telemetry.jsonl")
        candidates.extend(demo_dir.glob("live-*/telemetry.jsonl"))
        candidates.extend(demo_dir.glob("live-background/telemetry-*.jsonl"))
    newest = None
    newest_mtime = -1
    for p in candidates:
        try:
            info = p.lstat()
            if (stat.S_ISREG(info.st_mode) and info.st_size > 0 and
                    _is_safe_autodiscovery_file(p, info) and info.st_mtime_ns > newest_mtime):
                newest = p
                newest_mtime = info.st_mtime_ns
        except OSError:
            continue
    return newest


def _read_history(log_path: Path | None, window_s: int = 900, max_points: int = 160, *,
                  follow_symlinks: bool = False) -> dict:
    """Tail-read LAPIS JSONL telemetry log into downsampled series and per-vector stats."""
    if not log_path:
        return {
            "ok": True, "available": False, "relative": True, "source": "", "window_s": window_s,
            "start_ms": None, "end_ms": None, "coverage_start_ms": None, "coverage_end_ms": None,
            "series": [], "events": [], "event_count": 0,
            "vectors": [], "incidents": [], "summary": {},
        }
    max_bytes = 2 * 1024 * 1024
    try:
        with _open_regular(log_path, follow_symlinks=follow_symlinks) as (fh, info):
            size = info.st_size
            if size > max_bytes:
                fh.seek(size - max_bytes)
            raw_tail = fh.read(max_bytes)
            if size > max_bytes:
                raw_tail = raw_tail.partition(b"\n")[2]
        lines = raw_tail.decode("utf-8", errors="replace").splitlines()
    except OSError as exc:
        return {"ok": False, "available": False, "source": str(log_path), "error": str(exc)}

    verdicts = []
    windows = []
    latest_t = 0.0
    last_record_t = None
    session = 0
    boot_id = None
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(rec, dict):
            continue
        ev = rec.get("ev")
        t = rec.get("t")
        if type(t) not in (float, int) or not 0 <= t <= sys.float_info.max:
            continue
        if ev == "verdict":
            if not all(type(rec.get("d_" + key, 0)) is int and
                       0 <= rec.get("d_" + key, 0) < 2**63
                       for key in ("pass", "drop", "tx", "redirect")):
                continue
        elif ev == "window":
            if (rec.get("valid", 1) != 1 or type(rec.get("cls")) is not int or
                    rec["cls"] not in range(len(CLASSES)) or rec.get("mode") not in (0, 1, 2) or
                    not all(type(rec.get(key, 0)) is int and 0 <= rec.get(key, 0) < 2**64
                            for key in ("off_pkts", "would_drop", "cb_ns"))):
                continue
        elif ev == "start":
            pass
        else:
            continue
        record_boot_id = rec.get("boot_id") if ev == "start" else None
        if not isinstance(record_boot_id, str) or not _BOOT_ID_RE.fullmatch(record_boot_id):
            record_boot_id = None
        # boot_id distinguishes reboots even if the next uptime is larger.
        # Legacy/malformed identities fall back to valid monotonic timestamps.
        # On first identified start, older untagged rows cannot be attributed
        # to that boot safely. Same-boot starts keep their earlier history.
        clock_reset = last_record_t is not None and t < last_record_t
        identity_reset = record_boot_id is not None and record_boot_id != boot_id
        if clock_reset or identity_reset:
            verdicts.clear()
            windows.clear()
            latest_t = 0.0
            session += 1
            if clock_reset:
                boot_id = None
        elif ev == "start":
            session += 1
        if record_boot_id is not None:
            boot_id = record_boot_id
        last_record_t = t
        if ev == "start":
            continue
        rec["_history_session"] = session
        if ev == "verdict":
            verdicts.append(rec)
        else:
            windows.append(rec)
        latest_t = max(latest_t, t)

    cutoff = latest_t - float(window_s)
    v_win = [r for r in verdicts if float(r.get("t", 0)) >= cutoff]
    w_win = [r for r in windows if float(r.get("t", 0)) >= cutoff]

    total_pass = sum(int(r.get("d_pass", 0)) for r in v_win)
    total_drop = sum(int(r.get("d_drop", 0)) for r in v_win)
    total_tx = sum(int(r.get("d_tx", 0)) for r in v_win)
    total_rx = total_pass + total_drop + total_tx + sum(int(r.get("d_redirect", 0)) for r in v_win)
    peak_rx = max((sum(r.get("d_" + key, 0) for key in ("pass", "drop", "tx", "redirect"))
                   for r in v_win), default=0)

    def _rec_ms(rec: dict) -> int:
        wall = rec.get("wall_ms")
        if type(wall) is int and wall >= 0:
            return wall
        return round(float(rec.get("t", 0.0)) * 1000)

    all_recs = verdicts + windows
    has_wall = any(type(r.get("wall_ms")) is int and r["wall_ms"] >= 0 for r in all_recs)
    coverage_start_ms = min((_rec_ms(r) for r in all_recs), default=0) if all_recs else None
    coverage_end_ms = max((_rec_ms(r) for r in all_recs), default=0) if all_recs else None
    end_ms = coverage_end_ms
    start_ms = (end_ms - window_s * 1000) if end_ms is not None else None

    # Average the packet counts of the samples in each bucket.
    series = []
    if v_win:
        step = max(1, (len(v_win) + max_points - 1) // max_points)
        previous_epoch = None
        previous_session = None
        for i in range(0, len(v_win), step):
            chunk = v_win[i:i + step]
            last = chunk[-1]
            n = len(chunk)
            gap = False
            for sample in chunk:
                epoch = sample.get("epoch")
                current_session = sample["_history_session"]
                if previous_session is not None and current_session != previous_session:
                    gap = True
                if type(epoch) is int and previous_epoch is not None and epoch != previous_epoch + 1:
                    gap = True
                previous_epoch = epoch if type(epoch) is int else None
                previous_session = current_session
            series.append({
                "time_ms": _rec_ms(last),
                "t_rel": round(last["t"] - latest_t, 3),
                "epoch": last.get("epoch", 0),
                "break_before": gap,
                "pass": round(sum(int(c.get("d_pass", 0)) for c in chunk) / n, 1),
                "drop": round(sum(int(c.get("d_drop", 0)) for c in chunk) / n, 1),
                "tx": round(sum(int(c.get("d_tx", 0)) for c in chunk) / n, 1),
                "redirect": round(sum(int(c.get("d_redirect", 0)) for c in chunk) / n, 1),
                "aborted": round(sum(int(c.get("d_aborted", 0)) for c in chunk) / n, 1),
            })

    vec_stats = {}
    incidents = []
    events = []
    for idx, w in enumerate(w_win):
        cls_id = int(w.get("cls", -1))
        mode = int(w.get("mode", 0))
        vs = vec_stats.setdefault(cls_id, {
            "class": CLASSES[cls_id], "max_mode": 0, "latest_mode": 0, "offered": 0,
            "would_drop": 0, "attack_windows": 0, "suspect_windows": 0, "max_cb_ns": 0,
        })
        vs["latest_mode"] = mode
        vs["max_mode"] = max(vs["max_mode"], mode)
        vs["offered"] += int(w.get("off_pkts", 0))
        vs["would_drop"] += int(w.get("would_drop", 0))
        vs["max_cb_ns"] = max(vs["max_cb_ns"], int(w.get("cb_ns", 0)))
        if mode == 2:
            vs["attack_windows"] += 1
        elif mode == 1:
            vs["suspect_windows"] += 1
        if mode > 0:
            off_s = str(int(w.get("off_pkts", 0)))
            wd_s = str(int(w.get("would_drop", 0)))
            enf = {"enforce": w["enforce"]} if type(w.get("enforce")) is int and w["enforce"] in (0, 1) else {}
            incidents.append({
                "t_rel": round(float(w.get("t", 0)) - latest_t, 1),
                "epoch": w.get("epoch", 0),
                "class": CLASSES[cls_id],
                "mode": mode,
                "offered": off_s,
                "off_pkts": off_s,
                "would_drop": wd_s,
                **enf,
            })
            events.append({
                "id": f"fallback-{idx}",
                "kind": "window",
                "time_ms": _rec_ms(w),
                "vector": CLASSES[cls_id],
                "epoch": w.get("epoch", 0),
                "mode": mode,
                "off_pkts": off_s,
                "would_drop": wd_s,
                **enf,
            })

    vectors_out = []
    for i in sorted(vec_stats):
        row = dict(vec_stats[i])
        row["offered"] = str(row["offered"])
        row["would_drop"] = str(row["would_drop"])
        row["max_cb_ns"] = str(row["max_cb_ns"])
        vectors_out.append(row)

    return {
        "ok": True,
        "available": bool(all_recs),
        "relative": not has_wall,
        "start_ms": start_ms,
        "end_ms": end_ms,
        "coverage_start_ms": coverage_start_ms,
        "coverage_end_ms": coverage_end_ms,
        "source": str(log_path),
        "window_s": window_s,
        "tail_limited": size > max_bytes,
        "span_s": round(latest_t - float(v_win[0]["t"]), 1) if len(v_win) >= 2 else 0.0,
        "summary": {
            "epochs": len(v_win),
            "total_rx": str(total_rx),
            "total_pass": str(total_pass),
            "total_drop": str(total_drop),
            "total_tx": str(total_tx),
            "peak_pps": peak_rx,  # Compatibility with earlier WebUI clients.
            "peak_packets_per_sample": peak_rx,
            "attack_windows": sum(v["attack_windows"] for v in vec_stats.values()),
            "suspect_windows": sum(v["suspect_windows"] for v in vec_stats.values()),
        },
        "series": series,
        "events": events[-100:][::-1],
        "event_count": len(events),
        "vectors": vectors_out,
        "incident_count": len(incidents),
        "incidents": incidents[-25:][::-1],
    }


def _find_probe_report(explicit_path: str = "", telemetry_path: str = "") -> Path | None:
    """Locate a live or recent application probe report JSON (benign probes or summary)."""
    if explicit_path:
        p = Path(explicit_path)
        return p if p.is_file() else None
    candidates = [
        Path("/run/lapis/probe.json"),
        Path("/var/lib/lapis/probe.json"),
    ]
    log_path = _find_telemetry_log(telemetry_path)
    if log_path is not None:
        parent = log_path.parent
        candidates.extend([
            parent / "probe.json",
            parent / "benign.json",
            parent / "lapis-benign.json",
        ])
    newest = None
    newest_mtime = -1
    for p in candidates:
        try:
            info = p.lstat()
            if (stat.S_ISREG(info.st_mode) and 0 < info.st_size <= _MAX_PROBE_BYTES and
                    _is_safe_autodiscovery_file(p, info) and info.st_mtime_ns > newest_mtime):
                newest = p
                newest_mtime = info.st_mtime_ns
        except OSError:
            continue
    return newest


def _probe_latency(value):
    if type(value) not in (int, float) or not 0 <= value <= sys.float_info.max:
        return None
    return round(float(value), 2)


def _read_service_probe(probe_path: Path | None, *, follow_symlinks: bool = False) -> dict:
    """Parse benign/probes.py or benchmark summary JSON into service success metrics."""
    if not probe_path:
        return {"available": False}
    try:
        with _open_regular(probe_path, follow_symlinks=follow_symlinks) as (fh, info):
            if not 0 < info.st_size <= _MAX_PROBE_BYTES:
                return {"available": False}
            raw = fh.read(_MAX_PROBE_BYTES + 1)
        if len(raw) > _MAX_PROBE_BYTES:
            return {"available": False}
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return {"available": False}
    if not isinstance(data, dict):
        return {"available": False}

    parsed_protos = {}
    raw_protos = data.get("protocols")
    if isinstance(raw_protos, dict):
        for name, entry in raw_protos.items():
            if not isinstance(entry, dict):
                continue
            phase = entry.get("during")
            if not isinstance(phase, dict):
                # Fall back to the first phase dict if 'during' is absent.
                phase = next((v for v in entry.values() if isinstance(v, dict) and "requested" in v), None)
            if not isinstance(phase, dict):
                continue
            req = phase.get("requested")
            outcomes = phase.get("outcomes") if isinstance(phase.get("outcomes"), dict) else {}
            succ = outcomes.get("success", 0)
            if type(req) is not int or type(succ) is not int or not 0 <= succ <= req < 2**64 or req == 0:
                continue
            p95 = phase.get("p95_success_ms")
            p99 = phase.get("p99_success_ms")
            parsed_protos[str(name)] = {
                "requested": req,
                "success": succ,
                "sr_pct": round(100.0 * succ / req, 1),
                "p95_ms": _probe_latency(p95),
                "p99_ms": _probe_latency(p99),
            }
    elif isinstance(data.get("benign"), dict) and isinstance(data["benign"].get("per_proto"), dict):
        for name, row in data["benign"]["per_proto"].items():
            if not isinstance(row, dict):
                continue
            req = row.get("requested")
            succ = row.get("success")
            if type(req) is not int or type(succ) is not int or not 0 <= succ <= req < 2**64 or req == 0:
                continue
            p95 = row.get("p95_ms")
            p99 = row.get("p99_ms")
            parsed_protos[str(name)] = {
                "requested": req,
                "success": succ,
                "sr_pct": round(100.0 * succ / req, 1),
                "p95_ms": _probe_latency(p95),
                "p99_ms": _probe_latency(p99),
            }

    if not parsed_protos:
        return {"available": False}

    total_req = sum(v["requested"] for v in parsed_protos.values())
    total_succ = sum(v["success"] for v in parsed_protos.values())
    worst_name, worst_row = min(parsed_protos.items(), key=lambda kv: (kv[1]["sr_pct"], kv[0]))
    p95_vals = [v["p95_ms"] for v in parsed_protos.values() if v["p95_ms"] is not None]
    p99_vals = [v["p99_ms"] for v in parsed_protos.values() if v["p99_ms"] is not None]
    raw_age_s = time.time() - info.st_mtime
    # A future timestamp cannot establish freshness after a clock correction.
    freshness = "unknown" if raw_age_s < 0 else "fresh" if raw_age_s <= _PROBE_MAX_AGE_S else "stale"
    age_s = max(0.0, round(raw_age_s, 1))
    return {
        "available": True,
        "source": str(probe_path),
        "age_s": age_s,
        "freshness": freshness,
        "max_age_s": _PROBE_MAX_AGE_S,
        "min_sr_pct": worst_row["sr_pct"],
        "overall_sr_pct": round(100.0 * total_succ / total_req, 1) if total_req else 0.0,
        "total_requested": total_req,
        "total_success": total_succ,
        "worst_proto": worst_name,
        "max_p95_ms": max(p95_vals) if p95_vals else None,
        "max_p99_ms": max(p99_vals) if p99_vals else None,
        "protocols": parsed_protos,
    }


_VERDICT_KEYS = ("pass", "drop", "tx", "redirect", "aborted")
_POLICY_MATCH_KEYS = ("blocklist", "rate_budget", "udp_guard", "other_guard",
                      "dns_unmatched", "strict_invalid", "v5_block", "v5_probation",
                      "syn_challenge", "acl")


def _event_counters(record, keys):
    return {key: record[key] for key in keys
            if type(record.get(key)) is int and 0 <= record[key] < 2**64}


def verdict_breakdown(events: list, traffic: dict | None, window_ms: str) -> dict | None:
    """Difference consecutive log snapshots from this attachment only."""
    if not traffic:
        return None
    try:
        attached_at = float(traffic["attachment"])
        sampled_at = int(traffic["sample_ns"]) / 1e9
        window_s = int(window_ms) / 1000
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    verdicts = [event for event in events if event["ev"] == "verdict" and
                attached_at <= event["t"] <= sampled_at + 1]
    if len(verdicts) < 2:
        return None
    previous, latest = verdicts[-2:]
    elapsed = latest["t"] - previous["t"]
    if window_s <= 0 or not 0 < elapsed <= 2 * window_s + 4 or sampled_at - latest["t"] > 2 * window_s + 4:
        return None
    actions = _counter_deltas(previous["actions"], latest["actions"])
    if not all(key in actions for key in ("pass", "drop", "tx")):
        return None
    return {"elapsed_s": round(elapsed, 3), "actions": actions,
            "reasons": _counter_deltas(previous["policy_matches"], latest["policy_matches"])}


def _counter_deltas(previous, latest):
    return {key: value - previous[key] for key, value in latest.items()
            if key in previous and value >= previous[key]}


def _read_recent_events(log_path: Path | None, limit: int = 16, *, follow_symlinks: bool = False) -> list:
    """Read the most recent curated verdict/mode/block/window records from the telemetry JSONL tail."""
    if not log_path or limit <= 0:
        return []
    max_bytes = 64 * 1024
    try:
        with _open_regular(log_path, follow_symlinks=follow_symlinks) as (fh, info):
            size = info.st_size
            if size <= 0:
                return []
            if size > max_bytes:
                fh.seek(size - max_bytes)
            raw_tail = fh.read(max_bytes)
            if size > max_bytes:
                raw_tail = raw_tail.partition(b"\n")[2]
        lines = raw_tail.decode("utf-8", errors="replace").splitlines()
    except OSError:
        return []

    events = []
    for raw in reversed(lines):
        if len(events) >= limit:
            break
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if not isinstance(rec, dict):
            continue
        ev = rec.get("ev")
        t = rec.get("t")
        if ev not in ("verdict", "window", "mode", "block") or type(t) not in (int, float) or not 0 <= t <= sys.float_info.max:
            continue
        if ev == "verdict":
            events.append({
                "ev": "verdict",
                "t": round(float(t), 3),
                "epoch": rec.get("epoch", 0),
                **_event_counters(rec, ("d_pass", "d_drop", "d_tx")),
                "actions": _event_counters(rec, _VERDICT_KEYS),
                "policy_matches": _event_counters(rec["policy_matches"], _POLICY_MATCH_KEYS)
                if isinstance(rec.get("policy_matches"), dict) else {},
            })
        else:
            cls_id = rec.get("cls")
            cls_name = CLASSES[cls_id] if type(cls_id) is int and 0 <= cls_id < len(CLASSES) else str(cls_id)
            item = {
                "ev": ev,
                "t": round(float(t), 3),
                "epoch": rec.get("epoch", 0),
                "class": cls_name,
                "mode": rec.get("mode", 0),
            }
            if ev == "block" and isinstance(rec.get("ip") or rec.get("mac"), str):
                item["source"] = rec.get("ip") or rec.get("mac")
            elif ev == "window":
                item.update(_event_counters(rec, ("off_pkts", "would_drop", "enforce", "valid")))
                if all(type(rec.get(key)) is int for key in ("start_ns", "end_ns")):
                    elapsed = rec["end_ns"] - rec["start_ns"]
                    if 0 < elapsed <= 24 * 3600 * 10**9:
                        item["duration_s"] = elapsed / 1e9
                        item["window_end_s"] = rec["end_ns"] / 1e9
                if type(rec.get("window_gen_id")) is int:
                    item["generation"] = str(rec["window_gen_id"])
            events.append(item)
    events.reverse()
    return events




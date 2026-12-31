"""Server-side live telemetry ring buffer and LAPIS 0.x status/source parsers.

Maintains a bounded in-memory sliding window (default 180 samples) of XDP packet
rates so every dashboard load renders populated time-series immediately without
waiting for browser polling warm-up. Zero external dependencies (Python stdlib).
"""

from collections import deque
from pathlib import Path
import platform
import re
import threading
import time

from .daemon_client import (
    LapisSocket, _build_status_dict, _operating_system, _parse_blocked, _parse_kv, _parse_memory,
    _parse_mode, _parse_services, _parse_storage_response, _read_cpu_ticks, _read_daemon_resources,
    _read_loadavg_1m, _read_proc_text, _read_self_rss_mb,
)
from .telemetry_log import _find_probe_report, _find_telemetry_log, _read_recent_events, _read_service_probe, verdict_breakdown


def parse_v5_status(raw: str) -> dict:
    """Parse ``GET v5-status`` daemon response into a typed dictionary."""
    if not raw or not raw.startswith("OK"):
        return {"available": False}
    kv = _parse_kv(raw[2:].strip())
    if not kv:
        return {"available": False}

    def _as_int(key: str, default: int = 0) -> int:
        try:
            return int(kv.get(key, default))
        except (TypeError, ValueError):
            return default

    return {
        "available": True,
        "v5_mode": kv.get("v5_mode", "macro-only"),
        "macro_engine": kv.get("macro_engine", "r-plus"),
        "macro_eval_mask": _as_int("macro_eval_mask", 1),
        "blind_egress": _as_int("blind_egress", 0) == 1,
        "ml_ready": _as_int("ml_ready", 0) == 1,
        "pop_ready_obs": str(_as_int("pop_ready_obs", 0)),
        "pop_total_ref": str(_as_int("pop_total_ref", 0)),
        "micro_probation_cnt": _as_int("micro_probation_cnt", 0),
        "micro_blocked_cnt": _as_int("micro_blocked_cnt", 0),
        "rebaseline_seq": str(_as_int("rebaseline_seq", 0)),
        "override_triggered": _as_int("override_triggered", 0) == 1,
    }


def parse_v5_sources(raw: str) -> dict:
    """Parse ``GET v5-sources`` daemon response into live micro-policy source entries."""
    if not raw or not raw.startswith("OK"):
        return {"available": False, "truncated": False, "sources": []}
    body = raw[2:].strip()
    sources = []
    truncated = False
    for line in body.splitlines():
        line = line.strip()
        if not line or line == "(none)":
            continue
        if line == "(truncated)":
            truncated = True
            continue
        kv = _parse_kv(line)
        if "ip" not in kv:
            continue
        try:
            score = int(kv.get("loda_score", 0))
            cusum = int(kv.get("cusum", 0))
            ttl_rem = int(kv.get("ttl_rem_s", 0))
        except ValueError:
            score, cusum, ttl_rem = 0, 0, 0
        sources.append({
            "ip": kv["ip"],
            "action": kv.get("action", "unknown"),
            "loda_score": score,
            "cusum": cusum,
            "ttl_rem_s": str(ttl_rem),
        })
    sources.sort(key=lambda s: (0 if s["action"] == "block" else 1, -s["loda_score"], -s["cusum"]))
    return {"available": True, "truncated": truncated, "sources": sources}


def parse_tcp_observer(raw: str) -> dict:
    """Parse ``GET tcp-observer`` daemon response."""
    if not raw or not raw.startswith("OK"):
        return {"available": False, "active": False, "sk_established_cnt": "0"}
    kv = _parse_kv(raw[2:].strip())
    active = kv.get("active") == "yes"
    try:
        cnt = int(kv.get("sk_established_cnt", 0))
    except ValueError:
        cnt = 0
    return {"available": True, "active": active, "sk_established_cnt": str(cnt)}


class HostResourceSampler:
    """Share one CPU baseline and rate-limit procfs reads across HTTP requests."""

    def __init__(self, proc: Path = Path("/proc")):
        self._proc = proc
        self._lock = threading.Lock()
        self._previous = None
        self._sampled_at = float("-inf")
        self._metrics: dict = {}

    def sample(self) -> dict:
        with self._lock:
            now = time.monotonic()
            if now - self._sampled_at >= 1:
                ticks = _read_cpu_ticks(self._proc)
                cpu = None
                if ticks is not None and self._previous is not None:
                    total = ticks[0] - self._previous[0]
                    idle = ticks[1] - self._previous[1]
                    if total > 0 and 0 <= idle <= total:
                        cpu = (total - idle) / total * 100
                self._previous = ticks
                self._sampled_at = now
                self._metrics = {
                    "cpu_percent": cpu,
                    "memory": _parse_memory(_read_proc_text(self._proc / "meminfo")),
                    "load_1m": _read_loadavg_1m(),
                    "webui_rss_mb": _read_self_rss_mb(),
                    "hostname": platform.node(),
                    "os": _operating_system(),
                    "kernel": platform.release(),
                }
            return self._metrics


class InterfaceRateSampler:
    """Sample at most six visible ports per interval, shared across clients."""

    def __init__(self, sys_net: Path = Path("/sys/class/net")):
        self._sys_net = sys_net
        self._lock = threading.Lock()
        self._sampled_at = float("-inf")
        self._primary = ()
        self._previous = {}
        self._rates = {}

    def sample(self, status: dict) -> dict:
        primary = tuple(name for name in (status.get("out_if"), status.get("in_if")) if name)
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._sampled_at
            if elapsed < 2 and primary == self._primary:
                return self._rates
            try:
                ports = sorted((port for port in self._sys_net.iterdir() if port.name != "lo"),
                               key=lambda port: (port.name not in primary, port.name))[:6]
            except OSError:
                ports = []
            rates, counters = {}, {}
            for port in ports:
                stats = port / "statistics"
                rates[port.name] = row = {
                    "state": _read_proc_text(port / "operstate").strip().upper() or None,
                    "rx_bps": None, "tx_bps": None, "avg_rx_bytes": None,
                }
                try:
                    # The device inode and index also change if a name is reused.
                    identity = (port.stat().st_ino, int((port / "ifindex").read_text()))
                    current = tuple(int((stats / field).read_text())
                                    for field in ("rx_bytes", "tx_bytes", "rx_packets"))
                    if any(value < 0 for value in current):
                        continue
                except (OSError, ValueError):
                    continue
                counters[port.name] = (identity, current)
                previous = self._previous.get(port.name)
                if previous is None or previous[0] != identity or not 0.05 <= elapsed <= 15:
                    continue
                rx, tx, packets = (new - old for new, old in zip(current, previous[1]))
                if min(rx, tx, packets) < 0:
                    continue
                row.update(rx_bps=round(rx * 8 / elapsed, 1), tx_bps=round(tx * 8 / elapsed, 1),
                           avg_rx_bytes=round(rx / packets, 1) if packets else None)
            self._sampled_at, self._primary = now, primary
            self._previous, self._rates = counters, rates
            return rates


HOST_RESOURCES = HostResourceSampler()
INTERFACE_RATES = InterfaceRateSampler()


def collect_services(lapis: LapisSocket, *, view: str = "running") -> dict:
    cmd = "GET candidate-services" if view == "candidate" else "GET services"
    raw = lapis.send(cmd)
    if not raw.startswith(("OK ", "OK\n")):
        return {"ok": False, "view": view, "error": raw, "services": []}
    return {"ok": True, "view": view, "services": _parse_services(raw)}


def collect_host_info(lapis: LapisSocket, running: bool) -> dict:
    return {
        **HOST_RESOURCES.sample(),
        "daemon": _read_daemon_resources(lapis.status_peer_pid) if running else None,
    }


def parse_active_blocks(raw: str) -> dict:
    lines = raw.splitlines()
    available = bool(lines and lines[0] == "OK")
    return {
        "available": available,
        "truncated": available and "(truncated)" in lines,
        "entries": _parse_blocked(raw) if available else [],
        "error": raw if not available else "",
    }


class LiveTelemetryRing:
    """Thread-safe in-memory ring buffer computing live pps deltas per socket path."""

    def __init__(self, maxlen: int = 180):
        self._lock = threading.Lock()
        self._maxlen = maxlen
        self._by_sock: dict[str, dict] = {}

    def _bucket(self, sock_path: str) -> dict:
        bucket = self._by_sock.get(sock_path)
        if bucket is None:
            bucket = {
                "attachment": None,
                "prev_sample": None,
                "series": deque(maxlen=self._maxlen),
                "baselines": deque(maxlen=self._maxlen),
            }
            self._by_sock[sock_path] = bucket
        return bucket

    def record(self, sock_path: str, attached: bool, traffic: dict | None, modes: list) -> dict:
        """Record a counter sample and return computed rates + buffered time-series."""
        now_ms = int(time.time() * 1000)
        with self._lock:
            bucket = self._bucket(sock_path)
            if not attached:
                bucket["attachment"] = None
                bucket["prev_sample"] = None
                bucket["series"].clear()
                bucket["baselines"].clear()
                return {
                    "rates": None,
                    "series": [],
                    "baselines": [],
                    "peak_rx_pps": 0.0,
                    "peak_drop_pps": 0.0,
                }

            att = traffic.get("attachment") if traffic else None
            if att and bucket["attachment"] is not None and att != bucket["attachment"]:
                bucket["prev_sample"] = None
                bucket["series"].clear()
                bucket["baselines"].clear()
            if att:
                bucket["attachment"] = att

            rates = None
            prev = bucket["prev_sample"]
            if traffic and prev and traffic.get("attachment") == prev.get("attachment"):
                try:
                    dt_s = (int(traffic["sample_ns"]) - int(prev["sample_ns"])) / 1e9
                    d_rx = int(traffic["rx"]) - int(prev["rx"])
                    d_pass = int(traffic["pass"]) - int(prev["pass"])
                    d_drop = int(traffic["drop"]) - int(prev["drop"])
                    if 0.05 <= dt_s <= 15.0 and d_rx >= 0 and d_pass >= 0 and d_drop >= 0:
                        rates = {
                            "rx": round(d_rx / dt_s, 1),
                            "pass": round(d_pass / dt_s, 1),
                            "drop": round(d_drop / dt_s, 1),
                        }
                except (KeyError, ValueError, ZeroDivisionError):
                    rates = None

            if traffic and (prev is None or traffic.get("sample_ns") != prev.get("sample_ns")):
                bucket["prev_sample"] = traffic

            if rates is not None:
                # Avoid duplicating identical timestamps within 250ms under concurrent requests.
                if not bucket["series"] or now_ms - bucket["series"][-1]["t"] >= 250:
                    bucket["series"].append({"t": now_ms, **rates})

            base_vals = {}
            for row in modes or ():
                cls_name = row.get("class")
                raw_bps = row.get("baseline_pps")
                if cls_name and raw_bps not in (None, ""):
                    try:
                        base_vals[cls_name] = float(raw_bps)
                    except (TypeError, ValueError):
                        pass
            if base_vals and (not bucket["baselines"] or now_ms - bucket["baselines"][-1]["t"] >= 250):
                bucket["baselines"].append({"t": now_ms, **base_vals})

            series_list = list(bucket["series"])
            baselines_list = list(bucket["baselines"])
            peak_rx = max((pt["rx"] for pt in series_list), default=0.0)
            peak_drop = max((pt["drop"] for pt in series_list), default=0.0)
            return {
                "rates": rates if rates is not None else (
                    {k: series_list[-1][k] for k in ("rx", "pass", "drop")} if series_list else None
                ),
                "series": series_list,
                "baselines": baselines_list,
                "peak_rx_pps": round(peak_rx, 1),
                "peak_drop_pps": round(peak_drop, 1),
            }


LIVE_RING = LiveTelemetryRing(maxlen=180)


def collect_dashboard_payload(
    lapis: LapisSocket,
    sock_path: str,
    *,
    auth_user: str = "",
    auth_role: str = "operator",
    telemetry_log: str = "",
    probe_report: str = "",
    live: dict | None = None,
    include_inventory: bool = True,
) -> dict:
    """Collect a unified NGFW/Anti-DDoS cockpit payload from daemon + live ring."""
    st = live["status"] if live is not None else _build_status_dict(lapis, sock_path)
    modes = live["modes"] if live is not None else []
    blocks = parse_active_blocks("")
    traffic = live["traffic"] if live is not None else None
    v5_status = {"available": False}
    v5_sources = {"available": False, "truncated": False, "sources": []}
    tcp_obs = {"available": False, "active": False, "sk_established_cnt": "0"}
    storage = None
    services = None

    if live is None and st.get("attached"):
        reply = lapis.ok("GET traffic")
        if reply["ok"]:
            sample = _parse_kv(reply["data"])
            if sample.get("attachment") and all(
                re.fullmatch(r"[0-9]+", sample.get(key, "")) for key in ("sample_ns", "rx", "pass", "drop")
            ):
                traffic = sample

    if st.get("running"):
        if live is None:
            raw_mode = lapis.send("GET mode")
            if not raw_mode.startswith("ERR"):
                modes = _parse_mode(raw_mode)
        if include_inventory:
            blocks = parse_active_blocks(lapis.send("GET blocked"))
            v5_sources = parse_v5_sources(lapis.send("GET v5-sources"))
        storage = _parse_storage_response(lapis.send("GET storage json"))
        v5_status = parse_v5_status(lapis.send("GET v5-status"))
        tcp_obs = parse_tcp_observer(lapis.send("GET tcp-observer"))
        services = collect_services(lapis)

    blocked_ips = {row.get("ip") or row.get("ipv6") for row in blocks["entries"]}
    blocked_ips.difference_update((None, "", "any"))
    blocked_ips.update(row["ip"] for row in v5_sources["sources"] if row["action"] == "block")
    blocks_complete = all(source["available"] and not source["truncated"] for source in (blocks, v5_sources))
    blocked_count = len(blocked_ips) if blocked_ips or blocks_complete else None

    ring_data = LIVE_RING.record(sock_path, bool(st.get("attached")), traffic, modes)
    log_path = _find_telemetry_log(telemetry_log)
    recent_events = live["recent_events"] if live is not None else _read_recent_events(
        log_path, limit=18, follow_symlinks=bool(telemetry_log))
    probe = _read_service_probe(
        _find_probe_report(probe_report, telemetry_log),
        follow_symlinks=bool(probe_report),
    )

    return {
        "ok": True,
        "ts": round(time.time(), 3),
        "auth_user": auth_user,
        "auth_role": auth_role,
        "status": st,
        "traffic": traffic,
        "rates": ring_data["rates"],
        "series": ring_data["series"],
        "baselines": ring_data["baselines"],
        "peak_rx_pps": ring_data["peak_rx_pps"],
        "peak_drop_pps": ring_data["peak_drop_pps"],
        "modes": modes,
        "blocked_count": blocked_count,
        "blocks": blocks,
        "v5": v5_status,
        "v5_sources": v5_sources,
        "tcp_observer": tcp_obs,
        "storage": storage,
        "services": services,
        "service_probe": probe,
        "interface_rates": live["interface_rates"] if live is not None else INTERFACE_RATES.sample(st),
        "verdict_breakdown": live["verdict_breakdown"] if live is not None else
                             verdict_breakdown(recent_events, traffic, st.get("window_ms", "")),
        "recent_events": recent_events,
        "host": collect_host_info(lapis, bool(st.get("running"))),
    }

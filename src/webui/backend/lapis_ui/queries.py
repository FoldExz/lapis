"""Read, telemetry sampling, v1 view, SSE, OpenAPI, OpenMetrics, and review handlers for LAPIS WebUI."""

from collections import deque
import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import threading
import time
import urllib.parse

from .daemon_client import (
    VERSION,
    DaemonChanged,
    LapisSocket,
    _build_status_dict,
    _local_interfaces,
    _parse_blocked,
    _parse_config_response,
    _parse_flags_bitmask,
    _parse_interfaces,
    _parse_kv,
    _parse_mode,
    _parse_revisions,
    _parse_revisions_json,
    _parse_services,
    _parse_storage_response,
    _read_self_rss_mb,
)
from . import auth as _auth_mod
try:
    from . import cli_console as _cli_console
except ImportError:
    _cli_console = None
from .daemon_manager import daemon_status, read_startup_config
from .operations import OP_ID, RANGES
from .telemetry_hub import (
    INTERFACE_RATES,
    collect_dashboard_payload,
    collect_host_info,
    collect_services,
    parse_active_blocks,
    parse_tcp_observer,
    parse_v5_sources,
    parse_v5_status,
)
from .telemetry_log import (
    _find_probe_report,
    _find_telemetry_log,
    _read_history,
    _read_recent_events,
    _read_service_probe,
    verdict_breakdown,
)

_AUDIT_LIMIT = 500
_AUDIT_DEFAULT_LIMIT = 100
_AUDIT_MAX_TIME = 2**53 - 1
_AUDIT_TIME = r"[0-9]{1,16}"
_AUDIT_CURSOR = rf"({_AUDIT_TIME})\.([0-9a-f]{{32}})"
_AUDIT_FIELDS = ("id", "wall_ms", "recorded_ms", "clock_ms", "session", "action", "result", "operation_id")

# RFC 7951: uint64 bitmasks, counters, and sequence numbers encoded as JSON strings.
_U64_KEYS = frozenset({
    "sched_mask",
    "ugrp",
    "dgrp",
    "src_pfx_set",
    "dst_pfx_set",
    "sport_set",
    "dport_set",
    "proto_set",
    "icmp_set",
    "pkts",
    "bytes",
    "rl_drops",
    "last_ns",
    "seq",
    "after_seq",
    "next_seq",
    "acl_log_dropped",
    "ts_ns",
    "total_matched_packets",
    "total_rl_drops",
    "counter_reset_mono_ns",
    "bpf_map_memory_bytes",
    "src_pfx_set",
    "dst_pfx_set",
    "sport_set",
    "dport_set",
    "proto_set",
    "icmp_set",
    "sched_mask",
    "smac_set",
    "dmac_set",
    "src_ugrp",
    "dst_ugrp",
    "src_dgrp",
    "dst_dgrp",
    "app_grp",
    "rl_rate",
    "rl_burst",
    "exp_ns",
    "mask0",
    "mask1",
    "counter_epoch",
    "rev",
    "rebaseline_seq",
    "pop_ready_obs",
    "pop_total_ref",
    "total_rx",
    "total_pass",
    "total_drop",
    "total_tx",
    "off_pkts",
    "would_drop",
    "running_gen",
    "candidate_gen",
    "running_revision",
    "candidate_base_revision",
})

SSE_QUEUE_MAX = 64


def _encode_u64_fields(obj):
    """Recursively encode known uint64 integer fields as decimal strings (RFC 7951)."""
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if key in _U64_KEYS and type(value) is int:
                out[key] = str(value)
            else:
                out[key] = _encode_u64_fields(value)
        return out
    if isinstance(obj, list):
        return [_encode_u64_fields(item) for item in obj]
    return obj


_SUNSET_RFC8594 = "Wed, 31 Dec 2026 23:59:59 GMT"


def _should_redact(query_str: str, role: str) -> bool:
    """Return True when sensitive mgmt_* fields must be redacted (observer or ?redact=1)."""
    if role == "observer":
        return True
    if not query_str:
        return False
    qs = urllib.parse.parse_qs(query_str, max_num_fields=16)
    raw = (qs.get("redact") or [""])[0].strip().lower()
    return raw in ("1", "true", "yes")


def _redact_config(cfg: dict) -> dict:
    """Return a copy of a parsed config dict with sensitive mgmt_* fields redacted."""
    out = dict(cfg)
    for key in list(out):
        if key == "persist_id":
            out.pop(key)
        elif key.startswith("mgmt_"):
            out[key] = "[REDACTED]"
    out["redacted"] = True
    return out


def _redact_diff_payload(diff: dict) -> dict:
    """Return a copy of a daemon diff dict with mgmt_* config_changes redacted."""
    out = dict(diff)
    changes = out.get("config_changes")
    if isinstance(changes, list):
        redacted_changes = []
        for item in changes:
            if isinstance(item, dict):
                field = str(item.get("field") or item.get("key") or item.get("name") or "")
                if field.startswith("mgmt_") or field.startswith("management"):
                    rc = dict(item)
                    for k in ("running", "candidate", "old", "new", "from", "to", "value"):
                        if k in rc and rc[k] is not None:
                            rc[k] = "[REDACTED]"
                    redacted_changes.append(rc)
                    continue
            redacted_changes.append(item)
        out["config_changes"] = redacted_changes
    out["redacted"] = True
    return out


class _SSEBroadcaster:
    """Single background telemetry poller and fan-out broadcaster per control socket path."""

    def __init__(self, sock_path: str):
        self.sock_path = sock_path
        self.telemetry_log: str = ""
        self.poll_interval: float = 1.5
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.ring: deque[tuple[int, bytes]] = deque(maxlen=SSE_QUEUE_MAX)
        self.seq: int = 0
        self.subscribers: int = 0
        self._thread: threading.Thread | None = None
        self._wake_event = threading.Event()
        self._pending_reason: str = ""

    def notify_change(self, reason: str = "") -> None:
        with self.lock:
            self._pending_reason = str(reason or "mutation")
            self._wake_event.set()

    def publish(self, payload: dict) -> tuple[int, bytes]:
        with self.lock:
            self.seq += 1
            seq = self.seq
            frame = f"id: {seq}\nretry: 2000\nevent: telemetry\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
            self.ring.append((seq, frame))
            self.cond.notify_all()
            return seq, frame

    def replay_since(self, last_id: int) -> list[tuple[int, bytes]]:
        with self.lock:
            return [(seq, frame) for seq, frame in self.ring if seq > last_id]

    def latest(self) -> tuple[int, bytes] | None:
        with self.lock:
            return self.ring[-1] if self.ring else None

    def subscribe(self, telemetry_log: str, poll_interval: float):
        with self.lock:
            self.telemetry_log = telemetry_log
            self.poll_interval = max(0.05, float(poll_interval))
            self.subscribers += 1
            if self._thread is None or not self._thread.is_alive():
                t = threading.Thread(
                    target=self._run,
                    name=f"lapis-sse-{abs(hash(self.sock_path)) % 10000}",
                    daemon=True,
                )
                self._thread = t
                t.start()

    def unsubscribe(self):
        with self.lock:
            self.subscribers = max(0, self.subscribers - 1)
            if self.subscribers <= 0:
                self._wake_event.set()
            self.cond.notify_all()

    def wait_since(self, last_seq: int, timeout: float) -> list[tuple[int, bytes]]:
        with self.lock:
            if not any(seq > last_seq for seq, _ in self.ring):
                self.cond.wait(timeout=timeout)
            return [(seq, frame) for seq, frame in self.ring if seq > last_seq]

    def _run(self):
        while True:
            with self.lock:
                if self.subscribers <= 0:
                    self._thread = None
                    return
                interval = self.poll_interval
                telemetry_log = self.telemetry_log
                reason = self._pending_reason
                self._pending_reason = ""
                self._wake_event.clear()
            try:
                lapis = LapisSocket(self.sock_path)
                payload = _collect_events_payload(lapis, self.sock_path, telemetry_log)
                if reason:
                    payload["change_reason"] = reason
                self.publish(payload)
            except Exception:  # noqa: BLE001
                pass
            with self.lock:
                if self.subscribers <= 0:
                    self._thread = None
                    return
                if self._pending_reason:
                    continue
            self._wake_event.wait(timeout=interval)
            self._wake_event.clear()


_SSE_BROADCASTERS_LOCK = threading.Lock()
_SSE_BROADCASTERS: dict[str, _SSEBroadcaster] = {}


def _get_sse_broadcaster(sock_path: str) -> _SSEBroadcaster:
    with _SSE_BROADCASTERS_LOCK:
        bc = _SSE_BROADCASTERS.get(sock_path)
        if bc is None:
            bc = _SSEBroadcaster(sock_path)
            _SSE_BROADCASTERS[sock_path] = bc
        return bc


def _collect_events_payload(lapis: LapisSocket, sock_path: str, telemetry_log: str, status=None) -> dict:
    st = status if status is not None else _build_status_dict(lapis, sock_path)
    modes = []
    traffic = None
    if st.get("attached"):
        reply = lapis.ok("GET traffic")
        if reply["ok"]:
            sample = _parse_kv(reply["data"])
            if sample.get("attachment") and all(
                re.fullmatch(r"[0-9]+", sample.get(key, "")) for key in ("sample_ns", "rx", "pass", "drop")
            ):
                traffic = sample
    if st.get("running"):
        raw_mode = lapis.send("GET mode")
        if not raw_mode.startswith("ERR"):
            modes = _parse_mode(raw_mode)
    log_path = _find_telemetry_log(telemetry_log)
    recent = _read_recent_events(log_path, limit=16, follow_symlinks=bool(telemetry_log))
    return {
        "ok": True,
        "ts": round(time.time(), 3),
        "running": st.get("running"),
        "attached": st.get("attached"),
        "topology": st.get("topology"),
        "active_topology": st.get("active_topology"),
        "out_if": st.get("out_if", ""),
        "in_if": st.get("in_if", ""),
        "xdp_out": st.get("xdp_out"),
        "xdp_in": st.get("xdp_in"),
        "xdp_policy": st.get("xdp_policy"),
        "health": st.get("health", "unknown"),
        "health_reason": st.get("health_reason"),
        "running_mode": st.get("running_mode", ""),
        "window_ms": st.get("window_ms", ""),
        "running_gen": str(st.get("running_gen", "")),
        "candidate_generation": str(st.get("candidate_generation", "")),
        "running_revision": str(st.get("running_revision", st.get("revision", ""))),
        "candidate_locked": bool(st.get("candidate_locked", False)),
        "persist_id": st.get("persist_id"),
        "interface_rates": INTERFACE_RATES.sample(st),
        "verdict_breakdown": verdict_breakdown(recent, traffic, st.get("window_ms", "")),
        "pending_confirm": st.get("pending_confirm", False),
        "confirm_remaining_s": st.get("confirm_remaining_s", 0.0),
        "modes": modes,
        "traffic": traffic,
        "recent_events": recent,
    }


def _build_openapi_spec() -> dict:
    """Return the OpenAPI 3.1.0 specification for LAPIS /api/v1 and /metrics."""
    problem_ref = {"$ref": "#/components/schemas/ProblemDetails"}
    err_resp = {
        "description": "RFC 9457 Problem Details",
        "content": {"application/problem+json": {"schema": problem_ref}},
    }
    rate_limit_resp = {
        "description": "Too Many Requests (RFC 9457 Problem Details with Retry-After)",
        "headers": {
            "Retry-After": {
                "description": "Seconds to wait before retrying.",
                "schema": {"type": "integer", "minimum": 1},
            },
        },
        "content": {"application/problem+json": {"schema": problem_ref}},
    }
    ok_json = lambda desc, props=None: {  # noqa: E731
        "description": desc,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": {"ok": {"type": "boolean"}, **(props or {})},
                },
            },
        },
    }
    api_id = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
    session_id = {"type": "string", "pattern": _auth_mod.SESSION_ID_PATTERN}
    audit_time = {"type": "integer", "minimum": 0, "maximum": _AUDIT_MAX_TIME}
    audit_text = {"type": "string", "minLength": 1, "maxLength": 32}
    audit_cursor = {"type": "string", "pattern": rf"^{_AUDIT_CURSOR}$"}
    audit_parameters = (
        ("action", audit_text, "Exact daemon audit action."),
        ("result", audit_text, "Exact daemon audit result."),
        ("operation_id", api_id, "Exact operation ID."),
        ("since_ms", audit_time, "Inclusive UTC start in milliseconds. Excludes records without UTC."),
        ("until_ms", audit_time, "Inclusive UTC end in milliseconds. Excludes records without UTC."),
        ("limit", {"type": "integer", "minimum": 1, "maximum": _AUDIT_LIMIT, "default": _AUDIT_DEFAULT_LIMIT},
         "Maximum records per page or download."),
        ("cursor", audit_cursor, "Continuation from the previous page. Keep the same filters."),
        ("format", {"type": "string", "enum": ["json", "csv"]}, "Download the current page as an attachment."),
    )
    spec = {
        "openapi": "3.1.0",
        "info": {
            "title": "LAPIS Control Plane HTTP API",
            "version": VERSION,
            "description": "Canonical /api/v1 HTTP API for the LAPIS control plane. "
                           "Local credentials and systemd LoadCredential manage WebUI accounts in 0.x. "
                           "Multi-user management at /api/v1/users is planned for 0.2.",
        },
        "servers": [{"url": "/"}],
        "security": [{"cookieAuth": []}, {"bearerAuth": []}],
        "paths": {
            "/api/v1/health": {"get": {"summary": "WebUI liveness probe", "security": [], "responses": {"200": ok_json("OK", {"service": {"type": "string"}, "version": {"type": "string"}, "rss_mb": {"type": ["number", "null"]}})}}},
            "/api/v1/ready": {"get": {"summary": "Dataplane readiness probe", "responses": {"200": ok_json("Ready", {"health": {"type": "string"}}), "401": err_resp, "503": err_resp}}},
            "/api/v1/openapi.json": {
                "get": {"summary": "OpenAPI 3.1 specification", "responses": {
                    "200": {"description": "OpenAPI JSON", "content": {"application/json": {"schema": {
                        "type": "object", "required": ["openapi", "info", "paths"],
                        "properties": {"openapi": {"const": "3.1.0"}, "info": {"type": "object"},
                                       "paths": {"type": "object"}},
                    }}}},
                    "304": {"description": "Not Modified"}, "401": err_resp,
                }},
            },
            "/metrics": {"get": {"summary": "OpenMetrics/Prometheus metrics", "responses": {"200": {"description": "OpenMetrics text"}, "401": err_resp, "403": err_resp}}},
            "/api/v1/auth/login": {
                "post": {
                    "summary": "Authenticate WebUI session",
                    "security": [],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": {"type": "string", "format": "password"},
                                        "token": {"type": "string"},
                                    },
                                    "additionalProperties": False,
                                },
                            },
                        },
                    },
                    "responses": {
                        "200": ok_json("Authenticated", {"role": {"type": "string"}, "user": {"type": "string"}}),
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "415": err_resp,
                        "422": err_resp,
                        "429": rate_limit_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/auth/logout": {
                "post": {
                    "summary": "Terminate WebUI session",
                    "security": [],
                    "requestBody": {
                        "required": False,
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "additionalProperties": False},
                            },
                        },
                    },
                    "responses": {"200": ok_json("Logged out"), "403": err_resp, "422": err_resp},
                },
            },
            "/api/v1/auth/sessions": {
                "get": {
                    "summary": "List active WebUI sessions (admin)",
                    "responses": {
                        "200": ok_json("Active sessions", {
                            "sessions": {"type": "array", "items": {"$ref": "#/components/schemas/ActiveSession"}},
                        }),
                        "401": err_resp, "403": err_resp, "421": err_resp,
                    },
                },
            },
            "/api/v1/auth/sessions/revoke": {
                "post": {
                    "summary": "Revoke an active WebUI session (admin)",
                    "description": "Use an ID from the active-session list. Cookie requests require the usual CSRF header.",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {
                        "type": "object", "required": ["id"], "additionalProperties": False,
                        "properties": {"id": session_id},
                    }}}},
                    "responses": {
                        "200": ok_json("Session revoked"), "400": err_resp, "401": err_resp, "403": err_resp,
                        "404": err_resp, "413": err_resp, "415": err_resp, "421": err_resp,
                        "422": err_resp, "429": rate_limit_resp,
                    },
                },
            },
            "/api/v1/audit": {
                "get": {
                    "summary": "Query or export indexed daemon audit records (admin)",
                    "description": "Newest first by UTC timestamp or, for older records without UTC, index time. "
                                   "Use the next cursor or Link header to retrieve further pages.",
                    "parameters": [
                        {"name": name, "in": "query", "description": description, "schema": schema}
                        for name, schema, description in audit_parameters
                    ],
                    "responses": {
                        "200": {
                            "description": "Audit page or export",
                            "headers": {
                                "Link": {"description": "Relative next page URL, when another page exists.",
                                         "schema": {"type": "string"}},
                                "Content-Disposition": {"description": "Attachment on explicit export.",
                                                        "schema": {"type": "string"}},
                            },
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/AuditPage"}},
                                "text/csv": {"schema": {"type": "string"}},
                            },
                        },
                        "400": err_resp, "401": err_resp, "403": err_resp, "421": err_resp, "503": err_resp,
                    },
                },
            },
            "/api/v1/status": {"get": {"summary": "Daemon and session status", "responses": {"200": {"description": "Status"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/kernel": {"get": {"summary": "Kernel dataplane and BPF metadata (GET kernel json)", "responses": {"200": {"description": "Kernel XDP mode, bpf_link_id, prog_tag, bpf_map_memory_bytes, hook_capabilities, map_full_errors, ringbuf_drops, counter_epoch, counter_reset_mono_ns"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/live": {"get": {"summary": "Live traffic and directional verdicts", "responses": {"200": {"description": "Live frame"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/overview": {"get": {"summary": "Dashboard overview snapshot", "responses": {"200": {"description": "Overview"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/links": {"get": {"summary": "Interface throughput rates", "responses": {"200": {"description": "Link rates"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/readiness": {"get": {"summary": "v5 engine and service probe readiness", "responses": {"200": {"description": "Readiness"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/threats": {"get": {"summary": "Active blocks and v5 threat sources", "responses": {"200": {"description": "Threats"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/events": {
                "get": {
                    "summary": "Isolated SSE telemetry stream or JSON poll",
                    "responses": {
                        "200": {"description": "Event stream or JSON", "content": {
                            "application/json": {"schema": {"type": "object"}},
                            "text/event-stream": {"schema": {"$ref": "#/components/schemas/TelemetryEvent"}},
                        }},
                        "400": err_resp, "401": err_resp, "503": err_resp,
                    },
                },
            },
            "/api/v1/history/latency": {
                "get": {"summary": "Persistent passive or active latency history",
                        "responses": {"200": {"description": "Archived latency percentiles"},
                                      "400": err_resp, "401": err_resp, "503": err_resp}}
            },
            "/api/v1/history/benchmark-latency": {
                "get": {"summary": "Recorded benchmark latency by run",
                        "responses": {"200": {"description": "Run list or latency replay"},
                                      "400": err_resp, "401": err_resp, "404": err_resp}}
            },
            "/api/v1/history": {"get": {"summary": "Indexed telemetry and audit replay", "responses": {"200": {"description": "History replay"}, "400": err_resp, "401": err_resp, "503": err_resp}}},
            "/api/v1/v5": {"get": {"summary": "v5 two-tier ML status and TCP observer", "responses": {"200": {"description": "v5 status"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/v5/config": {
                "patch": {
                    "summary": "Stage v5 configuration changes (unjournaled, RFC 7396)",
                    "parameters": [{"name": "If-Match", "in": "header", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/merge-patch+json": {
                                "schema": {
                                    "type": "object",
                                    "description": "RFC 7396 JSON Merge Patch for two-tier ML detector parameters.",
                                },
                            },
                        },
                    },
                    "responses": {
                        "200": ok_json("Staged", {"generation": {"type": "string"}}),
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "412": err_resp,
                        "413": err_resp,
                        "415": err_resp,
                        "422": err_resp,
                        "428": err_resp,
                        "429": rate_limit_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/storage": {"get": {"summary": "Daemon log and config storage status", "responses": {"200": {"description": "Storage status"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/daemon": {"get": {"summary": "Daemon process status", "responses": {"200": {"description": "Daemon status"}, "401": err_resp}}},
            "/api/v1/daemon/startup-config": {
                "get": {"summary": "Read the daemon startup topology", "responses": {"200": {"description": "Startup topology"}, "401": err_resp}},
                "post": {
                    "summary": "Save startup topology and optionally restart the daemon (Admin)",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "topology": {"type": "string"},
                                        "out_if": {"type": "string"},
                                        "in_if": {"type": "string"},
                                        "xdp_mode": {"type": "string"},
                                        "restart": {"type": "boolean", "default": False},
                                    },
                                    "additionalProperties": False,
                                },
                            },
                        },
                    },
                    "responses": {
                        "200": ok_json("Saved", {"saved": {"type": "boolean"}, "restarting": {"type": "boolean"}, "startup_config": {"type": "object"}}),
                        "202": ok_json("Restart requested", {"saved": {"type": "boolean"}, "restarting": {"type": "boolean"}, "startup_config": {"type": "object"}}),
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "409": err_resp,
                        "415": err_resp,
                        "422": err_resp,
                        "429": rate_limit_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/daemon/lifecycle": {
                "post": {
                    "summary": "Opt-in daemon lifecycle control (systemd/Polkit)",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["action"],
                                    "properties": {
                                        "action": {"type": "string", "enum": ["start", "stop", "restart"]},
                                    },
                                    "additionalProperties": False,
                                },
                            },
                        },
                    },
                    "responses": {
                        "200": ok_json("Lifecycle action completed"),
                        "202": ok_json("Lifecycle action accepted"),
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "415": err_resp,
                        "422": err_resp,
                        "429": rate_limit_resp,
                        "500": err_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/interfaces": {"get": {"summary": "Host network interfaces", "responses": {"200": {"description": "Interfaces"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/services": {"get": {"summary": "Configured protected services (?view=running|candidate)", "responses": {"200": {"description": "Services"}, "400": err_resp, "401": err_resp, "503": err_resp}}},
            "/api/v1/blocked": {"get": {"summary": "Active operational blocks", "responses": {"200": {"description": "Blocked entries"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/mode": {"get": {"summary": "Per-class detection modes", "responses": {"200": {"description": "Modes"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/scaler": {"get": {"summary": "Retired adaptive scaler endpoint", "deprecated": True,
                                       "responses": {"401": err_resp, "501": err_resp}}},
            "/api/v1/config": {"get": {"summary": "Candidate configuration with strong ETag (?redact=1)", "responses": {"200": {"description": "Config"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/config/running": {"get": {"summary": "Running configuration (?redact=1)", "responses": {"200": {"description": "Running config"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/diff": {"get": {"summary": "Authoritative running vs candidate diff (GET diff json) with ETag", "responses": {"200": {"description": "Diff"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/config/candidate": {
                "get": {"summary": "Candidate datastore with strong ETag", "responses": {"200": {"description": "Candidate config"}, "401": err_resp, "503": err_resp}},
                "patch": {
                    "summary": "Unjournaled candidate draft patch (RFC 7396 / RFC 6902)",
                    "parameters": [{"name": "If-Match", "in": "header", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/merge-patch+json": {
                                "schema": {
                                    "type": "object",
                                    "description": "RFC 7396 JSON Merge Patch for candidate configuration.",
                                },
                            },
                            "application/json-patch+json": {
                                "schema": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "required": ["op", "path"],
                                        "properties": {
                                            "op": {"type": "string", "enum": ["add", "remove", "replace", "test"]},
                                            "path": {"type": "string"},
                                            "value": {},
                                        },
                                    },
                                    "description": "RFC 6902 JSON Patch operations.",
                                },
                            },
                        },
                    },
                    "responses": {
                        "200": ok_json("Draft updated", {"generation": {"type": "string"}}),
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "412": err_resp,
                        "413": err_resp,
                        "415": err_resp,
                        "422": err_resp,
                        "428": err_resp,
                        "429": rate_limit_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/review": {"get": {"summary": "Running vs candidate diff and revisions", "responses": {"200": {"description": "Review"}, "401": err_resp, "409": err_resp, "503": err_resp}}},
            "/api/v1/revisions": {"get": {"summary": "List revisions or fetch one revision (?rev=N)", "responses": {"200": {"description": "Revisions"}, "401": err_resp, "404": err_resp, "503": err_resp}}},
            "/api/v1/revisions/{rev}": {
                "get": {
                    "summary": "Fetch one saved revision by revision number",
                    "parameters": [{"name": "rev", "in": "path", "required": True, "schema": {"type": "string", "pattern": "^[0-9]{1,20}$"}}],
                    "responses": {"200": {"description": "Revision"}, "400": err_resp, "401": err_resp, "404": err_resp, "503": err_resp},
                },
            },
            "/api/v1/confirm-probe": {"get": {"summary": "Active trial TCP confirmation probe details", "responses": {"200": {"description": "Probe details"}, "401": err_resp, "403": err_resp, "503": err_resp}}},
            "/api/v1/acl/policy": {"get": {
                "summary": "Programmable ACL policy",
                "parameters": [{"name": "view", "in": "query",
                                "schema": {"type": "string", "enum": ["running", "candidate", "effective"]}}],
                "responses": {"200": ok_json("ACL policy", {"policy": {"type": "object"}}),
                              "400": err_resp, "401": err_resp, "502": err_resp, "503": err_resp},
            }},
            "/api/v1/acl/stats": {"get": {"summary": "Per-rule ACL hit counters (RFC 7951 uint64 strings)", "responses": {"200": {"description": "ACL stats"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/acl/logs": {"get": {"summary": "ACL event ring buffer with monotonic cursor", "responses": {"200": {"description": "ACL logs"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/acl/analyze": {"get": {"summary": "ACL shadowing and hit analysis", "responses": {"200": {"description": "ACL analysis"}, "401": err_resp, "503": err_resp}}},
            "/api/v1/blocks/preview": {
                "post": {
                    "summary": "Read-only dry-run block rule preview (unjournaled)",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "ip": {"type": "string"},
                                        "cidr": {"type": "string"},
                                        "class": {"type": "string"},
                                        "ttl": {"type": "integer"},
                                        "permanent": {"type": "boolean"},
                                    },
                                },
                            },
                        },
                    },
                    "responses": {
                        "200": ok_json("Preview", {"preview": {"type": "object"}}),
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "415": err_resp,
                        "422": err_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/operations": {
                "get": {"summary": "List recent journaled operations", "responses": {"200": ok_json("Operations list", {"available": {"type": "boolean"}, "operations": {"type": "array", "items": {"type": "object"}}}), "401": err_resp}},
                "post": {
                    "summary": "Submit idempotent journaled dataplane operation",
                    "parameters": [{"name": "Idempotency-Key", "in": "header", "required": False, "schema": {"type": "string"}}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/OperationRequest"},
                            },
                        },
                    },
                    "responses": {
                        "200": ok_json("Completed", {"operation": {"type": "object"}}),
                        "202": ok_json("Accepted", {"operation": {"type": "object"}}),
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "409": err_resp,
                        "415": err_resp,
                        "422": err_resp,
                        "429": rate_limit_resp,
                        "501": err_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/operations/{id}": {
                "get": {
                    "summary": "Get journaled operation status",
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string", "pattern": "^[0-9a-f]{32}$"}}],
                    "responses": {"200": ok_json("Operation", {"operation": {"type": "object"}}), "401": err_resp, "404": err_resp},
                },
            },
            "/api/v1/latency": {
                "get": {
                    "summary": "Passive and active latency summary quantiles (GET latency)",
                    "responses": {
                        "200": {
                            "description": "Latency summary",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "passive_samples": {"type": "string"}, "active_enabled": {"type": "boolean"}, "services": {"type": "array", "items": {"type": "object"}}}}}},
                        },
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/latency/history": {
                "get": {
                    "summary": "Latency histogram time series (GET latency-history)",
                    "parameters": [{"name": "source", "in": "query", "required": False, "schema": {"type": "string", "enum": ["combined", "passive", "active"]}}],
                    "responses": {
                        "200": {
                            "description": "Latency history slices",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "source": {"type": "string"}, "count": {"type": "integer"}, "slices": {"type": "array", "items": {"type": "object"}}}}}},
                        },
                        "400": err_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/traffic/history": {
                "get": {
                    "summary": "Rolling per-second traffic history ring (GET traffic-history)",
                    "responses": {
                        "200": {
                            "description": "Traffic history samples",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "count": {"type": "integer"}, "samples": {"type": "array", "items": {"type": "object"}}}}}},
                        },
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/traffic/classes": {
                "get": {
                    "summary": "Per-class pass/drop packet counters (GET class-traffic)",
                    "responses": {
                        "200": {
                            "description": "Per-class packet counters (RFC 7951 u64 strings)",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "sample_ns": {"type": "string"}, "classes": {"type": "object"}}}}},
                        },
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/probe": {
                "get": {
                    "summary": "Active latency probe configuration and status (PROBE status)",
                    "responses": {
                        "200": {
                            "description": "Active probe status",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "enabled": {"type": "boolean"}, "interval_ms": {"type": "integer"}, "timeout_ms": {"type": "integer"}, "services": {"type": "integer"}}}}},
                        },
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/identity": {
                "get": {
                    "summary": "Daemon instance identity and capabilities (GET identity)",
                    "responses": {
                        "200": {
                            "description": "Daemon identity",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "instance_id": {"type": "string"}, "boot_id": {"type": "string"}, "direction_counters": {"type": "boolean"}}}}},
                        },
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/browser-ssh": {"get": {"summary": "Private browser SSH launcher availability for the current session", "responses": {"200": {"description": "Availability"}}}},
            "/api/v1/cli/catalog": {
                "get": {
                    "summary": "Role-filtered Web CLI command catalog with ETag",
                    "responses": {
                        "200": {
                            "description": "CLI command catalog",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "role": {"type": "string"}, "commands": {"type": "array", "items": {"type": "object"}}}}}},
                        },
                        "304": {"description": "Not Modified"},
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/cli/banner": {
                "get": {
                    "summary": "Web CLI startup banner state (daemon, dataplane, revision, role)",
                    "responses": {
                        "200": {
                            "description": "CLI banner state",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "role": {"type": "string"}, "socket_path": {"type": "string"}}}}},
                        },
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/cli/stream": {
                "get": {
                    "summary": "Live Web CLI Server-Sent Events stream for traffic or latency",
                    "parameters": [
                        {"name": "mode", "in": "query", "required": True, "schema": {"type": "string", "enum": ["traffic", "latency"]}},
                        {"name": "interval_ms", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 200, "maximum": 10000, "default": 1000}},
                        {"name": "source", "in": "query", "required": False, "schema": {"type": "string", "enum": ["combined", "passive", "active"], "default": "combined"}},
                        {"name": "oneshot", "in": "query", "required": False, "schema": {"type": "string", "enum": ["0", "1"], "default": "0"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "SSE stream of CLI telemetry frames",
                            "content": {"text/event-stream": {"schema": {
                                "type": "object", "required": ["event", "data"],
                                "properties": {"event": {"const": "frame"}, "data": {"type": "string"}},
                            }}},
                        },
                        "400": err_resp,
                        "503": err_resp,
                    },
                },
            },
            "/api/v1/cli/execute": {
                "post": {
                    "summary": "Execute a Web CLI command with RBAC and rate limiting",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["command"],
                                    "properties": {
                                        "command": {"type": "string"},
                                        "dry_run": {"type": "boolean"},
                                        "generation": {"type": "string"},
                                        "confirm_destructive": {"type": "boolean"},
                                    },
                                },
                            },
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "CLI execution result",
                            "content": {"application/json": {"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}, "output": {"type": "string"}, "wire_command": {"type": "string"}}}}},
                        },
                        "400": err_resp,
                        "401": err_resp,
                        "403": err_resp,
                        "409": err_resp,
                        "422": err_resp,
                        "429": rate_limit_resp,
                        "500": err_resp,
                        "503": err_resp,
                    },
                },
            },
        },
        "components": {
            "securitySchemes": {
                "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "lapis_session"},
                "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "SHA-256 scoped token"},
            },
            "schemas": {
                "TelemetryEvent": {
                    "type": "object", "required": ["id", "event", "data"],
                    "properties": {
                        "id": {"type": "string"}, "event": {"const": "telemetry"}, "data": {"type": "string"},
                    },
                },
                "ActiveSession": {
                    "type": "object", "required": ["id", "user", "role", "expires_in_s", "current"],
                    "properties": {
                        "id": session_id, "user": {"type": "string"},
                        "role": {"type": "string", "enum": ["observer", "operator", "admin"]},
                        "expires_in_s": {"type": "integer", "minimum": 1}, "current": {"type": "boolean"},
                    },
                },
                "AuditPage": {
                    "type": "object", "required": ["ok", "items", "next_cursor"],
                    "properties": {
                        "ok": {"const": True},
                        "items": {"type": "array", "maxItems": _AUDIT_LIMIT,
                                  "items": {"$ref": "#/components/schemas/AuditRecord"}},
                        "next_cursor": {"anyOf": [audit_cursor, {"type": "null"}]},
                    },
                },
                "AuditRecord": {
                    "type": "object", "required": list(_AUDIT_FIELDS), "additionalProperties": False,
                    "properties": {
                        "id": api_id, "session": api_id, "action": audit_text, "result": audit_text,
                        "wall_ms": {"type": ["integer", "null"], "minimum": 0},
                        "recorded_ms": {"type": "integer", "minimum": 0},
                        "clock_ms": {"type": "integer", "minimum": 0},
                        "operation_id": {"anyOf": [api_id, {"type": "null"}]},
                    },
                },
                "OperationRequest": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "description": "Journaled dataplane or policy operation name."},
                        "id": {"type": "string", "pattern": "^[0-9a-f]{32}$", "description": "Optional 32-hex operation ID (or derived from Idempotency-Key)."},
                        "instance": {"type": "string", "description": "Optional daemon instance guard."},
                        "arguments": {"type": "object", "description": "Action-specific arguments object."},
                    },
                    "additionalProperties": False,
                },
                "ProblemDetails": {
                    "type": "object",
                    "required": ["type", "title", "status", "detail", "code", "correlation_id"],
                    "properties": {
                        "type": {"type": "string"},
                        "title": {"type": "string"},
                        "status": {"type": "integer"},
                        "detail": {"type": "string"},
                        "instance": {"type": "string"},
                        "code": {"type": "string"},
                        "correlation_id": {"type": "string"},
                    },
                },
            },
        },
    }
    for methods in spec["paths"].values():
        for method, operation in methods.items():
            responses = operation["responses"]
            responses.setdefault("421", err_resp)
            responses.setdefault("403", err_resp)
            if operation.get("security") != []:
                responses.setdefault("401", err_resp)
            if method in ("post", "patch"):
                for status in ("400", "413", "415"):
                    responses.setdefault(status, err_resp)
    return spec


class QueryMixin:
    sse_queue_lock = threading.Lock()
    sse_queue: deque = deque(maxlen=SSE_QUEUE_MAX)
    sse_seq: int = 0
    sse_active_clients: int = 0
    SSE_POLL_INTERVAL: float = 1.5
    SSE_MAX_FRAMES: int = 0  # 0 = stream until client disconnects

    def _sample(self, name, period, reader, *, epoch=None, timed=False):
        # A mutation invalidates in-flight samples as well as completed values.
        key = (self.SOCK_PATH, name)

        def result(stamp, value):
            return (value, max(0, round((time.monotonic() - stamp) * 1000))) if timed else value

        with self.sampler_lock:
            current = self.sampler_epoch.get(self.SOCK_PATH, 0)
            if epoch is None:
                epoch = current
            if current != epoch:
                return result(0, None)
            stamp, value, pending = self.sampler_cache.get(key, (0.0, None, None))
            if value is not None and time.monotonic() - stamp <= period:
                return result(stamp, value)
            leader = pending is None
            if leader:
                pending = threading.Event()
                self.sampler_cache[key] = (stamp, value, pending)
        if not leader:
            pending.wait(2)
            with self.sampler_lock:
                if self.sampler_epoch.get(self.SOCK_PATH, 0) != epoch:
                    return result(0, None)
                stamp, value, _ = self.sampler_cache.get(key, (0.0, None, None))
                return result(stamp, value if time.monotonic() - stamp <= period else None)
        newest = None
        started = time.monotonic()
        try:
            newest = reader()
        finally:
            with self.sampler_lock:
                current = self.sampler_cache.get(key)
                valid = current is not None and current[2] is pending
                if valid:
                    self.sampler_cache[key] = (started, newest, None)
                pending.set()
        return result(started, newest if valid else None)

    def _invalidate_samples(self):
        with self.sampler_lock:
            self.sampler_epoch[self.SOCK_PATH] = self.sampler_epoch.get(self.SOCK_PATH, 0) + 1
            for key in tuple(self.sampler_cache):
                if key[0] == self.SOCK_PATH:
                    _, _, pending = self.sampler_cache.pop(key)
                    if pending:
                        pending.set()

    def _notify_sse_change(self, reason: str = "") -> None:
        try:
            _get_sse_broadcaster(self.SOCK_PATH).notify_change(reason)
        except Exception:  # noqa: BLE001
            pass

    def _send_cached_json(self, data: dict, *, cache_control: str = "private, no-cache", extra_headers=None):
        body = json.dumps(data, sort_keys=True).encode("utf-8")
        etag = f'"{hashlib.sha256(body).hexdigest()[:24]}"'
        inm = (self.headers.get("If-None-Match") or "").strip()
        if inm:
            tags = [t.strip() for t in inm.split(",")]
            if "*" in tags or etag in tags or f"W/{etag}" in tags:
                self.send_response(304)
                self._send_security_headers(cache_control=cache_control)
                self.send_header("ETag", etag)
                if extra_headers:
                    for k, v in extra_headers:
                        self.send_header(k, v)
                self.end_headers()
                return
        self.send_response(200)
        self._send_security_headers(cache_control=cache_control)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", etag)
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self._safe_write(body)

    @staticmethod
    def _daemon_identity(lapis):
        identity = lapis.ok("GET identity")
        fields = _parse_kv(identity["data"]) if identity["ok"] else {}
        key = fields.get("instance_id", "")
        return (key, fields.get("direction_counters") == "1") if OP_ID.fullmatch(key) else ("", False)

    def _config_etag(self, lapis: LapisSocket, generation: str) -> str:
        instance_id, _ = self._daemon_identity(lapis)
        inst = instance_id or "local"
        return f'"{inst}:{generation}"'

    def _read_v1_status(self, lapis):
        lapis.pin_snapshot_peer()
        snapshot = _build_status_dict(lapis, self.SOCK_PATH)
        if snapshot.get("running"):
            key, directional = self._daemon_identity(lapis)
            snapshot.update(instance_id=key, directional_verdicts=directional)
        snapshot["observed_ms"] = time.time_ns() // 1_000_000
        return snapshot

    def _read_v1_threats(self, lapis):
        lapis.pin_snapshot_peer()
        key, _ = self._daemon_identity(lapis)
        return {
            "instance_id": key,
            "blocks": parse_active_blocks(lapis.send("GET blocked")),
            "v5_sources": parse_v5_sources(lapis.send("GET v5-sources")),
            "observed_ms": time.time_ns() // 1_000_000,
        }

    def _read_v1_live(self, lapis, status):
        if status.get("instance_id"):
            lapis.pin_snapshot_peer()
            key, _ = self._daemon_identity(lapis)
            if key != status["instance_id"]:
                raise DaemonChanged
        payload = self._collect_events(lapis, status)
        directional = None
        if status.get("directional_verdicts") and status.get("attached"):
            reply = lapis.ok("GET directional-traffic")
            if reply["ok"]:
                try:
                    parsed = json.loads(reply["data"])
                except ValueError:
                    parsed = {}
                if (isinstance(parsed, dict) and parsed.get("instance_id") == status.get("instance_id")
                        and parsed.get("attachment") == (payload.get("traffic") or {}).get("attachment")):
                    directional = parsed
        return {**payload, "status": status, "directional": directional}

    def _get_v1(self, path, query, lapis, user, role, scopes=None):
        try:
            return self._get_v1_resource(path, query, lapis, user, role, scopes=scopes)
        except DaemonChanged:
            self._invalidate_samples()
            return self._problem(503, "daemon_changed", "The daemon changed while reading this view.")
        except ValueError:
            return self._problem(400, "invalid_query", "The read request is not valid.")
        except (OSError, sqlite3.Error):
            return self._problem(503, "read_unavailable", "The requested data source is unavailable.")

    def _get_v1_resource(self, path, query, lapis, user, role, scopes=None):
        store = self.OPERATIONS
        can_write = self._has_scope(scopes, "write") if scopes is not None else (role in ("operator", "admin"))
        can_admin = self._has_scope(scopes, "admin") if scopes is not None else (role == "admin")
        redact_role = "observer" if (role == "observer" or not can_write) else role
        if path == "/api/v1/openapi.json":
            return self._send_cached_json(_build_openapi_spec())
        if path == "/api/v1/cli/catalog":
            return self._handle_cli_catalog(role)
        if path == "/api/v1/cli/banner":
            return self._handle_cli_banner(lapis, role)
        if path == "/api/v1/cli/stream":
            limiter = getattr(self, "CLI_STREAM_RATE_LIMITER", None)
            if limiter is not None:
                allowed, delay = limiter.check(f"{user}:{self._client_ip()}")
                if not allowed:
                    return self._problem(429, "rate_limited", "Too many Web CLI stream requests.",
                                         extra_headers=[("Retry-After", str(max(1, int(delay))))])
            return self._handle_cli_stream(lapis, query)
        if path == "/api/v1/operations":
            return self._send_json({"ok": True, "available": store is not None,
                                    "operations": store.recent_operations(show_actor=redact_role in ("operator", "admin")) if store else []})
        if path.startswith("/api/v1/operations/"):
            op = path.removeprefix("/api/v1/operations/")
            operation = store.operation(op, show_actor=redact_role in ("operator", "admin")) if store and OP_ID.fullmatch(op) else None
            return self._send_json({"ok": True, "operation": operation}) if operation else self._problem(
                404, "operation_not_found", "This operation is outside the available journal.")
        if path == "/api/v1/history/latency":
            return self._handle_archived_latency(query, store)
        if path == "/api/v1/history/benchmark-latency":
            return self._handle_benchmark_latency(query, store)
        if path == "/api/v1/history":
            return self._handle_v1_history(query, store, role=role, scopes=scopes)
        if path == "/api/v1/audit":
            return self._handle_audit(query, store)
        if path == "/api/v1/events":
            return self._handle_events(lapis, query, redact_role)
        if path == "/api/v1/v5":
            return self._handle_v5(lapis)
        if path == "/api/v1/scaler":
            return self._handle_scaler(lapis)
        if path == "/api/v1/storage":
            storage = _parse_storage_response(lapis.send("GET storage json"))
            if not storage["ok"]:
                return self._problem(503, "storage_unavailable", storage.get("error") or "Storage status unavailable.")
            return self._send_json(storage, 200)
        if path == "/api/v1/ready":
            status = _build_status_dict(lapis, self.SOCK_PATH)
            ready = bool(status.get("attached") and status.get("health") == "ready")
            if not ready:
                return self._problem(503, "not_ready", f"Dataplane is not ready (health={status.get('health', 'unavailable')}).",
                                     extra={"health": status.get("health", "unavailable")})
            return self._send_json({"ok": True, "health": status.get("health", "ready")}, 200)
        if path == "/api/v1/kernel":
            return self._handle_kernel(lapis)
        if path in ("/api/v1/config", "/api/v1/config/candidate"):
            return self._handle_config(lapis, query, redact_role)
        if path == "/api/v1/config/running":
            return self._handle_config_running(lapis, query, redact_role)
        if path == "/api/v1/diff":
            return self._handle_diff(lapis, query, redact_role)
        if path == "/api/v1/confirm-probe":
            if role not in ("operator", "admin"):
                return self._problem(403, "operator_required", "Operator role required.")
            if not can_write:
                return self._problem(403, "insufficient_scope", "Write scope required.")
            reply = lapis.ok("GET confirm-probe")
            if not reply["ok"]:
                return self._problem(503, "probe_unavailable", reply.get("data") or "Confirmation probe unavailable.")
            return self._send_json({**reply, "probe": _parse_kv(reply["data"])})
        if path == "/api/v1/review":
            return self._handle_review(lapis, query, redact_role)
        if path == "/api/v1/revisions":
            return self._handle_revisions(lapis, query, redact_role)
        if path.startswith("/api/v1/revisions/"):
            rev = path.removeprefix("/api/v1/revisions/").strip()
            return self._handle_revision_by_id(lapis, rev, query, redact_role)
        if path == "/api/v1/interfaces":
            return self._handle_interfaces(lapis)
        if path == "/api/v1/blocked":
            return self._handle_blocked(lapis)
        if path == "/api/v1/services":
            return self._handle_services(lapis, query)
        if path == "/api/v1/mode":
            return self._handle_mode(lapis)
        if path == "/api/v1/latency":
            return self._query_latency(lapis)
        if path == "/api/v1/latency/history":
            qs = urllib.parse.parse_qs(query, max_num_fields=4)
            source = (qs.get("source") or [""])[0].strip()
            return self._query_latency_history(source=source, lapis=lapis)
        if path == "/api/v1/traffic/history":
            return self._query_traffic_history(lapis)
        if path == "/api/v1/traffic/classes":
            return self._query_traffic_classes(lapis)
        if path == "/api/v1/probe":
            return self._query_probe(lapis)
        if path == "/api/v1/identity":
            return self._query_identity(lapis)
        if path == "/api/v1/daemon":
            return self._send_json(daemon_status(self.SOCK_PATH))
        if path == "/api/v1/daemon/startup-config":
            cfg = read_startup_config(self.SOCK_PATH)
            cfg["writable"] = cfg["writable"] and role == "admin" and can_admin
            return self._send_json(cfg)

        with self.sampler_lock:
            epoch = self.sampler_epoch.get(self.SOCK_PATH, 0)
        if path == "/api/v1/links":
            status = self._sample("status", 1.5, lambda: self._read_v1_status(lapis), epoch=epoch)
            if not status:
                return self._problem(503, "status_pending", "The daemon status is still being read.")
            if redact_role == "observer":
                status = {key: value for key, value in status.items() if key != "persist_id"}
            return self._send_json({"ok": True, "rates": INTERFACE_RATES.sample(status), "status": status})
        if path == "/api/v1/readiness":
            readiness = self._sample("readiness", 10, lambda: {
                "v5": parse_v5_status(lapis.send("GET v5-status")),
                "service_probe": _read_service_probe(
                    _find_probe_report(self.PROBE_REPORT, self.TELEMETRY_LOG),
                    follow_symlinks=bool(self.PROBE_REPORT),
                ),
            }, epoch=epoch)
            return self._send_json({"ok": True, **readiness}) if readiness else self._problem(
                503, "readiness_pending", "Daemon readiness is still being read.")
        if path == "/api/v1/threats":
            threats = self._sample("threats", 2, lambda: self._read_v1_threats(lapis), epoch=epoch)
            return self._send_json({"ok": True, **threats}) if threats else self._problem(
                503, "inventory_pending", "The active threat inventory is still being read.")
        if path == "/api/v1/acl/policy":
            return self._get_v1_acl_policy(lapis, query)
        if path == "/api/v1/acl/stats":
            return self._get_v1_acl_stats(lapis, query)
        if path == "/api/v1/acl/logs":
            return self._get_v1_acl_logs(lapis, query)
        if path == "/api/v1/acl/analyze":
            return self._get_v1_acl_analyze(lapis, query)
        if path not in ("/api/v1/status", "/api/v1/live", "/api/v1/overview"):
            return self._problem(404, "not_found", "Unknown read endpoint.")

        status, age_ms = self._sample("status", 1.5, lambda: self._read_v1_status(lapis), epoch=epoch, timed=True)
        if status is None:
            return self._problem(503, "status_pending", "The daemon status is still being read.")
        session = {"auth_user": user, "auth_role": role, "operations_ready": store is not None}
        if getattr(self, "_auth_scheme", "") == "session":
            remaining = self.session_remaining_seconds()
            if remaining is not None:
                session["session_expires_in_s"] = remaining
        if redact_role == "observer":
            status = {key: value for key, value in status.items() if key != "persist_id"}
        if path == "/api/v1/status":
            return self._query_status(status, age_ms, session)
        live = self._sample("live", 1.5, lambda: self._read_v1_live(lapis, status), epoch=epoch)
        if live is None:
            return self._problem(503, "live_pending", "The live sample is still being read.")
        if live["status"].get("instance_id") != status.get("instance_id"):
            raise DaemonChanged
        if redact_role == "observer":
            live = {key: value for key, value in live.items() if key != "persist_id"}
        if path == "/api/v1/live":
            return self._send_json({**live, "status": status, **session})
        overview = self._sample("overview", 10, lambda: collect_dashboard_payload(
            lapis, self.SOCK_PATH, telemetry_log=self.TELEMETRY_LOG, probe_report=self.PROBE_REPORT,
            live=live, include_inventory=False,
        ), epoch=epoch)
        if overview and overview["status"].get("instance_id") != status.get("instance_id"):
            raise DaemonChanged
        if overview and redact_role == "observer":
            overview = {key: value for key, value in overview.items() if key != "persist_id"}
        return self._send_json({**overview, "status": status, **session}) if overview else self._problem(
            503, "overview_pending", "Overview data is still being read.")

    def _handle_audit(self, query, store):
        parsed = urllib.parse.parse_qs(query, keep_blank_values=True, max_num_fields=8)
        allowed = {"action", "result", "operation_id", "since_ms", "until_ms", "limit", "cursor", "format"}
        if parsed.keys() - allowed or any(len(values) != 1 for values in parsed.values()):
            raise ValueError("Unknown or repeated audit parameter")
        params = {key: values[0] for key, values in parsed.items()}

        def integer(key, default, minimum, maximum):
            if key not in params:
                return default
            value = params[key]
            if not re.fullmatch(_AUDIT_TIME, value) or not minimum <= int(value) <= maximum:
                raise ValueError(key)
            return int(value)

        limit = integer("limit", _AUDIT_DEFAULT_LIMIT, 1, _AUDIT_LIMIT)
        since = integer("since_ms", None, 0, _AUDIT_MAX_TIME)
        until = integer("until_ms", None, 0, _AUDIT_MAX_TIME)
        if since is not None and until is not None and since > until:
            raise ValueError("Audit time bounds")
        cursor = None
        if "cursor" in params:
            match = re.fullmatch(_AUDIT_CURSOR, params["cursor"])
            if not match or int(match[1]) > _AUDIT_MAX_TIME:
                raise ValueError("Audit cursor")
            cursor = int(match[1]), match[2]
        action, result, operation_id = (params.get(key) for key in ("action", "result", "operation_id"))
        if any(value is not None and not 1 <= len(value) <= 32 for value in (action, result)):
            raise ValueError("Audit text filter")
        if operation_id is not None and not OP_ID.fullmatch(operation_id):
            raise ValueError("Audit operation ID")
        export = params.get("format")
        if export not in (None, "json", "csv"):
            raise ValueError("Audit format")
        if store is None:
            return self._problem(503, "audit_unavailable", "The audit index is unavailable.")
        try:
            items, next_cursor = store.audit_page(
                limit=limit, before=cursor, action=action, result=result, operation_id=operation_id,
                since_ms=since, until_ms=until,
            )
        except sqlite3.Error:
            return self._problem(503, "audit_unavailable", "The audit index is unavailable.")
        headers = []
        if next_cursor:
            link_query = urllib.parse.urlencode({**params, "cursor": next_cursor})
            headers.append(("Link", f'</api/v1/audit?{link_query}>; rel="next"'))
        if export:
            headers.append(("Content-Disposition", f'attachment; filename="lapis-audit.{export}"'))
        if export != "csv":
            return self._send_json({"ok": True, "items": items, "next_cursor": next_cursor}, extra_headers=headers)

        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=_AUDIT_FIELDS)
        writer.writeheader()
        for item in items:
            # Preserve spreadsheet cells as text when audit values resemble formulas.
            writer.writerow({key: "'" + value if isinstance(value, str) and
                             (value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@")))
                             else value for key, value in item.items()})
        body = output.getvalue().encode("utf-8", errors="replace")
        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self._safe_write(body)

    def _handle_archived_latency(self, query, store):
        from .latency_archive import SOURCES, replay

        params = urllib.parse.parse_qs(query, max_num_fields=4)
        source = params.get("source", ["passive"])[0]
        span = params.get("range", ["15m"])[0]
        end = params.get("end", [""])[0]
        view = params.get("view", [""])[0]
        if (source not in SOURCES or span not in RANGES or view not in ("", "heatmap")
                or (end and not re.fullmatch(r"[0-9]{1,15}", end))):
            return self._problem(400, "bad_latency_query", "Choose a valid latency source and time range.")
        if store is None:
            return self._problem(503, "latency_archive_unavailable", "Latency history is unavailable.")
        with store.connect(read_only=True) as db:
            payload = replay(db, source, RANGES[span], int(end) // 1000 if end else None, heatmap=view == "heatmap")
        return self._send_json({"ok": True, **payload})

    def _handle_benchmark_latency(self, query, store=None):
        from .benchmark_latency import RUN_KEY, benchmark_latency

        key = urllib.parse.parse_qs(query, max_num_fields=4).get("run", [""])[0]
        if key and not RUN_KEY.fullmatch(key):
            return self._problem(400, "bad_benchmark_run", "Choose a valid benchmark run.")
        try:
            payload = benchmark_latency(getattr(self, "BENCHMARK_HISTORY_DIR", None), key, store=store)
        except (OSError, ValueError, KeyError, TypeError):
            return self._problem(404, "benchmark_latency_unavailable", "Benchmark latency is unavailable.")
        return self._send_json({"ok": True, **payload})

    def _handle_v1_history(self, query, store, role="observer", scopes=None):
        qs = urllib.parse.parse_qs(query, max_num_fields=8)
        span = qs.get("range", ["15m"])[0]
        vector = qs.get("vector", [""])[0]
        selected = qs.get("event", [""])[0]
        kind = qs.get("kind", [""])[0]
        side = qs.get("side", [""])[0]
        end = qs.get("end", [""])[0]
        session = qs.get("session", [""])[0]
        if (span not in RANGES or side not in ("", "outside", "inside")
                or kind not in ("", "window", "mode", "block", "v5_src", "operation", "start")
                or (vector and vector not in ("arp", "icmp", "tcp", "udp", "dns"))
                or (selected and not OP_ID.fullmatch(selected))
                or (end and not re.fullmatch(r"[0-9]{1,15}", end))
                or (session not in ("", "utc") and not OP_ID.fullmatch(session))):
            return self._problem(400, "bad_history_query", "Choose a supported time range and filter.")
        # CTRL-AUD-04: Align operation audit visibility with /api/v1/audit (admin-only).
        can_audit = role == "admin" and self._has_scope(scopes, "admin")
        if kind == "operation" and not can_audit:
            return self._problem(403, "admin_required", "Administrator privileges are required to view operation audit history.")
        if store is not None:
            replay = store.replay(span, int(end) if end else None, vector or None, selected or None,
                                  kind or None, side or None, session or None,
                                  include_operations=can_audit)
            return self._send_json({"ok": True, "available": False, **replay})
        window_s = RANGES.get(span, 900)
        log_path = _find_telemetry_log(self.TELEMETRY_LOG)
        return self._send_json(_read_history(log_path, window_s=window_s, follow_symlinks=bool(self.TELEMETRY_LOG)))

    def _handle_kernel(self, lapis: LapisSocket):
        raw = lapis.send("GET kernel json")
        if raw.startswith("OK "):
            try:
                parsed = json.loads(raw[3:].strip())
                if isinstance(parsed, dict):
                    payload = _encode_u64_fields(parsed)
                    for k in (
                        "bpf_map_memory_bytes", "map_full_errors", "ringbuf_drops",
                        "counter_epoch", "counter_reset_mono_ns", "last_switch_mono_ns",
                        "ops_blocks_high_watermark_alerts",
                    ):
                        if k in payload and isinstance(payload[k], int) and not isinstance(payload[k], bool):
                            payload[k] = str(payload[k])
                    return self._send_json({"ok": True, "source": "daemon", **payload})
            except ValueError:
                pass
        status = _build_status_dict(lapis, self.SOCK_PATH)
        instance_id, directional = self._daemon_identity(lapis) if status.get("running") else ("", False)
        return self._send_json({
            "ok": True,
            "source": "fallback",
            "running": bool(status.get("running")),
            "attached": bool(status.get("attached")),
            "version": status.get("version"),
            "instance_id": instance_id,
            "directional_verdicts": directional,
            "topology": status.get("topology"),
            "out_if": status.get("out_if", ""),
            "in_if": status.get("in_if", ""),
            "xdp_out": status.get("xdp_out"),
            "xdp_in": status.get("xdp_in"),
            "health": status.get("health", "unavailable"),
        })

    def _handle_metrics(self, lapis: LapisSocket):
        status = _build_status_dict(lapis, self.SOCK_PATH)
        running = 1 if status.get("running") else 0
        attached = 1 if status.get("attached") else 0
        ready = 1 if (attached and status.get("health") == "ready") else 0
        rss_bytes = int(round((_read_self_rss_mb() or 0.0) * 1024 * 1024))
        with self.sse_queue_lock:
            sse_clients = self.sse_active_clients

        rx = pass_cnt = drop_cnt = 0
        blocked_count = 0
        if attached:
            reply = lapis.ok("GET traffic")
            if reply["ok"]:
                sample = _parse_kv(reply["data"])
                if re.fullmatch(r"[0-9]+", sample.get("rx", "")):
                    rx = int(sample["rx"])
                if re.fullmatch(r"[0-9]+", sample.get("pass", "")):
                    pass_cnt = int(sample["pass"])
                if re.fullmatch(r"[0-9]+", sample.get("drop", "")):
                    drop_cnt = int(sample["drop"])
        if running:
            raw_blk = lapis.send("GET blocked-count").strip()
            if re.fullmatch(r"OK [0-9]{1,10}", raw_blk):
                blocked_count = int(raw_blk[3:])

        lines = [
            "# HELP lapis_webui_up Whether the LAPIS WebUI HTTP server is up.",
            "# TYPE lapis_webui_up gauge",
            "lapis_webui_up 1",
            "# HELP lapis_webui_rss_bytes Resident set size of the LAPIS WebUI process in bytes.",
            "# TYPE lapis_webui_rss_bytes gauge",
            f"lapis_webui_rss_bytes {rss_bytes}",
            "# HELP lapis_webui_sse_clients_active Active isolated SSE client connections.",
            "# TYPE lapis_webui_sse_clients_active gauge",
            f"lapis_webui_sse_clients_active {sse_clients}",
            "# HELP lapis_daemon_running Whether the LAPIS dataplane daemon is reachable.",
            "# TYPE lapis_daemon_running gauge",
            f"lapis_daemon_running {running}",
            "# HELP lapis_daemon_attached Whether XDP is attached on the LAPIS daemon.",
            "# TYPE lapis_daemon_attached gauge",
            f"lapis_daemon_attached {attached}",
            "# HELP lapis_daemon_ready Whether the LAPIS dataplane is attached and ready.",
            "# TYPE lapis_daemon_ready gauge",
            f"lapis_daemon_ready {ready}",
            "# HELP lapis_blocked_entries Current number of active operational block entries.",
            "# TYPE lapis_blocked_entries gauge",
            f"lapis_blocked_entries {blocked_count}",
            "# HELP lapis_traffic_rx_packets Total received packets sampled from the dataplane.",
            "# TYPE lapis_traffic_rx_packets counter",
            f"lapis_traffic_rx_packets_total {rx}",
            "# HELP lapis_traffic_pass_packets Total passed packets sampled from the dataplane.",
            "# TYPE lapis_traffic_pass_packets counter",
            f"lapis_traffic_pass_packets_total {pass_cnt}",
            "# HELP lapis_traffic_drop_packets Total dropped packets sampled from the dataplane.",
            "# TYPE lapis_traffic_drop_packets counter",
            f"lapis_traffic_drop_packets_total {drop_cnt}",
            "# EOF",
        ]
        body = ("\n".join(lines) + "\n").encode("utf-8")
        self.send_response(200)
        self._send_security_headers(cache_control="no-store")
        self.send_header("Content-Type", "application/openmetrics-text; version=1.0.0; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self._safe_write(body)

    def _parse_acl_stats_reply(self, raw: str):
        def _si(val, default: int = 0) -> int:
            try:
                return int(val)
            except (TypeError, ValueError):
                return default
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines or not lines[0].startswith("OK"):
            return None
        hdr = _parse_kv(lines[0][2:].strip())
        rules = []
        truncated = False
        for ln in lines[1:]:
            if ln == "truncated=1":
                truncated = True
                continue
            kv = _parse_kv(ln)
            if kv and "rule" in kv:
                rules.append({
                    "rule": _si(kv.get("rule", 0)),
                    "acl_id": _si(kv.get("acl_id", 0)),
                    "seq": str(_si(kv.get("seq", 0))),
                    "dir": kv.get("dir", "ingress"),
                    "stage": kv.get("stage", "pre"),
                    "ifindex": _si(kv.get("if", 0)),
                    "action": _si(kv.get("act", 0)),
                    "pkts": str(_si(kv.get("pkts", 0))),
                    "bytes": str(_si(kv.get("bytes", 0))),
                    "rl_drops": str(_si(kv.get("rl_drops", 0))),
                    "last_ns": str(_si(kv.get("last_ns", 0))),
                })
        return {
            "slot": _si(hdr.get("slot", 0)),
            "total": _si(hdr.get("total", hdr.get("rules", len(rules))), len(rules)),
            "offset": _si(hdr.get("offset", 0)),
            "limit": _si(hdr.get("limit", len(rules)), len(rules)),
            "counter_epoch": str(_si(hdr.get("counter_epoch", 0))),
            "counter_reset_mono_ns": str(_si(hdr.get("counter_reset_mono_ns", 0))),
            "truncated": truncated,
            "rules": rules,
        }

    def _get_v1_acl_policy(self, lapis, query=""):
        qs = urllib.parse.parse_qs(query, max_num_fields=4)
        view = (qs.get("view") or ["running"])[0]
        if view not in ("running", "candidate", "effective"):
            return self._problem(400, "invalid_query", "view must be running, candidate, or effective.")
        cmd = {
            "running": "GET acl-policy json",
            "candidate": "GET candidate-acl-policy json",
            "effective": "GET acl-policy effective json",
        }[view]
        raw = lapis.send(cmd)
        if not raw.startswith("OK "):
            return self._problem(503, "acl_policy_unavailable", raw.removeprefix("ERR ").strip() or "ACL policy unavailable.")
        try:
            policy = json.loads(raw[3:].strip())
        except ValueError:
            return self._problem(502, "acl_policy_invalid", "Malformed ACL policy JSON from daemon.")
        return self._send_json({"ok": True, "view": view, "policy": _encode_u64_fields(policy)})

    def _get_v1_acl_stats(self, lapis, query):
        qs = urllib.parse.parse_qs(query, max_num_fields=8)
        off_s = (qs.get("offset") or ["0"])[0]
        lim_s = (qs.get("limit") or ["256"])[0]
        if not re.fullmatch(r"[0-9]{1,5}", off_s) or not re.fullmatch(r"[0-9]{1,5}", lim_s):
            return self._problem(400, "invalid_query", "offset and limit must be non-negative integers.")
        off, lim = int(off_s), max(1, min(4096, int(lim_s)))
        raw = lapis.send(f"GET acl-stats offset={off} limit={lim}")
        parsed = self._parse_acl_stats_reply(raw)
        if parsed is None:
            return self._problem(503, "acl_stats_unavailable", raw.removeprefix("ERR ").strip() or "ACL stats unavailable.")
        return self._send_json({"ok": True, **parsed})

    def _get_v1_acl_logs(self, lapis, query):
        qs = urllib.parse.parse_qs(query, max_num_fields=8)
        lim_s = (qs.get("limit") or ["100"])[0]
        after_s = (qs.get("after_seq") or ["0"])[0]
        if not re.fullmatch(r"[0-9]{1,4}", lim_s):
            return self._problem(400, "invalid_query", "limit must be a positive integer.")
        if not re.fullmatch(r"[0-9]{1,20}", after_s):
            return self._problem(400, "invalid_query", "after_seq must be a non-negative uint64.")
        lim = max(1, min(500, int(lim_s)))
        after_seq = int(after_s)
        if after_seq >= 2**64:
            return self._problem(400, "invalid_query", "after_seq exceeds uint64 range.")

        # Prefer Phase 1A daemon ring buffer wire command: GET acl-logs after_seq=N limit=M
        raw = lapis.send(f"GET acl-logs after_seq={after_seq} limit={lim}")
        if raw.startswith("OK "):
            try:
                parsed = json.loads(raw[3:].strip())
                if isinstance(parsed, dict) and isinstance(parsed.get("logs"), list):
                    encoded = _encode_u64_fields(parsed)
                    logs = encoded.get("logs", [])
                    count = len(logs)
                    return self._send_json({
                        "ok": True,
                        "source": "daemon_ring",
                        "after_seq": str(encoded.get("after_seq", after_seq)),
                        "next_seq": str(encoded.get("next_seq", after_seq)),
                        "gap_detected": bool(encoded.get("gap_detected", False)),
                        "has_more": bool(encoded.get("has_more", count >= lim)),
                        "acl_log_dropped": str(encoded.get("acl_log_dropped", "0")),
                        "count": count,
                        "logs": logs,
                    })
            except ValueError:
                pass

        # Controlled fallback to telemetry JSONL tail for older daemons without GET acl-logs
        log_path = _find_telemetry_log(self.TELEMETRY_LOG)
        events = []
        if log_path:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                fd = os.open(log_path, flags)
            except OSError:
                fd = -1
            if fd >= 0:
                try:
                    st = os.fstat(fd)
                    if stat.S_ISREG(st.st_mode):
                        max_tail = 256 * 1024
                        if st.st_size > max_tail:
                            os.lseek(fd, st.st_size - max_tail, os.SEEK_SET)
                        raw_bytes = b""
                        while len(raw_bytes) < max_tail:
                            chunk = os.read(fd, min(65536, max_tail - len(raw_bytes)))
                            if not chunk:
                                break
                            raw_bytes += chunk
                        text = raw_bytes.decode("utf-8", errors="replace")
                        lines = text.splitlines()
                        if st.st_size > max_tail and lines:
                            lines = lines[1:]
                        for idx, ln in enumerate(lines[-2000:], start=1):
                            if '"ev":"acl_log"' not in ln and '"ev": "acl_log"' not in ln:
                                continue
                            try:
                                rec = json.loads(ln)
                                if rec.get("ev") == "acl_log":
                                    rec_seq = int(rec.get("seq", idx))
                                    if rec_seq > after_seq:
                                        rec["seq"] = str(rec_seq)
                                        events.append(_encode_u64_fields(rec))
                            except (ValueError, TypeError):
                                continue
                except OSError:
                    pass
                finally:
                    os.close(fd)
        sliced = events[-lim:]
        next_seq = sliced[-1]["seq"] if sliced else str(after_seq)
        return self._send_json({
            "ok": True,
            "source": "jsonl_fallback",
            "after_seq": str(after_seq),
            "next_seq": str(next_seq),
            "gap_detected": False,
            "has_more": len(events) > lim,
            "acl_log_dropped": "0",
            "count": len(sliced),
            "logs": sliced,
        })

    def _get_v1_acl_analyze(self, lapis, query=""):
        qs = urllib.parse.parse_qs(query, max_num_fields=4)
        view = (qs.get("view") or ["candidate"])[0]
        if view not in ("candidate", "running"):
            return self._problem(400, "invalid_query", "view must be candidate or running.")
        # Try Phase 1 daemon analyzer first (daemon emits raw JSON without "OK " prefix)
        raw_ana = lapis.send(f"GET acl-analyze {view}")
        ana_payload = raw_ana[3:].strip() if raw_ana.startswith("OK ") else raw_ana.strip()
        if ana_payload.startswith("{"):
            try:
                parsed_ana = json.loads(ana_payload)
                if isinstance(parsed_ana, dict):
                    return self._send_json({"ok": True, "view": view, **_encode_u64_fields(parsed_ana)})
            except ValueError:
                pass
        # Fallback to stats-based hit analysis
        page_size = 128
        offset = 0
        slot = 0
        total = None
        rules = []
        for _ in range(32):
            raw = lapis.send(f"GET acl-stats offset={offset} limit={page_size}")
            parsed = self._parse_acl_stats_reply(raw)
            if parsed is None:
                return self._problem(503, "acl_analyze_unavailable", "ACL statistics unavailable for analysis.")
            slot = parsed["slot"]
            total = parsed["total"]
            batch = parsed["rules"]
            rules.extend(batch)
            if not batch or len(rules) >= total:
                break
            offset += len(batch)
        zero_hit = [r["rule"] for r in rules if int(r["pkts"]) == 0]
        rl_limited = [{"rule": r["rule"], "rl_drops": str(r["rl_drops"])} for r in rules if int(r["rl_drops"]) > 0]
        total_pkts = sum(int(r["pkts"]) for r in rules)
        total_rl_drops = sum(int(r["rl_drops"]) for r in rules)
        return self._send_json({
            "ok": True,
            "view": view,
            "slot": slot,
            "total_rules": total if total is not None else len(rules),
            "total_matched_packets": str(total_pkts),
            "total_rl_drops": str(total_rl_drops),
            "zero_hit_rules": zero_hit,
            "rate_limited_rules": rl_limited,
        })

    def _collect_events(self, lapis: LapisSocket, status=None):
        return _collect_events_payload(lapis, self.SOCK_PATH, self.TELEMETRY_LOG, status=status)

    def _enqueue_sse_event(self, payload: dict) -> tuple[int, bytes]:
        broadcaster = _get_sse_broadcaster(self.SOCK_PATH)
        return broadcaster.publish(payload)

    def _handle_events(self, lapis: LapisSocket, query_str: str, role: str):
        qs = urllib.parse.parse_qs(query_str, max_num_fields=64)
        accept = (self.headers.get("Accept", "") or "").lower()
        want_sse = "text/event-stream" in accept or (qs.get("stream") == ["1"]) or (qs.get("format") == ["sse"])
        redact = role == "observer"

        def safe_frame(frame):
            if not redact:
                return frame
            prefix, marker, data = frame.partition(b"\ndata: ")
            if not marker:
                return frame
            event = json.loads(data)
            event.pop("persist_id", None)
            return prefix + marker + json.dumps(event).encode("utf-8") + b"\n\n"

        if not want_sse:
            payload = self._collect_events(lapis)
            if redact:
                payload.pop("persist_id", None)
            self._send_json(payload, extra_headers=[("Vary", "Accept")])
            return

        # Release main request semaphore slot immediately so SSE never blocks /api/v1/health or rollback.
        release_main = getattr(self, "_release_main_slot", None)
        if callable(release_main):
            release_main()

        sse_slots = getattr(self.server, "sse_slots", None) or getattr(type(self), "SSE_SLOTS", None)
        acquired_sse = False
        if sse_slots is not None:
            acquired_sse = sse_slots.acquire(blocking=False)
            if not acquired_sse:
                self._problem(503, "sse_quota_exceeded", "Too many concurrent SSE clients.",
                              extra_headers=[("Retry-After", "2"), ("Vary", "Accept")])
                return

        broadcaster = _get_sse_broadcaster(self.SOCK_PATH)
        subscribed = False
        try:
            with self.sse_queue_lock:
                type(self).sse_active_clients += 1
            last_id_hdr = (self.headers.get("Last-Event-ID") or "").strip()
            last_id = int(last_id_hdr) if re.fullmatch(r"[0-9]{1,20}", last_id_hdr) else 0
            oneshot = qs.get("oneshot") == ["1"]

            replay_items = broadcaster.replay_since(last_id) if last_id > 0 else []
            replay_frames = [safe_frame(frame) for _, frame in replay_items]

            if oneshot:
                _, initial_frame = broadcaster.publish(self._collect_events(lapis))
                self.send_response(200)
                self._send_security_headers(cache_control="no-cache, no-transform")
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Vary", "Accept")
                self.send_header("X-Accel-Buffering", "no")
                out = b"".join(replay_frames) + safe_frame(initial_frame)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self._safe_write(out)
                return

            poll_interval = max(0.05, float(getattr(self, "SSE_POLL_INTERVAL", 1.5)))
            broadcaster.subscribe(self.TELEMETRY_LOG, poll_interval)
            subscribed = True

            latest = broadcaster.latest()
            if latest is None:
                latest = broadcaster.publish(self._collect_events(lapis))
            initial_seq, initial_frame = latest

            self.send_response(200)
            self._send_security_headers(cache_control="no-cache, no-transform")
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Vary", "Accept")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            last_sent_seq = last_id
            try:
                for seq, frame in replay_items:
                    self.wfile.write(safe_frame(frame))
                    last_sent_seq = max(last_sent_seq, seq)
                if initial_seq > last_sent_seq:
                    self.wfile.write(safe_frame(initial_frame))
                    last_sent_seq = initial_seq
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

            frames_sent = 1
            max_frames = getattr(self, "SSE_MAX_FRAMES", 0)
            while True:
                if max_frames and frames_sent >= max_frames:
                    break
                if getattr(self.server, "_BaseServer__shutdown_request", False):
                    break
                # Revalidate session/token before waiting and writing next frame (P1-04).
                if not self._auth_details(touch=False)[0]:
                    break
                pending = broadcaster.wait_since(last_sent_seq, timeout=poll_interval)
                if getattr(self.server, "_BaseServer__shutdown_request", False):
                    break
                authed, _, current_role, _, _ = self._auth_details(touch=False)
                if not authed:
                    break
                redact = redact or current_role == "observer"
                for seq, frame in pending:
                    if max_frames and frames_sent >= max_frames:
                        break
                    try:
                        self.wfile.write(safe_frame(frame))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return
                    last_sent_seq = seq
                    frames_sent += 1
        finally:
            if subscribed:
                broadcaster.unsubscribe()
            with self.sse_queue_lock:
                type(self).sse_active_clients = max(0, type(self).sse_active_clients - 1)
            if acquired_sse and sse_slots is not None:
                sse_slots.release()

    def _handle_v5(self, lapis: LapisSocket):
        self._send_json({
            "ok": True,
            "v5": parse_v5_status(lapis.send("GET v5-status")),
            "v5_sources": parse_v5_sources(lapis.send("GET v5-sources")),
            "tcp_observer": parse_tcp_observer(lapis.send("GET tcp-observer")),
        })

    def _handle_scaler(self, lapis: LapisSocket):
        self._problem(
            501,
            "feature_removed",
            "Adaptive scaler endpoint has been removed in /api/v1.",
            extra_headers=[("Deprecation", "true"), ("Sunset", _SUNSET_RFC8594)],
        )

    @staticmethod
    def _config(lapis: LapisSocket, command: str):
        reply = lapis.ok(command)
        if not reply["ok"]:
            return {"ok": False, "error": reply["data"], "classes": [], "flags_parsed": {}}
        cfg = _parse_config_response(reply["raw"])
        cfg["ok"] = True
        cfg["flags_parsed"] = _parse_flags_bitmask(cfg.get("flags", 0), blind_egress=cfg.get("blind_egress", "0"))
        return cfg

    def _handle_config(self, lapis: LapisSocket, query_str: str = "", role: str = "operator"):
        cfg = self._config(lapis, "GET config")
        if not cfg.get("ok"):
            self._problem(503, "config_unavailable", cfg.get("error") or "Candidate configuration unavailable.")
            return
        extra = []
        gen = cfg.get("generation")
        if gen:
            extra.append(("ETag", self._config_etag(lapis, str(gen))))
        if _should_redact(query_str, role):
            cfg = _redact_config(cfg)
        self._send_json(cfg, extra_headers=extra, cache_control="no-store, no-transform")

    def _handle_config_running(self, lapis: LapisSocket, query_str: str = "", role: str = "operator"):
        cfg = self._config(lapis, "GET running-config")
        if not cfg.get("ok"):
            self._problem(503, "config_unavailable", cfg.get("error") or "Running configuration unavailable.")
            return
        if _should_redact(query_str, role):
            cfg = _redact_config(cfg)
        self._send_json(cfg, cache_control="no-store, no-transform")

    def _fetch_daemon_diff(self, lapis: LapisSocket) -> dict | None:
        raw = lapis.send("GET diff json")
        if not raw.startswith("OK "):
            return None
        try:
            parsed = json.loads(raw[3:].strip())
        except ValueError:
            return None
        return _encode_u64_fields(parsed) if isinstance(parsed, dict) else None

    def _handle_diff(self, lapis: LapisSocket, query_str: str = "", role: str = "operator"):
        lapis.pin_snapshot_peer()
        diff = self._fetch_daemon_diff(lapis)
        if diff is None:
            self._problem(503, "diff_unavailable", "Authoritative daemon diff is unavailable.")
            return
        gen = str(diff.get("candidate_gen") or "")
        if not gen:
            cfg = self._config(lapis, "GET config")
            gen = str(cfg.get("generation") or "")
        extra = [("ETag", self._config_etag(lapis, gen))] if gen else []
        if _should_redact(query_str, role):
            diff = _redact_diff_payload(diff)
        self._send_json({"ok": True, **diff}, extra_headers=extra, cache_control="no-store, no-transform")

    @staticmethod
    def _fallback_has_changes(candidate: dict, running: dict, cand_services: list, run_services: list) -> bool:
        ignore = {"ok", "generation", "revision", "parent_revision", "tree_id", "redacted"}
        cand_cmp = {k: v for k, v in candidate.items() if k not in ignore}
        run_cmp = {k: v for k, v in running.items() if k not in ignore}
        if cand_cmp != run_cmp:
            return True
        return sorted(cand_services, key=lambda s: sorted(s.items())) != sorted(run_services, key=lambda s: sorted(s.items()))

    def _handle_review(self, lapis: LapisSocket, query_str: str = "", role: str = "operator"):
        lapis.pin_snapshot_peer()
        initial = lapis.ok("GET running")
        initial_running = _parse_kv(initial["data"]) if initial["ok"] else {}
        candidate = self._config(lapis, "GET config")
        if not candidate.get("generation"):
            self._problem(503, "review_unavailable", candidate.get("error", "This editor requires a matching daemon build."))
            return
        running = self._config(lapis, "GET running-config")
        active_services = lapis.ok("GET services")
        draft_services = lapis.ok("GET candidate-services")
        daemon_diff = self._fetch_daemon_diff(lapis)
        revs_json = _parse_revisions_json(lapis.send("GET revisions json"))
        revs_raw = "" if revs_json["supported"] else lapis.send("REVISIONS")
        latest = self._config(lapis, "GET config")
        status = _build_status_dict(lapis, self.SOCK_PATH)
        if not (initial_running.get("running_revision") and status.get("running_revision") and
                running["ok"] and active_services["ok"] and draft_services["ok"] and status["running"]):
            self._problem(503, "review_unavailable", "Active or draft policy unavailable.")
            return
        initial_running.setdefault("running_tree_id", initial_running.get("running_revision", ""))
        identity = ("running_gen", "running_revision", "running_tree_id")
        if (candidate["generation"] != latest.get("generation") or
                any(initial_running.get(key) != status.get(key) for key in identity)):
            self._problem(409, "review_changed", "The effective policy or candidate changed while loading. Refresh review.")
            return
        if revs_json["supported"]:
            revs = revs_json["revisions"]
            revs_supported = True
            current_tree_id = revs_json.get("current_tree_id") or running.get("tree_id") or running.get("revision", "")
            cand_base_rev = revs_json.get("candidate_base_revision") or status.get("candidate_base_revision") or running.get("revision", "")
            cand_base_tree = revs_json.get("candidate_base_tree_id") or current_tree_id
        else:
            legacy = _parse_revisions(revs_raw)
            revs = []
            for idx, item in enumerate(legacy):
                nxt = legacy[idx + 1]["revision"] if idx + 1 < len(legacy) else ""
                revs.append({**item, "rev": str(item["revision"]), "tree_id": item["revision"], "parent_rev": nxt, "label": ""})
            revs_supported = revs_raw.startswith("OK revisions=")
            current_tree_id = running.get("tree_id") or running.get("revision", "")
            cand_base_rev = status.get("candidate_base_revision") or running.get("revision", "")
            cand_base_tree = current_tree_id
        status["instance_id"], _ = self._daemon_identity(lapis)
        parsed_run_svcs = _parse_services(active_services["raw"])
        parsed_cand_svcs = _parse_services(draft_services["raw"])
        if daemon_diff is not None:
            has_changes = bool(daemon_diff.get("dirty"))
            diff_payload = daemon_diff
        else:
            has_changes = self._fallback_has_changes(candidate, running, parsed_cand_svcs, parsed_run_svcs)
            diff_payload = {
                "running_gen": str(status.get("running_gen", "")),
                "candidate_gen": str(candidate.get("generation", "")),
                "running_revision": str(status.get("running_revision", "")),
                "candidate_base_revision": str(cand_base_rev),
                "dirty": has_changes,
                "config_changes": [],
                "service_changes": [],
                "acl_changes": {},
            }
        etag = f'"{status["instance_id"] or "local"}:{candidate["generation"]}"'
        if _should_redact(query_str, role):
            candidate = _redact_config(candidate)
            running = _redact_config(running)
            status = _redact_config(status)
            diff_payload = _redact_diff_payload(diff_payload)
        self._send_json(
            {
                "ok": True,
                "candidate": candidate,
                "running": running,
                "status": status,
                "diff": diff_payload,
                "has_changes": has_changes,
                "running_services": parsed_run_svcs,
                "candidate_services": parsed_cand_svcs,
                "revisions": revs,
                "revisions_supported": revs_supported,
                "revision_retention_limit": revs_json.get("retention_limit"),
                "current_tree_id": current_tree_id,
                "candidate_base_revision": cand_base_rev,
                "candidate_base_tree_id": cand_base_tree,
            },
            extra_headers=[("ETag", etag)],
            cache_control="no-store, no-transform",
        )

    def _handle_revisions(self, lapis: LapisSocket, query_str: str, role: str = "operator"):
        qs = urllib.parse.parse_qs(query_str, max_num_fields=64)
        rev = (qs.get("rev") or [""])[0].strip()
        if rev:
            return self._handle_revision_by_id(lapis, rev, query_str, role)
        revs_json = _parse_revisions_json(lapis.send("GET revisions json"))
        if revs_json["supported"]:
            return self._send_json({"ok": True, **revs_json})
        revs_raw = lapis.send("REVISIONS")
        if revs_raw.startswith("ERR"):
            return self._problem(503, "revisions_unavailable", "Saved revisions unavailable.")
        return self._send_json({"ok": True, "revisions": _parse_revisions(revs_raw), "supported": True})

    def _handle_revision_by_id(self, lapis: LapisSocket, rev: str, query_str: str = "", role: str = "operator"):
        if not re.fullmatch(r"[0-9]{1,20}", rev) or int(rev) < 1:
            self._problem(400, "invalid_revision", "Valid revision number required.")
            return
        cfg = self._config(lapis, f"GET revision {rev}")
        svcs = lapis.ok(f"GET revision-services {rev}")
        if not cfg.get("ok") or not svcs.get("ok"):
            self._problem(404, "revision_not_found", cfg.get("error") or svcs.get("data") or "Saved revision not found.")
            return
        revs_json = _parse_revisions_json(lapis.send("GET revisions json"))
        meta = next((item for item in revs_json.get("revisions", []) if item.get("revision") == rev), None)
        if not meta:
            meta = {
                "revision": rev,
                "rev": str(rev),
                "parent_rev": cfg.get("parent_revision", ""),
                "tree_id": cfg.get("tree_id") or rev,
                "mtime": 0,
                "mode": cfg.get("mode", "observe"),
                "label": "",
            }
        if _should_redact(query_str, role):
            cfg = _redact_config(cfg)
        self._send_json({
            "ok": True,
            "revision": rev,
            "meta": meta,
            "config": cfg,
            "services": _parse_services(svcs["raw"]),
        })

    def _handle_interfaces(self, lapis: LapisSocket):
        raw = lapis.send("GET interfaces json")
        if raw.startswith("ERR"):
            self._problem(503, "interfaces_unavailable", raw.removeprefix("ERR ").strip() or "Interfaces unavailable.")
            return
        self._send_json({"ok": True, "interfaces": _parse_interfaces(raw)})

    def _handle_blocked(self, lapis: LapisSocket):
        raw = lapis.send("GET blocked")
        if raw.startswith("ERR"):
            self._problem(503, "blocked_unavailable", raw.removeprefix("ERR ").strip() or "Blocked entries unavailable.")
            return
        self._send_json({"ok": True, "blocked": _parse_blocked(raw)})

    def _handle_services(self, lapis: LapisSocket, query_str: str = ""):
        qs = urllib.parse.parse_qs(query_str, max_num_fields=4)
        view = (qs.get("view") or ["running"])[0].strip()
        if view not in ("running", "candidate"):
            self._problem(400, "invalid_query", "view must be running or candidate.")
            return
        res = collect_services(lapis, view=view)
        if not res.get("ok"):
            detail = str(res.get("error") or "").removeprefix("ERR ").strip() or "Services unavailable."
            self._problem(503, "services_unavailable", detail)
            return
        self._send_json(res)

    def _handle_mode(self, lapis: LapisSocket):
        raw = lapis.send("GET mode")
        if raw.startswith("ERR"):
            self._problem(503, "mode_unavailable", raw.removeprefix("ERR ").strip() or "Mode status unavailable.")
            return
        self._send_json({"ok": True, "classes": _parse_mode(raw)})

    def _query_status(self, status: dict, age_ms: int, session: dict):
        out_session = dict(session)
        cookie_val = self._session_cookie() if hasattr(self, "_session_cookie") else ""
        if cookie_val and getattr(self, "_auth_scheme", "") in ("session", ""):
            rem_fn = getattr(_auth_mod, "session_remaining_seconds", None) or getattr(self, "session_remaining_seconds", None)
            if callable(rem_fn):
                try:
                    remaining = rem_fn(cookie_val)
                except TypeError:
                    remaining = None
                if remaining is not None:
                    out_session["session_expires_in_s"] = remaining
        return self._send_json({"ok": True, "status": {**status, "sample_age_ms": age_ms}, **out_session})

    def _handle_cli_catalog(self, role: str):
        mod = _cli_console
        if mod is None:
            try:
                from . import cli_console as mod
            except ImportError:
                mod = None
        get_cat = getattr(mod, "get_cli_catalog", None) if mod is not None else None
        if not callable(get_cat):
            return self._problem(503, "cli_unavailable", "Web CLI catalog is unavailable.")
        catalog = get_cat(role)
        return self._send_cached_json(catalog, extra_headers=[("Vary", "Cookie, Authorization")])

    def _handle_cli_banner(self, lapis: LapisSocket, role: str):
        mod = _cli_console
        if mod is None:
            try:
                from . import cli_console as mod
            except ImportError:
                mod = None
        get_banner = getattr(mod, "get_cli_banner_state", None) if mod is not None else None
        if not callable(get_banner):
            return self._problem(503, "cli_unavailable", "Web CLI banner is unavailable.")
        banner = get_banner(lapis, self.SOCK_PATH, role)
        return self._send_json(banner, 200, cache_control="no-store")

    def _handle_cli_stream(self, lapis: LapisSocket, query_str: str):
        qs = urllib.parse.parse_qs(query_str, max_num_fields=64)
        mode = (qs.get("mode", [""])[0] or "").strip().lower()
        if mode not in ("traffic", "latency"):
            return self._problem(400, "invalid_query", "mode must be traffic or latency.")

        interval_raw = (qs.get("interval_ms", ["1000"])[0] or "1000").strip()
        try:
            interval_ms = int(interval_raw)
        except ValueError:
            return self._problem(400, "invalid_query", "interval_ms must be an integer between 200 and 10000.")
        if interval_ms < 200 or interval_ms > 10000:
            return self._problem(400, "invalid_query", "interval_ms must be between 200 and 10000.")

        interval_ms = max(1000, interval_ms)
        source = (qs.get("source", ["combined"])[0] or "combined").strip().lower()
        if source not in ("combined", "passive", "active"):
            return self._problem(400, "invalid_query", "source must be combined, passive, or active.")

        oneshot = (qs.get("oneshot", ["0"])[0] or "0").strip() == "1"

        mod = _cli_console
        if mod is None:
            try:
                from . import cli_console as mod
            except ImportError:
                mod = None
        collect_frame = getattr(mod, "collect_cli_stream_frame", None) if mod is not None else None
        if not callable(collect_frame):
            return self._problem(503, "cli_unavailable", "Web CLI stream is unavailable.")

        # Release main request semaphore slot immediately so live CLI stream never blocks /api/v1/health or rollback.
        release_main = getattr(self, "_release_main_slot", None)
        if callable(release_main):
            release_main()

        sse_slots = getattr(self.server, "sse_slots", None) or getattr(type(self), "SSE_SLOTS", None)
        acquired_sse = False
        if sse_slots is not None:
            acquired_sse = sse_slots.acquire(blocking=False)
            if not acquired_sse:
                self._problem(503, "sse_quota_exceeded", "Too many concurrent SSE clients.",
                              extra_headers=[("Retry-After", "2")])
                return

        try:
            with self.sse_queue_lock:
                type(self).sse_active_clients += 1

            if oneshot:
                frame_payload = collect_frame(lapis, mode, source=source, interval_ms=interval_ms)
                out = f"event: frame\ndata: {json.dumps(frame_payload)}\n\n".encode("utf-8")
                self.send_response(200)
                self._send_security_headers(cache_control="no-cache, no-transform")
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self._safe_write(out)
                return

            self.send_response(200)
            self._send_security_headers(cache_control="no-cache, no-transform")
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()

            interval_s = interval_ms / 1000.0
            max_frames = int(getattr(self, "SSE_MAX_FRAMES", 0) or 0)
            frames_sent = 0
            while True:
                if max_frames and frames_sent >= max_frames:
                    break
                if getattr(self.server, "_BaseServer__shutdown_request", False):
                    break
                # Revalidate session/token before every tick.
                if not self._auth_details(touch=False)[0]:
                    break
                try:
                    frame_payload = collect_frame(lapis, mode, source=source, interval_ms=interval_ms)
                except DaemonChanged:
                    self._invalidate_samples()
                    frame_payload = {"ok": False, "mode": mode, "error": "daemon_changed"}
                except (OSError, ValueError):
                    frame_payload = {"ok": False, "mode": mode, "error": "stream_error"}
                frame = f"event: frame\ndata: {json.dumps(frame_payload)}\n\n".encode("utf-8")
                try:
                    self.wfile.write(frame)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                frames_sent += 1
                if max_frames and frames_sent >= max_frames:
                    break
                deadline = time.monotonic() + interval_s
                while True:
                    if getattr(self.server, "_BaseServer__shutdown_request", False):
                        return
                    if not self._auth_details(touch=False)[0]:
                        return
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(0.1, remaining))
        finally:
            with self.sse_queue_lock:
                type(self).sse_active_clients = max(0, type(self).sse_active_clients - 1)
            if acquired_sse and sse_slots is not None:
                sse_slots.release()

    @staticmethod
    def _parse_float_safe(val, default: float = 0.0) -> float:
        try:
            return float(val)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _parse_int_safe(val, default: int = 0) -> int:
        try:
            return int(val)
        except (TypeError, ValueError):
            return default

    def _query_latency(self, lapis: LapisSocket | None = None):
        client = lapis or self._lapis()
        raw = client.send("GET latency")
        if not raw.startswith("OK"):
            return self._problem(503, "latency_unavailable", raw.removeprefix("ERR ").strip() or "Latency telemetry unavailable.")
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        hdr = _parse_kv(lines[0][2:].strip()) if lines else {}
        services = []
        for ln in lines[1:]:
            kv = _parse_kv(ln)
            if "svc" in kv:
                services.append({
                    "svc": kv["svc"],
                    "status": kv.get("status", "unknown"),
                    "sr_pct": self._parse_float_safe(kv.get("sr_pct")),
                    "p50_ms": self._parse_float_safe(kv.get("p50_ms")),
                    "p95_ms": self._parse_float_safe(kv.get("p95_ms")),
                    "p99_ms": self._parse_float_safe(kv.get("p99_ms")),
                    "max_ms": self._parse_float_safe(kv.get("max_ms")),
                    "samples": str(kv.get("samples", "0")),
                })
        return self._send_json({
            "ok": True,
            "passive_samples": str(hdr.get("passive_samples", "0")),
            "passive_p50_ms": self._parse_float_safe(hdr.get("passive_p50_ms")),
            "passive_p95_ms": self._parse_float_safe(hdr.get("passive_p95_ms")),
            "passive_p99_ms": self._parse_float_safe(hdr.get("passive_p99_ms")),
            "passive_max_ms": self._parse_float_safe(hdr.get("passive_max_ms")),
            "active_enabled": hdr.get("active_enabled") == "1",
            "active_interval_ms": self._parse_int_safe(hdr.get("active_interval_ms")),
            "active_timeout_ms": self._parse_int_safe(hdr.get("active_timeout_ms")),
            "active_samples": str(hdr.get("active_samples", "0")),
            "active_sr_pct": self._parse_float_safe(hdr.get("active_sr_pct")),
            "active_p50_ms": self._parse_float_safe(hdr.get("active_p50_ms")),
            "active_p95_ms": self._parse_float_safe(hdr.get("active_p95_ms")),
            "active_p99_ms": self._parse_float_safe(hdr.get("active_p99_ms")),
            "active_max_ms": self._parse_float_safe(hdr.get("active_max_ms")),
            "services": services,
        })

    def _query_latency_history(self, source: str = "", lapis: LapisSocket | None = None):
        src_norm = source.strip() if isinstance(source, str) else ""
        if src_norm not in ("", "combined", "passive", "active"):
            return self._problem(400, "invalid_query", "source must be combined, passive, or active.")
        client = lapis or self._lapis()
        cmd = f"GET latency-history {src_norm}" if src_norm else "GET latency-history"
        raw = client.send(cmd)
        if not raw.startswith("OK"):
            return self._problem(503, "latency_history_unavailable", raw.removeprefix("ERR ").strip() or "Latency history unavailable.")
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        hdr = _parse_kv(lines[0][2:].strip()) if lines else {}
        slices = []
        for ln in lines[1:]:
            kv = _parse_kv(ln)
            if "t" in kv and "b" in kv:
                buckets = [str(tok.strip()) for tok in kv["b"].split(",") if tok.strip()]
                slices.append({"t": str(kv["t"]), "buckets": buckets})
        return self._send_json({
            "ok": True,
            "source": hdr.get("source") or src_norm or "combined",
            "bucket_mode": "interval",
            "count": len(slices),
            "slices": slices,
        })

    def _query_traffic_history(self, lapis: LapisSocket | None = None):
        client = lapis or self._lapis()
        raw = client.send("GET traffic-history")
        if not raw.startswith("OK"):
            return self._problem(503, "traffic_history_unavailable", raw.removeprefix("ERR ").strip() or "Traffic history unavailable.")
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        samples = []
        for ln in lines[1:]:
            kv = _parse_kv(ln)
            if "t" in kv:
                samples.append({k: str(v) for k, v in kv.items()})
        return self._send_json({"ok": True, "count": len(samples), "samples": samples})

    def _query_traffic_classes(self, lapis: LapisSocket | None = None):
        client = lapis or self._lapis()
        raw = client.send("GET class-traffic")
        if not raw.startswith("OK"):
            return self._problem(503, "traffic_classes_unavailable", raw.removeprefix("ERR ").strip() or "Per-class traffic counters unavailable.")
        kv = _parse_kv(raw[2:].strip())
        classes = {}
        for cls in ("arp", "icmp", "tcp", "udp", "dns", "other"):
            classes[cls] = {
                "pass": str(kv.get(f"{cls}_pass", "0")),
                "drop": str(kv.get(f"{cls}_drop", "0")),
            }
        return self._send_json({
            "ok": True,
            "sample_ns": str(kv.get("sample_ns", "0")),
            "classes": classes,
        })

    def _query_probe(self, lapis: LapisSocket | None = None):
        client = lapis or self._lapis()
        raw = client.send("PROBE status")
        if not raw.startswith("OK"):
            return self._problem(503, "probe_unavailable", raw.removeprefix("ERR ").strip() or "Active probe status unavailable.")
        kv = _parse_kv(raw[2:].strip())
        active_probe = kv.get("active_probe", "disabled")
        enabled = active_probe.lower() in ("enabled", "1", "yes", "true")
        return self._send_json({
            "ok": True,
            "enabled": enabled,
            "active_probe": active_probe,
            "interval_ms": self._parse_int_safe(kv.get("interval_ms")),
            "timeout_ms": self._parse_int_safe(kv.get("timeout_ms")),
            "services": self._parse_int_safe(kv.get("services")),
        })

    def _query_identity(self, lapis: LapisSocket | None = None):
        client = lapis or self._lapis()
        raw = client.send("GET identity")
        if raw.startswith("OK"):
            kv = _parse_kv(raw[2:].strip())
            return self._send_json({
                "ok": True,
                "instance_id": kv.get("instance_id", ""),
                "boot_id": kv.get("boot_id", ""),
                "direction_counters": kv.get("direction_counters") == "1",
            })
        err_msg = raw.removeprefix("ERR ").strip()
        if err_msg.lower() == "unknown" or err_msg.lower().startswith("unknown "):
            st_raw = client.send("STATUS")
            if st_raw.startswith("OK"):
                st_kv = _parse_kv(st_raw[2:].strip())
                return self._send_json({
                    "ok": True,
                    "source": "status_fallback",
                    "instance_id": st_kv.get("instance_id", ""),
                    "boot_id": st_kv.get("boot_id", ""),
                    "direction_counters": st_kv.get("direction_counters") == "1",
                })
        return self._problem(503, "identity_unavailable", err_msg or "Daemon identity unavailable.")

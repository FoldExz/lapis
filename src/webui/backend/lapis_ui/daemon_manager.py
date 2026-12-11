"""Process status inspection and systemd/Polkit lifecycle delegation for the LAPIS dataplane daemon (lapis_run)."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from . import startup_topology
from .daemon_client import LAPIS_SOCK_DEFAULT, LapisSocket, _parse_kv

ENABLE_LIFECYCLE_API = False
SYSTEMD_UNIT = "lapisd.service"
_SYSTEMD_UNIT_RE = re.compile(r"^lapisd(?:@[A-Za-z0-9_.-]{1,32})?\.service$")

_LOCK = threading.Lock()
_CONTROL_CHANGE = threading.Lock()
_ACTION: str | None = None
_ERROR = ""


def _scan_lapis_pids(sock_path: str) -> list[tuple[int, list[str]]]:
    """Find local lapis_run processes using this control socket."""
    found = []
    proc_dir = Path("/proc")
    try:
        entries = list(proc_dir.iterdir())
    except OSError:
        return found
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            if comm != "lapis_run":
                continue
            raw_cmd = (entry / "cmdline").read_bytes()
            args = [part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\0") if part]
            if not args:  # A zombie has an empty command line.
                continue
            control = LAPIS_SOCK_DEFAULT
            for index, arg in enumerate(args[:-1]):
                if arg == "--control-socket":
                    control = args[index + 1]
            if os.path.isabs(control) and os.path.realpath(control) == os.path.realpath(sock_path):
                found.append((int(entry.name), args))
        except OSError:
            continue
    return found


def _read_status(sock_path: str, *, client: LapisSocket | None = None, expected_pid: int | None = None) -> dict:
    lapis = client or LapisSocket(sock_path)
    reply = lapis.send("STATUS", deadline=time.monotonic() + 0.3)
    if reply.startswith("OK ") and expected_pid is not None and lapis.status_peer_pid != expected_pid:
        raise RuntimeError("The control socket belongs to a different process.")
    return _parse_kv(reply) if reply.startswith("OK ") else {}


@contextmanager
def attachment_operation():
    """Serialize WebUI packet-path and commit changes with daemon lifecycle submissions."""
    acquired = _CONTROL_CHANGE.acquire(blocking=False)
    try:
        with _LOCK:
            available = acquired and _ACTION is None
        yield available
    finally:
        if acquired:
            _CONTROL_CHANGE.release()


def _operation_state(action: str) -> str:
    return "stopping" if action == "stop" else "starting"


def daemon_status(sock_path: str) -> dict:
    """Report process state and whether the control socket answers requests."""
    with _LOCK:
        action, error = _ACTION, _ERROR

    procs = _scan_lapis_pids(sock_path)
    socket_ready = bool(_read_status(sock_path))
    pid, cmdline = procs[0] if procs else (None, [])
    if action:
        state = _operation_state(action)
    elif error:
        state = "failed"
    elif socket_ready:
        state = "running"
    elif pid is not None:
        state = "unavailable"
    else:
        state = "stopped"
    return {
        "ok": True,
        "state": state,
        "operation": action,
        "error": error,
        "running_process": pid is not None or socket_ready,
        "pid": pid,
        "managed_by_webui": False,
        "lifecycle_backend": "systemd",
        "unit": SYSTEMD_UNIT,
        "socket_path": sock_path,
        "socket_exists": os.path.exists(sock_path),
        "socket_ready": socket_ready,
        "can_manage": bool(ENABLE_LIFECYCLE_API),
        "lifecycle_api_enabled": bool(ENABLE_LIFECYCLE_API),
        "cmdline": cmdline,
    }


def systemd_lifecycle(action: str, unit: str = SYSTEMD_UNIT) -> tuple[dict, int]:
    """Delegate lifecycle control to systemd/Polkit for the LAPIS service unit."""
    global _ACTION, _ERROR
    if action not in ("start", "stop", "restart"):
        return {"ok": False, "code": "invalid_lifecycle_action", "error": "action must be start, stop, or restart."}, 400
    if not _SYSTEMD_UNIT_RE.fullmatch(unit):
        return {"ok": False, "code": "invalid_unit", "error": "Unsupported systemd unit."}, 400
    with attachment_operation() as available:
        if not available:
            return {
                "ok": False,
                "code": "engine_operation_pending",
                "error": "An engine operation is already in progress. Wait for it to finish and refresh the current status.",
            }, 409
        with _LOCK:
            _ACTION = action
            _ERROR = ""
        try:
            proc = subprocess.run(
                ["systemctl", "--no-block", action, unit],
                capture_output=True, text=True, timeout=5, check=False,
            )
        except FileNotFoundError:
            err = "systemd control tool is unavailable."
            with _LOCK:
                _ERROR = err
                _ACTION = None
            return {"ok": False, "code": "systemd_unavailable", "error": err}, 503
        except (OSError, subprocess.TimeoutExpired):
            err = "systemd lifecycle request timed out or failed."
            with _LOCK:
                _ERROR = err
                _ACTION = None
            return {"ok": False, "code": "systemd_failed", "error": err}, 503
        if proc.returncode != 0:
            err = "systemd denied or failed the lifecycle request."
            with _LOCK:
                _ERROR = err
                _ACTION = None
            return {"ok": False, "code": "systemd_denied", "error": err}, 403
        with _LOCK:
            _ACTION = None
        return {"ok": True, "state": _operation_state(action), "operation": action, "unit": unit, "backend": "systemd"}, 202

def _startup_config_request(command, sock_path, *, restart=False):
    if sock_path != LAPIS_SOCK_DEFAULT:
        return {"ok": False, "code": "startup_config_unavailable",
                "error": "Startup topology is available for the system LAPIS daemon."}, 503
    try:
        result = startup_topology.request(command, timeout=33 if restart else 4)
    except (OSError, ValueError):
        return {"ok": False, "code": "startup_config_unavailable",
                "error": "The LAPIS startup topology service is unavailable."}, 503
    code = result["status"]
    if code != 200:
        return {"ok": False, "code": {400: "invalid_startup_config", 409: "startup_config_busy"}.get(code, "startup_config_failed"),
                "error": result["error"]}, code
    source = result["source"]
    return {"ok": True, "topology": result["topology"], "xdp_mode": result["xdp_mode"],
            "out_if": "" if result["out_if"] == "-" else result["out_if"],
            "in_if": "" if result["in_if"] == "-" else result["in_if"],
            "exists": source != "unknown", "managed": source == "managed", "writable": True,
            "restarting": result["restarting"] == "yes"}, 200


def read_startup_config(sock_path):
    result, code = _startup_config_request("GET", sock_path)
    if code != 200:
        return {"ok": True, "exists": False, "writable": False, "error": result["error"]}
    return result


def write_startup_config(topology, out_if, in_if, xdp_mode, *, sock_path, restart=False):
    spec = {"topology": topology, "out_if": out_if, "in_if": in_if, "xdp_mode": xdp_mode}
    try:
        startup_topology.validate_spec(spec)
    except ValueError as exc:
        return {"ok": False, "code": "invalid_startup_config", "error": str(exc)}, 400
    command = f"SET {topology} {out_if or '-'} {in_if or '-'} {xdp_mode} {'restart' if restart else 'save'}"
    with attachment_operation() as available:
        if not available:
            return {"ok": False, "code": "engine_operation_pending",
                    "error": "An engine operation is already in progress. Try again after it finishes."}, 409
        return _startup_config_request(command, sock_path, restart=restart)

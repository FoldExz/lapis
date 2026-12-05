"""Safe process lifecycle manager for the LAPIS dataplane daemon (lapis_run)."""

from collections.abc import Callable
from concurrent.futures import Future, TimeoutError as FutureTimeout
from contextlib import contextmanager
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time

from .daemon_client import DaemonChanged, LAPIS_SOCK_DEFAULT, LapisSocket, _parse_flags_bitmask, _parse_kv, topology_error

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_LOG_DIR = Path("/run/lapis")
_DAEMON_LOG = _LOG_DIR / "lapisd-webui.log"
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")

_LOCK = threading.Lock()
_CONTROL_CHANGE = threading.Lock()
_MANAGED_PROC: subprocess.Popen | None = None
_ACTION: str | None = None
_ERROR = ""
_STARTUP_TIMEOUT = 30.0
_STOP_TIMEOUT = 8.0
_LAST_SPEC: dict = {
    "profile": "dev",
    "topology": "standby",
    "out_if": "",
    "in_if": "",
    "xdp_mode": "auto",
    "v5_mode": "macro-only",
    "macro_engine": "r-plus",
    "enforce": False,
}


def _discover_artifacts() -> dict:
    binaries = {}
    for key, cand in (
        ("dev", _REPO_ROOT / "build" / "lapis_run"),
        ("production", _REPO_ROOT / "build-production" / "lapis_run"),
        ("installed", Path("/usr/local/bin/lapis_run")),
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            binaries[key] = str(cand)

    objects = {}
    for key, cand in (
        ("dev", _REPO_ROOT / "build" / "lapis.bpf.o"),
        ("production", _REPO_ROOT / "build-production" / "lapis.bpf.o"),
        ("installed", Path("/usr/local/share/lapis/lapis.bpf.o")),
    ):
        if cand.is_file():
            objects[key] = str(cand)

    return {"binaries": binaries, "bpf_objects": objects}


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


def _read_log_tail(max_lines: int = 35) -> list[str]:
    try:
        with _DAEMON_LOG.open("rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            offset = max(0, size - 16384)
            fh.seek(offset)
            lines = fh.read(16384).decode("utf-8", errors="replace").splitlines()
            return lines[1 if offset else 0:][-max_lines:]
    except OSError:
        return []


def _reap_managed():
    """Update managed process state while holding _LOCK."""
    global _MANAGED_PROC, _ERROR
    if _MANAGED_PROC is not None and _MANAGED_PROC.poll() is not None:
        if _ACTION is None and not _ERROR:
            _ERROR = f"The engine exited with code {_MANAGED_PROC.returncode}."
        _MANAGED_PROC = None


def _read_status(sock_path: str, *, client: LapisSocket | None = None, expected_pid: int | None = None) -> dict:
    lapis = client or LapisSocket(sock_path)
    reply = lapis.send("STATUS", deadline=time.monotonic() + 0.3)
    if reply.startswith("OK ") and expected_pid is not None and lapis.status_peer_pid != expected_pid:
        raise RuntimeError("The control socket belongs to a different process.")
    return _parse_kv(reply) if reply.startswith("OK ") else {}


def _matches_launch(status: dict, spec: dict) -> bool:
    if status.get("running") != "yes":
        return False
    if spec["topology"] == "standby":
        return status.get("attached") == "no" and status.get("health", "standby") == "standby"
    return (status.get("attached") == "yes" and status.get("topology") == spec["topology"]
            and status.get("out") == spec["out_if"] and status.get("in") == (spec["in_if"] or "none")
            and status.get("health") in ("warming", "ready"))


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
        _reap_managed()
        managed = _MANAGED_PROC
        last_spec = dict(_LAST_SPEC)
        action, error = _ACTION, _ERROR

    procs = _scan_lapis_pids(sock_path)
    socket_ready = bool(_read_status(sock_path))
    artifacts = _discover_artifacts()
    pid, cmdline = (managed.pid, managed.args) if managed else (procs[0] if procs else (None, []))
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
        "managed_by_webui": managed is not None,
        "socket_path": sock_path,
        "socket_exists": os.path.exists(sock_path),
        "socket_ready": socket_ready,
        "can_manage": os.geteuid() == 0,
        "binaries": artifacts["binaries"],
        "bpf_objects": artifacts["bpf_objects"],
        "cmdline": cmdline,
        "last_spec": last_spec,
        "log_tail": _read_log_tail(),
    }


def _validate_spec(raw: dict) -> tuple[dict | None, str]:
    profile = str(raw.get("profile") or "dev")
    if profile not in ("dev", "production", "installed"):
        return None, "profile must be dev, production, or installed"
    topology = str(raw.get("topology") or "standby")
    if topology not in ("standby", "inline", "host"):
        return None, "topology must be standby, inline, or host"
    xdp_mode = str(raw.get("xdp_mode") or "auto")
    if xdp_mode not in ("auto", "native", "generic"):
        return None, "xdp_mode must be auto, native, or generic"
    v5_mode = str(raw.get("v5_mode") or "macro-only")
    if v5_mode not in ("macro-only", "two-tier", "shadow"):
        return None, "v5_mode must be macro-only, two-tier, or shadow"
    macro_engine = str(raw.get("macro_engine") or "r-plus")
    if macro_engine not in ("r-plus", "hst", "loda"):
        return None, "macro_engine must be r-plus, hst, or loda"
    out_if = str(raw.get("out_if") or "").strip()
    in_if = str(raw.get("in_if") or "").strip()
    if topology in ("host", "inline") and not _IFACE_RE.fullmatch(out_if):
        return None, "Valid interface name required for selected topology"
    if topology == "inline":
        if not _IFACE_RE.fullmatch(in_if) or in_if == out_if:
            return None, "Two distinct interface names required for inline topology"
    else:
        in_if = ""
    if topology == "standby":
        out_if = ""
    else:
        for name in (out_if, in_if) if in_if else (out_if,):
            try:
                exists = socket.if_nametoindex(name) > 0
            except OSError:
                exists = False
            if not exists or name == "lo":
                return None, f"Interface {name} is unavailable for XDP. Refresh the interface list and select an Ethernet interface."
    enforce = bool(raw.get("enforce", False))
    return {
        "profile": profile,
        "topology": topology,
        "out_if": out_if,
        "in_if": in_if,
        "xdp_mode": xdp_mode,
        "v5_mode": v5_mode,
        "macro_engine": macro_engine,
        "enforce": enforce,
    }, ""


def _build_command(sock_path: str, spec: dict, *, allow_fallback: bool, overrides: set[str]) -> list[str]:
    artifacts = _discover_artifacts()
    profile = spec["profile"]
    builds = [key for key in artifacts["binaries"] if key in artifacts["bpf_objects"]]
    if profile not in builds:
        if not allow_fallback or not builds:
            raise RuntimeError("The selected build is incomplete. Build LAPIS or choose an available build.")
        profile = spec["profile"] = builds[0]

    log_jsonl = str(_LOG_DIR / "lapis.jsonl")
    argv = [artifacts["binaries"][profile], artifacts["bpf_objects"][profile]]
    if spec["topology"] == "standby":
        argv.extend(["--standby", log_jsonl])
    elif spec["topology"] == "host":
        argv.extend(["--host", spec["out_if"], log_jsonl])
    else:
        argv.extend([spec["out_if"], spec["in_if"], log_jsonl])

    argv.extend(["--control-socket", sock_path, "--append-log"])
    if spec["xdp_mode"] == "native":
        argv.append("--require-native")
    elif spec["xdp_mode"] == "generic":
        argv.append("--generic")
    if "enforce" in overrides and spec["enforce"]:
        argv.append("--enforce")
    for key, flag in (("v5_mode", "--v5-mode"), ("macro_engine", "--macro-engine")):
        if key in overrides:
            argv.extend([flag, spec[key]])
    return argv


def _stop_managed(sock_path: str, target: dict | None, managed: subprocess.Popen | None) -> bool:
    with _LOCK:
        _reap_managed()
        if managed is not _MANAGED_PROC:
            raise RuntimeError("The managed engine changed before shutdown.")
    if managed is None:
        if _read_status(sock_path) or _scan_lapis_pids(sock_path):
            raise RuntimeError("This engine is externally managed. Use its service or launch command to stop or restart it.")
        return False

    lapis = LapisSocket(sock_path)
    lapis.pin_snapshot_peer()
    try:
        status = _read_status(sock_path, client=lapis, expected_pid=managed.pid)
        running = lapis.ok("GET running") if status else None
    except DaemonChanged as exc:
        raise RuntimeError("The control socket changed before shutdown.") from exc
    if target is not None and not status:
        raise RuntimeError("The engine control socket is unavailable. Check the daemon logs before restarting.")
    if running is not None:
        if not running["ok"]:
            raise RuntimeError(topology_error(running["data"]))
        fields = _parse_kv(running["data"])
        if status.get("pending_confirm") == "1" or fields.get("pending_confirm") == "1" or fields.get("commit_preparing") == "1":
            raise RuntimeError("Resolve the policy commit in Commit before stopping or restarting the engine.")
        flags = _parse_flags_bitmask(fields.get("flags", "0"))
        if target and target["topology"] == "inline" and (flags.get("strict_sockets") or flags.get("host_dnat")):
            raise RuntimeError("Inline requires Host DNAT and Strict Sockets to be disabled. Commit that policy change before restarting.")
        if target and target["topology"] == "host" and not flags.get("host_dnat"):
            if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1":
                raise RuntimeError(topology_error("Host requires IPv4 forwarding disabled or explicit Host DNAT mode"))
    with _LOCK:
        _reap_managed()
        if managed is not _MANAGED_PROC:
            raise RuntimeError("The managed engine changed before shutdown.")
        managed.terminate()
    try:
        exit_code = managed.wait(timeout=_STOP_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("The engine is still shutting down. Check the daemon logs and wait before retrying.") from exc
    if exit_code != 0:
        raise RuntimeError(f"The engine stopped with code {exit_code}. Check the daemon logs and verify XDP and Host egress cleanup before starting again.")
    if _read_status(sock_path):
        raise RuntimeError("The control socket is still responding. Check which process owns it.")
    return True


def _launch(sock_path: str, argv: list[str], spec: dict, spawned: Future[int | None]):
    global _MANAGED_PROC
    with _LOCK:
        _reap_managed()
        managed = _MANAGED_PROC
    existing = _scan_lapis_pids(sock_path)
    if managed is not None or existing or _read_status(sock_path):
        raise RuntimeError("An engine is already active. Use Restart Engine to apply startup settings.")

    _LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o755)
    with _DAEMON_LOG.open("a", encoding="utf-8") as log:
        log.write(f"\n--- WebUI starting lapis_run: {' '.join(argv)} ---\n")
        log.flush()
        proc = subprocess.Popen(
            argv, cwd=str(_REPO_ROOT), stdin=subprocess.DEVNULL, stdout=log,
            stderr=subprocess.STDOUT, start_new_session=True, close_fds=True,
        )

    with _LOCK:
        _MANAGED_PROC = proc
    if not spawned.done():
        spawned.set_result(proc.pid)

    try:
        deadline = time.monotonic() + _STARTUP_TIMEOUT
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                log = _read_log_tail()
                detail = log[-1] if log and not log[-1].startswith("--- WebUI") else ""
                if detail:
                    detail = topology_error(detail.strip())
                raise RuntimeError(f"The engine exited during startup (code {proc.returncode}). "
                                   + (detail or "Check the daemon logs for the startup error."))
            status = _read_status(sock_path, expected_pid=proc.pid)
            if status and proc.poll() is None:
                if not _matches_launch(status, spec):
                    reason = status.get("health_reason", "none")
                    if status.get("health") == "degraded" and reason != "none":
                        raise RuntimeError(topology_error(reason.replace("_", " ")))
                    raise RuntimeError("The daemon reported an unexpected packet path. Check the daemon logs and interface selections.")
                with _LOCK:
                    _LAST_SPEC.update(spec)
                return
            time.sleep(0.2)
        raise RuntimeError("The engine did not answer on its control socket within 30 seconds. Check the daemon logs.")
    except RuntimeError:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=_STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        raise


def _run_action(action: str, sock_path: str, spec: dict | None, raw: dict,
                spawned: Future[int | None], managed: subprocess.Popen | None,
                *, on_complete: Callable[[str], None] | None = None):
    global _ACTION, _ERROR
    error = ""
    phase = "unknown"
    stopped = False
    with _LOCK:
        previous = dict(_LAST_SPEC)
    try:
        overrides = set(raw) if action == "restart" else set(previous)
        argv = None
        if spec is not None:
            argv = _build_command(sock_path, spec, allow_fallback=not managed and not raw.get("profile"), overrides=overrides)
        if action in ("stop", "restart"):
            stopped = _stop_managed(sock_path, spec, managed)
        if argv is not None and spec is not None:
            _launch(sock_path, argv, spec, spawned)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        error = str(exc)
        phase = "failed"
        if stopped and spec is not None and spec["topology"] != "standby":
            standby = {**previous, "topology": "standby", "out_if": "", "in_if": ""}
            try:
                argv = _build_command(sock_path, standby, allow_fallback=False, overrides=set())
                _launch(sock_path, argv, standby, spawned)
                error += " The engine recovered in Standby. Check the settings and retry the attachment."
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as recovery:
                error += f" Standby recovery failed. {recovery}"
    else:
        phase = "stopped" if action == "stop" else "running"
    finally:
        with _LOCK:
            _reap_managed()
            _ERROR = error
            _ACTION = None
        if not spawned.done():
            spawned.set_result(None)
        if on_complete is not None:
            on_complete(phase)


def _submit(action: str, sock_path: str, raw_spec: dict | None = None, instance: str = "",
            *, on_complete: Callable[[str], None] | None = None) -> tuple[dict, int]:
    if os.geteuid() != 0:
        return {"ok": False, "error": "WebUI needs root privileges to manage the engine."}, 403

    with attachment_operation() as available:
        if not available:
            return {"ok": False, "error": "An engine operation is already in progress. Wait for it to finish and refresh the current status."}, 409
        return _schedule(action, sock_path, raw_spec or {}, instance, on_complete=on_complete)


def _matches_managed_instance(sock_path: str, managed: subprocess.Popen | None, instance: str) -> bool:
    if managed is None:
        return False
    lapis = LapisSocket(sock_path)
    lapis.pin_snapshot_peer()
    deadline = time.monotonic() + 1
    try:
        status = lapis.send("STATUS", deadline=deadline)
        if not status.startswith("OK ") or lapis.status_peer_pid != managed.pid:
            return False
        identity = lapis.send("GET identity", deadline=deadline)
    except DaemonChanged:
        return False
    return identity.startswith("OK ") and _parse_kv(identity).get("instance_id") == instance


def _schedule(action: str, sock_path: str, raw: dict, instance: str = "",
              *, on_complete: Callable[[str], None] | None = None) -> tuple[dict, int]:
    global _ACTION, _ERROR
    with _LOCK:
        _reap_managed()
        managed = _MANAGED_PROC
        if instance and action != "start" and not _matches_managed_instance(sock_path, managed, instance):
            return {"ok": False, "code": "state_changed", "error": "The daemon changed before this request."}, 409
        spec = None
        if action != "stop":
            spec, error = _validate_spec({**_LAST_SPEC, **raw})
            if spec is None:
                return {"ok": False, "error": error}, 400
        spawned: Future[int | None] = Future()
        _ACTION = action
        _ERROR = ""
        try:
            threading.Thread(
                target=_run_action, args=(action, sock_path, spec, raw, spawned, managed),
                kwargs={"on_complete": on_complete},
                name=f"lapis-daemon-{action}", daemon=True,
            ).start()
        except RuntimeError as exc:
            _ACTION = None
            _ERROR = f"Could not schedule the engine operation: {exc}"
            return {"ok": False, "code": "engine_schedule_failed", "state": "failed", "pid": None, "error": _ERROR}, 503

    # Include the new PID if spawn finishes promptly. Readiness and restart shutdown
    # never block the HTTP request, and clients can fetch the PID on their next poll.
    pid = None
    if action != "stop":
        try:
            pid = spawned.result(timeout=0.1)
        except FutureTimeout:
            pass
    return {"ok": True, "state": _operation_state(action), "operation": action, "pid": pid}, 202


def start_daemon(sock_path: str, raw_spec: dict | None = None, *, on_complete=None) -> tuple[dict, int]:
    return _submit("start", sock_path, raw_spec, on_complete=on_complete)


def stop_daemon(sock_path: str, instance: str = "", *, on_complete=None) -> tuple[dict, int]:
    return _submit("stop", sock_path, instance=instance, on_complete=on_complete)


def restart_daemon(sock_path: str, raw_spec: dict | None = None, instance: str = "", *, on_complete=None) -> tuple[dict, int]:
    return _submit("restart", sock_path, raw_spec, instance, on_complete=on_complete)

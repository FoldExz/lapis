"""LAPIS daemon Unix socket client, password hashing, and response parsers."""

import argparse
import array
import errno
import fcntl
import getpass
import hashlib
import hmac
import html
import ipaddress
import http.server
import json
import math
import os
import platform
import re
import secrets
import socket
import stat
import struct
import sys
import time
from pathlib import Path
import traceback
import urllib.parse

# Constants

LAPIS_SOCK_DEFAULT = "/run/lapis/lapisd.sock"
BIND_DEFAULT       = "127.0.0.1:8080"
VERSION            = "2.4.0"
MAX_BODY_BYTES     = 65536
COOKIE_NAME        = "lapis_session"
SESSION_SECONDS    = 8 * 3600
CONTROL_LINE_BYTES = 2048
MAX_BULK_BYTES     = 4 * 1024 * 1024
_F_ADD_SEALS       = getattr(fcntl, "F_ADD_SEALS", 1033)
_F_SEAL_SEAL       = getattr(fcntl, "F_SEAL_SEAL", 0x0001)
_F_SEAL_SHRINK     = getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
_F_SEAL_GROW       = getattr(fcntl, "F_SEAL_GROW", 0x0004)
_F_SEAL_WRITE      = getattr(fcntl, "F_SEAL_WRITE", 0x0008)

CLASSES = ("arp", "icmp", "tcp", "udp", "dns")

def password_hash(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt),
                          n=32768, r=8, p=3, maxmem=64 * 1024 * 1024).hex()


def initialize_admin(path):
    username = input("Administrator username [admin]: ").strip() or "admin"
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
        raise ValueError("Use 1–64 letters, numbers, dots, underscores or hyphens for the username")
    password = getpass.getpass("New password (at least 12 characters): ")
    if len(password) < 12 or len(password.encode("utf-8")) > 1024:
        raise ValueError("Password must contain at least 12 characters and at most 1024 bytes")
    if password != getpass.getpass("Confirm password: "):
        raise ValueError("Passwords do not match")
    salt = secrets.token_hex(16)
    record = {"username": username, "salt": salt, "hash": password_hash(password, salt), "role": "admin"}
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(record, stream)
    print(f"Administrator {username} created. Credentials saved to {path}")


# Lightweight host and process telemetry from Linux procfs.

def _proc_kib(raw: str, key: str) -> int | None:
    for line in raw.splitlines():
        name, _, value = line.partition(":")
        if name == key:
            fields = value.split()
            if len(fields) == 2 and fields[1] == "kB" and fields[0].isascii() and fields[0].isdigit():
                return int(fields[0])
            break
    return None


def _read_proc_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _parse_cpu_ticks(line: str) -> tuple[int, int] | None:
    fields = line.split()
    if len(fields) < 5 or fields[0] != "cpu":
        return None
    try:
        # guest and guest_nice are already included in user and nice.
        ticks = [int(value) for value in fields[1:9]]
    except ValueError:
        return None
    if min(ticks) < 0:
        return None
    idle = sum(ticks[3:5])
    return sum(ticks), idle


def _read_cpu_ticks(proc: Path) -> tuple[int, int] | None:
    try:
        with (proc / "stat").open(encoding="ascii") as fh:
            return _parse_cpu_ticks(fh.readline())
    except (OSError, UnicodeError):
        return None


def _parse_memory(raw: str) -> dict | None:
    total = _proc_kib(raw, "MemTotal")
    available = _proc_kib(raw, "MemAvailable")
    if not total or available is None or available > total:
        return None
    used = total - available
    return {"total_bytes": total * 1024, "used_bytes": used * 1024, "used_percent": used / total * 100}


def _parse_proc_stat(raw: str) -> tuple[str, int] | None:
    _, start, details = raw.partition("(")
    comm, end, tail = details.rpartition(")")
    if not start or not end:
        return None
    # The comm field can contain whitespace and parentheses. Field 22 is
    # starttime in clock ticks; the first field in tail is field 3 (state).
    fields = tail.split()
    try:
        ticks = int(fields[19])
    except (IndexError, ValueError):
        return None
    if ticks < 0 or fields[0] in {"Z", "X"}:
        return None
    return comm, ticks


def _read_daemon_resources(pid: int | None, proc: Path = Path("/proc")) -> dict | None:
    if not pid:
        return None
    process = proc / str(pid)
    stat_data = _parse_proc_stat(_read_proc_text(process / "stat"))
    if not stat_data or stat_data[0] != "lapis_run":
        return None
    rss = _proc_kib(_read_proc_text(process / "status"), "VmRSS")
    try:
        uptime = float(_read_proc_text(proc / "uptime").split()[0])
        age = uptime - stat_data[1] / os.sysconf("SC_CLK_TCK")
        uptime_s = int(age) if math.isfinite(age) and age >= 0 else None
    except (IndexError, OSError, ValueError, ZeroDivisionError):
        uptime_s = None
    return {"rss_bytes": rss * 1024 if rss is not None else None, "uptime_s": uptime_s}


def _read_self_rss_mb() -> float:
    rss = _proc_kib(_read_proc_text(Path("/proc/self/status")), "VmRSS")
    return round((rss or 0) / 1024, 1)


def _read_loadavg_1m() -> float:
    try:
        return round(os.getloadavg()[0], 2)
    except OSError:
        return 0.0


def _operating_system() -> str:
    try:
        return platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
    except OSError:
        return "Linux"


class DaemonChanged(RuntimeError):
    """A multi-command read crossed a daemon restart."""


# LAPIS Unix-domain socket client

class LapisSocket:
    """EOF-framed client for the LAPIS control socket."""

    def __init__(self, path: str, actor: str = ""):
        self.path = path
        self.status_peer_pid: int | None = None
        self.snapshot_peer: int | None = None
        self.check_snapshot_peer = False
        self.operation: tuple[str, str] | None = None
        self.delivery_uncertain = False
        clean_actor = re.sub(r"[^A-Za-z0-9_.@-]", "", actor or "")[:63]
        self.actor = clean_actor

    def pin_snapshot_peer(self):
        # LapisSocket is request-local and each command opens a fresh connection.
        self.snapshot_peer = None
        self.check_snapshot_peer = True

    def send(self, cmd: str, *, include_actor: bool = False, deadline: float | None = None, bulk_payload: bytes | None = None) -> str:
        clean = cmd.strip()
        if clean == "STATUS":
            self.status_peer_pid = None
        if not clean:
            return "ERR empty command"
        if include_actor and self.operation:
            instance, operation = self.operation
            clean = f"WITH {instance} {operation} {clean}"
        if include_actor and self.actor and not clean.startswith("@actor="):
            clean = f"@actor={self.actor} {clean}"
        if any(ch in clean for ch in "\r\n\0"):
            return "ERR command contains newline; rejected"
        if len(clean.encode("utf-8")) >= CONTROL_LINE_BYTES:
            return "ERR command exceeds LAPIS_CTL_MAX_LINE"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sending = False
        try:
            def limit_wait():
                remaining = 5.0 if deadline is None else deadline - time.monotonic()
                if remaining <= 0:
                    raise socket.timeout
                sock.settimeout(min(5.0, remaining))

            limit_wait()
            sock.connect(self.path)
            if self.check_snapshot_peer or clean == "STATUS":
                peer = None
                if hasattr(socket, "SO_PEERCRED"):
                    try:
                        credentials = struct.Struct("3i")
                        pid, _, _ = credentials.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                                      credentials.size))
                        peer = pid if pid > 0 else None
                    except (OSError, struct.error):
                        pass
                if clean == "STATUS":
                    self.status_peer_pid = peer
                if self.check_snapshot_peer:
                    if peer is None or self.snapshot_peer not in (None, peer):
                        raise DaemonChanged
                    self.snapshot_peer = peer
            limit_wait()
            sending = True
            if bulk_payload is not None:
                if not bulk_payload or len(bulk_payload) > MAX_BULK_BYTES:
                    return f"ERR bulk payload size out of bounds (max {MAX_BULK_BYTES} bytes)"
                mfd = os.memfd_create("lapis_bulk", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                try:
                    view = memoryview(bulk_payload)
                    written = 0
                    while written < len(bulk_payload):
                        n = os.write(mfd, view[written:])
                        if n <= 0:
                            raise OSError("short write to memfd")
                        written += n
                    os.lseek(mfd, 0, os.SEEK_SET)
                    fcntl.fcntl(
                        mfd,
                        _F_ADD_SEALS,
                        _F_SEAL_SEAL | _F_SEAL_SHRINK | _F_SEAL_GROW | _F_SEAL_WRITE,
                    )
                    sock.sendmsg(
                        [(clean + "\n").encode("utf-8")],
                        [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [mfd]))],
                    )
                finally:
                    os.close(mfd)
            else:
                sock.sendall((clean + "\n").encode("utf-8"))
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            buf = b""
            while len(buf) < 65536:
                limit_wait()
                chunk = sock.recv(16384)
                if not chunk:
                    break
                buf += chunk
            if self.operation and include_actor and not buf.endswith(b"\n"):
                self.delivery_uncertain = sending
                return "ERR daemon closed the connection before returning a complete outcome"
            return buf.decode("utf-8", errors="replace").rstrip("\n")
        except FileNotFoundError:
            return f"ERR socket not found: {self.path}. Start lapis_run and verify --control-socket matches WebUI --socket"
        except ConnectionRefusedError:
            return "ERR connection refused (daemon stopped?)"
        except PermissionError:
            return f"ERR permission denied: {self.path} (run webui as root)"
        except socket.timeout:
            self.delivery_uncertain = bool(self.operation and include_actor and sending)
            return "ERR daemon response timed out"
        except OSError as exc:
            self.delivery_uncertain = bool(self.operation and include_actor and sending)
            return f"ERR socket: {exc}"
        finally:
            sock.close()

    def ok(self, cmd: str, *, include_actor: bool = False) -> dict:
        raw = self.send(cmd, include_actor=include_actor)
        ok = raw.startswith("OK")
        data = raw[2:] if ok else (raw[3:] if raw.startswith("ERR") else raw)
        return {"ok": ok, "raw": raw, "data": data.strip()}

    def send_with_memfd(self, cmd: str, payload: bytes, *, include_actor: bool = False,
                        deadline: float | None = None) -> dict:
        raw = self.send(cmd, include_actor=include_actor, deadline=deadline, bulk_payload=payload)
        ok = raw.startswith("OK")
        data = raw[2:] if ok else (raw[3:] if raw.startswith("ERR") else raw)
        return {"ok": ok, "raw": raw, "data": data.strip()}


# Daemon response parsers

def _parse_kv(text: str) -> dict:
    out = {}
    for token in text.split():
        if "=" in token:
            k, _, v = token.partition("=")
            out[k] = v
    return out


def _parse_config_response(raw: str) -> dict:
    cfg = {}
    classes = []
    blocks = []
    tcp_cps_rules = []
    for line in raw.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("OK "):
            line = line[3:]
        elif line == "OK":
            continue
        kv = _parse_kv(line)
        if "class" in kv:
            (blocks if kv.get("kind") == "permanent" else classes).append(kv)
            continue
        for k, v in kv.items():
            if k == "tcp_cps":
                parts = v.split(",")
                if len(parts) == 4:
                    try:
                        tcp_cps_rules.append({
                            "dst": parts[0],
                            "port": int(parts[1]),
                            "rate": int(parts[2]),
                            "burst": int(parts[3]),
                        })
                    except ValueError:
                        pass
                continue
            cfg[k.replace("-", "_")] = v
    cfg["classes"] = classes
    cfg["blocks"] = blocks
    cfg["tcp_cps_rules"] = tcp_cps_rules
    return cfg


def _parse_interfaces(raw: str) -> list:
    if raw.startswith("OK "):
        raw = raw[3:]
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, ValueError):
        return []


def _local_interfaces():
    """Read local link names when the daemon inventory is unavailable."""
    try:
        paths = sorted(Path("/sys/class/net").iterdir())
    except OSError:
        return []
    interfaces = []
    for path in paths:
        interface = {"name": path.name}
        for key, filename in (("state", "operstate"), ("mtu", "mtu"), ("mac", "address")):
            try:
                interface[key] = (path / filename).read_text().strip()
            except OSError:
                continue
        interfaces.append(interface)
    return interfaces


def _parse_blocked(raw: str) -> list:
    entries = []
    if raw.startswith("OK"):
        raw = raw[2:].strip()
    for line in raw.splitlines():
        line = line.strip()
        if not line or line in ("(none)", "(truncated)"):
            continue
        kv = _parse_kv(line)
        if kv:
            entries.append(kv)
    return entries


def _parse_mode(raw: str) -> list:
    entries = []
    mode_map = {"NORMAL": 0, "SUSPECT": 1, "ATTACK": 2}
    for line in raw.splitlines():
        line = line.strip()
        if not line or (line.startswith("OK") and "class=" not in line):
            continue
        if line.startswith("OK "):
            line = line[3:].strip()
        kv = _parse_kv(line)
        if "class" in kv:
            kv["mode_num"] = mode_map.get(kv.get("mode", "").upper())
            entries.append(kv)
    return entries


def _parse_revisions(raw: str) -> list:
    if not raw.startswith("OK") or "revisions=" not in raw:
        return []
    kv = _parse_kv(raw[3:])
    items = []
    for entry in kv.get("revisions", "").split(","):
        if not entry:
            continue
        parts = entry.split(":", 2)
        if len(parts) != 3 or not parts[0].isdigit():
            continue
        try:
            mtime = int(parts[1])
        except ValueError:
            continue
        items.append({"revision": parts[0], "mtime": mtime, "mode": parts[2] or "observe"})
    return items


def _parse_revisions_json(raw: str) -> dict:
    if not raw or not raw.startswith("OK "):
        return {"supported": False, "revisions": []}
    payload = raw[3:].strip()
    if not payload.startswith("{"):
        return {"supported": False, "revisions": []}
    try:
        data = json.loads(payload)
    except ValueError:
        return {"supported": False, "revisions": []}
    if not isinstance(data, dict) or not isinstance(data.get("revisions"), list):
        return {"supported": False, "revisions": []}
    items = []
    for item in data["revisions"]:
        if not isinstance(item, dict) or "rev" not in item:
            continue
        rev_s = str(item["rev"])
        if not rev_s.isdigit():
            continue
        parent_raw = item.get("parent_rev", 0)
        parent_s = str(parent_raw) if isinstance(parent_raw, int) and parent_raw > 0 else (
            str(parent_raw) if isinstance(parent_raw, str) and parent_raw.isdigit() and int(parent_raw) > 0 else ""
        )
        items.append({
            "revision": rev_s,
            "rev": rev_s,
            "parent_rev": parent_s,
            "tree_id": str(item.get("tree_id") or rev_s),
            "mtime": int(item.get("mtime") or 0),
            "mode": str(item.get("mode") or "observe"),
            "label": str(item.get("label") or ""),
            "deletable": item.get("deletable") is True,
        })
    return {
        "supported": True,
        "current_revision": str(data.get("current_revision", "")),
        "current_tree_id": str(data.get("current_tree_id", "")),
        "candidate_base_revision": str(data.get("candidate_base_revision", "")),
        "candidate_base_tree_id": str(data.get("candidate_base_tree_id", "")),
        "retention_limit": data.get("retention_limit"),
        "revisions": items,
    }


def _parse_storage_response(raw: str) -> dict:
    unavailable = {"ok": False, "state": "unknown", "error": "Storage status unavailable"}
    if not raw.startswith("OK "):
        return unavailable
    try:
        payload = json.loads(raw[3:])
    except (ValueError, RecursionError):
        return unavailable
    states = {"ok", "warning", "error", "unknown"}
    if (not isinstance(payload, dict) or not isinstance(payload.get("state"), str)
            or payload["state"] not in states):
        return unavailable
    result = {"ok": True, "state": payload["state"]}
    metrics = ("write_errors", "reopen_errors", "dropped_records", "rotations", "bytes",
               "available_bytes", "total_bytes", "available_inodes", "total_inodes",
               "queued_records", "queue_capacity", "worker_lag_ms", "sample_age_ms")
    for name in ("event", "audit", "config"):
        record = payload.get(name)
        if (not isinstance(record, dict) or not isinstance(record.get("state"), str)
                or record["state"] not in states):
            return unavailable
        result[name] = {"state": record["state"]}
        for metric in metrics:
            if metric not in record:
                continue
            value = record[metric]
            if type(value) is not int or not 0 <= value < 2**64:
                return unavailable
            result[name][metric] = str(value)
        for free, total in (("available_bytes", "total_bytes"), ("available_inodes", "total_inodes")):
            if free in record and total in record and record[free] > record[total]:
                return unavailable
        if name == "config" and ("persistence_errno" in record or "persistence_error" in record):
            code = record.get("persistence_errno")
            error_names = {0: "none", errno.EDQUOT: "quota_exceeded", errno.ENOSPC: "no_space",
                           errno.EROFS: "read_only", errno.EACCES: "permission_denied",
                           errno.EPERM: "permission_denied", errno.EIO: "io_error"}
            if (type(code) is not int or not 0 <= code <= 4095
                    or record.get("persistence_error") != error_names.get(code, "write_failed")):
                return unavailable
            result[name].update(persistence_errno=code, persistence_error=record["persistence_error"])
            if code:
                result[name]["state"] = "error"
        if ("queued_records" in record and "queue_capacity" in record
                and record["queued_records"] > record["queue_capacity"]):
            return unavailable
    priority = {"ok": 0, "unknown": 1, "warning": 2, "error": 3}
    result["state"] = max((result["state"], *(result[name]["state"] for name in ("event", "audit", "config"))),
                          key=priority.get)
    return result


def _parse_services(raw: str) -> list:
    entries = []
    if raw.startswith("OK"):
        raw = raw[2:].strip()
    cur = {}
    for token in raw.split():
        if "=" not in token:
            continue
        k, _, v = token.partition("=")
        if k == "ip" and cur:
            entries.append(cur)
            cur = {}
        cur[k] = v
    if cur:
        entries.append(cur)
    return entries


def _parse_flags_bitmask(val, *, blind_egress=None) -> dict:
    """Decode LAPIS cfg->flags bitmask per include/lapis.h (plus top-level blind_egress)."""
    try:
        flags = int(str(val), 0)
    except (TypeError, ValueError):
        return {}
    parsed = {
        "enforce":          bool(flags & (1 << 0)),
        "challenge":        bool(flags & (1 << 3)),
        "udp_default_drop": bool(flags & (1 << 4)),
        "unsupported_drop": bool(flags & (1 << 5)),
        "passive":          bool(flags & (1 << 6)),
        "strict_sockets":   bool(flags & (1 << 7)),
        "host_dnat":        bool(flags & (1 << 8)),
        "ipv6_guard_l4":    bool(flags & (1 << 9)),
        "ipv6_multicast":   bool(flags & (1 << 10)),
    }
    if blind_egress is not None:
        if isinstance(blind_egress, bool):
            parsed["blind_egress"] = blind_egress
        elif isinstance(blind_egress, int):
            parsed["blind_egress"] = blind_egress != 0
        else:
            parsed["blind_egress"] = str(blind_egress).strip().lower() in ("1", "true", "yes")
    return parsed


def topology_error(detail: str) -> str:
    """Keep the daemon diagnostic and add a recovery action for topology operations."""
    text = detail.removeprefix("ERR ").strip()
    reason = text.lower()
    if "timed out" in reason:
        action = "Refresh the current packet path before retrying. Check the daemon logs if status stays unavailable."
    elif "root privileges" in reason or "permission denied" in reason:
        action = "Use a root WebUI session or run lapisctl from the LAPIS host as root."
    elif "pending commit" in reason or "commit preparation" in reason or "persistence pending" in reason:
        action = "Resolve or wait for the policy operation in Commit, then retry."
    elif "detach incomplete" in reason:
        action = "Retry Detach and verify Standby before applying a topology."
    elif "xdp detached" in reason:
        action = "Check the daemon logs and restart in Standby before attaching again."
    elif "not attached" == reason or "already attached to" in reason:
        action = "Refresh XDP Attachment to verify the current packet path."
    elif "already attached on" in reason:
        action = "Inspect the interface and choose one free of other XDP programs."
    elif "forwarding disabled" in reason:
        action = "Use Inline on a forwarding node, or review the Host forwarding and DNAT configuration."
    elif "startup policy requires" in reason:
        action = "Match the daemon's XDP policy or restart with the required attachment mode."
    elif "unsupported" in reason or "not supported" in reason:
        action = "Check interface support and try Auto or Generic XDP where the startup policy permits it."
    elif "topology" in reason or "cgroup scope" in reason:
        action = "Apply the target topology from Network → Daemon."
    elif "host link or address scope unavailable" in reason:
        action = "Bring up the Host interface and verify its address configuration before retrying."
    elif "interface" in reason:
        action = "Refresh the inventory and verify the selected Ethernet interfaces."
    else:
        action = "Check the current packet path and the daemon logs before retrying."
    return f"{text.rstrip('.')}. {action}" if text else action


def _build_status_dict(lapis: LapisSocket, sock_path: str) -> dict:
    st = lapis.ok("STATUS")
    if not st["ok"]:
        return {
            "ok": True,
            "available": False,
            "health": "unknown",
            "running": None,
            "attached": None,
            "active_topology": None,
            "out_if": "",
            "in_if": "",
            "running_mode": "",
            "revision": "",
            "window_ms": "",
            "flags": "",
            "flags_parsed": {},
            "pending_confirm": False,
            "confirm_remaining_s": 0.0,
            "persist_id": None,
            "candidate_locked": False,
            "running_gen": "",
            "candidate_generation": "",
            "daemon_error": st["raw"],
            "socket_path": sock_path,
        }
    run = lapis.ok("GET running")
    kv_st = _parse_kv(st["data"])
    kv_run = _parse_kv(run["data"]) if run["ok"] else {}
    out_if = kv_st.get("out_if") or kv_st.get("out", "")
    in_if = kv_st.get("in_if") or kv_st.get("in", "")
    if out_if == "none":
        out_if = ""
    if in_if == "none":
        in_if = ""
    topology = kv_st.get("topology", "inline")
    if topology == "host":
        in_if = ""
    attached = kv_st.get("attached") == "yes"
    active_topology = topology if attached or kv_st.get("health") == "degraded" else "standby"
    if kv_st.get("running") != "yes":
        active_topology = None
    pend_raw = kv_run.get("pending_confirm", kv_st.get("pending_confirm", "0"))
    pending = str(pend_raw).lower() in ("1", "true", "yes")
    try:
        rem_s = float(kv_run.get("confirm_remaining_s", 0.0))
    except (TypeError, ValueError):
        rem_s = 0.0
    flags_val = kv_run.get("flags", "")
    blind_raw = kv_run.get("blind_egress", kv_st.get("blind_egress", "0"))
    persist_raw = kv_run.get("persist_id", kv_st.get("persist_id", ""))
    persist_id = None if not persist_raw or persist_raw in ("none", "(none)", "-") else str(persist_raw)
    locked_raw = kv_run.get("candidate_locked", kv_st.get("candidate_locked", "0"))
    candidate_locked = str(locked_raw).lower() in ("1", "true", "yes")
    running_gen = str(kv_run.get("running_gen", kv_st.get("running_gen", "")))
    candidate_generation = str(kv_run.get("candidate_generation", kv_st.get("candidate_generation", "")))
    return {
        **kv_st,
        **kv_run,
        "ok": True,
        "available": True,
        "running": kv_st.get("running", "no") == "yes",
        "attached": attached,
        "topology": topology,
        "active_topology": active_topology,
        "out_if": out_if,
        "in_if": in_if,
        "running_mode": kv_run.get("mode", ""),
        "revision": kv_run.get("running_revision", ""),
        "running_tree_id": kv_run.get("running_tree_id", kv_run.get("running_revision", "")),
        "parent_revision": kv_run.get("running_parent_revision", ""),
        "candidate_base_revision": kv_run.get("candidate_base_revision", ""),
        "running_gen": running_gen,
        "candidate_generation": candidate_generation,
        "persist_id": persist_id,
        "candidate_locked": candidate_locked,
        "flags": flags_val,
        "flags_parsed": _parse_flags_bitmask(flags_val, blind_egress=blind_raw) if flags_val != "" else {},
        "pending_confirm": pending,
        "commit_preparing": kv_run.get("commit_preparing", "0") == "1",
        "confirm_remaining_s": rem_s,
        "socket_path": sock_path,
    }



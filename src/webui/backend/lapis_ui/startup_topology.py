# SPDX-License-Identifier: BSD-2-Clause
"""Save startup topology through a local, socket-activated systemd service."""

import fcntl
import json
import os
import pwd
from pathlib import Path
import re
import shlex
import socket
import struct
import subprocess
import sys
import tempfile

SOCKET_PATH = "/run/lapis-topology.sock"
ENV_PATH = Path("/etc/lapis/lapisd-topology.env")
BASE_PATH = Path("/etc/lapis/lapisd.env")
SYSTEMCTL = "/usr/bin/systemctl"
UNIT = "lapisd.service"
MAX_MESSAGE = 1024
IFACE = re.compile(r"[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,14}")
MODE_FLAGS = {"auto": "", "native": "--require-native", "generic": "--generic"}


def _peer_uid(sock):
    creds = struct.Struct("=iII")
    _, uid, _ = creds.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, creds.size))
    return uid


def request(command, *, timeout=3):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(SOCKET_PATH)
        if _peer_uid(client) != 0:
            raise PermissionError("Startup topology socket must be owned by the root service.")
        client.sendall(command.encode("ascii") + b"\n")
        with client.makefile("rb") as stream:
            line = _read_line(stream)
    if line.startswith("OK "):
        return {"status": 200, **dict(token.split("=", 1) for token in line[3:].split())}
    if line.startswith("ERR "):
        _, status, message = line.split(" ", 2)
        return {"status": int(status), "error": message}
    raise ValueError("Invalid response from the startup topology service.")


def _read_line(stream):
    raw = stream.readline(MAX_MESSAGE + 1)
    if len(raw) > MAX_MESSAGE or not raw.endswith(b"\n"):
        raise ValueError("Invalid startup topology message.")
    return raw.decode("ascii").rstrip("\n")


def validate_spec(spec):
    if not isinstance(spec, dict) or set(spec) != {"topology", "out_if", "in_if", "xdp_mode"}:
        raise ValueError("Expected a topology, interface selection and XDP mode.")
    topology, out, inside, mode = (spec[key] for key in ("topology", "out_if", "in_if", "xdp_mode"))
    if topology not in ("standby", "host", "inline") or mode not in tuple(MODE_FLAGS):
        raise ValueError("Select Standby, Host or Inline and a valid XDP mode.")
    if topology == "standby":
        if out != "" or inside != "":
            raise ValueError("Standby takes no interface arguments.")
        return
    if not isinstance(out, str) or not IFACE.fullmatch(out):
        raise ValueError("Select a valid Outside or Host interface.")
    if topology == "host":
        if inside != "":
            raise ValueError("Host topology uses one interface.")
    elif not isinstance(inside, str) or not IFACE.fullmatch(inside) or out == inside:
        raise ValueError("Select two different interfaces for Inline.")


def _render(spec):
    validate_spec(spec)
    out, inside = spec["out_if"], spec["in_if"]
    inline = spec["topology"] == "inline"
    args = {"standby": "--standby", "host": f"--host {out}", "inline": f"{out} {inside}"}[spec["topology"]]
    lines = [
        "# Managed by the LAPIS WebUI. Remove this file to use lapisd.env.",
        "# " + json.dumps(spec, sort_keys=True),
        f'LAPIS_TOPOLOGY_ARGS="{args}"',
        f'LAPIS_XDP_MODE_ARGS="{MODE_FLAGS[spec["xdp_mode"]]}"',
    ]
    if inline:
        lines.append('LAPIS_TCP_OBSERVER_ARGS=""')
    return "\n".join(lines) + "\n"


def _load(path):
    try:
        with path.open(encoding="ascii") as stream:
            text = stream.read(MAX_MESSAGE + 1)
    except FileNotFoundError:
        return None
    lines = text.splitlines()
    try:
        spec = json.loads(lines[1][2:])
        if text == _render(spec):
            return spec
    except (IndexError, ValueError):
        pass
    raise OSError("Unexpected content in startup topology file.")


def _store(path, spec):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="ascii", dir=path.parent,
                                         prefix=".lapisd-topology-", delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(_render(spec))
            stream.flush()
            os.fsync(stream.fileno())
        tmp.replace(path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _interfaces():
    return os.listdir("/sys/class/net")


def _read_base(path):
    """Display conventional legacy settings without treating the file as executable code."""
    try:
        with path.open(encoding="utf-8") as stream:
            text = stream.read(65537)
    except FileNotFoundError:
        text = ""
    if len(text) > 65536:
        return None
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() in ("LAPIS_TOPOLOGY_ARGS", "LAPIS_XDP_MODE_ARGS"):
            try:
                tokens = shlex.split(value, comments=False)
            except ValueError:
                return None
            values[key.strip()] = " ".join(tokens).split()
    args = values.get("LAPIS_TOPOLOGY_ARGS", ["--standby"])
    if args == ["--standby"]:
        topology, out, inside = "standby", "", ""
    elif len(args) == 2 and args[0] == "--host":
        topology, out, inside = "host", args[1], ""
    elif len(args) == 2:
        topology, out, inside = "inline", args[0], args[1]
    else:
        return None
    flags = values.get("LAPIS_XDP_MODE_ARGS", [])
    mode = {(): "auto", ("--require-native",): "native", ("--generic",): "generic",
            ("--force-generic",): "generic"}.get(tuple(flags))
    spec = {"topology": topology, "out_if": out, "in_if": inside, "xdp_mode": mode}
    try:
        validate_spec(spec)
    except ValueError:
        return None
    return spec


def _restart():
    proc = subprocess.run([SYSTEMCTL, "restart", UNIT], capture_output=True, timeout=30)
    if proc.returncode:
        raise OSError("systemd restart failed")


def _result(spec, source, restarted=False):
    if spec is None:
        spec = {"topology": "standby", "out_if": "", "in_if": "", "xdp_mode": "auto"}
        source = "unknown"
    return "OK " + " ".join(
        f"{key}={value or '-'}" for key, value in
        {**spec, "source": source, "restarting": "yes" if restarted else "no"}.items()
    )


def _handle(command, path=ENV_PATH, base_path=BASE_PATH, interfaces=_interfaces, restart_service=_restart):
    parts = command.split()
    if parts == ["GET"]:
        saved = _load(path)
        return _result(saved or _read_base(base_path), "managed" if saved else "host")
    if len(parts) != 6 or parts[0] != "SET" or parts[5] not in ("save", "restart"):
        raise ValueError("Expected GET or SET topology outside inside xdp_mode save|restart.")
    _, topology, out, inside, mode, action = parts
    spec = {"topology": topology, "out_if": "" if out == "-" else out,
            "in_if": "" if inside == "-" else inside, "xdp_mode": mode}
    validate_spec(spec)
    available = set(interfaces()) - {"lo"}
    if any(name and name not in available for name in (spec["out_if"], spec["in_if"])):
        raise ValueError("Selected interfaces must exist on the daemon host.")
    with path.with_suffix(".lock").open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "ERR 409 Another topology change is in progress. Check the active path and retry."
        saved = _load(path)
        if spec == (saved if saved is not None else _read_base(base_path)):
            return _result(spec, "managed" if saved is not None else "host")
        _store(path, spec)
        if action == "restart":
            try:
                restart_service()
            except (OSError, subprocess.TimeoutExpired) as exc:
                print(f"Startup topology: {exc}", file=sys.stderr)
                return "ERR 503 Topology saved. Could not complete the engine restart. Check daemon status and logs."
    return _result(spec, "managed", action == "restart")


def main():
    try:
        with socket.fromfd(sys.stdin.fileno(), socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            uid = _peer_uid(connection)
        if uid != 0 and uid != pwd.getpwnam("lapis-webui").pw_uid:
            reply = "ERR 403 Unauthorized startup topology peer."
        else:
            reply = _handle(_read_line(sys.stdin.buffer))
    except ValueError as exc:
        reply = f"ERR 400 {exc}"
    except (OSError, KeyError) as exc:
        print(f"Startup topology: {exc}", file=sys.stderr)
        reply = "ERR 503 Could not read or save startup topology on the host."
    print(reply, flush=True)


if __name__ == "__main__":
    main()

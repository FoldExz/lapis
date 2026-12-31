#!/usr/bin/env python3
"""Run LAPIS daemon in standby and WebUI bound to a configurable address."""

import argparse
import getpass
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SOCKET = "/run/lapis/lapisd.sock"
DEFAULT_CONFIG = "/run/lapis/lapisd.conf"
DEFAULT_AUDIT = "/run/lapis/lapisd.audit"
DEFAULT_LOG = "/run/lapis/lapis-standby.jsonl"
OBJ = ROOT / "build/lapis.bpf.o"
RUN_BIN = ROOT / "build/lapis_run"
WEBUI = ROOT / "src/webui/backend/lapis_webui.py"
DEFAULT_AUTH_FILE = Path.home() / ".config/lapis/admin.json"
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def _validate_safe_runtime_path(path_str: str, label: str) -> str:
    path = Path(path_str)
    if path.is_symlink():
        raise SystemExit(f"Error: {label} must not be a symlink: {path}")
    resolved = path.resolve(strict=False)
    for forbidden in (Path("/tmp"), Path("/var/tmp")):
        if resolved == forbidden or forbidden in resolved.parents:
            raise SystemExit(f"Error: {label} must not be inside {forbidden}: {resolved}")
    return str(resolved)


def _terminate_process(
    proc: subprocess.Popen | None, name: str, timeout: float = 5.0, use_sudo: bool = False
) -> None:
    if proc is None or proc.poll() is not None:
        return
    if use_sudo:
        # Terminate child daemon (e.g., lapis_run) spawned by sudo before signaling sudo itself.
        subprocess.run(["sudo", "-n", "pkill", "-TERM", "-P", str(proc.pid)], stderr=subprocess.DEVNULL, check=False)
    try:
        proc.terminate()
    except PermissionError:
        if use_sudo:
            subprocess.run(["sudo", "-n", "kill", "-TERM", str(proc.pid)], stderr=subprocess.DEVNULL, check=False)
        else:
            return
    except OSError:
        return
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"Warning: {name} did not exit after SIGTERM; sending SIGKILL...", file=sys.stderr)
        if use_sudo:
            subprocess.run(["sudo", "-n", "pkill", "-KILL", "-P", str(proc.pid)], stderr=subprocess.DEVNULL, check=False)
        try:
            proc.kill()
        except PermissionError:
            if use_sudo:
                subprocess.run(["sudo", "-n", "kill", "-KILL", str(proc.pid)], stderr=subprocess.DEVNULL, check=False)
        except OSError:
            return
        try:
            proc.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired):
            pass


def cleanup() -> None:
    # Stop only stale WebUI processes launched from this checkout.
    subprocess.run(
        ["pkill", "-TERM", "-f", str(WEBUI)],
        stderr=subprocess.DEVNULL,
        check=False,
    )


def main() -> int:
    default_user = os.environ.get("LAPIS_CONTROL_USER") or getpass.getuser()
    parser = argparse.ArgumentParser(description="Start LAPIS WebUI and standby daemon")
    parser.add_argument(
        "--bind",
        default=os.environ.get("LAPIS_WEBUI_BIND", "127.0.0.1:8080"),
        help="Address to bind (default: %(default)s)",
    )
    parser.add_argument(
        "--control-user",
        default=default_user,
        help="Non-root user granted control socket access (default: %(default)s)",
    )
    parser.add_argument("--socket", default=DEFAULT_SOCKET, help="Control socket path (default: %(default)s)")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="Config path (default: %(default)s)")
    parser.add_argument("--audit", default=DEFAULT_AUDIT, help="Audit log path (default: %(default)s)")
    parser.add_argument("--log", default=DEFAULT_LOG, help="Telemetry JSONL path (default: %(default)s)")
    parser.add_argument(
        "--auth-file",
        default=str(DEFAULT_AUTH_FILE),
        help="WebUI auth JSON file (default: %(default)s)",
    )
    parser.add_argument("--no-daemon", action="store_true", help="Do not start lapis_run backend daemon")
    args = parser.parse_args()

    if not USERNAME_RE.match(args.control_user) or args.control_user == "root":
        parser.error("--control-user must be a valid non-root username")

    socket_path = _validate_safe_runtime_path(args.socket, "--socket")
    config_path = _validate_safe_runtime_path(args.config, "--config")
    audit_path = _validate_safe_runtime_path(args.audit, "--audit")
    log_path = _validate_safe_runtime_path(args.log, "--log")
    auth_path = _validate_safe_runtime_path(args.auth_file, "--auth-file")

    cleanup()

    daemon_proc: subprocess.Popen | None = None
    webui_proc: subprocess.Popen | None = None
    shutting_down = False

    def shutdown_children() -> None:
        nonlocal shutting_down
        if shutting_down:
            return
        shutting_down = True
        _terminate_process(webui_proc, "WebUI")
        _terminate_process(daemon_proc, "lapis_run daemon", use_sudo=True)

    def sig_handler(_sig, _frame) -> None:
        print("\nShutting down LAPIS WebUI and daemon...")
        shutdown_children()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    try:
        if not args.no_daemon:
            for req in (RUN_BIN, OBJ):
                if not req.is_file():
                    raise SystemExit(f"Error: missing required build artifact: {req} (run `make all` first)")
            runtime_dir = str(Path(socket_path).parent)
            subprocess.run(["sudo", "/usr/bin/install", "-d", "-m", "0755", runtime_dir], check=False)
            cmd_daemon = [
                "sudo",
                str(RUN_BIN),
                str(OBJ),
                "--standby",
                log_path,
                "--append-log",
                "--control-socket",
                socket_path,
                "--control-user",
                args.control_user,
                "--config",
                config_path,
                "--audit",
                audit_path,
            ]
            print(f"Starting LAPIS daemon in standby: {' '.join(cmd_daemon)}")
            daemon_proc = subprocess.Popen(
                cmd_daemon,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            # Wait for control socket to appear
            for _ in range(20):
                if daemon_proc.poll() is not None:
                    raise SystemExit(f"Error: lapis_run exited early with code {daemon_proc.returncode}")
                if Path(socket_path).is_socket():
                    break
                time.sleep(0.2)

            if not Path(socket_path).is_socket():
                print("Warning: control socket did not appear within 4 seconds; WebUI will operate offline.")

        # Start WebUI
        cmd_webui = [
            sys.executable,
            str(WEBUI),
            "--bind",
            args.bind,
            "--socket",
            socket_path,
            "--auth-file",
            auth_path,
        ]
        print(f"Starting LAPIS WebUI: {' '.join(cmd_webui)}")
        webui_proc = subprocess.Popen(cmd_webui)
        return webui_proc.wait()
    except KeyboardInterrupt:
        print("\nShutting down LAPIS WebUI and daemon...")
        return 0
    finally:
        shutdown_children()


if __name__ == "__main__":
    sys.exit(main())

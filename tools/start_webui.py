#!/usr/bin/env python3
"""Run LAPIS daemon in standby and WebUI bound to Tailscale IP."""

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOCKET = "/run/lapis/lapisd.sock"
CONFIG = "/run/lapis/lapisd.conf"
AUDIT = "/run/lapis/lapisd.audit"
LOG = "/tmp/lapis-standby.jsonl"
OBJ = ROOT / "build/lapis.bpf.o"
RUN_BIN = ROOT / "build/lapis_run"
WEBUI = ROOT / "ui/lapis_webui.py"
AUTH_FILE = Path.home() / ".config/lapis/admin.json"


def cleanup():
    # Kill any stale python webui
    subprocess.run(["pkill", "-f", "ui/lapis_webui.py"], stderr=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description="Start LAPIS WebUI and standby daemon")
    parser.add_argument("--bind", default="100.111.15.8:8080", help="Address to bind (default: %(default)s)")
    parser.add_argument("--no-daemon", action="store_true", help="Do not start lapis_run backend daemon")
    args = parser.parse_args()

    cleanup()

    # Ensure /run/lapis exists with proper permissions
    subprocess.run(["sudo", "/usr/bin/chmod", "755", "/run/lapis"], check=False)

    daemon_proc = None
    if not args.no_daemon:
        cmd_daemon = [
            "sudo",
            str(RUN_BIN),
            str(OBJ),
            "--standby",
            LOG,
            "--control-socket",
            SOCKET,
            "--control-user",
            "fxz",
            "--config",
            CONFIG,
            "--audit",
            AUDIT,
            "--replace-log",
        ]
        print(f"Starting LAPIS daemon in standby: {' '.join(cmd_daemon)}")
        daemon_proc = subprocess.Popen(
            cmd_daemon,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait for control socket to appear
        for _ in range(20):
            if Path(SOCKET).is_socket():
                break
            time.sleep(0.2)

        if not Path(SOCKET).is_socket():
            print("Warning: control socket did not appear within 4 seconds; WebUI will operate offline.")

    # Start WebUI
    cmd_webui = [
        sys.executable,
        str(WEBUI),
        "--bind",
        args.bind,
        "--socket",
        SOCKET,
        "--auth-file",
        str(AUTH_FILE),
    ]
    print(f"Starting LAPIS WebUI: {' '.join(cmd_webui)}")
    webui_proc = subprocess.Popen(cmd_webui)

    def sig_handler(sig, frame):
        print("\nShutting down LAPIS WebUI and daemon...")
        webui_proc.terminate()
        if daemon_proc:
            daemon_proc.terminate()
        sys.exit(0)

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    try:
        webui_proc.wait()
    except KeyboardInterrupt:
        sig_handler(signal.SIGINT, None)


if __name__ == "__main__":
    main()

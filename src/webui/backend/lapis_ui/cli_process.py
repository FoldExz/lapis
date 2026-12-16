# SPDX-License-Identifier: BSD-2-Clause
"""Run the installed lapisctl with a bounded, noninteractive process."""

import os
import selectors
import subprocess
import threading
import time

LAPISCTL = "/usr/local/sbin/lapisctl"
_MAX_OUTPUT = 256 * 1024
_SLOTS = threading.BoundedSemaphore(6)


class CliProcessError(Exception):
    pass


def run_lapisctl(socket_path, args, *, binary=LAPISCTL, actor="", dry_run=False,
                 output_format="text", topology_socket=None, restart=False, redact=False):
    """Run fixed CLI argv supplied by a validated WebUI command plan."""
    argv = [binary, "--socket", socket_path, "--format", output_format]
    if actor:
        argv.extend(("--actor", actor))
    if redact:
        argv.append("--redact")
    if dry_run:
        argv.append("--dry-run")
    argv.extend(args)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "NO_COLOR": "1"}
    if topology_socket is not None:
        env["LAPIS_TOPOLOGY_SOCKET"] = topology_socket
    if not _SLOTS.acquire(blocking=False):
        raise CliProcessError("The server is busy running LAPIS commands. Try again shortly.")
    try:
        return _run(argv, env, timeout=37 if restart else 12)
    finally:
        _SLOTS.release()


def _run(argv, env, *, timeout):
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, env=env, shell=False,
        )
    except OSError as exc:
        raise CliProcessError("Could not start the installed lapisctl.") from exc

    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            output = bytearray()
            while True:
                if not selector.select(max(0, deadline - time.monotonic())):
                    raise CliProcessError("The lapisctl command timed out. Check daemon status before retrying a change.")
                chunk = os.read(process.stdout.fileno(), 8192)
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > _MAX_OUTPUT:
                    raise CliProcessError("lapisctl output exceeded the Web CLI limit.")
        status = process.wait(timeout=max(0, deadline - time.monotonic()))
        return status, output.decode("utf-8", errors="replace").rstrip("\n")
    except subprocess.TimeoutExpired as exc:
        raise CliProcessError("The lapisctl command timed out. Check daemon status before retrying a change.") from exc
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()

"""Shared subprocess, SSH, config validation, and pass-recovery utilities for testbed runners."""

from __future__ import annotations

from pathlib import Path
import re
import shlex
import subprocess
import time

HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}")
PATH_RE = re.compile(r"/[A-Za-z0-9_./+-]{1,200}")
IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
MAC_RE = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


class Runner:
    """Thin subprocess layer. Tests and --dry-run swap it for a fake that records commands."""

    SSH_OPTS = (
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=5",
        "-o", "ControlMaster=auto",
        "-o", "ControlPath=/tmp/lapis-ssh-%C",
        "-o", "ControlPersist=60",
    )

    def run(self, argv, timeout=120):
        return subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout)

    def popen(self, argv, stderr_path=None, cwd=None, stdout_path=None):
        err = None
        out = None
        try:
            err = open(stderr_path, "wb") if stderr_path else subprocess.DEVNULL
            out = open(stdout_path, "wb") if stdout_path else subprocess.DEVNULL
            return subprocess.Popen(list(argv), stdout=out, stderr=err, cwd=cwd)
        finally:
            if stderr_path and hasattr(err, "close"):
                err.close()
            if stdout_path and hasattr(out, "close"):
                out.close()

    def ssh(self, host, argv, timeout=120):
        return self.run(["ssh", *self.SSH_OPTS, "--", host, shlex.join(argv)], timeout)

    def put(self, host, local, remote):
        return self.run(["scp", "-q", *self.SSH_OPTS, "--", str(local), f"{host}:{remote}"])

    def get(self, host, remote, local):
        return self.run(["scp", "-q", *self.SSH_OPTS, "--", f"{host}:{remote}", str(local)])

    def sleep(self, seconds):
        time.sleep(seconds)


class DryRunner(Runner):
    """Non-executing runner that prints planned commands for --dry-run validation."""

    def __init__(self, out=print):
        self.out = out

    def _show(self, argv):
        self.out("DRY: " + shlex.join(map(str, argv)))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def run(self, argv, timeout=120):
        return self._show(argv)

    def popen(self, argv, stderr_path=None, cwd=None, stdout_path=None):
        self._show(argv)
        return None

    def sleep(self, seconds):
        pass


def validate_cfg(cfg: dict) -> dict:
    """Validate common host, interface, MAC, and path keys in a testbed config dictionary."""
    checks = (
        ("node1", HOST_RE),
        ("node3", HOST_RE),
        ("node1_iface", IFACE_RE),
        ("outside", IFACE_RE),
        ("inside", IFACE_RE),
        ("dst_mac", MAC_RE),
        ("remote_dir", PATH_RE),
        ("lapis_obj", PATH_RE),
        ("lapis_run", PATH_RE),
        ("node3_state", PATH_RE),
    )
    for key, rx in checks:
        if not isinstance(cfg.get(key), str) or not rx.fullmatch(cfg[key]):
            raise ValueError(f"invalid or missing config value: {key}")
    if cfg["outside"] == cfg["inside"]:
        raise ValueError("outside and inside interfaces must differ")
    return cfg


def wait_for(predicate, timeout, runner, step=0.1):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        runner.sleep(step)
    return predicate()


BENCH_SYSTEMD_UNITS = (
    "lapis-bench-nginx.service",
    "lapis-bench-coredns.service",
    "lapis-bench-udp-echo.service",
    "lapis-bench-sshd.service",
    "lapis-bench-iperf3-v4.service",
    "lapis-bench-iperf3-v6.service",
)


def recover_between_passes(cfg: dict, runner: Runner, cooldown_s=None) -> None:
    """Flush stale data-plane neighbor/conntrack state on Node 2 and verify v2 benchmark systemd units."""
    wait_s = float(cfg.get("cooldown_s", 2.0) if cooldown_s is None else cooldown_s)
    if not isinstance(runner, DryRunner):
        if runner.run(["sudo", "-n", "true"], timeout=5).returncode == 0:
            runner.run(["sudo", "-n", "conntrack", "-F"], timeout=10)
            for iface in (cfg.get("outside"), cfg.get("inside")):
                if iface:
                    runner.run(["sudo", "-n", "ip", "neigh", "flush", "dev", str(iface), "nud", "failed"], timeout=10)
        units_str = " ".join(BENCH_SYSTEMD_UNITS)
        recover_units_cmd = (
            f"for u in {units_str}; do "
            'st="$(systemctl show --property=LoadState --value "$u" 2>/dev/null || echo not-found)"; '
            'if [ "$st" != "not-found" ]; then '
            'systemctl is-active --quiet "$u" || sudo -n systemctl restart "$u"; '
            "fi; done"
        )
        topology = cfg.get("topology", "inline")
        node3_ssh = cfg.get("node3")
        if topology == "host":
            runner.run(["bash", "-lc", recover_units_cmd], timeout=20)
        elif node3_ssh:
            runner.ssh(node3_ssh, ["bash", "-lc", recover_units_cmd], timeout=20)
    if wait_s > 0:
        runner.sleep(wait_s)

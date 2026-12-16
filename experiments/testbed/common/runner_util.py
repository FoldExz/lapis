"""Shared subprocess, SSH, config validation, and pass-recovery utilities for testbed runners."""

from __future__ import annotations

import ipaddress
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


def _conntrack_cleanup(cfg: dict) -> list[list[str]]:
    """Delete only entries whose endpoint belongs to a configured lab prefix."""
    ranges = (cfg.get("bench_v4_prefix", "198.18.0.0/15"),
              cfg.get("bench_v6_prefix", "2001:2::/48"))
    commands = []
    for prefix in ranges:
        network = ipaddress.ip_network(prefix)
        if not network.subnet_of(ipaddress.ip_network(
            "198.18.0.0/15" if network.version == 4 else "2001:2::/48"
        )):
            raise ValueError(f"conntrack cleanup prefix outside the benchmark range: {network}")
        commands.extend(
            ["sudo", "-n", "conntrack", "-D", "-f", f"ipv{network.version}", direction, str(network)]
            for direction in ("-s", "-d")
        )
    return commands


def recover_between_passes(cfg: dict, runner: Runner, cooldown_s=None) -> None:
    """Reset inter-run IP/MAC/conntrack/offload/generator/service state across all 3 VMs and cool down."""
    wait_s = float(cfg.get("cooldown_s", 5.0) if cooldown_s is None else cooldown_s)
    if not isinstance(runner, DryRunner):
        cleanup = _conntrack_cleanup(cfg)
        if runner.run(["sudo", "-n", "true"], timeout=5).returncode == 0:
            for command in cleanup:
                runner.run(command, timeout=10)
            for iface in (cfg.get("outside"), cfg.get("inside")):
                if iface:
                    for nud in ("failed", "incomplete", "stale"):
                        runner.run(["sudo", "-n", "ip", "neigh", "flush", "dev", str(iface), "nud", nud], timeout=10)
                    runner.run(["sudo", "-n", "ethtool", "-K", str(iface), "gro", "off", "tso", "off", "gso", "off"], timeout=10)
        node1_ssh = cfg.get("node1")
        node1_if = cfg.get("node1_if") or cfg.get("node1_iface")
        if node1_ssh and node1_if:
            n1_if_q = shlex.quote(str(node1_if))
            n1_reset_cmd = (
                "for p in '[b]urst_sender.py' '[p]aced_gen.py' '[m]ulti_attack_gen.py' '[a]blation_gen.py'; do "
                'sudo -n pkill -TERM -f "$p" 2>/dev/null || true; done; '
                f"for i in $(seq 100 115); do sudo -n ip -4 addr del 100.64.24.${{i}}/32 dev {n1_if_q} 2>/dev/null || true; done; "
                f"for nud in failed incomplete stale; do sudo -n ip neigh flush dev {n1_if_q} nud \"$nud\" 2>/dev/null || true; done; "
                f"sudo -n ethtool -K {n1_if_q} gro off tso off gso off 2>/dev/null || true"
            )
            runner.ssh(node1_ssh, ["bash", "-lc", n1_reset_cmd], timeout=20)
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
        node3_if = cfg.get("node3_if")
        if topology == "host":
            runner.run(["bash", "-lc", recover_units_cmd], timeout=20)
        elif node3_ssh:
            n3_extra = "".join(f"{shlex.join(command)} 2>/dev/null || true; " for command in cleanup)
            if node3_if:
                n3_extra += (
                    f"for nud in failed incomplete stale; do "
                    f"sudo -n ip neigh flush dev {shlex.quote(str(node3_if))} nud \"$nud\" 2>/dev/null || true; done; "
                )
            runner.ssh(node3_ssh, ["bash", "-lc", n3_extra + recover_units_cmd], timeout=20)
    if wait_s > 0:
        runner.sleep(wait_s)

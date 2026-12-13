"""Shared generator safety and MAC/metrics helpers for node1 traffic generators."""

from __future__ import annotations

import json
from pathlib import Path
import re
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import env  # noqa: E402
from labutil import read_host_metrics, run  # noqa: E402, F401

MGMT_ADDRS = frozenset(env.get_env_list("LAPIS_MGMT_ADDRS", ("10.0.0.101", "10.0.0.102", "10.0.0.103")))


def assert_lab_iface(iface: str, runner=run) -> None:
    """Refuse to transmit on non-existent, default-route, or OOB management interfaces."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", iface or ""):
        raise ValueError("invalid interface name")
    if not Path("/sys/class/net", iface).exists():
        raise ValueError(f"interface {iface} does not exist")
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        cols = line.split()
        if len(cols) > 7 and cols[0] == iface and cols[1] == "00000000" and int(cols[7], 16) == 0:
            raise ValueError(f"{iface} carries the default route; use the isolated lab interface")
    addrs = json.loads(runner(["ip", "-j", "-4", "addr", "show", "dev", iface]).stdout or "[]")
    if any(a.get("local") in MGMT_ADDRS for r in addrs for a in r.get("addr_info", [])):
        raise ValueError(f"{iface} carries a management address")


def mac_for_ip(ip_str: str, spoof_sha: bool = False) -> tuple[bytes, bytes]:
    """Derive a deterministic locally-administered unicast MAC (02:24:11:xx:yy:zz) from an IPv4 address."""
    b = socket.inet_aton(ip_str)
    smac = bytes([0x02, 0x24, 0x11, b[1], b[2], b[3]])
    if not spoof_sha:
        return smac, smac
    sha = bytes([0x02, 0x24, 0xee, b[1], b[2], (b[3] ^ 0x55) & 0xFF])
    return smac, sha

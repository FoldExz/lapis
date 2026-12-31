"""Shared generator safety and MAC/metrics helpers for node1 traffic generators."""

from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import env  # noqa: E402
from labutil import read_host_metrics, run  # noqa: E402, F401

MGMT_ADDRS = frozenset(env.get_env_list("LAPIS_MGMT_ADDRS", ("10.0.0.101", "10.0.0.102", "10.0.0.103")))

SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
PACKET_QDISC_BYPASS = getattr(socket, "PACKET_QDISC_BYPASS", 20)

ALLOWED_LAB_DST_NETS = (
    ipaddress.ip_network("198.18.0.0/15"),    # RFC 2544 benchmarking (benign, VIP, reflectors, botnet)
    ipaddress.ip_network("2001:2::/48"),      # RFC 5180 / RFC 8219 IPv6 benchmarking
    ipaddress.ip_network("100.64.24.0/24"),   # RFC 6598 lab CGNAT shared-/24
    ipaddress.ip_network("192.168.10.0/24"),  # Lab outside transit link
    ipaddress.ip_network("192.168.20.0/24"),  # Lab inside transit link
)
REFLECTOR_LAB_NETS = (
    ipaddress.ip_network("198.18.200.0/24"),
    ipaddress.ip_network("2001:2:0:c800::/64"),
)
ALLOWED_LAB_LINK_LOCAL_MCAST = frozenset({
    ipaddress.ip_address("ff02::1"),          # RFC 4291 all-nodes link-local (S5.2 IPv6 torture only)
})
_PCI_BDF_RE = re.compile(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$")


def _run_ip_json(cmd: list[str], runner=run):
    """Execute an `ip -j ...` query fail-closed (non-zero returncode or invalid JSON raises ValueError)."""
    res = runner(cmd)
    rc = getattr(res, "returncode", 0)
    if rc != 0:
        err = (getattr(res, "stderr", "") or "").strip()
        raise ValueError(f"command {' '.join(cmd)!r} failed (rc={rc}): {err}")
    try:
        return json.loads(res.stdout or "[]")
    except ValueError as exc:
        raise ValueError(f"invalid JSON from {' '.join(cmd)!r}: {exc}") from exc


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
    mgmt_iface = env.get_env("LAPIS_MGMT_IFACE")
    if iface == mgmt_iface:
        raise ValueError(f"{iface} is configured for management")
    if _run_ip_json(["ip", "-j", "-6", "route", "show", "default", "dev", iface], runner=runner):
        raise ValueError(f"{iface} carries an IPv6 default route")
    prefix = ipaddress.IPv6Network(env.get_env("LAPIS_MGMT_V6_PREFIX", "fd00:10::/64"))
    addrs6 = _run_ip_json(["ip", "-j", "-6", "addr", "show", "dev", iface], runner=runner)
    if any(ipaddress.IPv6Address(info["local"]) in prefix
           for row in addrs6 for info in row.get("addr_info", []) if info.get("local")):
        raise ValueError(f"{iface} carries an IPv6 management address")
    mgmt_addrs = frozenset(env.get_env_list("LAPIS_MGMT_ADDRS", tuple(MGMT_ADDRS))) | MGMT_ADDRS
    addrs = _run_ip_json(["ip", "-j", "-4", "addr", "show", "dev", iface], runner=runner)
    if any(a.get("local") in mgmt_addrs for r in addrs for a in r.get("addr_info", [])):
        raise ValueError(f"{iface} carries a management address")


def assert_lab_dst_ips(
    dst_ips,
    *,
    allow_reflectors: bool = True,
    allow_link_local_multicast: bool = False,
) -> tuple[str, ...]:
    """Fail-closed allowlist check ensuring all TX destinations stay inside RFC 2544/5180/6598/lab CIDRs."""
    validated: list[str] = []
    for raw in dst_ips:
        if not raw:
            raise ValueError("empty destination IP is forbidden")
        addr = ipaddress.ip_address(str(raw).strip())
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            raise ValueError(f"IPv4-mapped IPv6 destination {addr} is forbidden")
        if not allow_reflectors and any(addr in net for net in REFLECTOR_LAB_NETS):
            raise ValueError(f"destination IP {addr} is in reflector range (disallowed by allow_reflectors=False)")
        if allow_link_local_multicast and addr in ALLOWED_LAB_LINK_LOCAL_MCAST:
            validated.append(str(addr))
            continue
        if not any(addr in net for net in ALLOWED_LAB_DST_NETS):
            raise ValueError(f"destination IP {addr} is outside allowed isolated lab CIDRs")
        validated.append(str(addr))
    return tuple(validated)


def assert_lab_tx_safe(
    iface: str,
    dst_ips=(),
    *,
    isolated_confirmed: bool = False,
    allow_reflectors: bool = True,
    allow_link_local_multicast: bool = False,
    runner=run,
) -> None:
    """Single fail-closed security gate for all Node 1 packet/socket generators."""
    if not isolated_confirmed:
        raise ValueError("refusing to transmit without isolated_confirmed=True")
    assert_lab_iface(iface, runner=runner)
    if dst_ips:
        assert_lab_dst_ips(
            dst_ips,
            allow_reflectors=allow_reflectors,
            allow_link_local_multicast=allow_link_local_multicast,
        )


def _default_route_ifaces(proc_route: Path = Path("/proc/net/route")) -> set[str]:
    found: set[str] = set()
    if not proc_route.is_file():
        return found
    for line in proc_route.read_text().splitlines()[1:]:
        cols = line.split()
        if len(cols) > 7 and cols[1] == "00000000" and int(cols[7], 16) == 0:
            found.add(cols[0])
    return found


def _default_route_v6_ifaces(proc_ipv6_route: Path = Path("/proc/net/ipv6_route")) -> set[str]:
    found: set[str] = set()
    if not proc_ipv6_route.is_file():
        return found
    for line in proc_ipv6_route.read_text().splitlines():
        cols = line.split()
        if len(cols) >= 10 and cols[0] == "00000000000000000000000000000000" and int(cols[1], 16) == 0:
            found.add(cols[9])
    return found


def _mgmt_addr_ifaces(runner=run) -> set[str]:
    found: set[str] = set()
    mgmt_addrs = frozenset(env.get_env_list("LAPIS_MGMT_ADDRS", tuple(MGMT_ADDRS))) | MGMT_ADDRS
    for row in _run_ip_json(["ip", "-j", "-4", "addr", "show"], runner=runner):
        ifname = row.get("ifname")
        if ifname and any(a.get("local") in mgmt_addrs for a in row.get("addr_info", [])):
            found.add(ifname)
    v6_prefix = ipaddress.IPv6Network(env.get_env("LAPIS_MGMT_V6_PREFIX", "fd00:10::/64"))
    for row in _run_ip_json(["ip", "-j", "-6", "addr", "show"], runner=runner):
        ifname = row.get("ifname")
        if ifname and any(
            ipaddress.IPv6Address(a["local"]) in v6_prefix
            for a in row.get("addr_info", []) if a.get("local")
        ):
            found.add(ifname)
    return found


def assert_non_mgmt_pci_bdf(
    bdf: str,
    mgmt_iface: str | None = None,
    *,
    sysfs_net: Path = Path("/sys/class/net"),
    proc_route: Path = Path("/proc/net/route"),
    proc_ipv6_route: Path = Path("/proc/net/ipv6_route"),
    runner=run,
) -> str:
    """Refuse DPDK/TRex vfio-pci binding if the target PCIe BDF belongs to a management/default-route NIC."""
    if not isinstance(bdf, str) or not _PCI_BDF_RE.fullmatch(bdf.strip()):
        raise ValueError(f"invalid PCIe BDF format: {bdf!r} (expected DDDD:BB:DD.F)")
    norm_bdf = bdf.strip().lower()
    protected_ifaces: set[str] = _default_route_ifaces(proc_route) | _default_route_v6_ifaces(proc_ipv6_route)
    if sysfs_net == Path("/sys/class/net"):
        protected_ifaces |= _mgmt_addr_ifaces(runner=runner)
    cfg_mgmt = mgmt_iface or env.get_env("LAPIS_MGMT_IFACE")
    if cfg_mgmt:
        protected_ifaces.add(cfg_mgmt)
    for iface in sorted(protected_ifaces):
        dev_link = sysfs_net / iface / "device"
        if dev_link.exists() or dev_link.is_symlink():
            try:
                resolved = dev_link.resolve().name.lower()
            except OSError as exc:
                raise ValueError(f"cannot verify PCIe device of management interface {iface}: {exc}") from exc
            if resolved == norm_bdf:
                raise ValueError(f"PCIe BDF {norm_bdf} belongs to management/default-route interface {iface}")
    return norm_bdf


def enable_qdisc_bypass(sock: socket.socket) -> bool:
    """Enable Linux packet(7) PACKET_QDISC_BYPASS on AF_PACKET sockets when supported."""
    try:
        sock.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
        return True
    except OSError as exc:
        if exc.errno in (errno.ENOPROTOOPT, errno.EOPNOTSUPP, errno.EINVAL):
            return False
        raise


def mac_for_ip(ip_str: str, spoof_sha: bool = False) -> tuple[bytes, bytes]:
    """Derive a deterministic locally-administered unicast MAC (02:24:11:xx:yy:zz) from an IPv4 address."""
    b = socket.inet_aton(ip_str)
    smac = bytes([0x02, 0x24, 0x11, b[1], b[2], b[3]])
    if not spoof_sha:
        return smac, smac
    sha = bytes([0x02, 0x24, 0xee, b[1], b[2], (b[3] ^ 0x55) & 0xFF])
    return smac, sha


def validate_lab_ip_pool(
    ips,
    *,
    allowed_ips,
    allow_disjoint_rfc2544: bool = False,
    error_detail: str = "outside allowed isolated lab IP pool",
) -> tuple[str, ...]:
    """Ensure every candidate source IP stays strictly inside the isolated lab pool."""
    allowed = set(allowed_ips)
    out = []
    for ip in ips:
        if ip in allowed:
            out.append(ip)
            continue
        if allow_disjoint_rfc2544:
            parts = str(ip).split(".")
            if len(parts) == 4 and parts[0] == "198" and parts[1] == "19":
                try:
                    c, d = int(parts[2]), int(parts[3])
                    if 1 <= c <= 254 and 1 <= d <= 254:
                        out.append(ip)
                        continue
                except ValueError:
                    pass
        raise ValueError(f"source IP {ip!r} is {error_detail}")
    if not out:
        raise ValueError("IP pool must not be empty")
    return tuple(out)


def resolve_txgen_binary() -> Path | None:
    """Locate compiled C 10GbE line-rate generator `lapis_txgen` if available."""
    candidates = [
        env.get_env("LAPIS_TXGEN_BIN", "") or os.environ.get("LAPIS_TXGEN_BIN", ""),
        str(env.REPO_ROOT / "build" / "lapis_txgen"),
        "/usr/local/bin/lapis-txgen",
        shutil.which("lapis-txgen") or "",
    ]
    for item in candidates:
        if item and Path(item).is_file() and os.access(item, os.X_OK):
            return Path(item)
    return None


def linear_percentile(values, percent: float) -> float | None:
    """Linear-interpolated percentile in [0, 100]; returns None on empty input."""
    if not 0 <= percent <= 100:
        raise ValueError("percentile must be in [0, 100]")
    ordered = sorted(values)
    if not ordered:
        return None
    rank = (len(ordered) - 1) * percent / 100.0
    lower = math.floor(rank)
    upper = math.ceil(rank)
    return float(ordered[lower] + (rank - lower) * (ordered[upper] - ordered[lower]))


def rfc1071_checksum(data: bytes) -> int:
    """RFC 1071 ones-complement sum. A valid packet including its checksum field sums to 0."""
    buf = bytes(data)
    if len(buf) & 1:
        buf += b"\0"
    total = sum(struct.unpack("!%dH" % (len(buf) // 2), buf))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF

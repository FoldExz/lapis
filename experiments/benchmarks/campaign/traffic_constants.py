"""Shared lab path setup, ctypes sendmmsg bindings, pools, and constants for traffic generation."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

_COMMON_DIR = Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "common"
_NODE1_DIR = Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "node1"
for _p in (_COMMON_DIR, _NODE1_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
import env as lab_env  # noqa: E402
import frames as lab_frames  # noqa: E402
import node1_util  # noqa: E402

_LIBC = ctypes.CDLL("libc.so.6", use_errno=True)


class _Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


class _Msghdr(ctypes.Structure):
    _fields_ = [
        ("msg_name", ctypes.c_void_p),
        ("msg_namelen", ctypes.c_uint),
        ("msg_iov", ctypes.POINTER(_Iovec)),
        ("msg_iovlen", ctypes.c_size_t),
        ("msg_control", ctypes.c_void_p),
        ("msg_controllen", ctypes.c_size_t),
        ("msg_flags", ctypes.c_int),
    ]


class _Mmsghdr(ctypes.Structure):
    _fields_ = [("msg_hdr", _Msghdr), ("msg_len", ctypes.c_uint)]


_LIBC.sendmmsg.argtypes = [ctypes.c_int, ctypes.POINTER(_Mmsghdr), ctypes.c_uint, ctypes.c_int]
_LIBC.sendmmsg.restype = ctypes.c_int

VIP = {"ipv4": "198.18.20.10", "ipv6": "2001:2:0:20::10"}
BENIGN_SOURCE = {"ipv4": "198.18.10.10", "ipv6": "2001:2:0:10::10"}
DEFAULT_KNOWN_HOSTS = Path("/tmp/lapis_bench_known_hosts")
SERVICES = ("http", "https", "dns", "ssh", "udp_echo", "iperf3")
BENIGN_V4_POOL = tuple(f"198.18.10.{i}" for i in range(10, 74))
BENIGN_V6_POOL = tuple(f"2001:2:0:10::{i:x}" for i in range(10, 74))
CGNAT_BENIGN_V4_POOL = tuple(f"100.64.24.{i}" for i in range(10, 42))
CGNAT_BOT_V4_POOL = tuple(f"100.64.24.{i}" for i in range(100, 164))
# Disjoint /30 usable host addresses (.2, .6, .10, .14, ... .62) inside 198.18.200.0/24
REFLECTOR_V4_POOL = tuple(f"198.18.200.{2 + 4 * i}" for i in range(16))
REFLECTOR_V6_POOL = tuple(f"2001:2:0:c800::{i:x}" for i in range(1, 17))
BOTNET_V4_SAMPLE = tuple(f"198.19.1.{i}" for i in range(1, 65))
BOTNET_V6_SAMPLE = tuple(f"2001:2:0:a000::{i:x}" for i in range(1, 65))
# Wide 4096-source pools for RFC 2544/8219 S1.2 clean forwarding sweeps (<=25 pps/src at 100k pps),
# disjoint from benign probes, VIPs, reflectors, and BOTNET_V4_SAMPLE.
FRAME_SWEEP_V4_POOL = tuple(f"198.19.{128 + (i // 254)}.{1 + (i % 254)}" for i in range(4096))
# Disjoint RFC 5180 sweep pool inside 2001:2:0:a000::/52 (16 /64s), matching C lapis_txgen
# and strictly outside LAPIS_BENIGN_V6_PREFIX (2001:2:0:10::/64).
FRAME_SWEEP_V6_POOL = tuple(f"2001:2:0:{0xa000 + (i & 0xF):04x}::{1 + i:x}" for i in range(4096))

IMIX_WEIGHTS = ((64, 7), (594, 4), (1518, 1))
IMIX_WEIGHTS_V6 = ((84, 7), (594, 4), (1518, 1))
VALID_ACL_ACTIONS = ("permit-inspect", "permit-bypass", "drop", "reject", "redirect")

PROBE_DEADLINE_S = 5.0
IPERF_INTERVAL_S = 5.0


def _hook(name: str, default):
    mod = sys.modules.get("experiments.benchmarks.campaign.traffic")
    return getattr(mod, name, default) if mod is not None else default

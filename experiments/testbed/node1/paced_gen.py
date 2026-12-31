#!/usr/bin/env python3
"""RFC 9411 paced traffic generator for LAPIS 0.x evaluation (60s warmup -> sustain -> 60s recovery).

Supports all six v4 regimes:
  1. low_and_slow_ramp
  2. verified_udp_slow_ramp
  3. pulsing_on_off_evasion
  4. legitimate_diurnal_drift
  5. flash_crowd
  6. legitimate_cron_size_shift

Safety invariants:
  - target_pps > 0 is strictly enforced (no unthrottled pps=0 runs).
  - Bounded catch-up credit (50 ms floor_due) prevents unbounded stall bursts.
  - Strict IP separation across probes.py (.100..107), CROWD (.60..73), and SAFE_LAB_IPS (.10..59, .120..254).
  - Ephemeral sport >= 32768 avoiding all reflection ports; RFC-valid checksums and TCP flags.
  - Live TX requires --isolated-confirmed and root on a verified lab interface.
"""
from __future__ import annotations

import argparse
import ctypes
from functools import lru_cache
import json
import math
import os
from pathlib import Path
import random
import select
import socket
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import env  # noqa: E402
import frames  # noqa: E402
import node1_util as node1_gen  # noqa: E402
from labutil import read_host_metrics, save  # noqa: E402

REGIMES = (
    "low_and_slow_ramp",
    "verified_udp_slow_ramp",
    "pulsing_on_off_evasion",
    "legitimate_diurnal_drift",
    "flash_crowd",
    "legitimate_cron_size_shift",
)

# Disjoint IP pools aligned to testbed v2 (benign 198.18.10.0/24, CGNAT 100.64.24.0/24, botnet 198.19.0.0/16)
BENIGN_PROBE_IPS = tuple(f"198.18.10.{i}" for i in range(10, 18))
CROWD_BENIGN_IPS = tuple(f"198.18.10.{i}" for i in range(42, 74))
CGNAT_BENIGN_IPS = tuple(f"100.64.24.{i}" for i in range(10, 42))
# Dedicated CGNAT bot octets (.34..41) provisioned on node1, strictly disjoint from benign (.10..25) and flash crowd (.26..33).
CGNAT_UDP_BOT_IPS = tuple(f"100.64.24.{i}" for i in range(34, 42))
SAFE_LAB_OCTETS = tuple(range(1, 255))
SAFE_LAB_IPS = tuple(f"198.19.1.{o}" for o in SAFE_LAB_OCTETS)
ALLOWED_VICTIM_IPS = tuple(dict.fromkeys((
    env.get_env("LAPIS_VIP_V4", "198.18.20.10"),
    "198.18.20.10",
    frames.VICTIM_IP,
    frames.GATEWAY_IP,
)))

REFLECTION_PORTS = frozenset({19, 53, 69, 123, 161, 389, 1900, 3702, 5353, 5683, 11211})
UDP_ECHO_PORTS = (9000, 9001, 9002)
HTTP_PORT = 8080
MIN_EPHEMERAL_SPORT = 32768
MAX_EPHEMERAL_SPORT = 60999

MAX_PACING_CREDIT_NS = 10_000_000.0  # 10 ms upper bound on catch-up credit (further capped to 1.25 batch intervals)
ASSOC_TTL_NS = 120_000_000_000       # 120 s (RFC 4787 REQ-5 / pktpath.h)
UDP_STATE_TTL_NS = 5_000_000_000     # 5 s handshake state window (pktpath.h)
KEEPALIVE_REFRESH_NS = 45_000_000_000  # refresh < 60 s before 120 s expiry

DEFAULT_L3_RATE = {"tcp": 1000, "udp": 1000}
DEFAULT_FLOOR_PPS = {"tcp": 500, "udp": 300}
MAX_TOTAL_DURATION_S = 900.0

TCP_WIRE_HDR_TS = 66    # 14B Eth + 20B IPv4 + 32B TCP (with 12B RFC 7323 timestamps)
TCP_WIRE_HDR_NOTS = 54  # 14B Eth + 20B IPv4 + 20B TCP (no options)
MIN_HTTP_REQ = b"GET /1k.bin HTTP/1.1\r\nHost: lab\r\n\r\n"
_HTTP_PAD_PREFIX = b"GET /1k.bin HTTP/1.1\r\nHost: lab\r\nX-Pad: "
_HTTP_PAD_SUFFIX = b"\r\n\r\n"

# 8 wire-length bins matching bpf/pktpath.h: <=64, <=128, <=256, <=512, <=768, <=1024, <=1400, >1400
SZ_BIN_RANGES = (
    (60, 64),
    (68, 128),
    (132, 256),
    (260, 512),
    (520, 768),
    (776, 1024),
    (1340, 1400),
    (1408, 1480),
)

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


def validate_lab_ip_pool(ips):
    """Ensure candidate IPs stay strictly inside SAFE_LAB_IPS and disjoint from probes/crowd."""
    return node1_gen.validate_lab_ip_pool(
        ips,
        allowed_ips=SAFE_LAB_IPS,
        error_detail="outside SAFE_LAB_IPS (disjoint from .100..107 and .60..73)",
    )


def validate_crowd_ip_pool(ips):
    """Ensure benign crowd IPs stay disjoint from BENIGN_PROBE_IPS (.100..107) and SAFE_LAB_IPS."""
    allowed = set(CROWD_BENIGN_IPS)
    out = []
    for ip in ips:
        if ip not in allowed:
            raise ValueError(f"crowd IP {ip!r} is outside CROWD_BENIGN_IPS (.60..73)")
        out.append(ip)
    if not out:
        raise ValueError("crowd IP pool must not be empty")
    return tuple(out)


def min_pps_for_regime(regime: str, l3_rate: int = 1000) -> float:
    """Return the minimum valid target_pps for `regime` without silent inflation."""
    if regime in ("low_and_slow_ramp", "pulsing_on_off_evasion"):
        return float(DEFAULT_FLOOR_PPS["tcp"])
    if regime == "verified_udp_slow_ramp":
        return 10.0
    if regime == "legitimate_cron_size_shift":
        return float(max(10, min(100, int(round(0.45 * max(1, l3_rate))))))
    return 100.0


def validate_params(
    regime: str,
    *,
    pps: float,
    peak_pps: float | None = None,
    warmup_s: float = 60.0,
    sustain_s: float = 300.0,
    recovery_s: float = 60.0,
    l3_rate: int = 1000,
    dst_ip: str = frames.VICTIM_IP,
    transport: str = "auto",
    attack_ips=None,
    crowd_ips=None,
):
    """Validate all pacing, lifecycle, and isolation parameters before planning or TX."""
    if regime not in REGIMES:
        raise ValueError(f"unknown regime {regime!r}; expected one of {REGIMES}")
    if isinstance(pps, bool) or not isinstance(pps, (int, float)) or not math.isfinite(pps) or pps <= 0:
        raise ValueError(f"target_pps must be > 0 (got {pps!r})")
    if isinstance(l3_rate, bool) or not isinstance(l3_rate, int) or l3_rate <= 0:
        raise ValueError(f"l3_rate must be a positive int (got {l3_rate!r})")
    min_pps = min_pps_for_regime(regime, l3_rate)
    if pps < 1.0 or pps < min_pps:
        raise ValueError(
            f"target_pps={pps!r} is below minimum {min_pps:g} pps for regime {regime!r} "
            "(refusing to silently clamp/inflate rate)"
        )
    if peak_pps is not None:
        if isinstance(peak_pps, bool) or not isinstance(peak_pps, (int, float)) or not math.isfinite(peak_pps) or peak_pps <= 0:
            raise ValueError(f"peak_pps must be > 0 (got {peak_pps!r})")
    for name, val, min_v in (("warmup_s", warmup_s, 1e-9), ("sustain_s", sustain_s, 1e-9), ("recovery_s", recovery_s, 0.0)):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise ValueError(f"{name} must be finite (got {val!r})")
        if name == "recovery_s":
            if val < 0:
                raise ValueError(f"{name} must be >= 0 (got {val!r})")
        elif val <= 0:
            raise ValueError(f"{name} must be > 0 (got {val!r})")
    total_s = float(warmup_s) + float(sustain_s) + float(recovery_s)
    if total_s > MAX_TOTAL_DURATION_S:
        raise ValueError(
            f"total duration warmup_s+sustain_s+recovery_s={total_s:g}s exceeds "
            f"probes.py 900s maximum ({MAX_TOTAL_DURATION_S:g}s)"
        )
    if dst_ip not in ALLOWED_VICTIM_IPS:
        raise ValueError(f"dst_ip {dst_ip!r} is outside ALLOWED_VICTIM_IPS {ALLOWED_VICTIM_IPS}")
    if transport not in ("auto", "raw", "socket"):
        raise ValueError(f"unknown transport {transport!r}")
    if transport == "raw":
        raise ValueError(
            "transport='raw' is disallowed for v4 benign regimes: unestablished raw TCP 0x18 / "
            "unpromoted UDP frames confound X_UNVR=16384"
        )
    if attack_ips is not None:
        validate_lab_ip_pool(attack_ips)
    if crowd_ips is not None:
        validate_crowd_ip_pool(crowd_ips)


def _norm_weights(w):
    s = sum(w)
    if s <= 0:
        return (1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    return tuple(round(x / s, 6) for x in w)


def build_regime_timeline(
    regime: str,
    *,
    pps: float,
    peak_pps: float | None = None,
    warmup_s: float = 60.0,
    sustain_s: float = 300.0,
    recovery_s: float = 60.0,
    l3_rate: int = 1000,
    seed: int = 42,
) -> list[dict]:
    """Build deterministic 1 Hz RFC 9411 timeline (warmup -> sustain -> recovery) for one v4 regime."""
    validate_params(
        regime, pps=pps, peak_pps=peak_pps,
        warmup_s=warmup_s, sustain_s=sustain_s, recovery_s=recovery_s, l3_rate=l3_rate,
    )
    _ = seed  # reserved for deterministic per-second jitter extensions
    w_secs = max(1, int(round(warmup_s)))
    s_secs = max(1, int(round(sustain_s)))
    r_secs = max(0, int(round(recovery_s)))

    api_weights = _norm_weights((0.35, 0.35, 0.15, 0.05, 0.03, 0.03, 0.02, 0.02))
    udp_small_weights = _norm_weights((0.25, 0.55, 0.15, 0.05, 0.0, 0.0, 0.0, 0.0))
    udp_flood_weights = _norm_weights((0.05, 0.05, 0.0, 0.0, 0.0, 0.0, 0.90, 0.0))
    cron_small_weights = _norm_weights((0.40, 0.45, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0))
    cron_bulk_weights = _norm_weights((0.05, 0.02, 0.0, 0.0, 0.0, 0.0, 0.93, 0.0))

    timeline: list[dict] = []

    def add_sec(t_s, phase, target_pps, proto, attack_frac, sz_weights, src_count, top8_frac, pulse_on, is_attack_gt, req_udp):
        timeline.append({
            "t_s": int(t_s),
            "phase": phase,
            "target_pps": max(1, int(target_pps)),
            "proto": proto,
            "attack_frac": round(float(attack_frac), 6),
            "sz_weights": tuple(sz_weights),
            "src_count": int(src_count),
            "top8_frac": round(float(top8_frac), 4),
            "pulse_on": bool(pulse_on),
            "is_attack_gt": bool(is_attack_gt),
            "requires_2rtt_udp": bool(req_udp),
        })

    if regime == "low_and_slow_ramp":
        base = max(DEFAULT_FLOOR_PPS["tcp"], int(round(pps)))
        cap = int(round(peak_pps)) if peak_pps is not None else max(base * 6, 12000)
        cap = max(base, cap)
        for t in range(w_secs):
            add_sec(t, "warmup", base, "tcp", 0.0, api_weights, 8, 0.25, True, False, False)
        for k in range(s_secs):
            rate_k = min(cap, max(base, int(round(base * (1.01 ** (k + 1))))))
            frac_k = min(0.18, 0.001 + (0.179 * k) / max(1, min(s_secs - 1, 119)))
            add_sec(w_secs + k, "sustain", rate_k, "tcp", frac_k, api_weights, 12, 0.30, True, True, False)
        for k in range(r_secs):
            add_sec(w_secs + s_secs + k, "recovery", base, "tcp", 0.0, api_weights, 8, 0.25, True, False, False)

    elif regime == "verified_udp_slow_ramp":
        warm_cap = max(1, int(l3_rate) - 1)
        base = min(int(round(pps)), max(DEFAULT_FLOOR_PPS["udp"], int(round(0.70 * l3_rate))))
        base = min(base, warm_cap)
        base = max(1, base)
        cap = int(round(peak_pps)) if peak_pps is not None else max(int(round(pps)), int(round(2.5 * l3_rate)))
        cap = max(int(l3_rate) + 100, cap)
        for t in range(w_secs):
            add_sec(t, "warmup", base, "udp", 0.0, udp_small_weights, 8, 0.35, True, False, True)
        ramp_den = max(1, min(s_secs, 30))
        for k in range(s_secs):
            rate_k = min(cap, max(base + 1, int(round(base * (1.02 ** (k + 1))))))
            alpha = min(1.0, (k + 1) / ramp_den)
            sz_k = _norm_weights(tuple((1.0 - alpha) * a + alpha * b for a, b in zip(udp_small_weights, udp_flood_weights)))
            frac_k = max(0.0, (rate_k - base) / float(rate_k))
            add_sec(w_secs + k, "sustain", rate_k, "udp", frac_k, sz_k, 8, 0.35, True, True, True)
        for k in range(r_secs):
            add_sec(w_secs + s_secs + k, "recovery", base, "udp", 0.0, udp_small_weights, 8, 0.35, True, False, True)

    elif regime == "pulsing_on_off_evasion":
        base = max(DEFAULT_FLOOR_PPS["tcp"], int(round(pps)))
        on_pps = max(base, int(round(peak_pps)) if peak_pps is not None else int(round(base * 1.25)))
        for t in range(w_secs):
            add_sec(t, "warmup", base, "tcp", 0.0, api_weights, 8, 0.25, False, False, False)
        for k in range(s_secs):
            on = (k % 7) < 3
            add_sec(
                w_secs + k, "sustain",
                on_pps if on else base,
                "tcp",
                0.18 if on else 0.0,
                api_weights,
                10 if on else 8,
                0.30 if on else 0.25,
                on,
                on,
                False,
            )
        for k in range(r_secs):
            add_sec(w_secs + s_secs + k, "recovery", base, "tcp", 0.0, api_weights, 8, 0.25, False, False, False)

    elif regime == "legitimate_diurnal_drift":
        base = max(100, int(round(pps)))
        target_peak = int(round(peak_pps)) if peak_pps is not None else base * 3
        target_peak = max(base, target_peak)
        ratio = target_peak / float(base)
        # Keep per-second slope <= +0.9%/s so Z_RATE < 2048 and OnlineRobustNormalizer adapts cleanly.
        min_ramp_for_slope = math.ceil(math.log(max(1.0001, ratio)) / math.log(1.0085)) if ratio > 1.0 else 120
        ramp_s = float(max(120, min_ramp_for_slope, min(s_secs, 180)))
        for t in range(w_secs):
            add_sec(t, "warmup", base, "tcp", 0.0, api_weights, 8, 0.25, True, False, False)
        last_rate = base
        for k in range(s_secs):
            prog = min(1.0, (k + 1) / ramp_s)
            rate_k = int(round(base * (ratio ** prog)))
            last_rate = max(base, rate_k)
            add_sec(w_secs + k, "sustain", last_rate, "tcp", 0.0, api_weights, 10, 0.25, True, False, False)
        for k in range(r_secs):
            add_sec(w_secs + s_secs + k, "recovery", last_rate, "tcp", 0.0, api_weights, 10, 0.25, True, False, False)

    elif regime == "flash_crowd":
        base = max(100, int(round(pps)))
        surge = int(round(peak_pps)) if peak_pps is not None else base * 4
        surge = max(base * 3, surge)
        for t in range(w_secs):
            add_sec(t, "warmup", base, "tcp", 0.0, api_weights, 8, 0.25, True, False, False)
        for k in range(s_secs):
            add_sec(w_secs + k, "sustain", surge, "tcp", 0.0, api_weights, 14, 0.20, True, False, False)
        for k in range(r_secs):
            add_sec(w_secs + s_secs + k, "recovery", base, "tcp", 0.0, api_weights, 8, 0.25, True, False, False)

    elif regime == "legitimate_cron_size_shift":
        max_safe = max(1, int(l3_rate) - 1)
        cron_base = min(max(100, int(round(pps))), max(10, int(round(0.45 * l3_rate))), max_safe)
        raw_peak = int(round(peak_pps)) if peak_pps is not None else int(round(cron_base * 1.5))
        cron_sustain = min(max(cron_base, raw_peak), max(cron_base, int(round(0.85 * l3_rate))), max_safe)
        for t in range(w_secs):
            add_sec(t, "warmup", cron_base, "tcp", 0.0, cron_small_weights, 8, 0.25, True, False, False)
        for k in range(s_secs):
            add_sec(w_secs + k, "sustain", cron_sustain, "tcp", 0.0, cron_bulk_weights, 2, 0.85, True, False, False)
        for k in range(r_secs):
            add_sec(w_secs + s_secs + k, "recovery", cron_base, "tcp", 0.0, cron_small_weights, 8, 0.25, True, False, False)

    return timeline


def sample_size_for_weights(rng: random.Random, sz_weights: tuple[float, ...]) -> int:
    """Sample a concrete L2 wire frame length (bytes) matching pktpath.h 8-bin weights."""
    bidx = rng.choices(range(8), weights=sz_weights, k=1)[0]
    lo, hi = SZ_BIN_RANGES[bidx]
    return rng.randint(lo, hi)


def choose_ephemeral_sport(rng: random.Random) -> int:
    """Return an ephemeral source port >= 32768 never colliding with REFLECTION_PORTS."""
    while True:
        p = rng.randint(MIN_EPHEMERAL_SPORT, MAX_EPHEMERAL_SPORT)
        if p not in REFLECTION_PORTS:
            return p


def build_frame(
    rng: random.Random,
    kind: str,
    src_mac_b: bytes,
    dst_mac_b: bytes,
    src_ip: str,
    dst_ip: str,
    size_bytes: int,
    *,
    tcp_flags: int = 0x02,
    dport: int = HTTP_PORT,
    sport: int | None = None,
    seq: int | None = None,
    ack: int = 0,
    enforce_safe_sport: bool = True,
) -> bytes:
    """Build an RFC-valid L2/IPv4/TCP/UDP/ICMP/ARP Ethernet frame (>= 60 B, exact checksums)."""
    if len(src_mac_b) != 6 or len(dst_mac_b) != 6:
        raise ValueError("MAC addresses must be 6 bytes")
    if size_bytes < 60 or size_bytes > 1514:
        raise ValueError(f"size_bytes must be in 60..1514 (got {size_bytes})")
    if dst_ip not in ALLOWED_VICTIM_IPS:
        raise ValueError(f"dst_ip {dst_ip!r} is outside ALLOWED_VICTIM_IPS")

    if kind == "arp":
        body = struct.pack(
            "!HHBBH6s4s6s4s",
            1, 0x0800, 6, 4, 1,
            src_mac_b, socket.inet_aton(src_ip), b"\x00" * 6, socket.inet_aton(dst_ip),
        )
        return (dst_mac_b + src_mac_b + b"\x08\x06" + body).ljust(size_bytes, b"\x00")

    if kind in ("tcp", "udp"):
        if sport is None:
            sport = choose_ephemeral_sport(rng)
        if enforce_safe_sport and (sport < MIN_EPHEMERAL_SPORT or sport in REFLECTION_PORTS):
            raise ValueError(f"sport {sport} violates non-reflection ephemeral policy (>=32768)")

    ident = rng.randint(0, 0xFFFF)
    ttl = 64
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    eth = dst_mac_b + src_mac_b + b"\x08\x00"

    if kind == "tcp":
        if tcp_flags == 0 or (tcp_flags & 0x03) == 0x03 or (tcp_flags & 0x06) == 0x06:
            raise ValueError(f"invalid TCP flags 0x{tcp_flags:02x}")
        payload_len = max(0, size_bytes - 54)
        payload = b"P" * payload_len
        seq_v = rng.randint(1, 0xFFFFFFFF) if seq is None else (seq & 0xFFFFFFFF)
        tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq_v, ack & 0xFFFFFFFF, 5 << 4, tcp_flags, 65535, 0, 0)
        tcp_seg = bytearray(tcp_hdr + payload)
        ip_tot = 20 + len(tcp_seg)
        ip_hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_tot, ident, 0, ttl, 6, 0, src_b, dst_b))
        struct.pack_into("!H", ip_hdr, 10, frames.checksum(ip_hdr))
        pseudo = src_b + dst_b + struct.pack("!BBH", 0, 6, len(tcp_seg))
        struct.pack_into("!H", tcp_seg, 16, frames.checksum(pseudo + bytes(tcp_seg)))
        raw = eth + bytes(ip_hdr) + bytes(tcp_seg)
        return raw.ljust(size_bytes, b"\x00")

    if kind == "udp":
        udp_len = max(8, size_bytes - 34)
        payload = b"U" * (udp_len - 8)
        udp_seg = bytearray(struct.pack("!HHHH", sport, dport, udp_len, 0) + payload)
        ip_tot = 20 + len(udp_seg)
        ip_hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_tot, ident, 0, ttl, 17, 0, src_b, dst_b))
        struct.pack_into("!H", ip_hdr, 10, frames.checksum(ip_hdr))
        pseudo = src_b + dst_b + struct.pack("!BBH", 0, 17, len(udp_seg))
        struct.pack_into("!H", udp_seg, 6, frames.checksum(pseudo + bytes(udp_seg)) or 0xFFFF)
        return eth + bytes(ip_hdr) + bytes(udp_seg)

    if kind == "icmp":
        icmp_payload = b"I" * max(0, size_bytes - 42)
        icmp_seg = bytearray(struct.pack("!BBHHH", 8, 0, 0, 1, rng.randint(0, 0xFFFF)) + icmp_payload)
        struct.pack_into("!H", icmp_seg, 2, frames.checksum(icmp_seg))
        ip_tot = 20 + len(icmp_seg)
        ip_hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_tot, ident, 0, ttl, 1, 0, src_b, dst_b))
        struct.pack_into("!H", ip_hdr, 10, frames.checksum(ip_hdr))
        return eth + bytes(ip_hdr) + bytes(icmp_seg)

    raise ValueError(f"unsupported frame kind {kind!r}")


def promote_udp_5tuples(
    tuples: list[tuple[str, int, str, int]],
    send_recv_fn,
    *,
    now_ns_fn=time.monotonic_ns,
    deadline_s: float = 5.0,
) -> list[dict]:
    """Run the exact 2-RTT echo handshake per UDP 5-tuple to achieve HS_ACTIVE_BIT in bpf/pktpath.h.

    pktpath.h state transitions:
      Fwd#1 -> UDP_FIRST -> Rev#1 -> UDP_REPLIED -> Fwd#2 -> UDP_SECOND -> Rev#2 -> HS_ACTIVE_BIT (120s TTL)
    Raises RuntimeError if any 5-tuple fails to complete both round-trips within `deadline_s` (5s).
    """
    promoted = []
    deadline_ns = int(deadline_s * 1_000_000_000)
    for idx, (src_ip, sport, dst_ip, dport) in enumerate(tuples):
        if sport < MIN_EPHEMERAL_SPORT or sport in REFLECTION_PORTS:
            raise ValueError(f"UDP 5-tuple sport {sport} violates non-reflection policy")
        t0 = now_ns_fn()
        state = "UDP_FIRST"
        for rtt in (1, 2):
            probe = f"lapis-v4-udp-promote-{idx}-rtt{rtt}".encode("ascii")
            reply = send_recv_fn((src_ip, sport, dst_ip, dport), probe)
            now = now_ns_fn()
            if now - t0 > deadline_ns:
                raise RuntimeError(f"UDP 2-RTT promotion exceeded {deadline_s}s TTL for {(src_ip, sport, dst_ip, dport)}")
            if reply != probe:
                raise RuntimeError(f"UDP echo mismatch on RTT {rtt} for {(src_ip, sport, dst_ip, dport)} (state={state})")
            state = "UDP_REPLIED" if rtt == 1 else "HS_ACTIVE_BIT"
        promoted_at = now_ns_fn()
        promoted.append({
            "src_ip": src_ip,
            "sport": int(sport),
            "dst_ip": dst_ip,
            "dport": int(dport),
            "state": state,
            "rtts": 2,
            "promoted_at_ns": promoted_at,
            "deadline_ns": promoted_at + ASSOC_TTL_NS,
            "keepalive_due_ns": promoted_at + KEEPALIVE_REFRESH_NS,
        })
    return promoted


def needs_keepalive(tuple_state: dict, now_ns: int) -> bool:
    """Return True when a promoted UDP 5-tuple should trigger UDP_SEEN refresh (< 60s before expiry)."""
    return int(now_ns) >= int(tuple_state["keepalive_due_ns"])


def mark_keepalive_refreshed(tuple_state: dict, now_ns: int) -> None:
    """Update deadline and next keepalive timestamp after an echo reply triggers UDP_SEEN."""
    tuple_state["deadline_ns"] = int(now_ns) + ASSOC_TTL_NS
    tuple_state["keepalive_due_ns"] = int(now_ns) + KEEPALIVE_REFRESH_NS


def run_paced_loop(
    timeline: list[dict],
    send_batch_fn,
    *,
    mono=time.monotonic_ns,
    wall=time.time_ns,
    sleep=time.sleep,
    lead_ns: int = 100_000_000,
    max_credit_ns: float = MAX_PACING_CREDIT_NS,
    max_batch: int = 32,
) -> dict:
    """Execute a 1 Hz timeline with bounded-credit (floor_due) rate pacing.

    `send_batch_fn(sec_entry, count, sec_tx_so_far) -> (sent_count, sent_bytes)`.
    Returns detailed per-second and campaign-level pacing fidelity metrics.
    """
    if not timeline:
        raise ValueError("timeline must not be empty")
    for entry in timeline:
        if entry["target_pps"] <= 0:
            raise ValueError(f"timeline target_pps must be > 0 (got {entry['target_pps']})")

    w0 = wall()
    m0 = mono()
    start_mono = m0 + int(lead_ns)
    start_wall = w0 + int(lead_ns)

    while True:
        now = mono()
        if now >= start_mono:
            break
        rem = start_mono - now
        if rem > 1_500_000:
            sleep((rem - 1_000_000) / 1e9)
        elif sleep is not time.sleep:
            sleep(rem / 1e9)

    per_second = []
    tot_target = 0
    tot_tx = 0
    tot_bytes = 0
    tot_errors = 0
    max_abs_drift = 0.0
    max_late_ns = 0
    total_clamped = 0

    for sec_idx, entry in enumerate(timeline):
        sec_start = start_mono + sec_idx * 1_000_000_000
        sec_end = sec_start + 1_000_000_000
        target_pps = int(entry["target_pps"])
        interval_ns_per_pkt = 1_000_000_000.0 / float(target_pps)
        batch_sz = min(max_batch, max(1, target_pps // 100))
        effective_credit_ns = min(float(max_credit_ns), max(2_000_000.0, 1.25 * batch_sz * interval_ns_per_pkt))
        sec_tx = 0
        sec_bytes = 0
        sec_err = 0
        sec_clamped = 0
        next_due = float(max(sec_start, mono()))
        last_send_ns = 0
        last_step_cnt = batch_sz

        while True:
            now = mono()
            if now >= sec_end or sec_tx >= target_pps:
                break
            due_ns = int(next_due)
            if last_send_ns > 0:
                # Cap post-stall catch-up to <= 1.12x offered rate (note: a 300ms OS freeze at
                # 4000 pps inherently leaves 5 empty 62.5ms sub-windows, driving raw_burst>=4915
                # -> brief M_SUSPECT without ever triggering M_ATTACK).
                min_catchup_due = int(last_send_ns + (last_step_cnt * interval_ns_per_pkt) / 1.12)
                if due_ns < min_catchup_due:
                    due_ns = min_catchup_due
            if due_ns >= sec_end:
                break
            rem = due_ns - now
            if rem > 1_500_000:
                sleep_ns = min(rem - 1_000_000, sec_end - now)
                if sleep_ns > 0:
                    sleep(sleep_ns / 1e9)
            while True:
                now = mono()
                if now >= due_ns or now >= sec_end:
                    break
                if sleep is not time.sleep:
                    step_ns = min(due_ns - now, sec_end - now)
                    if step_ns > 0:
                        sleep(step_ns / 1e9)
            if now >= sec_end:
                break

            late = max(0, int(now - next_due))
            if late > max_late_ns:
                max_late_ns = late

            cnt = min(batch_sz, target_pps - sec_tx)
            pre_send = now
            rc, nbytes = send_batch_fn(entry, cnt, sec_tx)
            post_send = mono()
            actual = int(rc) if rc > 0 else 0
            sec_tx += actual
            sec_bytes += int(nbytes)
            if rc <= 0:
                sec_err += 1

            step_cnt = max(1, actual if actual > 0 else cnt)
            # Anchor start-to-start rate cap at pre_send for normal batches so send_batch_fn
            # execution latency does not systematically add to batch_interval/1.12 and cause
            # underdelivery; anchor at post_send only if an OS stall (>=50ms) occurred mid-send.
            last_send_ns = post_send if (post_send - pre_send) >= 50_000_000 else pre_send
            last_step_cnt = step_cnt
            raw_next = next_due + step_cnt * interval_ns_per_pkt
            floor_due = float(post_send) - effective_credit_ns
            if floor_due > raw_next:
                next_due = floor_due
                sec_clamped += 1
            else:
                next_due = raw_next

        # Align smoothly to sec_end if target_pps completed early
        rem_sec = sec_end - mono()
        if rem_sec > 0:
            if sleep is not time.sleep:
                sleep(rem_sec / 1e9)
            elif rem_sec > 1_500_000:
                sleep((rem_sec - 1_000_000) / 1e9)

        drift_pct = 100.0 * (sec_tx - target_pps) / float(target_pps)
        max_abs_drift = max(max_abs_drift, abs(drift_pct))
        tot_target += target_pps
        tot_tx += sec_tx
        tot_bytes += sec_bytes
        tot_errors += sec_err
        total_clamped += sec_clamped
        per_second.append({
            "t_s": entry["t_s"],
            "phase": entry["phase"],
            "target_pps": target_pps,
            "tx_packets": sec_tx,
            "tx_bytes": sec_bytes,
            "drift_pct": round(drift_pct, 3),
            "send_errors": sec_err,
            "credit_clamped": sec_clamped,
        })

    end_mono = mono()
    elapsed_s = max(1e-9, (end_mono - start_mono) / 1e9)
    mean_target = tot_target / float(len(timeline))
    achieved_pps = tot_tx / elapsed_s
    overall_drift_pct = 100.0 * (achieved_pps - mean_target) / float(max(1e-9, mean_target))
    return {
        "start_mono_ns": start_mono,
        "end_mono_ns": end_mono,
        "start_wall_ns": start_wall,
        "duration_s": round(elapsed_s, 4),
        "planned_packets": tot_target,
        "tx_packets": tot_tx,
        "tx_bytes": tot_bytes,
        "mean_target_pps": round(mean_target, 2),
        "achieved_pps": round(achieved_pps, 2),
        "offered_pps_drift_pct": round(overall_drift_pct, 3),
        "max_abs_drift_pct": round(max_abs_drift, 3),
        "max_late_ns": max_late_ns,
        "credit_clamped_events": total_clamped,
        "send_errors": tot_errors,
        "per_second": per_second,
    }


def _verify_frame_invariants(pkt: bytes, kind: str) -> None:
    if len(pkt) < 60:
        raise AssertionError(f"frame length {len(pkt)} < 60")
    if kind == "arp":
        if pkt[12:14] != b"\x08\x06":
            raise AssertionError("invalid ARP ethertype")
        return
    if pkt[12:15] != b"\x08\x00\x45":
        raise AssertionError("invalid IPv4 header")
    if frames.checksum(pkt[14:34]) != 0:
        raise AssertionError("non-zero IPv4 checksum")
    ip_tot = struct.unpack_from("!H", pkt, 16)[0]
    if kind == "tcp":
        sport = struct.unpack_from("!H", pkt, 34)[0]
        if sport < MIN_EPHEMERAL_SPORT or sport in REFLECTION_PORTS:
            raise AssertionError(f"unsafe TCP sport {sport}")
        flags = pkt[47]
        if flags == 0 or (flags & 0x03) == 0x03 or (flags & 0x06) == 0x06:
            raise AssertionError(f"invalid TCP flags 0x{flags:02x}")
        pseudo = pkt[26:34] + struct.pack("!BBH", 0, 6, ip_tot - 20)
        if frames.checksum(pseudo + pkt[34:14 + ip_tot]) != 0:
            raise AssertionError("non-zero TCP checksum")
    elif kind == "udp":
        sport = struct.unpack_from("!H", pkt, 34)[0]
        if sport < MIN_EPHEMERAL_SPORT or sport in REFLECTION_PORTS:
            raise AssertionError(f"unsafe UDP sport {sport}")
        pseudo = pkt[26:34] + struct.pack("!BBH", 0, 17, ip_tot - 20)
        if frames.checksum(pseudo + pkt[34:14 + ip_tot]) not in (0, 0xFFFF):
            raise AssertionError("non-zero UDP checksum")
    elif kind == "icmp":
        if frames.checksum(pkt[34:14 + ip_tot]) != 0:
            raise AssertionError("non-zero ICMP checksum")


def run_dry_run(args) -> dict:
    """Offline timeline + sample frame/checksum validation without root or NIC transmission."""
    validate_params(
        args.regime,
        pps=args.pps,
        peak_pps=args.peak_pps,
        warmup_s=args.warmup_s,
        sustain_s=args.sustain_s,
        recovery_s=args.recovery_s,
        l3_rate=args.l3_rate,
        dst_ip=args.dst_ip,
        transport=args.transport,
    )
    timeline = build_regime_timeline(
        args.regime,
        pps=args.pps,
        peak_pps=args.peak_pps,
        warmup_s=args.warmup_s,
        sustain_s=args.sustain_s,
        recovery_s=args.recovery_s,
        l3_rate=args.l3_rate,
        seed=args.seed,
    )
    rng = random.Random(args.seed)
    smac = b"\x02\x24\x11\x0a\x00\x32"
    dmac = frames.mac_bytes(args.dst_mac)
    checked_frames = 0
    for phase in ("warmup", "sustain", "recovery"):
        phase_entries = [e for e in timeline if e["phase"] == phase]
        if not phase_entries:
            continue
        sample_entry = phase_entries[len(phase_entries) // 2]
        proto = sample_entry["proto"]
        sz = sample_size_for_weights(rng, sample_entry["sz_weights"])
        if sample_entry["attack_frac"] > 0:
            atk_ip = SAFE_LAB_IPS[0]
            pkt_atk = build_frame(
                rng, proto, smac, dmac, atk_ip, args.dst_ip, 60 if proto == "tcp" else sz,
                tcp_flags=0x02, dport=HTTP_PORT if proto == "tcp" else UDP_ECHO_PORTS[0],
            )
            _verify_frame_invariants(pkt_atk, proto)
            checked_frames += 1
        if proto != "tcp":
            ben_ip = SAFE_LAB_IPS[1]
            pkt_ben = build_frame(
                rng, proto, smac, dmac, ben_ip, args.dst_ip, sz,
                tcp_flags=0x02, dport=UDP_ECHO_PORTS[0],
            )
            _verify_frame_invariants(pkt_ben, proto)
            checked_frames += 1
        else:
            # Benign TCP uses socket-level HTTP/1.1 keep-alive (never raw unestablished 0x18)
            req = build_http_request(sz)
            assert req.startswith(b"GET /1k.bin HTTP/1.1\r\n") and req.endswith(b"\r\n\r\n")
            checked_frames += 1

    phases_summary = {}
    for ph in ("warmup", "sustain", "recovery"):
        rows = [e for e in timeline if e["phase"] == ph]
        if rows:
            phases_summary[ph] = {
                "seconds": len(rows),
                "min_target_pps": min(r["target_pps"] for r in rows),
                "max_target_pps": max(r["target_pps"] for r in rows),
                "max_attack_frac": max(r["attack_frac"] for r in rows),
            }

    return {
        "mode": "dry_run",
        "regime": args.regime,
        "seed": args.seed,
        "total_seconds": len(timeline),
        "target_pps": args.pps,
        "l3_rate": args.l3_rate,
        "checked_frames": checked_frames,
        "checksum_ok": True,
        "phases": phases_summary,
        "planned_packets": sum(r["target_pps"] for r in timeline),
        "timeline": timeline,
    }


class BatchQuotaPlanner:
    """Deterministic Bresenham-style fractional accumulator for per-batch attack packet counts."""

    def __init__(self) -> None:
        self._accum = 0.0
        self._in_attack = False

    def snapshot(self) -> tuple[float, bool]:
        return self._accum, self._in_attack

    def restore(self, snap: tuple[float, bool]) -> None:
        self._accum, self._in_attack = snap

    def allocate(self, count: int, attack_frac: float, proto: str) -> tuple[int, int]:
        if count <= 0:
            return 0, 0
        if proto != "tcp" or attack_frac <= 0.0:
            self._accum = 0.0
            self._in_attack = False
            return 0, count
        if not self._in_attack:
            self._accum = 0.5
            self._in_attack = True
        self._accum += float(count) * float(attack_frac)
        atk_cnt = min(count, int(math.floor(self._accum + 1e-12)))
        self._accum -= atk_cnt
        return atk_cnt, count - atk_cnt

    def allocate_coupled(self, actual_ben: int, attack_frac: float) -> int:
        """Allocate attack packets strictly proportional to actual_ben transmitted."""
        if actual_ben <= 0 or attack_frac <= 0.0:
            return 0
        if attack_frac >= 1.0:
            return actual_ben
        if not self._in_attack:
            self._accum = 0.5
            self._in_attack = True
        ratio = float(attack_frac) / (1.0 - float(attack_frac))
        self._accum += float(actual_ben) * ratio
        atk_cnt = int(math.floor(self._accum + 1e-12))
        self._accum -= atk_cnt
        return atk_cnt


class PacedBatchSender:
    """Couples attack SYN emission to achieved benign HTTP TX so backpressure never skews attack_frac."""

    def __init__(
        self,
        *,
        quota: BatchQuotaPlanner,
        rng: random.Random,
        send_atk_fn,
        http_pool=None,
        udp_pool=None,
    ) -> None:
        self.quota = quota
        self.rng = rng
        self.send_atk_fn = send_atk_fn
        self.http_pool = http_pool
        self.udp_pool = udp_pool
        self.udp_cursor = 0
        self._http_backpressured = False

    def send_batch(self, entry: dict, count: int, _sec_tx: int = 0) -> tuple[int, int]:
        atk_frac = float(entry["attack_frac"])
        proto = entry["proto"]
        snap = self.quota.snapshot()
        atk_cnt, ben_cnt = self.quota.allocate(count, atk_frac, proto)
        sent = 0
        nbytes = 0
        actual_ben = 0

        # Execute benign TX first so HTTP BlockingIOError backpressure cannot leave
        # uncoupled raw SYN emissions inflating attack_frac toward 100%.
        for _ in range(ben_cnt):
            sz = sample_size_for_weights(self.rng, entry["sz_weights"])
            if proto == "udp" and self.udp_pool is not None:
                b_sent = self.udp_pool.send_datagram(sz, self.udp_cursor)
                self.udp_cursor += 1
                if b_sent > 0:
                    nbytes += b_sent
                    sent += 1
                    actual_ben += 1
            elif proto == "tcp" and self.http_pool is not None:
                s_pkts, s_bytes = self.http_pool.send_request(sz, entry["src_count"])
                if s_pkts > 0:
                    sent += s_pkts
                    nbytes += s_bytes
                    actual_ben += s_pkts
            else:
                raise RuntimeError(
                    f"disallowed unestablished raw benign transport for proto={proto!r} "
                    "(benign TCP requires _HttpKeepAlivePool; benign UDP requires _PromotedUdpPool)"
                )

        if proto == "tcp" and 0.0 < atk_frac < 1.0:
            if ben_cnt > 0:
                if actual_ben == 0:
                    self.quota.restore(snap)
                    atk_cnt = 0
                    self._http_backpressured = True
                elif actual_ben < ben_cnt:
                    self.quota.restore(snap)
                    atk_cnt = min(32, self.quota.allocate_coupled(actual_ben, atk_frac))
                    self._http_backpressured = False
                else:
                    self._http_backpressured = False
            elif self._http_backpressured:
                self.quota.restore(snap)
                atk_cnt = 0

        if atk_cnt > 0:
            atk_cnt = min(32, atk_cnt)
            rc = int(self.send_atk_fn(atk_cnt))
            if rc > 0:
                sent += rc
                nbytes += rc * 60

        return sent, nbytes


@lru_cache(maxsize=256)
def build_http_request(target_wire_bytes: int) -> bytes:
    """Build an HTTP/1.1 keep-alive GET request calibrated for L2+IP+TCP wire bins.

    Accounts for 14B Ethernet + 20B IPv4 + 32B TCP (with 12B RFC 7323 timestamps = 66B;
    54B without timestamps) so bin 6 (<=1400B) never spills into bin 7 (>1400B) and
    bin 7 targets always stay >1400B. Note: the shortest valid HTTP/1.1 GET request is
    37B (91..103B on wire -> bin 1 <=128B); kernel TCP ACKs cover bin 0/1 naturally.
    """
    if target_wire_bytes <= 121:
        return MIN_HTTP_REQ
    if target_wire_bytes <= 1400:
        pad_len = max(1, min(4096, int(target_wire_bytes) - len(_HTTP_PAD_PREFIX) - len(_HTTP_PAD_SUFFIX) - TCP_WIRE_HDR_TS))
    else:
        pad_len = max(1, min(4096, int(target_wire_bytes) - len(_HTTP_PAD_PREFIX) - len(_HTTP_PAD_SUFFIX) - TCP_WIRE_HDR_NOTS))
    return _HTTP_PAD_PREFIX + (b"A" * pad_len) + _HTTP_PAD_SUFFIX


class _HttpKeepAlivePool:
    """Non-blocking pipelined HTTP/1.1 keep-alive workers sending GET /1k.bin sized for szh[8]."""

    def __init__(self, dst_ip: str, port: int, src_ips: tuple[str, ...], rng: random.Random):
        self.dst_ip = dst_ip
        self.port = port
        self.src_ips = src_ips
        self.rng = rng
        self._conns: list[tuple[socket.socket, str, int]] = []

    def _open_conn(self, src_ip: str) -> tuple[socket.socket, str, int]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(1.0)
            s.bind((src_ip, 0))
            s.connect((self.dst_ip, self.port))
            s.setblocking(False)
            return s, src_ip, 0
        except Exception:
            try:
                s.close()
            except OSError:
                pass
            raise

    def _drain_nonblocking(self, sock: socket.socket) -> bool:
        """Drain pending HTTP responses non-blocking; return False if peer closed (EOF)."""
        for _ in range(8):
            try:
                chunk = sock.recv(8192)
                if not chunk:
                    return False
            except BlockingIOError:
                return True
            except OSError:
                return False
        return True

    def send_request(self, target_wire_bytes: int, src_limit: int) -> tuple[int, int]:
        pool_ips = self.src_ips[:max(1, min(src_limit, len(self.src_ips)))]
        src_ip = pool_ips[self.rng.randrange(len(pool_ips))]
        conn_idx = None
        for idx, (_, sip, used) in enumerate(self._conns):
            if sip == src_ip and used < 2000:  # v2 nginx permits 10,000 keep-alive requests
                conn_idx = idx
                break
        if conn_idx is None:
            if len(self._conns) >= 32:
                old_s, _, _ = self._conns.pop(0)
                self._safe_close_sock(old_s)
            try:
                sock, sip, used = self._open_conn(src_ip)
            except OSError:
                return 0, 0
            self._conns.append((sock, sip, used))
            conn_idx = len(self._conns) - 1

        sock, sip, used = self._conns[conn_idx]
        if not self._drain_nonblocking(sock):
            self._safe_close_sock(sock)
            self._conns.pop(conn_idx)
            try:
                sock, sip, used = self._open_conn(src_ip)
            except OSError:
                return 0, 0
            self._conns.append((sock, sip, used))
            conn_idx = len(self._conns) - 1

        req = build_http_request(target_wire_bytes)
        try:
            sock.sendall(req)
            self._drain_nonblocking(sock)
            self._conns[conn_idx] = (sock, sip, used + 1)
            return 1, len(req) + TCP_WIRE_HDR_TS
        except BlockingIOError:
            # sendall() may have transmitted partial HTTP/1.1 bytes; close & evict to prevent framing desync.
            self._safe_close_sock(sock)
            self._conns.pop(conn_idx)
            return 0, 0
        except OSError:
            self._safe_close_sock(sock)
            self._conns.pop(conn_idx)
            try:
                sock, sip, _ = self._open_conn(src_ip)
                sock.sendall(req)
                self._conns.append((sock, sip, 1))
                return 1, len(req) + TCP_WIRE_HDR_TS
            except (BlockingIOError, OSError):
                self._safe_close_sock(sock)
                return 0, 0

    def _safe_close_sock(self, sock: socket.socket, drain_timeout_s: float = 0.05) -> None:
        """Drain unread bytes and send TCP FIN (shutdown SHUT_WR) before close to avoid peer RST."""
        try:
            self._drain_nonblocking(sock)
            shutdown = getattr(sock, "shutdown", None)
            if shutdown is not None:
                shutdown(socket.SHUT_WR)
            fileno = getattr(sock, "fileno", None)
            if drain_timeout_s > 0.0 and fileno is not None:
                deadline = time.monotonic() + drain_timeout_s
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        break
                    rlist, _, _ = select.select([sock], [], [], rem)
                    if not rlist:
                        break
                    if not self._drain_nonblocking(sock):
                        break
            else:
                self._drain_nonblocking(sock)
        except (OSError, ValueError):
            pass
        try:
            sock.close()
        except OSError:
            pass

    def close(self, drain_timeout_s: float = 0.25) -> None:
        pending: list[socket.socket] = []
        for sock, _, _ in self._conns:
            try:
                self._drain_nonblocking(sock)
                shutdown = getattr(sock, "shutdown", None)
                if shutdown is not None:
                    shutdown(socket.SHUT_WR)
            except OSError:
                pass
            if getattr(sock, "fileno", None) is not None:
                pending.append(sock)
            else:
                try:
                    sock.close()
                except OSError:
                    pass

        if pending and drain_timeout_s > 0.0:
            deadline = time.monotonic() + drain_timeout_s
            while pending:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                try:
                    rlist, _, _ = select.select(pending, [], [], rem)
                except (OSError, ValueError):
                    break
                if not rlist:
                    break
                for s in rlist:
                    if not self._drain_nonblocking(s):
                        pending.remove(s)
                        try:
                            s.close()
                        except OSError:
                            pass

        for sock in pending:
            try:
                sock.close()
            except OSError:
                pass
        self._conns.clear()


class _PromotedUdpPool:
    """2-RTT promoted UDP echo sockets on Node 3 ports 9000..9002 with non-blocking keepalive."""

    def __init__(self, dst_ip: str, src_ips: tuple[str, ...], rng: random.Random, n_tuples: int = 16):
        self.dst_ip = dst_ip
        self.rng = rng
        self.sockets: list[tuple[socket.socket, dict]] = []
        tuples = []
        sock_map: dict[tuple[str, int, str, int], socket.socket] = {}
        opened: list[socket.socket] = []
        try:
            for i in range(n_tuples):
                sip = src_ips[i % len(src_ips)]
                dport = UDP_ECHO_PORTS[i % len(UDP_ECHO_PORTS)]
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                opened.append(s)
                s.settimeout(2.0)
                s.bind((sip, 0))
                sport = s.getsockname()[1]
                if sport < MIN_EPHEMERAL_SPORT or sport in REFLECTION_PORTS:
                    s.close()
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    opened.append(s)
                    s.settimeout(2.0)
                    sport = choose_ephemeral_sport(rng)
                    s.bind((sip, sport))
                s.connect((dst_ip, dport))
                t = (sip, sport, dst_ip, dport)
                tuples.append(t)
                sock_map[t] = s

            def _send_recv(t, payload):
                s = sock_map[t]
                s.sendall(payload)
                return s.recv(2048)

            states = promote_udp_5tuples(tuples, _send_recv)
            for t, st in zip(tuples, states):
                s = sock_map[t]
                s.setblocking(False)
                self.sockets.append((s, st))
        except BaseException:
            for sock in opened:
                sock.close()
            raise

    def send_datagram(self, target_wire_bytes: int, idx: int) -> int:
        s, st = self.sockets[idx % len(self.sockets)]
        now = time.monotonic_ns()
        payload_len = max(16, min(1450, target_wire_bytes - 42))
        payload = b"V" * payload_len
        if needs_keepalive(st, now):
            st["keepalive_pending"] = True
        try:
            s.sendall(payload)
        except (BlockingIOError, TimeoutError, OSError):
            return 0
        # Non-blocking echo drain so M_ATTACK drops never freeze or crash the generator
        got_reply = False
        for _ in range(4):
            try:
                data = s.recv(2048)
                if data:
                    got_reply = True
                else:
                    break
            except (BlockingIOError, TimeoutError, OSError):
                break
        if got_reply and (st.get("keepalive_pending") or needs_keepalive(st, now)):
            mark_keepalive_refreshed(st, time.monotonic_ns())
            st["keepalive_pending"] = False
        return payload_len + 42

    def close(self) -> None:
        for s, _ in self.sockets:
            try:
                s.close()
            except OSError:
                pass
        self.sockets.clear()


def run_live(args) -> dict:
    """Execute live paced RFC 9411 generation on Node 1 lab interface."""
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed")
    if os.geteuid() != 0:
        raise SystemExit("Live transmission requires root privileges (run via sudo -n)")
    validate_params(
        args.regime,
        pps=args.pps,
        peak_pps=args.peak_pps,
        warmup_s=args.warmup_s,
        sustain_s=args.sustain_s,
        recovery_s=args.recovery_s,
        l3_rate=args.l3_rate,
        dst_ip=args.dst_ip,
        transport=args.transport,
    )
    node1_gen.assert_lab_tx_safe(args.iface, [args.dst_ip], isolated_confirmed=args.isolated_confirmed)
    src_mac = Path("/sys/class/net", args.iface, "address").read_text().strip()
    src_mac_b = frames.mac_bytes(src_mac)
    dst_mac_b = frames.mac_bytes(args.dst_mac)

    timeline = build_regime_timeline(
        args.regime,
        pps=args.pps,
        peak_pps=args.peak_pps,
        warmup_s=args.warmup_s,
        sustain_s=args.sustain_s,
        recovery_s=args.recovery_s,
        l3_rate=args.l3_rate,
        seed=args.seed,
    )
    rng = random.Random(args.seed)

    http_pool = None
    udp_pool = None
    raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    try:
        raw_sock.bind((args.iface, 0))
        node1_gen.enable_qdisc_bypass(raw_sock)
        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16 << 20)
        raw_fd = raw_sock.fileno()

        # Prebuild attack SYN frame pool (SAFE_LAB_IPS) for sendmmsg
        atk_pool_size = 256
        atk_frames = [
            build_frame(
                rng, "tcp", src_mac_b, dst_mac_b,
                SAFE_LAB_IPS[i % 24], args.dst_ip, 60,
                tcp_flags=0x02, dport=HTTP_PORT,
            )
            for i in range(atk_pool_size)
        ]
        atk_bufs = [ctypes.create_string_buffer(p, len(p)) for p in atk_frames]
        atk_iovs = (_Iovec * atk_pool_size)()
        for i, b in enumerate(atk_bufs):
            atk_iovs[i].iov_base = ctypes.cast(b, ctypes.c_void_p)
            atk_iovs[i].iov_len = len(atk_frames[i])
        atk_msgs = (_Mmsghdr * 32)()
        for i in range(32):
            atk_msgs[i].msg_hdr.msg_name = None
            atk_msgs[i].msg_hdr.msg_namelen = 0
            atk_msgs[i].msg_hdr.msg_iov = ctypes.pointer(atk_iovs[i])
            atk_msgs[i].msg_hdr.msg_iovlen = 1
            atk_msgs[i].msg_hdr.msg_control = None
            atk_msgs[i].msg_hdr.msg_controllen = 0
            atk_msgs[i].msg_hdr.msg_flags = 0
            atk_msgs[i].msg_len = 0

        promoted_tuples = 0
        if args.regime == "verified_udp_slow_ramp":
            udp_pool = _PromotedUdpPool(args.dst_ip, CGNAT_UDP_BOT_IPS, rng, n_tuples=16)
            promoted_tuples = len(udp_pool.sockets)
        else:
            http_pool = _HttpKeepAlivePool(args.dst_ip, HTTP_PORT, CROWD_BENIGN_IPS, rng)

        atk_cursor = 0

        def _send_atk_raw(n_atk: int) -> int:
            nonlocal atk_cursor
            for i in range(n_atk):
                idx = (atk_cursor + i) % atk_pool_size
                atk_msgs[i].msg_hdr.msg_iov = ctypes.pointer(atk_iovs[idx])
                atk_msgs[i].msg_hdr.msg_iovlen = 1
            atk_cursor = (atk_cursor + n_atk) % atk_pool_size
            return _LIBC.sendmmsg(raw_fd, atk_msgs, n_atk, 0)

        batch_sender = PacedBatchSender(
            quota=BatchQuotaPlanner(),
            rng=rng,
            send_atk_fn=_send_atk_raw,
            http_pool=http_pool,
            udp_pool=udp_pool,
        )

        host_before = node1_gen.read_host_metrics()
        lead_ns = max(0, args.start_ns - time.monotonic_ns()) if args.start_ns else 100_000_000
        stats = run_paced_loop(timeline, batch_sender.send_batch, lead_ns=lead_ns)
    finally:
        if http_pool is not None:
            http_pool.close()
        if udp_pool is not None:
            udp_pool.close()
        raw_sock.close()
    host_after = node1_gen.read_host_metrics()

    if args.regime in ("low_and_slow_ramp", "pulsing_on_off_evasion"):
        attacker_ips = list(SAFE_LAB_IPS[:24])
    elif args.regime == "verified_udp_slow_ramp":
        attacker_ips = list(CGNAT_UDP_BOT_IPS)
    else:
        attacker_ips = []
    return {
        "mode": "live",
        "regime": args.regime,
        "iface": args.iface,
        "dst_ip": args.dst_ip,
        "seed": args.seed,
        "target_pps": args.pps,
        "warmup_s": args.warmup_s,
        "sustain_s": args.sustain_s,
        "recovery_s": args.recovery_s,
        "l3_rate": args.l3_rate,
        "promoted_udp_5tuples": promoted_tuples,
        "attacker_ips": attacker_ips,
        **stats,
        "host_before": host_before,
        "host_after": host_after,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--regime", choices=REGIMES, required=True)
    p.add_argument("--pps", type=float, default=600.0, help="Base target PPS (must be > 0)")
    p.add_argument("--peak-pps", type=float, default=None, help="Optional peak PPS override (> 0)")
    p.add_argument("--warmup-s", type=float, default=60.0)
    p.add_argument("--sustain-s", type=float, default=300.0)
    p.add_argument("--recovery-s", type=float, default=60.0)
    p.add_argument("--l3-rate", type=int, default=1000)
    p.add_argument("--iface", default=env.get_env("LAPIS_NODE1_IFACE", ""))
    p.add_argument("--dst-mac", default=env.get_env("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"))
    p.add_argument("--dst-ip", default=env.get_env("LAPIS_VIP_V4", env.get_env("LAPIS_PROTECTED_IP", "198.18.20.10")))
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--transport", choices=("auto", "raw", "socket"), default="auto")
    p.add_argument("--start-ns", type=int, default=None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--isolated-confirmed", action="store_true")
    p.add_argument("--out", default=None)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.dry_run:
        res = run_dry_run(args)
        if args.out:
            save(args.out, res)
        print(json.dumps({
            "mode": res["mode"],
            "regime": res["regime"],
            "total_seconds": res["total_seconds"],
            "planned_packets": res["planned_packets"],
            "checked_frames": res["checked_frames"],
            "checksum_ok": res["checksum_ok"],
            "phases": res["phases"],
        }))
        return 0
    res = run_live(args)
    if args.out:
        save(args.out, res)
    print(json.dumps({
        "mode": res["mode"],
        "regime": res["regime"],
        "tx_packets": res["tx_packets"],
        "achieved_pps": res["achieved_pps"],
        "offered_pps_drift_pct": res["offered_pps_drift_pct"],
        "max_abs_drift_pct": res["max_abs_drift_pct"],
        "send_errors": res["send_errors"],
        "attacker_ips": res.get("attacker_ips", []),
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())

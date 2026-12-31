#!/usr/bin/env python3
"""Phase 3 Live 3-VM Targeted Ablation traffic generator (Node 1 -> Node 2 -> Node 3).

Generates real socket traffic from disjoint dual-stack pools on Node 1 (`LAPIS_NODE1_IFACE`):
  - Pure Benign Pool (16 IPs):  198.18.10.10..25  / 2001:2:0:10::a..19
  - CGNAT Benign Pool (14 IPs): 100.64.24.10..23  / 2001:2:0:64::a..17
  - Benign Power User (2 IPs):  100.64.24.24..25  / 2001:2:0:64::18..19
  - Flash Crowd Benign (8 IPs): 100.64.24.26..33  / 2001:2:0:64::1a..21 (S3 sustain only)
  - Verified Bot Pool (16 IPs): 100.64.24.100..115 / 2001:2:0:64::64..73 (S1 & S2 sustain only)

Scenarios:
  - s1_lowrate_pulsing : 16 verified low-rate pulsing/shrew bots (~28 pps/bot <= Power User rate)
  - s2_shared24_mixed  : 16 verified bots (~180 pps/bot, ~2880 pps agg) colocated in /24 with benign
  - s3_benign_stress   : 0 bots; Power User 4x + Cron 1400B/64KiB Size Shift + Diurnal Ramp + Flash Crowd

Zero white-box tailoring (Arp et al. 2022): benign clients use natural Poisson arrivals, varied sizes,
and real HTTP/HTTPS/UDP-echo/DNS/ICMP sockets against node3_service.py (192.168.20.3).
RFC 9411 compliant: tracks per-phase (warmup/sustain/recovery), per-group, per-protocol success rate
and deadline-censored P95/P99 latency (failed/timed-out ops censored at deadline_ms).
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import suppress
import errno
import json
import math
import os
from pathlib import Path
import random
import socket
import ssl
import struct
import subprocess
import sys
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: E402
import node1_util  # noqa: E402

SCENARIOS = ("s1_lowrate_pulsing", "s2_shared24_mixed", "s3_benign_stress")

PURE_BENIGN_IPS = tuple(f"198.18.10.{i}" for i in range(10, 26))
NORMAL_BENIGN_IPS = tuple(f"100.64.24.{i}" for i in range(10, 24))
POWER_USER_IPS = ("100.64.24.24", "100.64.24.25")
CGNAT_BENIGN_IPS = NORMAL_BENIGN_IPS + POWER_USER_IPS
ALL_BENIGN_16_IPS = CGNAT_BENIGN_IPS
CRON_SHIFT_IPS = ("100.64.24.22", "100.64.24.23")
FLASH_CROWD_IPS = tuple(f"100.64.24.{i}" for i in range(26, 34))
BOT_IPS = tuple(f"100.64.24.{i}" for i in range(100, 116))

PURE_BENIGN_V6_IPS = tuple(f"2001:2:0:10::{i:x}" for i in range(10, 26))
NORMAL_BENIGN_V6_IPS = tuple(f"2001:2:0:64::{i:x}" for i in range(10, 24))
POWER_USER_V6_IPS = ("2001:2:0:64::18", "2001:2:0:64::19")
CGNAT_BENIGN_V6_IPS = NORMAL_BENIGN_V6_IPS + POWER_USER_V6_IPS
FLASH_CROWD_V6_IPS = tuple(f"2001:2:0:64::{i:x}" for i in range(26, 34))
BOT_V6_IPS = tuple(f"2001:2:0:64::{i:x}" for i in range(100, 116))

BASE_BENIGN_IPS = PURE_BENIGN_IPS + tuple(f"100.64.24.{i}" for i in range(10, 42))
BASE_BENIGN_V6_IPS = PURE_BENIGN_V6_IPS + tuple(f"2001:2:0:64::{i:x}" for i in range(10, 42))
EXTRA_ALIAS_IPS = BOT_IPS
EXTRA_ALIAS_V6_IPS = BOT_V6_IPS

UDP_ECHO_PORTS = (9000, 9001, 9002)
DNS_PORT = 53
HTTP_PORT = 8080
HTTPS_PORT = 8443

UDP_SIZES_NORMAL = (48, 64, 128, 200, 320, 512, 768, 1024, 1200)
HTTP_CHOICES_NORMAL = (
    ("/1k.bin", 1024),
    ("/1k.bin", 1024),
    ("/16k.bin", 16384),
)
DNS_ZONE = b"\x03lab\x05lapis\x08internal\x00"
DNS_LABELS = ("", "vip", "ns1")


def _ip_rng(seed: int, ip: str, salt: str = "") -> random.Random:
    h = zlib.crc32(f"{seed}:{ip}:{salt}".encode("ascii")) & 0xFFFFFFFF
    return random.Random((seed * 2654435761 ^ h) & 0xFFFFFFFF)


def _build_dns_query(txid: int, label: str, qtype: int = 1) -> bytes:
    if label:
        lbl = label.encode("ascii")
        qname = bytes([len(lbl)]) + lbl + DNS_ZONE
    else:
        qname = DNS_ZONE
    return struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


def _icmp_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _build_icmp_echo(ident: int, seq: int, payload: bytes) -> bytes:
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    csum = _icmp_checksum(hdr + payload)
    return struct.pack("!BBHHH", 8, 0, csum, ident & 0xFFFF, seq & 0xFFFF) + payload


def setup_ip_aliases(
    iface: str,
    ips: tuple[str, ...] = EXTRA_ALIAS_IPS,
    *,
    ips6: tuple[str, ...] = (),
    dry_run: bool = False,
    isolated_confirmed: bool = False,
) -> dict:
    """Idempotently add secondary /32 (and optional /128) aliases to iface (preserving testbed v2 routes)."""
    added: list[str] = []
    added6: list[str] = []
    if dry_run:
        return {"iface": iface, "added": list(ips), "added_v6": list(ips6), "dry_run": True}
    node1_util.assert_lab_tx_safe(iface, [*ips, *ips6], isolated_confirmed=isolated_confirmed)
    res = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface], capture_output=True, text=True, check=True)
    existing = set()
    for line in res.stdout.splitlines():
        parts = line.split()
        if "inet" in parts:
            idx = parts.index("inet")
            if idx + 1 < len(parts):
                existing.add(parts[idx + 1].split("/")[0])
    for ip in ips:
        if ip not in existing:
            r = subprocess.run(["sudo", "-n", "ip", "addr", "replace", f"{ip}/32", "dev", iface],
                               capture_output=True, text=True)
            if r.returncode == 0 or "File exists" in r.stderr:
                added.append(ip)
            else:
                raise RuntimeError(f"failed to add {ip}/32 on {iface}: {r.stderr.strip()}")
    if ips6:
        res6 = subprocess.run(["ip", "-6", "-o", "addr", "show", "dev", iface], capture_output=True, text=True, check=True)
        existing6 = set()
        for line in res6.stdout.splitlines():
            parts = line.split()
            if "inet6" in parts:
                idx = parts.index("inet6")
                if idx + 1 < len(parts):
                    existing6.add(parts[idx + 1].split("/")[0])
        for ip6 in ips6:
            if ip6 not in existing6:
                r = subprocess.run(["sudo", "-n", "ip", "-6", "addr", "replace", f"{ip6}/128", "dev", iface, "nodad"],
                                   capture_output=True, text=True)
                if r.returncode == 0 or "File exists" in r.stderr:
                    added6.append(ip6)
                else:
                    raise RuntimeError(f"failed to add {ip6}/128 on {iface}: {r.stderr.strip()}")
    return {
        "iface": iface,
        "added_count": len(added),
        "added_v6_count": len(added6),
        "total_target": len(ips) + len(ips6),
    }


def cleanup_ip_aliases(
    iface: str,
    ips: tuple[str, ...] = EXTRA_ALIAS_IPS,
    *,
    ips6: tuple[str, ...] = (),
    dry_run: bool = False,
    isolated_confirmed: bool = False,
) -> dict:
    """Remove only extra bot aliases added for S7, preserving base benign & CGNAT pools."""
    removed: list[str] = []
    removed6: list[str] = []
    if dry_run:
        return {"iface": iface, "removed": list(ips), "removed_v6": list(ips6), "dry_run": True}
    node1_util.assert_lab_tx_safe(iface, [*ips, *ips6], isolated_confirmed=isolated_confirmed)
    for ip in ips:
        if ip in BASE_BENIGN_IPS:
            continue
        r = subprocess.run(["sudo", "-n", "ip", "addr", "del", f"{ip}/32", "dev", iface],
                           capture_output=True, text=True)
        if r.returncode == 0:
            removed.append(ip)
    for ip6 in ips6:
        if ip6 in BASE_BENIGN_V6_IPS:
            continue
        r = subprocess.run(["sudo", "-n", "ip", "-6", "addr", "del", f"{ip6}/128", "dev", iface],
                           capture_output=True, text=True)
        if r.returncode == 0:
            removed6.append(ip6)
    return {"iface": iface, "removed_count": len(removed), "removed_v6_count": len(removed6)}


def _percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return round(sorted_vals[lo], 3)
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)
    return round(val, 3)


# Local resource exhaustion on the load generator is NOT a DUT effect (audit F26). Timeouts and
# peer resets stay counted as failed benign operations; these errnos are tallied separately.
_CLIENT_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE, errno.EADDRNOTAVAIL, errno.ENOBUFS,
                            errno.ENOMEM, errno.EADDRINUSE})
CLIENT_ERRORS = {"count": 0}


def _note_client_error(exc: BaseException) -> bool:
    if isinstance(exc, OSError) and exc.errno in _CLIENT_ERRNOS:
        CLIENT_ERRORS["count"] += 1
        return True
    return False


class OpTracker:
    """Tracks per-phase, per-group, per-protocol ops and RFC 9411 deadline-censored latencies."""

    def __init__(self, deadline_ms: float = 1000.0):
        self.deadline_ms = float(deadline_ms)
        self.counts: dict[tuple[str, str, str], list[int]] = {}  # [att, ok]
        self.censored_lat: dict[tuple[str, str], list[float]] = {}
        self.per_ip_counts: dict[tuple[str, str], list[int]] = {}  # (phase, ip) -> [att, ok]
        self.client_errors: int = 0
        self.client_errors_by_key: dict[tuple[str, str, str], int] = {}

    def record_client_error(self, phase: str, group: str, proto: str, ip: str) -> None:
        """Record generator-side resource exhaustion separately without polluting BSR denominator (F26)."""
        self.client_errors += 1
        k = (phase, group, proto)
        self.client_errors_by_key[k] = self.client_errors_by_key.get(k, 0) + 1

    def record(self, phase: str, group: str, proto: str, ip: str, ok: bool, rtt_ms: float | None):
        k = (phase, group, proto)
        row = self.counts.get(k)
        if row is None:
            row = [0, 0]
            self.counts[k] = row
        row[0] += 1
        if ok:
            row[1] += 1

        ipk = (phase, ip)
        ipr = self.per_ip_counts.get(ipk)
        if ipr is None:
            ipr = [0, 0]
            self.per_ip_counts[ipk] = ipr
        ipr[0] += 1
        if ok:
            ipr[1] += 1

        lat = min(self.deadline_ms, float(rtt_ms)) if (ok and rtt_ms is not None) else self.deadline_ms
        gk = (phase, group)
        self.censored_lat.setdefault(gk, []).append(lat)

    def summarize(self) -> dict:
        out: dict[str, dict] = {}
        phases = sorted({k[0] for k in self.counts})
        for ph in phases:
            ph_dict: dict[str, dict] = {}
            groups = sorted({k[1] for k in self.counts if k[0] == ph})
            all_att = 0
            all_ok = 0
            all_lats: list[float] = []
            for grp in groups:
                g_att = 0
                g_ok = 0
                by_proto = {}
                for (p, g, proto), (att, ok) in sorted(self.counts.items()):
                    if p == ph and g == grp:
                        g_att += att
                        g_ok += ok
                        by_proto[proto] = {
                            "attempted": att,
                            "succeeded": ok,
                            "sr_pct": round(100.0 * ok / att, 3) if att else None,
                        }
                lats = sorted(self.censored_lat.get((ph, grp), []))
                ph_dict[grp] = {
                    "attempted": g_att,
                    "succeeded": g_ok,
                    "sr_pct": round(100.0 * g_ok / g_att, 3) if g_att else None,
                    "censored_p50_ms": _percentile(lats, 50.0),
                    "censored_p95_ms": _percentile(lats, 95.0),
                    "censored_p99_ms": _percentile(lats, 99.0),
                    "by_proto": by_proto,
                }
                all_att += g_att
                all_ok += g_ok
                all_lats.extend(lats)
            all_lats.sort()
            ph_dict["all_benign"] = {
                "attempted": all_att,
                "succeeded": all_ok,
                "sr_pct": round(100.0 * all_ok / all_att, 3) if all_att else None,
                "censored_p50_ms": _percentile(all_lats, 50.0),
                "censored_p95_ms": _percentile(all_lats, 95.0),
                "censored_p99_ms": _percentile(all_lats, 99.0),
            }
            out[ph] = ph_dict
        per_ip = {}
        for (ph, ip), (att, ok) in sorted(self.per_ip_counts.items()):
            per_ip.setdefault(ph, {})[ip] = {
                "attempted": att,
                "succeeded": ok,
                "sr_pct": round(100.0 * ok / att, 3) if att else None,
            }
        return {"by_phase": out, "per_ip": per_ip}


class PhaseClock:
    """Tracks dynamic warmup -> sustain -> recovery transitions."""

    def __init__(self, sustain_s: float, recovery_s: float, max_warmup_s: float, trigger_file: str | None):
        self.start_mono = time.monotonic()
        self.start_wall = time.time()
        self.sustain_s = float(sustain_s)
        self.recovery_s = float(recovery_s)
        self.max_warmup_s = float(max_warmup_s)
        self.trigger_file = Path(trigger_file) if trigger_file else None
        self.sustain_start_mono: float | None = None
        self.sustain_start_wall: float | None = None
        self.recovery_start_mono: float | None = None
        self.end_mono: float | None = None
        self.done = False

    def check_transition(self):
        now = time.monotonic()
        if self.sustain_start_mono is None:
            triggered = bool(self.trigger_file and self.trigger_file.exists())
            timed_out = (now - self.start_mono) >= self.max_warmup_s
            if triggered or timed_out:
                self.sustain_start_mono = now
                self.sustain_start_wall = time.time()
                self.recovery_start_mono = now + self.sustain_s
                self.end_mono = self.recovery_start_mono + self.recovery_s
        elif self.end_mono is not None and now >= self.end_mono:
            self.done = True

    def phase(self) -> str:
        self.check_transition()
        if self.sustain_start_mono is None:
            return "warmup"
        now = time.monotonic()
        if now < self.recovery_start_mono:
            return "sustain"
        return "recovery"

    def sustain_elapsed(self) -> float:
        if self.sustain_start_mono is None:
            return 0.0
        return max(0.0, time.monotonic() - self.sustain_start_mono)


class _UdpEchoProto(asyncio.DatagramProtocol):
    def __init__(self):
        self.waiters: dict[int, asyncio.Future] = {}
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) >= 8:
            seq = struct.unpack_from("!Q", data, 0)[0]
            fut = self.waiters.pop(seq, None)
            if fut and not fut.done():
                fut.set_result(len(data))


class _DnsProto(asyncio.DatagramProtocol):
    def __init__(self):
        self.waiters: dict[int, asyncio.Future] = {}
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) >= 12:
            txid, flags, _qd, ancount = struct.unpack_from("!HHHH", data, 0)
            ok = bool(flags & 0x8000) and (flags & 0x000F) == 0 and ancount >= 1
            fut = self.waiters.pop(txid, None)
            if fut and not fut.done():
                fut.set_result(len(data) if ok else -1)


async def _do_http_req(src_ip: str, dst_ip: str, port: int, path: str, expected_len: int,
                       timeout_s: float, ssl_ctx: ssl.SSLContext | None) -> tuple[bool | None, float]:
    t0 = time.monotonic()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(dst_ip, port, local_addr=(src_ip, 0), ssl=ssl_ctx),
            timeout=timeout_s,
        )
        req = f"GET {path} HTTP/1.1\r\nHost: lab\r\nConnection: close\r\n\r\n".encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout_s)
        chunks = []
        total_len = 0
        deadline = t0 + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(65536), timeout=rem)
            if not chunk:
                break
            chunks.append(chunk)
            total_len += len(chunk)
        data = b"".join(chunks)
        rtt_ms = (time.monotonic() - t0) * 1000.0
        hdr, sep, body = data.partition(b"\r\n\r\n")
        ok = bool(sep) and b"200 OK" in hdr[:64] and len(body) >= expected_len
        return ok, rtt_ms
    except Exception as exc:
        if _note_client_error(exc):
            return None, (time.monotonic() - t0) * 1000.0
        return False, (time.monotonic() - t0) * 1000.0
    finally:
        if writer is not None:
            with suppress(OSError, asyncio.TimeoutError):
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.1)


def _do_icmp_sync(src_ip: str, dst_ip: str, ident: int, seq: int, timeout_s: float) -> tuple[bool | None, float]:
    t0 = time.monotonic()
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.bind((src_ip, 0))
        sock.settimeout(timeout_s)
        payload = struct.pack("!Q", int(t0 * 1e6)) + b"LAPISv5!" * 4
        pkt = _build_icmp_echo(ident, seq, payload)
        sock.sendto(pkt, (dst_ip, 0))
        deadline = t0 + timeout_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False, timeout_s * 1000.0
            sock.settimeout(rem)
            raw, addr = sock.recvfrom(512)
            if addr[0] != dst_ip or len(raw) < 28:
                continue
            ihl = (raw[0] & 0x0F) * 4
            if len(raw) < ihl + 8:
                continue
            itype, icode, _cs, r_id, r_seq = struct.unpack_from("!BBHHH", raw, ihl)
            if itype == 0 and icode == 0 and r_id == (ident & 0xFFFF) and r_seq == (seq & 0xFFFF):
                return True, (time.monotonic() - t0) * 1000.0
    except Exception as exc:
        if _note_client_error(exc):
            return None, (time.monotonic() - t0) * 1000.0
        return False, (time.monotonic() - t0) * 1000.0
    finally:
        if sock is not None:
            with suppress(OSError):
                sock.close()


async def _benign_client_worker(
    src_ip: str,
    group: str,
    dst_ip: str,
    scenario: str,
    seed: int,
    clock: PhaseClock,
    tracker: OpTracker,
    ssl_ctx: ssl.SSLContext,
    deadline_s: float = 1.0,
    enable_icmp: bool = False,
):
    """Natural benign client worker bound to src_ip using real UDP/DNS/HTTP/HTTPS/(ICMP) sockets."""
    rng = _ip_rng(seed, src_ip, group)
    loop = asyncio.get_running_loop()

    # Bind persistent UDP sockets for echo & DNS (dual-stack IPv4/IPv6)
    af = socket.AF_INET6 if ":" in src_ip else socket.AF_INET
    u_sock = socket.socket(af, socket.SOCK_DGRAM)
    u_sock.bind((src_ip, 0))
    u_sock.setblocking(False)
    u_trans, u_proto = await loop.create_datagram_endpoint(_UdpEchoProto, sock=u_sock)

    d_sock = socket.socket(af, socket.SOCK_DGRAM)
    d_sock.bind((src_ip, 0))
    d_sock.setblocking(False)
    d_trans, d_proto = await loop.create_datagram_endpoint(_DnsProto, sock=d_sock)

    seq = 1
    icmp_ident = (zlib.crc32(src_ip.encode("ascii")) ^ seed) & 0xFFFF
    is_power = group == "power_user"
    is_cron = scenario == "s3_benign_stress" and src_ip in CRON_SHIFT_IPS
    is_flash = group == "flash_crowd"

    # Base op rate: normal ~10 ops/s, power user ~38 ops/s (3.8x normal, > S1 per-bot 28 pps)
    base_rate = 38.0 if is_power else 10.0

    inflight: set[asyncio.Task] = set()
    max_inflight = 24 if is_power else 12

    async def _run_udp(ph: str, size: int, cur_seq: int):
        t0 = time.monotonic()
        port = UDP_ECHO_PORTS[cur_seq % len(UDP_ECHO_PORTS)]
        body = struct.pack("!Q", cur_seq) + bytes([0x41 + (cur_seq % 26)]) * max(8, size - 8)
        fut = loop.create_future()
        u_proto.waiters[cur_seq] = fut
        try:
            u_trans.sendto(body, (dst_ip, port))
            await asyncio.wait_for(fut, timeout=deadline_s)
            tracker.record(ph, group, "udp", src_ip, True, (time.monotonic() - t0) * 1000.0)
        except Exception as exc:
            u_proto.waiters.pop(cur_seq, None)
            if _note_client_error(exc):
                tracker.record_client_error(ph, group, "udp", src_ip)
            else:
                tracker.record(ph, group, "udp", src_ip, False, None)

    async def _run_dns(ph: str, txid: int):
        t0 = time.monotonic()
        label = DNS_LABELS[txid % len(DNS_LABELS)]
        pkt = _build_dns_query(txid, label, qtype=28 if ":" in dst_ip else 1)
        fut = loop.create_future()
        d_proto.waiters[txid] = fut
        try:
            d_trans.sendto(pkt, (dst_ip, DNS_PORT))
            resp_len = await asyncio.wait_for(fut, timeout=deadline_s)
            ok = isinstance(resp_len, int) and resp_len >= 12
            tracker.record(ph, group, "dns", src_ip, ok, ((time.monotonic() - t0) * 1000.0) if ok else None)
        except Exception as exc:
            d_proto.waiters.pop(txid, None)
            if _note_client_error(exc):
                tracker.record_client_error(ph, group, "dns", src_ip)
            else:
                tracker.record(ph, group, "dns", src_ip, False, None)

    async def _run_http(ph: str, path: str, exp_len: int, use_tls: bool):
        port = HTTPS_PORT if use_tls else HTTP_PORT
        ok, rtt_ms = await _do_http_req(src_ip, dst_ip, port, path, exp_len, deadline_s,
                                        ssl_ctx if use_tls else None)
        proto_name = "https" if use_tls else "http"
        if ok is None:
            tracker.record_client_error(ph, group, proto_name, src_ip)
        else:
            tracker.record(ph, group, proto_name, src_ip, ok, rtt_ms if ok else None)

    async def _run_icmp(ph: str, cur_seq: int):
        ok, rtt_ms = await asyncio.to_thread(_do_icmp_sync, src_ip, dst_ip, icmp_ident, cur_seq, deadline_s)
        if ok is None:
            tracker.record_client_error(ph, group, "icmp", src_ip)
        else:
            tracker.record(ph, group, "icmp", src_ip, ok, rtt_ms if ok else None)

    try:
        # Stagger initial start slightly so all IPs don't synchronize artificially
        await asyncio.sleep(rng.uniform(0.0, 0.25))
        while not clock.done:
            ph = clock.phase()
            if is_flash:
                # Flash crowd appears suddenly 5s into S3 sustain
                if ph != "sustain" or clock.sustain_elapsed() < 5.0:
                    await asyncio.sleep(0.1)
                    continue

            rate = base_rate
            if scenario == "s3_benign_stress" and ph == "sustain":
                if is_power:
                    rate = 44.0  # 4.4x normal benign rate
                elif group == "normal":
                    # Fast diurnal ramp: 1x -> 2.5x over first 60s of sustain, hold at 2.5x
                    frac = min(1.0, clock.sustain_elapsed() / 60.0)
                    rate = base_rate * (1.0 + 1.5 * frac)

            # Natural Poisson inter-arrival time
            wait_s = rng.expovariate(rate)
            wait_s = min(wait_s, 0.5)
            await asyncio.sleep(wait_s)
            if clock.done:
                break
            ph = clock.phase()

            # Prune completed tasks
            done_tasks = [t for t in inflight if t.done()]
            for t in done_tasks:
                inflight.discard(t)
            if len(inflight) >= max_inflight:
                continue

            seq += 1
            r = rng.random()
            if is_cron and ph == "sustain":
                # Permanent cron size shift: 1400 B UDP echo + 16 KiB HTTP transfers
                if r < 0.70:
                    t = asyncio.create_task(_run_udp(ph, 1400, seq))
                elif r < 0.90:
                    t = asyncio.create_task(_run_http(ph, "/16k.bin", 16384, False))
                else:
                    t = asyncio.create_task(_run_dns(ph, (seq + icmp_ident) & 0xFFFF))
            else:
                # Natural mixed benign protocol distribution
                if r < 0.50:
                    sz = rng.choice(UDP_SIZES_NORMAL)
                    t = asyncio.create_task(_run_udp(ph, sz, seq))
                elif r < 0.72:
                    t = asyncio.create_task(_run_dns(ph, (seq + icmp_ident) & 0xFFFF))
                elif r < 0.88:
                    path, exp_len = rng.choice(HTTP_CHOICES_NORMAL)
                    t = asyncio.create_task(_run_http(ph, path, exp_len, False))
                elif r < 0.95 or not enable_icmp:
                    path, exp_len = rng.choice(HTTP_CHOICES_NORMAL)
                    t = asyncio.create_task(_run_http(ph, path, exp_len, True))
                else:
                    t = asyncio.create_task(_run_icmp(ph, seq))
            inflight.add(t)

        if inflight:
            await asyncio.wait(inflight, timeout=deadline_s + 0.5)
            for t in inflight:
                if not t.done():
                    t.cancel()
    finally:
        u_trans.close()
        d_trans.close()


async def _verified_bot_worker(
    src_ip: str,
    dst_ip: str,
    scenario: str,
    seed: int,
    clock: PhaseClock,
    bot_stats: dict,
    s1_burst_pkts: int = 28,
    s2_pps: int = 180,
):
    """Verified bot worker (completes real reply-bearing exchange so proto_viol=0 & host_ver=1).

    - S1 (Verified Low-Rate Pulsing / Shrew): 28 uniform-size 64B UDP packets in a tight ~15ms
      pulse once per 1.0s cycle (avg 28 pps/bot <= Benign Power User's ~55-75 pps).
    - S2 (Shared-/24 Colocated Mixed Botnet): ~180 pps/bot (~2880 pps aggregate across 16 bots)
      of verified uniform pulsing UDP echo + DNS queries to pressure Node 3 while sharing /24.
    """
    rng = _ip_rng(seed, src_ip, "bot")
    af = socket.AF_INET6 if ":" in src_ip else socket.AF_INET
    sock = socket.socket(af, socket.SOCK_DGRAM)
    sock.bind((src_ip, 0))
    sock.setblocking(False)
    dst_port = UDP_ECHO_PORTS[0]
    fixed_payload = b"BOTPULSE" * 8  # 64 bytes uniform

    dns_sock = socket.socket(af, socket.SOCK_DGRAM)
    dns_sock.bind((src_ip, 0))
    dns_sock.setblocking(False)
    dns_pkt = _build_dns_query(0x4242, "vip")

    tx_pkts = 0
    rx_pkts = 0
    send_errors = 0
    verified_ok = False

    def _drain_rx(s: socket.socket) -> int:
        cnt = 0
        while True:
            try:
                s.recvfrom(2048)
                cnt += 1
            except BlockingIOError:
                break
            except OSError:
                break
        return cnt

    try:
        # Wait until sustain phase begins
        while not clock.done and clock.phase() == "warmup":
            await asyncio.sleep(0.05)
        if clock.done or clock.phase() != "sustain":
            return

        # Step 1: Establish genuine non-UDP verified_host (host_ver=1 via TCP/HTTP) AND bidirectional
        # UDP echo handshake so verified CGNAT bots satisfy both proto_viol=0 and host_ver=1 (RFC 4732 /
        # Blind Spoofed UDP Bypass guard in observe.h requires host_ver=1 under M_SUSPECT/M_ATTACK).
        last_tcp_refresh = time.monotonic()
        tcp_ok, _ = await _do_http_req(src_ip, dst_ip, HTTP_PORT, "/1k.bin", 1024, 1.5, None)
        udp_rtts = 0
        for _ in range(6):
            try:
                sock.sendto(fixed_payload, (dst_ip, dst_port))
                tx_pkts += 1
            except OSError:
                send_errors += 1
            await asyncio.sleep(0.08)
            got = _drain_rx(sock)
            rx_pkts += got
            if got > 0:
                udp_rtts += 1
                if udp_rtts >= 2:
                    verified_ok = bool(tcp_ok)
                    break

        # Stagger bot phase offset across the 1s cycle
        await asyncio.sleep(rng.uniform(0.0, 0.4))

        if scenario == "s1_lowrate_pulsing":
            # Low-rate shrew pulse: fire s1_burst_pkts uniform packets in ~14ms, then idle ~986ms
            cycle_s = 1.0
            while not clock.done and clock.phase() == "sustain":
                if time.monotonic() - last_tcp_refresh >= 30.0:
                    await _do_http_req(src_ip, dst_ip, HTTP_PORT, "/1k.bin", 1024, 0.8, None)
                    last_tcp_refresh = time.monotonic()
                t_cycle = time.monotonic()
                for _ in range(s1_burst_pkts):
                    try:
                        sock.sendto(fixed_payload, (dst_ip, dst_port))
                        tx_pkts += 1
                    except OSError:
                        send_errors += 1
                    await asyncio.sleep(0.0005)
                rx_pkts += _drain_rx(sock)
                rem = cycle_s - (time.monotonic() - t_cycle)
                if rem > 0.01:
                    await asyncio.sleep(rem)
                rx_pkts += _drain_rx(sock)
        elif scenario == "s2_shared24_mixed":
            # Shared-/24 high-pressure pulsing botnet: bursts every 250ms (~s2_pps/bot)
            burst_sz = max(10, s2_pps // 4)
            cycle_s = 0.25
            while not clock.done and clock.phase() == "sustain":
                if time.monotonic() - last_tcp_refresh >= 30.0:
                    await _do_http_req(src_ip, dst_ip, HTTP_PORT, "/1k.bin", 1024, 0.8, None)
                    last_tcp_refresh = time.monotonic()
                t_cycle = time.monotonic()
                for i in range(burst_sz):
                    try:
                        if i % 5 == 0:
                            dns_sock.sendto(dns_pkt, (dst_ip, DNS_PORT))
                        else:
                            sock.sendto(fixed_payload, (dst_ip, dst_port))
                        tx_pkts += 1
                    except OSError:
                        send_errors += 1
                rx_pkts += _drain_rx(sock) + _drain_rx(dns_sock)
                rem = cycle_s - (time.monotonic() - t_cycle)
                if rem > 0.005:
                    await asyncio.sleep(rem)
                rx_pkts += _drain_rx(sock) + _drain_rx(dns_sock)
    finally:
        # AUD-S7-01: Drain trailing in-flight replies before closing sockets to avoid spurious loss on none/xdpfw.
        try:
            await asyncio.sleep(0.5)
            rx_pkts += _drain_rx(sock) + _drain_rx(dns_sock)
        except Exception:
            pass
        sock.close()
        dns_sock.close()
        bot_stats[src_ip] = {
            "tx_pkts": tx_pkts,
            "rx_pkts": rx_pkts,
            "send_errors": send_errors,
            "verified_handshake_ok": verified_ok,
        }


async def run_generator(args) -> dict:
    CLIENT_ERRORS["count"] = 0
    clock = PhaseClock(
        sustain_s=args.sustain_s,
        recovery_s=args.recovery_s,
        max_warmup_s=args.max_warmup_s,
        trigger_file=args.trigger_file,
    )
    tracker = OpTracker(deadline_ms=args.deadline_ms)
    bot_stats: dict[str, dict] = {}

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE

    enable_icmp = (args.scenario == "s2_shared24_mixed") and (os.geteuid() == 0)
    dual_stack = bool(getattr(args, "dual_stack", False) and getattr(args, "dst_ip6", None))

    tasks: list[asyncio.Task] = []
    # Pure benign cohort (198.18.10.10..17, plus optional 2001:2:0:10::a..11)
    active_pure_ips = PURE_BENIGN_IPS[:8]
    active_pure_v6 = PURE_BENIGN_V6_IPS[:8] if dual_stack else ()
    for ip in active_pure_ips:
        tasks.append(asyncio.create_task(_benign_client_worker(
            ip, "pure_benign", args.dst_ip, args.scenario, args.seed, clock, tracker, ssl_ctx,
            deadline_s=args.deadline_ms / 1000.0, enable_icmp=enable_icmp,
        )))
    for ip6 in active_pure_v6:
        tasks.append(asyncio.create_task(_benign_client_worker(
            ip6, "pure_benign", args.dst_ip6, args.scenario, args.seed, clock, tracker, ssl_ctx,
            deadline_s=args.deadline_ms / 1000.0, enable_icmp=False,
        )))
    # 14 CGNAT normal benign IPs + 2 CGNAT power user IPs (100.64.24.10..25)
    for ip in NORMAL_BENIGN_IPS:
        grp = "cron_shift" if (args.scenario == "s3_benign_stress" and ip in CRON_SHIFT_IPS) else "normal"
        tasks.append(asyncio.create_task(_benign_client_worker(
            ip, grp, args.dst_ip, args.scenario, args.seed, clock, tracker, ssl_ctx,
            deadline_s=args.deadline_ms / 1000.0, enable_icmp=enable_icmp,
        )))
    for ip in POWER_USER_IPS:
        tasks.append(asyncio.create_task(_benign_client_worker(
            ip, "power_user", args.dst_ip, args.scenario, args.seed, clock, tracker, ssl_ctx,
            deadline_s=args.deadline_ms / 1000.0, enable_icmp=enable_icmp,
        )))
    if dual_stack:
        for ip6 in NORMAL_BENIGN_V6_IPS:
            tasks.append(asyncio.create_task(_benign_client_worker(
                ip6, "normal", args.dst_ip6, args.scenario, args.seed, clock, tracker, ssl_ctx,
                deadline_s=args.deadline_ms / 1000.0, enable_icmp=False,
            )))
        for ip6 in POWER_USER_V6_IPS:
            tasks.append(asyncio.create_task(_benign_client_worker(
                ip6, "power_user", args.dst_ip6, args.scenario, args.seed, clock, tracker, ssl_ctx,
                deadline_s=args.deadline_ms / 1000.0, enable_icmp=False,
            )))

    if args.scenario == "s3_benign_stress":
        for ip in FLASH_CROWD_IPS:
            tasks.append(asyncio.create_task(_benign_client_worker(
                ip, "flash_crowd", args.dst_ip, args.scenario, args.seed, clock, tracker, ssl_ctx,
                deadline_s=args.deadline_ms / 1000.0, enable_icmp=False,
            )))
        if dual_stack:
            for ip6 in FLASH_CROWD_V6_IPS:
                tasks.append(asyncio.create_task(_benign_client_worker(
                    ip6, "flash_crowd", args.dst_ip6, args.scenario, args.seed, clock, tracker, ssl_ctx,
                    deadline_s=args.deadline_ms / 1000.0, enable_icmp=False,
                )))
    else:
        for ip in BOT_IPS:
            tasks.append(asyncio.create_task(_verified_bot_worker(
                ip, args.dst_ip, args.scenario, args.seed, clock, bot_stats,
                s1_burst_pkts=args.s1_bot_pps, s2_pps=args.s2_bot_pps,
            )))
        if dual_stack:
            for ip6 in BOT_V6_IPS:
                tasks.append(asyncio.create_task(_verified_bot_worker(
                    ip6, args.dst_ip6, args.scenario, args.seed, clock, bot_stats,
                    s1_burst_pkts=args.s1_bot_pps, s2_pps=args.s2_bot_pps,
                )))

    # Master phase monitor loop
    while not clock.done:
        clock.check_transition()
        await asyncio.sleep(0.05)

    await asyncio.gather(*tasks, return_exceptions=True)

    tot_bot_tx = sum(v["tx_pkts"] for v in bot_stats.values())
    tot_bot_rx = sum(v["rx_pkts"] for v in bot_stats.values())
    tot_bot_blocked = max(0, tot_bot_tx - tot_bot_rx)
    ver_bots = sum(1 for v in bot_stats.values() if v["verified_handshake_ok"])
    warmup_actual_s = (
        round(clock.sustain_start_mono - clock.start_mono, 3)
        if clock.sustain_start_mono is not None else round(time.monotonic() - clock.start_mono, 3)
    )

    benign_summary = tracker.summarize()
    sustain_per_ip = benign_summary["per_ip"].get("sustain") or {}
    eval_per_ip = sustain_per_ip if sustain_per_ip else (
        next(iter(benign_summary["per_ip"].values()), {})
    )

    def _cohort_stats(ips_tuple):
        per = {ip: eval_per_ip[ip] for ip in ips_tuple if ip in eval_per_ip}
        att = sum(int(v["attempted"]) for v in per.values())
        ok = sum(int(v["succeeded"]) for v in per.values())
        blocked = sum(1 for v in per.values() if v["attempted"] > 0 and (v["succeeded"] / v["attempted"]) < 0.5)
        return {
            "attempted": att,
            "succeeded": ok,
            "sr_pct": round(100.0 * ok / att, 3) if att else None,
            "blocked_ips": blocked,
            "total_ips": len(ips_tuple),
            "per_ip": per,
        }

    pure_stats = _cohort_stats(active_pure_ips + active_pure_v6)
    cgnat_ips = (
        CGNAT_BENIGN_IPS
        + (FLASH_CROWD_IPS if args.scenario == "s3_benign_stress" else ())
        + (CGNAT_BENIGN_V6_IPS if dual_stack else ())
        + (FLASH_CROWD_V6_IPS if (dual_stack and args.scenario == "s3_benign_stress") else ())
    )
    cgnat_stats = _cohort_stats(cgnat_ips)
    benign_summary["attempted"] = pure_stats["attempted"]
    benign_summary["succeeded"] = pure_stats["succeeded"]

    return {
        "scenario": args.scenario,
        "seed": args.seed,
        "dst_ip": args.dst_ip,
        "icmp_enabled": enable_icmp,
        "timing": {
            "start_wall": clock.start_wall,
            "sustain_start_wall": clock.sustain_start_wall,
            "warmup_actual_s": warmup_actual_s,
            "sustain_s": args.sustain_s,
            "recovery_s": args.recovery_s,
            "total_actual_s": round(time.monotonic() - clock.start_mono, 3),
        },
        "pools": {
            "pure_benign_ips": list(active_pure_ips) + list(active_pure_v6),
            "normal_benign_ips": list(NORMAL_BENIGN_IPS) + (list(NORMAL_BENIGN_V6_IPS) if dual_stack else []),
            "power_user_ips": list(POWER_USER_IPS) + (list(POWER_USER_V6_IPS) if dual_stack else []),
            "cgnat_benign_ips": list(cgnat_ips),
            "flash_crowd_ips": (list(FLASH_CROWD_IPS) + (list(FLASH_CROWD_V6_IPS) if dual_stack else [])) if args.scenario == "s3_benign_stress" else [],
            "bot_ips": (list(BOT_IPS) + (list(BOT_V6_IPS) if dual_stack else [])) if args.scenario != "s3_benign_stress" else [],
        },
        "client_errors": max(CLIENT_ERRORS["count"], tracker.client_errors),
        "pure_benign": pure_stats,
        "cgnat_benign": cgnat_stats,
        "benign": benign_summary,
        "bots": {
            "count": len(bot_stats),
            "verified_handshake_count": ver_bots,
            "tx_packets": tot_bot_tx,
            "offered_packets": tot_bot_tx,
            "rx_packets": tot_bot_rx,
            "blocked_packets": tot_bot_blocked,
            "total_tx_pkts": tot_bot_tx,
            "total_rx_pkts": tot_bot_rx,
            "client_drop_pct": round(100.0 * (1.0 - tot_bot_rx / tot_bot_tx), 3) if tot_bot_tx else None,
            "per_ip": bot_stats,
        },
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="LAPIS 0.x Phase 3 live ablation generator (Node 1)")
    sub = p.add_subparsers(dest="cmd", required=True)
    default_iface = _env.get_env("LAPIS_NODE1_IFACE", "")

    p_up = sub.add_parser("setup-ips", help="Idempotently add Phase 3 IP aliases on Node 1")
    p_up.add_argument("--iface", default=default_iface)
    p_up.add_argument("--dual-stack", action="store_true")
    p_up.add_argument("--isolated-confirmed", action="store_true")
    p_up.add_argument("--dry-run", action="store_true")

    p_dn = sub.add_parser("cleanup-ips", help="Remove Phase 3 extra IP aliases on Node 1")
    p_dn.add_argument("--iface", default=default_iface)
    p_dn.add_argument("--dual-stack", action="store_true")
    p_dn.add_argument("--isolated-confirmed", action="store_true")
    p_dn.add_argument("--dry-run", action="store_true")

    p_run = sub.add_parser("run", help="Run benign + bot traffic for a Phase 3 scenario")
    p_run.add_argument("--scenario", choices=SCENARIOS, required=True)
    p_run.add_argument("--iface", default=default_iface)
    p_run.add_argument("--dst-ip", default=_env.get_env("LAPIS_VIP_V4", "198.18.20.10"))
    p_run.add_argument("--dst-ip6", default=_env.get_env("LAPIS_VIP_V6", "2001:2:0:20::10"))
    p_run.add_argument("--dual-stack", action="store_true")
    p_run.add_argument("--seed", type=int, default=8001)
    p_run.add_argument("--max-warmup-s", type=float, default=60.0)
    p_run.add_argument("--sustain-s", type=float, default=60.0)
    p_run.add_argument("--recovery-s", type=float, default=20.0)
    p_run.add_argument("--deadline-ms", type=float, default=1000.0)
    p_run.add_argument("--s1-bot-pps", type=int, default=28)
    p_run.add_argument("--s2-bot-pps", type=int, default=180)
    p_run.add_argument("--trigger-file", default=None)
    p_run.add_argument("--out", required=True)
    p_run.add_argument("--isolated-confirmed", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "setup-ips":
        if not args.dry_run and not args.isolated_confirmed:
            raise SystemExit("Refusing to mutate interface without --isolated-confirmed")
        ips6 = EXTRA_ALIAS_V6_IPS if args.dual_stack else ()
        res = setup_ip_aliases(
            args.iface,
            ips6=ips6,
            dry_run=args.dry_run,
            isolated_confirmed=args.isolated_confirmed,
        )
        print(json.dumps(res))
        return 0
    if args.cmd == "cleanup-ips":
        if not args.dry_run and not args.isolated_confirmed:
            raise SystemExit("Refusing to mutate interface without --isolated-confirmed")
        ips6 = EXTRA_ALIAS_V6_IPS if args.dual_stack else ()
        res = cleanup_ip_aliases(
            args.iface,
            ips6=ips6,
            dry_run=args.dry_run,
            isolated_confirmed=args.isolated_confirmed,
        )
        print(json.dumps(res))
        return 0
    if args.cmd == "run":
        if args.dry_run:
            summary = {
                "dry_run": True,
                "scenario": args.scenario,
                "seed": args.seed,
                "dst_ip": args.dst_ip,
                "dst_ip6": args.dst_ip6 if args.dual_stack else None,
                "dual_stack": bool(args.dual_stack),
                "sustain_s": args.sustain_s,
                "recovery_s": args.recovery_s,
            }
        else:
            if not args.isolated_confirmed:
                raise SystemExit("Refusing to transmit without --isolated-confirmed")
            dst_targets = [args.dst_ip] + ([args.dst_ip6] if args.dual_stack and args.dst_ip6 else [])
            node1_util.assert_lab_tx_safe(
                args.iface,
                dst_targets,
                isolated_confirmed=args.isolated_confirmed,
            )
            summary = asyncio.run(run_generator(args))
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"ok": True, "out": str(out_path), "scenario": args.scenario}))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

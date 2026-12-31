#!/usr/bin/env python3
"""Multi-protocol benign warmup generator for LAPIS Tier-2B Micro-LODA baseline (AUD-10).

Runs on Node 1 across a disjoint /32 benign cohort (198.18.10.21..36, strictly excluding
the primary probe host 198.18.10.10) to avoid training-serving skew and data snooping.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import ssl
import struct
import sys
import time


def _dns_query(txid: int, is_v6: bool = False) -> bytes:
    hdr = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    q = b"\x03lab\x05lapis\x08internal\x00"
    qtype = 28 if is_v6 else 1
    return hdr + q + struct.pack("!HH", qtype, 1)


def _do_http(dst: str, ip: str, port: int, use_tls: bool, ssl_ctx: ssl.SSLContext, rng: random.Random,
             stats: dict[str, int]) -> bool:
    stats["http_tx"] += 1
    s = None
    af = socket.AF_INET6 if ":" in dst else socket.AF_INET
    try:
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(0.8)
        s.bind((ip, 0))
        s.connect((dst, port))
        if use_tls:
            s = ssl_ctx.wrap_socket(s, server_hostname="lab.lapis.internal")
        use_16k = rng.random() < 0.35
        path = "/16k.bin" if use_16k else "/1k.bin"
        want_body = 16384 if use_16k else 1024
        s.sendall(f"GET {path} HTTP/1.0\r\nHost: bench\r\n\r\n".encode())
        chunks = []
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
        hdr, sep, body = raw.partition(b"\r\n\r\n")
        if sep and b"200 OK" in hdr[:64] and len(body) == want_body:
            stats["http_ok"] += 1
            return True
        stats["http_err"] += 1
        return False
    except OSError:
        stats["http_err"] += 1
        return False
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def _do_udp(dst: str, ip: str, udp_ports: list[int], count: int, pause_udp_flag: str, rng: random.Random,
            stats: dict[str, int]) -> None:
    if os.path.exists(pause_udp_flag):
        return
    s = None
    af = socket.AF_INET6 if ":" in dst else socket.AF_INET
    try:
        s = socket.socket(af, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.bind((ip, 0))
        for _ in range(count):
            sz = rng.choice((128, 192, 256, 384))
            port = rng.choice(udp_ports)
            payload = os.urandom(sz)
            stats["udp_tx"] += 1
            s.sendto(payload, (dst, port))
            try:
                resp, _ = s.recvfrom(2048)
                if resp == payload:
                    stats["udp_ok"] += 1
                else:
                    stats["udp_err"] += 1
            except OSError:
                stats["udp_err"] += 1
            time.sleep(rng.uniform(0.010, 0.025))
    except OSError:
        stats["udp_err"] += 1
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def _do_dns(dst: str, ip: str, dns_port: int, txid: int, stats: dict[str, int]) -> bool:
    stats["dns_tx"] += 1
    s = None
    is_v6 = ":" in dst
    af = socket.AF_INET6 if is_v6 else socket.AF_INET
    try:
        s = socket.socket(af, socket.SOCK_DGRAM)
        s.settimeout(0.3)
        s.bind((ip, 0))
        s.sendto(_dns_query(txid, is_v6=is_v6), (dst, dns_port))
        resp, _ = s.recvfrom(1024)
        if len(resp) >= 12:
            rid, flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", resp[:12])
            if rid == (txid & 0xFFFF) and bool(flags & 0x8000) and (flags & 0x000F) == 0 and ancount >= 1:
                stats["dns_ok"] += 1
                return True
        stats["dns_err"] += 1
        return False
    except OSError:
        stats["dns_err"] += 1
        return False
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dst", required=True)
    ap.add_argument("--ips", required=True, help="Comma-separated disjoint benign source IPs")
    ap.add_argument("--dst6", default="", help="Optional IPv6 VIP destination for dual-stack warmup")
    ap.add_argument("--ips6", default="", help="Optional comma-separated disjoint benign IPv6 source IPs")
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--udp-ports", default="9000,9001,9002")
    ap.add_argument("--duration-s", type=float, default=70.0)
    ap.add_argument("--stop-flag", required=True)
    ap.add_argument("--pause-udp-flag", required=True)
    ap.add_argument("--seed", type=int, default=20261222)
    args = ap.parse_args()

    cohorts: list[tuple[str, str]] = [(args.dst, ip.strip()) for ip in args.ips.split(",") if ip.strip()]
    if args.dst6 and args.ips6:
        cohorts.extend((args.dst6, ip.strip()) for ip in args.ips6.split(",") if ip.strip())
    udp_ports = [int(p.strip()) for p in args.udp_ports.split(",") if p.strip()]
    rng = random.Random(args.seed)
    # Isolated RFC 2544 lab HTTPS endpoint uses an ephemeral self-signed testbed cert.
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE  # nosec B501

    stats = {"http_tx": 0, "http_ok": 0, "http_err": 0, "udp_tx": 0, "udp_ok": 0, "udp_err": 0, "dns_tx": 0, "dns_ok": 0, "dns_err": 0}
    end = time.monotonic() + max(1.0, float(args.duration_s))
    seq = 1
    # First pass: establish host_ver (TCP) on every warmup IP so UDP observations qualify cleanly.
    for dst, ip in cohorts:
        if os.path.exists(args.stop_flag):
            break
        _do_http(dst, ip, args.http_port, False, ssl_ctx, rng, stats)

    while time.monotonic() < end and not os.path.exists(args.stop_flag):
        order = list(cohorts)
        rng.shuffle(order)
        for dst, ip in order:
            if os.path.exists(args.stop_flag):
                break
            seq += 1
            r = rng.random()
            if r < 0.30:
                _do_udp(dst, ip, udp_ports, rng.randint(1, 3), args.pause_udp_flag, rng, stats)
                if rng.random() < 0.5:
                    _do_dns(dst, ip, args.dns_port, seq, stats)
                if os.path.exists(args.pause_udp_flag):
                    _do_http(dst, ip, args.http_port, False, ssl_ctx, rng, stats)
            elif r < 0.65:
                _do_http(dst, ip, args.http_port, False, ssl_ctx, rng, stats)
                if rng.random() < 0.4:
                    _do_udp(dst, ip, udp_ports, rng.randint(1, 2), args.pause_udp_flag, rng, stats)
            elif r < 0.85:
                _do_http(dst, ip, args.https_port, True, ssl_ctx, rng, stats)
                if rng.random() < 0.5:
                    _do_dns(dst, ip, args.dns_port, seq, stats)
            else:
                _do_dns(dst, ip, args.dns_port, seq, stats)
                _do_http(dst, ip, args.http_port, False, ssl_ctx, rng, stats)
        if not os.path.exists(args.stop_flag):
            time.sleep(rng.uniform(0.05, 0.20))
    total_ok = stats["http_ok"] + stats["udp_ok"] + stats["dns_ok"]
    total_tx = stats["http_tx"] + stats["udp_tx"] + stats["dns_tx"]
    print(json.dumps({"total_tx": total_tx, "total_ok": total_ok, **stats}), flush=True)
    if total_tx > 0 and total_ok == 0:
        print("ml_warmup: 0/total_tx succeeded", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

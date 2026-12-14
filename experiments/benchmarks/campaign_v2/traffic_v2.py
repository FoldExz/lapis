"""Bounded benign application probes and dual-stack lab packet generators for the evaluation VIPs."""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_NODE1_DIR = Path(__file__).resolve().parents[3] / "experiments" / "testbed" / "node1"
if str(_NODE1_DIR) not in sys.path:
    sys.path.insert(0, str(_NODE1_DIR))
import frames as lab_frames  # noqa: E402

VIP = {"ipv4": "198.18.20.10", "ipv6": "2001:2:0:20::10"}
BENIGN_SOURCE = {"ipv4": "198.18.10.10", "ipv6": "2001:2:0:10::10"}
DEFAULT_KNOWN_HOSTS = Path("/tmp/lapis_bench_known_hosts")
SERVICES = ("http", "https", "dns", "ssh", "udp_echo", "iperf3")
BENIGN_V4_POOL = tuple(f"198.18.10.{i}" for i in range(10, 74))
BENIGN_V6_POOL = tuple(f"2001:2:0:10::{i:x}" for i in range(10, 74))
CGNAT_BENIGN_V4_POOL = tuple(f"100.64.24.{i}" for i in range(10, 42))
CGNAT_BOT_V4_POOL = tuple(f"100.64.24.{i}" for i in range(100, 164))
REFLECTOR_V4_POOL = tuple(f"198.18.200.{i}" for i in range(1, 17))
REFLECTOR_V6_POOL = tuple(f"2001:2:0:c800::{i:x}" for i in range(1, 17))
BOTNET_V4_SAMPLE = tuple(f"198.19.1.{i}" for i in range(1, 65))
BOTNET_V6_SAMPLE = tuple(f"2001:2:0:a000::{i:x}" for i in range(1, 65))

IMIX_WEIGHTS = ((64, 7), (594, 4), (1518, 1))
IMIX_WEIGHTS_V6 = ((84, 7), (594, 4), (1518, 1))
VALID_ACL_ACTIONS = ("permit-inspect", "permit-bypass", "drop", "reject", "redirect")


def probe_commands(family, *, ssh_user, ssh_key, src_ip=None, known_hosts=DEFAULT_KNOWN_HOSTS):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", ssh_user):
        raise ValueError("invalid SSH user")
    target = VIP[family]
    src = src_ip or BENIGN_SOURCE[family]
    v6 = family == "ipv6"
    host = f"[{target}]" if v6 else target
    ip_flag = "-6" if v6 else "-4"
    curl = [
        "curl", ip_flag, "--interface", src, "--noproxy", "*",
        "--fail", "--silent", "--show-error", "--max-time", "3",
        "--write-out", "\nLAPIS_TIMING %{time_starttransfer} %{time_total}\n",
    ]
    return {
        "http": [*curl, f"http://{host}:8080/1k.bin"],
        "https": [*curl, "--insecure", f"https://{host}:8443/16k.bin"],
        "dns": ["dig", ip_flag, "-b", src, "+short", "+time=2", "+tries=1", f"@{target}",
                "lab.lapis.internal.", "AAAA" if v6 else "A"],
        "ssh": ["ssh", ip_flag, "-b", src, "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o",
                "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={known_hosts}",
                "-p", "2222", "-i", str(ssh_key), "-l", ssh_user,
                target, "printf LAPIS-BENCH-OK"],
        "iperf3": ["iperf3", ip_flag, "-B", src, "-c", target, "-p", "5201", "-t", "1", "-b", "1M", "-J"],
    }


def udp_echo(family, port, payload, *, src_ip=None):
    src = src_ip or BENIGN_SOURCE[family]
    with socket.socket(socket.AF_INET6 if family == "ipv6" else socket.AF_INET,
                       socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.bind((src, 0))
        client.connect((VIP[family], port))
        client.send(payload)
        return client.recv(4096) == payload


def probe_once(family, seed, ssh_user, ssh_key, *, src_ip=None, known_hosts=DEFAULT_KNOWN_HOSTS):
    commands = probe_commands(family, ssh_user=ssh_user, ssh_key=ssh_key,
                              src_ip=src_ip, known_hosts=known_hosts)
    rng = random.Random(seed)
    port = rng.choice((9000, 9001, 9002))
    payload = rng.getrandbits(128).to_bytes(16, "big")

    def measure(service):
        start = time.monotonic()
        result = {"service": service, "family": family, "attempted": 1}
        try:
            if service == "udp_echo":
                result["port"] = port
                ok = udp_echo(family, port, payload, src_ip=src_ip)
            else:
                proc = subprocess.run(commands[service], capture_output=True, check=True, timeout=5)
                output = proc.stdout
                if service in ("http", "https"):
                    body, timing = output.rsplit(b"\nLAPIS_TIMING ", 1)
                    ttfb_s, total_s = map(float, timing.split())
                    ok = body == (b"A" * 1024 if service == "http" else b"B" * 16384)
                    if ok:
                        result.update(ttfb_ms=ttfb_s * 1000, transfer_ms=total_s * 1000)
                elif service == "dns":
                    ok = bool(output.strip())
                elif service == "ssh":
                    ok = output == b"LAPIS-BENCH-OK"
                else:
                    report = json.loads(output)
                    ok = "error" not in report and report["end"]["sum_received"]["bytes"] > 0
                    result["report"] = report
            result["completed"] = int(ok)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
            is_timeout = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired))
            if service in ("http", "https") and isinstance(exc, subprocess.CalledProcessError):
                is_timeout = exc.returncode == 28
            result.update(completed=0, error=type(exc).__name__, timed_out=is_timeout)
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                err_txt = exc.stderr.decode("utf-8", errors="replace").strip()
                if err_txt:
                    result["error_detail"] = err_txt[:240]
        result["latency_ms"] = (time.monotonic() - start) * 1000 if result["completed"] else None
        return result

    with ThreadPoolExecutor(max_workers=len(SERVICES)) as pool:
        return list(pool.map(measure, SERVICES))


def run_probe_loop(families, duration_s, seed, ssh_user, ssh_key, *, interval_s=1.0,
                   probe_fn=probe_once, monotonic=time.monotonic, sleep=time.sleep,
                   known_hosts=DEFAULT_KNOWN_HOSTS, src_ips=None):
    """Run concurrent 6-service benign probes at 1-second buckets and aggregate metrics."""
    active_families = tuple(families)
    if not active_families or not set(active_families).issubset(VIP):
        raise ValueError("families must be a non-empty subset of ipv4/ipv6")
    if duration_s <= 0 or interval_s <= 0:
        raise ValueError("duration_s and interval_s must be positive")
    active_sources = dict(BENIGN_SOURCE)
    if src_ips:
        active_sources.update(src_ips)
    start = monotonic()
    start_wall = time.time()
    deadline = start + duration_s
    buckets = []
    service_latency = {svc: [] for svc in SERVICES}
    http_timings = {svc: {"ttfb": [], "transfer": []} for svc in ("http", "https")}
    service_timeouts = dict.fromkeys(SERVICES, 0)
    service_counts = {svc: [0, 0] for svc in SERVICES}
    attempted_total = 0
    completed_total = 0
    latest_iperf = None
    step = 0
    while True:
        tick_start = monotonic()
        if step > 0 and tick_start >= deadline:
            break
        tick_rows = []
        for idx, family in enumerate(active_families):
            if probe_fn is probe_once:
                rows = probe_fn(
                    family, seed + step * 31 + idx, ssh_user, ssh_key,
                    src_ip=active_sources[family], known_hosts=known_hosts,
                )
            else:
                rows = probe_fn(family, seed + step * 31 + idx, ssh_user, ssh_key)
            tick_rows.extend(rows)
        tick_attempted = sum(int(r.get("attempted", 1)) for r in tick_rows)
        tick_completed = sum(int(r.get("completed", 0)) for r in tick_rows)
        attempted_total += tick_attempted
        completed_total += tick_completed
        for row in tick_rows:
            svc = row.get("service")
            lat = row.get("latency_ms")
            if svc in service_counts:
                service_counts[svc][0] += int(row.get("attempted", 1))
                service_counts[svc][1] += int(row.get("completed", 0))
                service_timeouts[svc] += int(row.get("timed_out", False))
            timings = http_timings.get(svc)
            if timings is not None and row.get("ttfb_ms") is not None and row.get("transfer_ms") is not None:
                timings["ttfb"].append(row["ttfb_ms"])
                timings["transfer"].append(row["transfer_ms"])
            if svc in service_latency and lat is not None:
                service_latency[svc].append(float(lat))
            if svc == "iperf3" and isinstance(row.get("report"), dict):
                latest_iperf = row["report"]
        buckets.append({
            "time_s": round(max(0.0, tick_start - start), 3),
            "wall_s": round(time.time(), 3),
            "attempted": tick_attempted,
            "completed": tick_completed,
            "bsr_pct": (100.0 * tick_completed / tick_attempted) if tick_attempted else 0.0,
            "rows": tick_rows,
        })
        step += 1
        next_due = start + step * interval_s
        remaining = min(deadline, next_due) - monotonic()
        if remaining > 0 and next_due < deadline:
            sleep(remaining)
        elif next_due >= deadline:
            break
    per_service = {
        svc: {
            "attempted": att,
            "completed": comp,
            "timeouts": service_timeouts[svc],
            "bsr_pct": round(100.0 * comp / att, 3) if att else 0.0,
        }
        for svc, (att, comp) in service_counts.items()
    }
    return {
        "families": list(active_families),
        "start_wall_s": round(start_wall, 3),
        "duration_s": round(max(0.0, monotonic() - start), 3),
        "attempted": attempted_total,
        "completed": completed_total,
        "bsr_pct": (100.0 * completed_total / attempted_total) if attempted_total else 0.0,
        "per_service": per_service,
        "service_latency": {k: v for k, v in service_latency.items() if v},
        "http_timings": http_timings,
        "iperf_report": latest_iperf,
        "buckets": buckets,
    }


def _ipv4_header(proto, total_len, src_ip, dst_ip, *, ident=0, frag_off=0, ttl=64, dscp=0):
    tos = (int(dscp) & 0x3F) << 2
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, tos, total_len, ident & 0xFFFF, frag_off & 0xFFFF,
        ttl & 0xFF, proto & 0xFF, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return hdr[:10] + struct.pack("!H", lab_frames.checksum(hdr)) + hdr[12:]


def _ipv6_header(next_hdr, payload_len, src_ip, dst_ip, *, hop_limit=64, tc=0, flow_label=0):
    vtf = (6 << 28) | ((int(tc) & 0xFF) << 20) | (int(flow_label) & 0xFFFFF)
    return struct.pack(
        "!IHBB16s16s",
        vtf, payload_len & 0xFFFF, next_hdr & 0xFF, hop_limit & 0xFF,
        socket.inet_pton(socket.AF_INET6, src_ip),
        socket.inet_pton(socket.AF_INET6, dst_ip),
    )


def _udp_checksum_v4(src_ip, dst_ip, udp_pkt):
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 17, len(udp_pkt))
    return lab_frames.checksum(pseudo + udp_pkt) or 0xFFFF


def _l4_checksum_v6(src_ip, dst_ip, next_hdr, payload):
    pseudo = (
        socket.inet_pton(socket.AF_INET6, src_ip)
        + socket.inet_pton(socket.AF_INET6, dst_ip)
        + struct.pack("!IHBB", len(payload), 0, 0, next_hdr)
    )
    return lab_frames.checksum(pseudo + payload) or 0xFFFF


def build_frame_sweep_packet(family, frame_size, src_mac, dst_mac, seq, *,
                             src_ip=None, dst_ip=None, seed=0):
    """Build deterministic RFC 2544/5180/8219 Ethernet frame (L2 excluding 4B FCS)."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    rng = random.Random(seed + seq)
    if frame_size == "IMIX":
        weights = IMIX_WEIGHTS_V6 if family == "ipv6" else IMIX_WEIGHTS
        choices, probs = zip(*weights)
        wire_len = rng.choices(choices, weights=probs, k=1)[0]
    else:
        wire_len = int(frame_size)
    # Ethernet payload on wire without 4-byte FCS
    l2_len = max(60, min(1514, wire_len - 4))
    if family == "ipv4":
        src = src_ip or BENIGN_V4_POOL[seq % len(BENIGN_V4_POOL)]
        dst = dst_ip or VIP["ipv4"]
        udp_len = max(8, l2_len - 14 - 20)
        payload = struct.pack("!QI", seq, seed & 0xFFFFFFFF).ljust(udp_len - 8, b"P")[: udp_len - 8]
        udp = struct.pack("!HHHH", 40000 + (seq % 10000), 9000 + (seq % 3), 8 + len(payload), 0) + payload
        ck = _udp_checksum_v4(src, dst, udp)
        udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
        ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
        return (dmac + smac + b"\x08\x00" + ip + udp).ljust(l2_len, b"\0")
    if family == "ipv6":
        src = src_ip or BENIGN_V6_POOL[seq % len(BENIGN_V6_POOL)]
        dst = dst_ip or VIP["ipv6"]
        if wire_len == 64:
            # RFC 5180 64B IPv6 baseline: 14B Eth + 40B IPv6 + 6B L3 payload (+ 4B FCS = 64B)
            l3_payload = struct.pack("!IH", seq & 0xFFFFFFFF, 0x5180)
            ip6 = _ipv6_header(59, len(l3_payload), src, dst)
            return dmac + smac + b"\x86\xdd" + ip6 + l3_payload
        # RFC 8219 §5.1.1 >= 84B carries UDP + 8B frame ID / timestamp
        udp_len = max(26, l2_len - 14 - 40)
        payload = struct.pack("!QQ", seq, seed & 0xFFFFFFFFFFFFFFFF).ljust(udp_len - 8, b"V")[: udp_len - 8]
        udp = struct.pack("!HHHH", 40000 + (seq % 10000), 9000 + (seq % 3), 8 + len(payload), 0) + payload
        ck = _l4_checksum_v6(src, dst, 17, udp)
        udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
        ip6 = _ipv6_header(17, len(udp), src, dst)
        return (dmac + smac + b"\x86\xdd" + ip6 + udp).ljust(l2_len, b"\0")
    raise ValueError(f"unsupported family {family!r}")


def build_ntp_amp_frame(src_mac, dst_mac, seq, *, dst_ip=None, spoofed=True):
    """Build lab-contained NTP Mode-7/monlist reflection frame (sport=123) from reflector pool."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    src = REFLECTOR_V4_POOL[seq % len(REFLECTOR_V4_POOL)] if spoofed else BOTNET_V4_SAMPLE[seq % len(BOTNET_V4_SAMPLE)]
    dst = dst_ip or VIP["ipv4"]
    # Mode 7 response (0x97 = LI=2, VN=2, Mode=7, monlist code 42) + 460B body
    ntp_payload = struct.pack("!BBBB", 0x97, 0x00, 0x03, 0x2A) + (b"N" * 460)
    udp = struct.pack("!HHHH", 123, 50000 + (seq % 10000), 8 + len(ntp_payload), 0) + ntp_payload
    ck = _udp_checksum_v4(src, dst, udp)
    udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
    ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
    return dmac + smac + b"\x08\x00" + ip + udp


def build_fragment_frames(subcase, family, src_mac, dst_mac, seed=1):
    """Build deterministic S4.1 valid, S4.2 malformed/torture, or S4.3 flood fragment frames."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    rng = random.Random(seed)
    frames_out = []
    if family == "ipv4":
        src = BENIGN_V4_POOL[0] if subcase == "valid" else BOTNET_V4_SAMPLE[0]
        dst = VIP["ipv4"]
        if subcase == "valid":
            # Valid 2048B UDP datagram split into two MTU-safe fragments (1480B + 568B)
            ident = rng.randrange(1, 65535)
            body = b"F" * 2040
            udp = struct.pack("!HHHH", 42000, 9000, 2048, 0) + body
            ck = _udp_checksum_v4(src, dst, udp)
            udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
            chunk0, chunk1 = udp[:1480], udp[1480:]
            frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 20 + len(chunk0), src, dst, ident=ident, frag_off=0x2000) + chunk0)
            frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 20 + len(chunk1), src, dst, ident=ident, frag_off=1480 // 8) + chunk1)
        elif subcase == "torture":
            ident = rng.randrange(1, 65535)
            # 1. Tiny fragment (< 8B L4 header)
            frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(6, 28, src, dst, ident=ident, frag_off=0x2000) + b"\x00" * 8)
            # 2. Overlapping offset (frag_off == 1, RFC 1858 / 3128)
            frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(6, 40, src, dst, ident=ident, frag_off=1) + b"\x11" * 20)
            # 3. Zero-length final fragment
            frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 20, src, dst, ident=ident + 1, frag_off=2))
            # 4. Reassembly overflow (> 65535B)
            frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 40, src, dst, ident=ident + 2, frag_off=8190) + b"\x22" * 20)
        else:
            # S4.3 first and non-first fragment flood
            for i in range(8):
                off = 0x2000 if (i % 2 == 0) else (64 + (i * 8))
                frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 84, BOTNET_V4_SAMPLE[i], dst, ident=100 + i, frag_off=off) + (b"X" * 64))
    elif family == "ipv6":
        src = BENIGN_V6_POOL[0] if subcase == "valid" else BOTNET_V6_SAMPLE[0]
        dst = VIP["ipv6"]
        if subcase == "valid":
            ident = rng.getrandbits(32)
            body = b"G" * 2040
            udp = struct.pack("!HHHH", 42000, 9000, 2048, 0) + body
            ck = _l4_checksum_v6(src, dst, 17, udp)
            udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
            c0, c1 = udp[:1448], udp[1448:]
            fh0 = struct.pack("!BBHI", 17, 0, 0x0001, ident)
            fh1 = struct.pack("!BBHI", 17, 0, (1448 // 8) << 3, ident)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh0) + len(c0), src, dst) + fh0 + c0)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh1) + len(c1), src, dst) + fh1 + c1)
        elif subcase == "torture":
            ident = rng.getrandbits(32)
            # 1. RFC 7112 split L4 header (first frag stops mid-TCP)
            fh_split = struct.pack("!BBHI", 6, 0, 0x0001, ident)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh_split) + 8, src, dst) + fh_split + b"\x00" * 8)
            # 2. RFC 6980 fragmented Neighbor Discovery (ICMPv6 NS type 135) + atomic fragment
            ns = struct.pack("!BBHI", 135, 0, 0, 0) + socket.inet_pton(socket.AF_INET6, dst)
            fh_nd = struct.pack("!BBHI", 58, 0, 0x0000, ident + 1)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh_nd) + len(ns), src, dst, hop_limit=255) + fh_nd + ns)
            # 3. Reassembly overflow > 65535B
            fh_ovf = struct.pack("!BBHI", 17, 0, 0xFFF8, ident + 2)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh_ovf) + 32, src, dst) + fh_ovf + b"\x33" * 32)
        else:
            for i in range(8):
                off_flags = 0x0001 if (i % 2 == 0) else ((64 // 8) << 3)
                fh = struct.pack("!BBHI", 17, 0, off_flags, 500 + i)
                frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh) + 64, BOTNET_V6_SAMPLE[i], dst) + fh + (b"Y" * 64))
    else:
        raise ValueError(f"unsupported family {family!r}")
    return frames_out


def build_ipv6_torture_frames(src_mac, dst_mac, seed=1):
    """Build deterministic S5.2 IPv6 protocol & extension-header torture frames (0.x scope)."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    dst = VIP["ipv6"]
    src = BOTNET_V6_SAMPLE[seed % len(BOTNET_V6_SAMPLE)]
    frames_out = []
    # 1. Routing Header Type 0 (RFC 5095): next=17, hdr_ext_len=2, routing_type=0, seg_left=1
    rh0 = struct.pack("!BBBB4s", 17, 2, 0, 1, b"\0\0\0\0") + socket.inet_pton(socket.AF_INET6, dst)
    udp = struct.pack("!HHHH", 44000, 9000, 12, 0) + b"RH0!"
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(43, len(rh0) + len(udp), src, dst) + rh0 + udp)
    # 2. Extension-header chain > 6 (7 Destination Options headers -> UDP)
    ext_chain = b"".join(struct.pack("!BB6s", 60 if i < 6 else 17, 0, b"\x01\x04\0\0\0\0") for i in range(7))
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(60, len(ext_chain) + len(udp), src, dst) + ext_chain + udp)
    # 3. ND Neighbor Solicitation with hop_limit != 255
    ns = struct.pack("!BBHI", 135, 0, 0, 0) + socket.inet_pton(socket.AF_INET6, dst)
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(58, len(ns), src, dst, hop_limit=64) + ns)
    # 4. Rogue Router Advertisement (ICMPv6 type 134, RFC 6105) from non-gateway MAC
    rogue_mac = b"\x02\xde\xad\xbe\xef\x01"
    ra = struct.pack("!BBHHII", 134, 0, 0, 64, 1800, 0)
    frames_out.append(dmac + rogue_mac + b"\x86\xdd" + _ipv6_header(58, len(ra), "fe80::bad1", "ff02::1", hop_limit=255) + ra)
    # 5. Spoofed ::1 and :: sources
    for spoof in ("::1", "::"):
        frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(17, len(udp), spoof, dst) + udp)
    # 6. Multicast TCP (RFC 9293)
    tcp_syn = struct.pack("!HHIIBBHHH", 45000, 8080, 1, 0, 5 << 4, 0x02, 8192, 0, 0)
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(6, len(tcp_syn), src, "ff02::1") + tcp_syn)
    # 7. Forged ICMPv6 Packet Too Big (type 2) without valid quoted flow
    ptb = struct.pack("!BBHI", 2, 0, 0, 1280) + _ipv6_header(17, 8, dst, "2001:2:0:a100::99") + struct.pack("!HHHH", 9000, 55555, 8, 0)
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(58, len(ptb), src, dst) + ptb)
    return frames_out


def send_raw_frames(iface, frames_list, *, repeat=1, pps=0):
    """Send prebuilt L2 frames over AF_PACKET socket on isolated lab interface."""
    if not frames_list or repeat <= 0:
        return {"tx_packets": 0, "tx_bytes": 0, "send_errors": 0}
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    sent = 0
    tx_bytes = 0
    errors = 0
    interval = (1.0 / pps) if pps > 0 else 0.0
    t0 = time.monotonic()
    try:
        for r in range(repeat):
            for frame in frames_list:
                if interval > 0:
                    due = t0 + sent * interval
                    rem = due - time.monotonic()
                    if rem > 0:
                        time.sleep(rem)
                try:
                    n = sock.send(frame)
                    if n == len(frame):
                        sent += 1
                        tx_bytes += n
                    else:
                        errors += 1
                except OSError:
                    errors += 1
    finally:
        sock.close()
    return {"tx_packets": sent, "tx_bytes": tx_bytes, "send_errors": errors}


def _read_iface_mac(iface):
    return Path("/sys/class/net", iface, "address").read_text(encoding="utf-8").strip()


def _write_out(path, payload):
    if path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=(
        "probe", "probe-loop", "frame-sweep", "single-vector", "frag-suite",
        "ipv6-suite", "acl-matrix", "domain-shift",
    ), default="probe")
    parser.add_argument("--family", choices=tuple(VIP), default="ipv4")
    parser.add_argument("--families", default=None, help="comma-separated ipv4,ipv6")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--ssh-user", default=os.environ.get("LAPIS_BENIGN_SSH_USER"), required=False)
    parser.add_argument("--ssh-key", type=Path, default=Path.home() / ".ssh/xdp_lab_ed25519")
    parser.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    parser.add_argument("--src-v4", default=os.environ.get("LAPIS_BENIGN_PRIMARY_V4", BENIGN_SOURCE["ipv4"]))
    parser.add_argument("--src-v6", default=os.environ.get("LAPIS_BENIGN_PRIMARY_V6", BENIGN_SOURCE["ipv6"]))
    parser.add_argument("--iface", default=os.environ.get("LAPIS_NODE1_IFACE", "ens21"))
    parser.add_argument("--dst-mac", default=os.environ.get("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"))
    parser.add_argument("--duration-s", type=float, default=10.0)
    parser.add_argument("--interval-s", type=float, default=1.0)
    parser.add_argument("--pps", type=int, default=1000)
    parser.add_argument("--frame-size", default="64")
    parser.add_argument("--vector", choices=("arp", "icmp", "syn", "udp", "dns_amp", "ntp_amp"), default="syn")
    parser.add_argument("--subcase", default="valid")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    src_ips = {"ipv4": args.src_v4, "ipv6": args.src_v6}

    if args.mode == "probe":
        if not args.ssh_user:
            parser.error("provide --ssh-user or LAPIS_BENIGN_SSH_USER")
        try:
            rows = probe_once(
                args.family, args.seed, args.ssh_user, args.ssh_key,
                src_ip=src_ips[args.family], known_hosts=args.known_hosts,
            )
        except ValueError as exc:
            parser.error(str(exc))
        _write_out(args.out, rows)
        print(json.dumps(rows))
        return int(any(not row["completed"] for row in rows))

    if args.mode == "probe-loop":
        if not args.ssh_user:
            parser.error("provide --ssh-user or LAPIS_BENIGN_SSH_USER")
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        summary = run_probe_loop(
            fams, args.duration_s, args.seed, args.ssh_user, args.ssh_key,
            interval_s=args.interval_s, known_hosts=args.known_hosts, src_ips=src_ips,
        )
        _write_out(args.out, summary)
        print(json.dumps({
            k: summary[k]
            for k in ("families", "duration_s", "attempted", "completed", "bsr_pct", "per_service")
        }))
        return 0

    src_mac = _read_iface_mac(args.iface)
    if args.mode == "frame-sweep":
        count = max(1, int(args.pps * args.duration_s))
        pool = [
            build_frame_sweep_packet(args.family, args.frame_size, src_mac, args.dst_mac, i, seed=args.seed)
            for i in range(min(count, 256))
        ]
        repeat = max(1, (count + len(pool) - 1) // len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps)
        result = {"mode": "frame-sweep", "family": args.family, "frame_size": args.frame_size,
                  "target_pps": args.pps, "duration_s": args.duration_s, **stats}
    elif args.mode == "single-vector":
        tpl = lab_frames.make_template(lab_frames.mac_bytes(src_mac), lab_frames.mac_bytes(args.dst_mac))
        if args.vector == "ntp_amp":
            pool = [build_ntp_amp_frame(src_mac, args.dst_mac, i, spoofed=True) for i in range(64)]
        elif args.vector == "arp":
            pool = [tpl({"profile": "arp", "size": 60}, i % 8) for i in range(64)]
        else:
            prof = "dns-amp" if args.vector == "dns_amp" else args.vector
            size = 1400 if (args.vector == "icmp" and args.subcase == "1400B") else 64
            pool = []
            for i in range(64):
                raw = bytearray(tpl({"profile": prof, "size": size}, i % 8))
                src = REFLECTOR_V4_POOL[i % len(REFLECTOR_V4_POOL)] if args.vector == "dns_amp" else BOTNET_V4_SAMPLE[i % len(BOTNET_V4_SAMPLE)]
                raw[26:30] = socket.inet_aton(src)
                raw[30:34] = socket.inet_aton(VIP["ipv4"])
                struct.pack_into("!H", raw, 24, 0)
                struct.pack_into("!H", raw, 24, lab_frames.checksum(raw[14:34]))
                if args.vector == "syn":
                    ip_end = 14 + struct.unpack_from("!H", raw, 16)[0]
                    struct.pack_into("!H", raw, 50, 0)
                    pseudo = bytes(raw[26:34]) + struct.pack("!BBH", 0, 6, ip_end - 34)
                    struct.pack_into("!H", raw, 50, lab_frames.checksum(pseudo + bytes(raw[34:ip_end])))
                elif args.vector in ("udp", "dns_amp"):
                    ip_end = 14 + struct.unpack_from("!H", raw, 16)[0]
                    struct.pack_into("!H", raw, 40, 0)
                    pseudo = bytes(raw[26:34]) + struct.pack("!BBH", 0, 17, ip_end - 34)
                    struct.pack_into("!H", raw, 40, lab_frames.checksum(pseudo + bytes(raw[34:ip_end])) or 0xFFFF)
                pool.append(bytes(raw))
        repeat = max(1, int((max(1, args.pps) * args.duration_s) // len(pool)))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps)
        result = {"mode": "single-vector", "vector": args.vector, "subcase": args.subcase, **stats}
    elif args.mode == "frag-suite":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = []
        for fam in fams:
            if args.subcase == "gro_acl":
                for i in range(16):
                    pool.append(build_frame_sweep_packet(fam, 1518, src_mac, args.dst_mac, i, seed=args.seed))
            else:
                pool.extend(build_fragment_frames(args.subcase, fam, src_mac, args.dst_mac, seed=args.seed))
        repeat = max(1, int(max(1, args.pps * args.duration_s) // max(1, len(pool))))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps)
        result = {"mode": "frag-suite", "subcase": args.subcase, "families": list(fams), **stats}
    elif args.mode == "ipv6-suite":
        if args.subcase == "torture":
            pool = build_ipv6_torture_frames(src_mac, args.dst_mac, seed=args.seed)
        else:
            pool = [build_frame_sweep_packet("ipv6", 128, src_mac, args.dst_mac, i, seed=args.seed) for i in range(64)]
        repeat = max(1, int(max(1, args.pps * args.duration_s) // max(1, len(pool))))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps)
        result = {"mode": "ipv6-suite", "subcase": args.subcase, **stats}
    elif args.mode == "acl-matrix":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = [
            build_frame_sweep_packet(fam, 128, src_mac, args.dst_mac, idx, seed=args.seed)
            for fam in fams for idx in range(len(VALID_ACL_ACTIONS) * 4)
        ]
        stats = send_raw_frames(args.iface, pool, repeat=max(1, int(args.duration_s)), pps=args.pps)
        result = {"mode": "acl-matrix", "actions": list(VALID_ACL_ACTIONS), "families": list(fams), **stats}
    else:
        # domain-shift / boiling_frog paced ramp
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = [
            build_frame_sweep_packet(fam, 512 if args.subcase == "boiling_frog" else 1024, src_mac, args.dst_mac, i, seed=args.seed)
            for fam in fams for i in range(32)
        ]
        repeat = max(1, int(max(1, args.pps * args.duration_s) // max(1, len(pool))))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps)
        result = {"mode": "domain-shift", "subcase": args.subcase, "families": list(fams), **stats}

    _write_out(args.out, result)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Bounded benign application probes and dual-stack lab packet generators for the evaluation VIPs."""

from __future__ import annotations

import argparse
from contextlib import suppress
import ctypes
import errno
import ipaddress
import math
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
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
FRAME_SWEEP_V6_POOL = tuple(f"2001:2:0:10::{0x1000 + i:x}" for i in range(4096))

IMIX_WEIGHTS = ((64, 7), (594, 4), (1518, 1))
IMIX_WEIGHTS_V6 = ((84, 7), (594, 4), (1518, 1))
VALID_ACL_ACTIONS = ("permit-inspect", "permit-bypass", "drop", "reject", "redirect")


def probe_commands(family, *, ssh_user, ssh_key, src_ip=None, known_hosts=DEFAULT_KNOWN_HOSTS,
                   dst_ip=None, iperf_port=5201):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", ssh_user):
        raise ValueError("invalid SSH user")
    target = str(ipaddress.ip_address(dst_ip or VIP[family]))
    if (":" in target) != (family == "ipv6"):
        raise ValueError(f"destination {target} does not match {family}")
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
        "iperf3": ["iperf3", ip_flag, "-B", src, "-c", target, "-p", str(iperf_port),
                   "-n", "128K", "--fq-rate", "1M", "-l", "16K", "-J"],
    }


def udp_echo(family, port, payload, *, src_ip=None, dst_ip=None, timeout=3):
    src = src_ip or BENIGN_SOURCE[family]
    with socket.socket(socket.AF_INET6 if family == "ipv6" else socket.AF_INET,
                       socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.bind((src, 0))
        client.connect((dst_ip or VIP[family], port))
        client.send(payload)
        return client.recv(4096) == payload


def acl_service_cases(http_port, https_port, echo_ports):
    if len(echo_ports) < 3 or len(set(echo_ports[:3])) != 3:
        raise ValueError("S6.1 requires three distinct UDP echo ports")
    return (
        (10, "ipv4", "tcp", http_port, "permit-inspect"),
        (20, "ipv4", "udp", echo_ports[0], "permit-bypass"),
        (30, "ipv4", "udp", echo_ports[1], "drop"),
        (40, "ipv4", "tcp", https_port, "reject"),
        (50, "ipv4", "udp", echo_ports[2], "redirect"),
        (60, "ipv6", "udp", echo_ports[1], "drop"),
    )


def probe_acl_services(cases, src_ips, dst_ips):
    """Make one bounded ordinary socket request per configured ACL rule."""
    results = {}
    for seq, family, protocol, port, _ in cases:
        af = socket.AF_INET if family == "ipv4" else socket.AF_INET6
        sock_type = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
        src, dst = src_ips[family], dst_ips[family]
        with socket.socket(af, sock_type) as client:
            client.settimeout(1.5)
            client.bind((src, 0))
            try:
                client.connect((dst, port))
                if protocol == "udp":
                    token = os.urandom(16)
                    client.send(token)
                    results[str(seq)] = "delivered" if client.recv(64) == token else "invalid_echo"
                else:
                    results[str(seq)] = "delivered"
            except TimeoutError:
                results[str(seq)] = "timeout"
            except (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                results[str(seq)] = "refused"
            except OSError as exc:
                if exc.errno in (errno.ECONNREFUSED, errno.ECONNRESET, errno.EHOSTUNREACH,
                                 errno.ENETUNREACH, errno.ECONNABORTED, errno.EPIPE):
                    results[str(seq)] = "refused"
                elif exc.errno in (errno.ETIMEDOUT,):
                    results[str(seq)] = "timeout"
                else:
                    raise
    return results


PROBE_DEADLINE_S = 5.0
IPERF_INTERVAL_S = 5.0


def _measure_probe(service, family, seed, command, *, src_ip=None, dst_ip=None,
                   deadline_s=PROBE_DEADLINE_S, scheduled_at=None, monotonic=time.monotonic):
    rng = random.Random(seed)
    start = monotonic()
    origin = scheduled_at if scheduled_at is not None else start
    schedule_lag_ms = max(0.0, (start - origin) * 1000.0)
    result = {"service": service, "family": family, "attempted": 1,
              "deadline_ms": deadline_s * 1000, "schedule_lag_ms": round(schedule_lag_ms, 3)}
    try:
        if service == "udp_echo":
            port = rng.choice((9000, 9001, 9002))
            result["port"] = port
            ok = udp_echo(family, port, rng.getrandbits(128).to_bytes(16, "big"),
                          src_ip=src_ip, dst_ip=dst_ip, timeout=min(3, deadline_s))
        else:
            proc = subprocess.run(command, capture_output=True, check=True, timeout=deadline_s)
            output = proc.stdout
            if service in ("http", "https"):
                body, timing = output.rsplit(b"\nLAPIS_TIMING ", 1)
                ttfb_s, total_s = map(float, timing.split())
                ok = body == (b"A" * 1024 if service == "http" else b"B" * 16384)
                if ok:
                    result.update(ttfb_ms=ttfb_s * 1000, transfer_ms=total_s * 1000)
            elif service == "dns":
                ok = False
                for line in output.decode("utf-8", errors="replace").splitlines():
                    tok = line.strip()
                    if not tok:
                        continue
                    try:
                        ipaddress.ip_address(tok)
                        ok = True
                        break
                    except ValueError:
                        continue
            elif service == "ssh":
                ok = output == b"LAPIS-BENCH-OK"
            else:
                report = json.loads(output)
                ok = "error" not in report and report["end"]["sum_received"]["bytes"] > 0
                if ok:
                    result["report"] = report
        result["completed"] = int(ok)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
        timed_out = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired))
        if isinstance(exc, subprocess.CalledProcessError):
            if service in ("http", "https"):
                timed_out = exc.returncode == 28
            elif service == "dns":
                timed_out = exc.returncode == 9
            elif service == "ssh":
                err_low = (exc.stderr or b"").decode("utf-8", errors="replace").lower()
                timed_out = exc.returncode == 255 and "timed out" in err_low
        result.update(completed=0, error=type(exc).__name__, timed_out=timed_out)
        client_cfg_err = isinstance(exc, FileNotFoundError)
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            err_txt = exc.stderr.decode("utf-8", errors="replace").strip()
            if err_txt:
                result["error_detail"] = err_txt[:240]
                if not timed_out:
                    err_low = err_txt.lower()
                    if any(tok in err_low for tok in (
                        "no such file or directory",
                        "not accessible",
                        "permission denied (publickey",
                        "bad permissions",
                        "command not found",
                    )):
                        client_cfg_err = True
        if client_cfg_err:
            result["client_config_error"] = True
    latency_ms = (monotonic() - origin) * 1000
    if result["completed"] and latency_ms > result["deadline_ms"]:
        result.update(completed=0, timed_out=True)
    result["ok_latency_ms"] = latency_ms if result["completed"] else None
    result["latency_ms"] = result["ok_latency_ms"]
    result["censored_latency_ms"] = result["deadline_ms"] if result.get("timed_out") else None
    return result


def probe_once(family, seed, ssh_user, ssh_key, *, src_ip=None, known_hosts=DEFAULT_KNOWN_HOSTS,
               dst_ip=None, iperf_port=5201):
    commands = probe_commands(family, ssh_user=ssh_user, ssh_key=ssh_key, src_ip=src_ip,
                              known_hosts=known_hosts, dst_ip=dst_ip, iperf_port=iperf_port)
    with ThreadPoolExecutor(max_workers=len(SERVICES)) as pool:
        futures = [
            pool.submit(_measure_probe, service, family, seed, commands.get(service),
                        src_ip=src_ip, dst_ip=dst_ip)
            for service in SERVICES
        ]
        return [future.result() for future in futures]


def _scheduled_probe_rows(families, duration_s, interval_s, seed, ssh_user, ssh_key, *,
                          probe_fn, monotonic, sleep, known_hosts, src_ips, dst_ips, iperf_port):
    start = monotonic()
    start_wall = time.time()
    count = math.ceil(duration_s / interval_s)
    active_services = SERVICES[:-1]
    max_pending = min(128, len(families) * len(active_services) * (math.ceil(PROBE_DEADLINE_S / interval_s) + 1))
    inflight = set()
    iperf_futures = {}
    iperf_stride = math.ceil(IPERF_INTERVAL_S / interval_s)
    planned = [[] for _ in range(count)]
    commands = {
        family: probe_commands(family, ssh_user=ssh_user, ssh_key=ssh_key, src_ip=src_ips[family],
                               known_hosts=known_hosts, dst_ip=dst_ips[family], iperf_port=iperf_port)
        for family in families
    } if probe_fn is probe_once else {}

    def run_scheduled(service, family, probe_seed, due):
        remaining = due + PROBE_DEADLINE_S - monotonic()
        if remaining <= 0:
            return {"service": service, "family": family, "attempted": 1, "completed": 0,
                    "error": "generator_miss", "deadline_ms": PROBE_DEADLINE_S * 1000}
        result = _measure_probe(service, family, probe_seed, commands[family].get(service),
                                src_ip=src_ips[family], dst_ip=dst_ips[family],
                                deadline_s=remaining, scheduled_at=due, monotonic=monotonic)
        if result["censored_latency_ms"] is not None:
            result["censored_latency_ms"] = PROBE_DEADLINE_S * 1000
        result["deadline_ms"] = PROBE_DEADLINE_S * 1000
        return result

    with ThreadPoolExecutor(max_workers=max_pending) as pool, ThreadPoolExecutor(max_workers=len(families)) as iperf:
        for tick in range(count):
            due = start + tick * interval_s
            wait = due - monotonic()
            if wait > 0:
                sleep(wait)
            inflight = {future for future in inflight if not future.done()}
            for idx, family in enumerate(families):
                probe_seed = seed + tick * 31 + idx
                if probe_fn is not probe_once:
                    planned[tick].append(pool.submit(probe_fn, family, probe_seed, ssh_user, ssh_key))
                    continue
                for service in active_services:
                    if len(inflight) >= max_pending:
                        planned[tick].append({"service": service, "family": family, "attempted": 1,
                                              "completed": 0, "error": "generator_miss",
                                              "deadline_ms": PROBE_DEADLINE_S * 1000})
                        continue
                    future = pool.submit(run_scheduled, service, family, probe_seed, due)
                    inflight.add(future)
                    planned[tick].append(future)
                previous = iperf_futures.get(family)
                if tick % iperf_stride == 0 and (previous is None or previous.done()):
                    future = iperf.submit(run_scheduled, "iperf3", family, probe_seed, due)
                    iperf_futures[family] = future
                    planned[tick].append(future)

        rows = []
        for tick_results in planned:
            tick_rows = []
            for item in tick_results:
                result = item if isinstance(item, dict) else item.result()
                tick_rows.extend(result if isinstance(result, list) else [result])
            rows.append(tick_rows)
    return start, start_wall, rows


def run_probe_loop(families, duration_s, seed, ssh_user, ssh_key, *, interval_s=1.0,
                   probe_fn=probe_once, monotonic=time.monotonic, sleep=time.sleep,
                   known_hosts=DEFAULT_KNOWN_HOSTS, src_ips=None, dst_ips=None, iperf_port=5201):
    """Schedule benign probes at fixed times, independently of prior service completions."""
    active_families = tuple(dict.fromkeys(families))
    if not active_families or not set(active_families).issubset(VIP):
        raise ValueError("families must be a non-empty subset of ipv4/ipv6")
    if not (math.isfinite(duration_s) and math.isfinite(interval_s) and duration_s > 0 and interval_s > 0):
        raise ValueError("duration_s and interval_s must be finite and positive")
    start, start_wall, scheduled_rows = _scheduled_probe_rows(
        active_families, duration_s, interval_s, seed, ssh_user, ssh_key, probe_fn=probe_fn,
        monotonic=monotonic, sleep=sleep, known_hosts=known_hosts,
        src_ips={**BENIGN_SOURCE, **(src_ips or {})}, dst_ips={**VIP, **(dst_ips or {})}, iperf_port=iperf_port,
    )
    buckets = []
    service_latency = {svc: [] for svc in SERVICES}
    http_timings = {svc: {"ttfb": [], "transfer": []} for svc in ("http", "https")}
    service_timeouts = dict.fromkeys(SERVICES, 0)
    service_counts = {svc: [0, 0] for svc in SERVICES}
    family_counts = {fam: [0, 0, 0] for fam in active_families}
    attempted_total = 0
    completed_total = 0
    client_config_errors = 0
    latest_iperf = None
    iperf_reports_by_family: dict[str, dict] = {}
    censored_latency = {svc: [] for svc in SERVICES}
    for step, tick_rows in enumerate(scheduled_rows):
        if probe_fn is probe_once:
            service_rows = [row for row in tick_rows if row.get("service") != "iperf3"]
        else:
            service_rows = tick_rows
        tick_attempted = sum(int(r.get("attempted", 1)) for r in service_rows)
        tick_completed = sum(int(r.get("completed", 0)) for r in service_rows)
        attempted_total += tick_attempted
        completed_total += tick_completed
        for row in tick_rows:
            svc = row.get("service")
            if row.get("client_config_error"):
                client_config_errors += 1
            lat = row.get("ok_latency_ms", row.get("latency_ms"))
            if svc in censored_latency and row.get("censored_latency_ms") is not None:
                censored_latency[svc].append(row["censored_latency_ms"])
            if svc in service_counts:
                service_counts[svc][0] += int(row.get("attempted", 1))
                service_counts[svc][1] += int(row.get("completed", 0))
                service_timeouts[svc] += int(row.get("timed_out", False))
            fam = row.get("family")
            if fam in family_counts and (probe_fn is not probe_once or svc != "iperf3"):
                family_counts[fam][0] += int(row.get("attempted", 1))
                family_counts[fam][1] += int(row.get("completed", 0))
                family_counts[fam][2] += int(row.get("timed_out", False))
            timings = http_timings.get(svc)
            if timings is not None and row.get("ttfb_ms") is not None and row.get("transfer_ms") is not None:
                timings["ttfb"].append(row["ttfb_ms"])
                timings["transfer"].append(row["transfer_ms"])
            if svc in service_latency and lat is not None:
                service_latency[svc].append(float(lat))
            if svc == "iperf3" and isinstance(row.get("report"), dict):
                rep = row["report"]
                if "end" in rep and "error" not in rep:
                    latest_iperf = rep
                    fam = row.get("family")
                    if fam:
                        iperf_reports_by_family[str(fam)] = rep
        buckets.append({
            "time_s": round(step * interval_s, 3),
            "wall_s": round(start_wall + step * interval_s, 3),
            "attempted": tick_attempted,
            "completed": tick_completed,
            "bsr_pct": (100.0 * tick_completed / tick_attempted) if tick_attempted else 0.0,
            "rows": tick_rows,
        })
    per_service = {
        svc: {
            "attempted": att,
            "completed": comp,
            "timeouts": service_timeouts[svc],
            "bsr_pct": round(100.0 * comp / att, 3) if att else 0.0,
        }
        for svc, (att, comp) in service_counts.items()
    }
    per_family = {
        fam: {
            "attempted": att,
            "completed": comp,
            "timeouts": tos,
            "bsr_pct": round(100.0 * comp / att, 3) if att else 0.0,
        }
        for fam, (att, comp, tos) in family_counts.items()
    }
    return {
        "families": list(active_families),
        "start_wall_s": round(start_wall, 3),
        "duration_s": round(max(0.0, monotonic() - start), 3),
        "attempted": attempted_total,
        "completed": completed_total,
        "client_config_errors": client_config_errors,
        "bsr_pct": (100.0 * completed_total / attempted_total) if attempted_total else 0.0,
        "per_service": per_service,
        "per_family": per_family,
        "service_latency": {k: v for k, v in service_latency.items() if v},
        "censored_latency_ms": {k: v for k, v in censored_latency.items() if v},
        "http_timings": http_timings,
        "iperf_report": latest_iperf,
        "iperf_reports_by_family": iperf_reports_by_family,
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
    ck = lab_frames.checksum(pseudo + payload)
    # Per RFC 8200 §8.1 only UDP maps computed 0x0000 to 0xFFFF; TCP/ICMPv6 keep exact RFC 1071 sum.
    if next_hdr == 17 and ck == 0:
        return 0xFFFF
    return ck


def _pack_udp_v6(src_ip, dst_ip, sport, dport, payload):
    udp = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, 8 + len(payload), 0) + payload
    ck = _l4_checksum_v6(src_ip, dst_ip, 17, udp)
    return udp[:6] + struct.pack("!H", ck) + udp[8:]


def _pack_tcp_v6(src_ip, dst_ip, sport, dport, seq, ack, flags, *, win=8192, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport & 0xFFFF, dport & 0xFFFF, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      5 << 4, flags & 0xFF, win & 0xFFFF, 0, 0) + payload
    ck = _l4_checksum_v6(src_ip, dst_ip, 6, tcp)
    return tcp[:16] + struct.pack("!H", ck) + tcp[18:]


def _pack_icmpv6(src_ip, dst_ip, icmp_type, code, rest_and_body):
    msg = struct.pack("!BBH", icmp_type & 0xFF, code & 0xFF, 0) + rest_and_body
    ck = _l4_checksum_v6(src_ip, dst_ip, 58, msg)
    return msg[:2] + struct.pack("!H", ck) + msg[4:]


def build_vlan_udp_packet(family, src_mac, dst_mac, vlan_id, seq, *, src_ip=None, dst_ip=None, dport=9001):
    """Build an 802.1Q VLAN-tagged UDP frame (>= 64 B L2) for S6.2 ACL hit-path measurement."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    tci = int(vlan_id) & 0x0FFF
    payload = struct.pack("!QQ", seq & 0xFFFFFFFFFFFFFFFF, tci) + b"VLANHIT!"
    if family == "ipv4":
        src = src_ip or BENIGN_V4_POOL[seq % len(BENIGN_V4_POOL)]
        dst = dst_ip or VIP["ipv4"]
        udp = struct.pack("!HHHH", 42000 + (seq % 10000), dport & 0xFFFF, 8 + len(payload), 0) + payload
        ck = _udp_checksum_v4(src, dst, udp)
        udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
        ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
        frame = dmac + smac + struct.pack("!HHH", 0x8100, tci, 0x0800) + ip + udp
        return frame.ljust(64, b"\0")
    if family == "ipv6":
        src = src_ip or BENIGN_V6_POOL[seq % len(BENIGN_V6_POOL)]
        dst = dst_ip or VIP["ipv6"]
        udp = _pack_udp_v6(src, dst, 42000 + (seq % 10000), dport, payload)
        ip6 = _ipv6_header(17, len(udp), src, dst)
        frame = dmac + smac + struct.pack("!HHH", 0x8100, tci, 0x86DD) + ip6 + udp
        return frame.ljust(64, b"\0")
    raise ValueError(f"unsupported family {family!r}")


def build_frame_sweep_packet(family, frame_size, src_mac, dst_mac, seq, *,
                             src_ip=None, dst_ip=None, seed=0, dport=None):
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
    udp_dport = (9000 + (seq % 3)) if dport is None else int(dport)
    if family == "ipv4":
        src = src_ip or BENIGN_V4_POOL[seq % len(BENIGN_V4_POOL)]
        dst = dst_ip or VIP["ipv4"]
        udp_len = max(8, l2_len - 14 - 20)
        payload = struct.pack("!QI", seq, seed & 0xFFFFFFFF).ljust(udp_len - 8, b"P")[: udp_len - 8]
        udp = struct.pack("!HHHH", 40000 + (seq % 10000), udp_dport, 8 + len(payload), 0) + payload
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
        udp = struct.pack("!HHHH", 40000 + (seq % 10000), udp_dport, 8 + len(payload), 0) + payload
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


def build_dns_amp_frame(src_mac, dst_mac, seq, *, dst_ip=None, spoofed=True):
    """Build RFC 1035 DNS amplification response frame (sport=53, QR=1, TXT RR) from reflector pool."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    src = REFLECTOR_V4_POOL[seq % len(REFLECTOR_V4_POOL)] if spoofed else BOTNET_V4_SAMPLE[seq % len(BOTNET_V4_SAMPLE)]
    dst = dst_ip or VIP["ipv4"]
    qname = b"\x03lab\x05lapis\x08internal\x00"
    question = qname + struct.pack("!HH", 16, 1)  # QTYPE=TXT(16), QCLASS=IN(1)
    txt_chunk = b"D" * 200
    rdata = bytes([len(txt_chunk)]) + txt_chunk
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 300, len(rdata)) + rdata
    dns_hdr = struct.pack("!HHHHHH", seq & 0xFFFF, 0x8580, 1, 2, 0, 0)  # QR=1, AA=1, RD=1, RA=1
    dns_payload = dns_hdr + question + answer + answer
    udp = struct.pack("!HHHH", 53, 50000 + (seq % 10000), 8 + len(dns_payload), 0) + dns_payload
    ck = _udp_checksum_v4(src, dst, udp)
    udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
    ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
    return dmac + smac + b"\x08\x00" + ip + udp


def build_fragment_frames(subcase, family, src_mac, dst_mac, seed=1, *, dst_ip=None):
    """Build deterministic S4.1 valid, S4.2 malformed/torture, or S4.3 flood fragment frames."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    rng = random.Random(seed)
    frames_out = []
    if family == "ipv4":
        src = BENIGN_V4_POOL[0] if subcase == "valid" else BOTNET_V4_SAMPLE[0]
        dst = dst_ip or VIP["ipv4"]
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
            # All IPv4 torture frames are padded to >= 60 B L2 (IEEE 802.3 min) without changing ip->tot_len.
            # 1. Tiny fragment (< 8B L4 header)
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(6, 28, src, dst, ident=ident, frag_off=0x2000) + b"\x00" * 8).ljust(60, b"\0"))
            # 2. Overlapping offset (frag_off == 1, RFC 1858 / 3128)
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(6, 40, src, dst, ident=ident, frag_off=1) + b"\x11" * 20).ljust(60, b"\0"))
            # 3. Zero-length final fragment (ip->tot_len == 20, L2 padded to 60B)
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(17, 20, src, dst, ident=ident + 1, frag_off=2)).ljust(60, b"\0"))
            # 4. Reassembly overflow (> 65535B)
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(17, 40, src, dst, ident=ident + 2, frag_off=8190) + b"\x22" * 20).ljust(60, b"\0"))
        else:
            # S4.3 first and non-first fragment flood
            for i in range(8):
                off = 0x2000 if (i % 2 == 0) else (64 + (i * 8))
                frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 84, BOTNET_V4_SAMPLE[i], dst, ident=100 + i, frag_off=off) + (b"X" * 64))
    elif family == "ipv6":
        src = BENIGN_V6_POOL[0] if subcase == "valid" else BOTNET_V6_SAMPLE[0]
        dst = dst_ip or VIP["ipv6"]
        if subcase == "valid":
            ident = rng.getrandbits(32)
            body = b"G" * 2040
            udp = _pack_udp_v6(src, dst, 42000, 9000, body)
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
            # 2. RFC 6980 fragmented Neighbor Discovery (ICMPv6 NS type 135) with valid RFC 4443 checksum
            ns = _pack_icmpv6(src, dst, 135, 0, struct.pack("!I", 0) + socket.inet_pton(socket.AF_INET6, dst))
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


def build_ipv6_torture_frames(src_mac, dst_mac, seed=1, *, dst_ip=None, include_bad_checksum=False):
    """Build deterministic S5.2 IPv6 protocol & extension-header torture frames (RFC 8200/4443 valid checksums)."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    dst = dst_ip or VIP["ipv6"]
    src = BOTNET_V6_SAMPLE[seed % len(BOTNET_V6_SAMPLE)]
    frames_out = []
    # 1. Routing Header Type 0 (RFC 5095): final destination is dst (RFC 8200 §8.1 pseudo-header uses src, dst)
    rh0 = struct.pack("!BBBB4s", 17, 2, 0, 1, b"\0\0\0\0") + socket.inet_pton(socket.AF_INET6, dst)
    udp_std = _pack_udp_v6(src, dst, 44000, 9000, b"RH0!")
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(43, len(rh0) + len(udp_std), src, dst) + rh0 + udp_std)
    # 2. Extension-header chain > 6 (7 Destination Options headers -> UDP with valid checksum)
    ext_chain = b"".join(struct.pack("!BB6s", 60 if i < 6 else 17, 0, b"\x01\x04\0\0\0\0") for i in range(7))
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(60, len(ext_chain) + len(udp_std), src, dst) + ext_chain + udp_std)
    # 3. ND Neighbor Solicitation with hop_limit != 255 (valid RFC 4443 §2.3 checksum)
    ns = _pack_icmpv6(src, dst, 135, 0, struct.pack("!I", 0) + socket.inet_pton(socket.AF_INET6, dst))
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(58, len(ns), src, dst, hop_limit=64) + ns)
    # 4. Rogue Router Advertisement (ICMPv6 type 134, RFC 6105) with outer (fe80::bad1, ff02::1) checksum
    rogue_mac = b"\x02\xde\xad\xbe\xef\x01"
    ra = _pack_icmpv6("fe80::bad1", "ff02::1", 134, 0, struct.pack("!BBHII", 64, 0, 1800, 0, 0))
    frames_out.append(dmac + rogue_mac + b"\x86\xdd" + _ipv6_header(58, len(ra), "fe80::bad1", "ff02::1", hop_limit=255) + ra)
    # 5-6. Spoofed ::1 and :: sources (recomputed per-source UDP pseudo-header checksums)
    for spoof in ("::1", "::"):
        udp_spoof = _pack_udp_v6(spoof, dst, 44000, 9000, b"RH0!")
        frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(17, len(udp_spoof), spoof, dst) + udp_spoof)
    # 7. Multicast TCP (RFC 9293) with outer (src, ff02::1) TCP checksum
    tcp_syn = _pack_tcp_v6(src, "ff02::1", 45000, 8080, 1, 0, 0x02)
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(6, len(tcp_syn), src, "ff02::1") + tcp_syn)
    # 8. Forged ICMPv6 Packet Too Big (type 2) with valid quoted UDP checksum & outer ICMPv6 checksum
    quoted_dst = "2001:2:0:a100::99"
    quoted_udp = _pack_udp_v6(dst, quoted_dst, 9000, 55555, b"")
    quoted_pkt = _ipv6_header(17, len(quoted_udp), dst, quoted_dst) + quoted_udp
    ptb = _pack_icmpv6(src, dst, 2, 0, struct.pack("!I", 1280) + quoted_pkt)
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(58, len(ptb), src, dst) + ptb)
    if include_bad_checksum:
        # Optional explicit bad-checksum sub-case (RFC 8200 §8.1 illegal zero UDP checksum)
        bad_udp = struct.pack("!HHHH", 44000, 9000, 12, 0) + b"BAD!"
        frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(17, len(bad_udp), src, dst) + bad_udp)
    return frames_out


def _extract_frame_dst_ips(frames_list) -> tuple[str, ...]:
    """Extract all L3/ARP destination IP addresses from raw Ethernet frames for fail-closed TX gating."""
    dsts: list[str] = []
    seen: set[str] = set()
    for frame in frames_list:
        if len(frame) < 14:
            continue
        off = 12
        etype = struct.unpack_from("!H", frame, off)[0]
        off += 2
        if etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
            etype = struct.unpack_from("!H", frame, off + 2)[0]
            off += 4
        ip_str = None
        if etype == 0x0800 and len(frame) >= off + 20:
            ip_str = socket.inet_ntoa(frame[off + 16:off + 20])
        elif etype == 0x86DD and len(frame) >= off + 40:
            ip_str = socket.inet_ntop(socket.AF_INET6, frame[off + 24:off + 40])
        elif etype == 0x0806 and len(frame) >= off + 28:
            ip_str = socket.inet_ntoa(frame[off + 24:off + 28])
        if ip_str and ip_str not in seen:
            seen.add(ip_str)
            dsts.append(ip_str)
    return tuple(dsts)


def resolve_txgen_binary() -> Path | None:
    """Locate compiled C 10GbE line-rate generator `lapis_txgen` if available."""
    candidates = [
        os.environ.get("LAPIS_TXGEN_BIN", ""),
        str(Path(__file__).resolve().parents[3] / "build" / "lapis_txgen"),
        "/usr/local/bin/lapis-txgen",
        shutil.which("lapis-txgen") or "",
    ]
    for item in candidates:
        if item and Path(item).is_file() and os.access(item, os.X_OK):
            return Path(item)
    return None


def _run_lapis_txgen(txgen_bin: Path, *, iface: str, dst_mac: str, dst_ip: str, profile: str,
                     pps: int, duration_s: float, backend: str, seed: int, family: str = "ipv4",
                     frame_size: str = "64", ip_mode: str = "disjoint", dport: int | None = None) -> dict:
    cmd = [
        str(txgen_bin),
        "--iface", iface,
        "--dst-mac", dst_mac,
        "--dst-ip", dst_ip,
        "--family", family,
        "--profile", profile,
        "--frame-size", str(frame_size),
        "--ip-mode", ip_mode,
        "--pps", str(int(pps)),
        "--seconds", str(float(duration_s)),
        "--backend", backend,
        "--seed", str(int(seed)),
        "--isolated-confirmed",
    ]
    if dport is not None:
        cmd.extend(["--dport", str(int(dport))])
    mgmt_iface = lab_env.get_env("LAPIS_MGMT_IFACE")
    if mgmt_iface:
        cmd.extend(["--mgmt-iface", mgmt_iface])
    sub_env = dict(os.environ)
    if mgmt_iface:
        sub_env["LAPIS_MGMT_IFACE"] = mgmt_iface
    mgmt_addrs = lab_env.get_env("LAPIS_MGMT_ADDRS")
    if mgmt_addrs:
        sub_env["LAPIS_MGMT_ADDRS"] = mgmt_addrs
    proc = subprocess.run(cmd, capture_output=True, text=True, env=sub_env)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"lapis_txgen ({backend}) failed rc={proc.returncode}: {detail}")
    return json.loads((proc.stdout or "").strip().splitlines()[-1])


def run_trex_stl_stream(
    *,
    pci_bdf: str,
    dst_ip: str,
    dst_mac: str,
    pps: int,
    duration_s: float,
    frame_size: str = "64",
    family: str = "ipv4",
    isolated_confirmed: bool = False,
    mgmt_iface: str | None = None,
    server: str = "127.0.0.1",
    port: int = 0,
) -> dict:
    """Optional Cisco TRex Stateless (STL) 10GbE hardware-latency adapter (strictly non-mgmt PCIe BDF)."""
    if not isolated_confirmed:
        raise ValueError("refusing TRex TX without isolated_confirmed=True")
    norm_bdf = node1_util.assert_non_mgmt_pci_bdf(pci_bdf, mgmt_iface=mgmt_iface)
    node1_util.assert_lab_dst_ips([dst_ip])
    pci_dir = Path("/sys/bus/pci/devices") / norm_bdf
    orig_driver = None
    driver_link = pci_dir / "driver"
    if driver_link.is_symlink():
        orig_driver = driver_link.resolve().name
    rebound = False
    client = None
    try:
        if orig_driver and orig_driver != "vfio-pci":
            devbind = shutil.which("dpdk-devbind.py") or shutil.which("dpdk-devbind")
            if not devbind:
                raise RuntimeError("dpdk-devbind.py not found; cannot bind PCIe device to vfio-pci")
            r = subprocess.run(["sudo", "-n", devbind, "-b", "vfio-pci", norm_bdf],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"vfio-pci bind failed for {norm_bdf}: {(r.stderr or r.stdout).strip()}")
            rebound = True
        try:
            from trex_stl_lib.api import (  # type: ignore
                STLClient,
                STLFlowLatencyStats,
                STLPktBuilder,
                STLScVmRaw,
                STLStream,
                STLTXCont,
                STLVmFixChecksumHw,
                STLVmFlowVar,
                STLVmWrFlowVar,
            )
        except ImportError as exc:
            raise RuntimeError("trex_stl_lib is not installed in Python environment") from exc

        src_mac = "02:24:11:aa:bb:01"
        total_pps = max(1, int(pps)) if pps > 0 else 14_880_000
        # Vary src_ip across the disjoint FRAME_SWEEP pool and UDP sport across RSS queues (4-tuple X540-T scaling)
        vm_ops = [STLVmFlowVar(name="sport", min_value=40000, max_value=59999, size=2, op="inc")]
        if family == "ipv4":
            vm_ops.extend([
                STLVmFlowVar(name="ip_src", min_value="198.19.128.1", max_value="198.19.143.254", size=4, op="inc"),
                STLVmWrFlowVar(fv_name="ip_src", pkt_offset="IP.src"),
                STLVmWrFlowVar(fv_name="sport", pkt_offset="UDP.sport"),
                STLVmFixChecksumHw(l3_offset="IP", l4_offset="UDP", l4_type=17),
            ])
        else:
            vm_ops.extend([
                STLVmFlowVar(name="ip6_lo", min_value=0x1000, max_value=0x1FFF, size=2, op="inc"),
                STLVmWrFlowVar(fv_name="ip6_lo", pkt_offset=36),
                STLVmWrFlowVar(fv_name="sport", pkt_offset="UDP.sport"),
                STLVmFixChecksumHw(l3_offset="IPv6", l4_offset="UDP", l4_type=17),
            ])
        rss_vm = STLScVmRaw(vm_ops)

        client = STLClient(server=server)
        client.connect()
        client.reset(ports=[port])
        streams = []
        if str(frame_size).upper() == "IMIX":
            # RFC 6985 7:4:1 IMIX stream distribution across proportional continuous streams
            weights = IMIX_WEIGHTS_V6 if family == "ipv6" else IMIX_WEIGHTS
            w_sum = sum(w for _, w in weights)
            for idx, (sz, w) in enumerate(weights):
                raw_pkt = build_frame_sweep_packet(family, sz, src_mac, dst_mac, idx + 1, dst_ip=dst_ip, dport=9999)
                s_pps = max(1, int(round(total_pps * (w / w_sum))))
                streams.append(STLStream(
                    packet=STLPktBuilder(pkt=raw_pkt, vm=rss_vm if sz > 64 or family == "ipv4" else None),
                    mode=STLTXCont(pps=s_pps),
                ))
            lat_pkt = build_frame_sweep_packet(family, 84 if family == "ipv6" else 64, src_mac, dst_mac, 1, dst_ip=dst_ip, dport=9999)
        else:
            raw_pkt = build_frame_sweep_packet(family, frame_size, src_mac, dst_mac, 1, dst_ip=dst_ip, dport=9999)
            use_vm = rss_vm if (family == "ipv4" or int(frame_size) > 64) else None
            streams.append(STLStream(
                packet=STLPktBuilder(pkt=raw_pkt, vm=use_vm),
                mode=STLTXCont(pps=total_pps),
            ))
            lat_pkt = raw_pkt
        streams.append(STLStream(
            packet=STLPktBuilder(pkt=lat_pkt),
            mode=STLTXCont(pps=1000),
            flow_stats=STLFlowLatencyStats(pg_id=1),
        ))
        client.add_streams(streams, ports=[port])
        client.clear_stats()
        client.start(ports=[port], duration=float(duration_s))
        client.wait_on_traffic(ports=[port])
        stats = client.get_stats()
        pstats = stats.get(port, {})
        lstats = stats.get("latency", {}).get(1, {}).get("latency", {})
        return {
            "backend": "trex",
            "pci_bdf": norm_bdf,
            "tx_packets": int(pstats.get("opackets", 0)),
            "tx_bytes": int(pstats.get("obytes", 0)),
            "send_errors": int(pstats.get("oerrors", 0)),
            "hw_latency_us": {
                "avg": lstats.get("average"),
                "max": lstats.get("total_max"),
                "jitter": lstats.get("jitter"),
            },
        }
    finally:
        if client is not None:
            with suppress(Exception):
                client.stop(ports=[port])
                client.disconnect()
        if rebound and orig_driver:
            devbind = shutil.which("dpdk-devbind.py") or shutil.which("dpdk-devbind")
            if devbind:
                r = subprocess.run(["sudo", "-n", devbind, "-b", orig_driver, norm_bdf],
                                   capture_output=True, text=True)
                if r.returncode != 0:
                    raise RuntimeError(
                        f"failed to restore {norm_bdf} back to {orig_driver}: {(r.stderr or r.stdout).strip()}"
                    )


def send_raw_frames(iface, frames_list, *, repeat=1, pps=0, isolated_confirmed=False,
                    allow_link_local_multicast=False, duration_s=None):
    """Send prebuilt L2 frames over AF_PACKET (PACKET_QDISC_BYPASS + sendmmsg) on verified lab iface."""
    if not frames_list or repeat <= 0:
        return {"tx_packets": 0, "tx_bytes": 0, "send_errors": 0}
    dst_ips = _extract_frame_dst_ips(frames_list)
    node1_util.assert_lab_tx_safe(
        iface,
        dst_ips,
        isolated_confirmed=isolated_confirmed,
        allow_link_local_multicast=allow_link_local_multicast,
    )
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    node1_util.enable_qdisc_bypass(sock)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16 << 20)
    fd = sock.fileno()

    n_frames = len(frames_list)
    batch_sz = min(64, n_frames) if pps == 0 or pps >= 500 else 1
    bufs = [ctypes.create_string_buffer(f, len(f)) for f in frames_list]
    iovs = (_Iovec * n_frames)()
    for i, f in enumerate(frames_list):
        iovs[i].iov_base = ctypes.cast(bufs[i], ctypes.c_void_p)
        iovs[i].iov_len = len(f)

    sent = 0
    tx_bytes = 0
    errors = 0
    total_to_send = n_frames * repeat
    interval_ns = (1_000_000_000.0 / pps) if pps > 0 else 0.0
    t0 = time.monotonic_ns()
    deadline_ns = (t0 + int(float(duration_s) * 1_000_000_000)) if duration_s and float(duration_s) > 0 else None
    cursor = 0
    msgs = (_Mmsghdr * batch_sz)()
    try:
        while cursor < total_to_send:
            if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
                break
            cur_batch = min(batch_sz, total_to_send - cursor)
            if interval_ns > 0.0:
                due_ns = t0 + int(cursor * interval_ns)
                if deadline_ns is not None and due_ns >= deadline_ns:
                    break
                rem_ns = due_ns - time.monotonic_ns()
                if rem_ns > 500_000:
                    time.sleep((rem_ns - 200_000) / 1e9)
                while time.monotonic_ns() < due_ns:
                    if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
                        break
                if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
                    break
            for k in range(cur_batch):
                fidx = (cursor + k) % n_frames
                msgs[k].msg_hdr.msg_name = None
                msgs[k].msg_hdr.msg_namelen = 0
                msgs[k].msg_hdr.msg_iov = ctypes.pointer(iovs[fidx])
                msgs[k].msg_hdr.msg_iovlen = 1
                msgs[k].msg_hdr.msg_control = None
                msgs[k].msg_hdr.msg_controllen = 0
                msgs[k].msg_hdr.msg_flags = 0
                msgs[k].msg_len = 0
            ctypes.set_errno(0)
            rc = _LIBC.sendmmsg(fd, msgs, cur_batch, 0)
            if rc > 0:
                for k in range(rc):
                    fidx = (cursor + k) % n_frames
                    sent += 1
                    tx_bytes += len(frames_list[fidx])
                cursor += rc
            else:
                errors += 1
                err = ctypes.get_errno()
                if err in (errno.ENOBUFS, errno.EAGAIN, errno.EWOULDBLOCK):
                    time.sleep(0.0002)
                else:
                    cursor += cur_batch
    finally:
        sock.close()
    elapsed_s = max(1e-6, (time.monotonic_ns() - t0) / 1e9)
    achieved_pps = round(sent / elapsed_s, 2)
    target_pps = float(pps or 0)
    drift_pct = round(100.0 * (achieved_pps - target_pps) / target_pps, 3) if target_pps > 0 else 0.0
    return {
        "tx_packets": sent,
        "tx_bytes": tx_bytes,
        "send_errors": errors,
        "elapsed_s": round(elapsed_s, 4),
        "target_pps": target_pps,
        "achieved_pps": achieved_pps,
        "offered_pps_drift_pct": drift_pct,
    }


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
        "ipv6-suite", "acl-matrix", "acl-hit-probe", "acl-service-probe", "domain-shift",
    ), default="probe")
    parser.add_argument("--family", choices=tuple(VIP), default="ipv4")
    parser.add_argument("--families", default=None, help="comma-separated ipv4,ipv6")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--ssh-user", default=os.environ.get("LAPIS_BENIGN_SSH_USER"), required=False)
    parser.add_argument("--ssh-key", type=Path, default=Path.home() / ".ssh/xdp_lab_ed25519")
    parser.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    parser.add_argument("--src-v4", default=os.environ.get("LAPIS_BENIGN_PRIMARY_V4", BENIGN_SOURCE["ipv4"]))
    parser.add_argument("--src-v6", default=os.environ.get("LAPIS_BENIGN_PRIMARY_V6", BENIGN_SOURCE["ipv6"]))
    parser.add_argument("--dst-v4", default=os.environ.get("LAPIS_VIP_V4", VIP["ipv4"]))
    parser.add_argument("--dst-v6", default=os.environ.get("LAPIS_VIP_V6", VIP["ipv6"]))
    parser.add_argument("--iperf-port", type=int, default=int(os.environ.get("LAPIS_IPERF3_PORT", "5201")))
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--https-port", type=int, default=8443)
    parser.add_argument("--echo-ports", default="9000,9001,9002")
    parser.add_argument("--iface", default=lab_env.get_env("LAPIS_NODE1_IFACE", ""))
    parser.add_argument("--dst-mac", default=os.environ.get("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"))
    parser.add_argument("--duration-s", type=float, default=10.0)
    parser.add_argument("--interval-s", type=float, default=1.0)
    parser.add_argument("--pps", type=int, default=1000)
    parser.add_argument("--frame-size", default="64")
    parser.add_argument("--vector", choices=("arp", "icmp", "syn", "udp", "dns_amp", "ntp_amp"), default="syn")
    parser.add_argument("--subcase", default="valid")
    parser.add_argument("--vlan", type=int, default=100, help="802.1Q VLAN ID for acl-hit-probe")
    parser.add_argument("--backend", choices=("auto", "python", "afxdp", "afpacket", "pktgen", "trex"), default="auto")
    parser.add_argument("--pci-bdf", default=os.environ.get("LAPIS_TREX_PCI_BDF", ""), help="PCIe BDF for --backend trex")
    parser.add_argument("--isolated-confirmed", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    src_ips = {"ipv4": args.src_v4, "ipv6": args.src_v6}
    dst_ips = {"ipv4": args.dst_v4, "ipv6": args.dst_v6}

    if args.mode == "acl-service-probe":
        ports = tuple(map(int, args.echo_ports.split(",")))
        cases = acl_service_cases(args.http_port, args.https_port, ports)
        print(json.dumps(probe_acl_services(cases, src_ips, dst_ips)))
        return 0

    if args.mode == "probe":
        if not args.ssh_user:
            parser.error("provide --ssh-user or LAPIS_BENIGN_SSH_USER")
        try:
            rows = probe_once(
                args.family, args.seed, args.ssh_user, args.ssh_key,
                src_ip=src_ips[args.family], known_hosts=args.known_hosts,
                dst_ip=dst_ips[args.family], iperf_port=args.iperf_port,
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
            dst_ips=dst_ips, iperf_port=args.iperf_port,
        )
        _write_out(args.out, summary)
        print(json.dumps({
            k: summary[k]
            for k in ("families", "duration_s", "attempted", "completed", "bsr_pct", "per_service")
        }))
        return 0

    if not args.isolated_confirmed:
        raise SystemExit("Refusing raw L2 transmission without --isolated-confirmed")

    if args.backend == "trex":
        if args.mode != "frame-sweep":
            parser.error(f"--backend trex only supports --mode frame-sweep (got {args.mode!r})")
        if not args.pci_bdf:
            parser.error("--backend trex requires --pci-bdf (or LAPIS_TREX_PCI_BDF)")
        stats = run_trex_stl_stream(
            pci_bdf=args.pci_bdf,
            dst_ip=dst_ips[args.family],
            dst_mac=args.dst_mac,
            pps=args.pps,
            duration_s=args.duration_s,
            frame_size=args.frame_size,
            family=args.family,
            isolated_confirmed=args.isolated_confirmed,
        )
        result = {"mode": args.mode, "family": args.family, "frame_size": args.frame_size, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0

    # Fail-closed Anti-OOB-Brick gate BEFORE any C (lapis_txgen) or Python AF_PACKET transmission
    check_fams = tuple(args.families.split(",")) if args.families else (args.family,)
    check_dsts = [dst_ips[f] for f in check_fams if f in dst_ips]
    if args.mode == "ipv6-suite":
        check_dsts = [dst_ips["ipv6"]]
    elif args.mode == "single-vector" and args.vector in ("ntp_amp", "dns_amp", "arp"):
        check_dsts = [dst_ips["ipv4"]]
    node1_util.assert_lab_tx_safe(
        args.iface,
        check_dsts,
        isolated_confirmed=args.isolated_confirmed,
        allow_link_local_multicast=(args.mode == "ipv6-suite" and args.subcase == "torture"),
    )

    use_txgen = (
        args.backend in ("afxdp", "afpacket", "pktgen")
        or (args.backend == "auto" and (args.pps == 0 or args.pps >= 10_000) and resolve_txgen_binary() is not None)
    )
    if use_txgen and args.mode == "frame-sweep":
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is None:
            raise RuntimeError(f"backend={args.backend!r} requested but lapis_txgen binary not found")
        stats = _run_lapis_txgen(
            txgen_bin,
            iface=args.iface,
            dst_mac=args.dst_mac,
            dst_ip=dst_ips[args.family],
            profile="imix" if str(args.frame_size).upper() == "IMIX" else "udp",
            pps=args.pps,
            duration_s=args.duration_s,
            backend=args.backend,
            seed=args.seed,
            family=args.family,
            frame_size=args.frame_size,
            ip_mode="disjoint",
            dport=9999,
        )
        result = {"mode": "frame-sweep", "family": args.family, "frame_size": args.frame_size,
                  "target_pps": args.pps, "duration_s": args.duration_s, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0
    if use_txgen and args.mode == "single-vector" and args.vector in ("syn", "udp", "icmp"):
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is None:
            raise RuntimeError(f"backend={args.backend!r} requested but lapis_txgen binary not found")
        fsize = "1400" if (args.vector == "icmp" and args.subcase == "1400B") else ("84" if args.family == "ipv6" else "64")
        prof = "icmpv6" if (args.vector == "icmp" and args.family == "ipv6") else args.vector
        stats = _run_lapis_txgen(
            txgen_bin,
            iface=args.iface,
            dst_mac=args.dst_mac,
            dst_ip=dst_ips[args.family],
            profile=prof,
            pps=args.pps,
            duration_s=args.duration_s,
            backend=args.backend,
            seed=args.seed,
            family=args.family,
            frame_size=fsize,
            ip_mode="disjoint",
        )
        result = {"mode": "single-vector", "vector": args.vector, "subcase": args.subcase, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0
    if use_txgen and args.mode == "ipv6-suite" and args.subcase == "volumetric":
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is None:
            raise RuntimeError(f"backend={args.backend!r} requested but lapis_txgen binary not found")
        stats = _run_lapis_txgen(
            txgen_bin,
            iface=args.iface,
            dst_mac=args.dst_mac,
            dst_ip=dst_ips["ipv6"],
            profile="udp",
            pps=args.pps,
            duration_s=args.duration_s,
            backend=args.backend,
            seed=args.seed,
            family="ipv6",
            frame_size="128",
            ip_mode="disjoint",
            dport=9999,
        )
        result = {"mode": "ipv6-suite", "subcase": args.subcase, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0

    src_mac = _read_iface_mac(args.iface)
    allow_mcast = False

    def _python_repeat(pool_len: int) -> int:
        if args.pps <= 0:
            # Wire-max (pps=0): loop until send_raw_frames hits duration_s deadline.
            return 1_000_000
        return max(1, int((args.pps * args.duration_s + max(1, pool_len) - 1) // max(1, pool_len)))

    if args.mode == "frame-sweep":
        sweep_pool = FRAME_SWEEP_V6_POOL if args.family == "ipv6" else FRAME_SWEEP_V4_POOL
        pool_len = len(sweep_pool) if args.pps <= 0 else min(max(1, int(args.pps * args.duration_s)), len(sweep_pool))
        pool = [
            build_frame_sweep_packet(
                args.family, args.frame_size, src_mac, args.dst_mac, i,
                src_ip=sweep_pool[i % len(sweep_pool)],
                dst_ip=dst_ips[args.family], seed=args.seed, dport=9999,
            )
            for i in range(pool_len)
        ]
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "frame-sweep", "family": args.family, "frame_size": args.frame_size,
                  "target_pps": args.pps, "duration_s": args.duration_s, **stats}
    elif args.mode == "single-vector":
        tpl = lab_frames.make_template(lab_frames.mac_bytes(src_mac), lab_frames.mac_bytes(args.dst_mac))
        if args.vector == "ntp_amp":
            pool = [build_ntp_amp_frame(src_mac, args.dst_mac, i, dst_ip=dst_ips["ipv4"], spoofed=True) for i in range(64)]
        elif args.vector == "dns_amp":
            pool = [build_dns_amp_frame(src_mac, args.dst_mac, i, dst_ip=dst_ips["ipv4"], spoofed=True) for i in range(64)]
        elif args.vector == "arp":
            smac_b = lab_frames.mac_bytes(src_mac)
            bcast_b = b"\xff" * 6
            tpa_b = socket.inet_aton(dst_ips["ipv4"])
            pool = []
            for i in range(64):
                spa_b = socket.inet_aton(BOTNET_V4_SAMPLE[i % len(BOTNET_V4_SAMPLE)])
                arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, smac_b, spa_b, b"\x00" * 6, tpa_b)
                eth = bcast_b + smac_b + struct.pack("!H", 0x0806)
                pool.append((eth + arp).ljust(60, b"\x00"))
        elif args.family == "ipv6":
            eth = lab_frames.mac_bytes(args.dst_mac) + lab_frames.mac_bytes(src_mac) + struct.pack("!H", 0x86DD)
            pool = []
            for i in range(64):
                src6 = BOTNET_V6_SAMPLE[i % len(BOTNET_V6_SAMPLE)]
                dst6 = dst_ips["ipv6"]
                if args.vector == "syn":
                    sport = 1024 + ((i * 257 + args.seed) % 60000)
                    tcp = struct.pack("!HHIIBBHHH", sport, 8080, (i + 1) * 1000, 0, 5 << 4, 0x02, 8192, 0, 0)
                    cs = _l4_checksum_v6(src6, dst6, 6, tcp)
                    tcp = tcp[:16] + struct.pack("!H", cs) + tcp[18:]
                    pool.append(eth + _ipv6_header(6, len(tcp), src6, dst6) + tcp)
                elif args.vector == "icmp":
                    pay_len = 1340 if args.subcase == "1400B" else 24
                    body = b"6" * pay_len
                    ic = struct.pack("!BBHHH", 128, 0, 0, 0x4C56, i & 0xFFFF) + body
                    cs = _l4_checksum_v6(src6, dst6, 58, ic)
                    ic = ic[:2] + struct.pack("!H", cs) + ic[4:]
                    pool.append(eth + _ipv6_header(58, len(ic), src6, dst6) + ic)
                else:
                    pool.append(build_frame_sweep_packet(
                        "ipv6", 128, src_mac, args.dst_mac, i,
                        src_ip=src6, dst_ip=dst6, seed=args.seed, dport=9000 + (i % 3),
                    ))
        else:
            size = 1400 if (args.vector == "icmp" and args.subcase == "1400B") else (60 if args.vector == "syn" else 64)
            pool = []
            for i in range(64):
                src = BOTNET_V4_SAMPLE[i % len(BOTNET_V4_SAMPLE)]
                raw = bytearray(tpl({"profile": args.vector, "size": size, "src_ip": src, "dst_ip": dst_ips["ipv4"]}, i % 8))
                pool.append(bytes(raw))
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "single-vector", "vector": args.vector, "subcase": args.subcase, **stats}
    elif args.mode == "frag-suite":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = []
        for fam in fams:
            if args.subcase == "gro_acl":
                for i in range(16):
                    pool.append(build_frame_sweep_packet(
                        fam, 1518, src_mac, args.dst_mac, i, dst_ip=dst_ips[fam], seed=args.seed,
                    ))
            else:
                pool.extend(build_fragment_frames(
                    args.subcase, fam, src_mac, args.dst_mac, seed=args.seed, dst_ip=dst_ips[fam],
                ))
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "frag-suite", "subcase": args.subcase, "families": list(fams), **stats}
    elif args.mode == "ipv6-suite":
        if args.subcase == "torture":
            pool = build_ipv6_torture_frames(src_mac, args.dst_mac, seed=args.seed, dst_ip=dst_ips["ipv6"])
            allow_mcast = True
        else:
            pool = [
                build_frame_sweep_packet(
                    "ipv6", 128, src_mac, args.dst_mac, i,
                    src_ip=BOTNET_V6_SAMPLE[i % len(BOTNET_V6_SAMPLE)],
                    dst_ip=dst_ips["ipv6"], seed=args.seed, dport=9999,
                )
                for i in range(len(BOTNET_V6_SAMPLE))
            ]
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                allow_link_local_multicast=allow_mcast,
                                duration_s=args.duration_s)
        result = {"mode": "ipv6-suite", "subcase": args.subcase, **stats}
    elif args.mode == "acl-hit-probe":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = [
            build_vlan_udp_packet(
                fam, src_mac, args.dst_mac, args.vlan, idx,
                src_ip=src_ips[fam], dst_ip=dst_ips[fam], dport=9001,
            )
            for fam in fams for idx in range(32)
        ]
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "acl-hit-probe", "vlan": args.vlan, "families": list(fams), **stats}
    elif args.mode == "acl-matrix":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = [
            build_frame_sweep_packet(
                fam, 128, src_mac, args.dst_mac, idx, dst_ip=dst_ips[fam], seed=args.seed,
            )
            for fam in fams for idx in range(len(VALID_ACL_ACTIONS) * 4)
        ]
        stats = send_raw_frames(args.iface, pool, repeat=_python_repeat(len(pool)), pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "acl-matrix", "actions": list(VALID_ACL_ACTIONS), "families": list(fams), **stats}
    else:
        # domain-shift / boiling_frog paced ramp (offset domain_b pool away from primary probe IP .10)
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        is_bf = args.subcase == "boiling_frog"
        if is_bf:
            pool = [
                build_frame_sweep_packet(
                    fam, 512, src_mac, args.dst_mac, i,
                    src_ip=(BOTNET_V6_SAMPLE if fam == "ipv6" else BOTNET_V4_SAMPLE)[i % 32],
                    dst_ip=dst_ips[fam], seed=args.seed,
                )
                for fam in fams for i in range(32)
            ]
        else:
            # Benign Domain B shift: shifted-larger payload distribution (256..1400B) with natural
            # per-source size, port, and order diversity (avoids robotic 1-frame replay per IP).
            rng_db = random.Random(int(args.seed) ^ 0xD0B1B)
            db_sizes = (256, 384, 512, 768, 1024, 1280, 1400)
            pool = []
            for fam in fams:
                for slot in range(8):
                    for i in range(32):
                        seq_id = slot * 32 + i
                        src_ip = (
                            f"2001:2:0:10::{0x20 + i:x}" if fam == "ipv6" else f"198.18.10.{20 + i}"
                        )
                        pool.append(build_frame_sweep_packet(
                            fam, rng_db.choice(db_sizes), src_mac, args.dst_mac, seq_id,
                            src_ip=src_ip, dst_ip=dst_ips[fam], seed=args.seed,
                            dport=9000 + ((i + slot) % 3),
                        ))
            rng_db.shuffle(pool)
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        attacker_ips = (
            sorted({
                (BOTNET_V6_SAMPLE if fam == "ipv6" else BOTNET_V4_SAMPLE)[i % 32]
                for fam in fams for i in range(32)
            })
            if is_bf else []
        )
        result = {
            "mode": "domain-shift", "subcase": args.subcase, "families": list(fams),
            "attacker_ips": attacker_ips, **stats,
        }

    _write_out(args.out, result)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

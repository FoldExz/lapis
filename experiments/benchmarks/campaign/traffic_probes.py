"""Bounded benign application probes and fixed-schedule probe loop for the evaluation VIPs."""

from __future__ import annotations

from contextlib import suppress
import errno
import http.client
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from .traffic_constants import (
    BENIGN_SOURCE,
    DEFAULT_KNOWN_HOSTS,
    IPERF_INTERVAL_S,
    PROBE_DEADLINE_S,
    SERVICES,
    VIP,
    _hook,
)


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
                   "--connect-timeout", "2000", "-n", "128K", "--fq-rate", "1M", "-l", "16K", "-J"],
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


def _http_probe_inproc(family, service, *, src_ip=None, dst_ip=None, timeout=3.0, monotonic=time.monotonic):
    """Zero-fork in-process HTTP/HTTPS probe bound to src_ip, returning (ok, ttfb_ms, transfer_ms)."""
    src = src_ip or BENIGN_SOURCE[family]
    dst = dst_ip or VIP[family]
    is_https = (service == "https")
    port = 8443 if is_https else 8080
    path = "/16k.bin" if is_https else "/1k.bin"
    expected = (b"B" * 16384) if is_https else (b"A" * 1024)
    conn = None
    t0 = monotonic()
    deadline = t0 + max(0.05, float(timeout))
    try:
        if is_https:
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(dst, port, timeout=timeout, source_address=(src, 0), context=ctx)
        else:
            conn = http.client.HTTPConnection(dst, port, timeout=timeout, source_address=(src, 0))
        conn.request("GET", path, headers={"Connection": "close"})
        rem = deadline - monotonic()
        if rem <= 0:
            raise TimeoutError("http probe wall deadline exceeded before response headers")
        if conn.sock is not None:
            conn.sock.settimeout(rem)
        resp = conn.getresponse()
        ttfb_ms = (monotonic() - t0) * 1000.0
        rem = deadline - monotonic()
        if rem <= 0:
            raise TimeoutError("http probe wall deadline exceeded before response body")
        if conn.sock is not None:
            conn.sock.settimeout(rem)
        body = resp.read()
        transfer_ms = (monotonic() - t0) * 1000.0
        ok = (resp.status == 200 and body == expected)
        return ok, ttfb_ms, transfer_ms
    finally:
        if conn is not None:
            with suppress(OSError):
                conn.close()


def _dns_probe_inproc(family, *, src_ip=None, dst_ip=None, timeout=2.0, qname="lab.lapis.internal", txid=0x1234):
    """Zero-fork in-process RFC 1035 UDP DNS A/AAAA probe bound to src_ip."""
    src = src_ip or BENIGN_SOURCE[family]
    dst = dst_ip or VIP[family]
    qtype = 28 if family == "ipv6" else 1  # AAAA=28, A=1
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.strip(".").split(".")) + b"\x00"
    query = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)
    af = socket.AF_INET6 if family == "ipv6" else socket.AF_INET
    with socket.socket(af, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.bind((src, 0))
        client.connect((dst, 53))
        client.send(query)
        resp = client.recv(1024)
        if len(resp) < 12:
            return False
        rid, flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", resp[:12])
        rcode = flags & 0x000F
        is_resp = bool(flags & 0x8000)
        is_trunc = bool(flags & 0x0200)
        return rid == (txid & 0xFFFF) and is_resp and not is_trunc and rcode == 0 and ancount >= 1


def acl_service_cases(http_port, https_port, echo_ports):
    if len(echo_ports) < 3 or len(set(echo_ports[:3])) != 3:
        raise ValueError("S6.1 requires three distinct UDP echo ports")
    # AUD-S61-DUALSTACK-POST: Exercise all 5 ACL actions across BOTH IPv4 (10..50) and IPv6 (60..100).
    return (
        (10, "ipv4", "tcp", http_port, "permit-inspect"),
        (20, "ipv4", "udp", echo_ports[0], "permit-bypass"),
        (30, "ipv4", "udp", echo_ports[1], "drop"),
        (40, "ipv4", "tcp", https_port, "reject"),
        (50, "ipv4", "udp", echo_ports[2], "redirect"),
        (60, "ipv6", "tcp", http_port, "permit-inspect"),
        (70, "ipv6", "udp", echo_ports[0], "permit-bypass"),
        (80, "ipv6", "udp", echo_ports[1], "drop"),
        (90, "ipv6", "tcp", https_port, "reject"),
        (100, "ipv6", "udp", echo_ports[2], "redirect"),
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


def _measure_probe(service, family, seed, command, *, src_ip=None, dst_ip=None,
                   deadline_s=PROBE_DEADLINE_S, budget_ms=None, scheduled_at=None,
                   monotonic=time.monotonic, use_inproc=False):
    rng = random.Random(seed)
    start = monotonic()
    origin = scheduled_at if scheduled_at is not None else start
    schedule_lag_ms = max(0.0, (start - origin) * 1000.0)
    sla_ms = float(deadline_s * 1000) if budget_ms is None else float(budget_ms)
    result = {"service": service, "family": family, "attempted": 1,
              "deadline_ms": sla_ms, "schedule_lag_ms": round(schedule_lag_ms, 3)}
    try:
        if service == "udp_echo":
            port = rng.choice((9000, 9001, 9002))
            result["port"] = port
            ok = _hook("udp_echo", udp_echo)(
                family, port, rng.getrandbits(128).to_bytes(16, "big"),
                src_ip=src_ip, dst_ip=dst_ip, timeout=min(3, deadline_s),
            )
        elif use_inproc and service in ("http", "https"):
            ok, ttfb_ms, transfer_ms = _http_probe_inproc(
                family, service, src_ip=src_ip, dst_ip=dst_ip,
                timeout=min(3.0, deadline_s), monotonic=monotonic,
            )
            if ok:
                result.update(ttfb_ms=ttfb_ms, transfer_ms=transfer_ms)
        elif use_inproc and service == "dns":
            ok = _hook("_dns_probe_inproc", _dns_probe_inproc)(
                family, src_ip=src_ip, dst_ip=dst_ip,
                timeout=min(2.0, deadline_s), txid=rng.getrandbits(16),
            )
        else:
            proc = _hook("subprocess", subprocess).run(command, capture_output=True, check=True, timeout=deadline_s)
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
    except (OSError, subprocess.SubprocessError, http.client.HTTPException, ValueError, KeyError) as exc:
        timed_out = isinstance(exc, (TimeoutError, socket.timeout, subprocess.TimeoutExpired))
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
        if isinstance(exc, subprocess.CalledProcessError):
            err_raw = exc.stderr or b""
            if not err_raw and service == "iperf3" and exc.stdout:
                try:
                    j_out = json.loads(exc.stdout.decode("utf-8", errors="replace"))
                    if isinstance(j_out, dict) and j_out.get("error"):
                        err_raw = str(j_out["error"]).encode("utf-8", errors="replace")
                except ValueError:
                    err_raw = exc.stdout
            err_txt = err_raw.decode("utf-8", errors="replace").strip()
            if err_txt:
                result["error_detail"] = err_txt[:240]
                err_low = err_txt.lower()
                if service == "iperf3" and not timed_out and "timed out" in err_low:
                    timed_out = True
                    result["timed_out"] = True
                if not timed_out:
                    if any(tok in err_low for tok in (
                        "no such file or directory",
                        "not accessible",
                        "permission denied (publickey",
                        "bad permissions",
                        "command not found",
                        "remote host identification has changed",
                        "host key verification failed",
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
    measure_fn = _hook("_measure_probe", _measure_probe)
    with ThreadPoolExecutor(max_workers=len(SERVICES)) as pool:
        futures = [
            pool.submit(measure_fn, service, family, seed, commands.get(service),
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

    def run_scheduled(service, family, probe_seed, due, *, cmd_override=None):
        wait_item = due - monotonic()
        if wait_item > 0:
            sleep(wait_item)
        remaining = due + PROBE_DEADLINE_S - monotonic()
        if remaining <= 0:
            return {"service": service, "family": family, "attempted": 1, "completed": 0,
                    "error": "generator_miss", "deadline_ms": PROBE_DEADLINE_S * 1000}
        cmd = cmd_override if cmd_override is not None else commands[family].get(service)
        result = _hook("_measure_probe", _measure_probe)(
            service, family, probe_seed, cmd,
            src_ip=src_ips[family], dst_ip=dst_ips[family],
            deadline_s=remaining, budget_ms=PROBE_DEADLINE_S * 1000,
            scheduled_at=due, monotonic=monotonic,
            use_inproc=True,
        )
        if result["censored_latency_ms"] is not None:
            result["censored_latency_ms"] = PROBE_DEADLINE_S * 1000
        result["deadline_ms"] = PROBE_DEADLINE_S * 1000
        return result

    iperf_tick_idx = {family: 0 for family in families}
    with ThreadPoolExecutor(max_workers=max_pending) as pool, ThreadPoolExecutor(max_workers=len(families)) as iperf:
        fam_step_s = interval_s / max(1, len(families))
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
                # Stagger IPv4 vs IPv6 across the tick interval, add a small uniform lead offset so the
                # submit loop finishes before worker threads wake (Audit AUD-V6-05), alternate family order
                # per tick to remove systematic family bias, and offset heavy subprocesses (ssh/iperf3).
                lead_s = min(0.015, 0.05 * fam_step_s)
                fam_slot = (idx + tick) % len(families) if len(families) > 1 else 0
                due_fam = due + lead_s + fam_slot * fam_step_s
                for service in active_services:
                    if len(inflight) >= max_pending:
                        planned[tick].append({"service": service, "family": family, "attempted": 1,
                                              "completed": 0, "error": "generator_miss",
                                              "deadline_ms": PROBE_DEADLINE_S * 1000})
                        continue
                    due_svc = due_fam + (0.25 * fam_step_s if service == "ssh" else 0.0)
                    future = pool.submit(run_scheduled, service, family, probe_seed, due_svc)
                    inflight.add(future)
                    planned[tick].append(future)
                previous = iperf_futures.get(family)
                if tick % iperf_stride == 0:
                    if previous is None or previous.done():
                        slot_port = int(iperf_port) + (iperf_tick_idx[family] % 4)
                        iperf_tick_idx[family] += 1
                        iperf_cmd = list(commands[family]["iperf3"])
                        for ci, tok in enumerate(iperf_cmd):
                            if tok == "-p" and ci + 1 < len(iperf_cmd):
                                iperf_cmd[ci + 1] = str(slot_port)
                                break
                        future = iperf.submit(run_scheduled, "iperf3", family, probe_seed, due_fam + 0.45 * fam_step_s, cmd_override=iperf_cmd)
                        iperf_futures[family] = future
                        planned[tick].append(future)
                    else:
                        planned[tick].append({
                            "service": "iperf3", "family": family, "attempted": 1,
                            "completed": 0, "timed_out": True, "error": "iperf3_busy_skip",
                            "deadline_ms": PROBE_DEADLINE_S * 1000,
                            "ok_latency_ms": None, "latency_ms": None,
                            "censored_latency_ms": PROBE_DEADLINE_S * 1000,
                        })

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
    generator_misses = 0
    client_config_errors = 0
    latest_iperf = None
    iperf_reports_by_family: dict[str, dict] = {}
    iperf_reports_all: list[dict] = []
    censored_latency = {svc: [] for svc in SERVICES}
    for step, tick_rows in enumerate(scheduled_rows):
        service_rows = tick_rows
        tick_attempted = sum(int(r.get("attempted", 1)) for r in service_rows if r.get("error") != "generator_miss")
        tick_completed = sum(int(r.get("completed", 0)) for r in service_rows if r.get("error") != "generator_miss")
        attempted_total += tick_attempted
        completed_total += tick_completed
        for row in tick_rows:
            if row.get("error") == "generator_miss":
                generator_misses += 1
                continue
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
            if fam in family_counts:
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
                    iperf_reports_all.append(rep)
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
        "generator_misses": generator_misses,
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

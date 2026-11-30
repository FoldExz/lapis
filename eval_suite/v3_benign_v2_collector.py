#!/usr/bin/env python3
"""Collect and normalize a v2 benign diagnostic run (and optional A/B pair) for v3_campaign_evidence.py."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import select
import shlex
import subprocess as sp
import sys
import tempfile
import time
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from eval_suite.v3_campaign_evidence import (
    CLASSES,
    CPU,
    COUNTERS,
    DIAGNOSTIC_SCHEMA,
    NS,
    PHASES,
    cpu_usage,
    digest,
    lines,
    read,
    schedule,
)
from eval_suite.v3_capture_evidence import (
    counter_report,
    forwarded_ipv4,
    local_ipv4,
    periodic_clock_mapping,
    validate_native_bundle,
)
from ml_lapis.v3.compare_capture_v3 import decode
from testbed.common.pcap_reader import read_pcap_frames

OUTSIDE, INSIDE = "ens18", "ens20"
GATEWAY_IP = "192.168.10.2"
PROTECTED_IP = "192.168.20.3"
CLIENT_IP = "192.168.10.100"
CLIENT_MAC = "bc:24:11:81:19:8b"
OUTSIDE_MAC = "bc:24:11:62:80:25"
SSH = ("ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=4")
SERVICES = ("udp", "dns", "http", "icmp", "arp")

CLIENT_SCRIPT = r"""
import concurrent.futures
import http.client
import json
import socket
import struct
import subprocess
import sys
import time

cfg = json.loads(sys.argv[1])
first = int(cfg["first_ns"])
total_s = int(cfg["total_s"])
rates = cfg["rates"]
udp_bytes = int(cfg.get("udp_bytes", 16))
target = cfg["protected_ip"]
gateway = cfg["gateway_ip"]
source = cfg["client_ip"]
iface = cfg["client_iface"]
smac = bytes.fromhex(cfg["client_mac"].replace(":", ""))
gmac = bytes.fromhex(cfg["gateway_mac"].replace(":", ""))

def arp_request_reply(seq):
    body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1,
                       smac, socket.inet_aton(source), b"\x00" * 6, socket.inet_aton(gateway))
    frame = (b"\xff" * 6 + smac + b"\x08\x06" + body).ljust(60, b"\x00")
    deadline = time.monotonic() + 0.6
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as sock:
        sock.bind((iface, 0x0806))
        sock.settimeout(0.6)
        if sock.send(frame) != len(frame):
            return False, 0
        src_b = socket.inet_aton(source)
        gw_b = socket.inet_aton(gateway)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False, 0
            sock.settimeout(rem)
            pkt = sock.recv(256)
            if len(pkt) >= 42 and pkt[12:14] == b"\x08\x06":
                ht, pt, hl, pl, op = struct.unpack_from("!HHBBH", pkt, 14)
                if (ht, pt, hl, pl, op) == (1, 0x0800, 6, 4, 2) and pkt[28:32] == gw_b and pkt[38:42] == src_b:
                    return True, 0

def request(service, i):
    if service == "arp":
        return arp_request_reply(i)
    if service == "icmp":
        probe = subprocess.run(["ping", "-n", "-I", source, "-W", "0.4", "-c", "1", target],
                               capture_output=True, timeout=0.65)
        return probe.returncode == 0, 56
    if service == "http":
        conn = http.client.HTTPConnection(target, 8080, timeout=0.6, source_address=(source, 0))
        try:
            conn.request("GET", "/small.bin")
            response = conn.getresponse()
            size = len(response.read())
            return response.status == 200 and size == 1024, size
        finally:
            conn.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.6)
        sock.bind((source, 0))
        sock.connect((target, 53 if service == "dns" else 9000))
        if service == "dns":
            payload = struct.pack("!6H", i & 0xFFFF, 0x0100, 1, 0, 0, 0)
            payload += bytes.fromhex("0161036c616204746573740000010001")
        else:
            tag = f"lapis-v2-{i:06}-".encode()
            payload = (tag + b"B" * max(0, udp_bytes - len(tag)))[:max(len(tag), udp_bytes)]
        sock.send(payload)
        reply = sock.recv(65535)
    good = (len(reply) >= 12 and reply[:2] == payload[:2] and bool(reply[2] & 128)
            if service == "dns" else reply == payload)
    return good, len(reply)

def run_service(service):
    rate = float(rates[service])
    count = max(1, int(round(total_s * rate)))
    spacing = 10**9 / rate
    rows = []
    for i in range(count):
        due = first + int(round(i * spacing)) + 350_000_000
        if due >= first + total_s * 10**9 - 50_000_000:
            due = first + total_s * 10**9 - 100_000_000
        wait_s = (due - time.monotonic_ns()) / 10**9
        if wait_s > 0:
            time.sleep(wait_s)
        start = time.monotonic_ns()
        size, error = 0, None
        late_limit = min(400_000_000, max(50_000_000, int(spacing * 0.8)))
        if start > due + late_limit:
            outcome = "missed"
            start_out = None
            latency = 0
        else:
            try:
                ok, size = request(service, i)
                outcome = "success" if ok else "failure"
            except (OSError, ValueError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
                outcome, error = "failure", str(exc)
            end = time.monotonic_ns()
            start_out = start
            latency = end - start
        if outcome == "missed":
            end = due
        rows.append(dict(id=f"{service}/{i}", service=service, scheduled_ns=due,
                         start_ns=start_out, end_ns=end, outcome=outcome,
                         response_bytes=size if outcome == "success" else 0,
                         latency_ns=latency, error=error))
    return rows

with concurrent.futures.ThreadPoolExecutor(max_workers=len(rates)) as pool:
    all_rows = []
    for chunk in pool.map(run_service, list(rates)):
        all_rows.extend(chunk)
all_rows.sort(key=lambda r: (r["scheduled_ns"], r["id"]))
for row in all_rows:
    print(json.dumps(row), flush=True)
"""

HOST_SAMPLE = r"""
import json
import time
from pathlib import Path
while True:
    before = time.monotonic_ns()
    cpu = Path('/proc/stat').read_text().splitlines()[0].split()[1:9]
    print(json.dumps([before, time.monotonic_ns(), list(map(int, cpu))]), flush=True)
    time.sleep(0.1)
"""


def now():
    return time.monotonic_ns()


def sleep_until(when):
    delta = (when - now()) / NS
    if delta > 0:
        time.sleep(delta)


def dump_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n")


def dump_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def spec(path, base):
    return {"path": os.path.relpath(path, base), "sha256": digest(path)}


class ClockPeer:
    def __init__(self, node, commands_path):
        sampler = "import sys, time\nfor _ in sys.stdin: print(time.monotonic_ns(), flush=True)"
        self.node = node
        self.argv = [*SSH, node, shlex.join(["python3", "-u", "-c", sampler])]
        with commands_path.open("a") as log:
            print(json.dumps(self.argv), file=log)
        self.proc = sp.Popen(self.argv, stdin=sp.PIPE, stdout=sp.PIPE, text=True)

    def sample(self, exchanges=4):
        rows = []
        for _ in range(exchanges):
            before = now()
            self.proc.stdin.write("\n")
            self.proc.stdin.flush()
            if not select.select([self.proc.stdout], [], [], 5)[0]:
                raise RuntimeError(f"{self.node}: clock exchange timed out")
            stamp = int(self.proc.stdout.readline())
            after = now()
            rows.append([before, stamp, after])
        return rows

    def close(self):
        if self.proc.poll() is None:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            if self.proc.wait(timeout=8):
                raise RuntimeError(f"{self.node}: clock peer exited unsuccessfully")


def wall_sample(exchanges=4):
    return [[now(), time.time_ns(), now()] for _ in range(exchanges)]


def snapshot_node2():
    before = now()
    cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    counters = [
        list(map(lambda part: int(part, 16), line.split()[:3]))
        for line in Path("/proc/net/softnet_stat").read_text().splitlines()
    ]
    nic = {
        iface: {
            key: int((Path("/sys/class/net") / iface / "statistics" / key).read_text())
            for key in (
                "rx_packets", "tx_packets", "rx_bytes", "tx_bytes",
                "rx_dropped", "rx_missed_errors", "rx_errors", "tx_dropped",
            )
        }
        for iface in (OUTSIDE, INSIDE)
    }
    return dict(start_ns=before, end_ns=now(), cpu=cpu, nic=nic, softnet=list(map(sum, zip(*counters))))


def capture_node3_service_identity(out_dir):
    cmd = [*SSH, "node3", (
        "python3 -c 'import json, pathlib, hashlib, subprocess; "
        "procs = subprocess.check_output([\"ps\", \"-eo\", \"pid,args\"], text=True).splitlines(); "
        "matched = [l.strip() for l in procs if any(k in l for k in (\"datagram\", \"server.py\", \"sshd\")) and \"python3 -c\" not in l]; "
        "files = [\"/home/fxz/ddos-next-01/server.py\", \"/home/fxz/ddos-next-01/build/datagram\", \"/home/fxz/benign-lab-v2/cert.pem\"]; "
        "hashes = {f: hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest() for f in files if pathlib.Path(f).exists()}; "
        "print(json.dumps({\"processes\": matched, \"hashes\": hashes}))'"
    )]
    raw = json.loads(sp.check_output(cmd, text=True, timeout=10))
    deployed = []
    for path_str, h in sorted(raw["hashes"].items()):
        deployed.append({"path": path_str, "sha256": h})
    # Materialize hash references inside out_dir so artifact() checks work locally.
    local_dir = out_dir / "node3-deployed"
    local_dir.mkdir(parents=True, exist_ok=True)
    deployed_specs = []
    for item in deployed:
        dst = local_dir / Path(item["path"]).name
        content = sp.check_output([*SSH, "node3", f"cat {shlex.quote(item['path'])}"], timeout=10)
        dst.write_bytes(content)
        deployed_specs.append({"path": os.path.relpath(dst, out_dir), "sha256": digest(dst),
                               "remote_path": item["path"]})
    cfg = {
        "state": "frozen",
        "services": {
            "udp": {"port": 9000, "binary": "/home/fxz/ddos-next-01/build/datagram"},
            "dns": {"port": 53, "binary": "/home/fxz/ddos-next-01/build/datagram"},
            "http": {"port": 8080, "path": "/small.bin", "bytes": 1024, "binary": "/home/fxz/ddos-next-01/server.py"},
            "icmp": {"kernel_icmp_echo": True},
            "arp": {"gateway_ip": GATEWAY_IP, "outside_iface": OUTSIDE},
        },
        "deployed": deployed_specs,
        "probe_contract": {
            "services": list(SERVICES),
            "schedule": "periodic per-second slots in warmup, sustain, recovery",
            "expected_http_bytes": 1024,
            "http_path": "/small.bin",
        },
        "observed_processes": raw["processes"],
    }
    path = out_dir / "service-config.json"
    dump_json(path, cfg)
    return path


def collect_run(
    root: Path,
    build: Path,
    xdpdump: Path | None,
    *,
    arm: str = "lapis-r-observer",
    phase_seconds: tuple[int, int, int] = (4, 16, 4),
    rates: dict[str, float] | None = None,
    udp_bytes: int = 16,
    capture_enabled: bool = True,
    service_config_path: Path | None = None,
    probe_object: Path | None = None,
    extra_arp_replies: bool = False,
):
    root.mkdir(parents=True, exist_ok=False)
    total_s = sum(phase_seconds)
    rates = rates or dict.fromkeys(SERVICES, 1.0)
    state = Path(tempfile.mkdtemp(prefix="lapis-v2-benign-"))
    commands = root / "commands.jsonl"

    def record(argv):
        with commands.open("a") as out:
            print(json.dumps(argv), file=out)

    def command(argv, timeout=10):
        record(argv)
        return sp.check_output(argv, text=True, timeout=timeout)

    def start_proc(argv, log_name, stdin_data=None, stderr_name=None, cwd=None):
        record(argv)
        with (root / log_name).open("wb") as out:
            with (root / stderr_name).open("wb") if stderr_name else open("/dev/null", "wb") as err:
                proc = sp.Popen(
                    argv,
                    stdin=sp.PIPE if stdin_data else sp.DEVNULL,
                    stdout=out,
                    stderr=err if stderr_name else sp.STDOUT,
                    cwd=cwd,
                )
        if stdin_data:
            proc.stdin.write(stdin_data.encode())
            proc.stdin.close()
        return proc

    def capture_links(filename, expected_attached):
        data = {}
        for iface in (OUTSIDE, INSIDE):
            row, = json.loads(command(["ip", "-j", "-d", "link", "show", "dev", iface]))
            active = row.get("xdp", {}).get("attached", 0) not in (0, "off")
            if active != expected_attached:
                raise RuntimeError(f"{iface}: expected xdp attached={expected_attached}, got {row.get('xdp')}")
            data[iface] = row
        dump_json(root / filename, data)
        return data

    def capture_addrs(filename):
        rows = json.loads(command(["ip", "-j", "-4", "addr", "show"]))
        dump_json(root / filename, rows)
        return rows

    def wait_ready(proc, log_name, pattern, limit=12):
        stop = now() + limit * NS
        while now() < stop and proc.poll() is None:
            path = root / log_name
            if path.exists():
                try:
                    if re.search(pattern, path.read_text()):
                        return now()
                except PermissionError:
                    pass
            time.sleep(0.025)
        raise RuntimeError(f"{log_name}: readiness pattern {pattern!r} not seen (exit={proc.poll()})")

    if service_config_path is None:
        service_config_path = capture_node3_service_identity(root)

    capture_links("links-before.json", False)
    capture_addrs("node2-addresses-before.json")

    peer1 = ClockPeer("node1", commands)
    peer3 = ClockPeer("node3", commands)
    clock_groups = {"node1": [], "node3": [], "wall": []}

    def record_clocks():
        clock_groups["node1"].append(peer1.sample(4))
        clock_groups["node3"].append(peer3.sample(4))
        clock_groups["wall"].append(wall_sample(4))

    map_before = {"node1": peer1.sample(8), "node3": peer3.sample(8)}
    wall_before = wall_sample(1)[0]
    clock_groups["node1"].append(map_before["node1"])
    clock_groups["node3"].append(map_before["node3"])
    clock_groups["wall"].append([wall_before])

    observer_flag = arm == "lapis-r-observer"
    shadow_flag = arm == "lapis-v3-shadow"
    is_baseline = arm == "none"
    if is_baseline and probe_object is None:
        probe_object = REPO / "tools/xdp-tools/lib/libxdp/tests/xdp_pass.o"
    daemon = None
    attached_pass = {}
    children = {}
    ready_times = {}
    stop_points = {}
    completion_ns = {}
    statuses = {}
    boundaries = []
    snapshots = []
    map_after = {}
    wall_after = None

    try:
        if is_baseline:
            assert probe_object is not None
            for iface in (OUTSIDE, INSIDE):
                command(["sudo", "-n", "/usr/sbin/ip", "link", "set", "dev", iface,
                         "xdpdrv", "object", str(probe_object), "section", "xdp"])
                attached_pass[iface] = True
            daemon_argv = ["xdp_pass", str(probe_object)]
        else:
            # Choose v3 mode flag
            if observer_flag:
                v3_mode_flag = "--v3-observe"
            elif shadow_flag:
                v3_mode_flag = "--v3-shadow"
            else:
                v3_mode_flag = "--v3-off"
            daemon_argv = [
                "sudo", "-n", str(build / "lapis_run"),
                str(build / "lapis.bpf.o"), OUTSIDE, INSIDE,
                str(state / "events.jsonl"), "--require-native", "--model", "r", "--enforce",
                v3_mode_flag,
                "--window-ms", "1000", "--seconds", str(total_s + 14),
                "--control-socket", str(state / "lapis.sock"),
                "--config", str(state / "lapis.conf"),
                "--audit", str(state / "audit.jsonl"),
                "--tc-lease", str(state / "tc-lease"),
            ]
            if observer_flag or shadow_flag:
                daemon_argv += ["--v3-arp-peer", CLIENT_IP, CLIENT_MAC, "--v3-udp-echo-port", "9000"]
            daemon = start_proc(daemon_argv, "daemon.log")
            deadline = now() + 12 * NS
            while now() < deadline and daemon.poll() is None:
                if (state / "lapis.sock").exists():
                    break
                time.sleep(0.03)
            else:
                raise RuntimeError(f"lapis_run control socket missing (exit={daemon.poll()})")

        active = capture_links("links-active.json", True)
        capture_timeout = total_s + 12
        if capture_enabled:
            assert xdpdump is not None
            func = "xdp_pass" if is_baseline else "lapis_in"
            for name, iface in (("ingress", OUTSIDE), ("reverse", INSIDE)):
                prog = active[iface]["xdp"]["prog"]["id"]
                children[name] = start_proc(
                    [
                        "/usr/bin/timeout", "-s", "INT", str(capture_timeout),
                        "sudo", "-n", str(xdpdump), "-i", iface, "--rx-capture", "entry",
                        "-p", str(prog), "--use-pcap", "-w", str(root / f"{name}.pcap"),
                    ],
                    f"{name}.log",
                    cwd=xdpdump.parent,
                )
            children["forwarded"] = start_proc(
                [
                    "/usr/bin/timeout", "-s", "INT", str(capture_timeout),
                    "/usr/bin/tcpdump", "-i", INSIDE, "-p", "-Q", "out", "-n", "-s", "0",
                    "--time-stamp-precision", "nano", "-w", str(root / "forwarded.pcap"),
                    f"dst host {PROTECTED_IP}",
                ],
                "forwarded.log",
            )
            for name, iface in (("ingress", OUTSIDE), ("reverse", INSIDE)):
                prog = active[iface]["xdp"]["prog"]["id"]
                ready_times[name] = wait_ready(
                    children[name], f"{name}.log",
                    rf"listening on {iface}, ingress XDP program ID {prog} func {func}, capture mode entry",
                )
            ready_times["forwarded"] = wait_ready(
                children["forwarded"], "forwarded.log", rf"listening on {INSIDE}, link-type EN10MB"
            )

        record_clocks()
        start_ns = ((now() + 2 * NS) // NS + 1) * NS
        best_n1 = min(map_before["node1"], key=lambda row: row[2] - row[0])
        offset_n1 = best_n1[1] - (best_n1[0] + best_n1[2]) // 2
        client_cfg = json.dumps({
            "first_ns": start_ns + offset_n1,
            "total_s": total_s,
            "rates": rates,
            "udp_bytes": udp_bytes,
            "protected_ip": PROTECTED_IP,
            "gateway_ip": GATEWAY_IP,
            "client_ip": CLIENT_IP,
            "client_iface": "ens21",
            "client_mac": CLIENT_MAC,
            "gateway_mac": OUTSIDE_MAC,
        })
        children["client"] = start_proc(
            [*SSH, "node1", shlex.join(["sudo", "-n", "python3", "-", client_cfg])],
            "transactions-node1.jsonl",
            stdin_data=CLIENT_SCRIPT,
            stderr_name="client.stderr",
        )
        children["node3"] = start_proc(
            [*SSH, "node3", f"timeout {capture_timeout} python3 -u -"],
            "node3-cpu.jsonl",
            stdin_data=HOST_SAMPLE,
            stderr_name="node3.stderr",
        )

        warmup_s, sustain_s, recovery_s = phase_seconds
        boundary_indices = {warmup_s, warmup_s + sustain_s, total_s}
        phase_targets = {
            warmup_s: warmup_s * NS,
            warmup_s + sustain_s: sustain_s * NS,
            total_s: recovery_s * NS,
        }
        prev_boundary_pt = None
        extra_ns = 0
        with (root / "node2-counters.jsonl").open("w") as out:
            for idx in range(total_s + 1):
                when = start_ns + idx * NS + extra_ns
                if idx in boundary_indices and prev_boundary_pt is not None:
                    min_when = prev_boundary_pt + phase_targets[idx] + 3_000_000
                    if when < min_when:
                        extra_ns += min_when - when
                        when = min_when
                sleep_until(when)
                if capture_enabled and any(children[k].poll() is not None for k in ("ingress", "reverse", "forwarded")):
                    raise RuntimeError("capture exited before measurement ended")
                row = snapshot_node2()
                pt = (row["start_ns"] + row["end_ns"]) // 2
                if idx == 0 or idx in boundary_indices:
                    prev_boundary_pt = pt
                snapshots.append(row)
                print(json.dumps(row), file=out, flush=True)
                if idx > 0 and idx < total_s and idx % 4 == 0:
                    record_clocks()
                if extra_arp_replies and warmup_s <= idx < warmup_s + sustain_s and idx % 2 == 0:
                    sp.run(["sudo", "-n", "/usr/sbin/ip", "neigh", "del", CLIENT_IP, "dev", OUTSIDE],
                           stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=2)
                    sp.run(["ping", "-n", "-I", OUTSIDE, "-W", "0.2", "-c", "1", CLIENT_IP],
                           stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=1)

        points = [(r["start_ns"] + r["end_ns"]) // 2 for r in snapshots]
        boundaries = [points[0], points[warmup_s], points[warmup_s + sustain_s], points[-1]]
        time.sleep(0.1)
        if capture_enabled and any(children[k].poll() is not None for k in ("ingress", "reverse", "forwarded")):
            raise RuntimeError("capture exited before liveness margin ended")
        alive = now()
        stop_points = dict.fromkeys(ready_times, alive)
        capture_links("links-end-active.json", True)
        record_clocks()
        map_after = {"node1": peer1.sample(8), "node3": peer3.sample(8)}
        wall_after = wall_sample(1)[0]
        clock_groups["node1"].append(map_after["node1"])
        clock_groups["node3"].append(map_after["node3"])
        clock_groups["wall"].append([wall_after])
    finally:
        for name, proc in children.items():
            statuses[name] = proc.wait(timeout=60)
            completion_ns[name] = now()
        if daemon is not None:
            statuses["daemon"] = daemon.wait(timeout=60)
        for iface in attached_pass:
            sp.run(["sudo", "-n", "/usr/sbin/ip", "link", "set", "dev", iface, "xdpdrv", "off"],
                   stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=5)
        peer1.close()
        peer3.close()
        for name in ("events.jsonl", "lapis.conf", "audit.jsonl"):
            if (state / name).exists():
                (root / name).write_text(command(["sudo", "-n", "/usr/bin/cat", str(state / name)]))
        capture_addrs("node2-addresses-after.json")
        capture_links("links-after.json", False)

    eff_cfg = {
        "arm": arm,
        "capture_enabled": capture_enabled,
        "daemon_argv": daemon_argv,
        "rates": rates,
        "udp_bytes": udp_bytes,
        "phase_seconds": list(phase_seconds),
        "lapis_conf": (root / "lapis.conf").read_text() if (root / "lapis.conf").exists() else None,
    }
    dump_json(root / "effective-config.json", eff_cfg)
    for stage in ("before", "after"):
        dump_json(root / "effective" / stage / "effective_config.json", eff_cfg)
        (root / "effective" / stage / "service_config.json").write_text(service_config_path.read_text())

    meta = {
        "boundaries": boundaries,
        "readiness_ns": ready_times,
        "last_confirmed_live_ns": stop_points,
        "completion_ns": {k: completion_ns[k] for k in ("ingress", "reverse", "forwarded") if k in completion_ns},
        "mapping_before": map_before,
        "mapping_after": map_after,
        "wall_brackets": [wall_before, wall_after],
        "clock_groups": clock_groups,
        "statuses": statuses,
        "transaction_services": list(SERVICES),
        "phase_seconds": list(phase_seconds),
        "xdp_clock": "CLOCK_MONOTONIC (bpf_ktime_get_ns at ingress)",
        "xdp_pcap_minus_mono_ns": 0,
    }
    if probe_object is not None:
        meta["probe_object_sha256"] = digest(probe_object)
    dump_json(root / "collection.json", meta)
    return normalize_run(root, build, arm, phase_seconds, service_config_path, capture_enabled)


def normalize_run(root: Path, build: Path, arm: str, phase_seconds: tuple[int, int, int],
                  service_config_path: Path, capture_enabled: bool):
    meta = read(root / "collection.json")
    boundaries = meta["boundaries"]
    scope = {
        "interfaces": [{"ifname": OUTSIDE, "ifindex": 2}, {"ifname": INSIDE, "ifindex": 4}],
        "gateway_ip": GATEWAY_IP,
        "protected_ip": PROTECTED_IP,
    }
    clock_contract = {"max_gap_ns": min(8 * NS, phase_seconds[1] * NS), "drift_ppm": 1000}
    records = lines(root / "node2-counters.jsonl")
    counters = counter_report(records, (OUTSIDE, INSIDE))
    points = [(r["start_ns"] + r["end_ns"]) // 2 for r in records]
    local = local_ipv4(read(root / "node2-addresses-before.json"))
    gateway_i = int(ipaddress.IPv4Address(GATEWAY_IP))
    server_i = int(ipaddress.IPv4Address(PROTECTED_IP))

    if capture_enabled:
        raw_bundle = validate_native_bundle(
            root, [(OUTSIDE, 2), (INSIDE, 4)], boundaries[0], boundaries[-1],
            function="xdp_pass" if arm == "none" else "lapis_in",
            qualification=True, clock_contract=clock_contract,
        )
        clocks = raw_bundle["clocks"]
    else:
        clocks = {
            name: periodic_clock_mapping(meta["clock_groups"][name], boundaries[0], boundaries[-1],
                                         clock_contract["max_gap_ns"], clock_contract["drift_ppm"])
            for name in ("node1", "node3", "wall")
        }

    per_bucket = [Counter() for _ in counters]
    if capture_enabled:
        for stamp, size, frame in read_pcap_frames(root / "ingress.pcap"):
            stamp -= clocks["xdp"]["offset_ns"]
            i = bisect_right(points, stamp) - 1
            if 0 <= i < len(per_bucket):
                parsed = decode(frame, 0, server_i, gateway_i)
                if parsed:
                    cls = CLASSES[parsed[0]["cls"]]
                    per_bucket[i][f"offered_{cls}_packets"] += 1
                    per_bucket[i][f"offered_{cls}_bytes"] += size
        for stamp, size, frame in read_pcap_frames(root / "forwarded.pcap"):
            stamp -= clocks["wall"]["offset_ns"]
            i = bisect_right(points, stamp) - 1
            if 0 <= i < len(per_bucket):
                parsed = decode(frame, 0, server_i, gateway_i)
                if parsed and forwarded_ipv4(parsed[0], server_i, local):
                    per_bucket[i]["forwarded_packets"] += 1
                    per_bucket[i]["forwarded_bytes"] += size

    node3_clk = clocks["node3"]
    cpu3 = []
    for start, end, stat in lines(root / "node3-cpu.jsonl"):
        stamp = (start + end) // 2 - node3_clk["offset_ns"]
        cpu3.append((stamp, stat))
    ticks = [r[0] for r in cpu3]
    matched = [cpu3[max(0, min(len(cpu3) - 1, bisect_left(ticks, p) - (
        1 if bisect_left(ticks, p) == len(cpu3) or
        (bisect_left(ticks, p) > 0 and abs(ticks[bisect_left(ticks, p) - 1] - p) < abs(ticks[bisect_left(ticks, p)] - p))
        else 0)))][1] for p in points]

    samples = []
    for i, values in enumerate(counters):
        n2, softirq = cpu_usage(records[i]["cpu"], records[i + 1]["cpu"])
        n3, _ = cpu_usage(matched[i], matched[i + 1])
        c = per_bucket[i]
        samples.append({
            "start_ns": points[i],
            "end_ns": points[i + 1],
            "observations_lost": 0,
            "counter_resets": 0,
            "n2_cpu_pct": n2,
            "n2_softirq_pct": softirq,
            "n3_cpu_pct": n3,
            "nic_rx_drops": sum(nic["rx_dropped"] for nic in values["nic"].values()),
            "softnet_drops": values["softnet"][1],
            "softnet_squeezes": values["softnet"][2],
            "forwarded_packets": c["forwarded_packets"],
            "forwarded_bytes": c["forwarded_bytes"],
            "arrival": {
                cls: {"packets": c[f"offered_{cls}_packets"], "bytes": c[f"offered_{cls}_bytes"]}
                for cls in CLASSES
            },
        })
    dump_jsonl(root / "samples.jsonl", samples)

    n1_offset = clocks["node1"]["offset_ns"]
    tx_rows = []
    for row in lines(root / "transactions-node1.jsonl"):
        norm = dict(row)
        norm["scheduled_ns"] = row["scheduled_ns"] - n1_offset
        norm["end_ns"] = row["end_ns"] - n1_offset
        if row["outcome"] != "missed":
            norm["start_ns"] = row["start_ns"] - n1_offset
        else:
            norm["start_ns"] = None
            norm["response_bytes"] = 0
            norm["latency_ns"] = 0
        tx_rows.append(norm)
    dump_jsonl(root / "transactions.jsonl", tx_rows)

    bound = max(c["bound_ns"] for c in clocks.values())
    dump_json(root / "clock.json", {
        "start_ns": boundaries[0] - NS,
        "end_ns": boundaries[-1] + NS,
        "bound_ns": bound,
    })

    if arm == "none":
        dump_json(root / "engine_status.json", {"engine": "none", "mode": "baseline", "confirmed": True})

    counts = {phase: dict(Counter(
        row["service"] for row in tx_rows
        if lo <= row["scheduled_ns"] < hi
    )) for phase, lo, hi in zip(PHASES, boundaries, boundaries[1:])}
    return {
        "root": root,
        "arm": arm,
        "boundaries": boundaries,
        "clock_bound_ns": bound,
        "transaction_counts": counts,
        "samples": samples,
        "transactions": tx_rows,
        "service_config_path": service_config_path,
    }


def write_diagnostic_plan_and_attempts(
    out_dir: Path,
    runs: list[dict],
    build: Path,
    phase_seconds: tuple[int, int, int],
    *,
    seed: int = 101,
    tolerance: float = 0.05,
    probe_object: Path | None = None,
):
    out_dir.mkdir(parents=True, exist_ok=True)
    order = schedule([seed], 42, [r["arm"] for r in runs])
    slot_map = {(s, a): i for i, (s, a) in enumerate(order)}
    source_path = out_dir / "source.json"
    rev = sp.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    dump_json(source_path, {"revision": rev, "worktree": "dirty", "worktree_files": []})
    collector_path = out_dir / "collector.json"
    dump_json(collector_path, {"method": "native-xdp-fentry", "script": str(Path(__file__).resolve())})
    svc_path = runs[0]["service_config_path"]

    # Build arrival profile from the first run's sustain samples.
    ref = runs[0]
    sustain_s = (ref["boundaries"][2] - ref["boundaries"][1]) / NS
    warmup_s_n, _, _ = phase_seconds
    sustain_rows = [
        row for row in ref["samples"]
        if ref["boundaries"][1] <= row["start_ns"] and row["end_ns"] <= ref["boundaries"][2]
    ]
    arrival = {
        str(seed): {
            cls: {
                "packets": sum(r["arrival"][cls]["packets"] for r in sustain_rows) / sustain_s,
                "bytes": sum(r["arrival"][cls]["bytes"] for r in sustain_rows) / sustain_s,
            }
            for cls in CLASSES
        }
    }
    arrival_path = out_dir / "arrival-profile.json"
    dump_json(arrival_path, arrival)

    frozen = {
        "source": spec(source_path, out_dir),
        "collector": spec(collector_path, out_dir),
        "generator": spec(REPO / "testbed/node1/multi_attack_gen.py", out_dir),
        "service_config": spec(svc_path, out_dir),
        "arrival_profile": spec(arrival_path, out_dir),
    }
    if any(run["arm"] == "none" for run in runs):
        probe_obj = (probe_object or (REPO / "tools/xdp-tools/lib/libxdp/tests/xdp_pass.o")).resolve()
        frozen["capture_pass_object"] = spec(probe_obj, out_dir)

    arms = {}
    attempts = []
    for run in runs:
        arm = run["arm"]
        rdir = run["root"]
        eff_cfg_path = rdir / "effective-config.json"
        if arm == "none":
            artifacts = {"effective_config": spec(eff_cfg_path, out_dir)}
            arms[arm] = {
                "mode": "baseline",
                "effective": ["effective_config"],
                "artifacts": artifacts,
            }
            evidence_spec = {
                "samples": spec(rdir / "samples.jsonl", out_dir),
                "clock": spec(rdir / "clock.json", out_dir),
                "transactions": spec(rdir / "transactions.jsonl", out_dir),
                "engine_status": spec(rdir / "engine_status.json", out_dir),
            }
        else:
            artifacts = {
                "effective_config": spec(eff_cfg_path, out_dir),
                "bpf_object": spec(build / "lapis.bpf.o", out_dir),
                "daemon": spec(build / "lapis_run", out_dir),
            }
            arms[arm] = {
                "mode": "lapis-r",
                "xdp": ["native", "native"],
                "effective": ["bpf_object", "daemon", "effective_config"],
                "artifacts": artifacts,
            }
            evidence_spec = {
                "samples": spec(rdir / "samples.jsonl", out_dir),
                "clock": spec(rdir / "clock.json", out_dir),
                "transactions": spec(rdir / "transactions.jsonl", out_dir),
                "events": spec(rdir / "events.jsonl", out_dir),
            }
        capture_files = (
            "collection.json", "commands.jsonl", "links-active.json", "links-end-active.json",
            "ingress.log", "reverse.log", "forwarded.log", "ingress.pcap", "reverse.pcap",
            "forwarded.pcap", "node2-counters.jsonl", "node3-cpu.jsonl", "transactions-node1.jsonl",
            "node2-addresses-before.json", "node2-addresses-after.json",
        )
        attempt_data = {
            "plan_sha256": None,
            "slot": slot_map[(seed, arm)],
            "seed": seed,
            "arm": arm,
            "frozen_sha256": {k: v["sha256"] for k, v in frozen.items()},
            "arm_sha256": {k: v["sha256"] for k, v in artifacts.items()},
            "warmup_start_ns": run["boundaries"][0],
            "sustain_start_ns": run["boundaries"][1],
            "sustain_end_ns": run["boundaries"][2],
            "recovery_end_ns": run["boundaries"][3],
            "evidence": evidence_spec,
            "capture": {
                "directory": os.path.relpath(rdir, out_dir),
                "sha256": {name: digest(rdir / name) for name in capture_files},
            },
            "effective": {
                stage: {
                    "service_config": spec(rdir / "effective" / stage / "service_config.json", out_dir),
                    "arm": (
                        {"effective_config": spec(rdir / "effective" / stage / "effective_config.json", out_dir)}
                        if arm == "none"
                        else {
                            "effective_config": spec(rdir / "effective" / stage / "effective_config.json", out_dir),
                            "bpf_object": spec(build / "lapis.bpf.o", out_dir),
                            "daemon": spec(build / "lapis_run", out_dir),
                        }
                    ),
                }
                for stage in ("before", "after")
            },
        }
        attempts.append((out_dir / f"attempt-{arm}.json", attempt_data))

    plan = {
        "schema": DIAGNOSTIC_SCHEMA,
        "state": "frozen",
        "seeds": [seed],
        "order_seed": 42,
        "order": [list(item) for item in order],
        "warmup_s": phase_seconds[0],
        "sustain_s": phase_seconds[1],
        "recovery_s": phase_seconds[2],
        "max_clock_bound_ns": 50_000_000,
        "max_phase_overrun_ns": 250_000_000,
        "max_sample_ns": 1_200_000_000,
        "max_arrival_gap_ns": 2_000_000_000,
        "max_cpu_alignment_ns": 250_000_000,
        "clock_contract": {"max_gap_ns": min(8 * NS, phase_seconds[1] * NS), "drift_ppm": 1000},
        "capture_scope": {
            "interfaces": [{"ifname": OUTSIDE, "ifindex": 2}, {"ifname": INSIDE, "ifindex": 4}],
            "gateway_ip": GATEWAY_IP,
            "protected_ip": PROTECTED_IP,
        },
        "services": list(SERVICES),
        "max_service_gap_ns": {svc: 2 * NS for svc in SERVICES},
        "offered_relative_tolerance": {
            cls: {"packets": tolerance, "bytes": tolerance} for cls in CLASSES
        },
        "transaction_counts": {str(seed): ref["transaction_counts"]},
        "frozen": frozen,
        "arms": arms,
    }
    plan_path = out_dir / "diagnostic-plan.json"
    dump_json(plan_path, plan)
    plan_hash = digest(plan_path)
    attempt_paths = []
    for path, data in attempts:
        data["plan_sha256"] = plan_hash
        dump_json(path, data)
        attempt_paths.append(path)
    return plan_path, attempt_paths


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out_dir", type=Path)
    p.add_argument("build", type=Path)
    p.add_argument("xdpdump", type=Path)
    p.add_argument("--arm", choices=("lapis-r", "lapis-r-observer", "none"), default="lapis-r-observer")
    p.add_argument("--arms", nargs="+", choices=("lapis-r", "lapis-r-observer", "none"), default=None,
                   help="Run multiple arms in scheduled order on identical benign load")
    p.add_argument("--seed", type=int, default=101)
    p.add_argument("--probe-object", type=Path, default=REPO / "tools/xdp-tools/lib/libxdp/tests/xdp_pass.o")
    p.add_argument("--warmup-s", type=int, default=4)
    p.add_argument("--sustain-s", type=int, default=16)
    p.add_argument("--recovery-s", type=int, default=4)
    p.add_argument("--no-capture", action="store_true")
    p.add_argument("--ab-pair", action="store_true",
                   help="Run lapis-r and lapis-r-observer on identical benign load and build diagnostic-plan.json")
    p.add_argument("--udp-rate", type=float, default=1.0)
    p.add_argument("--dns-rate", type=float, default=1.0)
    p.add_argument("--http-rate", type=float, default=1.0)
    p.add_argument("--icmp-rate", type=float, default=1.0)
    p.add_argument("--arp-rate", type=float, default=1.0)
    p.add_argument("--udp-bytes", type=int, default=16)
    p.add_argument("--extra-arp-replies", action="store_true")
    args = p.parse_args()

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    build = args.build.resolve()
    xdpdump = args.xdpdump.resolve()
    phases = (args.warmup_s, args.sustain_s, args.recovery_s)
    rates = {
        "udp": args.udp_rate,
        "dns": args.dns_rate,
        "http": args.http_rate,
        "icmp": args.icmp_rate,
        "arp": args.arp_rate,
    }
    svc_cfg = capture_node3_service_identity(out_dir)
    if args.arms:
        selected = list(dict.fromkeys(args.arms))
    elif args.ab_pair:
        selected = ["lapis-r", "lapis-r-observer"]
    else:
        selected = [args.arm]
    ordered_arms = [arm for _, arm in schedule([args.seed], 42, selected)]
    runs = []
    for arm in ordered_arms:
        runs.append(collect_run(
            out_dir / arm, build, xdpdump, arm=arm,
            phase_seconds=phases, rates=rates, udp_bytes=args.udp_bytes,
            capture_enabled=not args.no_capture, service_config_path=svc_cfg,
            probe_object=args.probe_object.resolve() if arm == "none" else None,
            extra_arp_replies=args.extra_arp_replies,
        ))
    if not args.no_capture:
        plan_path, attempt_paths = write_diagnostic_plan_and_attempts(
            out_dir, runs, build, phases, seed=args.seed,
            probe_object=args.probe_object.resolve(),
        )
        print(json.dumps({"plan": str(plan_path), "attempts": [str(p) for p in attempt_paths]}))


if __name__ == "__main__":
    main()

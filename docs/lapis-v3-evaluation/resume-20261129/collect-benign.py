#!/usr/bin/env python3
"""Collect a short benign diagnostic from the dedicated three-node LAPIS testbed."""

import argparse
import json
import re
import select
import shlex
import subprocess as sp
import tempfile
import time
from pathlib import Path

NS = 10**9
OUTSIDE, INSIDE = "ens18", "ens20"
SSH = ("ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
       "-o", "ConnectTimeout=4")
SERVICES = ("udp", "dns", "http", "icmp")
PHASE_SECONDS = (5, 24, 5)
CLIENT = r"""
import concurrent.futures
import http.client
import json
import socket
import struct
import subprocess
import sys
import time

first, duration = map(int, sys.argv[1:])
target = '192.168.20.3'
source = '192.168.10.100'
def request(service, i):
    if service == 'icmp':
        probe = subprocess.run(['ping', '-n', '-I', source, '-W', '0.4', '-c', '1', target],
                               capture_output=True, timeout=0.65)
        return probe.returncode == 0, 56
    if service == 'http':
        conn = http.client.HTTPConnection(target, 8080, timeout=0.6, source_address=(source, 0))
        try:
            conn.request('GET', '/small.bin')
            response = conn.getresponse()
            size = len(response.read())
            return response.status == 200 and size == 1024, size
        finally:
            conn.close()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(0.6)
        sock.bind((source, 0))
        sock.connect((target, 53 if service == 'dns' else 9000))
        if service == 'dns':
            payload = struct.pack('!6H', i, 0x0100, 1, 0, 0, 0)
            payload += bytes.fromhex('0161036c616204746573740000010001')
        else:
            payload = f'lapis-v3-benign-{i:05}'.encode()
        sock.send(payload)
        reply = sock.recv(65535)
    good = (len(reply) >= 12 and reply[:2] == payload[:2] and bool(reply[2] & 128)
            if service == 'dns' else reply == payload)
    return good, len(reply)

def run(service):
    for i in range(duration):
        due = first + i * 10**9 + 350_000_000
        time.sleep(max(0, (due - time.monotonic_ns()) / 10**9))
        start = time.monotonic_ns()
        size, error = 0, None
        if start > due + 200_000_000:
            outcome = 'missed'
        else:
            try:
                ok, size = request(service, i)
                outcome = 'success' if ok else 'failure'
            except (OSError, ValueError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
                outcome, error = 'failure', str(exc)
        end = time.monotonic_ns()
        print(json.dumps(dict(id=f'{service}/{i}', service=service, scheduled_ns=due,
                              start_ns=start, end_ns=end, outcome=outcome,
                              response_bytes=size if outcome == 'success' else 0,
                              latency_ns=end-start, error=error)), flush=True)
with concurrent.futures.ThreadPoolExecutor() as workers:
    list(workers.map(run, ('udp', 'dns', 'http', 'icmp')))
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
    time.sleep(max(0, (when - now()) / NS))


def run(root, build, xdpdump, generic):
    root.mkdir()
    state = Path(tempfile.mkdtemp(prefix="lapis-v3-benign-state-"))
    commands = root / "commands.jsonl"

    def record(argv):
        with commands.open("a") as out:
            print(json.dumps(argv), file=out)

    def command(argv):
        record(argv)
        return sp.check_output(argv, text=True, timeout=8)

    def start(argv, name, code=None, stderr=None, cwd=None):
        record(argv)
        with (root / name).open("wb") as out:
            with (root / stderr).open("wb") if stderr else open("/dev/null", "wb") as err:
                proc = sp.Popen(argv, stdin=sp.PIPE if code else sp.DEVNULL,
                                stdout=out, stderr=err if stderr else sp.STDOUT, cwd=cwd)
        if code:
            proc.stdin.write(code.encode())
            proc.stdin.close()
        return proc

    def links(name, attached):
        data = {}
        for iface in (OUTSIDE, INSIDE):
            row, = json.loads(command(["ip", "-j", "-d", "link", "show", "dev", iface]))
            active = row.get("xdp", {}).get("attached", 0) not in (0, "off")
            if active != attached:
                raise RuntimeError(f"{iface}: expected attachment {attached}")
            data[iface] = row
        (root / name).write_text(json.dumps(data, indent=2))
        return data

    def mapping(node):
        sampler = "import sys, time\nfor _ in sys.stdin: print(time.monotonic_ns(), flush=True)"
        argv = [*SSH, node, shlex.join(["python3", "-u", "-c", sampler])]
        record(argv)
        rows = []
        with sp.Popen(argv, stdin=sp.PIPE, stdout=sp.PIPE, text=True) as peer:
            try:
                for _ in range(8):
                    before = now()
                    peer.stdin.write("\n")
                    peer.stdin.flush()
                    if not select.select([peer.stdout], [], [], 5)[0]:
                        raise RuntimeError(f"{node}: clock exchange timed out")
                    stamp = peer.stdout.readline()
                    after = now()
                    rows.append([before, int(stamp), after])
            finally:
                peer.stdin.close()
            if peer.wait(timeout=8):
                raise RuntimeError(f"{node}: clock exchange exited unsuccessfully")
        return rows

    def wall():
        before = now()
        return [before, time.time_ns(), now()]

    def snapshot():
        before = now()
        cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
        counters = [list(map(lambda part: int(part, 16), line.split()[:3]))
                    for line in Path("/proc/net/softnet_stat").read_text().splitlines()]
        nic = {iface: {key: int((Path("/sys/class/net") / iface / "statistics" / key).read_text())
                       for key in ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_dropped",
                                   "rx_missed_errors", "rx_errors", "tx_dropped")}
               for iface in (OUTSIDE, INSIDE)}
        return dict(start_ns=before, end_ns=now(), cpu=cpu, nic=nic, softnet=list(map(sum, zip(*counters))))

    def ready(proc, name, pattern, limit=12):
        stop = now() + limit * NS
        while now() < stop and proc.poll() is None:
            path = root / name
            if path.exists():
                try:
                    if re.search(pattern, path.read_text()):
                        return now()
                except PermissionError:
                    pass
            time.sleep(.03)
        raise RuntimeError(f"{name}: expected readiness {pattern!r}, exit={proc.poll()}")

    (root / "client.py").write_text(CLIENT)
    (root / "node3-cpu.py").write_text(HOST_SAMPLE)
    links("links-before.json", False)
    map_before = {node: mapping(node) for node in ("node1", "node3")}
    wall_before = wall()
    daemon = start(["sudo", "-n", "/usr/bin/timeout", "-s", "TERM", "75", str(build / "lapis_run"),
                    str(build / "lapis.bpf.o"), OUTSIDE, INSIDE, str(state / "events.jsonl"),
                    "--generic" if generic else "--require-native", "--model", "r", "--v3-observe",
                    "--window-ms", "1000", "--v3-udp-echo-port", "9000", "--v3-arp-peer",
                    "192.168.10.100", "bc:24:11:81:19:8b", "--seconds", "50",
                    "--control-socket", str(state / "lapis.sock"), "--config", str(state / "lapis.conf"),
                    "--audit", str(state / "audit.jsonl"), "--tc-lease", str(state / "tc-lease")], "daemon.log")
    children = {}
    ready_times = {}
    stop_points = {}
    snapshots = []
    boundaries = []
    map_after = {}
    result = {}
    try:
        deadline = now() + 12 * NS
        while now() < deadline and daemon.poll() is None:
            if (state / "lapis.sock").exists():
                break
            time.sleep(.03)
        else:
            raise RuntimeError(f"LAPIS control socket did not appear: exit={daemon.poll()}")
        active = links("links-active.json", True)
        for name, iface in (("ingress", OUTSIDE), ("reverse", INSIDE)):
            prog = active[iface]["xdp"]["prog"]["id"]
            children[name] = start(
                ["sudo", "-n", "/usr/bin/timeout", "-s", "INT", "44", "/usr/bin/env",
                 f"LIBXDP_OBJECT_PATH={xdpdump.parent}", str(xdpdump), "-i", iface,
                 "--rx-capture", "entry", "-p", str(prog), "--use-pcap", "-w", str(root / f"{name}.pcap")],
                f"{name}.log", cwd=xdpdump.parent)
        children["forwarded"] = start(
            ["sudo", "-n", "/usr/bin/timeout", "-s", "INT", "44", "/usr/bin/tcpdump", "-i", INSIDE,
             "-p", "-Q", "out", "-n", "-s", "0", "--time-stamp-precision", "nano",
             "-w", str(root / "forwarded.pcap"), "dst host 192.168.20.3"], "forwarded.log")
        for name, iface in (("ingress", OUTSIDE), ("reverse", INSIDE), ("forwarded", INSIDE)):
            pattern = (rf"listening on {iface}, ingress XDP program ID {active[iface]['xdp']['prog']['id']}"
                       r" func lapis_in, capture mode entry" if name != "forwarded"
                       else rf"listening on {iface}, link-type EN10MB")
            ready_times[name] = ready(children[name], f"{name}.log", pattern)
        start_ns = ((now() + 4 * NS) // NS + 1) * NS
        warmup, sustain, recovery = PHASE_SECONDS
        boundaries = [start_ns, start_ns + warmup * NS, start_ns + (warmup + sustain) * NS,
                      start_ns + (warmup + sustain + recovery) * NS]
        best = min(map_before["node1"], key=lambda row: row[2] - row[0])
        offset = best[1] - (best[0] + best[2]) // 2
        children["client"] = start([*SSH, "node1", shlex.join(["python3", "-", str(start_ns + offset),
                                                              str(sum(PHASE_SECONDS))])],
                                   "transactions-node1.jsonl", CLIENT, "client.stderr")
        children["node3"] = start([*SSH, "node3", "timeout 44 python3 -u -"],
                                  "node3-cpu.jsonl", HOST_SAMPLE, "node3.stderr")
        with (root / "node2-counters.jsonl").open("w") as out:
            for when in range(start_ns, boundaries[-1] + 1, NS):
                sleep_until(when)
                if any(children[k].poll() is not None for k in ("ingress", "reverse", "forwarded")):
                    raise RuntimeError("capture exited before the measurement ended")
                row = snapshot()
                snapshots.append(row)
                print(json.dumps(row), file=out, flush=True)
        alive = now()
        stop_points = dict.fromkeys(ready_times, alive)
        map_after = {node: mapping(node) for node in ("node1", "node3")}
    finally:
        for name, proc in children.items():
            result[name] = proc.wait(timeout=60)
        result["daemon"] = daemon.wait(timeout=55)
        for name in ("events.jsonl", "lapis.conf", "audit.jsonl"):
            if (state / name).exists():
                (root / name).write_text(command(["sudo", "-n", "/usr/bin/cat", str(state / name)]))
        (root / "collection.json").write_text(json.dumps(dict(
            boundaries=boundaries, readiness_ns=ready_times, last_confirmed_live_ns=stop_points,
            mapping_before=map_before, mapping_after=map_after, wall_brackets=[wall_before, wall()],
            statuses=result, transaction_services=SERVICES, phase_seconds=PHASE_SECONDS,
            xdp_clock="CLOCK_MONOTONIC (bpf_ktime_get_ns at ingress)", xdp_pcap_minus_mono_ns=0), indent=2))
        links("links-after.json", False)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    p.add_argument("build", type=Path)
    p.add_argument("xdpdump", type=Path)
    p.add_argument("--generic", action="store_true")
    args = p.parse_args()
    run(args.directory.resolve(), args.build.resolve(), args.xdpdump.resolve(), args.generic)

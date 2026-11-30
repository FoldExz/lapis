#!/usr/bin/env python3
"""Check native-entry capture upstream of the testbed's router baselines with benign ICMP."""

import argparse
import json
import re
import select
import shlex
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from eval_suite.v3_capture_evidence import digest, validate_native_bundle

IFACES = ("ens18", "ens20")
SSH = ("ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=4")


def run(root, xdpdump, probe_object):
    root.mkdir()
    now = time.monotonic_ns
    children, attached, readiness, statuses, completion = {}, {}, {}, {}, {}

    def dump(filename, data):
        (root / filename).write_text(json.dumps(data, indent=2) + "\n")

    def command(argv, name=None, background=False):
        with (root / "commands.jsonl").open("a") as log:
            print(json.dumps(argv), file=log)
        if background:
            with (root / name).open("wb") as stream:
                return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)
        if name:
            with (root / name).open("wb") as stream:
                subprocess.run(argv, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=12)
            return None
        return subprocess.check_output(argv, text=True, timeout=10)

    def link(iface):
        row, = json.loads(command(["ip", "-j", "-d", "link", "show", "dev", iface]))
        return row

    def wall():
        before = now()
        return [before, time.time_ns(), now()]

    def remote(node):
        sampler = "import sys, time\nfor _ in sys.stdin: print(time.monotonic_ns(), flush=True)"
        command_line = shlex.join(["python3", "-u", "-c", sampler])
        argv = [*SSH, node, command_line]
        with (root / "commands.jsonl").open("a") as log:
            print(json.dumps(argv), file=log)
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as peer:
            rows = []
            try:
                for _ in range(8):
                    before = now()
                    peer.stdin.write("\n")
                    peer.stdin.flush()
                    if not select.select([peer.stdout], [], [], 5)[0]:
                        raise RuntimeError(f"{node}: clock exchange timed out")
                    rows.append([before, int(peer.stdout.readline()), now()])
            finally:
                peer.stdin.close()
            if peer.wait(timeout=5):
                raise RuntimeError(f"{node}: clock exchange failed")
        return rows

    def find_ready(name, expression):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and children[name].poll() is None:
            if re.search(expression, (root / f"{name}.log").read_text()):
                return now()
            time.sleep(.025)
        raise RuntimeError(f"{name}: collector did not reach the required hook")

    before = {iface: link(iface) for iface in IFACES}
    dump("links-before.json", before)
    if any("xdp" in row for row in before.values()):
        raise RuntimeError("probe needs idle testbed XDP interfaces")
    initial = {"mapping_before": {n: remote(n) for n in ("node1", "node3")},
               "wall_before": wall()}
    try:
        for iface in IFACES:
            command(["sudo", "-n", "/usr/sbin/ip", "link", "set", "dev", iface,
                     "xdpdrv", "object", str(probe_object), "section", "xdp"], f"{iface}-attach.log")
            attached[iface] = link(iface)["xdp"]["prog"]["id"]
        active = {iface: link(iface) for iface in IFACES}
        dump("links-active.json", active)
        for name, iface in zip(("ingress", "reverse"), IFACES):
            children[name] = command(
                ["sudo", "-n", "/usr/bin/timeout", "-s", "INT", "12", "/usr/bin/env",
                 f"LIBXDP_OBJECT_PATH={xdpdump.parent}", str(xdpdump), "-i", iface, "--rx-capture",
                 "entry", "-p", str(attached[iface]), "--use-pcap", "-w", str(root / f"{name}.pcap")],
                f"{name}.log", background=True)
        children["forwarded"] = command(
            ["sudo", "-n", "/usr/bin/timeout", "-s", "INT", "12", "/usr/bin/tcpdump", "-i", IFACES[1],
             "-p", "-Q", "out", "-n", "-s", "0", "--time-stamp-precision", "nano",
             "-w", str(root / "forwarded.pcap"), "dst host 192.168.20.3"], "forwarded.log", background=True)
        for name, iface in zip(("ingress", "reverse"), IFACES):
            readiness[name] = find_ready(name, rf"listening on {iface}.*func xdp_pass, capture mode entry,")
        readiness["forwarded"] = find_ready("forwarded", r"listening on ens20, link-type EN10MB")
        time.sleep(.2)
        start = now()
        command([*SSH, "node1", "ping -n -I 192.168.10.100 -i 0.25 -c 8 -W 1 192.168.20.3"], "ping.log")
        end = now()
        dump("links-end-active.json", {iface: link(iface) for iface in IFACES})
        if any(proc.poll() is not None for proc in children.values()):
            raise RuntimeError("one capture stopped before the benign measurement ended")
        live = now()
        mapping_after = {n: remote(n) for n in ("node1", "node3")}
        walls = [initial["wall_before"], wall()]
    finally:
        for name, proc in children.items():
            statuses[name] = proc.wait(timeout=15)
            completion[name] = now()
        for iface, prog in attached.items():
            if link(iface).get("xdp", {}).get("prog", {}).get("id") == prog:
                command(["sudo", "-n", "/usr/sbin/ip", "link", "set", "dev", iface, "xdpdrv", "off"],
                        f"{iface}-detach.log")
        dump("links-after.json", {iface: link(iface) for iface in IFACES})
    dump("collection.json", {"mapping_before": initial["mapping_before"], "mapping_after": mapping_after,
                            "wall_brackets": walls, "readiness_ns": readiness,
                            "last_confirmed_live_ns": dict.fromkeys(readiness, live), "statuses": statuses,
                            "boundaries": [start, end], "completion_ns": completion,
                            "probe_object_sha256": digest(probe_object),
                            "xdp_clock": "CLOCK_MONOTONIC (bpf_ktime_get_ns at ingress)", "xdp_pcap_minus_mono_ns": 0})
    dump("native-pass-validity.json",
         validate_native_bundle(root, [(iface, before[iface]["ifindex"]) for iface in IFACES], start, end,
                                function="xdp_pass", qualification=True))


def external(root, xdpdump, probe_object, engine):
    from testbed.node2.lapis_controller import Runner
    from eval_suite import baselines

    root.mkdir()
    runner = Runner()
    prefix = ["sudo", "-n", "/usr/sbin/nft"]
    tables_before = runner.run([*prefix, "-j", "list", "tables"])
    tables_before.check_returncode()
    (root / "nft-tables-before.json").write_text(tables_before.stdout)
    tables = [entry.get("table", {}).get("name") for entry in json.loads(tables_before.stdout)["nftables"]]
    if {"lapis_nfq", "lapis_bench"}.intersection(tables):
        raise RuntimeError("benchmark tables already exist")
    table = "lapis_bench" if engine == "nftables" else "lapis_nfq"

    def snapshot(stage):
        result = runner.run([*prefix, "-j", "list", "table", "inet", table])
        result.check_returncode()
        (root / f"effective-{stage}.json").write_text(result.stdout)
        if engine != "nftables":
            queue = runner.run(["sudo", "-n", "/usr/bin/cat", "/proc/net/netfilter/nfnetlink_queue"])
            queue.check_returncode()
            (root / f"nfqueue-{stage}.log").write_text(queue.stdout)
            if not any(line.split()[0] == "0" for line in queue.stdout.splitlines() if line.strip()):
                raise RuntimeError(f"{engine}: NFQUEUE 0 has no listening engine")

    try:
        with baselines.activate_baseline(engine, root / "config", *IFACES, runner, ips_mode="nfq"):
            snapshot("before")
            run(root / "capture", xdpdump, probe_object)
            snapshot("after")
    finally:
        after = runner.run([*prefix, "-j", "list", "tables"])
        (root / "nft-tables-after.json").write_text(after.stdout)
        after.check_returncode()
        if json.loads(tables_before.stdout)["nftables"][1:] != json.loads(after.stdout)["nftables"][1:]:
            raise RuntimeError("nft table inventory differs after baseline teardown")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("directory", "xdpdump", "object"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--engine", choices=("none", "nftables", "suricata", "snort3"), default="none")
    args = parser.parse_args()
    paths = (args.directory.resolve(), args.xdpdump.resolve(), args.object.resolve())
    if args.engine == "none":
        run(*paths)
    else:
        external(*paths, args.engine)

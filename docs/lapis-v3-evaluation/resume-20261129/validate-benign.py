#!/usr/bin/env python3
"""Normalize and validate the short benign recording, including separate ARP audit inputs."""

import argparse
import ipaddress
import json
import re
import sys
from bisect import bisect_right
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(REPO), str(REPO / "ml_lapis/v3")]
from compare_capture_v3 import compare, decode, load_windows
from eval_suite.v3_campaign_evidence import CLASSES, NS, PHASES, digest, lines, read, samples_report, transactions_report
from testbed.common.pcap_reader import read_pcap_frames

GATEWAY = "192.168.10.2"
PROTECTED = "192.168.20.3"
PEER = ("192.168.10.100", "bc:24:11:81:19:8b")
LABELS = ("arp", "icmp", "tcp", "udp", "dns")


def dump(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def dump_lines(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


def mapping(before, after):
    best = [min(group, key=lambda row: row[2] - row[0]) for group in (before, after)]
    low = min(stamp - hi for _, stamp, hi in best)
    high = max(stamp - lo for lo, stamp, _ in best)
    return {"offset_ns": (low + high) // 2, "bound_ns": (high - low + 1) // 2, "offset_range_ns": [low, high]}


def cpu_delta(a, b):
    delta = [hi - lo for lo, hi in zip(a, b)]
    total = sum(delta)
    if total <= 0 or min(delta) < 0:
        raise ValueError("CPU counters did not progress consistently")
    return 100 * (total - delta[3] - delta[4]) / total, 100 * delta[6] / total


def capture(root, name, regex, metadata, offset):
    log = (root / f"{name}.log").read_text()
    count, = map(int, re.findall(r"^(\d+) packets captured$", log, re.M))
    lost, = map(int, re.findall(regex, log, re.M))
    path = root / f"{name}.pcap"
    readings = [(stamp - offset, wire, frame) for stamp, wire, frame in read_pcap_frames(path)]
    if (count != len(readings) or not readings or lost or metadata["statuses"][name] != 124
            or readings[0][0] < metadata["readiness_ns"][name] - NS
            or readings[-1][0] > metadata["last_confirmed_live_ns"][name] + 7 * NS):
        raise ValueError(f"{name}: capture count, loss, liveness or clock differs from collection")
    return readings, dict(pcap=path.name, sha256=digest(path), kernel_drops=lost,
                          start_mono_ns=metadata["readiness_ns"][name],
                          end_mono_ns=metadata["last_confirmed_live_ns"][name],
                          capture_packets=count, first_mono_ns=readings[0][0], last_mono_ns=readings[-1][0])


def validate(root):
    metadata = read(root / "collection.json")
    links = read(root / "links-active.json")
    for kind, iface in (("ingress", "ens18"), ("reverse", "ens20")):
        xdp = links[iface]["xdp"]
        listening = f"listening on {iface}, ingress XDP program ID {xdp['prog']['id']} func lapis_in, capture mode entry"
        if xdp["mode"] != 1 or listening not in (root / f"{kind}.log").read_text():
            raise ValueError(f"{kind}: native XDP entry hook could not be verified")
    clocks = {node: mapping(metadata["mapping_before"][node], metadata["mapping_after"][node])
              for node in ("node1", "node3")}
    before, after = metadata["wall_brackets"]
    clocks["wall"] = mapping([before], [after])
    clocks["xdp"] = {"offset_ns": 0, "event_boundary_exclusion_ns": 100_000,
                     "method": "same Linux monotonic clock, timestamp at XDP function entry"}
    clocks["raw_sha256"] = digest(root / "collection.json")
    dump(root / "clock-mapping.json", clocks)
    ingress, outside = capture(root, "ingress", r"^(\d+) packets dropped by perf ring$", metadata, 0)
    reverse, inside = capture(root, "reverse", r"^(\d+) packets dropped by perf ring$", metadata, 0)
    fwd, forwarded_capture = capture(root, "forwarded", r"^(\d+) packets dropped by kernel$", metadata,
                                     clocks["wall"]["offset_ns"])
    dump(root / "capture-loss.json", dict(ingress=outside, reverse=inside, forwarded=forwarded_capture))
    raw = lines(root / "node2-counters.jsonl")
    points = [(row["start_ns"] + row["end_ns"]) // 2 for row in raw]
    warmup, sustain, recovery = metadata["phase_seconds"]
    bounds = [points[index] for index in (0, warmup, warmup + sustain, warmup + sustain + recovery)]
    if len(points) != sum(metadata["phase_seconds"]) + 1:
        raise ValueError("counter sample count differs from benign schedule")
    n3 = [((a + b) // 2 - clocks["node3"]["offset_ns"], cpu) for a, b, cpu in lines(root / "node3-cpu.jsonl")]
    matched = [min(n3, key=lambda row: abs(stamp - row[0])) for stamp in points]
    cpu3_bound = max(abs(row[0] - stamp) for row, stamp in zip(matched, points)) + clocks["node3"]["bound_ns"]
    if cpu3_bound > NS // 4:
        raise ValueError("node 3 CPU samples unavailable within 250 ms")
    per_bucket = [Counter() for _ in raw[:-1]]
    gateway, protected = map(lambda value: int(ipaddress.IPv4Address(value)), (GATEWAY, PROTECTED))
    client = int(ipaddress.IPv4Address(PEER[0]))
    for stamp, size, frame in ingress:
        i = bisect_right(points, stamp) - 1
        if 0 <= i < len(per_bucket) and (parsed := decode(frame, 0, protected, gateway)):
            cls = LABELS[parsed[0]["cls"]]
            per_bucket[i][cls, "packets"] += 1
            per_bucket[i][cls, "bytes"] += size
    unrelated_fwd = 0
    for stamp, size, frame in fwd:
        i = bisect_right(points, stamp) - 1
        parsed = decode(frame, 0, protected, gateway)
        if parsed and parsed[0]["src"] == client and not parsed[0]["is_arp"] and 0 <= i < len(per_bucket):
            per_bucket[i]["forwarded_packets"] += 1
            per_bucket[i]["forwarded_bytes"] += size
        elif 0 <= i < len(per_bucket):
            unrelated_fwd += 1
    samples = []
    for i, (a, b) in enumerate(zip(raw, raw[1:])):
        n2, softirq = cpu_delta(a["cpu"], b["cpu"])
        n3_cpu, _ = cpu_delta(matched[i][1], matched[i + 1][1])
        drops = sum(b["nic"][iface]["rx_dropped"] - a["nic"][iface]["rx_dropped"]
                    for iface in ("ens18", "ens20"))
        counts = per_bucket[i]
        samples.append(dict(
            start_ns=points[i], end_ns=points[i + 1], observations_lost=0, counter_resets=0,
            n2_cpu_pct=n2, n2_softirq_pct=softirq, n3_cpu_pct=n3_cpu, nic_rx_drops=drops,
            softnet_drops=b["softnet"][1] - a["softnet"][1], softnet_squeezes=b["softnet"][2] - a["softnet"][2],
            forwarded_packets=counts["forwarded_packets"], forwarded_bytes=counts["forwarded_bytes"],
            arrival={cls: {name: counts[cls, name] for name in ("packets", "bytes")} for cls in CLASSES},
        ))
    sample_path = root / "samples.jsonl"
    dump_lines(sample_path, samples)
    tx = lines(root / "transactions-node1.jsonl")
    for row in tx:
        for field in ("start_ns", "end_ns", "scheduled_ns"):
            row[field] -= clocks["node1"]["offset_ns"]
        if row["outcome"] == "missed":
            row.update(start_ns=None, latency_ns=0)
    tx_path = root / "transactions.jsonl"
    dump_lines(tx_path, tx)
    services = metadata["transaction_services"]
    expected = {phase: dict.fromkeys(services, seconds)
                for phase, seconds in zip(PHASES, metadata["phase_seconds"])}
    report = {
        "status": "benign-diagnostic", "capture_phase_ns": bounds, "node3_counter_alignment_bound_ns": cpu3_bound,
        "forwarded_scope": f"{PEER[0]} to {PROTECTED}", "excluded_forwarded_capture_packets": unrelated_fwd,
        "samples": samples_report(sample_path, bounds, 1_100_000_000),
        "transactions": transactions_report(tx_path, bounds, services, expected, dict.fromkeys(services, 2 * NS)),
    }
    dump(root / "benign-validity.json", report)
    source = root / "events.jsonl"
    ordered, windows = load_windows(source)
    first = max(outside["first_mono_ns"], inside["first_mono_ns"]) + 5 * NS
    last = min(bounds[-1], outside["last_mono_ns"], inside["last_mono_ns"])
    crop = [key for key in ordered if first <= key[0] and key[1] <= last]
    event_path = root / "events-overlap.jsonl"
    dump_lines(event_path, (ev for key in crop for ev in windows[key].values()))
    labels = [dict(start_ns=crop[0][0], end_ns=crop[-1][1], label=0)]
    scope = dict(outside_if=2, inside_if=4, gateway_ip=GATEWAY, protected_ip=PROTECTED,
                 peer_ip=PEER[0], peer_mac=PEER[1], l3_rate=20)
    startup, = (row for row in lines(source) if row["ev"] == "start")
    if (startup["abi"] != 12 or startup["xdp"] != ["native", "native"] or startup["enforce"]
            or startup["v3_observe"] is not True or startup["v3_shadow"] is not False):
        raise ValueError("unexpected live diagnostic mode")
    bound = clocks["xdp"]["event_boundary_exclusion_ns"]
    session = dict(campaign=root.name, split="train", events=event_path.name,
                   ingress=outside, reverse=inside, pcap_minus_mono_ns=0, clock_bound_ns=bound,
                   pre_verdict=dict(ingress=True, reverse=True), labels=labels)
    dump(root / "arp-support-plan.json", dict(
        scope=scope, sessions=[session], min_packets=1, min_burst_packets=1, min_transactions=1,
        max_calibration_false_alarm=dict(suspect=0, attack=0), provenance="testbed",
    ))
    parity = compare(SimpleNamespace(events=event_path, ingress=root / outside["pcap"],
                                     reverse=root / inside["pcap"], protected_ip=protected, gateway_ip=gateway,
                                     arp_peer=(int(ipaddress.IPv4Address(PEER[0])), bytes.fromhex(PEER[1].replace(":", ""))),
                                     udp_echo_port=9000, pcap_minus_mono_ns=0, clock_bound_ns=bound))
    dump(root / "observer-parity.json", parity)
    return 1 if parity["mismatches"] else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    raise SystemExit(validate(parser.parse_args().directory))

#!/usr/bin/env python3
"""Reverify archived ARP arrivals and inspect their compatibility with observer schema 5."""

import ipaddress
import json
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(REPO), str(REPO / "testbed/node2"), str(REPO / "ml_lapis/v3")]
from verify_arrivals import fields, frames, verify
from compare_capture_v3 import arp_category, decode, l3_offset
from eval_suite.v3_campaign_evidence import digest

NS = 10**9
GATEWAY = int(ipaddress.IPv4Address("192.168.10.2"))
PROTECTED = int(ipaddress.IPv4Address("192.168.20.3"))
PEER = (int(ipaddress.IPv4Address("192.168.10.100")), bytes.fromhex("bc241181198b"))


def read(path):
    return json.loads(path.read_text())


def audit(base):
    directory = base / "calibrate"
    prior = read(directory / "arrival-report.json")
    client_path = base / "calibrate-client.json"
    client = read(client_path)
    capture_manifest = read(directory / "manifest.json")
    pcap = directory / "ingress.pcap"
    capture = capture_manifest["captures"]["ingress"]
    fingerprint = digest(pcap)
    if fingerprint != capture["sha256"] or any(capture_manifest["xdp_attached"].values()):
        raise ValueError(f"{base}: archived ingress identity or delivery point differs")
    schedule = client["variable_schedule"]
    origin = client["start_ns"] - prior["clock"]["offset_ns"]
    verification = verify(frames(pcap), "arp", schedule, origin, capture["kernel_drops"],
                          grace_ns=max(prior["clock"]["bound_ns"], 25_000_000))
    observed = Counter()
    seconds = Counter()
    expected = {(item["ip"], 2 if item["arp_reply"] else 1, item["size"]) for item in schedule}
    spoof = any(item.get("arp_spoof") for item in schedule)
    for timestamp, wire, frame in frames(pcap):
        value = fields(frame, "arp")
        if value is None or (*value[:2], wire) not in expected:
            continue
        _, l3 = l3_offset(frame)
        mismatch = frame[6:12] != frame[l3 + 8:l3 + 14]
        if mismatch != spoof:
            continue
        parsed = decode(frame, 0, PROTECTED, GATEWAY)
        if parsed is None:
            continue
        packet, l3 = parsed
        kind, _ = arp_category(packet, l3 != 14, PEER)
        observed[kind] += 1
        seconds[(timestamp - origin) // NS] += 1
    return {
        "archive": str(base.relative_to(REPO)), "job_arm": client["job"]["arm"], "seed": client["job"]["seed"],
        "pcap_sha256": fingerprint, "client_sha256": digest(client_path),
        "capture_manifest_sha256": digest(directory / "manifest.json"),
        "archived_arrival_report_sha256": digest(directory / "arrival-report.json"),
        "verification": verification, "host_xdp_attached": capture_manifest["xdp_attached"],
        "clock": prior["clock"], "calibration_egress_socket": "node2 inside egress, not reverse RX",
        "pcap_gateway_stimulus_categories": observed, "arrivals_by_sender_elapsed_second": seconds,
        "pcap_positive_seconds": len(seconds) if verification["status"] == "PASS" else 0,
        "schema5_eligible_windows": 0,
        "schema5_exclusion": "no same-session schema-5 event stream and independent reverse RX PCAP",
    }


def main():
    folders = ("runs-new-1001", "runs-new-2002", "runs-supp-1001", "runs-supp-2002",
               "runs-challenge-3003", "eval_results_v2/compare_v2")
    bases = [p.parent.parent for folder in folders for p in sorted((REPO / folder).glob(
        "*arp*/calibrate/arrival-report.json"))]
    print(json.dumps([audit(base) for base in bases], indent=2))


if __name__ == "__main__":
    main()

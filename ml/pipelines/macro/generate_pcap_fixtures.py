#!/usr/bin/env python3
"""Write small deterministic Ethernet captures for the offline Layer 1 checks."""

from __future__ import annotations

import argparse
from ipaddress import IPv4Address
import json
from pathlib import Path
import random
import struct

import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
from node1_util import rfc1071_checksum as checksum  # noqa: E402
DEFAULT_DIR = ROOT / "experiments/results/pcap_calibration_fixtures"
PROTECTED = IPv4Address("192.168.20.3").packed
PEER = IPv4Address("192.168.10.10").packed
MAC_PROTECTED = bytes.fromhex("020000000003")
MAC_PEER = bytes.fromhex("020000000010")
PCAP_HEADER = struct.pack("<IHHIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
START = 1_700_000_000




def frame(outgoing, source_port, target_port, protocol, value, ident):
    source, target = (PROTECTED, PEER) if outgoing else (PEER, PROTECTED)
    if protocol == 17:
        segment = struct.pack("!4H", source_port, target_port, len(value) + 8, 0) + value
    else:
        segment = struct.pack("!HHIIBBHHH", source_port, target_port, ident, 0, 0x50, value, 4096, 0, 0)
        pseudo = source + target + struct.pack("!BBH", 0, protocol, len(segment))
        segment = segment[:16] + struct.pack("!H", checksum(pseudo + segment)) + segment[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), ident, 0, 64, protocol, 0, source, target)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    macs = MAC_PEER + MAC_PROTECTED if outgoing else MAC_PROTECTED + MAC_PEER
    return (macs + b"\x08\x00" + ip + segment).ljust(60, b"\0")


def write_capture(path, rows):
    with path.open("wb") as output:
        output.write(PCAP_HEADER)
        for seconds, nanoseconds, data in sorted(rows):
            output.write(struct.pack("<4I", seconds, nanoseconds, len(data), len(data)))
            output.write(data)


def generate(directory):
    seed = 7304
    rng = random.Random(seed)
    for scenario in ("benign_fixture", "multi_fixture", "pulsing_fixture"):
        run = directory / f"lapis-fixture-v1-{scenario}-none"
        capture = run / "calibrate"
        capture.mkdir(parents=True, exist_ok=True)
        ingress, egress = [], []
        active = []
        for window in range(13):
            sample_window = 4 <= window < 12
            anomalous = sample_window and (
                scenario == "multi_fixture" or (scenario == "pulsing_fixture" and window % 2 == 0)
            )
            if anomalous:
                active.append(window)
            for i in range(24):
                when = i * 40_000_000
                udp_data = rng.randbytes(32 + i % 5)
                ident = window * 100 + i
                # Bidirectional echo exercises pre-action UDP evidence in each trace.
                ingress.append((START + window, when, frame(False, 41000, 9000, 17, udp_data, ident)))
                egress.append((START + window, when + 1_000_000, frame(True, 9000, 41000, 17, udp_data, ident)))
                if anomalous:
                    ingress.append((START + window, when + 2_000_000,
                                    frame(False, 42000 + i, 80, 6, 2, ident)))
                    if scenario == "multi_fixture":
                        ingress.append((START + window, when + 3_000_000,
                                        frame(False, 43000, 9090, 17, b"fixture", ident)))
        write_capture(capture / "ingress.pcap", ingress)
        write_capture(capture / "egress.pcap", egress)
        target_classes = (
            [] if scenario == "benign_fixture"
            else ["tcp"] if scenario == "pulsing_fixture"
            else ["tcp", "udp"]
        )
        (run / "fixture.json").write_text(json.dumps({
            "origin": "synthetic_fixture",
            "seed": seed,
            "active_windows": active,
            "target_classes": target_classes,
        }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_DIR)
    generate(parser.parse_args().output)

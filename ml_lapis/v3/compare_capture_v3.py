#!/usr/bin/env python3
"""Compare kernel capture records with paired Ethernet PCAPs of the same run."""

from __future__ import annotations

import argparse
import heapq
import ipaddress
import json
import sys
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pcap_to_e13 import C_ARP, C_DNS, C_N, C_UDP, parse_l2_l3_l4
from pcap_reader import l3_offset, read_pcap_frames

TTL_NS = 5_000_000_000
DIRECTIONS = ("ingress", "reverse")
SIZE_CEILINGS = (64, 128, 256, 512, 768, 1024, 1400)


def load_windows(path: Path):
    windows = {}
    generations = set()
    schemas = set()
    for line in path.read_text().splitlines():
        record = json.loads(line)
        if record.get("ev") != "v3_capture":
            continue
        if record["abi"] != 12 or record["schema"] not in (4, 5):
            raise ValueError("expected ABI 12 capture schema 4 or 5")
        schemas.add(record["schema"])
        generations.add(record["generation"])
        key = (record["start_ns"], record["end_ns"], record["epoch"])
        classes = windows.setdefault(key, {})
        cls = record["cls"]
        if cls not in range(C_N) or cls in classes:
            raise ValueError(f"invalid or duplicate class in epoch {key[2]}")
        classes[cls] = record
    if not windows or len(generations) != 1 or len(schemas) != 1:
        raise ValueError("expected capture records from exactly one generation and schema")
    ordered = sorted(windows)
    for i, key in enumerate(ordered):
        start, end, epoch = key
        classes = windows[key]
        if (end <= start or len(classes) != C_N or
                (i and (ordered[i - 1][1] != start or ordered[i - 1][2] + 1 != epoch))):
            raise ValueError(f"incomplete capture epoch sequence at {epoch}")
    return ordered, windows


def packets(path, direction, offset):
    previous = -1
    for stamp, _, frame in read_pcap_frames(path):
        if stamp < previous:
            raise ValueError(f"{path}: packet timestamps are out of order")
        previous = stamp
        yield stamp - offset, direction, frame


def decode(frame, direction, protected, gateway):
    if len(frame) < 14:
        raise ValueError("short Ethernet frame")
    ether, offset = l3_offset(frame)
    if ether not in (0x0800, 0x0806):
        return None
    parsed = parse_l2_l3_l4(frame, dir_fwd=direction == 0)
    if parsed is None or parsed["is_frag"]:
        raise ValueError("malformed or fragmented IPv4/ARP frame in parity input")
    if parsed["is_arp"]:
        return (parsed, offset) if not direction and parsed["dst"] == gateway else None
    if parsed["src" if direction else "dst"] != protected or parsed["cls"] >= C_N:
        return None
    if parsed["proto"] == 17 and 53 in (parsed["sport"], parsed["dport"]):
        parsed["cls"] = C_DNS
    return parsed, offset


def arp_category(packet, tagged, peer):
    if tagged:
        return "outside_scope", None
    if packet["arpop"] == 2:
        if not peer or peer[0] != packet["src"]:
            return "unknown", "arp_unbound_reply"
        matched = packet["sha"] == packet["smac"] == peer[1]
        return ("verified" if matched else "unmatched"), None
    if packet["smac"] != packet["sha"]:
        return "malformed", None
    acd = not packet["src"] or packet["src"] == packet["dst"]
    return "opener", "arp_acd" if acd else None


def count_arp(counters, packet, tagged, peer, schema):
    if schema == 5:
        category, detail = arp_category(packet, tagged, peer)
        counters[category] += 1
        if detail:
            counters[detail] += 1
        return
    if packet["smac"] != packet["sha"]:
        counters["malformed"] += 1
    elif packet["arpop"] == 2:
        match = not tagged and peer == (packet["src"], packet["sha"])
        counters["verified" if match else "unknown"] += 1
        counters["arp_unbound_reply"] += not match
    elif not packet["src"] or packet["src"] == packet["dst"]:
        counters["arp_acd"] += 1
        counters["unknown"] += 1
    else:
        counters["opener"] += 1


def count_udp(counters, packet, frame, l3, direction, port, timestamp, tokens, expiry):
    l4 = l3 + 4 * (frame[l3] & 0xf)
    end = l3 + int.from_bytes(frame[l3 + 2:l3 + 4], "big")
    length = int.from_bytes(frame[l4 + 4:l4 + 6], "big")
    sport, dport = packet["sport"], packet["dport"]
    if not 8 <= length <= end - l4 or end > len(frame):
        raise ValueError("invalid UDP lengths in parity input")
    if (not port or not sport or not dport or (sport if direction else dport) != port or
            not 8 < length <= 1208 or end != l4 + length):
        counters["unknown"] += 1
        counters["udp_echo_outside_scope"] += 1
        return
    payload = frame[l4 + 8:end]
    flow = (packet["dst"], packet["src"], dport, sport) if direction else (
        packet["src"], packet["dst"], sport, dport)
    key = (*flow, payload)
    while expiry and expiry[0][0] <= timestamp:
        _, retired = heapq.heappop(expiry)
        del tokens[retired]
    deadline, consumed = tokens.get(key, (0, False))
    if direction:
        match = timestamp < deadline and not consumed
        if match:
            if timestamp == deadline - TTL_NS:
                raise ValueError("UDP echo request and response share a timestamp")
            tokens[key] = (deadline, True)
        counters["verified" if match else "unknown"] += 1
    else:
        counters["opener"] += 1
        if key not in tokens:
            deadline = timestamp + TTL_NS
            tokens[key] = (deadline, False)
            heapq.heappush(expiry, (deadline, key))


def compare(args):
    ordered, windows = load_windows(args.events)
    schema = windows[ordered[0]][C_ARP]["schema"]
    starts = [k[0] for k in ordered]
    boundaries = starts + [ordered[-1][1]]
    first = [None, None]
    last = [None, None]
    excluded = set()
    observed = {}
    tokens = {}
    expiry = []
    streams = [packets(path, d, args.pcap_minus_mono_ns) for d, path in enumerate((args.ingress, args.reverse))]
    for timestamp, direction, frame in heapq.merge(*streams, key=lambda row: (row[0], row[1])):
        if first[direction] is None:
            first[direction] = timestamp
        last[direction] = timestamp
        if not starts[0] - TTL_NS <= timestamp < boundaries[-1] + args.clock_bound_ns:
            continue
        try:
            decoded = decode(frame, direction, args.protected_ip, args.gateway_ip)
        except ValueError:
            if not getattr(args, "exclude_incomplete", False):
                raise
            index = bisect_right(starts, timestamp) - 1
            if 0 <= index < len(ordered) and timestamp < boundaries[-1]:
                excluded.add(index)
            continue
        if decoded is None:
            continue
        packet, l3 = decoded
        index = bisect_right(starts, timestamp) - 1
        bound = bisect_left(boundaries, timestamp - args.clock_bound_ns)
        while bound < len(boundaries) and boundaries[bound] <= timestamp + args.clock_bound_ns:
            if args.clock_bound_ns:
                excluded.update(i for i in (bound - 1, bound) if 0 <= i < len(ordered))
            bound += 1
        c = Counter()
        if index >= 0 and timestamp < boundaries[-1]:
            c = observed.setdefault((index, packet["cls"], direction), c)
            if schema != 5 or packet["cls"] != C_ARP or l3 == 14:
                c["packets"] += 1
                c["bytes"] += len(frame)
                c[bisect_left(SIZE_CEILINGS, len(frame))] += 1
        if packet["cls"] == C_ARP:
            count_arp(c, packet, l3 != 14, args.arp_peer, schema)
        elif packet["cls"] == C_UDP:
            count_udp(c, packet, frame, l3, direction, args.udp_echo_port, timestamp, tokens, expiry)
    captured_from = [getattr(args, "capture_start_ns", t) for t in first]
    captured_through = [getattr(args, "capture_end_ns", t) for t in last]
    if any(t is None or t > starts[0] - TTL_NS - args.clock_bound_ns for t in captured_from) or any(
            t is None or t < boundaries[-1] + args.clock_bound_ns for t in captured_through):
        raise ValueError("both PCAPs must cover all compared epochs and five seconds of prior context")

    checked = 0
    checked_packets = Counter()
    service_matches = {"arp_binding": 0, "udp_echo": 0}
    mismatches = []
    for index, key in enumerate(ordered):
        if index in excluded:
            continue
        records = windows[key]
        for cls, record in records.items():
            if record["quality"] or record["capture_drops"]:
                if getattr(args, "exclude_incomplete", False) and not record["capture_drops"]:
                    continue
                raise ValueError(f"epoch {key[2]} class {cls} has incomplete kernel evidence")
            for direction, name in enumerate(DIRECTIONS):
                c = observed.get((index, cls, direction), Counter())
                fields = {"packets": c["packets"], "bytes": c["bytes"], "size": [c[i] for i in range(8)]}
                if cls == C_ARP:
                    fields.update({k: c[k] for k in (
                        "malformed", "opener", "verified", "unknown", "arp_acd", "arp_unbound_reply")})
                    service_matches["arp_binding"] += c["verified"]
                    if schema == 5:
                        fields.update({k: c[k] for k in ("unmatched", "outside_scope")})
                elif cls == C_UDP:
                    fields.update({k: c[k] for k in (
                        "opener", "verified", "unknown", "udp_echo_outside_scope")})
                    service_matches["udp_echo"] += c["verified"]
                if cls in (C_ARP, C_UDP):
                    fields["context_errors"] = 0
                checked += 1
                checked_packets[name] += c["packets"]
                for field, expected in fields.items():
                    actual = record[name][field]
                    if actual != expected:
                        mismatches.append({"epoch": key[2], "class": cls, "direction": name,
                                           "field": field, "pcap": expected, "kernel": actual})
    if not all(checked_packets[name] for name in DIRECTIONS):
        raise ValueError("compared windows must contain scoped packets in both directions")
    return {"schema": schema, "generation": next(iter(windows[ordered[0]].values()))["generation"],
            "class_directions_checked": checked, "packets_checked": dict(checked_packets),
            "service_matches": service_matches, "clock_ambiguous_epochs": [ordered[i][2] for i in sorted(excluded)],
            "mismatches": mismatches}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("events", "ingress", "reverse"):
        parser.add_argument(f"--{field}", required=True, type=Path)
    for field in ("protected-ip", "gateway-ip"):
        parser.add_argument(f"--{field}", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--pcap-minus-mono-ns", type=int, required=True)
    parser.add_argument("--clock-bound-ns", type=int, required=True)
    parser.add_argument("--arp-peer", nargs=2, metavar=("IPV4", "MAC"))
    parser.add_argument("--udp-echo-port", type=int, default=0)
    args = parser.parse_args()
    if not 0 <= args.clock_bound_ns < 500_000_000 or not 0 <= args.udp_echo_port <= 65535 or args.udp_echo_port == 53:
        parser.error("invalid clock bound or UDP echo port")
    args.protected_ip = int(args.protected_ip)
    args.gateway_ip = int(args.gateway_ip)
    try:
        if args.arp_peer:
            ip, mac = args.arp_peer
            mac = bytes.fromhex(mac.replace(":", ""))
            if len(mac) != 6 or not any(mac) or mac[0] & 1:
                raise ValueError("invalid ARP peer MAC")
            args.arp_peer = (int(ipaddress.IPv4Address(ip)), mac)
        report = compare(args)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))
    return bool(report["mismatches"])


if __name__ == "__main__":
    raise SystemExit(main())

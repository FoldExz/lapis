#!/usr/bin/env python3
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: F401
"""Compare a pre-XDP Ethernet capture with a variable lab stimulus schedule.

Standards Grounding:
- RFC 826 / Cisco DAI: Validates Ethernet L2 Source MAC vs. ARP Sender Hardware Address (SHA).
- IEEE 802.1Q / 802.1ad (QinQ) & RFC 791: Supports up to two VLAN tags and dynamic IPv4 IHL options,
  matching kernel parser `include/lapis_parse.h` and `generator/pcap_check.py`.
- RFC 8900 (BCP 230): Supports non-first IPv4 fragments when scheduled via item['frag'].
- RFC 9293: Validates TCP flags (SYN, SYN+FIN, ACK) and source-port allocations.
- RFC 5452: Validates DNS reflection transaction IDs, ports, and query tokens.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import socket
import struct
import sys


NS = 10**9
DNS_ZONE = b"\x03amp\x03lab\x04test\0"
DNS_QUESTION_END_OFFSET = 57 + len(DNS_ZONE)  # relative to L3 start when IHL=20 (8B UDP + 12B DNS + 17B label + zone)
MAGIC = {bytes.fromhex("d4c3b2a1"): ("<", 1000), bytes.fromhex("a1b2c3d4"): (">", 1000),
         bytes.fromhex("4d3cb2a1"): ("<", 1), bytes.fromhex("a1b23c4d"): (">", 1)}


def l3_offset(frame):
    """Return (ethertype, l3_off), accepting up to two 802.1Q/QinQ VLAN tags."""
    if len(frame) < 14:
        return None, None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    off = 14
    tags = 0
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(frame) < off + 4:
            return None, None
        ethertype = struct.unpack_from("!H", frame, off + 2)[0]
        off += 4
        tags += 1
        if tags > 2:
            raise ValueError("More than two VLAN tags are not supported")
    return ethertype, off


def frames(path):
    with path.open("rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise ValueError("Expected classic PCAP")
        endian, scale = MAGIC[header[:4]]
        snaplen = struct.unpack_from(endian + "I", header, 16)[0]
        if struct.unpack_from(endian + "I", header, 20)[0] != 1:
            raise ValueError("Expected Ethernet link type")
        if snaplen == 0:
            raise ValueError("Invalid PCAP snaplen 0")
        while record := stream.read(16):
            if len(record) != 16:
                raise ValueError("Truncated PCAP record")
            sec, frac, captured, wire = struct.unpack(endian + "IIII", record)
            if not 14 <= captured <= wire <= 65535 or captured > snaplen or frac * scale >= NS:
                raise ValueError("Invalid PCAP lengths or timestamp")
            if captured != wire:
                raise ValueError("Snaplen-truncated PCAP frame: complete wire evidence is required")
            data = stream.read(captured)
            if len(data) != captured:
                raise ValueError("Truncated PCAP frame")
            yield sec * NS + frac * scale, wire, data


def fields(frame, profile, allow_frag=False, expected_ip_proto=None):
    """Return source and an attack-shape key, or None for unrelated traffic."""
    ethertype, l3 = l3_offset(frame)
    if ethertype is None:
        return None
    if profile == "arp":
        if ethertype != 0x0806 or len(frame) < l3 + 28 or frame[l3 + 24:l3 + 28] != b"\xc0\xa8\x0a\x02":
            return None
        return socket.inet_ntoa(frame[l3 + 14:l3 + 18]), struct.unpack_from("!H", frame, l3 + 6)[0], None
    protocol = expected_ip_proto if expected_ip_proto is not None else {"icmp": 1, "udp": 17, "syn": 6, "dns-amp": 17}[profile]
    if ethertype != 0x0800 or len(frame) < l3 + 20 or (frame[l3] >> 4) != 4:
        return None
    ihl = (frame[l3] & 0x0F) * 4
    if ihl < 20 or len(frame) < l3 + ihl:
        return None
    total_len = struct.unpack_from("!H", frame, l3 + 2)[0]
    if total_len < ihl or len(frame) < l3 + total_len:
        return None
    if frame[l3 + 9] != protocol or frame[l3 + 16:l3 + 20] != b"\xc0\xa8\x14\x03":
        return None
    frag_word = int.from_bytes(frame[l3 + 6:l3 + 8], "big") & 0x3FFF
    if frag_word and not allow_frag:
        return None
    source = socket.inet_ntoa(frame[l3 + 12:l3 + 16])
    if expected_ip_proto is not None and expected_ip_proto not in (1, 6, 17):
        return source, expected_ip_proto, None
    if allow_frag and frag_word:
        return source, 9000, None
    l4 = l3 + ihl
    if profile == "syn":
        if len(frame) < l4 + 20:
            return None
        return source, struct.unpack_from("!H", frame, l4 + 2)[0], frame[l4 + 13]
    if profile == "dns-amp":
        if len(frame) < l4 + 8 + 12 + 17:
            return None
        sport, dport = struct.unpack_from("!HH", frame, l4)
        dns_off = l4 + 8
        if sport != 53 or frame[dns_off + 12] != 16:
            return None
        q_end = None
        pos = dns_off + 29
        while pos < len(frame) and frame[pos] != 0:
            if frame[pos:pos + len(DNS_ZONE)] == DNS_ZONE:
                q_end = pos + len(DNS_ZONE)
                break
            lbl_len = frame[pos]
            if lbl_len > 63 or pos + 1 + lbl_len >= len(frame):
                break
            pos += 1 + lbl_len
        qtype = None
        if q_end is not None and len(frame) >= q_end + 4:
            flags, questions, answers = struct.unpack_from("!HHH", frame, dns_off + 2)
            kind, dns_class = struct.unpack_from("!HH", frame, q_end)
            if flags & 0xFA0F == 0x8000 and questions == 1 and answers > 0 and dns_class == 1:
                qtype = kind
        return source, dport, frame[dns_off + 13:dns_off + 29], qtype, struct.unpack_from("!H", frame, dns_off)[0]
    if len(frame) < l4 + 8:
        return None
    field = struct.unpack_from("!H", frame, l4 + 2)[0] if profile == "udp" else frame[l4]
    return source, field, None


def _interval_distance(elapsed, bounds):
    lo, hi = bounds
    if lo <= elapsed < hi:
        return (0, abs((lo + hi) // 2 - elapsed))
    return (min(abs(elapsed - lo), abs(elapsed - hi)), abs((lo + hi) // 2 - elapsed))


def verify(capture, profile, schedule, start_ns, capture_drops, grace_ns=0):
    """Time zero is sender start on the capture clock, not the first arrival."""
    expected = Counter()
    observed = Counter()
    seen = Counter()
    span = {}
    raw_span = {}
    syn_ports = {}
    matched_ports = set()
    allow_frag = any(item.get("frag") for item in schedule)
    expected_proto = next((item.get("ip_proto") for item in schedule if item.get("ip_proto")), None)
    expect_arp_spoof = any(item.get("arp_spoof") for item in schedule)
    for item in schedule:
        if expected_proto is not None:
            field = expected_proto
        else:
            field = item["port"] if profile in ("udp", "syn") else (
                (2 if item["arp_reply"] else 1) if profile == "arp" else (3 if item["unreachable"] else 8))
        key = item["second"], item["ip"], field, item.get("flags"), item["size"]
        expected[key] += item["packets"]
        bounds = item["offset_us"] * 1000, (item["offset_us"] + item["span_us"]) * 1000
        graced = (bounds[0] - grace_ns, bounds[1] + grace_ns)
        if key in span and span[key] != graced:
            raise ValueError("Ambiguous schedule bounds")
        span[key] = graced
        raw_span[key] = bounds
        if profile == "syn":
            if key in syn_ports:
                raise ValueError("Ambiguous SYN source-port schedule")
            syn_ports[key] = range(item["sport"], item["sport"] + item["packets"])
    pool = {key[1] for key in expected}
    off_schedule = 0
    for timestamp, wire, frame in capture:
        parsed = fields(frame, profile, allow_frag=allow_frag, expected_ip_proto=expected_proto)
        if parsed is None or parsed[0] not in pool:
            continue
        _, l3 = l3_offset(frame)
        if profile == "arp":
            smac, sha = frame[6:12], frame[l3 + 8:l3 + 14]
            if expect_arp_spoof and smac == sha:
                off_schedule += 1
                continue
            if not expect_arp_spoof and smac != sha:
                off_schedule += 1
                continue
        elapsed = timestamp - start_ns
        signature = (*parsed, wire)
        sport = None
        if profile == "syn":
            ihl = (frame[l3] & 0x0F) * 4
            sport = struct.unpack_from("!H", frame, l3 + ihl)[0]
        candidates = [candidate for candidate in span
                      if candidate[1:] == signature
                      and span[candidate][0] <= elapsed < span[candidate][1]
                      and (profile != "syn" or sport in syn_ports[candidate])]
        if not candidates:
            off_schedule += 1
            continue
        key = min(candidates, key=lambda candidate: (
            seen[candidate] >= expected[candidate],
            (candidate[0], 0) if seen[candidate] < expected[candidate] else _interval_distance(elapsed, raw_span[candidate]),
        ))
        seen[key] += 1
        if profile == "syn":
            packet_key = key, sport
            if sport not in syn_ports[key] or packet_key in matched_ports:
                off_schedule += 1
                continue
            matched_ports.add(packet_key)
        observed[key] += 1
    mismatches = [
        dict(second=k[0], source=k[1], port_opcode_or_type=k[2], tcp_flags=k[3], frame_bytes=k[4],
             expected=expected[k], captured=seen[k], in_time=observed[k])
        for k in sorted(expected.keys() | seen.keys())
        if expected[k] != observed[k] or seen[k] != observed[k]
    ]
    return dict(profile=profile, planned=sum(expected.values()), captured=sum(seen.values()),
                in_time=sum(observed.values()), off_schedule=off_schedule,
                capture_drops=capture_drops, mismatches=mismatches,
                status="PASS" if expected and not mismatches and capture_drops == 0 else "FAIL")


def verify_reflection(capture, reflection, start_ns, capture_drops, grace_ns):
    """Check response counts per scheduled query segment and reflector."""
    parts = reflection.get("segments", [reflection])
    indices = reflection["reflector_indices"]
    if not parts or not indices or len(indices) != len(set(indices)):
        raise ValueError("Invalid reflection schedule")
    tokens = [part["token"] for part in parts]
    if tokens[0] != reflection["token"] or len(tokens) != len(set(tokens)):
        raise ValueError("DNS segments need distinct run tokens")
    expected, seen = {}, Counter()
    matched_queries = set()
    windows = []
    raw_windows = []
    for segment, part in enumerate(parts):
        if part["reflector_indices"] != indices or part["qtype"] != reflection["qtype"]:
            raise ValueError("Inconsistent reflection identity")
        raw_begin = part["start_ns"] - parts[0]["start_ns"]
        raw_end = part["end_ns"] - parts[0]["start_ns"] + grace_ns
        if raw_begin >= raw_end or (raw_windows and raw_begin < raw_windows[-1][1]):
            raise ValueError("Overlapping or empty reflection windows")
        raw_windows.append((raw_begin, raw_end))
        windows.append((raw_begin - grace_ns, raw_end))
        scheduled = part["scheduled_queries"]
        if not 1 <= scheduled <= 65536:
            raise ValueError("DNS transaction IDs must not wrap within a segment")
        for position, index in enumerate(indices):
            identity = (f"198.18.0.{4 * index + 2}", 50000 + index, part["token"].encode("ascii"))
            expected[segment, identity] = range(position, scheduled, len(indices))
    identities = {key[1] for key in expected}
    off_schedule = 0
    for timestamp, _, packet in capture:
        parsed = fields(packet, "dns-amp")
        if parsed is None or parsed[:3] not in identities:
            continue
        identity = parsed[:3]
        qtype, query_id = parsed[3:]
        if qtype != reflection["qtype"]:
            off_schedule += 1
            continue
        elapsed = timestamp - start_ns
        for segment, (begin, end) in enumerate(windows):
            if begin <= elapsed < end:
                key = segment, identity
                transaction = key, query_id
                if query_id not in expected.get(key, ()) or transaction in matched_queries:
                    off_schedule += 1
                else:
                    matched_queries.add(transaction)
                    seen[key] += 1
                break
        else:
            off_schedule += 1
    mismatches = [dict(segment=segment, source=identity[0], port=identity[1],
                       expected=len(ids), captured=seen[segment, identity])
                  for (segment, identity), ids in expected.items()
                  if seen[segment, identity] != len(ids)]
    return dict(profile="dns-amp", planned=sum(map(len, expected.values())), in_time=sum(seen.values()),
                off_schedule=off_schedule, capture_drops=capture_drops, grace_ns=grace_ns,
                mismatches=mismatches,
                status="PASS" if expected and not mismatches and not off_schedule and capture_drops == 0 else "FAIL")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("client_json", type=Path)
    parser.add_argument("--start-ns", type=int, required=True, help="Sender start or first DNS query in Unix ns on the capture clock")
    parser.add_argument("--capture-drops", type=int, required=True)
    parser.add_argument("--dns-grace-ms", type=int, default=0)
    args = parser.parse_args()
    if args.capture_drops < 0 or args.start_ns <= 0 or not 0 <= args.dns_grace_ms <= 1000:
        parser.error("Invalid capture metadata")
    client = json.loads(args.client_json.read_text())
    profile = client["job"]["profile"]
    schedule = client.get("variable_schedule")
    if profile == "dns-amp":
        report = verify_reflection(frames(args.capture), client["reflection"], args.start_ns,
                                   args.capture_drops, args.dns_grace_ms * 1_000_000)
    elif profile in ("arp", "icmp", "udp", "syn") and schedule:
        report = verify(frames(args.capture), profile, schedule, args.start_ns, args.capture_drops)
    else:
        parser.error("Expected a supported multi-lab capture with a recorded schedule")
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

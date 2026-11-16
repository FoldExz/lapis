import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: F401
"""Verify a recorded pcap against the scheduled workload, with no third-party dependencies.

Counts frames per source address (or sender IP for ARP) and compares them with a job record.
Both modes require explicit capture-drop and XDP-drop counters; unknown is never interpreted as zero.
Observe requires exact per-source delivery and zero XDP drops. Enforce allows attack-source loss only
when a workload-scoped XDP counter reconciles it; benign sources must still match exactly.
"""
import argparse
import collections
import json
from pathlib import Path
import socket
import struct
import sys

MAGIC_LE, MAGIC_BE = 0xa1b2c3d4, 0xd4c3b2a1
MAGIC_NS_LE, MAGIC_NS_BE = 0xa1b23c4d, 0x4d3cb2a1


def wire_evidence_passes(client, expected_mode):
    """Require independent, workload-scoped capture evidence before a run is eligible."""
    wire = client.get("wire_check")
    capture = client.get("capture")
    if not isinstance(wire, dict) or wire.get("exit") != 0 or wire.get("mode") != expected_mode:
        return False
    if not isinstance(capture, dict) or capture.get("returncode") != 0 or capture.get("kernel_drops") != 0:
        return False
    if wire.get("capture_drops") != 0:
        return False
    if wire.get("xdp_dropped_scope") != "scheduled-workload":
        return False
    if type(wire.get("xdp_dropped")) is not int or wire["xdp_dropped"] < 0:
        return False
    report = wire.get("report")
    if not isinstance(report, str) or not report:
        return False
    try:
        lines = [l.strip() for l in Path(report).read_text().splitlines() if l.strip()]
    except OSError:
        return False
    return bool(lines) and lines[-1] == "PASS"


def read_pcap(path):
    with open(path, 'rb') as f:
        head = f.read(24)
        if len(head) < 24:
            raise ValueError('pcap too short')
        magic = struct.unpack('<I', head[:4])[0]
        if magic in (MAGIC_LE, MAGIC_NS_LE):
            endian = '<'
        elif magic in (MAGIC_BE, MAGIC_NS_BE):
            endian = '>'
        else:
            raise ValueError('not a classic pcap file')
        linktype = struct.unpack(endian + 'I', head[20:24])[0]
        snaplen = struct.unpack(endian + 'I', head[16:20])[0]
        if linktype != 1:
            raise ValueError(f'unsupported link type {linktype} (expected Ethernet)')
        if snaplen == 0:
            raise ValueError('invalid pcap snaplen 0')
        while True:
            rec = f.read(16)
            if not rec:
                break
            if len(rec) < 16:
                raise ValueError('truncated record header')
            _, _, caplen, origlen = struct.unpack(endian + 'IIII', rec)
            if caplen > snaplen or caplen > origlen:
                raise ValueError(f'invalid pcap lengths: caplen={caplen}, origlen={origlen}, snaplen={snaplen}')
            if caplen != origlen:
                raise ValueError('snaplen-truncated packet: complete wire evidence is required')
            data = f.read(caplen)
            if len(data) < caplen:
                raise ValueError('truncated packet data')
            yield data, origlen


def l3_offset(data):
    """Return (EtherType, L3 offset), accepting up to two 802.1Q/QinQ tags."""
    if len(data) < 14:
        return None, None
    ethertype = struct.unpack_from('!H', data, 12)[0]
    offset = 14
    tags = 0
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(data) < offset + 4:
            return None, None
        ethertype = struct.unpack_from('!H', data, offset + 2)[0]
        offset += 4
        tags += 1
        if tags > 2:
            raise ValueError('more than two VLAN tags are not supported')
    return ethertype, offset


def ipv4_fields(data):
    """Return (source IPv4, protocol, IP offset, transport offset, frag word, total length)."""
    ethertype, ipoff = l3_offset(data)
    if ethertype != 0x0800 or ipoff is None or len(data) < ipoff + 20:
        return None
    version_ihl = data[ipoff]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if ihl < 20 or len(data) < ipoff + ihl:
        raise ValueError('invalid or truncated IPv4 header')
    total_len = struct.unpack_from('!H', data, ipoff + 2)[0]
    if total_len < ihl or len(data) < ipoff + total_len:
        raise ValueError('truncated or invalid IPv4 total length')
    frag_word = struct.unpack_from('!H', data, ipoff + 6)[0]
    src = socket.inet_ntoa(data[ipoff + 12:ipoff + 16])
    return src, data[ipoff + 9], ipoff, ipoff + ihl, frag_word, total_len


def udp_fields(data):
    """Return (src_ip, dst_port) for complete, unfragmented IPv4/UDP frames, else None."""
    fields = ipv4_fields(data)
    if fields is None:
        return None
    src, ip_proto, ipoff, transport_off, frag_word, total_len = fields
    if ip_proto != 17:
        return None
    if frag_word & 0x3FFF:
        raise ValueError('fragmented UDP needs reassembly; use verify_arrivals for fragment fixtures')
    if total_len < (transport_off - ipoff) + 8 or len(data) < transport_off + 8:
        raise ValueError('truncated UDP header')
    udp_len = struct.unpack_from('!H', data, transport_off + 4)[0]
    if udp_len < 8 or udp_len > total_len - (transport_off - ipoff):
        raise ValueError('invalid UDP length')
    dport = struct.unpack_from('!H', data, transport_off + 2)[0]
    return src, dport


def frame_fields(data, proto='udp'):
    """Return (src_ip, dport_or_type) for matching IPv4 protocol frames, else None."""
    if proto == 'arp':
        ethertype, arpoff = l3_offset(data)
        if ethertype != 0x0806 or arpoff is None or len(data) < arpoff + 28:
            return None
        htype, ptype = struct.unpack_from('!HH', data, arpoff)
        hlen, plen = data[arpoff + 4], data[arpoff + 5]
        if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4):
            raise ValueError('unsupported ARP address format')
        operation = struct.unpack_from('!H', data, arpoff + 6)[0]
        sender_ip = socket.inet_ntoa(data[arpoff + 14:arpoff + 18])
        return sender_ip, operation
    fields = ipv4_fields(data)
    if fields is None:
        return None
    src, ip_proto, ipoff, transport_off, frag_word, total_len = fields
    if proto == 'any':
        return src, ip_proto
    if proto in ('udp', 'tcp', 'icmp') and frag_word & 0x3FFF:
        raise ValueError(f'fragmented IPv4/{proto} is unsupported by pcap_check; use verify_arrivals')
    if proto == 'udp':
        return udp_fields(data)
    if proto == 'tcp':
        if ip_proto != 6:
            return None
        if total_len < (transport_off - ipoff) + 20 or len(data) < transport_off + 20:
            raise ValueError('truncated TCP header')
        header_len = (data[transport_off + 12] >> 4) * 4
        if header_len < 20 or header_len > total_len - (transport_off - ipoff):
            raise ValueError('invalid TCP data offset')
        return src, struct.unpack_from('!H', data, transport_off + 2)[0]
    if proto == 'icmp':
        if ip_proto != 1:
            return None
        if total_len < (transport_off - ipoff) + 8 or len(data) < transport_off + 8:
            raise ValueError('truncated ICMP header')
        return src, data[transport_off]
    return None


def evaluate_counts(seen, expected, mode='observe', xdp_dropped=None, benign_expected=None,
                    capture_drops=None):
    """Evaluate counts; missing measurement counters are incomplete evidence, never PASS."""
    if mode not in ('observe', 'enforce'):
        raise ValueError("mode must be 'observe' or 'enforce'")
    for label, counts in (("seen", seen), ("expected", expected),
                          ("benign_expected", benign_expected or {})):
        if not hasattr(counts, "items"):
            raise ValueError(f"{label} must be a mapping")
        if any(type(value) is not int or value < 0 for value in counts.values()):
            raise ValueError(f"{label} counts must be non-negative integers")
    if not expected:
        raise ValueError("expected_per_source must not be empty")
    if capture_drops is not None and (type(capture_drops) is not int or capture_drops < 0):
        raise ValueError("capture_drops must be a non-negative integer")
    if xdp_dropped is not None and (type(xdp_dropped) is not int or xdp_dropped < 0):
        raise ValueError("xdp_dropped must be a non-negative integer")

    benign_expected = benign_expected or {}
    if set(expected) & set(benign_expected):
        raise ValueError('stimulus and benign source sets overlap; per-source attribution is ambiguous')
    extra = {ip: n for ip, n in seen.items() if ip not in expected and ip not in benign_expected}
    benign_bad = {
        ip: (seen.get(ip, 0), want)
        for ip, want in benign_expected.items()
        if seen.get(ip, 0) != want
    }
    capture_ok = capture_drops == 0
    xdp_counter_ok = xdp_dropped is not None
    if mode == 'observe':
        bad = {ip: (seen.get(ip, 0), want) for ip, want in expected.items() if seen.get(ip, 0) != want}
        conservation_ok = xdp_counter_ok and xdp_dropped == 0
    else:
        bad = {ip: (seen.get(ip, 0), want) for ip, want in expected.items() if seen.get(ip, 0) > want}
        total_want = sum(expected.values())
        total_seen = sum(seen.get(ip, 0) for ip in expected)
        conservation_ok = xdp_counter_ok and (total_seen + xdp_dropped == total_want)
    ok = (not bad) and (not extra) and (not benign_bad) and conservation_ok and capture_ok
    return {
        'ok': ok,
        'mode': mode,
        'bad': bad,
        'extra': extra,
        'benign_bad': benign_bad,
        'conservation_ok': conservation_ok,
        'capture_ok': capture_ok,
        'capture_drops': capture_drops,
        'matched_stimulus': sum(seen.get(ip, 0) for ip in expected),
        'expected_stimulus': sum(expected.values()),
        'xdp_dropped': xdp_dropped,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument('capture')
    p.add_argument('expected')
    p.add_argument('--dport', type=int, default=None)
    p.add_argument('--proto', choices=('udp', 'tcp', 'icmp', 'arp', 'any'), default='udp')
    p.add_argument('--mode', choices=('observe', 'enforce'), default='observe')
    p.add_argument('--xdp-dropped', type=int, required=True)
    p.add_argument('--capture-drops', type=int, required=True)
    a = p.parse_args()
    payload = json.load(open(a.expected))
    expected = payload['expected_per_source']
    benign_expected = payload.get('benign_expected', {})
    seen = collections.Counter()
    total = 0
    for data, _ in read_pcap(a.capture):
        total += 1
        f = frame_fields(data, a.proto)
        if f is None:
            continue
        src, dport = f
        if a.dport is not None and dport != a.dport:
            continue
        seen[src] += 1
    res = evaluate_counts(seen, expected, mode=a.mode, xdp_dropped=a.xdp_dropped,
                          benign_expected=benign_expected, capture_drops=a.capture_drops)
    print(f'packets in capture: {total}  {a.proto} matched: {sum(seen.values())}  mode: {a.mode}')
    print('per-source mismatches:', res['bad'] or 'none')
    print('unexpected sources:', res['extra'] or 'none')
    if benign_expected:
        print('benign mismatches:', res['benign_bad'] or 'none')
    if a.xdp_dropped is not None:
        print(f"conservation (egress_seen={res['matched_stimulus']} + xdp_dropped={a.xdp_dropped} == expected={res['expected_stimulus']}): {res['conservation_ok']}")
    elif not res['conservation_ok']:
        print('conservation: FAIL (XDP counter missing or inconsistent)')
    print(f"capture drops: {a.capture_drops} (must be 0)")
    print('PASS' if res['ok'] else 'FAIL')
    return 0 if res['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())

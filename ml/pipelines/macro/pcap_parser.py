"""Zero-dependency L2/L3/L4 Ethernet/ARP/IPv4/ICMP/TCP/UDP/DNS frame parser."""

from __future__ import annotations
import struct
from typing import Optional

C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N = 0, 1, 2, 3, 4, 5

def parse_l2_l3_l4(buf: bytes, dir_fwd: bool = True) -> Optional[dict]:
    """Parse the captured Ethernet frame within its declared IPv4 and transport lengths."""
    n = len(buf)
    if n < 14:
        return None
    dmac = buf[0:6]
    smac = buf[6:12]
    eth_type = struct.unpack("!H", buf[12:14])[0]
    off = 14
    for _ in range(2):
        if eth_type in (0x8100, 0x88A8, 0x9100):
            if n < off + 4:
                return None
            eth_type = struct.unpack("!H", buf[off + 2 : off + 4])[0]
            off += 4

    # ARP (RFC 826)
    if eth_type == 0x0806:
        if n < off + 28:
            return None
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", buf[off : off + 8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4 or oper not in (1, 2):
            return None
        sha = buf[off + 8 : off + 14]
        spa = struct.unpack("!I", buf[off + 14 : off + 18])[0]
        tha = buf[off + 18 : off + 24]
        tpa = struct.unpack("!I", buf[off + 24 : off + 28])[0]
        return {
            "is_arp": True, "cls": C_ARP, "smac": smac, "dmac": dmac,
            "sha": sha, "tha": tha, "src": spa, "dst": tpa, "arpop": oper,
            "proto": 0, "sport": 0, "dport": 0, "tcpflags": 0, "is_frag": False,
        }

    if eth_type != 0x0800:
        return None
    if n < off + 20:
        return None
    v_ihl, tos, tot_len, ip_id, frag_off, ttl, proto, csum, src, dst = struct.unpack(
        "!BBHHHBBHII", buf[off : off + 20]
    )
    if (v_ihl >> 4) != 4:
        return None
    ihl = (v_ihl & 0x0F) * 4
    if ihl < 20 or not ihl <= tot_len <= n - off:
        return None

    # Match the IPv4 sanity checks in include/lapis/net/ipv4.h.
    frag_units = frag_off & 0x1FFF
    more_fragments = bool(frag_off & 0x2000)
    is_frag = bool(frag_units or more_fragments)
    ip_payload = tot_len - ihl
    if (frag_off & 0x8000 or (frag_off & 0x4000 and is_frag)
            or (more_fragments and (not ip_payload or ip_payload % 8))
            or (frag_units and (not ip_payload or 8 * frag_units + tot_len > 65535))):
        return None

    end = off + tot_len
    l4_off = off + ihl
    option = off + 20
    while option < l4_off:
        kind = buf[option]
        if kind == 0:
            break
        if kind == 1:
            option += 1
            continue
        if kind in (0x83, 0x89) or option + 2 > l4_off:
            return None
        size = buf[option + 1]
        if size < 2 or option + size > l4_off:
            return None
        option += size

    res = {
        "is_arp": False, "smac": smac, "dmac": dmac, "src": src, "dst": dst,
        "proto": proto, "is_frag": is_frag, "first_frag": more_fragments and not frag_units,
        "sport": 0, "dport": 0, "tcpflags": 0, "tcp_hlen": 0, "seq": 0, "ack": 0,
        "icmptype": 0, "icmpcode": 0, "icmpid": 0, "icmpseq": 0,
        "dnsid": 0, "qr": 0, "dns_ok": False, "qcomplete": 0, "dns_key": b"",
        "quic_undersized": False,
    }

    # The production parser rejects fragmented ICMP before macro observation.
    if proto == 1:
        if is_frag or ip_payload < 8:
            return None
        icmptype, icmpcode, _, icmpid, icmpseq = struct.unpack_from("!BBHHH", buf, l4_off)
        res.update(cls=C_ICMP, icmptype=icmptype, icmpcode=icmpcode, icmpid=icmpid, icmpseq=icmpseq)
        return res

    if proto == 6:
        res["cls"] = C_UDP if is_frag else C_TCP
        if frag_units:
            return None if frag_units == 1 else res
        if ip_payload < 20:
            return None
        sport, dport, seq, ack, doff_res, flags = struct.unpack_from("!HHIIBB", buf, l4_off)
        tcp_len = (doff_res >> 4) * 4
        if tcp_len < 20 or (not is_frag and tcp_len > ip_payload):
            return None
        res.update(sport=sport, dport=dport, tcpflags=flags, tcp_hlen=tcp_len, seq=seq, ack=ack)
        return res

    if proto == 17:
        res["cls"] = C_UDP
        if frag_units:
            return res
        if ip_payload < 8:
            return None
        sport, dport, udplen, _ = struct.unpack_from("!HHHH", buf, l4_off)
        if udplen < 8 or (not is_frag and udplen > ip_payload):
            return None
        res.update(sport=sport, dport=dport)
        udp_end = min(end, l4_off + udplen)
        if not is_frag and dport == 443 and 13 <= udplen < 1208:
            first_byte, version = struct.unpack_from("!BI", buf, l4_off + 8)
            kind = first_byte & 0x30
            res["quic_undersized"] = bool(first_byte & 0x80) and (
                (version == 1 and kind == 0)
                or (version == 0x6B3343CF and kind == 0x10)
                or (version & 0x0F0F0F0F == 0x0A0A0A0A and kind == 0)
            )
        if not is_frag and sport == 53 and dir_fwd:
            res["cls"] = C_DNS
        if (sport == 53 or (dport == 53 and not is_frag)) and udp_end >= l4_off + 20:
            _parse_dns(buf, l4_off + 8, udp_end, res)
        return res

    res["cls"] = C_N
    return res


def _parse_dns(buf: bytes, start: int, end: int, res: dict) -> None:
    dnsid, flags, questions, answers = struct.unpack_from("!4H", buf, start)
    response = bool(flags & 0x8000)
    count_ok = (questions <= 1 and bool(questions or answers)) if response else questions == 1
    port_ok = res["sport"] == 53 if response else res["dport"] == 53
    res.update(dnsid=dnsid, qr=int(response), dns_ok=not (flags & 0x7840) and count_ok and port_ok)
    if questions != 1:
        return
    name = start + 12
    pos = name
    while pos < end and pos - name < 128:
        size = buf[pos]
        if size == 0:
            if pos + 5 <= end:
                # The production pairing key preserves DNS 0x20 wire case.
                res.update(qcomplete=1, dns_key=buf[name:pos + 5])
            return
        if size > 63 or pos + 1 + size > end:
            return
        pos += 1 + size


def mac64(mac: bytes) -> int:
    val = 0
    for b in mac[:6]:
        val = (val << 8) | b
    return val


"""Zero-dependency L2/L3/L4 Ethernet/ARP/IPv4/ICMP/TCP/UDP/DNS frame parser."""

from __future__ import annotations
import struct
from typing import Optional

C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N = 0, 1, 2, 3, 4, 5

def parse_l2_l3_l4(buf: bytes, dir_fwd: bool = True) -> Optional[dict]:
    """Parses Ethernet (+ up to 2 VLAN tags) -> ARP or IPv4 -> ICMP/TCP/UDP/DNS matching bpf/pktpath.h."""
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
    if ihl < 20 or tot_len < ihl or n < off + ihl:
        return None

    is_frag = bool(frag_off & 0x3FFF)
    first_frag = (frag_off & 0x1FFF) == 0
    l4_off = off + ihl

    res = {
        "is_arp": False, "smac": smac, "dmac": dmac, "src": src, "dst": dst,
        "proto": proto, "is_frag": is_frag, "first_frag": first_frag,
        "sport": 0, "dport": 0, "tcpflags": 0, "seq": 0, "ack": 0,
        "icmptype": 0, "icmpcode": 0, "icmpid": 0, "icmpseq": 0,
        "dnsid": 0, "qr": 0, "qcomplete": 0, "dns_key": b"",
    }

    if is_frag:
        # bpf/pktpath.h:111: any IPv4 fragment is classified into C_UDP (no L4 header inspection).
        res["cls"] = C_UDP if proto in (1, 6, 17) else C_N
        return res

    if proto == 1:  # ICMP
        res["cls"] = C_ICMP
        if n >= l4_off + 8:
            icmptype, icmpcode, _, icmpid, icmpseq = struct.unpack("!BBHHH", buf[l4_off : l4_off + 8])
            res["icmptype"] = icmptype
            res["icmpcode"] = icmpcode
            res["icmpid"] = icmpid
            res["icmpseq"] = icmpseq
        return res

    if proto == 6:  # TCP
        res["cls"] = C_TCP
        if n >= l4_off + 20:
            sport, dport, seq, ack, doff_res, flags = struct.unpack("!HHIIBB", buf[l4_off : l4_off + 14])
            res["sport"] = sport
            res["dport"] = dport
            res["seq"] = seq
            res["ack"] = ack
            res["tcpflags"] = flags
        return res

    if proto == 17:  # UDP / DNS
        if n >= l4_off + 8:
            sport, dport, udplen, _ = struct.unpack("!HHHH", buf[l4_off : l4_off + 8])
            res["sport"] = sport
            res["dport"] = dport
            if (dir_fwd and sport == 53) or (not dir_fwd and dport == 53):
                if n >= l4_off + 20:
                    dnsid, dflags, qdcount = struct.unpack("!HHH", buf[l4_off + 8 : l4_off + 14])
                    res["dnsid"] = dnsid
                    res["qr"] = (dflags >> 15) & 1
                    if qdcount >= 1:
                        qbuf = buf[l4_off + 20 : min(n, l4_off + 20 + 132)]
                        # Canonical lowercase question key up to null label + 4 bytes (QTYPE/QCLASS)
                        pos = 0
                        qbytes = bytearray()
                        ok = False
                        while pos < len(qbuf):
                            ln = qbuf[pos]
                            qbytes.append(ln)
                            pos += 1
                            if ln == 0:
                                if pos + 4 <= len(qbuf):
                                    qbytes.extend(qbuf[pos : pos + 4])
                                    ok = True
                                break
                            if (ln & 0xC0) or pos + ln > len(qbuf):
                                break
                            for b in qbuf[pos : pos + ln]:
                                qbytes.append(b + 32 if 65 <= b <= 90 else b)
                            pos += ln
                        if ok:
                            res["qcomplete"] = 1
                            res["dns_key"] = bytes(qbytes)
        res["cls"] = C_DNS if (dir_fwd and res["sport"] == 53) else C_UDP
        return res

    # Other IPv4 protocols (e.g. GRE proto 47) are out of C_0..C_4 scope (classified as C_N)
    res["cls"] = C_N
    return res


def mac64(mac: bytes) -> int:
    val = 0
    for b in mac[:6]:
        val = (val << 8) | b
    return val


"""Dual-stack Ethernet/IP/L4 frame builders for benchmark sweeps, amplification, fragmentation, and torture tests."""

from __future__ import annotations

import random
import socket
import struct

from .traffic_constants import (
    BENIGN_V4_POOL,
    BENIGN_V6_POOL,
    BOTNET_V4_SAMPLE,
    BOTNET_V6_SAMPLE,
    IMIX_WEIGHTS,
    IMIX_WEIGHTS_V6,
    REFLECTOR_V4_POOL,
    VIP,
    lab_frames,
)


def _ipv4_header(proto, total_len, src_ip, dst_ip, *, ident=0, frag_off=0, ttl=64, dscp=0):
    tos = (int(dscp) & 0x3F) << 2
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, tos, total_len, ident & 0xFFFF, frag_off & 0xFFFF,
        ttl & 0xFF, proto & 0xFF, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return hdr[:10] + struct.pack("!H", lab_frames.checksum(hdr)) + hdr[12:]


def _ipv6_header(next_hdr, payload_len, src_ip, dst_ip, *, hop_limit=64, tc=0, flow_label=0):
    vtf = (6 << 28) | ((int(tc) & 0xFF) << 20) | (int(flow_label) & 0xFFFFF)
    return struct.pack(
        "!IHBB16s16s",
        vtf, payload_len & 0xFFFF, next_hdr & 0xFF, hop_limit & 0xFF,
        socket.inet_pton(socket.AF_INET6, src_ip),
        socket.inet_pton(socket.AF_INET6, dst_ip),
    )


def _udp_checksum_v4(src_ip, dst_ip, udp_pkt):
    pseudo = socket.inet_aton(src_ip) + socket.inet_aton(dst_ip) + struct.pack("!BBH", 0, 17, len(udp_pkt))
    return lab_frames.checksum(pseudo + udp_pkt) or 0xFFFF


def _l4_checksum_v6(src_ip, dst_ip, next_hdr, payload):
    pseudo = (
        socket.inet_pton(socket.AF_INET6, src_ip)
        + socket.inet_pton(socket.AF_INET6, dst_ip)
        + struct.pack("!IHBB", len(payload), 0, 0, next_hdr)
    )
    ck = lab_frames.checksum(pseudo + payload)
    # Per RFC 8200 §8.1 only UDP maps computed 0x0000 to 0xFFFF; TCP/ICMPv6 keep exact RFC 1071 sum.
    if next_hdr == 17 and ck == 0:
        return 0xFFFF
    return ck


def _pack_udp_v6(src_ip, dst_ip, sport, dport, payload):
    udp = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, 8 + len(payload), 0) + payload
    ck = _l4_checksum_v6(src_ip, dst_ip, 17, udp)
    return udp[:6] + struct.pack("!H", ck) + udp[8:]


def _pack_tcp_v6(src_ip, dst_ip, sport, dport, seq, ack, flags, *, win=8192, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport & 0xFFFF, dport & 0xFFFF, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      5 << 4, flags & 0xFF, win & 0xFFFF, 0, 0) + payload
    ck = _l4_checksum_v6(src_ip, dst_ip, 6, tcp)
    return tcp[:16] + struct.pack("!H", ck) + tcp[18:]


def _pack_icmpv6(src_ip, dst_ip, icmp_type, code, rest_and_body):
    msg = struct.pack("!BBH", icmp_type & 0xFF, code & 0xFF, 0) + rest_and_body
    ck = _l4_checksum_v6(src_ip, dst_ip, 58, msg)
    return msg[:2] + struct.pack("!H", ck) + msg[4:]


def build_vlan_udp_packet(family, src_mac, dst_mac, vlan_id, seq, *, src_ip=None, dst_ip=None, dport=9001):
    """Build an 802.1Q VLAN-tagged UDP frame (>= 64 B L2) for S6.2 ACL hit-path measurement."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    tci = int(vlan_id) & 0x0FFF
    payload = struct.pack("!QQ", seq & 0xFFFFFFFFFFFFFFFF, tci) + b"VLANHIT!"
    if family == "ipv4":
        src = src_ip or BENIGN_V4_POOL[seq % len(BENIGN_V4_POOL)]
        dst = dst_ip or VIP["ipv4"]
        udp = struct.pack("!HHHH", 42000 + (seq % 10000), dport & 0xFFFF, 8 + len(payload), 0) + payload
        ck = _udp_checksum_v4(src, dst, udp)
        udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
        ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
        frame = dmac + smac + struct.pack("!HHH", 0x8100, tci, 0x0800) + ip + udp
        return frame.ljust(64, b"\0")
    if family == "ipv6":
        src = src_ip or BENIGN_V6_POOL[seq % len(BENIGN_V6_POOL)]
        dst = dst_ip or VIP["ipv6"]
        udp = _pack_udp_v6(src, dst, 42000 + (seq % 10000), dport, payload)
        ip6 = _ipv6_header(17, len(udp), src, dst)
        frame = dmac + smac + struct.pack("!HHH", 0x8100, tci, 0x86DD) + ip6 + udp
        return frame.ljust(64, b"\0")
    raise ValueError(f"unsupported family {family!r}")


def build_frame_sweep_packet(family, frame_size, src_mac, dst_mac, seq, *,
                             src_ip=None, dst_ip=None, seed=0, dport=None):
    """Build deterministic RFC 2544/5180/8219 Ethernet frame (L2 excluding 4B FCS)."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    rng = random.Random(seed + seq)
    if frame_size == "IMIX":
        weights = IMIX_WEIGHTS_V6 if family == "ipv6" else IMIX_WEIGHTS
        choices, probs = zip(*weights)
        wire_len = rng.choices(choices, weights=probs, k=1)[0]
    else:
        wire_len = int(frame_size)
    # Ethernet payload on wire without 4-byte FCS
    l2_len = max(60, min(1514, wire_len - 4))
    udp_dport = (9000 + (seq % 3)) if dport is None else int(dport)
    if family == "ipv4":
        src = src_ip or BENIGN_V4_POOL[seq % len(BENIGN_V4_POOL)]
        dst = dst_ip or VIP["ipv4"]
        udp_len = max(8, l2_len - 14 - 20)
        payload = struct.pack("!QI", seq, seed & 0xFFFFFFFF).ljust(udp_len - 8, b"P")[: udp_len - 8]
        udp = struct.pack("!HHHH", 40000 + (seq % 10000), udp_dport, 8 + len(payload), 0) + payload
        ck = _udp_checksum_v4(src, dst, udp)
        udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
        ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
        return (dmac + smac + b"\x08\x00" + ip + udp).ljust(l2_len, b"\0")
    if family == "ipv6":
        src = src_ip or BENIGN_V6_POOL[seq % len(BENIGN_V6_POOL)]
        dst = dst_ip or VIP["ipv6"]
        if wire_len == 64:
            # RFC 5180 64B IPv6 baseline: 14B Eth + 40B IPv6 + 6B L3 payload (+ 4B FCS = 64B)
            l3_payload = struct.pack("!IH", seq & 0xFFFFFFFF, 0x5180)
            ip6 = _ipv6_header(59, len(l3_payload), src, dst)
            return dmac + smac + b"\x86\xdd" + ip6 + l3_payload
        # RFC 8219 §5.1.1 >= 84B carries UDP + 8B frame ID / timestamp
        udp_len = max(26, l2_len - 14 - 40)
        payload = struct.pack("!QQ", seq, seed & 0xFFFFFFFFFFFFFFFF).ljust(udp_len - 8, b"V")[: udp_len - 8]
        udp = struct.pack("!HHHH", 40000 + (seq % 10000), udp_dport, 8 + len(payload), 0) + payload
        ck = _l4_checksum_v6(src, dst, 17, udp)
        udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
        ip6 = _ipv6_header(17, len(udp), src, dst)
        return (dmac + smac + b"\x86\xdd" + ip6 + udp).ljust(l2_len, b"\0")
    raise ValueError(f"unsupported family {family!r}")


def build_ntp_amp_frame(src_mac, dst_mac, seq, *, dst_ip=None, spoofed=True):
    """Build valid RFC/NTPv2 Mode-7 MON_GETLIST_1 response frame (sport=123) from reflector pool."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    src = REFLECTOR_V4_POOL[seq % len(REFLECTOR_V4_POOL)] if spoofed else BOTNET_V4_SAMPLE[seq % len(BOTNET_V4_SAMPLE)]
    dst = dst_ip or VIP["ipv4"]
    # Mode-7 response header (8B): RM=0x97 (resp=1, more=0, VN=2, Mode=7), auth_seq=0, impl=3 (XNTPD),
    # req_code=42 (MON_GETLIST_1), err_nitems=6, mbz_itemsize=72 -> 6 * 72B = 432B payload (440B total).
    ntp_hdr = struct.pack("!BBBBHH", 0x97, 0x00, 0x03, 0x2A, 6, 72)
    ntp_payload = ntp_hdr + (b"\x00" * (6 * 72))
    udp = struct.pack("!HHHH", 123, 50000 + (seq % 10000), 8 + len(ntp_payload), 0) + ntp_payload
    ck = _udp_checksum_v4(src, dst, udp)
    udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
    ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
    return dmac + smac + b"\x08\x00" + ip + udp


def build_dns_amp_frame(src_mac, dst_mac, seq, *, dst_ip=None, spoofed=True):
    """Build RFC 1035/6891 DNS amplification response frame (>512B, EDNS0 OPT RR, sport=53, QR=1) from reflector pool."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    src = REFLECTOR_V4_POOL[seq % len(REFLECTOR_V4_POOL)] if spoofed else BOTNET_V4_SAMPLE[seq % len(BOTNET_V4_SAMPLE)]
    dst = dst_ip or VIP["ipv4"]
    qname = b"\x03lab\x05lapis\x08internal\x00"
    question = qname + struct.pack("!HH", 16, 1)  # QTYPE=TXT(16), QCLASS=IN(1)
    txt_chunk = b"D" * 200
    rdata = bytes([len(txt_chunk)]) + txt_chunk
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 300, len(rdata)) + rdata
    # RFC 6891 EDNS0 OPT pseudo-RR (NAME=0, TYPE=41, CLASS=4096 UDP payload size, TTL=0, RDLEN=0)
    opt_rr = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
    # 3 TXT answers (~639B) + OPT RR -> >512B amplified DNS response with valid EDNS0
    dns_hdr = struct.pack("!HHHHHH", seq & 0xFFFF, 0x8580, 1, 3, 0, 1)  # QR=1, AA=1, RD=1, RA=1, ARCOUNT=1
    dns_payload = dns_hdr + question + (answer * 3) + opt_rr
    udp = struct.pack("!HHHH", 53, 50000 + (seq % 10000), 8 + len(dns_payload), 0) + dns_payload
    ck = _udp_checksum_v4(src, dst, udp)
    udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
    ip = _ipv4_header(17, 20 + len(udp), src, dst, ident=seq & 0xFFFF)
    return dmac + smac + b"\x08\x00" + ip + udp


def build_fragment_frames(subcase, family, src_mac, dst_mac, seed=1, *, dst_ip=None):
    """Build deterministic S4.1 valid, S4.2 malformed/torture, or S4.3 flood fragment frames."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    rng = random.Random(seed)
    frames_out = []
    if family == "ipv4":
        src = BENIGN_V4_POOL[0] if subcase == "valid" else BOTNET_V4_SAMPLE[seed % min(32, len(BOTNET_V4_SAMPLE))]
        dst = dst_ip or VIP["ipv4"]
        if subcase == "valid":
            # COMP-AUD-07: Spread valid 1408B UDP datagrams across 32 benign source IPs (~6.25 pps/IP
            # at 200 pps/family) so per-src 40/s fragment limits on comparators never false-drop S4.1.
            n_srcs = min(32, len(BENIGN_V4_POOL))
            base_ident = rng.randrange(1, 65000)
            body = b"F" * 1400
            for idx in range(n_srcs):
                s_ip = BENIGN_V4_POOL[(seed + idx) % len(BENIGN_V4_POOL)]
                ident = (base_ident + idx) & 0xFFFF or 1
                udp = struct.pack("!HHHH", 42000 + ((seed + idx) % 1000), 9000, 1408, 0) + body
                ck = _udp_checksum_v4(s_ip, dst, udp)
                udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
                chunk0, chunk1 = udp[:720], udp[720:]
                frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 20 + len(chunk0), s_ip, dst, ident=ident, frag_off=0x2000) + chunk0)
                frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 20 + len(chunk1), s_ip, dst, ident=ident, frag_off=720 // 8) + chunk1)
        elif subcase == "torture":
            ident = rng.randrange(1, 65535)
            # All IPv4 torture frames are padded to >= 60 B L2 (IEEE 802.3 min) without changing ip->tot_len.
            # 1. Tiny TCP fragment (16B < 20B TCP header, bytes 0..15) so frag #2 at offset 1 (bytes 8..27) genuinely overlaps bytes 8..15
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(6, 36, src, dst, ident=ident, frag_off=0x2000) + b"\x00" * 16).ljust(60, b"\0"))
            # 2. Overlapping offset (frag_off == 1 -> byte offset 8, overlapping bytes 8..15 of frag #1, RFC 1858 / 3128)
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(6, 40, src, dst, ident=ident, frag_off=1) + b"\x11" * 20).ljust(60, b"\0"))
            # 3. Zero-length final fragment (ip->tot_len == 20, L2 padded to 60B)
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(17, 20, src, dst, ident=(ident + 1) & 0xFFFF, frag_off=2)).ljust(60, b"\0"))
            # 4. Reassembly overflow (> 65535B)
            frames_out.append((dmac + smac + b"\x08\x00" + _ipv4_header(17, 40, src, dst, ident=(ident + 2) & 0xFFFF, frag_off=8190) + b"\x22" * 20).ljust(60, b"\0"))
        else:
            # AUD-S43-FRAGID-MUTATE: Assign disjoint per-source initial IDs (src_idx*4 + {1..4}) across
            # the 32-seed (4x64-src) pool so +4 replay mutation covers all 65,536 IDs/src collision-free.
            for i in range(8):
                off = 0x2000 if (i % 2 == 0) else (64 + (i * 8))
                src_idx = (int(seed) + i) % len(BOTNET_V4_SAMPLE)
                slot = (((int(seed) + i) // len(BOTNET_V4_SAMPLE)) & 3) + 1
                ident = (src_idx * 4 + slot) & 0xFFFF
                frames_out.append(dmac + smac + b"\x08\x00" + _ipv4_header(17, 84, BOTNET_V4_SAMPLE[src_idx], dst, ident=ident, frag_off=off) + (b"X" * 64))
    elif family == "ipv6":
        src = BENIGN_V6_POOL[0] if subcase == "valid" else BOTNET_V6_SAMPLE[seed % min(32, len(BOTNET_V6_SAMPLE))]
        dst = dst_ip or VIP["ipv6"]
        if subcase == "valid":
            n_srcs = min(32, len(BENIGN_V6_POOL))
            base_ident = rng.getrandbits(32)
            body = b"G" * 1400
            for idx in range(n_srcs):
                s_ip = BENIGN_V6_POOL[(seed + idx) % len(BENIGN_V6_POOL)]
                ident = (base_ident + idx) & 0xFFFFFFFF
                udp = _pack_udp_v6(s_ip, dst, 42000 + ((seed + idx) % 1000), 9000, body)
                c0, c1 = udp[:720], udp[720:]
                fh0 = struct.pack("!BBHI", 17, 0, 0x0001, ident)
                fh1 = struct.pack("!BBHI", 17, 0, (720 // 8) << 3, ident)
                frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh0) + len(c0), s_ip, dst) + fh0 + c0)
                frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh1) + len(c1), s_ip, dst) + fh1 + c1)
        elif subcase == "torture":
            ident = rng.getrandbits(32)
            # 1. RFC 7112 split L4 header (first frag stops mid-TCP)
            fh_split = struct.pack("!BBHI", 6, 0, 0x0001, ident)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh_split) + 8, src, dst) + fh_split + b"\x00" * 8)
            # 2. RFC 6980 fragmented Neighbor Discovery (ICMPv6 NS type 135) with valid RFC 4443 checksum
            ns = _pack_icmpv6(src, dst, 135, 0, struct.pack("!I", 0) + socket.inet_pton(socket.AF_INET6, dst))
            fh_nd = struct.pack("!BBHI", 58, 0, 0x0000, (ident + 1) & 0xFFFFFFFF)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh_nd) + len(ns), src, dst, hop_limit=255) + fh_nd + ns)
            # 3. Reassembly overflow > 65535B
            fh_ovf = struct.pack("!BBHI", 17, 0, 0xFFF8, (ident + 2) & 0xFFFFFFFF)
            frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh_ovf) + 32, src, dst) + fh_ovf + b"\x33" * 32)
        else:
            # AUD-S43-FRAGID-MUTATE: Disjoint per-source initial IDs (src_idx*4 + {1..4}) for +4 stride.
            for i in range(8):
                off_flags = 0x0001 if (i % 2 == 0) else ((64 // 8) << 3)
                src_idx = (int(seed) + i) % len(BOTNET_V6_SAMPLE)
                slot = (((int(seed) + i) // len(BOTNET_V6_SAMPLE)) & 3) + 1
                fh = struct.pack("!BBHI", 17, 0, off_flags, (src_idx * 4 + slot) & 0xFFFFFFFF)
                frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(44, len(fh) + 64, BOTNET_V6_SAMPLE[src_idx], dst) + fh + (b"Y" * 64))
    else:
        raise ValueError(f"unsupported family {family!r}")
    return frames_out


def build_ipv6_torture_frames(src_mac, dst_mac, seed=1, *, dst_ip=None, include_bad_checksum=False):
    """Build deterministic S5.2 IPv6 protocol & extension-header torture frames (RFC 8200/4443 valid checksums)."""
    smac = lab_frames.mac_bytes(src_mac)
    dmac = lab_frames.mac_bytes(dst_mac)
    dst = dst_ip or VIP["ipv6"]
    src = BOTNET_V6_SAMPLE[seed % len(BOTNET_V6_SAMPLE)]
    frames_out = []
    # 1. Routing Header Type 0 (RFC 5095): final destination is dst (RFC 8200 §8.1 pseudo-header uses src, dst)
    rh0 = struct.pack("!BBBB4s", 17, 2, 0, 1, b"\0\0\0\0") + socket.inet_pton(socket.AF_INET6, dst)
    udp_std = _pack_udp_v6(src, dst, 44000, 9000, b"RH0!")
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(43, len(rh0) + len(udp_std), src, dst) + rh0 + udp_std)
    # 2. Extension-header chain > 6 (7 Destination Options headers -> UDP with valid checksum)
    ext_chain = b"".join(struct.pack("!BB6s", 60 if i < 6 else 17, 0, b"\x01\x04\0\0\0\0") for i in range(7))
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(60, len(ext_chain) + len(udp_std), src, dst) + ext_chain + udp_std)
    # 3. ND Neighbor Solicitation with hop_limit != 255 (valid RFC 4443 §2.3 checksum)
    ns = _pack_icmpv6(src, dst, 135, 0, struct.pack("!I", 0) + socket.inet_pton(socket.AF_INET6, dst))
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(58, len(ns), src, dst, hop_limit=64) + ns)
    # 4. Rogue Router Advertisement (ICMPv6 type 134, RFC 6105) with RFC 2464 multicast DMAC 33:33:00:00:00:01
    mcast_all_nodes_mac = b"\x33\x33\x00\x00\x00\x01"
    rogue_mac = b"\x02\xde\xad\xbe\xef\x01"
    ra = _pack_icmpv6("fe80::bad1", "ff02::1", 134, 0, struct.pack("!BBHII", 64, 0, 1800, 0, 0))
    frames_out.append(mcast_all_nodes_mac + rogue_mac + b"\x86\xdd" + _ipv6_header(58, len(ra), "fe80::bad1", "ff02::1", hop_limit=255) + ra)
    # 5-6. Spoofed ::1 and :: sources (recomputed per-source UDP pseudo-header checksums)
    for spoof in ("::1", "::"):
        udp_spoof = _pack_udp_v6(spoof, dst, 44000, 9000, b"RH0!")
        frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(17, len(udp_spoof), spoof, dst) + udp_spoof)
    # 7. Multicast TCP (RFC 9293) with RFC 2464 multicast DMAC 33:33:00:00:00:01
    tcp_syn = _pack_tcp_v6(src, "ff02::1", 45000, 8080, 1, 0, 0x02)
    frames_out.append(mcast_all_nodes_mac + smac + b"\x86\xdd" + _ipv6_header(6, len(tcp_syn), src, "ff02::1") + tcp_syn)
    # 8. Forged ICMPv6 Packet Too Big (type 2) with valid quoted UDP checksum & outer ICMPv6 checksum
    quoted_dst = "2001:2:0:a100::99"
    quoted_udp = _pack_udp_v6(dst, quoted_dst, 9000, 55555, b"")
    quoted_pkt = _ipv6_header(17, len(quoted_udp), dst, quoted_dst) + quoted_udp
    ptb = _pack_icmpv6(src, dst, 2, 0, struct.pack("!I", 1280) + quoted_pkt)
    frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(58, len(ptb), src, dst) + ptb)
    if include_bad_checksum:
        # Optional explicit bad-checksum sub-case (RFC 8200 §8.1 illegal zero UDP checksum)
        bad_udp = struct.pack("!HHHH", 44000, 9000, 12, 0) + b"BAD!"
        frames_out.append(dmac + smac + b"\x86\xdd" + _ipv6_header(17, len(bad_udp), src, dst) + bad_udp)
    return frames_out

"""Frame templates and the RFC 1071 checksum for the lab generator (no TRex dependency)."""
from pathlib import Path as _Path
import socket
import struct
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: E402

GATEWAY_IP = _env.get_env("LAPIS_GATEWAY_IP", "192.168.10.2")
VICTIM_IP = _env.get_env("LAPIS_PROTECTED_IP", "192.168.20.3")


def checksum(data):
    """RFC 1071 ones-complement sum. A valid packet including its checksum field sums to 0."""
    data = bytes(data)
    if len(data) & 1:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ip(proto, total_len, src, ident=0, dst=None):
    dst_ip = dst or VICTIM_IP
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, int(ident) & 0xFFFF, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst_ip))
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:]


def make_template(src_mac, dst_mac):
    """Return template(job, index)->bytes matching what attack_profiles.frame_for/syn_frame expect.

    dst_mac is the MAC of the LAPIS outside interface. ARP frames are also unicast to it, so
    "directed replies" (tha = dst_mac, set by attack_profiles.frame_for) are internally consistent.
    """
    src_mac, dst_mac = bytes(src_mac), bytes(dst_mac)
    if len(src_mac) != 6 or len(dst_mac) != 6:
        raise ValueError("MAC addresses must be 6 bytes")

    def template(job, index):
        profile, size = job["profile"], int(job.get("size", 60))
        if profile == "arp":
            size = max(size, 60)
            body = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, src_mac,
                               socket.inet_aton("192.168.10.9"), bytes(6), socket.inet_aton(GATEWAY_IP))
            return (dst_mac + src_mac + b"\x08\x06" + body).ljust(size, b"\0")
        eth = dst_mac + src_mac + b"\x08\x00"
        if size < 60 or size > 1514:
            raise ValueError("frame size outside 60..1514")
        src = job.get("src_ip") or (f"192.168.10.{10 + index}" if profile == "syn" else "192.168.10.9")
        dst = job.get("dst_ip") or VICTIM_IP
        if profile == "syn":
            tcp_payload = b"S" * (size - 54) if size > 60 else b""
            tcp_len = 20 + len(tcp_payload)
            ip = _ip(6, 20 + tcp_len, src, index, dst=dst)
            tcp = struct.pack("!HHIIBBHHH", 1024, 8080, 0, 0, 5 << 4, 2, 8192, 0, 0) + tcp_payload
            pseudo = ip[12:20] + struct.pack("!BBH", 0, 6, len(tcp))
            ck = checksum(pseudo + tcp)
            tcp = tcp[:16] + struct.pack("!H", ck) + tcp[18:]
            return (eth + ip + tcp).ljust(60, b"\0")
        if profile == "icmp":
            icmp = struct.pack("!BBHHH", 8, 0, 0, 1, index & 0xFFFF).ljust(size - 34, b"B")
            icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
            return eth + _ip(1, size - 14, src, index, dst=dst) + icmp
        if profile in ("udp", "dns-amp"):
            ip = _ip(17, size - 14, src, index, dst=dst)
            udp = struct.pack("!HHHH", 40000, 9000, size - 34, 0).ljust(size - 34, b"B")
            pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, len(udp))
            ck = checksum(pseudo + udp) or 0xFFFF
            udp = udp[:6] + struct.pack("!H", ck) + udp[8:]
            return eth + ip + udp
        raise ValueError(f"unsupported profile {profile!r}")

    return template


def mac_bytes(text):
    parts = text.split(":")
    if len(parts) != 6 or not all(len(p) == 2 for p in parts):
        raise ValueError("MAC must look like aa:bb:cc:dd:ee:ff")
    return bytes(int(p, 16) for p in parts)

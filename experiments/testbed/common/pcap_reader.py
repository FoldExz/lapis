"""Read complete Ethernet packets from a classic libpcap capture."""

import os
import stat
import struct


_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_NS_PER_SECOND = 1_000_000_000
_ETHERNET_LINKTYPE = 1
# libpcap's packet-size ceiling for Ethernet captures.
_MAX_FRAME_LEN = 262_144


def read_pcap_frames(path, *, allow_snaplen=False):
    """Yield (timestamp_ns, wire_length, data), rejecting incomplete captures."""
    with open(path, "rb", opener=lambda name, flags: os.open(
        name, flags | os.O_NONBLOCK | os.O_NOCTTY
    )) as capture:
        if not stat.S_ISREG(os.fstat(capture.fileno()).st_mode):
            raise ValueError(f"{path}: expected a regular pcap file")
        header = capture.read(24)
        if len(header) != 24:
            raise ValueError(f"{path}: truncated pcap header")
        if header[:4] not in _FORMATS:
            raise ValueError(f"{path}: expected a classic pcap file")
        endian, scale = _FORMATS[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header[4:])
        if (major, minor) != (2, 4):
            raise ValueError(f"{path}: unsupported pcap version {major}.{minor}")
        if linktype != _ETHERNET_LINKTYPE or snaplen == 0:
            raise ValueError(f"{path}: expected Ethernet pcap with a positive snaplen")

        record = struct.Struct(endian + "IIII")
        while packet := capture.read(record.size):
            if len(packet) != record.size:
                raise ValueError(f"{path}: truncated pcap record header")
            sec, fraction, captured, original = record.unpack(packet)
            if captured > min(snaplen, _MAX_FRAME_LEN) or captured > original:
                raise ValueError(f"{path}: invalid pcap packet lengths")
            if captured != original and not allow_snaplen:
                raise ValueError(f"{path}: snaplen-truncated Ethernet packet")
            if fraction * scale >= _NS_PER_SECOND:
                raise ValueError(f"{path}: invalid pcap packet timestamp")
            data = capture.read(captured)
            if len(data) != captured:
                raise ValueError(f"{path}: truncated pcap packet data")
            yield sec * _NS_PER_SECOND + fraction * scale, original, data


def l3_offset(frame):
    """Return (ethertype, offset) at L3 after stripping up to two 802.1Q/802.1ad VLAN tags."""
    if len(frame) < 14:
        return None, None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    tags = 0
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(frame) < offset + 4:
            return None, None
        ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
        tags += 1
        if tags > 2:
            raise ValueError("More than two VLAN tags are not supported")
    return ethertype, offset

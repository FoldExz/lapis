#!/usr/bin/env python3
"""High-rate stress stimulus sender for isolated 3-VM testbed breaking-point sweeps using Linux sendmmsg(2)."""
import argparse
import ctypes
import json
from pathlib import Path
import socket
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import env  # noqa: E402
import frames  # noqa: E402
import node1_gen  # noqa: E402

_LIBC = ctypes.CDLL("libc.so.6", use_errno=True)


class _Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


class _Msghdr(ctypes.Structure):
    _fields_ = [
        ("msg_name", ctypes.c_void_p),
        ("msg_namelen", ctypes.c_uint),
        ("msg_iov", ctypes.POINTER(_Iovec)),
        ("msg_iovlen", ctypes.c_size_t),
        ("msg_control", ctypes.c_void_p),
        ("msg_controllen", ctypes.c_size_t),
        ("msg_flags", ctypes.c_int),
    ]


class _Mmsghdr(ctypes.Structure):
    _fields_ = [("msg_hdr", _Msghdr), ("msg_len", ctypes.c_uint)]


_LIBC.sendmmsg.argtypes = [ctypes.c_int, ctypes.POINTER(_Mmsghdr), ctypes.c_uint, ctypes.c_int]
_LIBC.sendmmsg.restype = ctypes.c_int


def _build_pool(profile, src_mac, dst_mac, pool_size=256):
    tpl = frames.make_template(frames.mac_bytes(src_mac), frames.mac_bytes(dst_mac))
    out = []
    for idx in range(pool_size):
        src_idx = idx % 8
        raw = bytearray(tpl({"profile": profile, "size": 60}, src_idx))
        if profile == "syn":
            sport = 2000 + ((idx * 17) % 60000)
            struct.pack_into("!H", raw, 34, sport)
            struct.pack_into("!I", raw, 38, (idx + 1) * 2654435761 & 0xFFFFFFFF)
            ip_end = 14 + struct.unpack_from("!H", raw, 16)[0]
            struct.pack_into("!H", raw, 50, 0)
            pseudo = bytes(raw[26:34]) + struct.pack("!BBH", 0, 6, ip_end - 34)
            struct.pack_into("!H", raw, 50, frames.checksum(pseudo + bytes(raw[34:ip_end])))
        elif profile == "udp":
            sport = 40000 + (idx % 20000)
            struct.pack_into("!H", raw, 34, sport)
            ip_end = 14 + struct.unpack_from("!H", raw, 16)[0]
            struct.pack_into("!H", raw, 40, 0)
            pseudo = bytes(raw[26:34]) + struct.pack("!BBH", 0, 17, ip_end - 34)
            struct.pack_into("!H", raw, 40, frames.checksum(pseudo + bytes(raw[34:ip_end])) or 65535)
        out.append(bytes(raw))
    return out


def run_burst(iface, dst_mac, profile, target_pps, seconds, batch=64):
    """Transmit prebuilt lab frames via sendmmsg(2) at target_pps (or unthrottled if target_pps <= 0)."""
    node1_gen.assert_lab_iface(iface)
    src_mac = Path("/sys/class/net", iface, "address").read_text().strip()
    n_banks = 4
    n_pool = batch * n_banks
    pool = _build_pool(profile, src_mac, dst_mac, pool_size=n_pool)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16 << 20)
    fd = sock.fileno()

    bufs = [ctypes.create_string_buffer(p, len(p)) for p in pool]
    iovs = (_Iovec * n_pool)()
    for i, b in enumerate(bufs):
        iovs[i].iov_base = ctypes.cast(b, ctypes.c_void_p)
        iovs[i].iov_len = len(pool[i])

    banks = []
    for bidx in range(n_banks):
        msgs = (_Mmsghdr * batch)()
        base = bidx * batch
        for i in range(batch):
            msgs[i].msg_hdr.msg_name = None
            msgs[i].msg_hdr.msg_namelen = 0
            msgs[i].msg_hdr.msg_iov = ctypes.pointer(iovs[base + i])
            msgs[i].msg_hdr.msg_iovlen = 1
            msgs[i].msg_hdr.msg_control = None
            msgs[i].msg_hdr.msg_controllen = 0
            msgs[i].msg_hdr.msg_flags = 0
            msgs[i].msg_len = 0
        banks.append(msgs)

    sent = 0
    errors = 0
    bank_idx = 0
    t_start = time.monotonic_ns()
    t_end = t_start + int(seconds * 1_000_000_000)
    interval_ns = (batch * 1_000_000_000.0 / target_pps) if target_pps > 0 else 0.0
    next_due = float(t_start)

    host_before = node1_gen.read_host_metrics()
    try:
        while True:
            now = time.monotonic_ns()
            if now >= t_end:
                break
            if interval_ns > 0.0:
                rem = next_due - now
                if rem > 1_500_000:
                    time.sleep((rem - 1_000_000) / 1e9)
                while time.monotonic_ns() < next_due:
                    pass
                next_due += interval_ns

            rc = _LIBC.sendmmsg(fd, banks[bank_idx], batch, 0)
            bank_idx = (bank_idx + 1) & 3
            if rc > 0:
                sent += rc
            else:
                errors += 1
    finally:
        sock.close()

    elapsed_s = max(1e-9, (time.monotonic_ns() - t_start) / 1e9)
    host_after = node1_gen.read_host_metrics()
    return {
        "profile": profile,
        "iface": iface,
        "target_pps": target_pps,
        "duration_s": round(elapsed_s, 4),
        "tx_packets": sent,
        "send_errors": errors,
        "achieved_pps": round(sent / elapsed_s, 1),
        "host_before": host_before,
        "host_after": host_after,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iface", default=env.get_env("LAPIS_NODE1_IFACE", "ens21"))
    p.add_argument("--dst-mac", default=env.get_env("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"))
    p.add_argument("--profile", choices=("syn", "udp"), default="syn")
    p.add_argument("--pps", type=int, default=100000, help="Target PPS (0 = unthrottled wire max)")
    p.add_argument("--seconds", type=float, default=15.0)
    p.add_argument("--batch", type=int, default=64)
    p.add_argument("--isolated-confirmed", action="store_true")
    p.add_argument("--out")
    args = p.parse_args()
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed")
    res = run_burst(args.iface, args.dst_mac, args.profile, args.pps, args.seconds, batch=args.batch)
    if args.out:
        from labutil import save
        save(args.out, res)
    print(json.dumps({k: res[k] for k in ("profile", "target_pps", "duration_s", "tx_packets", "send_errors", "achieved_pps")}))


if __name__ == "__main__":
    main()

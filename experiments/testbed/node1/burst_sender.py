#!/usr/bin/env python3
"""High-rate stress stimulus sender for isolated 3-VM testbed breaking-point sweeps using Linux sendmmsg(2)."""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import random
import shutil
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import env  # noqa: E402
import frames  # noqa: E402
import node1_util as node1_gen  # noqa: E402

CGNAT_SHARED24_IPS = tuple(f"100.64.24.{o}" for o in range(100, 255))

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


def _disjoint_src_ip(idx):
    """Map index to a disjoint RFC 2544 / RFC 6890 botnet source IP across 254 /24 prefixes (198.19.1..254.1..254)."""
    third = 1 + (idx % 254)
    fourth = 1 + ((idx // 254) % 254)
    return f"198.19.{third}.{fourth}"


def resolve_txgen_binary() -> Path | None:
    """Locate compiled C 10GbE line-rate generator `lapis_txgen` if available."""
    candidates = [
        env.get_env("LAPIS_TXGEN_BIN", ""),
        str(env.REPO_ROOT / "build" / "lapis_txgen"),
        "/usr/local/bin/lapis-txgen",
        shutil.which("lapis-txgen") or "",
    ]
    for item in candidates:
        if item and Path(item).is_file() and os.access(item, os.X_OK):
            return Path(item)
    return None


def _build_pool(profile, src_mac, dst_mac, pool_size=256, ip_mode="shared24", seed=None, dst_ip=None, dport=None):
    tpl = frames.make_template(frames.mac_bytes(src_mac), frames.mac_bytes(dst_mac))
    rng = random.Random(int(seed)) if seed is not None else None
    seq_salt = rng.getrandbits(32) if rng is not None else 0
    port_salt = rng.randrange(1, 60000) if rng is not None else 0
    target_ip = dst_ip or frames.VICTIM_IP
    out = []
    for idx in range(pool_size):
        sub_profile = profile
        if profile == "mix":
            sub_profile = ("syn", "udp", "icmp", "syn")[idx & 3]
        src_idx = idx % 8
        if ip_mode == "disjoint":
            src_ip = _disjoint_src_ip(idx)
        else:
            src_ip = CGNAT_SHARED24_IPS[idx % len(CGNAT_SHARED24_IPS)]
        raw = bytearray(tpl({"profile": sub_profile, "size": 60, "src_ip": src_ip, "dst_ip": target_ip}, src_idx))
        if sub_profile == "syn":
            sport = 2000 + (((idx * 17) + port_salt) % 60000)
            struct.pack_into("!H", raw, 34, sport)
            struct.pack_into("!I", raw, 38, (((idx + 1) * 2654435761) ^ seq_salt) & 0xFFFFFFFF)
            ip_end = 14 + struct.unpack_from("!H", raw, 16)[0]
            struct.pack_into("!H", raw, 50, 0)
            pseudo = bytes(raw[26:34]) + struct.pack("!BBH", 0, 6, ip_end - 34)
            struct.pack_into("!H", raw, 50, frames.checksum(pseudo + bytes(raw[34:ip_end])))
        elif sub_profile == "udp":
            sport = 40000 + ((idx + port_salt) % 20000)
            struct.pack_into("!H", raw, 34, sport)
            if dport is not None:
                struct.pack_into("!H", raw, 36, int(dport) & 0xFFFF)
            ip_end = 14 + struct.unpack_from("!H", raw, 16)[0]
            struct.pack_into("!H", raw, 40, 0)
            pseudo = bytes(raw[26:34]) + struct.pack("!BBH", 0, 17, ip_end - 34)
            struct.pack_into("!H", raw, 40, frames.checksum(pseudo + bytes(raw[34:ip_end])) or 65535)
        out.append(bytes(raw))
    if rng is not None:
        rng.shuffle(out)
    return out


def _run_c_txgen(txgen_bin: Path, iface: str, dst_mac: str, dst_ip: str, profile: str,
                 target_pps: int, seconds: float, *, ip_mode: str, seed, backend: str, threads: int,
                 dport: int | None = None) -> dict:
    cmd = [
        str(txgen_bin),
        "--iface", iface,
        "--dst-mac", dst_mac,
        "--dst-ip", dst_ip,
        "--profile", profile,
        "--ip-mode", ip_mode,
        "--pps", str(int(target_pps)),
        "--seconds", str(float(seconds)),
        "--backend", backend,
        "--isolated-confirmed",
    ]
    if dport is not None:
        cmd.extend(["--dport", str(int(dport))])
    mgmt_iface = env.get_env("LAPIS_MGMT_IFACE")
    if mgmt_iface:
        cmd.extend(["--mgmt-iface", mgmt_iface])
    if threads > 0:
        cmd.extend(["--threads", str(int(threads))])
    if seed is not None:
        cmd.extend(["--seed", str(int(seed))])
    sub_env = dict(os.environ)
    if mgmt_iface:
        sub_env["LAPIS_MGMT_IFACE"] = mgmt_iface
    mgmt_addrs = env.get_env("LAPIS_MGMT_ADDRS")
    if mgmt_addrs:
        sub_env["LAPIS_MGMT_ADDRS"] = mgmt_addrs
    host_before = node1_gen.read_host_metrics()
    proc = subprocess.run(cmd, capture_output=True, text=True, env=sub_env)
    host_after = node1_gen.read_host_metrics()
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"lapis_txgen ({backend}) failed rc={proc.returncode}: {detail}")
    data = json.loads((proc.stdout or "").strip().splitlines()[-1])
    data.setdefault("host_before", host_before)
    data.setdefault("host_after", host_after)
    return data


def run_burst(iface, dst_mac, profile, target_pps, seconds, batch=64,
              *, ip_mode="shared24", seed=None, dst_ip=None, backend="auto", threads=0,
              isolated_confirmed=True, mono=time.monotonic_ns, sleep=time.sleep, dport=None):
    """Transmit prebuilt lab frames via lapis_txgen (10GbE) or AF_PACKET sendmmsg(2) at target_pps."""
    target_ip = dst_ip or frames.VICTIM_IP
    node1_gen.assert_lab_tx_safe(iface, [target_ip], isolated_confirmed=isolated_confirmed)
    if backend in ("afxdp", "afpacket", "pktgen"):
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is None:
            raise RuntimeError(f"backend={backend!r} requested but lapis_txgen binary not found")
        return _run_c_txgen(
            txgen_bin, iface, dst_mac, target_ip, profile, target_pps, seconds,
            ip_mode=ip_mode, seed=seed, backend=backend, threads=threads, dport=dport,
        )
    if backend == "auto" and mono is time.monotonic_ns and (target_pps == 0 or target_pps >= 100_000):
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is not None:
            return _run_c_txgen(
                txgen_bin, iface, dst_mac, target_ip, profile, target_pps, seconds,
                ip_mode=ip_mode, seed=seed, backend="auto", threads=threads, dport=dport,
            )

    src_mac = Path("/sys/class/net", iface, "address").read_text().strip()
    n_banks = 64 if ip_mode == "disjoint" else 4
    n_pool = batch * n_banks
    pool = _build_pool(profile, src_mac, dst_mac, pool_size=n_pool, ip_mode=ip_mode, seed=seed, dst_ip=target_ip, dport=dport)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    node1_gen.enable_qdisc_bypass(sock)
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
    t_start = mono()
    t_end = t_start + int(seconds * 1_000_000_000)
    interval_ns = (batch * 1_000_000_000.0 / target_pps) if target_pps > 0 else 0.0
    credit_ns = min(15_000_000.0, 1.5 * interval_ns) if interval_ns > 0.0 else 0.0
    min_catchup_gap_ns = (interval_ns / 1.2) if interval_ns > 0.0 else 0.0
    next_due = float(t_start)
    last_send_ns = 0

    host_before = node1_gen.read_host_metrics()
    try:
        while True:
            now = mono()
            if now >= t_end:
                break
            if interval_ns > 0.0:
                due_ns = int(next_due)
                if last_send_ns > 0:
                    min_due = int(last_send_ns + min_catchup_gap_ns)
                    if due_ns < min_due:
                        due_ns = min_due
                if due_ns >= t_end:
                    break
                rem = due_ns - now
                if rem > 1_500_000:
                    sleep((rem - 1_000_000) / 1e9)
                while True:
                    cur = mono()
                    if cur >= due_ns or cur >= t_end:
                        break
                    if sleep is not time.sleep:
                        step_ns = min(due_ns - cur, t_end - cur)
                        if step_ns > 0:
                            sleep(step_ns / 1e9)
                if mono() >= t_end:
                    break

            ctypes.set_errno(0)
            rc = _LIBC.sendmmsg(fd, banks[bank_idx], batch, 0)
            post_send = mono()
            last_send_ns = post_send
            bank_idx = (bank_idx + 1) % n_banks
            if rc > 0:
                sent += rc
            else:
                errors += 1
                err = ctypes.get_errno()
                if err in (errno.ENOBUFS, errno.EAGAIN, errno.EWOULDBLOCK):
                    sleep(0.0002)
            if interval_ns > 0.0:
                floor_due = float(post_send) - credit_ns
                next_due = max(floor_due, next_due + interval_ns)
    finally:
        sock.close()

    elapsed_s = max(1e-9, (mono() - t_start) / 1e9)
    host_after = node1_gen.read_host_metrics()
    return {
        "profile": profile,
        "ip_mode": ip_mode,
        "seed": int(seed) if seed is not None else None,
        "pool_size": n_pool,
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
    p.add_argument("--iface", default=env.get_env("LAPIS_NODE1_IFACE", ""))
    p.add_argument("--dst-mac", default=env.get_env("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"))
    p.add_argument("--dst-ip", default=env.get_env("LAPIS_VIP_V4", frames.VICTIM_IP))
    p.add_argument("--profile", choices=("syn", "udp", "icmp", "mix"), default="syn")
    p.add_argument("--ip-mode", choices=("shared24", "disjoint"), default="shared24",
                   help="Source IP topology: shared24 (CGNAT 100.64.24.100..254) or disjoint (botnet 198.19.1..254.x)")
    p.add_argument("--backend", choices=("auto", "python", "afxdp", "afpacket", "pktgen"), default="auto")
    p.add_argument("--threads", type=int, default=0, help="TX worker threads for C backend (0=auto)")
    p.add_argument("--pps", type=int, default=100000, help="Target PPS (0 = unthrottled wire max)")
    p.add_argument("--seconds", type=float, default=15.0)
    p.add_argument("--batch", type=int, default=64)
    p.add_argument("--seed", type=int, default=None, help="Deterministic seed for packet pool order/ports/seq")
    p.add_argument("--dport", type=int, default=None, help="Optional destination L4 port override (e.g. 9999 non-responder vs 9000 echo)")
    p.add_argument("--isolated-confirmed", action="store_true")
    p.add_argument("--out")
    args = p.parse_args()
    if not args.isolated_confirmed:
        raise SystemExit("Refusing to transmit without --isolated-confirmed")
    if args.seed is None:
        raise SystemExit("Refusing to transmit without explicit --seed (reproducibility gate F25)")
    res = run_burst(args.iface, args.dst_mac, args.profile, args.pps, args.seconds,
                    batch=args.batch, ip_mode=args.ip_mode, seed=args.seed,
                    dst_ip=args.dst_ip, backend=args.backend, threads=args.threads,
                    isolated_confirmed=args.isolated_confirmed, dport=args.dport)
    if args.out:
        from labutil import save
        save(args.out, res)
    print(json.dumps({k: res[k] for k in ("profile", "target_pps", "duration_s", "tx_packets", "send_errors", "achieved_pps")}))


if __name__ == "__main__":
    main()

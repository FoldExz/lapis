"""TX backends (lapis_txgen, Cisco TRex STL, AF_PACKET sendmmsg) and I/O helpers."""

from __future__ import annotations

from contextlib import suppress
import ctypes
import errno
import json
import os
import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path

from .traffic_constants import (
    FRAME_SWEEP_V4_POOL,
    FRAME_SWEEP_V6_POOL,
    IMIX_WEIGHTS,
    IMIX_WEIGHTS_V6,
    _Iovec,
    _LIBC,
    _Mmsghdr,
    _hook,
    lab_env,
    node1_util,
)
from .traffic_packets import build_frame_sweep_packet


def _extract_frame_dst_ips(frames_list) -> tuple[str, ...]:
    """Extract all L3/ARP destination IP addresses from raw Ethernet frames for fail-closed TX gating."""
    dsts: list[str] = []
    seen: set[str] = set()
    for frame in frames_list:
        if len(frame) < 14:
            continue
        off = 12
        etype = struct.unpack_from("!H", frame, off)[0]
        off += 2
        if etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
            etype = struct.unpack_from("!H", frame, off + 2)[0]
            off += 4
        ip_str = None
        if etype == 0x0800 and len(frame) >= off + 20:
            ip_str = socket.inet_ntoa(frame[off + 16:off + 20])
        elif etype == 0x86DD and len(frame) >= off + 40:
            ip_str = socket.inet_ntop(socket.AF_INET6, frame[off + 24:off + 40])
        elif etype == 0x0806 and len(frame) >= off + 28:
            ip_str = socket.inet_ntoa(frame[off + 24:off + 28])
        if ip_str and ip_str not in seen:
            seen.add(ip_str)
            dsts.append(ip_str)
    return tuple(dsts)


def resolve_txgen_binary() -> Path | None:
    """Locate compiled C 10GbE line-rate generator `lapis_txgen` if available."""
    return node1_util.resolve_txgen_binary()


def _run_lapis_txgen(txgen_bin: Path, *, iface: str, dst_mac: str, dst_ip: str, profile: str,
                     pps: int, duration_s: float, backend: str, seed: int, family: str = "ipv4",
                     frame_size: str = "64", ip_mode: str = "disjoint", dport: int | None = None,
                     threads: int = 0) -> dict:
    cmd = [
        str(txgen_bin),
        "--iface", iface,
        "--dst-mac", dst_mac,
        "--dst-ip", dst_ip,
        "--family", family,
        "--profile", profile,
        "--frame-size", str(frame_size),
        "--ip-mode", ip_mode,
        "--pps", str(int(pps)),
        "--seconds", str(float(duration_s)),
        "--backend", backend,
        "--seed", str(int(seed)),
        "--isolated-confirmed",
    ]
    if dport is not None:
        cmd.extend(["--dport", str(int(dport))])
    if int(threads) > 0:
        cmd.extend(["--threads", str(int(threads))])
    mgmt_iface = lab_env.get_env("LAPIS_MGMT_IFACE")
    if mgmt_iface:
        cmd.extend(["--mgmt-iface", mgmt_iface])
    sub_env = dict(os.environ)
    if mgmt_iface:
        sub_env["LAPIS_MGMT_IFACE"] = mgmt_iface
    mgmt_addrs = lab_env.get_env("LAPIS_MGMT_ADDRS")
    if mgmt_addrs:
        sub_env["LAPIS_MGMT_ADDRS"] = mgmt_addrs
    proc = _hook("subprocess", subprocess).run(cmd, capture_output=True, text=True, env=sub_env)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"lapis_txgen ({backend}) failed rc={proc.returncode}: {detail}")
    return json.loads((proc.stdout or "").strip().splitlines()[-1])


def run_trex_stl_stream(
    *,
    pci_bdf: str,
    dst_ip: str,
    dst_mac: str,
    pps: int,
    duration_s: float,
    frame_size: str = "64",
    family: str = "ipv4",
    isolated_confirmed: bool = False,
    mgmt_iface: str | None = None,
    server: str = "127.0.0.1",
    port: int = 0,
) -> dict:
    """Optional Cisco TRex Stateless (STL) 10GbE hardware-latency adapter (strictly non-mgmt PCIe BDF)."""
    if not isolated_confirmed:
        raise ValueError("refusing TRex TX without isolated_confirmed=True")
    norm_bdf = node1_util.assert_non_mgmt_pci_bdf(pci_bdf, mgmt_iface=mgmt_iface)
    node1_util.assert_lab_dst_ips([dst_ip])
    pci_dir = Path("/sys/bus/pci/devices") / norm_bdf
    orig_driver = None
    driver_link = pci_dir / "driver"
    if driver_link.is_symlink():
        orig_driver = driver_link.resolve().name
    rebound = False
    client = None
    try:
        if orig_driver and orig_driver != "vfio-pci":
            devbind = shutil.which("dpdk-devbind.py") or shutil.which("dpdk-devbind")
            if not devbind:
                raise RuntimeError("dpdk-devbind.py not found; cannot bind PCIe device to vfio-pci")
            r = _hook("subprocess", subprocess).run(
                ["sudo", "-n", devbind, "-b", "vfio-pci", norm_bdf],
                capture_output=True, text=True,
            )
            if r.returncode != 0:
                raise RuntimeError(f"vfio-pci bind failed for {norm_bdf}: {(r.stderr or r.stdout).strip()}")
            rebound = True
        try:
            from trex_stl_lib.api import (  # type: ignore
                STLClient,
                STLFlowLatencyStats,
                STLPktBuilder,
                STLScVmRaw,
                STLStream,
                STLTXCont,
                STLVmFixChecksumHw,
                STLVmFlowVar,
                STLVmWrFlowVar,
            )
        except ImportError as exc:
            raise RuntimeError("trex_stl_lib is not installed in Python environment") from exc

        src_mac = "02:24:11:aa:bb:01"
        total_pps = max(1, int(pps)) if pps > 0 else 14_880_000
        # Vary src_ip across the disjoint FRAME_SWEEP pool and UDP sport across RSS queues (4-tuple X540-T scaling)
        vm_ops = [STLVmFlowVar(name="sport", min_value=40000, max_value=59999, size=2, op="inc")]
        if family == "ipv4":
            vm_ops.extend([
                STLVmFlowVar(name="ip_src", min_value="198.19.128.1", max_value="198.19.143.254", size=4, op="inc"),
                STLVmWrFlowVar(fv_name="ip_src", pkt_offset="IP.src"),
                STLVmWrFlowVar(fv_name="sport", pkt_offset="UDP.sport"),
                STLVmFixChecksumHw(l3_offset="IP", l4_offset="UDP", l4_type=17),
            ])
        else:
            vm_ops.extend([
                STLVmFlowVar(name="ip6_lo", min_value=1, max_value=4096, size=2, op="inc"),
                STLVmWrFlowVar(fv_name="ip6_lo", pkt_offset=36),
                STLVmWrFlowVar(fv_name="sport", pkt_offset="UDP.sport"),
                STLVmFixChecksumHw(l3_offset="IPv6", l4_offset="UDP", l4_type=17),
            ])
        rss_vm = STLScVmRaw(vm_ops)

        client = STLClient(server=server)
        client.connect()
        client.reset(ports=[port])
        streams = []
        if str(frame_size).upper() == "IMIX":
            # RFC 6985 7:4:1 IMIX stream distribution across proportional continuous streams
            weights = IMIX_WEIGHTS_V6 if family == "ipv6" else IMIX_WEIGHTS
            w_sum = sum(w for _, w in weights)
            for idx, (sz, w) in enumerate(weights):
                raw_pkt = build_frame_sweep_packet(
                    family, sz, src_mac, dst_mac, idx + 1,
                    src_ip=(FRAME_SWEEP_V6_POOL[0] if family == "ipv6" else FRAME_SWEEP_V4_POOL[0]),
                    dst_ip=dst_ip, dport=9999,
                )
                s_pps = max(1, int(round(total_pps * (w / w_sum))))
                streams.append(STLStream(
                    packet=STLPktBuilder(pkt=raw_pkt, vm=rss_vm if sz > 64 or family == "ipv4" else None),
                    mode=STLTXCont(pps=s_pps),
                ))
            lat_pkt = build_frame_sweep_packet(family, 84 if family == "ipv6" else 64, src_mac, dst_mac, 1, dst_ip=dst_ip, dport=9999)
        else:
            raw_pkt = build_frame_sweep_packet(family, frame_size, src_mac, dst_mac, 1, dst_ip=dst_ip, dport=9999)
            use_vm = rss_vm if (family == "ipv4" or int(frame_size) > 64) else None
            streams.append(STLStream(
                packet=STLPktBuilder(pkt=raw_pkt, vm=use_vm),
                mode=STLTXCont(pps=total_pps),
            ))
            lat_pkt = raw_pkt
        streams.append(STLStream(
            packet=STLPktBuilder(pkt=lat_pkt),
            mode=STLTXCont(pps=1000),
            flow_stats=STLFlowLatencyStats(pg_id=1),
        ))
        client.add_streams(streams, ports=[port])
        client.clear_stats()
        client.start(ports=[port], duration=float(duration_s))
        client.wait_on_traffic(ports=[port])
        stats = client.get_stats()
        pstats = stats.get(port, {})
        lstats = stats.get("latency", {}).get(1, {}).get("latency", {})
        return {
            "backend": "trex",
            "pci_bdf": norm_bdf,
            "tx_packets": int(pstats.get("opackets", 0)),
            "tx_bytes": int(pstats.get("obytes", 0)),
            "send_errors": int(pstats.get("oerrors", 0)),
            "hw_latency_us": {
                "avg": lstats.get("average"),
                "max": lstats.get("total_max"),
                "jitter": lstats.get("jitter"),
            },
        }
    finally:
        if client is not None:
            with suppress(Exception):
                client.stop(ports=[port])
                client.disconnect()
        if rebound and orig_driver:
            devbind = shutil.which("dpdk-devbind.py") or shutil.which("dpdk-devbind")
            if devbind:
                r = _hook("subprocess", subprocess).run(
                    ["sudo", "-n", devbind, "-b", orig_driver, norm_bdf],
                    capture_output=True, text=True,
                )
                if r.returncode != 0:
                    raise RuntimeError(
                        f"failed to restore {norm_bdf} back to {orig_driver}: {(r.stderr or r.stdout).strip()}"
                    )


def _scan_frag_id_targets(frames_list):
    """Locate IPv4/IPv6 fragment ID offsets in prebuilt L2 frames for in-place replay mutation."""
    targets = []
    for idx, f in enumerate(frames_list):
        flen = len(f)
        if flen >= 34 and f[12] == 0x08 and f[13] == 0x00:
            frag_off = ((f[20] << 8) | f[21]) & 0x3FFF
            if frag_off != 0:
                targets.append((idx, 4))
        elif flen >= 62 and f[12] == 0x86 and f[13] == 0xDD and f[20] == 44:
            targets.append((idx, 6))
    return targets


def _mutate_frag_ids_inplace(buf_views, targets, stride):
    """Increment IPv4 ip.id (+RFC 1624 incremental header csum) and IPv6 fh.id in-place."""
    for idx, fam in targets:
        mv = buf_views[idx]
        if fam == 4:
            old_id = (mv[18] << 8) | mv[19]
            new_id = (old_id + stride) & 0xFFFF
            old_cs = (mv[24] << 8) | mv[25]
            s = (~old_cs & 0xFFFF) + (~old_id & 0xFFFF) + new_id
            while s >> 16:
                s = (s & 0xFFFF) + (s >> 16)
            new_cs = ~s & 0xFFFF
            mv[18] = (new_id >> 8) & 0xFF
            mv[19] = new_id & 0xFF
            mv[24] = (new_cs >> 8) & 0xFF
            mv[25] = new_cs & 0xFF
        else:
            old_id = (mv[58] << 24) | (mv[59] << 16) | (mv[60] << 8) | mv[61]
            new_id = (old_id + stride) & 0xFFFFFFFF
            mv[58] = (new_id >> 24) & 0xFF
            mv[59] = (new_id >> 16) & 0xFF
            mv[60] = (new_id >> 8) & 0xFF
            mv[61] = new_id & 0xFF


def send_raw_frames(iface, frames_list, *, repeat=1, pps=0, isolated_confirmed=False,
                    allow_link_local_multicast=False, duration_s=None,
                    mutate_frag_id_stride=0):
    """Send prebuilt L2 frames over AF_PACKET (PACKET_QDISC_BYPASS + sendmmsg) on verified lab iface."""
    if not frames_list or repeat <= 0:
        return {"tx_packets": 0, "tx_bytes": 0, "send_errors": 0}
    dst_ips = _extract_frame_dst_ips(frames_list)
    node1_util.assert_lab_tx_safe(
        iface,
        dst_ips,
        isolated_confirmed=isolated_confirmed,
        allow_link_local_multicast=allow_link_local_multicast,
    )
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind((iface, 0))
    node1_util.enable_qdisc_bypass(sock)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16 << 20)
    fd = sock.fileno()

    n_frames = len(frames_list)
    if pps == 0 or pps >= 2000:
        batch_sz = min(64, n_frames)
    elif pps >= 500:
        batch_sz = min(8, n_frames)
    else:
        batch_sz = 1
    bufs = [ctypes.create_string_buffer(f, len(f)) for f in frames_list]
    buf_views = [memoryview(b).cast("B") for b in bufs] if mutate_frag_id_stride else None
    frag_targets = _scan_frag_id_targets(frames_list) if mutate_frag_id_stride else ()
    iovs = (_Iovec * n_frames)()
    for i, f in enumerate(frames_list):
        iovs[i].iov_base = ctypes.cast(bufs[i], ctypes.c_void_p)
        iovs[i].iov_len = len(f)

    sent = 0
    tx_bytes = 0
    errors = 0
    total_to_send = n_frames * repeat
    if pps > 0 and duration_s and float(duration_s) > 0:
        total_to_send = min(total_to_send, max(1, int(round(pps * float(duration_s)))))
    interval_ns = (1_000_000_000.0 / pps) if pps > 0 else 0.0
    credit_ns = 15_000_000.0
    t0 = time.monotonic_ns()
    deadline_ns = (t0 + int(float(duration_s) * 1_000_000_000)) if duration_s and float(duration_s) > 0 else None
    next_due_ns = float(t0)
    cursor = 0
    cur_pass = 0
    msgs = (_Mmsghdr * batch_sz)()
    try:
        while cursor < total_to_send:
            now = time.monotonic_ns()
            if deadline_ns is not None and now >= deadline_ns:
                break
            if frag_targets:
                pass_idx = cursor // n_frames
                if pass_idx > cur_pass:
                    _mutate_frag_ids_inplace(buf_views, frag_targets, mutate_frag_id_stride * (pass_idx - cur_pass))
                    cur_pass = pass_idx
                cur_batch = min(batch_sz, total_to_send - cursor, n_frames - (cursor % n_frames))
            else:
                cur_batch = min(batch_sz, total_to_send - cursor)
            if interval_ns > 0.0:
                due_ns = int(next_due_ns)
                if deadline_ns is not None and due_ns >= deadline_ns:
                    break
                rem_ns = due_ns - now
                if rem_ns > 500_000:
                    time.sleep((rem_ns - 200_000) / 1e9)
                while time.monotonic_ns() < due_ns:
                    if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
                        break
                if deadline_ns is not None and time.monotonic_ns() >= deadline_ns:
                    break
            for k in range(cur_batch):
                fidx = (cursor + k) % n_frames
                msgs[k].msg_hdr.msg_name = None
                msgs[k].msg_hdr.msg_namelen = 0
                msgs[k].msg_hdr.msg_iov = ctypes.pointer(iovs[fidx])
                msgs[k].msg_hdr.msg_iovlen = 1
                msgs[k].msg_hdr.msg_control = None
                msgs[k].msg_hdr.msg_controllen = 0
                msgs[k].msg_hdr.msg_flags = 0
                msgs[k].msg_len = 0
            ctypes.set_errno(0)
            rc = _LIBC.sendmmsg(fd, msgs, cur_batch, 0)
            if rc > 0:
                for k in range(rc):
                    fidx = (cursor + k) % n_frames
                    sent += 1
                    tx_bytes += len(frames_list[fidx])
                cursor += rc
                if interval_ns > 0.0:
                    post = time.monotonic_ns()
                    next_due_ns = max(next_due_ns + rc * interval_ns, post - credit_ns)
            else:
                errors += 1
                err = ctypes.get_errno()
                if err in (errno.ENOBUFS, errno.EAGAIN, errno.EWOULDBLOCK):
                    time.sleep(0.0002)
                else:
                    cursor += cur_batch
        if interval_ns > 0.0 and sent > 0:
            end_target_ns = t0 + int(sent * interval_ns)
            if deadline_ns is not None:
                end_target_ns = min(end_target_ns, deadline_ns)
            rem_tail = end_target_ns - time.monotonic_ns()
            if rem_tail > 0:
                time.sleep(rem_tail / 1e9)
    finally:
        sock.close()
    elapsed_s = max(1e-6, (time.monotonic_ns() - t0) / 1e9)
    achieved_pps = round(sent / elapsed_s, 2)
    target_pps = float(pps or 0)
    drift_pct = round(100.0 * (achieved_pps - target_pps) / target_pps, 3) if target_pps > 0 else 0.0
    return {
        "tx_packets": sent,
        "tx_bytes": tx_bytes,
        "send_errors": errors,
        "elapsed_s": round(elapsed_s, 4),
        "target_pps": target_pps,
        "achieved_pps": achieved_pps,
        "offered_pps_drift_pct": drift_pct,
    }


def _read_iface_mac(iface):
    return Path("/sys/class/net", iface, "address").read_text(encoding="utf-8").strip()


def _write_out(path, payload):
    if path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

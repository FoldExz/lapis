"""Bounded benign application probes and dual-stack lab packet generators for the evaluation VIPs."""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import struct
import subprocess  # noqa: F401 - re-exported for test_campaign patch.object(traffic.subprocess, "run", ...)
from pathlib import Path

from .traffic_backends import (
    _extract_frame_dst_ips,
    _read_iface_mac,
    _run_lapis_txgen,
    _write_out,
    resolve_txgen_binary,
    run_trex_stl_stream,
    send_raw_frames,
)
from .traffic_constants import (
    BENIGN_SOURCE,
    BENIGN_V4_POOL,
    BENIGN_V6_POOL,
    BOTNET_V4_SAMPLE,
    BOTNET_V6_SAMPLE,
    CGNAT_BENIGN_V4_POOL,
    CGNAT_BOT_V4_POOL,
    DEFAULT_KNOWN_HOSTS,
    FRAME_SWEEP_V4_POOL,
    FRAME_SWEEP_V6_POOL,
    IMIX_WEIGHTS,
    IMIX_WEIGHTS_V6,
    IPERF_INTERVAL_S,
    PROBE_DEADLINE_S,
    REFLECTOR_V4_POOL,
    REFLECTOR_V6_POOL,
    SERVICES,
    VALID_ACL_ACTIONS,
    VIP,
    _COMMON_DIR,
    _Iovec,
    _LIBC,
    _Mmsghdr,
    _Msghdr,
    _NODE1_DIR,
    lab_env,
    lab_frames,
    node1_util,
)
from .traffic_packets import (
    _ipv4_header,
    _ipv6_header,
    _l4_checksum_v6,
    _pack_icmpv6,
    _pack_tcp_v6,
    _pack_udp_v6,
    _udp_checksum_v4,
    build_dns_amp_frame,
    build_fragment_frames,
    build_frame_sweep_packet,
    build_ipv6_torture_frames,
    build_ntp_amp_frame,
    build_vlan_udp_packet,
)
from .traffic_probes import (
    _dns_probe_inproc,
    _http_probe_inproc,
    _measure_probe,
    _scheduled_probe_rows,
    acl_service_cases,
    probe_acl_services,
    probe_commands,
    probe_once,
    run_probe_loop,
    udp_echo,
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=(
        "probe", "probe-loop", "frame-sweep", "single-vector", "frag-suite",
        "ipv6-suite", "acl-matrix", "acl-hit-probe", "acl-service-probe", "domain-shift",
    ), default="probe")
    parser.add_argument("--family", choices=tuple(VIP), default="ipv4")
    parser.add_argument("--families", default=None, help="comma-separated ipv4,ipv6")
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--ssh-user", default=os.environ.get("LAPIS_BENIGN_SSH_USER"), required=False)
    parser.add_argument("--ssh-key", type=Path, default=Path.home() / ".ssh/xdp_lab_ed25519")
    parser.add_argument("--known-hosts", type=Path, default=DEFAULT_KNOWN_HOSTS)
    parser.add_argument("--src-v4", default=os.environ.get("LAPIS_BENIGN_PRIMARY_V4", BENIGN_SOURCE["ipv4"]))
    parser.add_argument("--src-v6", default=os.environ.get("LAPIS_BENIGN_PRIMARY_V6", BENIGN_SOURCE["ipv6"]))
    parser.add_argument("--dst-v4", default=os.environ.get("LAPIS_VIP_V4", VIP["ipv4"]))
    parser.add_argument("--dst-v6", default=os.environ.get("LAPIS_VIP_V6", VIP["ipv6"]))
    parser.add_argument("--iperf-port", type=int, default=int(os.environ.get("LAPIS_IPERF3_PORT", "5201")))
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--https-port", type=int, default=8443)
    parser.add_argument("--echo-ports", default="9000,9001,9002")
    parser.add_argument("--iface", default=lab_env.get_env("LAPIS_NODE1_IFACE", ""))
    parser.add_argument("--dst-mac", default=os.environ.get("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"))
    parser.add_argument("--duration-s", type=float, default=10.0)
    parser.add_argument("--interval-s", type=float, default=1.0)
    parser.add_argument("--pps", type=int, default=1000)
    parser.add_argument("--frame-size", default="64")
    parser.add_argument("--vector", choices=("arp", "icmp", "syn", "udp", "dns_amp", "ntp_amp"), default="syn")
    parser.add_argument("--subcase", default="valid")
    parser.add_argument("--vlan", type=int, default=100, help="802.1Q VLAN ID for acl-hit-probe")
    parser.add_argument("--backend", choices=("auto", "python", "afxdp", "afpacket", "pktgen", "trex"), default="auto")
    parser.add_argument("--threads", type=int, default=0, help="TX worker threads for C lapis_txgen backend (0=auto)")
    parser.add_argument("--pci-bdf", default=os.environ.get("LAPIS_TREX_PCI_BDF", ""), help="PCIe BDF for --backend trex")
    parser.add_argument("--isolated-confirmed", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    src_ips = {"ipv4": args.src_v4, "ipv6": args.src_v6}
    dst_ips = {"ipv4": args.dst_v4, "ipv6": args.dst_v6}

    if args.mode == "acl-service-probe":
        ports = tuple(map(int, args.echo_ports.split(",")))
        cases = acl_service_cases(args.http_port, args.https_port, ports)
        print(json.dumps(probe_acl_services(cases, src_ips, dst_ips)))
        return 0

    if args.mode == "probe":
        if not args.ssh_user:
            parser.error("provide --ssh-user or LAPIS_BENIGN_SSH_USER")
        fams = tuple(dict.fromkeys(args.families.split(","))) if args.families else (args.family,)
        rows = []
        try:
            for fam in fams:
                rows.extend(probe_once(
                    fam, args.seed, args.ssh_user, args.ssh_key,
                    src_ip=src_ips[fam], known_hosts=args.known_hosts,
                    dst_ip=dst_ips[fam], iperf_port=args.iperf_port,
                ))
        except ValueError as exc:
            parser.error(str(exc))
        _write_out(args.out, rows)
        print(json.dumps(rows))
        return int(any(not row["completed"] for row in rows))

    if args.mode == "probe-loop":
        if not args.ssh_user:
            parser.error("provide --ssh-user or LAPIS_BENIGN_SSH_USER")
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        summary = run_probe_loop(
            fams, args.duration_s, args.seed, args.ssh_user, args.ssh_key,
            interval_s=args.interval_s, known_hosts=args.known_hosts, src_ips=src_ips,
            dst_ips=dst_ips, iperf_port=args.iperf_port,
        )
        _write_out(args.out, summary)
        print(json.dumps({
            k: summary[k]
            for k in ("families", "duration_s", "attempted", "completed", "bsr_pct", "per_service")
        }))
        return 0

    if not args.isolated_confirmed:
        raise SystemExit("Refusing raw L2 transmission without --isolated-confirmed")

    if args.backend == "trex":
        if args.mode != "frame-sweep":
            parser.error(f"--backend trex only supports --mode frame-sweep (got {args.mode!r})")
        if not args.pci_bdf:
            parser.error("--backend trex requires --pci-bdf (or LAPIS_TREX_PCI_BDF)")
        stats = run_trex_stl_stream(
            pci_bdf=args.pci_bdf,
            dst_ip=dst_ips[args.family],
            dst_mac=args.dst_mac,
            pps=args.pps,
            duration_s=args.duration_s,
            frame_size=args.frame_size,
            family=args.family,
            isolated_confirmed=args.isolated_confirmed,
        )
        result = {"mode": args.mode, "family": args.family, "frame_size": args.frame_size, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0

    # Fail-closed Anti-OOB-Brick gate BEFORE any C (lapis_txgen) or Python AF_PACKET transmission
    check_fams = tuple(args.families.split(",")) if args.families else (args.family,)
    check_dsts = [dst_ips[f] for f in check_fams if f in dst_ips]
    if args.mode == "ipv6-suite":
        check_dsts = [dst_ips["ipv6"]]
    elif args.mode == "single-vector" and args.vector in ("ntp_amp", "dns_amp", "arp"):
        check_dsts = [dst_ips["ipv4"]]
    node1_util.assert_lab_tx_safe(
        args.iface,
        check_dsts,
        isolated_confirmed=args.isolated_confirmed,
        allow_link_local_multicast=(args.mode == "ipv6-suite" and args.subcase == "torture"),
    )

    use_txgen = (
        args.backend in ("afxdp", "afpacket", "pktgen")
        or (args.backend == "auto" and (args.pps == 0 or args.pps >= 10_000) and resolve_txgen_binary() is not None)
    )
    if use_txgen and args.mode == "frame-sweep":
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is None:
            raise RuntimeError(f"backend={args.backend!r} requested but lapis_txgen binary not found")
        stats = _run_lapis_txgen(
            txgen_bin,
            iface=args.iface,
            dst_mac=args.dst_mac,
            dst_ip=dst_ips[args.family],
            profile="imix" if str(args.frame_size).upper() == "IMIX" else "udp",
            pps=args.pps,
            duration_s=args.duration_s,
            backend=args.backend,
            seed=args.seed,
            family=args.family,
            frame_size=args.frame_size,
            ip_mode="disjoint",
            dport=9999,
            threads=args.threads,
        )
        result = {"mode": "frame-sweep", "family": args.family, "frame_size": args.frame_size,
                  "target_pps": args.pps, "duration_s": args.duration_s, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0
    if use_txgen and args.mode == "single-vector" and args.vector in ("syn", "udp", "icmp"):
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is None:
            raise RuntimeError(f"backend={args.backend!r} requested but lapis_txgen binary not found")
        fsize = "1400" if (args.vector == "icmp" and args.subcase == "1400B") else ("84" if args.family == "ipv6" else "64")
        prof = "icmpv6" if (args.vector == "icmp" and args.family == "ipv6") else args.vector
        stats = _run_lapis_txgen(
            txgen_bin,
            iface=args.iface,
            dst_mac=args.dst_mac,
            dst_ip=dst_ips[args.family],
            profile=prof,
            pps=args.pps,
            duration_s=args.duration_s,
            backend=args.backend,
            seed=args.seed,
            family=args.family,
            frame_size=fsize,
            ip_mode="disjoint",
            threads=args.threads,
        )
        result = {"mode": "single-vector", "vector": args.vector, "subcase": args.subcase, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0
    if use_txgen and args.mode == "ipv6-suite" and args.subcase == "volumetric":
        txgen_bin = resolve_txgen_binary()
        if txgen_bin is None:
            raise RuntimeError(f"backend={args.backend!r} requested but lapis_txgen binary not found")
        stats = _run_lapis_txgen(
            txgen_bin,
            iface=args.iface,
            dst_mac=args.dst_mac,
            dst_ip=dst_ips["ipv6"],
            profile="udp",
            pps=args.pps,
            duration_s=args.duration_s,
            backend=args.backend,
            seed=args.seed,
            family="ipv6",
            frame_size="128",
            ip_mode="disjoint",
            dport=9999,
            threads=args.threads,
        )
        result = {"mode": "ipv6-suite", "subcase": args.subcase, **stats}
        _write_out(args.out, result)
        print(json.dumps(result))
        return 0

    src_mac = _read_iface_mac(args.iface)
    allow_mcast = False

    def _python_repeat(pool_len: int) -> int:
        if args.pps <= 0:
            # Wire-max (pps=0): loop until send_raw_frames hits duration_s deadline.
            return 1_000_000
        return max(1, int((args.pps * args.duration_s + max(1, pool_len) - 1) // max(1, pool_len)))

    if args.mode == "frame-sweep":
        sweep_pool = FRAME_SWEEP_V6_POOL if args.family == "ipv6" else FRAME_SWEEP_V4_POOL
        pool_len = len(sweep_pool) if args.pps <= 0 else min(max(1, int(args.pps * args.duration_s)), len(sweep_pool))
        pool = [
            build_frame_sweep_packet(
                args.family, args.frame_size, src_mac, args.dst_mac, i,
                src_ip=sweep_pool[i % len(sweep_pool)],
                dst_ip=dst_ips[args.family], seed=args.seed, dport=9999,
            )
            for i in range(pool_len)
        ]
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "frame-sweep", "family": args.family, "frame_size": args.frame_size,
                  "target_pps": args.pps, "duration_s": args.duration_s, **stats}
    elif args.mode == "single-vector":
        tpl = lab_frames.make_template(lab_frames.mac_bytes(src_mac), lab_frames.mac_bytes(args.dst_mac))
        if args.vector == "ntp_amp":
            pool = [build_ntp_amp_frame(src_mac, args.dst_mac, i, dst_ip=dst_ips["ipv4"], spoofed=True) for i in range(64)]
        elif args.vector == "dns_amp":
            pool = [build_dns_amp_frame(src_mac, args.dst_mac, i, dst_ip=dst_ips["ipv4"], spoofed=True) for i in range(64)]
        elif args.vector == "arp":
            bcast_b = b"\xff" * 6
            gw_ip = lab_env.get_env("LAPIS_GATEWAY_IP", "192.168.10.2")
            tpa_b = socket.inet_aton(gw_ip)
            pool = []
            for i in range(64):
                # Distinct locally-administered L2 MAC per source + outside-transit SPA targeting gateway
                spoof_mac = bytes((0x02, 0x24, 0x11, 0xAA, (i >> 8) & 0xFF, (i + 1) & 0xFF))
                spa_b = socket.inet_aton(f"192.168.10.{110 + i}")
                arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, spoof_mac, spa_b, b"\x00" * 6, tpa_b)
                eth = bcast_b + spoof_mac + struct.pack("!H", 0x0806)
                pool.append((eth + arp).ljust(60, b"\x00"))
        elif args.family == "ipv6":
            eth = lab_frames.mac_bytes(args.dst_mac) + lab_frames.mac_bytes(src_mac) + struct.pack("!H", 0x86DD)
            pool = []
            for i in range(64):
                src6 = BOTNET_V6_SAMPLE[i % len(BOTNET_V6_SAMPLE)]
                dst6 = dst_ips["ipv6"]
                if args.vector == "syn":
                    sport = 1024 + ((i * 257 + args.seed) % 60000)
                    tcp = struct.pack("!HHIIBBHHH", sport, 8080, (i + 1) * 1000, 0, 5 << 4, 0x02, 8192, 0, 0)
                    cs = _l4_checksum_v6(src6, dst6, 6, tcp)
                    tcp = tcp[:16] + struct.pack("!H", cs) + tcp[18:]
                    pool.append(eth + _ipv6_header(6, len(tcp), src6, dst6) + tcp)
                elif args.vector == "icmp":
                    pay_len = 1340 if args.subcase == "1400B" else 24
                    body = b"6" * pay_len
                    ic = struct.pack("!BBHHH", 128, 0, 0, 0x4C56, i & 0xFFFF) + body
                    cs = _l4_checksum_v6(src6, dst6, 58, ic)
                    ic = ic[:2] + struct.pack("!H", cs) + ic[4:]
                    pool.append(eth + _ipv6_header(58, len(ic), src6, dst6) + ic)
                else:
                    pool.append(build_frame_sweep_packet(
                        "ipv6", 128, src_mac, args.dst_mac, i,
                        src_ip=src6, dst_ip=dst6, seed=args.seed, dport=9000 + (i % 3),
                    ))
        else:
            size = 1400 if (args.vector == "icmp" and args.subcase == "1400B") else (60 if args.vector == "syn" else 64)
            pool = []
            for i in range(64):
                src = BOTNET_V4_SAMPLE[i % len(BOTNET_V4_SAMPLE)]
                raw = bytearray(tpl({"profile": args.vector, "size": size, "src_ip": src, "dst_ip": dst_ips["ipv4"]}, i % 8))
                pool.append(bytes(raw))
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "single-vector", "vector": args.vector, "subcase": args.subcase, **stats}
    elif args.mode == "frag-suite":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = []
        if args.subcase == "gro_acl":
            for i in range(16):
                for fam in fams:
                    pool.append(build_frame_sweep_packet(
                        fam, 1518, src_mac, args.dst_mac, i, dst_ip=dst_ips[fam], seed=args.seed,
                    ))
        else:
            # AUD-S42-FRAGID: Use 1024 seeds (7168 frames > 4800) for S4.2 torture so every
            # torture iteration uses fresh (src,dst,ident/fh_id) without defrag replay collisions.
            n_seeds = 32 if args.subcase == "flood" else (1024 if args.subcase == "torture" else 64)
            step_seed = 8 if args.subcase == "flood" else 1
            if args.subcase == "valid":
                # AUD-S41-DUALSTACK: Interleave IPv4/IPv6 2-fragment datagram pairs so dual-stack
                # S4.1 covers both families 50/50 within any duration while keeping frag0+frag1 adjacent.
                per_fam = []
                for fam in fams:
                    fam_frames = []
                    for k in range(n_seeds):
                        fam_frames.extend(build_fragment_frames(
                            args.subcase, fam, src_mac, args.dst_mac, seed=args.seed + k * step_seed, dst_ip=dst_ips[fam],
                        ))
                    per_fam.append(fam_frames)
                pair_count = min(len(ff) // 2 for ff in per_fam) if per_fam else 0
                for pidx in range(pair_count):
                    for ff in per_fam:
                        pool.append(ff[2 * pidx])
                        pool.append(ff[2 * pidx + 1])
            else:
                # S4.2 torture / S4.3 flood: interleave per-seed family batches evenly.
                for k in range(n_seeds):
                    for fam in fams:
                        pool.extend(build_fragment_frames(
                            args.subcase, fam, src_mac, args.dst_mac, seed=args.seed + k * step_seed, dst_ip=dst_ips[fam],
                        ))
        repeat = _python_repeat(len(pool))
        # AUD-S43-FRAGID-MUTATE: Mutate IPv4/IPv6 fragment IDs in-place across replay passes so
        # long S4.3 flood and S4.2 torture runs never trigger synthetic defrag ID-reuse overlaps.
        frag_stride = 4 if args.subcase == "flood" else (257 if args.subcase == "torture" else 0)
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s,
                                mutate_frag_id_stride=frag_stride)
        result = {"mode": "frag-suite", "subcase": args.subcase, "families": list(fams), **stats}
    elif args.mode == "ipv6-suite":
        if args.subcase == "torture":
            # AUD-S52-MULTI-SRC: Spread IPv6 torture frames across 32 botnet sources (7.81 pps/src
            # per UDP vector << 100 pps/src flood threshold) so S5.2 isolates protocol/exthdr
            # validation without triggering incidental single-source UDP flood rate limits.
            pool = []
            for k in range(32):
                pool.extend(build_ipv6_torture_frames(
                    src_mac, args.dst_mac, seed=args.seed + k, dst_ip=dst_ips["ipv6"],
                ))
            allow_mcast = True
        else:
            pool = [
                build_frame_sweep_packet(
                    "ipv6", 128, src_mac, args.dst_mac, i,
                    src_ip=BOTNET_V6_SAMPLE[i % len(BOTNET_V6_SAMPLE)],
                    dst_ip=dst_ips["ipv6"], seed=args.seed, dport=9999,
                )
                for i in range(len(BOTNET_V6_SAMPLE))
            ]
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                allow_link_local_multicast=allow_mcast,
                                duration_s=args.duration_s)
        result = {"mode": "ipv6-suite", "subcase": args.subcase, **stats}
    elif args.mode == "acl-hit-probe":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = [
            build_vlan_udp_packet(
                fam, src_mac, args.dst_mac, args.vlan, idx,
                src_ip=src_ips[fam], dst_ip=dst_ips[fam], dport=9001,
            )
            for fam in fams for idx in range(32)
        ]
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "acl-hit-probe", "vlan": args.vlan, "families": list(fams), **stats}
    elif args.mode == "acl-matrix":
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        pool = [
            build_frame_sweep_packet(
                fam, 128, src_mac, args.dst_mac, idx, dst_ip=dst_ips[fam], seed=args.seed,
            )
            for fam in fams for idx in range(len(VALID_ACL_ACTIONS) * 4)
        ]
        stats = send_raw_frames(args.iface, pool, repeat=_python_repeat(len(pool)), pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        result = {"mode": "acl-matrix", "actions": list(VALID_ACL_ACTIONS), "families": list(fams), **stats}
    else:
        # domain-shift / boiling_frog paced ramp (offset domain_b pool away from primary probe IP .10)
        fams = tuple(args.families.split(",")) if args.families else (args.family,)
        is_bf = args.subcase == "boiling_frog"
        if is_bf:
            pool = [
                build_frame_sweep_packet(
                    fam, 512, src_mac, args.dst_mac, i,
                    src_ip=(BOTNET_V6_SAMPLE if fam == "ipv6" else BOTNET_V4_SAMPLE)[i % 32],
                    dst_ip=dst_ips[fam], seed=args.seed, dport=9999,
                )
                for fam in fams for i in range(32)
            ]
        else:
            # Benign Domain B shift: shifted-larger payload distribution (256..1400B) with natural
            # per-source size, port, and order diversity (avoids robotic 1-frame replay per IP).
            rng_db = random.Random(int(args.seed) ^ 0xD0B1B)
            db_sizes = (256, 384, 512, 768, 1024, 1280, 1400)
            pool = []
            for fam in fams:
                for slot in range(8):
                    for i in range(32):
                        seq_id = slot * 32 + i
                        src_ip = (
                            f"2001:2:0:10::{0x2a + i:x}" if fam == "ipv6" else f"198.18.10.{42 + i}"
                        )
                        pool.append(build_frame_sweep_packet(
                            fam, rng_db.choice(db_sizes), src_mac, args.dst_mac, seq_id,
                            src_ip=src_ip, dst_ip=dst_ips[fam], seed=args.seed,
                            dport=9000 + ((i + slot) % 3),
                        ))
            rng_db.shuffle(pool)
        repeat = _python_repeat(len(pool))
        stats = send_raw_frames(args.iface, pool, repeat=repeat, pps=args.pps,
                                isolated_confirmed=args.isolated_confirmed,
                                duration_s=args.duration_s)
        attacker_ips = (
            sorted({
                (BOTNET_V6_SAMPLE if fam == "ipv6" else BOTNET_V4_SAMPLE)[i % 32]
                for fam in fams for i in range(32)
            })
            if is_bf else []
        )
        result = {
            "mode": "domain-shift", "subcase": args.subcase, "families": list(fams),
            "attacker_ips": attacker_ips, **stats,
        }

    _write_out(args.out, result)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

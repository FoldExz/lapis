#!/usr/bin/env python3
import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
import env as _env  # noqa: F401
"""Self-contained five-class schedule and frame builder for LAPIS ABI 8.

Pure module with zero dependencies on Cisco TRex or legacy Engine A (/home/fxz/...).
Legacy Engine A / TRex runners are archived under `generator/legacy_engine_a/`.

Standards & Architecture Grounding:
- RFC 826 / RFC 5227 & Cisco DAI: Per-source deterministic MAC derivation for ARP churn and L2/SHA mismatch (arpspoof).
- RFC 9293 supplies TCP protocol/state semantics for the bare-ACK stimulus (`tcpack`).
- RFC 791 & RFC 8900 (BCP 230): IPv4 fragmentation fields (`udpfrag`, non-first fragment offset = 37*8 = 296B).
- RFC 2784: `ipproto` (IPv4 protocol 47/GRE) tests ABI 7/8 `F_DROP_UNSUP` / `W_DROP_PROTO`.
- RFC 5452: DNS query-response resilience across 1 or 4 isolated reflector namespaces.
"""
import random
import socket
import struct
import sys

ARMS = ("udp", "ramp", "pulse", "hop", "udpslow")
PAIRED_ARMS = {"single": "ramp", "matched": "ramp"}
ARP_ARMS = ("arp", "arpsteady", "arppulse", "arpreply")
ICMP_ARMS = ("icmp", "icmpsteady", "icmpunreach")
SYN_ARMS = ("syn", "synpulse", "synsweep", "synfin", "synopts")
DNS_ARMS = ("dns", "dnsa", "dnshigh", "dnspulse", "dnsramp")
CONTROLS = ("control", "flash")
MORE_ARMS = {"morearp": "arp", "moreicmp": "icmp", "moresyn": "syn", "moredns": "dns"}

# 30 baseline arms
CAMPAIGN_ARMS = (*CONTROLS, *ARMS, *PAIRED_ARMS, *ARP_ARMS, *ICMP_ARMS, *SYN_ARMS,
                 *DNS_ARMS, *MORE_ARMS)

# 6 extended LAPIS ABI 7/8 arms
EXTENDED_ARP_ARMS = ("arpspoof",)
EXTENDED_SYN_ARMS = ("tcpack", "synjitter")
EXTENDED_UDP_ARMS = ("udpfrag", "udpjitter")
EXTENDED_PROTO_ARMS = ("ipproto",)
EXTENDED_LAPIS_ARMS = (*EXTENDED_ARP_ARMS, *EXTENDED_SYN_ARMS, *EXTENDED_UDP_ARMS, *EXTENDED_PROTO_ARMS)

# 5 supplemental non-spoofed / realistic-benign arms (opt-in; preserves the 36 baseline arms identically)
SUPPLEMENTAL_PAIRED_ARMS = {"single_arp": "arp", "single_icmp": "icmp"}
SUPPLEMENTAL_SYN_ARMS = ("single_syn",)
SUPPLEMENTAL_CONTROLS = ("benign_crowd", "benign_imperfect")
SUPPLEMENTAL_ARMS = (*SUPPLEMENTAL_CONTROLS, *SUPPLEMENTAL_PAIRED_ARMS, *SUPPLEMENTAL_SYN_ARMS)
CROWD_BENIGN_SOURCES = tuple(f"192.168.10.{i}" for i in range(60, 74))

# 6 opt-in Challenge Set arms (multi-rate low-pps ramps & busy benign; added strictly after model freeze)
CHALLENGE_CONTROLS = ("chal_benign_busy",)
CHALLENGE_RAMP_SPECS = {
    "chal_arp_ramp": ("arp", (16, 20, 28, 48)),
    "chal_icmp_ramp": ("icmp", (20, 36, 60, 120)),
    "chal_udp_ramp": ("udp", (40, 80, 120, 200)),
}
CHALLENGE_SYN_RAMP = {"chal_syn_ramp": (40, 80, 140, 240)}
CHALLENGE_DNS_ARMS = ("chal_dns_ramp",)
CHALLENGE_ARMS = (*CHALLENGE_CONTROLS, *CHALLENGE_RAMP_SPECS, *CHALLENGE_SYN_RAMP, *CHALLENGE_DNS_ARMS)

ALL_KNOWN_ARMS = (*CAMPAIGN_ARMS, *EXTENDED_LAPIS_ARMS, *SUPPLEMENTAL_ARMS, *CHALLENGE_ARMS, "example")

LABELS = {"arp": 1, "icmp": 2, "syn": 3, "udp": 4, "dns-amp": 5}
EXTRA_PORTS = (9001, 9002)
EXAMPLE = (90, 1000, 6000, 0, 300, 5000, 750, 40)
PHASE = 30
DNS_PULSE_OFFSETS = (2, 12, 22)
DNS_PULSE_SECONDS = 4
SYN_SWEEP_PORTS = (8080, 8443, *range(9010, 9024))


def mac_for_ip(ip_str, spoof_sha=False):
    """Derive a deterministic locally-administered unicast MAC (02:24:11:0a:xx:yy) from an IPv4 address.
    Ensures ARP source churn tests exercise HLL unique-MAC estimation and Space-Saving heavy-hitter tracking
    (bpf/pktpath.h: mac64(x->p.smac)). When spoof_sha=True, returns a distinct SHA MAC to trigger W_DROP_SPOOF (Cisco DAI).
    """
    b = socket.inet_aton(ip_str)
    smac = bytes([0x02, 0x24, 0x11, b[1], b[2], b[3]])
    if not spoof_sha:
        return smac, smac
    sha = bytes([0x02, 0x24, 0xee, b[1], b[2], (b[3] ^ 0x55) & 0xff])
    return smac, sha


def schedule(arm, seed, pps=16000):
    arm = MORE_ARMS.get(arm, arm)
    if arm in (*CONTROLS, *SUPPLEMENTAL_CONTROLS, *CHALLENGE_CONTROLS,
               *SYN_ARMS, *EXTENDED_SYN_ARMS, *SUPPLEMENTAL_SYN_ARMS, *CHALLENGE_SYN_RAMP,
               *DNS_ARMS, *CHALLENGE_DNS_ARMS):
        return []
    if arm not in ALL_KNOWN_ARMS:
        raise ValueError("Unknown lab workload")
    profile_arm = arm
    arm = PAIRED_ARMS.get(arm, SUPPLEMENTAL_PAIRED_ARMS.get(arm, arm))
    rng = random.Random(seed)
    if arm == "example":
        rates = (0,) * 2 + EXAMPLE + (0,) * 20
    elif arm == "udp":
        # Repeat the 8s multi-rate burst trace across all 24 active seconds (2..25)
        # with 2s pre-stimulus baseline and 4s cooldown (RFC 2544 phase symmetry).
        rates = (0,) * 2 + EXAMPLE * 3 + (0,) * 4
    elif arm in ("ramp", "arp", "icmp"):
        rates = (0,) * 2 + tuple(rate for rate in (300, 1000, 2000, 3500, 5000, 6000)
                                  for _ in range(4)) + (0,) * 4
        if arm in ("arp", "icmp"):
            rates = tuple(rate // (10 if arm == "arp" else 3) for rate in rates)
    elif arm in ("udpslow", "arpsteady", "icmpsteady", "icmpunreach", "arppulse", "arpreply",
                 "arpspoof", "udpfrag", "ipproto"):
        rate = {"udpslow": 60, "arpsteady": 120, "icmpsteady": 400,
                "icmpunreach": 600, "arppulse": 600, "arpreply": 120,
                "arpspoof": 200, "udpfrag": 1600, "ipproto": 800}[arm]
        rates = tuple(rate if 2 <= i < 26 and (arm != "arppulse" or i % 2 == 0)
                      else 0 for i in range(PHASE))
    elif arm in CHALLENGE_RAMP_SPECS:
        _, step_rates = CHALLENGE_RAMP_SPECS[arm]
        rates = (0,) * 2 + tuple(r for r in step_rates for _ in range(6)) + (0,) * 4
    else:
        rates = tuple(rng.choice((0, 0, 300, 750, 1800, 3000, 6000))
                      if 2 <= i < 26 else 0 for i in range(PHASE))
    if isinstance(pps, int) and pps > 0 and pps != 16000 and arm not in CHALLENGE_RAMP_SPECS:
        rates = tuple(max(4, (r * pps) // 16000) if r > 0 else 0 for r in rates)
    sources = rng.sample(range(120, 240), 120)
    result = []
    for second, count in enumerate(rates):
        if count == 0:
            continue
        if arm == "udpjitter":
            span = rng.choice((200_000, 350_000, 500_000, 750_000, 1_000_000))
        else:
            span = 250_000 if arm in ("pulse", "icmp", "arppulse") else 1_000_000
        offset = second * 1_000_000
        if span < 1_000_000:
            offset += rng.randint(0, 1_000_000 - span)
        for lane in range(4):
            packets = count // 4 + (lane < count % 4)
            port = rng.choice((9000, 9001, 9002, 9010, 9011)) if arm in ("hop", "udpjitter") else 9000
            if arm in (*ARP_ARMS, *EXTENDED_ARP_ARMS) or CHALLENGE_RAMP_SPECS.get(arm, ("",))[0] == "arp":
                size = 60
            elif arm in ("icmpunreach", "ipproto"):
                size = 128
            elif arm == "udpfrag":
                size = 512
            else:
                size = rng.choice((64, 128, 256, 512, 768, 1200, 1400))
            if profile_arm in ("single", "single_arp", "single_icmp"):
                src_idx = sources[0]
            elif arm in CHALLENGE_RAMP_SPECS:
                src_idx = sources[lane % 2]
            else:
                src_idx = sources[4 * second + lane]
            ip = f"192.168.10.{src_idx}"
            item_dict = dict(second=second, offset_us=offset, span_us=span,
                             ip=ip, port=port, size=size, packets=packets,
                             unreachable=arm == "icmpunreach", arp_reply=arm == "arpreply")
            if arm == "arpspoof":
                item_dict["arp_spoof"] = True
            elif arm in ("arpsteady", "arpreply"):
                mac_mod = (1, 2, 4)[second % 3]
                if mac_mod < 4:
                    item_dict["arp_mac_ip"] = f"192.168.10.{sources[4 * second + (lane % mac_mod)]}"
            elif arm == "udpfrag":
                item_dict["frag"] = True
            elif arm == "ipproto":
                item_dict["ip_proto"] = 47  # GRE (RFC 2784), tests ABI 7/8 F_DROP_UNSUP / W_DROP_PROTO
            result.append(item_dict)
    return result


def frame_for(item, job, index, template, checksum):
    frame = bytearray(template(dict(job, size=item["size"]), index))
    profile = job["profile"]
    if profile == "arp":
        if (len(frame) != item["size"] or frame[12:14] != b"\x08\x06"
                or frame[38:42] != socket.inet_aton("192.168.10.2")):
            raise ValueError("Unexpected lab ARP template")
        smac, sha = mac_for_ip(item.get("arp_mac_ip") or item["ip"], spoof_sha=bool(item.get("arp_spoof")))
        frame[6:12] = smac
        frame[22:28] = sha
        frame[28:32] = socket.inet_aton(item["ip"])
        if item["arp_reply"]:
            struct.pack_into("!H", frame, 20, 2)
            frame[32:38] = frame[:6]
        return bytes(frame)
    if (len(frame) != item["size"] or frame[12:15] != b"\x08\x00\x45"
            or frame[23] != (1 if profile == "icmp" else 17)
            or frame[30:34] != socket.inet_aton("192.168.20.3")):
        raise ValueError("Unexpected lab IPv4 template")
    frame[26:30] = socket.inet_aton(item["ip"])
    if item.get("ip_proto"):
        frame[23] = item["ip_proto"] & 0xff
        struct.pack_into("!H", frame, 24, 0)
        struct.pack_into("!H", frame, 24, checksum(bytes(frame[14:34])))
        return bytes(frame)
    if item.get("frag"):
        # Non-first IPv4 fragment (offset = 37 * 8 = 296 bytes, MF=0): RFC 8900 / W_DROP_FRAG in ATTACK mode
        struct.pack_into("!H", frame, 20, 37)
        struct.pack_into("!H", frame, 24, 0)
        struct.pack_into("!H", frame, 24, checksum(bytes(frame[14:34])))
        return bytes(frame)
    struct.pack_into("!H", frame, 24, 0)
    struct.pack_into("!H", frame, 24, checksum(bytes(frame[14:34])))
    if profile == "icmp":
        if item["unreachable"]:
            quoted = bytearray(template(dict(job, profile="udp", size=60), index)[14:42])
            quoted[12:16], quoted[16:20] = frame[30:34], frame[26:30]
            struct.pack_into("!H", quoted, 2, len(quoted))
            struct.pack_into("!HH", quoted, 24, 8, 0)
            pseudo = bytes(quoted[12:20]) + struct.pack("!BBH", 0, 17, 8)
            struct.pack_into("!H", quoted, 26, checksum(pseudo + bytes(quoted[20:])) or 65535)
            struct.pack_into("!H", quoted, 10, 0)
            struct.pack_into("!H", quoted, 10, checksum(bytes(quoted[:20])))
            frame[34:] = (b"\x03\x03" + bytes(6) + quoted).ljust(len(frame) - 34, b"\0")
            struct.pack_into("!H", frame, 36, checksum(bytes(frame[34:])))
        return bytes(frame)
    struct.pack_into("!H", frame, 36, item["port"])
    struct.pack_into("!H", frame, 40, 0)
    udp = bytes(frame[34:])
    pseudo = bytes(frame[26:34]) + struct.pack("!BBH", 0, 17, len(udp))
    struct.pack_into("!H", frame, 40, checksum(pseudo + udp) or 65535)
    return bytes(frame)


def syn_schedule(arm, job):
    """Finite source/port schedule with half-second bursts for synpulse, ACK flood for tcpack, and jitter for synjitter.

    Follows RFC 2544 / RFC 3511 phase symmetry when phase_seconds >= 10:
    2s pre-stimulus calm (0..1), 24s active stimulus (2..25), 4s recovery cooldown (26..29).
    """
    items = []
    phase = job["phase_seconds"]
    lanes = job["sources"]
    rng = random.Random(job.get("seed", 1001))
    active_seconds = range(2, phase - 4) if phase >= 10 else range(phase)
    for second in active_seconds:
        sec_pps = CHALLENGE_SYN_RAMP[arm][(second - 2) // 6] if arm in CHALLENGE_SYN_RAMP else job["pps"]
        packets = sec_pps // lanes
        for lane in range(lanes):
            port = SYN_SWEEP_PORTS[(second + lane) % len(SYN_SWEEP_PORTS)] if arm in ("synsweep", "synjitter") else 8080
            if arm == "synjitter":
                span = rng.choice((250_000, 500_000, 750_000, 1_000_000))
                offset = second * 1_000_000 + (rng.randint(0, 1_000_000 - span) if span < 1_000_000 else 0)
                size = rng.choice((60, 62, 66, 96, 128, 256))
            elif arm == "tcpack":
                span = 1_000_000
                offset = second * 1_000_000
                size = rng.choice((60, 66, 96, 128, 256, 512))
            else:
                span = 500_000 if arm == "synpulse" else 1_000_000
                offset = second * 1_000_000
                size = 62 if arm == "synopts" else 60
            flags = 0x10 if arm == "tcpack" else (3 if arm == "synfin" else 2)
            sport = 1024 + job["seed"] % 2048 + second * packets
            if sport + packets > 65535:
                span_ports = max(1, 65535 - packets - 1024)
                sport = 1024 + (job["seed"] % 2048 + second * packets) % span_ports
            items.append(dict(second=second, offset_us=offset,
                              span_us=span,
                              ip=f"192.168.10.{10 + (0 if arm == 'single_syn' else lane)}", lane=lane, port=port,
                              sport=sport,
                              size=size, packets=packets,
                              flags=flags))
    return items


def syn_frame(item, job, template, checksum):
    raw = bytearray(template(job, item["lane"]))
    struct.pack_into("!HH", raw, 34, item["sport"], item["port"])
    raw[47] = item["flags"]
    size = int(item.get("size", len(raw)))
    if size == 62:
        raw[54:] = b"\x02\x04\x05\xb4\x01\x01\x04\x02"
        raw[46] = 7 << 4
        struct.pack_into("!H", raw, 16, len(raw) - 14)
        struct.pack_into("!H", raw, 24, 0)
        struct.pack_into("!H", raw, 24, checksum(bytes(raw[14:34])))
    elif size > len(raw):
        raw[54:] = b"B" * (size - 54)
        struct.pack_into("!H", raw, 16, len(raw) - 14)
        struct.pack_into("!H", raw, 24, 0)
        struct.pack_into("!H", raw, 24, checksum(bytes(raw[14:34])))
    ip_end = 14 + struct.unpack_from("!H", raw, 16)[0]
    pseudo = bytes(raw[26:34]) + struct.pack("!BBH", 0, 6, ip_end - 34)
    struct.pack_into("!I", raw, 38, 0)
    struct.pack_into("!H", raw, 50, 0)
    high = (checksum(pseudo + raw[34:ip_end]) - 65000) % 65535
    struct.pack_into("!I", raw, 38, high << 16)
    if checksum(pseudo + raw[34:ip_end]) != 65000:
        raise ValueError("SYN seed checksum construction failed")
    struct.pack_into("!H", raw, 50, 65000)
    return bytes(raw)


def reflector_indices(arm):
    return (1,) if arm in ("dns", "dnsa", *CHALLENGE_DNS_ARMS) else (0, 1, 2, 3)


def workload_schedule(job):
    arm = job.get("arm") or job["id"].rsplit("-", 1)[1]
    arm = MORE_ARMS.get(arm, arm)
    return (syn_schedule(arm, job) if arm in (*SYN_ARMS, *EXTENDED_SYN_ARMS, *SUPPLEMENTAL_SYN_ARMS, *CHALLENGE_SYN_RAMP)
            else schedule(arm, job["seed"], job.get("pps", 16000)))


if __name__ == "__main__":
    if sys.argv[1:2] == ["preview"]:
        for arm in (*ARMS, *EXTENDED_LAPIS_ARMS):
            items = (syn_schedule(arm, {"phase_seconds": 30, "sources": 8, "pps": 3200, "seed": 1001})
                     if arm in (*SYN_ARMS, *EXTENDED_SYN_ARMS) else schedule(arm, 1001))
            print(arm, "packets/second:", [
                sum(item["packets"] for item in items if item["second"] == s)
                for s in range(PHASE)
            ])
    else:
        print("Usage: python3 multi_lab.py preview  (for live orchestration, use lapis_controller.py)")

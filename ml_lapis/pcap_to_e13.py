#!/usr/bin/env python3
"""
LAPIS ABI 8 — Pipeline 1: Raw PCAP & Campaign Telemetry -> E13 Dataset Extractor
=================================================================================
Constructs the 13-feature per-class evidence dataset (E13: enc[0..12], u16 in 0..32767)
for the 5 mutually exclusive protocol classes of LAPIS ABI 8:
  C_ARP = 0, C_ICMP = 1, C_TCP = 2, C_UDP = 3, C_DNS = 4

Standards & Literature Grounding:
  - RFC 826 / Dynamic ARP Inspection (DAI): ARP request/reply & MAC identity tracking
  - RFC 792 / RFC 1122: ICMP Echo Request/Reply state pairing & error message validation
  - RFC 9293 §3.5 / RFC 4987: TCP passive 3-way handshake & SYN flood mitigation
  - RFC 4787: UDP 5-tuple outbound-initiated association tracking & reflection port filtering
  - RFC 1035 / RFC 5452: DNS transaction ID + canonical question matching (anti-amplification)
  - Flajolet et al. (AOFA 2007): HyperLogLog cardinality estimation (m=1024, p=10) + linear counting
  - Metwally, Agrawal, El Abbadi (ICDT 2005): Space-Saving heavy-hitter summary (32 sets x 4 ways)
  - Sommer & Paxson (IEEE S&P 2010) / Arp et al. (USENIX Security 2022):
      Pre-action feature invariance (G2: F_DROP excluded; C_TCP F_VS excluded) and
      generator-artifact ablation (--ablate-generator-features zeros F_SZMODE and F_BURST).

Supports two modes:
  1. `--runs-dir <dir1> [<dir2> ...]`:
     Extracts in-kernel EV_WINDOW E13 records from campaign runs, cross-validating window labels
     against actual stimulus arrivals in `lapis/ingress.pcap` (solving clock offset & pulsed-arm
     inter-burst intervals). Also generates `manifest_observe.json` for `lapis_campaign.py`.
  2. `--from-pcap <ingress.pcap> [--egress-pcap <egress.pcap>]`:
     Pure offline bit-accurate reconstruction of LAPIS ABI 8 S0-S3 state & bpf_timer E13 features
     directly from raw `.pcap` captures without requiring a live kernel run.
"""

from __future__ import annotations
import argparse
import csv
import ipaddress
import json
import math
import pathlib
import struct
import sys
from typing import Dict, Iterator, List, Optional, Tuple

# ---------------------------------------------------------------------------
# LAPIS ABI 8 Constants & Integer Primitives (Bit-Exact with include/lapis_prim.h)
# ---------------------------------------------------------------------------
LAPIS_ABI = 8
L_NS = 1_000_000_000
C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N = 0, 1, 2, 3, 4, 5
CLS_NAMES = ["ARP", "ICMP", "TCP", "UDP", "DNS"]

F_PPS, F_PPSU, F_UNVR, F_VS, F_NEWSRC, F_UNIQ, F_TOP1, F_TOP8, F_AVG, F_SZMODE, F_BURST, F_BASE, F_POOL, F_DROP = range(14)
FEAT_NAMES = [
    "pps", "pps_unver", "unver_ratio_pm", "verif_success_pm", "new_src_rate",
    "uniq_src", "top1_share_pm", "top8_share_pm", "avg_pkt_size", "size_mode_pm",
    "burst_cov_pm", "baseline_ratio_pm", "pool_util_pm"
]

HLL_M = 1024
SS_SETS = 32
SS_WAYS = 4
CAND_N = 512

DEFAULT_FLOOR_PPS = [200, 200, 500, 300, 100]
# Wire stimulus presence threshold to distinguish active attack seconds from 0-pps pulsed troughs
# and sub-floor evasion probes (`udpslow` = 60 pps) without dropping moderate attacks like
# `arpsteady` (120 pps > Cisco DAI 15 pps) or `arpreply` (120 pps).
STIM_ACTIVE_MIN_PPS = [25, 50, 100, 85, 80]
DEFAULT_L3_RATE = [20, 200, 1000, 1000, 100]
DEFAULT_REFL_PORTS = {123, 161, 1900, 11211}
DEFAULT_SERVER_UDP_PORTS = {53, 9000, 9001, 9002}
DEFAULT_SEED = 0x5EED1234

# Precompute exact LN_TAB[zeros] = round(1024 * ln(1024 / zeros)) matching bpf/ln_tab.h
LN_TAB = [0] * HLL_M
for _z in range(1, HLL_M):
    LN_TAB[_z] = int(round(1024.0 * math.log(1024.0 / _z)))


def mix64(x: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    x ^= (x >> 30)
    x = (x * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    x ^= (x >> 27)
    x = (x * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    x ^= (x >> 31)
    return x & 0xFFFFFFFFFFFFFFFF


def fls64(x: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    return x.bit_length()


def q_log2(x: int) -> int:
    x &= 0xFFFFFFFF
    if x < 8:
        return x
    l = fls64(x) - 1
    return (l - 2) * 8 + ((x >> (l - 3)) & 7)


def isqrt64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    if v < 2:
        return v
    x = 1 << ((fls64(v) + 1) >> 1)
    for _ in range(7):
        x = (x + v // x) >> 1
    if x > 0xFFFFFFFF:
        x = 0xFFFFFFFF
    if x * x > v:
        x -= 1
    return x & 0xFFFFFFFF


def tclamp(v: int, hi: int) -> int:
    if v < 0:
        return 0
    return hi if v > hi else int(v)


def hll_idx(h: int) -> int:
    return (h >> 54) & (HLL_M - 1)


def hll_rho(h: int) -> int:
    w = ((h << 10) & 0xFFFFFFFFFFFFFFFF) | (1 << 9)
    return 64 - fls64(w) + 1


def hll_from(S: int, zeros: int) -> int:
    E = ((755542 << 32) // S) if S else 0
    if E <= 2560 and 0 < zeros <= HLL_M:
        if zeros == HLL_M:
            E = 0
        else:
            E = LN_TAB[zeros & 1023]
    return min(E, 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# Zero-Dependency Binary PCAP Reader & L2/L3/L4 Parser
# ---------------------------------------------------------------------------
def read_pcap_frames(path: pathlib.Path) -> Iterator[Tuple[int, int, bytes]]:
    """Yields (timestamp_ns, wire_len, raw_bytes) from classic microsecond or nanosecond PCAP."""
    if not path.exists() or path.stat().st_size < 24:
        return
    with path.open("rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            return
        magic = ghdr[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, ns_scale = "<", 1000
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, ns_scale = "<", 1
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, ns_scale = ">", 1000
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, ns_scale = ">", 1
        else:
            return
        phdr_fmt = endian + "IIII"
        while True:
            sh = f.read(16)
            if len(sh) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(phdr_fmt, sh)
            buf = f.read(incl_len)
            if len(buf) < incl_len:
                break
            ts_ns = int(ts_sec) * L_NS + int(ts_sub) * ns_scale
            yield ts_ns, int(orig_len), buf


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


# ---------------------------------------------------------------------------
# Pure Offline PCAP-to-E13 Simulator (Matches bpf/pktpath.h + bpf/timer.h)
# ---------------------------------------------------------------------------
class OfflineLapisE13Extractor:
    """
    Reconstructs LAPIS ABI 8 S0-S3 verification state and periodic 1-second E13 windows
    directly from raw ingress (and optional egress) PCAP files.
    """

    def __init__(
        self,
        protected_ip: str = "192.168.20.3",
        gateway_ip: str = "192.168.10.2",
        seed: int = DEFAULT_SEED,
    ):
        self.protected_ip_int = int(ipaddress.IPv4Address(protected_ip))
        self.gateway_ip_int = int(ipaddress.IPv4Address(gateway_ip))
        self.seed = seed

        # Cross-window persistent states
        self.prev_hll = [[0] * HLL_M for _ in range(C_N)]
        self.prev_uniq = [0] * C_N
        self.baseline_pps = [0] * C_N
        self.ncold = [0] * C_N

        # Verification tables (with expiry timestamp in ns)
        self.arp_known: Dict[int, int] = {}
        self.verified: Dict[Tuple[int, int, int], int] = {}      # (cls, id, port) -> exp_ns
        self.tcp_hs: Dict[Tuple[int, int, int, int], int] = {}   # (cip, sip, cport, sport) -> exp_ns
        self.tcp_flow: Dict[Tuple[int, int, int, int], int] = {}
        self.icmp_echo: Dict[Tuple[int, int, int, int], int] = {}
        self.udp_assoc: Dict[Tuple[int, int, int, int], int] = {}
        self.dns_q: Dict[Tuple[int, int, int, int, bytes], int] = {}

        self._reset_window_bank(0)

    def _reset_window_bank(self, ws_ns: int) -> None:
        self.ws_ns = ws_ns
        self.off_pkts = [0] * C_N
        self.off_bytes = [0] * C_N
        self.off_unver = [0] * C_N
        self.try_ = [0] * C_N
        self.ok_ = [0] * C_N
        self.szh = [[0] * 8 for _ in range(C_N)]
        self.sub = [[0] * 16 for _ in range(C_N)]
        self.hll_cur = [[0] * HLL_M for _ in range(C_N)]
        # Space-Saving table: 32 sets x 4 ways of [key, cnt, err]
        self.ss = [[[0, 0, 0] for _ in range(SS_WAYS)] for _ in range(SS_SETS)]

    def _ss_update(self, cls: int, src_id: int) -> None:
        key = ((cls + 1) << 56) | (src_id & 0x00FFFFFFFFFFFFFF)
        s_idx = (mix64(key ^ self.seed) >> 40) & (SS_SETS - 1)
        ways = self.ss[s_idx]
        min_w = 0
        min_c = 0xFFFFFFFF
        for w in range(SS_WAYS):
            if ways[w][0] == key:
                ways[w][1] += 1
                return
            if ways[w][1] < min_c:
                min_c = ways[w][1]
                min_w = w
        ways[min_w][0] = key
        ways[min_w][1] = min_c + 1
        ways[min_w][2] = min_c

    def process_reverse_packet(self, ts_ns: int, p: dict) -> None:
        """Updates reverse-path verification state matching bpf/pktpath.h::pk_reverse."""
        cls = p["cls"]
        if cls >= C_N or p["is_frag"]:
            return
        if not p["is_arp"] and p["src"] != self.protected_ip_int:
            return
        if cls == C_ARP:
            return
        if cls == C_TCP:
            flags = p["tcpflags"]
            # Server SYN-ACK or ACK refreshes flow/handshake
            fk = (p["dst"], p["src"], p["dport"], p["sport"])
            if (flags & 0x12) == 0x12:  # SYN-ACK
                self.tcp_hs[fk] = ts_ns + 10 * L_NS
            elif (flags & 0x04):        # RST removes flow
                self.tcp_flow.pop(fk, None)
            elif (flags & 0x10):        # ACK refreshes established flow
                if fk in self.tcp_flow:
                    self.tcp_flow[fk] = ts_ns + 3600 * L_NS
            return
        if p["proto"] == 17 and p["dport"] == 53 and p["qr"] == 0 and p["qcomplete"]:
            dk = (p["src"], p["dst"], p["sport"], p["dnsid"], p["dns_key"])
            self.dns_q[dk] = ts_ns + 10 * L_NS
            return
        if p["proto"] == 17 and p["sport"] not in DEFAULT_SERVER_UDP_PORTS:
            uk = (p["dst"], p["src"], p["dport"], p["sport"])
            self.udp_assoc[uk] = ts_ns + 30 * L_NS
            return
        if p["proto"] == 1 and p["icmptype"] == 8:
            ek = (p["dst"], p["src"], p["icmpid"], p["icmpseq"])
            self.icmp_echo[ek] = ts_ns + 10 * L_NS

    def process_forward_packet(self, ts_ns: int, wire_len: int, p: dict) -> None:
        """Processes outside->inside packet through in_scope and S0-S3 pre-action accounting."""
        if p["is_arp"]:
            if p["dst"] != self.gateway_ip_int:
                return
        elif p["dst"] != self.protected_ip_int:
            return
        cls = p["cls"]
        if cls >= C_N:
            return

        # S0: Offered counters
        self.off_pkts[cls] += 1
        self.off_bytes[cls] += wire_len
        if wire_len <= 64:
            b = 0
        elif wire_len <= 128:
            b = 1
        elif wire_len <= 256:
            b = 2
        elif wire_len <= 512:
            b = 3
        elif wire_len <= 768:
            b = 4
        elif wire_len <= 1024:
            b = 5
        elif wire_len <= 1400:
            b = 6
        else:
            b = 7
        self.szh[cls][b] += 1

        dt = max(0, ts_ns - self.ws_ns)
        si = min(15, int((dt * 16) // L_NS))
        self.sub[cls][si] += 1

        src_id = mac64(p["smac"]) if cls == C_ARP else p["src"]
        h = mix64(src_id ^ ((self.seed << 32) | 0x9E3779B9))
        j = hll_idx(h)
        rho = hll_rho(h)
        if self.hll_cur[cls][j] < rho:
            self.hll_cur[cls][j] = rho

        # S1: Basic sanity
        if cls == C_ARP and p["smac"] != p["sha"]:
            return
        if cls == C_TCP and not p["is_frag"]:
            f = p["tcpflags"]
            if f == 0 or (f & 3) == 3 or (f & 6) == 6:
                return

        # S2: Verification lookup
        ver = False
        if cls != C_ARP:
            vk = (cls, src_id, p["dport"] if cls == C_TCP else 0)
            exp = self.verified.get(vk, 0)
            if ts_ns < exp:
                ver = True
        if not ver and cls == C_TCP and not p["is_frag"] and (p["tcpflags"] & 0x16) == 0x10:
            fk = (p["src"], p["dst"], p["sport"], p["dport"])
            if ts_ns < self.tcp_flow.get(fk, 0):
                ver = True

        if not ver:
            self.off_unver[cls] += 1
            self._ss_update(cls, src_id)

        # S3: Protocol guards (pre-action try_ and ok_, matching bpf/pktpath.h)
        if cls == C_ARP:
            self.try_[C_ARP] += 1
            if ts_ns < self.arp_known.get(src_id, 0):
                self.ok_[C_ARP] += 1
        elif cls == C_TCP and not p["is_frag"]:
            f = p["tcpflags"]
            if (f & 0x12) == 0x02:  # SYN without ACK
                if not ver:
                    self.try_[C_TCP] += 1
            elif (f & 0x17) == 0x10:  # ACK completing handshake
                fk = (p["src"], p["dst"], p["sport"], p["dport"])
                if ts_ns < self.tcp_hs.get(fk, 0):
                    del self.tcp_hs[fk]
                    self.ok_[C_TCP] += 1
                    self.verified[(C_TCP, src_id, p["dport"])] = ts_ns + 60 * L_NS
                    self.verified[(C_TCP, src_id, 0)] = ts_ns + 60 * L_NS
                    self.arp_known[mac64(p["smac"])] = ts_ns + 60 * L_NS
                    self.tcp_flow[fk] = ts_ns + 3600 * L_NS
        elif cls == C_DNS and not p["is_frag"] and p["qr"] == 1:
            self.try_[C_DNS] += 1
            if p["qcomplete"]:
                dk = (p["dst"], p["src"], p["dport"], p["dnsid"], p["dns_key"])
                if ts_ns < self.dns_q.get(dk, 0):
                    del self.dns_q[dk]
                    self.ok_[C_DNS] += 1
                    self.verified[(C_DNS, src_id, 0)] = ts_ns + 60 * L_NS
                    self.arp_known[mac64(p["smac"])] = ts_ns + 60 * L_NS
        elif cls == C_ICMP and not p["is_frag"]:
            if p["icmptype"] == 0:  # Echo reply only (pktpath.h::g_icmp)
                self.try_[C_ICMP] += 1
                ek = (p["src"], p["dst"], p["icmpid"], p["icmpseq"])
                if ts_ns < self.icmp_echo.get(ek, 0):
                    del self.icmp_echo[ek]
                    self.ok_[C_ICMP] += 1
                    self.verified[(C_ICMP, src_id, 0)] = ts_ns + 60 * L_NS
        elif cls == C_UDP and not p["is_frag"]:
            client = (p["dport"] not in DEFAULT_SERVER_UDP_PORTS) or (p["sport"] in DEFAULT_REFL_PORTS)
            if client:
                self.try_[C_UDP] += 1
                uk = (p["src"], p["dst"], p["sport"], p["dport"])
                if ts_ns < self.udp_assoc.get(uk, 0):
                    self.ok_[C_UDP] += 1
                    self.verified[(C_UDP, src_id, 0)] = ts_ns + 60 * L_NS

    def finalize_window(self, we_ns: int, epoch: int) -> List[dict]:
        """Executes PH_HLL, PH_HH, and feat_calc for all 5 classes at window end."""
        dt_ns = max(1, we_ns - self.ws_ns)

        # Space-Saving scan across classes
        top_lists = [[] for _ in range(C_N)]
        for s_idx in range(SS_SETS):
            for w in range(SS_WAYS):
                key, cnt, _ = self.ss[s_idx][w]
                if cnt > 0 and key > 0:
                    k = (key >> 56) - 1
                    if 0 <= k < C_N:
                        top_lists[k].append(cnt)

        rows = []
        for k in range(C_N):
            # HLL current & union with prev
            cur = self.hll_cur[k]
            prev = self.prev_hll[k]
            sc, zc, su, zu = 0, 0, 0, 0
            for j in range(HLL_M):
                cv = cur[j] & 63
                uv = max(cv, prev[j] & 63)
                sc += 1 << (32 - min(cv, 32))
                if cv == 0:
                    zc += 1
                su += 1 << (32 - min(uv, 32))
                if uv == 0:
                    zu += 1
                prev[j] = cv
            uniq = hll_from(sc, zc)
            eu = hll_from(su, zu)
            ep = self.prev_uniq[k]
            new_src = eu - ep if eu > ep else 0
            self.prev_uniq[k] = uniq

            # Top-1 and Top-8 heavy hitters
            t_sorted = sorted(top_lists[k], reverse=True)
            top1_cnt = t_sorted[0] if t_sorted else 0
            top8_cnt = sum(t_sorted[:8])

            off = self.off_pkts[k]
            pps = (off * L_NS) // dt_ns
            ppsu = (self.off_unver[k] * L_NS) // dt_ns
            newsrc_rate = (new_src * L_NS) // dt_ns
            unver = tclamp((self.off_unver[k] * 1000) // off, 1000) if off else 0
            vs = tclamp((self.ok_[k] * 1000) // self.try_[k], 1000) if self.try_[k] >= 8 else 1000
            top1 = tclamp((top1_cnt * 1000) // off, 1000) if off else 0
            top8 = tclamp((top8_cnt * 1000) // off, 1000) if off else 0
            avg = tclamp(self.off_bytes[k] // off, 32767) if off else 0

            szm = tclamp((max(self.szh[k]) * 1000) // off, 1000) if off else 0

            # Burst CoV (f_burst in bpf/timer.h)
            sh = (fls64(off) - 24) if (off >> 24) else 0
            if sh > 40:
                sh = 40
            sub_sum = sum(x >> sh for x in self.sub[k])
            if sub_sum == 0:
                burst = 0
            else:
                d2 = sum((( (x >> sh) * 16 - sub_sum ) ** 2) for x in self.sub[k])
                burst = tclamp((1000 * isqrt64(d2)) // (4 * sub_sum), 32767)

            base = DEFAULT_FLOOR_PPS[k]
            if self.ncold[k] >= 10 and self.baseline_pps[k] > base:
                base = self.baseline_pps[k]
            if base == 0:
                base = 1
            ratio = tclamp((pps * 1000) // base, 32767)
            pool = tclamp((ppsu * 1000) // DEFAULT_L3_RATE[k], 32767) if DEFAULT_L3_RATE[k] else 0

            # Update clean baseline if normal-like
            if pps < DEFAULT_FLOOR_PPS[k] or (pool < 500 and ratio < 2000):
                if pps >= self.baseline_pps[k]:
                    self.baseline_pps[k] += (pps - self.baseline_pps[k]) // 8
                else:
                    self.baseline_pps[k] -= (self.baseline_pps[k] - pps) // 8
                if self.ncold[k] < 1000:
                    self.ncold[k] += 1

            raw = [pps, ppsu, unver, vs, newsrc_rate, uniq, top1, top8, avg, szm, burst, ratio, pool, 0]
            enc = [
                q_log2(tclamp(pps, 0xFFFFFFFF)),
                q_log2(tclamp(ppsu, 0xFFFFFFFF)),
                unver,
                0 if k == C_TCP else vs,
                q_log2(tclamp(newsrc_rate, 0xFFFFFFFF)),
                q_log2(uniq),
                top1,
                top8,
                avg,
                szm,
                burst,
                ratio,
                pool,
            ]
            rows.append({
                "epoch": epoch,
                "cls": k,
                "cls_name": CLS_NAMES[k],
                "start_ns": self.ws_ns,
                "end_ns": we_ns,
                "off_pkts": off,
                "raw": raw,
                "enc": enc,
            })

        self._reset_window_bank(we_ns)
        return rows


def extract_from_pcap_files(
    ingress_pcap: pathlib.Path,
    egress_pcap: Optional[pathlib.Path] = None,
    label_cls: int = -1,
    run_id: str = "pcap_offline",
    arm: str = "pcap",
) -> List[dict]:
    """Reconstructs 1s E13 windows from raw ingress (+ optional egress) PCAPs."""
    events: List[Tuple[int, int, int, bytes]] = []  # (ts_ns, dir_flag 0=rev 1=fwd, wire_len, buf)
    for ts_ns, wlen, buf in read_pcap_frames(ingress_pcap):
        events.append((ts_ns, 1, wlen, buf))
    if egress_pcap and egress_pcap.exists():
        for ts_ns, wlen, buf in read_pcap_frames(egress_pcap):
            events.append((ts_ns, 0, wlen, buf))
    events.sort(key=lambda x: x[0])
    if not events:
        return []

    sim = OfflineLapisE13Extractor()
    t0 = events[0][0]
    sim._reset_window_bank(t0)
    next_we = t0 + L_NS
    epoch = 1
    out_rows = []

    for ts_ns, is_fwd, wlen, buf in events:
        while ts_ns >= next_we:
            w_rows = sim.finalize_window(next_we, epoch)
            for r in w_rows:
                y = 1 if (label_cls == r["cls"] and r["off_pkts"] >= DEFAULT_FLOOR_PPS[r["cls"]]) else 0
                r["y"] = y
                r["run_id"] = run_id
                r["arm"] = arm
                r["source"] = "pcap_offline"
                out_rows.append(r)
            epoch += 1
            next_we += L_NS

        p = parse_l2_l3_l4(buf, dir_fwd=bool(is_fwd))
        if p is None:
            continue
        if is_fwd:
            # If single bidirectional PCAP, check if src is protected host
            if not p["is_arp"] and p["src"] == sim.protected_ip_int:
                p_rev = parse_l2_l3_l4(buf, dir_fwd=False)
                if p_rev is not None:
                    sim.process_reverse_packet(ts_ns, p_rev)
            else:
                sim.process_forward_packet(ts_ns, wlen, p)
        else:
            if not p["is_arp"] and p["src"] == sim.protected_ip_int:
                sim.process_reverse_packet(ts_ns, p)

    return out_rows


# ---------------------------------------------------------------------------
# Campaign Run + PCAP Ground-Truth E13 Dataset Extraction
# ---------------------------------------------------------------------------
# Attack stimulus packet detector in ingress.pcap (distinguishes attack packets from background)
def count_pcap_stimulus_per_second(ingress_pcap: pathlib.Path, arm: str, atk_cls: int) -> Dict[int, int]:
    """
    Counts stimulus/attack packets per wall-clock second in `lapis/ingress.pcap`.
    Used to verify that pulsed/intermittent/ramped attack windows actually contain
    attack arrivals on the wire during that specific 1-second window.
    """
    counts: Dict[int, int] = {}
    if atk_cls < 0 or not ingress_pcap.exists():
        return counts
    protected_ip_int = int(ipaddress.IPv4Address("192.168.20.3"))
    gateway_ip_int = int(ipaddress.IPv4Address("192.168.10.2"))
    benign_lo = int(ipaddress.IPv4Address("192.168.10.100"))
    benign_hi = int(ipaddress.IPv4Address("192.168.10.107"))
    crowd_lo = int(ipaddress.IPv4Address("192.168.10.60"))
    crowd_hi = int(ipaddress.IPv4Address("192.168.10.79"))
    for ts_ns, wlen, buf in read_pcap_frames(ingress_pcap):
        p = parse_l2_l3_l4(buf)
        if p is None or p["cls"] != atk_cls:
            continue
        if p["is_arp"]:
            if p["dst"] != gateway_ip_int:
                continue
        elif p["dst"] != protected_ip_int:
            continue
        if (benign_lo <= p["src"] <= benign_hi) or (crowd_lo <= p["src"] <= crowd_hi):
            continue
        sec = ts_ns // L_NS
        counts[sec] = counts.get(sec, 0) + 1
    return counts


PROFILE_TO_CLS = {
    "control": -1,
    "arp": C_ARP,
    "icmp": C_ICMP,
    "syn": C_TCP,
    "udp": C_UDP,
    "dns-amp": C_DNS,
    "dns-response": C_DNS,
}


def extract_campaign_runs(
    runs_dirs: List[pathlib.Path],
    include_ctrl_calibrate: bool = False,
) -> Tuple[List[dict], List[dict]]:
    """
    Extracts all valid E13 window records across campaign run directories, combining:
      1. In-kernel `EV_WINDOW` records from `lapis-events.jsonl` aligned with
         `lapis/manifest.json` and `lapis/ingress.pcap` wire arrival verification.
      2. Optional PCAP-reconstructed `calibrate` windows ONLY for pure-control arms
         (`effective_profile == "control"`), never for attack arms (since pass-1
         `calibrate` executes the active attack without LAPIS mitigation).
      3. Manifest entries for `testbed/node2/lapis_campaign.py extract-dataset`.
    """
    dataset_rows: List[dict] = []
    manifest_runs: List[dict] = []

    for rdir in runs_dirs:
        if not rdir.exists():
            continue
        campaign_tag = rdir.name

        for jdir in sorted(rdir.iterdir()):
            if not jdir.is_dir():
                continue
            job_path = jdir / "job.json"
            res_path = jdir / "result.json"
            cli_path = jdir / "lapis-client.json"
            ev_path = jdir / "lapis-events.jsonl"
            man_path = jdir / "lapis" / "manifest.json"
            ing_path = jdir / "lapis" / "ingress.pcap"

            if not (job_path.exists() and res_path.exists() and cli_path.exists() and ev_path.exists() and man_path.exists()):
                continue

            job = json.loads(job_path.read_text())
            res = json.loads(res_path.read_text())
            if res.get("status") not in ("PASS", "PARTIAL"):
                continue
            cli = json.loads(cli_path.read_text())
            man = json.loads(man_path.read_text())

            arm = str(job["arm"])
            seed = int(job.get("seed", 1001))
            rep = 1
            jname = jdir.name
            profile = str(job.get("profile", "control"))
            if res.get("kind") == "control":
                profile = "control"
            atk_cls = PROFILE_TO_CLS.get(profile, -1)

            events = [json.loads(line) for line in ev_path.read_text().splitlines() if line.strip()]
            win_events = [e for e in events if e.get("ev") == "window" and e.get("valid") == 1]
            if not win_events:
                continue

            # Compute exact clock conversion between Node 2 CLOCK_REALTIME and Node 2 CLOCK_MONOTONIC:
            # host_stats.before.wall_ns is sampled immediately before epoch 1 starts (w1.start_ns).
            w1_start_mono = min(int(e["start_ns"]) for e in win_events)
            host_before_wall = int(man["host_stats"]["before"]["wall_ns"])
            wall_minus_mono = host_before_wall - w1_start_mono

            # Stimulus window in Node 2 CLOCK_REALTIME and CLOCK_MONOTONIC
            offset_ns = int(res.get("clock", {}).get("offset_ns", 0))
            c_start = cli.get("start_ns") if "start_ns" in cli else cli.get("reflection", {}).get("start_ns", host_before_wall)
            c_end = cli.get("end_ns") if "end_ns" in cli else cli.get("reflection", {}).get("end_ns", host_before_wall + 30 * L_NS)
            client_start_wall = int(c_start) - offset_ns
            client_end_wall = int(c_end) - offset_ns
            stim_start_mono = max(0, client_start_wall - wall_minus_mono)
            stim_end_mono = max(stim_start_mono + L_NS, client_end_wall - wall_minus_mono)

            # For protocol 47 (ipproto), packets are classified into C_N (W_DROP_PROTO), NOT C_UDP.
            effective_atk_cls = -1 if arm == "ipproto" else atk_cls
            effective_profile = "control" if effective_atk_cls < 0 else profile

            # Count wire arrivals per second in ingress.pcap for pulsed/intermittent validation
            pcap_sec_counts = count_pcap_stimulus_per_second(ing_path, arm, effective_atk_cls)

            manifest_runs.append({
                "jsonl": str(ev_path.resolve()),
                "profile": effective_profile,
                "seed": seed,
                "attack_start_ns": int(stim_start_mono),
                "attack_end_ns": int(stim_end_mono),
                "run_id": f"{campaign_tag}/{jname}",
            })

            for e in win_events:
                k = int(e["cls"])
                ws_mono = int(e["start_ns"])
                we_mono = int(e["end_ns"])
                raw = [int(x) for x in e["raw"]]
                enc = [int(x) for x in e["enc"][:13]]

                # Enforce G2 invariant (spec 9): C_TCP F_VS is always 0
                if k == C_TCP:
                    enc[F_VS] = 0

                in_stim_window = (ws_mono >= stim_start_mono - L_NS // 2) and (we_mono <= stim_end_mono + L_NS // 2)
                near_stim_window = (we_mono > stim_start_mono - L_NS // 2) and (ws_mono < stim_end_mono + L_NS // 2)
                w_wall_sec = (ws_mono + wall_minus_mono) // L_NS
                pcap_pkts = pcap_sec_counts.get(w_wall_sec, 0)
                thr = STIM_ACTIVE_MIN_PPS[k]
                has_active_stimulus = int(e["off_pkts"]) > 0 and (
                    int(e["off_pkts"]) >= thr
                    or raw[F_PPS] >= thr
                    or (int(e["off_pkts"]) >= (thr // 2) and pcap_pkts >= max(20, thr // 2))
                )
                y = 1 if (k == effective_atk_cls and in_stim_window and has_active_stimulus) else 0

                is_pulsed_trough = (k == effective_atk_cls and in_stim_window and not has_active_stimulus)
                is_post_atk_cooldown = (k == effective_atk_cls and ws_mono >= stim_end_mono)
                is_boundary_straddle = (k == effective_atk_cls and near_stim_window and not in_stim_window)
                is_pre_stim_spill = (k == effective_atk_cls and not near_stim_window and has_active_stimulus)

                if is_pulsed_trough or is_post_atk_cooldown or is_boundary_straddle or is_pre_stim_spill:
                    continue

                dataset_rows.append({
                    "run_id": f"{campaign_tag}/{jname}",
                    "campaign": campaign_tag,
                    "job": jname,
                    "arm": arm,
                    "seed": seed,
                    "rep": rep,
                    "epoch": int(e["epoch"]),
                    "cls": k,
                    "cls_name": CLS_NAMES[k],
                    "y": y,
                    "mode": int(e.get("mode", 0)),
                    "off_pkts": int(e["off_pkts"]),
                    "off_unver": int(e.get("off_unver", raw[F_PPSU])),
                    "enc": enc,
                    "raw": raw,
                    "source": "kernel_ev_window",
                })

            # Reconstruct pure-PCAP benign calibration windows ONLY for genuine control arms
            # (attack arms execute active stimulus during calibrate/ without LAPIS mitigation).
            cal_ing = jdir / "calibrate" / "ingress.pcap"
            cal_egr = jdir / "calibrate" / "egress.pcap"
            if include_ctrl_calibrate and effective_profile == "control" and cal_ing.exists():
                cal_rows = extract_from_pcap_files(
                    cal_ing,
                    cal_egr if cal_egr.exists() else None,
                    label_cls=-1,
                    run_id=f"{campaign_tag}/{jname}/calibrate",
                    arm=f"calibrate_{arm}",
                )
                for cr in cal_rows:
                    dataset_rows.append({
                        "run_id": f"{campaign_tag}/{jname}",
                        "campaign": campaign_tag,
                        "job": jname,
                        "arm": arm,
                        "seed": seed,
                        "rep": rep,
                        "epoch": cr["epoch"],
                        "cls": cr["cls"],
                        "cls_name": cr["cls_name"],
                        "y": 0,
                        "mode": 0,
                        "off_pkts": cr["off_pkts"],
                        "off_unver": cr["raw"][F_PPSU],
                        "enc": cr["enc"],
                        "raw": cr["raw"],
                        "source": "calibrate_pcap",
                    })

    return dataset_rows, manifest_runs


def write_e13_csv(path: pathlib.Path, rows: List[dict], ablate: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        ["run_id", "campaign", "job", "arm", "seed", "rep", "epoch", "cls", "cls_name", "y", "source", "off_pkts"]
        + [f"f{i}" for i in range(13)]
        + [f"raw{i}" for i in range(14)]
    )
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for r in rows:
            enc = list(r["enc"][:13])
            if ablate:
                enc[F_SZMODE] = 0
                enc[F_BURST] = 0
            w.writerow(
                [
                    r["run_id"], r["campaign"], r["job"], r["arm"], r["seed"], r["rep"],
                    r["epoch"], r["cls"], r["cls_name"], r["y"], r["source"], r["off_pkts"],
                ]
                + enc
                + list(r["raw"][:14])
            )


def main() -> int:
    ap = argparse.ArgumentParser(description="LAPIS ABI 8 PCAP & Campaign -> E13 Dataset Extractor")
    ap.add_argument(
        "--runs-dir",
        nargs="+",
        default=None,
        help="One or more campaign run directories",
    )
    ap.add_argument("--from-pcap", help="Optional standalone ingress.pcap to reconstruct E13 offline")
    ap.add_argument("--egress-pcap", help="Optional standalone egress.pcap for reverse state tracking")
    ap.add_argument("--pcap-cls", type=int, default=-1, help="Attack class (0..4 or -1 normal) for --from-pcap")
    ap.add_argument(
        "--out-dir",
        default="/home/fxz/lapis/ml_lapis/data",
        help="Output directory for E13 CSV datasets and manifests",
    )
    args = ap.parse_args()

    out_dir = pathlib.Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.from_pcap:
        ing = pathlib.Path(args.from_pcap)
        egr = pathlib.Path(args.egress_pcap) if args.egress_pcap else None
        rows = extract_from_pcap_files(ing, egr, label_cls=args.pcap_cls)
        for r in rows:
            r.update({"campaign": "standalone", "job": ing.stem, "seed": 1, "rep": 0, "mode": 0, "off_unver": r["raw"][F_PPSU]})
        out_csv = out_dir / f"pcap_e13_{ing.stem}.csv"
        write_e13_csv(out_csv, rows, ablate=False)
        print(f"[pcap_to_e13] Extracted {len(rows)} E13 class-window rows from {ing} -> {out_csv}")
        return 0

    raw_dirs = args.runs_dir
    if not raw_dirs:
        raw_dirs = ["/home/fxz/lapis/runs-20261113-100937", "/home/fxz/lapis/runs-20261113-063550"]
        print(f"[WARN] No --runs-dir given; using default {raw_dirs}", file=sys.stderr)
    runs_dirs = [pathlib.Path(p) for p in raw_dirs if pathlib.Path(p).exists()]
    rows, manifest_runs = extract_campaign_runs(runs_dirs)
    if not rows:
        print("[pcap_to_e13] ERROR: extracted 0 E13 rows; refusing to overwrite existing output files.", file=sys.stderr)
        return 1

    full_csv = out_dir / "dataset_e13_full.csv"
    abl_csv = out_dir / "dataset_e13_ablated.csv"
    man_json = out_dir / "manifest_observe.json"

    write_e13_csv(full_csv, rows, ablate=False)
    write_e13_csv(abl_csv, rows, ablate=True)
    man_json.write_text(json.dumps({"runs": manifest_runs}, indent=2))

    print(f"[pcap_to_e13] Processed {len(manifest_runs)} campaign runs across {[d.name for d in runs_dirs]}")
    print(f"[pcap_to_e13] Total E13 rows: {len(rows)} -> {full_csv}")
    print(f"[pcap_to_e13] Ablated E13 rows (F_SZMODE=0, F_BURST=0): {len(rows)} -> {abl_csv}")
    print(f"[pcap_to_e13] Per-class label breakdown:")
    for k in range(C_N):
        k_rows = [r for r in rows if r["cls"] == k]
        pos = sum(1 for r in k_rows if r["y"] == 1)
        neg = sum(1 for r in k_rows if r["y"] == 0)
        k_ev = sum(1 for r in k_rows if r["source"] == "kernel_ev_window")
        k_cal = sum(1 for r in k_rows if r["source"] == "calibrate_pcap")
        print(
            f"  C_{CLS_NAMES[k]:<4} (cls={k}): total={len(k_rows):4d} "
            f"(Normal={neg:4d}, Attack={pos:3d}) [kernel_ev={k_ev}, calibrate_pcap={k_cal}]"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

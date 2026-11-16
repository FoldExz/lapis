#!/usr/bin/env python3
"""
LAPIS — Pipeline 2 (Proposal / academic_resource): Raw PCAP -> 9-Feature 1s Dataset
===================================================================================
Extracts the 9-feature 1-second continuous window dataset for the single-head 6-class
multiclass architecture (`academic_resource` / Proposal Bab 3 & LAPIS+A `bpf/amod.h`):

  f[0] packet_rate      : Total packets per 1s window
  f[1] byte_rate        : Total wire bytes per 1s window
  f[2] arp_count        : ARP packets (EtherType 0x0806, RFC 826)
  f[3] syn_count        : TCP SYN without ACK (RFC 9293 / RFC 4987, flags & 0x12 == 0x02)
  f[4] udp_count        : Non-DNS UDP packets (RFC 768, proto 17, ports != 53)
  f[5] icmp_count       : ICMP packets (RFC 792, proto 1)
  f[6] dns_count        : DNS UDP packets (RFC 1035 / RFC 5452, proto 17, port 53)
  f[7] avg_packet_size  : Integer mean packet size (byte_rate // packet_rate)
  f[8] unique_src_ip    : HyperLogLog cardinality estimator (m=1024, b=10, Flajolet et al. 2007, matching bpf/amod.h)

Multiclass Target Labels (`label` 0..5):
  0 = Normal
  1 = ARP Flood
  2 = ICMP Flood
  3 = SYN Flood
  4 = UDP Flood
  5 = DNS Amplification

Supports:
  1. `--runs-dir`: Extracts 1s windows directly from raw `ingress.pcap` files across our
     validated campaign runs (`runs-20261113-100937`, `runs-20261113-063550`).
  2. `--pcap-dir`: Extracts 1s windows from a folder of raw `.pcap` files (CIC-DDoS2019 / TRex).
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

L_NS = 1_000_000_000
DEFAULT_SEED = 0x5EED1234
DEFAULT_PROTECTED_IP = "192.168.20.3"
DEFAULT_GATEWAY_IP = "192.168.10.2"
FEATURE_COLS = [
    "packet_rate", "byte_rate", "arp_count", "syn_count", "udp_count",
    "icmp_count", "dns_count", "avg_packet_size", "unique_src_ip"
]
CLASS_NAMES = {
    0: "Normal",
    1: "ARP Flood",
    2: "ICMP Flood",
    3: "SYN Flood",
    4: "UDP Flood",
    5: "DNS Amplification",
}
PROFILE_TO_PROPOSAL_LABEL = {
    "control": 0,
    "arp": 1,
    "icmp": 2,
    "syn": 3,
    "udp": 4,
    "dns-amp": 5,
    "dns-response": 5,
}

# ---------------------------------------------------------------------------
# HyperLogLog (m = 1024, b = 10, Flajolet et al. 2007 — Matches bpf/amod.h & pktpath.h)
# ---------------------------------------------------------------------------
HLL_M = 1024
LN_TAB = [0] * HLL_M
for _z in range(1, HLL_M):
    LN_TAB[_z] = int(round(1024.0 * math.log(1024.0 / _z)))


def mix64(x: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    x ^= x >> 30
    x = (x * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    x ^= x >> 27
    x = (x * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    x ^= x >> 31
    return x & 0xFFFFFFFFFFFFFFFF


def mac64(mac: bytes) -> int:
    val = 0
    for b in mac[:6]:
        val = (val << 8) | b
    return val


def hll_idx(h: int) -> int:
    return (h >> 54) & (HLL_M - 1)


def hll_rho(h: int) -> int:
    w = ((h << 10) & 0xFFFFFFFFFFFFFFFF) | (1 << 9)
    return 64 - w.bit_length() + 1


def hll_from(S: int, zeros: int) -> int:
    E = ((755542 << 32) // S) if S else 0
    if E <= 2560 and 0 < zeros <= HLL_M:
        E = 0 if zeros == HLL_M else LN_TAB[zeros & 1023]
    return min(E, 0xFFFFFFFF)


class HLL1024:
    """In-kernel compatible 1024-register HyperLogLog (b=10) matching bpf/pktpath.h + bpf/amod.h."""

    def __init__(self, seed: int = DEFAULT_SEED) -> None:
        self.regs = [0] * HLL_M
        self.seed_mix = ((seed & 0xFFFFFFFF) << 32) | 0x9E3779B9

    def reset(self) -> None:
        for i in range(HLL_M):
            self.regs[i] = 0

    def add(self, src_id: int) -> None:
        h = mix64(src_id ^ self.seed_mix)
        idx = hll_idx(h)
        rho = hll_rho(h)
        if rho > self.regs[idx]:
            self.regs[idx] = rho

    def estimate(self) -> int:
        S = 0
        zeros = 0
        for r in self.regs:
            cv = r & 63
            S += 1 << (32 - min(cv, 32))
            if cv == 0:
                zeros += 1
        return hll_from(S, zeros)


# ---------------------------------------------------------------------------
# Classic PCAP Reader & Packet Classifier (Matches bpf/pktpath.h + bpf/amod.h)
# ---------------------------------------------------------------------------
def read_pcap_frames(path: pathlib.Path) -> Iterator[Tuple[int, int, bytes]]:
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


def classify_packet_9feat(
    buf: bytes,
    protected_ip_int: Optional[int] = None,
    gateway_ip_int: Optional[int] = None,
) -> Optional[Tuple[str, int]]:
    """
    Returns (pkt_type, src_id64) matching bpf/pktpath.h + bpf/amod.h (`in_scope`, `classify != -1`).
    pkt_type is one of: 'arp', 'syn', 'tcp_other', 'dns', 'udp', 'icmp'.
    Unsupported protocols (classify == -1) and out-of-scope frames return None, just like pk_offered().
    """
    n = len(buf)
    if n < 14:
        return None
    smac = buf[6:12]
    eth_type = struct.unpack("!H", buf[12:14])[0]
    off = 14
    for _ in range(2):
        if eth_type in (0x8100, 0x88A8, 0x9100):
            if n < off + 4:
                return None
            eth_type = struct.unpack("!H", buf[off + 2 : off + 4])[0]
            off += 4

    if eth_type == 0x0806:  # ARP
        if n < off + 28:
            return None
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", buf[off : off + 8])
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4 or oper not in (1, 2):
            return None
        if gateway_ip_int is not None:
            tpa = struct.unpack("!I", buf[off + 24 : off + 28])[0]
            if tpa != gateway_ip_int:
                return None
        return ("arp", mac64(smac))

    if eth_type != 0x0800 or n < off + 20:
        return None

    v_ihl = buf[off]
    if (v_ihl >> 4) != 4:
        return None
    ihl = (v_ihl & 0x0F) * 4
    tot_len = struct.unpack("!H", buf[off + 2 : off + 4])[0]
    if ihl < 20 or tot_len < ihl or n < off + ihl:
        return None

    proto = buf[off + 9]
    src_ip = struct.unpack("!I", buf[off + 12 : off + 16])[0]
    dst_ip = struct.unpack("!I", buf[off + 16 : off + 20])[0]
    if protected_ip_int is not None and dst_ip != protected_ip_int:
        return None

    frag_off = struct.unpack("!H", buf[off + 6 : off + 8])[0]
    is_frag = bool(frag_off & 0x3FFF)
    l4_off = off + ihl

    if is_frag:
        # bpf/pktpath.h:111: any IPv4 fragment is classified into C_UDP for known L4 protocols.
        return ("udp", src_ip) if proto in (1, 6, 17) else None

    if proto == 1:
        return ("icmp", src_ip)
    if proto == 6:
        if n >= l4_off + 20:
            flags = buf[l4_off + 13]
            if (flags & 0x12) == 0x02:  # SYN without ACK
                return ("syn", src_ip)
        return ("tcp_other", src_ip)
    if proto == 17:
        if n >= l4_off + 8:
            sport, dport = struct.unpack("!HH", buf[l4_off : l4_off + 4])
            if sport == 53 or dport == 53:
                return ("dns", src_ip)
        return ("udp", src_ip)

    # bpf/pktpath.h:116: unsupported IPv4 protocol (classify == -1) is NOT counted in pk_offered/ph_a.
    return None


# ---------------------------------------------------------------------------
# 1-Second Continuous Window Extractor from PCAP
# ---------------------------------------------------------------------------
def extract_9feat_windows_from_pcap(
    pcap_path: pathlib.Path,
    target_label: int = 0,
    stim_start_wall_ns: Optional[int] = None,
    stim_end_wall_ns: Optional[int] = None,
    scenario_id: str = "pcap",
    arm: str = "pcap",
    seed: int = 1001,
    protected_ip: Optional[str] = DEFAULT_PROTECTED_IP,
    gateway_ip: Optional[str] = DEFAULT_GATEWAY_IP,
) -> List[dict]:
    frames = list(read_pcap_frames(pcap_path))
    if not frames:
        return []

    prot_int = int(ipaddress.IPv4Address(protected_ip)) if protected_ip else None
    gw_int = int(ipaddress.IPv4Address(gateway_ip)) if gateway_ip else None

    t0 = frames[0][0]
    t_end = frames[-1][0]
    n_windows = int((t_end - t0) // L_NS) + 1
    if n_windows <= 0:
        return []

    # Per-window accumulators
    pkt_rate = [0] * n_windows
    byte_rate = [0] * n_windows
    arp_cnt = [0] * n_windows
    syn_cnt = [0] * n_windows
    udp_cnt = [0] * n_windows
    icmp_cnt = [0] * n_windows
    dns_cnt = [0] * n_windows
    hlls = [HLL1024() for _ in range(n_windows)]

    for ts_ns, wlen, buf in frames:
        w_idx = int((ts_ns - t0) // L_NS)
        if w_idx < 0 or w_idx >= n_windows:
            continue
        parsed = classify_packet_9feat(buf, prot_int, gw_int)
        if parsed is None:
            continue
        ptype, src_id = parsed
        pkt_rate[w_idx] += 1
        byte_rate[w_idx] += wlen
        hlls[w_idx].add(src_id)
        if ptype == "arp":
            arp_cnt[w_idx] += 1
        elif ptype == "syn":
            syn_cnt[w_idx] += 1
        elif ptype == "udp":
            udp_cnt[w_idx] += 1
        elif ptype == "icmp":
            icmp_cnt[w_idx] += 1
        elif ptype == "dns":
            dns_cnt[w_idx] += 1

    # Minimum class-specific rate floors to avoid labeling off-pulse quiet seconds as Attack
    floor_by_label = {1: 15, 2: 50, 3: 150, 4: 150, 5: 80}

    rows = []
    # Drop final partial second if < 0.5s
    max_w = n_windows - 1 if (n_windows > 1 and (t_end - (t0 + (n_windows - 1) * L_NS)) < L_NS // 2) else n_windows
    for w in range(max_w):
        ws = t0 + w * L_NS
        we = ws + L_NS
        pr = pkt_rate[w]
        br = byte_rate[w]
        avg_sz = (br // pr) if pr > 0 else 0
        uniq = hlls[w].estimate()

        cls_cnt = {
            1: arp_cnt[w],
            2: icmp_cnt[w],
            3: syn_cnt[w],
            4: udp_cnt[w],
            5: dns_cnt[w],
        }.get(target_label, 0)

        if target_label == 0:
            lbl = 0
        else:
            in_stim = True
            near_stim = True
            if stim_start_wall_ns is not None and stim_end_wall_ns is not None:
                in_stim = (ws >= stim_start_wall_ns - L_NS // 2) and (we <= stim_end_wall_ns + L_NS // 2)
                near_stim = (we > stim_start_wall_ns - L_NS // 2) and (ws < stim_end_wall_ns + L_NS // 2)
                if ws >= stim_end_wall_ns:
                    continue  # Skip post-attack cooldown tail
                if near_stim and not in_stim:
                    continue  # Skip partial startup/shutdown straddling boundary windows
            floor = floor_by_label.get(target_label, 20)
            if in_stim and cls_cnt >= floor:
                lbl = target_label
            elif in_stim and cls_cnt < floor:
                # Pulsed trough inside attack interval: skip ambiguous inter-pulse quiet window
                continue
            elif cls_cnt >= floor:
                # Pre-stimulus clock-skew guard: never label active attack traffic as Normal (0)
                continue
            else:
                lbl = 0

        rows.append({
            "timestamp_sec": w,
            "packet_rate": pr,
            "byte_rate": br,
            "arp_count": arp_cnt[w],
            "syn_count": syn_cnt[w],
            "udp_count": udp_cnt[w],
            "icmp_count": icmp_cnt[w],
            "dns_count": dns_cnt[w],
            "avg_packet_size": avg_sz,
            "unique_src_ip": uniq,
            "label": lbl,
            "scenario_id": scenario_id,
            "arm": arm,
            "seed": seed,
        })
    return rows


def extract_campaign_9feat(runs_dirs: List[pathlib.Path]) -> List[dict]:
    all_rows: List[dict] = []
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
            ing_path = jdir / "lapis" / "ingress.pcap"
            cal_path = jdir / "calibrate" / "ingress.pcap"

            if not (job_path.exists() and res_path.exists() and cli_path.exists()):
                continue

            job = json.loads(job_path.read_text())
            res = json.loads(res_path.read_text())
            if res.get("status") not in ("PASS", "PARTIAL"):
                continue
            cli = json.loads(cli_path.read_text())

            arm = str(job["arm"])
            seed = int(job.get("seed", 1001))
            profile = str(job.get("profile", "control"))
            if res.get("kind") == "control":
                profile = "control"
            # Exclude arms outside the 6-class 9-feature feature schema:
            # - `ipproto` (RFC 2784 GRE proto=47, 800 pps): handled at Stage S0 (W_DROP_PROTO);
            #   labeling it Normal (0) would contaminate normal traffic boundaries.
            # - `tcpack` (RFC 9293 bare-ACK flags=0x10): Feature 3 (`syn_count`, bpf/amod.h)
            #   strictly counts `(flags & 0x12) == 0x02` per RFC 4987, so bare-ACK belongs to E13 W_CHALLENGE.
            # - `udpslow` (60 pps sub-floor spoofed UDP): below flash benign UDP (80 pps), so excluding
            #   across both calibrate and lapis avoids mixing sub-floor attack seconds with Normal (0).
            if arm in ("ipproto", "tcpack", "udpslow"):
                continue
            target_lbl = PROFILE_TO_PROPOSAL_LABEL.get(profile, 0)

            offset_ns = int(res.get("clock", {}).get("offset_ns", 0))
            c_start = cli.get("start_ns") if "start_ns" in cli else cli.get("reflection", {}).get("start_ns", 0)
            c_end = cli.get("end_ns") if "end_ns" in cli else cli.get("reflection", {}).get("end_ns", 0)
            stim_start_wall = int(c_start) - offset_ns if c_start else None
            stim_end_wall = int(c_end) - offset_ns if c_end else None

            # 1. Calibrate phase ingress.pcap (pass-1 without LAPIS):
            #    For attack arms, label active stimulus seconds with target_lbl using calibrate-client.json.
            if cal_path.exists():
                cal_cli_path = jdir / "calibrate-client.json"
                cal_cli = json.loads(cal_cli_path.read_text()) if cal_cli_path.exists() else {}
                cal_start = cal_cli.get("start_ns") if "start_ns" in cal_cli else cal_cli.get("reflection", {}).get("start_ns", 0)
                cal_end = cal_cli.get("end_ns") if "end_ns" in cal_cli else cal_cli.get("reflection", {}).get("end_ns", 0)
                cal_stim_start = int(cal_start) - offset_ns if cal_start else None
                cal_stim_end = int(cal_end) - offset_ns if cal_end else None
                all_rows.extend(
                    extract_9feat_windows_from_pcap(
                        cal_path,
                        target_label=target_lbl,
                        stim_start_wall_ns=cal_stim_start,
                        stim_end_wall_ns=cal_stim_end,
                        scenario_id=f"{campaign_tag}/{jdir.name}/calibrate",
                        arm=f"calibrate_{arm}",
                        seed=seed,
                    )
                )

            # 2. Lapis phase ingress.pcap (stimulus + background)
            if ing_path.exists():
                all_rows.extend(
                    extract_9feat_windows_from_pcap(
                        ing_path,
                        target_label=target_lbl,
                        stim_start_wall_ns=stim_start_wall,
                        stim_end_wall_ns=stim_end_wall,
                        scenario_id=f"{campaign_tag}/{jdir.name}/lapis",
                        arm=arm,
                        seed=seed,
                    )
                )
    return all_rows


def write_9feat_csv(out_path: pathlib.Path, rows: List[dict]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = ["timestamp_sec"] + FEATURE_COLS + ["label", "scenario_id", "arm", "seed"]
    with out_path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        for r in rows:
            w.writerow([
                r["timestamp_sec"],
                r["packet_rate"],
                r["byte_rate"],
                r["arp_count"],
                r["syn_count"],
                r["udp_count"],
                r["icmp_count"],
                r["dns_count"],
                r["avg_packet_size"],
                r["unique_src_ip"],
                r["label"],
                r["scenario_id"],
                r["arm"],
                r["seed"],
            ])


def main() -> int:
    ap = argparse.ArgumentParser(description="Proposal 9-Feature 1s Window Extractor from Raw PCAPs")
    ap.add_argument(
        "--runs-dir",
        nargs="+",
        default=None,
        help="Campaign directories containing calibrate/ingress.pcap and lapis/ingress.pcap",
    )
    ap.add_argument("--from-pcap", help="Optional standalone .pcap file")
    ap.add_argument("--pcap-label", type=int, default=0, help="Target label (0..5) for --from-pcap")
    ap.add_argument(
        "--out-csv",
        default="/home/fxz/lapis/ml_proposal/data/dataset_campaign_9feat_1s.csv",
        help="Output 9-feature CSV path",
    )
    args = ap.parse_args()

    out_path = pathlib.Path(args.out_csv)
    if args.from_pcap:
        p = pathlib.Path(args.from_pcap)
        rows = extract_9feat_windows_from_pcap(
            p, target_label=args.pcap_label, scenario_id=p.stem, arm=p.stem,
            protected_ip=None, gateway_ip=None,
        )
        write_9feat_csv(out_path, rows)
        print(f"[pcap_to_9feat] Extracted {len(rows)} 1s windows from {p} -> {out_path}")
        return 0

    raw_dirs = args.runs_dir
    if not raw_dirs:
        raw_dirs = ["/home/fxz/lapis/runs-20261113-100937", "/home/fxz/lapis/runs-20261113-063550"]
        print(f"[WARN] No --runs-dir given; using default {raw_dirs}", file=sys.stderr)
    rdirs = [pathlib.Path(d) for d in raw_dirs if pathlib.Path(d).exists()]
    rows = extract_campaign_9feat(rdirs)
    if not rows:
        print("[pcap_to_9feat] ERROR: extracted 0 9-feature windows (no PCAPs found?); refusing to overwrite CSV.", file=sys.stderr)
        return 1
    write_9feat_csv(out_path, rows)

    print(f"[pcap_to_9feat] Extracted {len(rows)} 9-feature 1s windows from {[d.name for d in rdirs]} -> {out_path}")
    for lbl in range(6):
        cnt = sum(1 for r in rows if r["label"] == lbl)
        print(f"  Label {lbl} ({CLASS_NAMES[lbl]:<18}): {cnt:5d} windows")
    return 0


if __name__ == "__main__":
    sys.exit(main())


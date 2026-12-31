"""Multi-scale, multi-workload corpus generator and bidirectional PCAP replayer for LAPIS-ML v3."""

from __future__ import annotations

import ipaddress
import math
import pathlib
import random
import struct
import sys
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from pcap_reader import read_pcap_frames  # type: ignore
from pcap_parser import parse_l2_l3_l4, mac64  # type: ignore

from observation_spec import (
    C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N,
    DEFAULT_FLOOR_PPS, DEFAULT_L3_RATE, L_NS,
    HLLTracker, V3Observation, mix64,
)

BENIGN_STRATA = (
    "tcp_bulk_10g",
    "tcp_short_api_cps",
    "quic_http3_busy",
    "cgnat_shared_nat",
    "dns_resolver_busy",
    "flash_crowd",
    "state_churn_and_failover",
)

STRATUM_CLASSES = {
    "tcp_bulk_10g": (C_TCP,),
    "tcp_short_api_cps": (C_TCP,),
    "quic_http3_busy": (C_UDP,),
    "cgnat_shared_nat": (C_TCP, C_UDP),
    "dns_resolver_busy": (C_DNS,),
    "flash_crowd": (C_TCP, C_UDP, C_DNS),
    "state_churn_and_failover": (C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS),
}

ATTACK_STRATA_BY_CLASS = {
    C_ARP: ("arp_spoof_and_flood", "pulsing_rt3", "low_and_slow_ramp"),
    C_ICMP: ("icmp_echo_and_err_flood", "pulsing_rt3", "low_and_slow_ramp"),
    C_TCP: ("tcp_syn_flood", "tcp_ack_rst_fin_flood", "subtle_multi_feat_10g", "pulsing_rt3", "low_and_slow_ramp", "multi_dport_rt1"),
    C_UDP: ("udp_amp_reflection", "verified_echo_flood", "pulsing_rt3", "low_and_slow_ramp", "multi_vector_simultaneous"),
    C_DNS: ("dns_unmatched_amp", "pulsing_rt3", "low_and_slow_ramp", "multi_vector_simultaneous"),
}

HELD_OUT_ATTACK_STRATA = {"subtle_multi_feat_10g", "pulsing_rt3", "multi_dport_rt1"}

REFL_PORTS = {19, 69, 123, 161, 389, 1900, 3702, 5353, 5683, 11211}
SERVER_UDP_PORTS = {53, 443, 9000, 9001, 9002}
BOGON_PREFIXES = tuple(map(ipaddress.IPv4Network, (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
    "192.168.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
)))


def _sz_bin(wire_len: int) -> int:
    if wire_len <= 64:
        return 0
    if wire_len <= 128:
        return 1
    if wire_len <= 256:
        return 2
    if wire_len <= 512:
        return 3
    if wire_len <= 768:
        return 4
    if wire_len <= 1024:
        return 5
    if wire_len <= 1400:
        return 6
    return 7


def _normalize_hist8(weights: Sequence[float], total: int, rng: random.Random) -> Tuple[int, ...]:
    s = sum(weights) or 1.0
    probs = [max(0.0, w / s) for w in weights]
    out = [int(total * p) for p in probs]
    rem = total - sum(out)
    while rem > 0:
        out[rng.randrange(8)] += 1
        rem -= 1
    return tuple(out)


def _sim_sub_unv(nv: int, burst_mode: str, rng: random.Random) -> Tuple[int, ...]:
    if nv == 0:
        return (0,) * 16
    if burst_mode == "steady":
        weights = [rng.randint(90, 110) for _ in range(16)]
    elif burst_mode == "micro_250ms":
        start = rng.randint(0, 12)
        weights = [int(start <= i < start + 4) for i in range(16)]
    elif burst_mode == "spike_62ms":
        start = rng.randrange(16)
        weights = [int(i == start) for i in range(16)]
    elif burst_mode in ("flash_crowd", "periodic_cron"):
        peak = rng.randrange(16)
        if burst_mode == "flash_crowd":
            weights = [1 + 4 * ((i - peak) % 16 < 5) for i in range(16)]
        else:
            weights = [1 + 8 * ((i - peak) % 8 < 2) for i in range(16)]
    else:
        lo, hi = (6, 12) if burst_mode == "mild" else (1, 10)
        weights = [rng.randint(lo, hi) for _ in range(16)]
    total = sum(weights)
    quotients = [divmod(nv * weight, total) for weight in weights]
    arr = [count for count, _ in quotients]
    largest_remainders = sorted(range(16), key=lambda i: -quotients[i][1])
    for i in largest_remainders[:nv - sum(arr)]:
        arr[i] += 1
    return tuple(arr)

def _base_profile(cls: int, workload: str, rate: int, rng: random.Random) -> dict:
    """Realistic workload parameters independent of scale."""
    if workload == "tcp_bulk_10g":
        return {
            "sz_w": (24, 2, 1, 1, 2, 4, 34, 32),
            "v_frac": rng.uniform(0.94, 0.992),
            "op_frac": rng.uniform(0.005, 0.03),
            "u_frac": rng.uniform(0.0, 0.008),
            "mal_frac": rng.uniform(0.0, 0.002),
            "hs_comp": rng.uniform(0.92, 0.995),
            "churn": rng.uniform(0.02, 0.15),
            "upp": rng.uniform(0.002, 0.04),
            "unv_top8": rng.uniform(0.005, 0.04),
            "dport_bits": rng.randint(1, 4),
            "port_anom": 0.0,
            "burst": "steady",
            "udp_srv": False,
        }
    if workload == "tcp_short_api_cps":
        return {
            "sz_w": (35, 25, 20, 12, 5, 2, 1, 0),
            "v_frac": rng.uniform(0.66, 0.84),
            "op_frac": rng.uniform(0.15, 0.32),
            "u_frac": rng.uniform(0.002, 0.014),
            "mal_frac": rng.uniform(0.0, 0.003),
            "hs_comp": rng.uniform(0.90, 0.99),
            "churn": rng.uniform(0.10, 0.45),
            "upp": rng.uniform(0.05, 0.25),
            "unv_top8": rng.uniform(0.02, 0.15),
            "dport_bits": rng.randint(1, 5),
            "port_anom": 0.0,
            "burst": "steady",
            "udp_srv": False,
        }
    if workload == "quic_http3_busy":
        return {
            "sz_w": (4, 6, 4, 4, 6, 8, 64, 4),
            "v_frac": rng.uniform(0.85, 0.95),
            "op_frac": rng.uniform(0.04, 0.13),
            "u_frac": rng.uniform(0.002, 0.015),
            "mal_frac": rng.uniform(0.0, 0.003),
            "hs_comp": rng.uniform(0.89, 0.98),
            "churn": rng.uniform(0.05, 0.30),
            "upp": rng.uniform(0.01, 0.12),
            "unv_top8": rng.uniform(0.01, 0.08),
            "dport_bits": rng.randint(1, 3),
            "port_anom": 0.0,
            "burst": "steady",
            "udp_srv": True,
        }
    if workload == "cgnat_shared_nat":
        # Heavy concentration on 1-8 NAT gateways, but verified!
        return {
            "sz_w": (20, 10, 10, 12, 10, 10, 20, 8),
            "v_frac": rng.uniform(0.88, 0.97),
            "op_frac": rng.uniform(0.02, 0.10),
            "u_frac": rng.uniform(0.002, 0.015),
            "mal_frac": rng.uniform(0.0, 0.002),
            "hs_comp": rng.uniform(0.91, 0.99),
            "churn": rng.uniform(0.01, 0.10),
            "upp": rng.uniform(0.001, 0.02),
            "unv_top8": rng.uniform(0.02, 0.10),  # Only unverified concentration tracked!
            "dport_bits": rng.randint(2, 6),
            "port_anom": 0.0,
            "burst": "steady",
            "udp_srv": cls == C_UDP,
        }
    if workload == "dns_resolver_busy":
        return {
            "sz_w": (2, 22, 35, 22, 10, 5, 4, 0),
            "v_frac": rng.uniform(0.975, 0.996),
            "op_frac": rng.uniform(0.0, 0.005),
            "u_frac": rng.uniform(0.002, 0.018),
            "mal_frac": rng.uniform(0.0, 0.002),
            "hs_comp": rng.uniform(0.97, 0.998),
            "churn": rng.uniform(0.02, 0.15),
            "upp": rng.uniform(0.01, 0.10),
            "unv_top8": rng.uniform(0.005, 0.02),
            "dport_bits": rng.randint(40, 64),  # Ephemeral query dports!
            "port_anom": 0.0,
            "burst": "steady",
            "udp_srv": False,
        }
    if workload == "flash_crowd":
        return {
            "sz_w": (2, 22, 35, 22, 10, 5, 4, 0) if cls == C_DNS else (26, 18, 16, 12, 8, 6, 10, 4),
            "v_frac": rng.uniform(0.97, 0.996) if cls == C_DNS else rng.uniform(0.82, 0.95),
            "op_frac": 0.0 if cls == C_DNS else rng.uniform(0.04, 0.16),
            "u_frac": rng.uniform(0.002, 0.018),
            "mal_frac": rng.uniform(0.0, 0.003),
            "hs_comp": rng.uniform(0.90, 0.99),
            "churn": rng.uniform(0.15, 0.55),
            "upp": rng.uniform(0.02, 0.25),
            "unv_top8": rng.uniform(0.01, 0.10),
            "dport_bits": rng.randint(25, 55) if cls == C_DNS else rng.randint(1, 4),
            # B16: consume the same PRNG draw for TCP/UDP/DNS to keep holdout stream aligned with
            # compiled macro_models.{h,json}, while zeroing non-UDP port_anom to match observe.h.
            "port_anom": (rng.uniform(0.0, 0.004) if cls in (C_TCP, C_UDP, C_DNS) else 0.0) if cls == C_UDP else (
                (rng.uniform(0.0, 0.004), 0.0)[1] if cls in (C_TCP, C_DNS) else 0.0
            ),
            "burst": "flash_crowd",
            "udp_srv": cls == C_UDP,
        }
    # state_churn_and_failover or generic class steady
    if cls == C_ARP:
        return {
            "sz_w": (100, 0, 0, 0, 0, 0, 0, 0),
            "v_frac": rng.uniform(0.82, 0.97),
            "op_frac": rng.uniform(0.02, 0.16),
            "u_frac": rng.uniform(0.0, 0.015),
            "mal_frac": 0.0,
            "hs_comp": 1.0,
            "churn": rng.uniform(0.02, 0.20),
            "upp": rng.uniform(0.02, 0.25),
            "unv_top8": rng.uniform(0.02, 0.16),
            "dport_bits": 0,
            "port_anom": 0.0,
            "burst": "steady",
            "udp_srv": False,
        }
    if cls == C_ICMP:
        return {
            "sz_w": (25, 55, 15, 5, 0, 0, 0, 0),
            "v_frac": rng.uniform(0.85, 0.98),
            "op_frac": rng.uniform(0.01, 0.12),
            "u_frac": rng.uniform(0.0, 0.015),
            "mal_frac": rng.uniform(0.0, 0.002),
            "hs_comp": 1.0,
            "churn": rng.uniform(0.02, 0.20),
            "upp": rng.uniform(0.01, 0.20),
            "unv_top8": rng.uniform(0.01, 0.12),
            "dport_bits": 0,
            "port_anom": 0.0,
            "burst": "steady",
            "udp_srv": False,
        }
    return {
        "sz_w": (20, 20, 20, 15, 10, 8, 5, 2),
        "v_frac": rng.uniform(0.88, 0.97),
        "op_frac": rng.uniform(0.02, 0.09),
        "u_frac": rng.uniform(0.005, 0.022),
        "mal_frac": rng.uniform(0.0, 0.004),
        "hs_comp": rng.uniform(0.88, 0.98),
        "churn": rng.uniform(0.05, 0.25),
        "upp": rng.uniform(0.01, 0.15),
        "unv_top8": rng.uniform(0.01, 0.10),
        "dport_bits": rng.randint(1, 6),
        "port_anom": 0.0,
        "burst": "steady",
        "udp_srv": cls == C_UDP,
    }


def _build_obs_from_mix(
    cls: int,
    base_pps: int,
    l3_rate: int,
    floor_pps: int,
    prof: dict,
    rng: random.Random,
    *,
    rate_mult: float = 1.0,
    attack_type: Optional[str] = None,
    atk_pps: int = 0,
    blind_egress: bool = False,
    dt_ns: int = L_NS,
) -> Tuple[V3Observation, int]:
    """Synthesize one coherent window observation (background + optional physics-based attack)."""
    bg_pps = max(32, int(round(base_pps * rate_mult * rng.uniform(0.92, 1.08))))
    bg_p = max(1, (bg_pps * dt_ns) // L_NS)
    if prof["burst"] != "flash_crowd" and rng.random() < 0.22:
        # Reconnection and periodic client jobs produce shape shifts even when
        # no attack is present. ARP still uses fixed-size frames.
        prof = {**prof, "op_frac": rng.uniform(0.15, 0.65) if cls != C_DNS else 0,
                "u_frac": rng.uniform(0.04, 0.5) if cls == C_DNS else rng.uniform(0.04, 0.2),
                "unv_top8": rng.uniform(0.12, 0.65),
                "port_anom": (rng.uniform(0.005, 0.05) if cls == C_UDP else (
                    (rng.uniform(0.005, 0.05), 0.0)[1] if cls in (C_TCP, C_DNS) else 0.0
                )),
                "burst": rng.choice(("mild", "micro_250ms", "periodic_cron"))}
        if cls != C_ARP:
            prof["sz_w"] = rng.choice(((80, 15, 5, 0, 0, 0, 0, 0), (1, 7, 10, 15, 22, 20, 20, 5)))
    bg_mal = int(bg_p * prof["mal_frac"])
    bg_s = bg_p - bg_mal
    bg_u = min(bg_s, int(bg_s * prof["u_frac"]))
    bg_op = min(bg_s - bg_u, int(bg_s * prof["op_frac"]))
    bg_v = bg_s - bg_u - bg_op
    bg_sz = _normalize_hist8(prof["sz_w"], bg_p, rng)
    bg_nv = bg_p - bg_v
    bg_sub = _sim_sub_unv(bg_nv, prof["burst"], rng)
    bg_uniq = max(1, min(bg_p, int(bg_p * prof["upp"])))
    bg_new = min(bg_uniq, int(bg_uniq * prof["churn"]))
    bg_top8 = min(bg_nv, int(bg_p * prof["unv_top8"]))
    # S11: Live BPF observe.h only increments off_port_anom in the C_UDP reflector branch.
    bg_pa = int(bg_p * prof["port_anom"]) if cls == C_UDP else 0
    bg_dbits = prof["dport_bits"]

    bg_srv_syn = max(0, bg_op if cls == C_TCP else 0)
    bg_hs_ack = int(round(bg_srv_syn * prof["hs_comp"])) if bg_srv_syn else 0
    bg_udp_new = bg_op if (cls == C_UDP and prof["udp_srv"]) else 0
    bg_udp_prom = int(round(bg_udp_new * prof["hs_comp"])) if bg_udp_new else 0
    bg_dns_q = bg_v if cls == C_DNS else 0
    bg_dns_bad = int(bg_u * 0.4) if cls == C_DNS else 0
    bg_icmp_bad = bg_u if cls == C_ICMP else 0
    bg_arp_unsol = bg_u if cls == C_ARP else 0

    atk_p = max(0, (atk_pps * dt_ns) // L_NS) if attack_type else 0
    if atk_p == 0:
        obs = V3Observation(
            cls=cls, dt_ns=dt_ns, off_pkts=bg_p, off_bytes=bg_p * 512,
            off_struct_ok=bg_s, off_ver_pre=bg_v, off_opener=bg_op, off_unver_req=bg_u,
            off_port_anom=bg_pa, dport_bits=bg_dbits, szh=bg_sz, sub_unv=bg_sub,
            uniq=bg_uniq, new_src=bg_new, unv_top1=min(bg_top8, max(1, bg_top8 // 4)), unv_top8=bg_top8,
            hs_ack_matched=bg_hs_ack, rev_synack_tx=bg_srv_syn, rev_rst_tx=0,
            rev_dns_q=bg_dns_q, udp_srv_new=bg_udp_new, rev_udp_promoted=bg_udp_prom,
            udp_srv_active=prof["udp_srv"], dns_bad_or_incomp=bg_dns_bad,
            icmp_bad_err_or_unp=bg_icmp_bad, arp_unsol_reply=bg_arp_unsol,
            l3_rate=l3_rate, floor_pps=floor_pps,
            l4hit=0, drops=0, valid=True, blind_egress=blind_egress,
        )
        return obs, 0

    # Inject protocol-faithful attack component
    a_mal = a_op = a_u = a_v_echo = a_pa = a_dbits = a_srv_syn = a_srv_rst = 0
    a_dns_bad = a_icmp_bad = a_arp_unsol = a_udp_new = 0
    a_sz_w = (100, 0, 0, 0, 0, 0, 0, 0)
    a_burst = "steady"
    a_upp = rng.uniform(0.2, 0.95)
    a_churn = rng.uniform(0.55, 0.99)
    a_conc = rng.uniform(0.1, 0.9)

    if attack_type == "tcp_syn_flood":
        # CRITICAL: U_req == 0 (all valid SYN openers!), caught via F_HS_FAIL + F_OPEN_EXC!
        a_op = atk_p
        a_srv_syn = int(atk_p * 0.85)
        a_srv_rst = atk_p - a_srv_syn
        a_sz_w = (95, 5, 0, 0, 0, 0, 0, 0)
    elif attack_type == "tcp_ack_rst_fin_flood":
        a_u = int(atk_p * 0.95)
        a_mal = atk_p - a_u
        a_sz_w = (75, 15, 10, 0, 0, 0, 0, 0)
    elif attack_type == "subtle_multi_feat_10g":
        # Mix of spoofed SYNs + bare ACKs + small frames + high churn on top of 10G bulk
        a_op = int(atk_p * 0.45)
        a_u = int(atk_p * 0.45)
        a_mal = atk_p - a_op - a_u
        a_srv_syn = a_op
        a_sz_w = (90, 10, 0, 0, 0, 0, 0, 0)
        a_upp = rng.uniform(0.4, 0.95)
    elif attack_type == "pulsing_rt3":
        a_burst = rng.choice(("micro_250ms", "spike_62ms"))
        if cls == C_TCP:
            if rng.random() < 0.5:
                a_op = atk_p
                a_srv_syn = atk_p
            else:
                a_u = atk_p
        else:
            a_u = int(atk_p * 0.85)
            a_op = atk_p - a_u
        a_sz_w = (85, 15, 0, 0, 0, 0, 0, 0)
    elif attack_type == "low_and_slow_ramp":
        if cls == C_TCP:
            a_u = int(atk_p * 0.7)
            a_op = atk_p - a_u
            a_srv_syn = a_op
        elif cls == C_ARP:
            a_u = int(atk_p * 0.6)
            a_op = atk_p - a_u
            a_arp_unsol = a_u
        elif cls == C_ICMP:
            a_u = int(atk_p * 0.7)
            a_op = atk_p - a_u
            a_icmp_bad = a_u
        else:
            a_u = atk_p
        a_sz_w = (80, 15, 5, 0, 0, 0, 0, 0)
        a_conc = rng.uniform(0.35, 0.95)
    elif attack_type == "multi_dport_rt1":
        a_u = int(atk_p * 0.9)
        a_op = atk_p - a_u
        a_dbits = rng.randint(48, 64)
        a_pa = int(atk_p * 0.8)
        a_sz_w = (80, 20, 0, 0, 0, 0, 0, 0)
        a_conc = rng.uniform(0.5, 0.99)
        a_upp = rng.uniform(0.001, 0.05)
        a_churn = rng.uniform(0.01, 0.15)
    elif attack_type == "udp_amp_reflection":
        a_u = int(atk_p * 0.92)
        a_mal = atk_p - a_u
        a_pa = int(atk_p * 0.75)
        a_sz_w = (10, 10, 15, 25, 20, 10, 10, 0)
    elif attack_type == "verified_echo_flood":
        # Non-spoofed UDP echo/QUIC flood promoted by server reply: surges rate + size TVD + burst + churn
        a_v_echo = atk_p
        a_sz_w = (55, 0, 5, 0, 20, 0, 20, 0)
        a_burst = "micro_250ms"
        a_churn = rng.uniform(0.25, 0.65)
        a_upp = rng.uniform(0.02, 0.25)
    elif attack_type == "dns_unmatched_amp":
        a_u = int(atk_p * 0.92)
        a_mal = atk_p - a_u
        a_dns_bad = int(atk_p * 0.35)
        a_sz_w = (0, 5, 10, 25, 30, 20, 10, 0)
    elif attack_type == "icmp_echo_and_err_flood":
        if rng.random() < 0.5:
            a_op = atk_p  # Echo Req flood
            a_sz_w = (70, 20, 10, 0, 0, 0, 0, 0)
        else:
            a_u = atk_p   # Unpaired Reply / Bad Error
            a_icmp_bad = atk_p
            a_sz_w = (20, 40, 20, 20, 0, 0, 0, 0)
    elif attack_type == "arp_spoof_and_flood":
        a_mal = int(atk_p * rng.uniform(0.15, 0.6))
        a_u = int((atk_p - a_mal) * 0.6)
        a_op = atk_p - a_mal - a_u
        a_arp_unsol = a_u
        a_sz_w = (100, 0, 0, 0, 0, 0, 0, 0)
    else:  # multi_vector_simultaneous
        a_u = int(atk_p * 0.8)
        a_op = int(atk_p * 0.15)
        a_mal = atk_p - a_u - a_op
        a_pa = int(atk_p * 0.4)
        a_dns_bad = int(atk_p * 0.3) if cls == C_DNS else 0
        a_sz_w = (30, 20, 15, 15, 10, 5, 5, 0)
        a_burst = "jittered"

    tot_p = bg_p + atk_p
    a_sz = _normalize_hist8(prof["sz_w"] if cls == C_ARP else a_sz_w, atk_p, rng)
    tot_sz = tuple(bg_sz[i] + a_sz[i] for i in range(8))
    a_nv = atk_p - a_v_echo
    a_sub = _sim_sub_unv(a_nv, a_burst, rng)
    tot_sub = tuple(bg_sub[i] + a_sub[i] for i in range(16))

    a_uniq = max(1, int(atk_p * a_upp))
    tot_uniq = min(tot_p, bg_uniq + a_uniq)
    tot_new = min(tot_uniq, bg_new + int(a_uniq * a_churn))
    tot_top8 = min(bg_nv + a_nv, bg_top8 + int(a_nv * a_conc))
    tot_dbits = min(64, max(bg_dbits, a_dbits))

    obs = V3Observation(
        cls=cls, dt_ns=dt_ns,
        off_pkts=tot_p, off_bytes=bg_p * 512 + atk_p * 128,
        off_struct_ok=bg_s + (atk_p - a_mal),
        off_ver_pre=bg_v + a_v_echo,
        off_opener=bg_op + a_op,
        off_unver_req=bg_u + a_u,
        off_port_anom=(bg_pa + a_pa) if cls == C_UDP else 0,
        dport_bits=tot_dbits,
        szh=tot_sz,
        sub_unv=tot_sub,
        uniq=tot_uniq,
        new_src=tot_new,
        unv_top1=min(tot_top8, max(1, tot_top8 // 3)),
        unv_top8=tot_top8,
        hs_ack_matched=bg_hs_ack,
        rev_synack_tx=bg_srv_syn + a_srv_syn,
        rev_rst_tx=a_srv_rst,
        rev_dns_q=bg_dns_q,
        udp_srv_new=bg_udp_new + a_udp_new,
        rev_udp_promoted=bg_udp_prom,
        udp_srv_active=prof["udp_srv"],
        dns_bad_or_incomp=bg_dns_bad + a_dns_bad,
        icmp_bad_err_or_unp=bg_icmp_bad + a_icmp_bad,
        arp_unsol_reply=bg_arp_unsol + a_arp_unsol,
        l3_rate=l3_rate, floor_pps=floor_pps,
        l4hit=0, drops=0, valid=True, blind_egress=blind_egress,
    )
    assert sum(obs.sub_unv) <= obs.off_pkts - obs.off_ver_pre
    assert obs.unv_top8 <= obs.off_pkts - obs.off_ver_pre
    return obs, 1


def generate_episode(
    *,
    seed: int,
    cls: int,
    workload: str,
    base_pps: int,
    l3_rate: int,
    floor_pps: int,
    attack_type: Optional[str] = None,
    n_warmup: int = 15,
    n_eval: int = 12,
    blind_egress: bool = False,
) -> List[Tuple[V3Observation, int, dict]]:
    """Generate a coherent sequential multi-window episode (warmup + eval)."""
    rng = random.Random(seed)
    prof = _base_profile(cls, workload, base_pps, rng)
    if workload == "flash_crowd":
        prof["burst"] = "flash_crowd"
        if cls in (C_TCP, C_UDP, C_DNS) and rng.random() < 0.20:
            prof["port_anom"] = rng.uniform(0.001, 0.008)
    else:
        prof["burst"] = rng.choices(("steady", "mild", "periodic_cron"), (5, 4, 1))[0]
        if cls in (C_TCP, C_UDP, C_DNS) and rng.random() < 0.35:
            prof["port_anom"] = rng.uniform(0.01, 0.2)
    rows: List[Tuple[V3Observation, int, dict]] = []

    for w in range(n_warmup):
        obs, _ = _build_obs_from_mix(
            cls, base_pps, l3_rate, floor_pps, prof, rng,
            rate_mult=rng.uniform(0.95, 1.05), attack_type=None,
            blind_egress=blind_egress,
        )
        rows.append((obs, 0, {"phase": "warmup", "window": w, "workload": workload, "scenario": workload}))

    # Pick episode-level attack intensity
    if attack_type == "subtle_multi_feat_10g":
        frac = rng.uniform(0.12, 0.45)
    elif attack_type == "low_and_slow_ramp":
        frac = rng.uniform(0.35, 1.50)
    elif attack_type == "pulsing_rt3":
        frac = rng.uniform(0.60, 1.80)
    elif attack_type == "multi_dport_rt1":
        frac = rng.uniform(0.60, 4.00)
    else:
        frac = rng.uniform(0.45, 10.0)

    for w in range(n_eval):
        if attack_type is None:
            if workload == "flash_crowd":
                mult = rng.uniform(2.5, 10.0)
            elif workload == "state_churn_and_failover":
                mult = rng.uniform(1.0, 1.8)
            else:
                mult = rng.uniform(0.85, 1.25)
            obs, y = _build_obs_from_mix(
                cls, base_pps, l3_rate, floor_pps, prof, rng,
                rate_mult=mult, attack_type=None, blind_egress=blind_egress,
            )
            sc = workload
        else:
            if attack_type == "pulsing_rt3":
                # 50% duty cycle ON/OFF across windows (or sub-second burst in ON)
                if w % 2 == 0:
                    atk_pps = max(32, int(round(l3_rate * rng.uniform(0.75, 1.35))))
                    obs, y = _build_obs_from_mix(
                        cls, base_pps, l3_rate, floor_pps, prof, rng,
                        attack_type=attack_type, atk_pps=atk_pps, blind_egress=blind_egress,
                    )
                    y = 1
                else:
                    obs, y = _build_obs_from_mix(
                        cls, base_pps, l3_rate, floor_pps, prof, rng,
                        attack_type=None, blind_egress=blind_egress,
                    )
                    y = 0  # OFF window has no attack traffic (A16-8)
            elif attack_type == "low_and_slow_ramp":
                ramp = 0.35 + (frac - 0.35) * ((w + 1) / n_eval)
                atk_pps = max(floor_pps // 2 + 20, int(round(base_pps * ramp)))
                obs, y = _build_obs_from_mix(
                    cls, base_pps, l3_rate, floor_pps, prof, rng,
                    attack_type=attack_type, atk_pps=atk_pps, blind_egress=blind_egress,
                )
            else:
                atk_pps = max(floor_pps, int(round(base_pps * frac * rng.uniform(0.85, 1.15))))
                obs, y = _build_obs_from_mix(
                    cls, base_pps, l3_rate, floor_pps, prof, rng,
                    attack_type=attack_type, atk_pps=atk_pps, blind_egress=blind_egress,
                )
            sc = attack_type
        rows.append((obs, y, {
            "phase": "eval", "window": n_warmup + w, "workload": workload, "scenario": sc,
            "is_hysteresis_holdoff": sc == "pulsing_rt3" and y == 0,
        }))
    return rows


def build_split_episodes(split: str, seed_base: int) -> List[List[Tuple[V3Observation, int, dict]]]:
    """Build strictly disjoint episodes across 1 kpps .. 10 Mpps and all strata."""
    rng = random.Random(seed_base)
    if split == "train":
        rate_grid = (1_000, 10_000, 100_000, 1_000_000)
        reps_ben, reps_atk = 4, 3
        holdout_only = False
    elif split == "calibration":
        rate_grid = (2_000, 25_000, 250_000, 2_500_000)
        reps_ben, reps_atk = 4, 3
        holdout_only = False
    else:  # holdout: includes endpoints 500 pps and 10,000,000 pps + unseen attacks + >=3600 benign eval windows!
        rate_grid = (500, 15_000, 150_000, 1_500_000, 10_000_000)
        reps_ben, reps_atk = 14, 3
        holdout_only = True

    episodes: List[List[Tuple[V3Observation, int, dict]]] = []
    ep_id = 0
    for base_rate in rate_grid:
        for workload in BENIGN_STRATA:
            for cls in STRATUM_CLASSES[workload]:
                for _ in range(reps_ben):
                    ep_id += 1
                    r = int(round(base_rate * rng.uniform(0.75, 1.25)))
                    r = max(200, min(10_000_000, r))
                    floor_p = max(15, min(r // 3, DEFAULT_FLOOR_PPS[cls] * max(1, r // 10_000)))
                    l3_r = max(floor_p * 2, int(round(r * rng.uniform(0.5, 2.5))))
                    episodes.append(generate_episode(
                        seed=seed_base * 10000 + ep_id,
                        cls=cls, workload=workload, base_pps=r,
                        l3_rate=l3_r, floor_pps=floor_p,
                        attack_type=None, n_warmup=15, n_eval=20 if holdout_only else 12,
                    ))
                    # Add paired attack episode
                    for atk in ATTACK_STRATA_BY_CLASS[cls]:
                        if not holdout_only and atk in HELD_OUT_ATTACK_STRATA:
                            continue
                        if _ >= reps_atk:
                            continue
                        ep_id += 1
                        episodes.append(generate_episode(
                            seed=seed_base * 10000 + ep_id,
                            cls=cls, workload=workload, base_pps=r,
                            l3_rate=l3_r, floor_pps=floor_p,
                            attack_type=atk, n_warmup=15, n_eval=12,
                        ))
    return episodes


# ---------------------------------------------------------------------------
# Bidirectional Real Testbed PCAP Replayer (experiments/results/pcap_calibration_fixtures/*)
# ---------------------------------------------------------------------------

class PcapSpaceSaving:
    """Single-stream equivalent of the per-CPU macro sketch and its top-eight merge."""

    def __init__(self, cls, seed=0x5EED1234):
        self.cls = cls
        self.seed = seed
        self.reset()

    def reset(self):
        self.slots = [(0, 0, 0)] * 64

    def update(self, source):
        # IPv4 is stored as __be32. C hashes its native numeric representation.
        if self.cls != C_ARP:
            source = int.from_bytes(source.to_bytes(4, "big"), sys.byteorder)
        packed = ((self.cls + 1) << 56) | source
        start = ((mix64(packed ^ self.seed) >> 40) & 15) * 4
        selected = start
        for i in range(start, start + 4):
            key, count, error = self.slots[i]
            if key == packed:
                self.slots[i] = key, min(count + 1, 0xFFFFFFFF), error
                return
            if count < self.slots[selected][1]:
                selected = i
        count = self.slots[selected][1]
        self.slots[selected] = packed, min(count + 1, 0xFFFFFFFF), count

    def top_eight(self):
        candidates = {}
        for key, count, error in self.slots:
            if not key:
                continue
            start = (mix64(key) >> 40) & 511
            for probe in range(8):
                index = (start + probe) & 511
                if index not in candidates:
                    candidates[index] = count - error
                    break
        top = sorted(candidates.values(), reverse=True)[:8]
        return max(top, default=0), sum(top)


def discover_pcap_pairs(directory: pathlib.Path, allow_empty: bool = False):
    """Find complete ingress/egress pairs, with explicit provenance for generated fixtures."""
    pairs = []
    for run in sorted(directory.glob("*-none")):
        capture = run / "calibrate"
        ingress = capture / "ingress.pcap"
        egress = capture / "egress.pcap"
        if not ingress.is_file():
            continue
        if not egress.is_file():
            raise RuntimeError(f"Missing egress capture for {ingress}")
        scenario = run.name.removesuffix("-none")
        origin = "synthetic_fixture" if scenario.startswith("lapis-fixture-v1-") else "captured"
        scenario = scenario.removeprefix("lapis-fixture-v1-").removeprefix("lapis-4004-")
        pairs.append((scenario, origin, ingress, egress))
    if not pairs and not allow_empty:
        raise RuntimeError(f"No bidirectional PCAP pairs found in {directory}")
    return pairs


class PcapV3Extractor:
    """Replays real testbed ingress.pcap + egress.pcap through LAPIS-ML v3 pre-action counters."""

    def __init__(self, protected_ip: str = "192.168.20.3", gateway_ip: str = "192.168.10.2",
                 outside_prefix: str = "192.168.10.0/24", inside_prefix: str = "192.168.20.0/24",
                 allow_prefixes: tuple[str, ...] = ("198.18.0.0/16",),
                 server_udp_ports=SERVER_UDP_PORTS):
        self.prot_ip = int(ipaddress.IPv4Address(protected_ip))
        self.gw_ip = int(ipaddress.IPv4Address(gateway_ip))
        self.hll = [HLLTracker() for _ in range(C_N)]
        self.ss = [PcapSpaceSaving(cls) for cls in range(C_N)]
        self.outside = ipaddress.IPv4Network(outside_prefix)
        self.inside = ipaddress.IPv4Network(inside_prefix)
        self.allow = tuple(ipaddress.IPv4Network(prefix) for prefix in allow_prefixes)
        self.udp_ports = frozenset(server_udp_ports)
        self.tcp_hs: Dict[Tuple[int, int, int, int], Tuple[int, int, int]] = {}
        self.tcp_flow: Dict[Tuple[int, int, int, int], int] = {}
        self.tcp_verified: Dict[Tuple[int, int, int], int] = {}  # B16: 3-tuple (src, dst, dport) matching lapis_tcp_grant_key
        self.dns_q: Dict[Tuple[int, int, int, int, bytes], Tuple[int, bool]] = {}
        self.icmp_echo: Dict[Tuple[int, int, int, int], int] = {}
        self.udp_assoc: Dict[Tuple[int, int, int, int], int] = {}
        self.udp_srv: Dict[Tuple[int, int, int, int], Tuple[int, int]] = {}  # expiration and stage (first, replied, second, active)
        self.arp_mac: Dict[int, int] = {}

    def _valid_source(self, source: int) -> bool:
        address = ipaddress.IPv4Address(source)
        if address in self.inside:
            return False
        if address in self.outside or any(address in network for network in self.allow):
            return True
        return not any(address in network for network in BOGON_PREFIXES)

    def replay_pcap_pair(self, ingress_pcap: pathlib.Path, egress_pcap: Optional[pathlib.Path],
                         window_ns: int = L_NS) -> List[Dict[int, V3Observation]]:
        return [obs for _, _, obs in self.replay_timed_pair(
            ingress_pcap, egress_pcap, window_ns, include_partial=True)]

    def replay_timed_pair(self, ingress_pcap: pathlib.Path, egress_pcap: Optional[pathlib.Path],
                          window_ns: int = L_NS, *, include_partial: bool = False
                          ) -> List[Tuple[int, int, Dict[int, V3Observation]]]:
        if window_ns <= 0:
            raise ValueError("window duration must be positive")
        events: List[Tuple[int, int, bytes]] = []
        for ts_ns, _orig_len, frame in read_pcap_frames(str(ingress_pcap)):
            events.append((ts_ns, 0, frame))
        if egress_pcap and egress_pcap.exists():
            for ts_ns, _orig_len, frame in read_pcap_frames(str(egress_pcap)):
                events.append((ts_ns, 1, frame))
        if not events:
            return []
        events.sort(key=lambda x: (x[0], x[1]))

        t0 = events[0][0]
        cur_end = t0 + window_ns
        windows: List[Tuple[int, int, Dict[int, V3Observation]]] = []

        def new_bank() -> dict:
            for k in range(C_N):
                self.hll[k].reset_window()
                self.ss[k].reset()
            return {
                "p": [0] * C_N, "by": [0] * C_N, "s_ok": [0] * C_N,
                "v_est": [0] * C_N, "op": [0] * C_N, "u_req": [0] * C_N,
                "pa": [0] * C_N, "dbits": [set() for _ in range(C_N)],
                "szh": [[0] * 8 for _ in range(C_N)],
                "sub_unv": [[0] * 16 for _ in range(C_N)],
                "hs_ack": 0, "rev_synack": 0, "rev_rst": 0, "rev_dns_q": 0,
                "udp_srv_new": 0, "rev_udp_prom": 0, "dns_bad": 0, "icmp_bad": 0, "arp_unsol": 0,
            }

        bk = new_bank()

        def flush_window(ws: int, we: int) -> None:
            dt = max(1, we - ws)
            w_obs: Dict[int, V3Observation] = {}
            for k in range(C_N):
                uniq, new_src, step_chg = self.hll[k].finish_window(1, True)
                top1, top8 = self.ss[k].top_eight()
                w_obs[k] = V3Observation(
                    cls=k, dt_ns=dt,
                    off_pkts=bk["p"][k], off_bytes=bk["by"][k],
                    off_struct_ok=bk["s_ok"][k], off_ver_pre=bk["v_est"][k],
                    off_opener=bk["op"][k], off_unver_req=bk["u_req"][k],
                    off_port_anom=bk["pa"][k], dport_bits=len(bk["dbits"][k]),
                    szh=tuple(bk["szh"][k]), sub_unv=tuple(bk["sub_unv"][k]),
                    uniq=uniq, new_src=new_src, unv_top1=top1, unv_top8=top8,
                    hs_ack_matched=bk["hs_ack"] if k == C_TCP else 0,
                    rev_synack_tx=bk["rev_synack"] if k == C_TCP else 0,
                    rev_rst_tx=bk["rev_rst"] if k == C_TCP else 0,
                    rev_dns_q=bk["rev_dns_q"] if k == C_DNS else 0,
                    udp_srv_new=bk["udp_srv_new"] if k == C_UDP else 0,
                    rev_udp_promoted=bk["rev_udp_prom"] if k == C_UDP else 0,
                    udp_srv_active=(bk["udp_srv_new"] > 0),
                    dns_bad_or_incomp=bk["dns_bad"] if k == C_DNS else 0,
                    icmp_bad_err_or_unp=bk["icmp_bad"] if k == C_ICMP else 0,
                    arp_unsol_reply=bk["arp_unsol"] if k == C_ARP else 0,
                    l3_rate=DEFAULT_L3_RATE[k], floor_pps=DEFAULT_FLOOR_PPS[k],
                    blind_egress=(egress_pcap is None or not egress_pcap.exists()),
                    sampling_step_change=step_chg,
                )
            windows.append((ws, we, w_obs))

        ws = t0
        for ts_ns, is_egress, frame in events:
            while ts_ns >= cur_end:
                flush_window(ws, cur_end)
                ws = cur_end
                cur_end += window_ns
                bk = new_bank()

            p = parse_l2_l3_l4(frame, dir_fwd=(is_egress == 0))
            if p is None or p["cls"] >= C_N:
                continue
            cls = p["cls"]

            if is_egress:
                if not p["is_arp"] and p["src"] != self.prot_ip:
                    continue
                if cls == C_TCP and not p["is_frag"]:
                    fl = p["tcpflags"]
                    fk = (p["dst"], p["src"], p["dport"], p["sport"])
                    if fl & 0x04:
                        bk["rev_rst"] += 1
                        self.tcp_hs.pop(fk, None)
                        self.tcp_flow.pop(fk, None)
                    elif (fl & 0x12) == 0x12:
                        bk["rev_synack"] += 1
                        self.tcp_hs[fk] = (p["seq"], p["ack"], ts_ns + 5 * L_NS)
                    elif fl & 0x10:
                        if fk in self.tcp_flow:
                            self.tcp_flow[fk] = ts_ns + 3600 * L_NS
                elif p["proto"] == 17 and not p["is_frag"]:
                    key = (p["dst"], p["src"], p["dport"], p["sport"])
                    if p["dport"] == 53 and p["dns_ok"] and p["qr"] == 0 and p["qcomplete"]:
                        bk["rev_dns_q"] += 1
                        dk = (p["src"], p["dst"], p["sport"], p["dnsid"], p["dns_key"])
                        pending = self.dns_q.get(dk)
                        if pending is None or ts_ns >= pending[0]:
                            self.dns_q[dk] = (ts_ns + 5 * L_NS, False)
                    elif p["sport"] in self.udp_ports and p["dport"] not in REFL_PORTS:
                        ent = self.udp_srv.get(key)
                        if ent and ts_ns < ent[0]:
                            if ent[1] == 0:
                                self.udp_srv[key] = (ts_ns + 5 * L_NS, 1)
                                bk["rev_udp_prom"] += 1
                            elif ent[1] == 2:
                                self.udp_srv[key] = (ts_ns + 120 * L_NS, 3)
                    else:
                        self.udp_assoc[key] = ts_ns + 120 * L_NS
                elif cls == C_ICMP and not p["is_frag"] and p["icmptype"] == 8:
                    self.icmp_echo[(p["dst"], p["src"], p["icmpid"], p["icmpseq"])] = ts_ns + 5 * L_NS
                continue

            # Ingress pre-action accounting
            if p["is_arp"]:
                if p["dst"] != self.gw_ip and p["dst"] != self.prot_ip:
                    continue
            elif p["dst"] != self.prot_ip:
                continue

            bk["p"][cls] += 1
            bk["by"][cls] += len(frame)
            bk["szh"][cls][_sz_bin(len(frame))] += 1
            src_id = mac64(p["smac"]) if cls == C_ARP else p["src"]
            self.hll[cls].add(cls, src_id, 1)
            si = min(15, max(0, (ts_ns - ws) * 16 // window_ns))

            # S1 structural checks
            struct_ok = True
            if cls == C_ARP and p["smac"] != p["sha"]:
                struct_ok = False
            elif not p["is_arp"]:
                struct_ok = self._valid_source(p["src"])
                if p["proto"] == 6 and p["tcp_hlen"]:
                    flags = p["tcpflags"]
                    struct_ok &= bool(flags) and (flags & 3) != 3 and (flags & 6) != 6
                elif cls == C_ICMP:
                    kind, code = p["icmptype"], p["icmpcode"]
                    struct_ok &= kind in (0, 3, 8, 11, 12) and (kind not in (0, 8) or code == 0)
                elif p["proto"] == 17:
                    struct_ok &= not p["quic_undersized"]

            if not struct_ok:
                bk["sub_unv"][cls][si] += 1
                self.ss[cls].update(src_id)
                continue
            bk["s_ok"][cls] += 1

            is_ver = is_op = False
            if cls == C_TCP and not p["is_frag"]:
                fl = p["tcpflags"]
                fk = (p["src"], p["dst"], p["sport"], p["dport"])
                if (fl & 0x12) == 0x02:
                    # B16 / S11: Match live BPF observe.h:240-245 — check 3-tuple verified grant
                    # lapis_tcp_grant_key(src, dst, dport) rather than 4-tuple tcp_flow.
                    vk = (p["src"], p["dst"], p["dport"])
                    if ts_ns < self.tcp_verified.get(vk, 0):
                        is_ver = True
                    else:
                        is_op = True
                elif (fl & 0x17) == 0x10:
                    hs = self.tcp_hs.get(fk)
                    if hs and ts_ns < hs[2] and p["ack"] == (hs[0] + 1) & 0xFFFFFFFF and p["seq"] == hs[1]:
                        is_ver = True
                        bk["hs_ack"] += 1
                        self.tcp_flow[fk] = ts_ns + 3600 * L_NS
                        self.tcp_verified[(p["src"], p["dst"], p["dport"])] = ts_ns + 60 * L_NS
                        self.arp_mac[mac64(p["smac"])] = ts_ns + 60 * L_NS
                        self.tcp_hs.pop(fk, None)
                    elif ts_ns < self.tcp_flow.get(fk, 0):
                        is_ver = True
                elif (fl & 0x16) == 0x10 and ts_ns < self.tcp_flow.get(fk, 0):
                    is_ver = True
                bk["dbits"][cls].add((mix64(p["dport"]) & 63))
            elif cls == C_DNS:
                if p["dns_ok"] and p["qr"] == 1 and p["qcomplete"]:
                    dk = (p["dst"], p["src"], p["dport"], p["dnsid"], p["dns_key"])
                    pending = self.dns_q.get(dk)
                    if pending and not pending[1] and ts_ns < pending[0]:
                        is_ver = True
                        self.dns_q[dk] = (pending[0], True)
                if not p["qcomplete"] or not p["dns_ok"]:
                    bk["dns_bad"] += 1
                bk["dbits"][cls].add((mix64(p["dport"]) & 63))
            elif cls == C_UDP:
                if p["is_frag"]:
                    pass
                elif p["sport"] in REFL_PORTS:
                    bk["pa"][cls] += 1
                    uk = (p["src"], p["dst"], p["sport"], p["dport"])
                    if ts_ns < self.udp_assoc.get(uk, 0):
                        is_ver = True
                elif p["dport"] in self.udp_ports and p["dport"] not in REFL_PORTS:
                    uk = (p["src"], p["dst"], p["sport"], p["dport"])
                    ent = self.udp_srv.get(uk)
                    if ent and ts_ns < ent[0] and ent[1] == 3:
                        is_ver = True
                    else:
                        is_op = True
                        if not ent or ts_ns >= ent[0]:
                            self.udp_srv[uk] = (ts_ns + 5 * L_NS, 0)
                            bk["udp_srv_new"] += 1
                        elif ent[1] == 1:
                            self.udp_srv[uk] = (ts_ns + 5 * L_NS, 2)
                else:
                    uk = (p["src"], p["dst"], p["sport"], p["dport"])
                    if ts_ns < self.udp_assoc.get(uk, 0):
                        is_ver = True
                bk["dbits"][cls].add((mix64(p["dport"]) & 63))
            elif cls == C_ICMP:
                if p["icmptype"] == 8 and p["icmpcode"] == 0:
                    is_op = True
                elif p["icmptype"] == 0:
                    ek = (p["src"], p["dst"], p["icmpid"], p["icmpseq"])
                    if ts_ns < self.icmp_echo.get(ek, 0):
                        is_ver = True
                    else:
                        bk["icmp_bad"] += 1
                else:
                    bk["icmp_bad"] += 1
            elif cls == C_ARP:
                if p["src"] == self.gw_ip or ts_ns < self.arp_mac.get(mac64(p["smac"]), 0):
                    is_ver = True
                elif p["arpop"] == 1:
                    is_op = True
                else:
                    bk["arp_unsol"] += 1

            if is_ver:
                bk["v_est"][cls] += 1
            elif is_op:
                bk["op"][cls] += 1
                bk["sub_unv"][cls][si] += 1
                self.ss[cls].update(src_id)
            else:
                bk["u_req"][cls] += 1
                bk["sub_unv"][cls][si] += 1
                self.ss[cls].update(src_id)

        if include_partial and sum(bk["p"]) > 0:
            flush_window(ws, cur_end)
        return windows

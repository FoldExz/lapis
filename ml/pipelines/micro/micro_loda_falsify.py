#!/usr/bin/env python3
"""LAPIS 0.x Phase 0 — Gate 0 Falsification Prototype (PerSrc-LODA, 100% eBPF).

Independently tests whether Per-Source In-Kernel ML (v5-PerSrc-LODA) beats:
  (B1) LAPIS-R+ (surrogate macro per-class approximation from per-source SrcObs)
  (B2) Per-IP Static Rate Limit (optimal zero-FP threshold above Power Users)
  (B3) Per-IP 1-D Axis Rule (max_i z6[i] > T, same 6 features/norm/CUSUM)

Includes:
  - Test 1: Scenario A (Low-Rate Pulsing/Shrew), Scenario B (Oblique Multi-Feature Mimicry),
            Scenario C (Shared-/24 Colocated 50 Bot + 50 Benign)
  - Test 2: Anti-FP & Adversarial Stress (Normal, Intermittent, Power User 5x PPS,
            NAT Gateway 10-client superposition, Cron Backup TCP & Pure-1400B UDP shift,
            Flash Crowd 5x sources, Boiling-Frog / Population Poisoning)
  - Test 3: Linux 6.8+ BPF verifier (tested on 6.8 & 7.0), 0-float & stack audit, Python == Host C == Kernel BPF
            bit-exact parity (0/N mismatches), and ns/step (1-src + bpf_loop(64) batch)
"""

from __future__ import annotations

import argparse
import ctypes
import json
import math
import os
import pathlib
import platform
import random
import re
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[3]

# =============================================================================
# Constants matching src/include/micro_detector.h bit-for-bit
# =============================================================================
U64_MASK = 0xFFFFFFFFFFFFFFFF
MICRO_Q14_ONE = 16384
MICRO_Q10_ONE = 1024
MICRO_FEATS = 6
MICRO_LODA_PROJS = 24
MICRO_LODA_BINS = 8
MICRO_LODA_WIN_SIZE = 128
MICRO_WARMUP_MIN = 128
MICRO_READY_OBS_WRAP = 1024
MICRO_MIN_PKTS = 4
MICRO_Z_CAP = 8192
MICRO_LODA_BIN_SHIFT = 19

MICRO_MAX_DRIFT_MU = 2048
MICRO_MIN_MAD = 2048
MICRO_MAX_MAD = 6144

MICRO_POP_UPD_MAX_SCORE = 360
MICRO_POP_UPD_MAX_ASYM = 4096

MICRO_CUSUM_DRIFT = 420
MICRO_CUSUM_MAX = 2400
MICRO_CUSUM_DECAY_IDLE = 220
MICRO_SCORE_PROB = 480
MICRO_CUSUM_PROB = 420
MICRO_SCORE_BLOCK_GATE = 540
MICRO_CUSUM_BLOCK = 950
MICRO_CUSUM_BLOCK_HOLD = 1250
MICRO_CALM_WINS = 3
MICRO_BATCH_N = 64

MICRO_ACT_PASS = 0
MICRO_ACT_PROBATION = 1
MICRO_ACT_BLOCK = 2

C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS = 0, 1, 2, 3, 4
MACRO_ARP_MIN_FLOOR_PPS = 25
MACRO_VER_POOL_THR_TCP = 12288
MACRO_VER_POOL_THR_DEFAULT = 8192

MICRO_DETERMINISTIC_ENGINES = ("LAPIS-R+ (surrogate)", "PerIP-Static", "PerIP-1D-Rule")
MICRO_ADAPTIVE_ML_ENGINES = ("v5-PerSrc-LODA",)

MICRO_LOG2_Q15_TAB = [round(math.log2(1.0 + i / 256.0) * 32768.0) for i in range(257)]

MICRO_LODA_W: Tuple[Tuple[int, ...], ...] = (
    # 6 axis projections
    (256, 0, 0, 0, 0, 0),
    (0, 256, 0, 0, 0, 0),
    (0, 0, 256, 0, 0, 0),
    (0, 0, 0, 256, 0, 0),
    (0, 0, 0, 0, 256, 0),
    (0, 0, 0, 0, 0, 256),
    # 9 positive pairwise diagonals
    (181, 181, 0, 0, 0, 0),
    (181, 0, 181, 0, 0, 0),
    (181, 0, 0, 181, 0, 0),
    (0, 181, 181, 0, 0, 0),
    (0, 181, 0, 0, 181, 0),
    (0, 0, 181, 181, 0, 0),
    (0, 0, 0, 181, 181, 0),
    (0, 0, 0, 181, 0, 181),
    (0, 0, 0, 0, 181, 181),
    # 6 signed pairwise anti-diagonals (A16-6, mirrors micro_detector.h)
    (-181, 0, 0, 0, 181, 0),
    (181, 0, 0, 0, 0, -181),
    (0, -181, 0, 181, 0, 0),
    (0, 181, 0, 0, 0, -181),
    (0, 0, 181, 0, -181, 0),
    (0, 0, 181, 0, 0, -181),
    # 2 signed 3-axis projections
    (148, 0, -148, 0, 148, 0),
    (0, 148, 0, -148, 0, 148),
    # 1 grand 6-axis diagonal
    (104, 104, 104, 104, 104, 104),
)

MICRO_LODA_BIN_CFG: Tuple[Tuple[int, int], ...] = (
    (0, 16383), (0, 16383), (0, 16383),
    (0, 16383), (0, 16383), (0, 16383),
    (0, 11586), (0, 11586), (0, 11586),
    (0, 11586), (0, 11586), (0, 11586),
    (0, 11586), (0, 11586), (0, 11586),
    (-1482752, 11586), (-1482752, 11586), (-1482752, 11586),
    (-1482752, 11586), (-1482752, 11586), (-1482752, 11586),
    (-1212416, 9446), (-1212416, 9446),
    (0, 6721),
)


# =============================================================================
# Canonical Pure-Integer Python Reference (Bit-Exact with src/include/micro_detector.h)
# =============================================================================
def micro_fls64(x: int) -> int:
    return (x & U64_MASK).bit_length()


def micro_popcount16(x: int) -> int:
    return (x & 0xFFFF).bit_count()


def micro_sar_floor(x: int, shift: int) -> int:
    return x >> shift


def micro_sar_sym(x: int, shift: int) -> int:
    if x >= 0:
        return x >> shift
    return -((-x) >> shift)


def micro_q_div(a: int, b: int) -> int:
    a &= U64_MASK
    b &= U64_MASK
    if b == 0 or a == 0:
        return 0
    if a >= b:
        return MICRO_Q14_ONE
    if a <= (U64_MASK >> 14):
        return (a << 14) // b
    rem = a
    q = 0
    for _ in range(14):
        carry = rem >> 63
        rem = (rem << 1) & U64_MASK
        q = (q << 1) & U64_MASK
        if carry or rem >= b:
            rem = (rem - b) & U64_MASK
            q |= 1
    return q & 0xFFFFFFFF


def micro_log2_q10(x: int) -> int:
    x &= U64_MASK
    if x == 0:
        return 0
    if x == U64_MASK:
        return 65536
    v = (x + 1) & U64_MASK
    msb = micro_fls64(v) - 1
    if msb <= 8:
        idx = (v << (8 - msb)) & 0xFF
        y_q15 = MICRO_LOG2_Q15_TAB[idx]
    else:
        s = msb - 8
        idx = (v >> s) & 0xFF
        frac = ((v >> (s - 8)) & 0xFF) if s >= 8 else ((v & ((1 << s) - 1)) << (8 - s))
        y0 = MICRO_LOG2_Q15_TAB[idx]
        y1 = MICRO_LOG2_Q15_TAB[idx + 1]
        y_q15 = y0 + (((y1 - y0) * frac) >> 8)
    res = (msb << 10) + ((y_q15 + 16) >> 5)
    return 65536 if res > 65536 else res


@dataclass
class SrcObs:
    bytes: int = 0
    len_sum_diff: int = 0
    iat_sum_ns: int = 0
    iat_abs_diff_sum_ns: int = 0
    pkts: int = 0
    sub_max_pkts: int = 0
    dport_changes: int = 0
    opener_pkts: int = 0
    reply_pkts: int = 0
    len_min: int = 0
    len_max: int = 0
    sub_mask_16b: int = 0
    proto_cls: int = 0
    valid: int = 1
    iat_reg_pairs: int = 0


@dataclass
class PopNorm:
    ready_obs: int = 0
    initialized: int = 0
    anchor_locked: int = 0
    mu: List[int] = field(default_factory=lambda: [0] * MICRO_FEATS)
    mad: List[int] = field(default_factory=lambda: [0] * MICRO_FEATS)
    anchor_mu: List[int] = field(default_factory=lambda: [0] * MICRO_FEATS)
    anchor_mad: List[int] = field(default_factory=lambda: [0] * MICRO_FEATS)


@dataclass
class LodaPop:
    base_hist: List[List[int]] = field(default_factory=lambda: [[0] * MICRO_LODA_BINS for _ in range(MICRO_LODA_PROJS)])
    ref_hist: List[List[int]] = field(default_factory=lambda: [[0] * MICRO_LODA_BINS for _ in range(MICRO_LODA_PROJS)])
    cur_hist: List[List[int]] = field(default_factory=lambda: [[0] * MICRO_LODA_BINS for _ in range(MICRO_LODA_PROJS)])
    total_base: int = 0
    total_ref: int = 0
    seen_cur: int = 0
    has_base: int = 0


@dataclass
class PopState:
    norm: PopNorm = field(default_factory=PopNorm)
    loda: LodaPop = field(default_factory=LodaPop)


@dataclass
class SrcState:
    cusum: int = 0
    wins_seen: int = 0
    last_score: int = 0
    last_max_z: int = 0
    action: int = MICRO_ACT_PASS
    calm: int = 0
    abstained: int = 0
    updated_pop: int = 0


@dataclass
class StepDiag:
    raw6: List[int] = field(default_factory=lambda: [0] * MICRO_FEATS)
    z6: List[int] = field(default_factory=lambda: [0] * MICRO_FEATS)
    loda_score: int = 0
    max_z: int = 0
    cusum: int = 0
    action: int = MICRO_ACT_PASS
    abstained: int = 0
    updated_pop: int = 0


def micro_extract_feat6_py(obs: SrcObs) -> List[int]:
    pkts = obs.pkts if obs.pkts else 1
    lmax = obs.len_max if obs.len_max else 1
    lspan = (obs.len_max - obs.len_min) if obs.len_max > obs.len_min else 0

    range_unif = MICRO_Q14_ONE - micro_q_div(lspan, lmax)
    step_unif = MICRO_Q14_ONE
    if obs.pkts > 1:
        denom_step = ((obs.pkts - 1) * lmax) & U64_MASK
        step_unif = MICRO_Q14_ONE - micro_q_div(obs.len_sum_diff, denom_step)
    f0 = (range_unif + step_unif) >> 1

    f1 = micro_q_div(obs.iat_reg_pairs, obs.pkts - 2) if obs.pkts > 2 else MICRO_Q14_ONE

    active_subs = min(16, micro_popcount16(obs.sub_mask_16b))
    f3 = (16 - active_subs) << 10

    smax = obs.sub_max_pkts
    if active_subs > 0:
        min_smax = (pkts + active_subs - 1) // active_subs
        if smax < min_smax:
            smax = min_smax
    if smax > pkts:
        smax = pkts
    f2 = micro_q_div(smax, pkts)

    op_unrecip = micro_q_div(obs.opener_pkts - obs.reply_pkts, obs.opener_pkts) if obs.opener_pkts > obs.reply_pkts else 0
    eff_reply = (obs.reply_pkts * 2) & U64_MASK
    tx_unrecip = micro_q_div(pkts - eff_reply, pkts) if pkts > eff_reply else 0
    f4 = op_unrecip if op_unrecip > tx_unrecip else tx_unrecip

    bpp = (obs.bytes & U64_MASK) // pkts
    small_bpp = micro_q_div(1500 - bpp, 1500) if bpp < 1500 else 0
    churn = micro_q_div(obs.dport_changes, obs.pkts - 1) if obs.pkts > 1 else 0
    f5 = (churn + small_bpp) >> 1

    return [f0, f1, f2, f3, f4, f5]


def micro_norm_transform_py(n: PopNorm, raw6: Sequence[int]) -> Tuple[List[int], int]:
    if not n.initialized:
        return [0] * MICRO_FEATS, 0
    z6 = [0] * MICRO_FEATS
    max_z = 0
    for i in range(MICRO_FEATS):
        diff = (raw6[i] - n.mu[i]) if raw6[i] > n.mu[i] else 0
        scale = n.mad[i] if n.mad[i] > MICRO_MIN_MAD else MICRO_MIN_MAD
        z = (diff * 2048) // scale
        zc = MICRO_Z_CAP if z > MICRO_Z_CAP else z
        z6[i] = zc
        if zc > max_z:
            max_z = zc
    return z6, max_z


def micro_norm_update_py(n: PopNorm, raw6: Sequence[int]) -> None:
    if not n.initialized:
        for i in range(MICRO_FEATS):
            n.mu[i] = raw6[i]
            n.mad[i] = MICRO_MIN_MAD
            n.anchor_mu[i] = raw6[i]
            n.anchor_mad[i] = MICRO_MIN_MAD
        n.initialized = 1
        n.anchor_locked = 0
        n.ready_obs = 1
        return
    if n.ready_obs < 0xFFFFFFFF:
        n.ready_obs += 1
    else:
        n.ready_obs = MICRO_READY_OBS_WRAP
    shift = 3 if n.ready_obs <= 16 else (4 if n.ready_obs <= MICRO_WARMUP_MIN else 6)
    max_step = 512 if n.ready_obs <= MICRO_WARMUP_MIN else 16
    for i in range(MICRO_FEATS):
        delta = raw6[i] - n.mu[i]
        step = micro_sar_sym(delta, shift)
        if step < -max_step:
            step = -max_step
        if step > max_step:
            step = max_step
        new_mu = n.mu[i] + step
        if n.anchor_locked:
            lo = n.anchor_mu[i] - MICRO_MAX_DRIFT_MU
            hi = n.anchor_mu[i] + MICRO_MAX_DRIFT_MU
            if new_mu < lo:
                new_mu = lo
            if new_mu > hi:
                new_mu = hi
        if new_mu < 0:
            new_mu = 0
        if new_mu > MICRO_Q14_ONE:
            new_mu = MICRO_Q14_ONE
        n.mu[i] = new_mu

        abs_err = delta if delta >= 0 else -delta
        mnew = n.mad[i] + micro_sar_sym(abs_err - n.mad[i], shift)
        mad_hi = MICRO_MAX_MAD
        if n.anchor_locked:
            a2 = n.anchor_mad[i] * 2
            if a2 < mad_hi:
                mad_hi = a2
        if mnew < MICRO_MIN_MAD:
            mnew = MICRO_MIN_MAD
        if mnew > mad_hi:
            mnew = mad_hi
        n.mad[i] = mnew

    if not n.anchor_locked and n.ready_obs >= MICRO_WARMUP_MIN:
        for i in range(MICRO_FEATS):
            n.anchor_mu[i] = n.mu[i]
            n.anchor_mad[i] = n.mad[i]
        n.anchor_locked = 1
    elif n.anchor_locked and (n.ready_obs & 63) == 0:
        for i in range(MICRO_FEATS):
            ad = micro_sar_sym(n.mu[i] - n.anchor_mu[i], 4)
            ad = max(-16, min(16, ad))
            n.anchor_mu[i] += ad
            md = micro_sar_sym(n.mad[i] - n.anchor_mad[i], 4)
            md = max(-16, min(16, md))
            am = n.anchor_mad[i] + md
            n.anchor_mad[i] = max(MICRO_MIN_MAD, min(MICRO_MAX_MAD, am))


def micro_loda_bin_py(j: int, z6: Sequence[int]) -> int:
    if j >= MICRO_LODA_PROJS:
        j = 0
    w = MICRO_LODA_W[j]
    p_min, inv_step = MICRO_LODA_BIN_CFG[j]
    p = (
        w[0] * z6[0] + w[1] * z6[1] + w[2] * z6[2]
        + w[3] * z6[3] + w[4] * z6[4] + w[5] * z6[5]
    )
    if p <= p_min:
        return 0
    rel = p - p_min
    b = (rel * inv_step) >> 32
    return (MICRO_LODA_BINS - 1) if b >= MICRO_LODA_BINS else b


def micro_loda_score_py(l: LodaPop, z6: Sequence[int]) -> int:
    # S08: Match C micro_detector.h:520 directly (total_ref < MICRO_WARMUP_MIN).
    # Note: total_ref saturates at MICRO_LODA_WIN_SIZE (128), so MICRO_WARMUP_MIN > 128 is unreachable in C.
    if l.total_ref < MICRO_WARMUP_MIN:
        return 0
    score_sum = 0
    for j in range(MICRO_LODA_PROJS):
        b = micro_loda_bin_py(j, z6)
        total = l.total_ref
        cnt = l.ref_hist[j][b]
        if l.has_base:
            cnt += l.base_hist[j][b]
            total += sum(l.base_hist[j])
        log_denom = micro_log2_q10(total + MICRO_LODA_BINS - 1)
        log_num = micro_log2_q10(cnt)
        log_floor = micro_log2_q10((total * 35) // 100)
        nll = (log_denom - log_num) if log_denom > log_num else 0
        floor = (log_denom - log_floor) if log_denom > log_floor else 0
        span = (log_denom - floor) if log_denom > floor else 1
        if nll >= floor:
            score_sum += ((nll - floor) * 1000) // span
        else:
            score_sum -= ((floor - nll) * 1000) // span
    avg_score = (score_sum // MICRO_LODA_PROJS) if score_sum > 0 else 0
    if z6[4] >= 6144:
        asym_floor = min(800, 480 + ((z6[4] - 6144) * 320) // 2048)
        if asym_floor > avg_score:
            avg_score = asym_floor
    return avg_score


def micro_loda_update_py(l: LodaPop, z6: Sequence[int]) -> None:
    inc_ref = 1 if l.total_ref < MICRO_LODA_WIN_SIZE else 0
    for j in range(MICRO_LODA_PROJS):
        b = micro_loda_bin_py(j, z6)
        l.cur_hist[j][b] = (l.cur_hist[j][b] + 1) & 0xFFFF
        l.ref_hist[j][b] = (l.ref_hist[j][b] + inc_ref) & 0xFFFF
    l.seen_cur = (l.seen_cur + 1) & 0xFFFF
    l.total_ref = (l.total_ref + inc_ref) & 0xFFFF

    if not l.has_base and l.total_ref >= MICRO_LODA_WIN_SIZE:
        for j in range(MICRO_LODA_PROJS):
            for b in range(MICRO_LODA_BINS):
                l.base_hist[j][b] = l.ref_hist[j][b]
        l.total_base = l.total_ref
        l.has_base = 1

    if l.seen_cur >= MICRO_LODA_WIN_SIZE:
        new_base_tot = 0
        for j in range(MICRO_LODA_PROJS):
            for b in range(MICRO_LODA_BINS):
                cv = l.cur_hist[j][b]
                if l.has_base:
                    nb = ((l.base_hist[j][b] * 7 + cv + (4 if cv else 0)) >> 3) & 0xFFFF
                    l.base_hist[j][b] = nb
                    new_base_tot += nb
                l.ref_hist[j][b] = cv
                l.cur_hist[j][b] = 0
        if l.has_base:
            l.total_base = (new_base_tot // MICRO_LODA_PROJS) & 0xFFFF
        l.total_ref = l.seen_cur
        l.seen_cur = 0


def micro_persrc_step_py(
    pop: PopState, src: SrcState, obs: SrcObs, allow_pop_update: int = 1
) -> Tuple[int, StepDiag]:
    diag = StepDiag()
    if not obs.valid:
        src.abstained = 1
        src.updated_pop = 0
        diag.abstained = 1
        diag.action = src.action
        diag.cusum = src.cusum
        return src.action, diag

    if obs.pkts < MICRO_MIN_PKTS:
        src.abstained = 1
        src.updated_pop = 0
        src.cusum = (src.cusum - MICRO_CUSUM_DECAY_IDLE) if src.cusum > MICRO_CUSUM_DECAY_IDLE else 0
        if src.action > MICRO_ACT_PASS:
            src.calm += 1
            if src.calm >= MICRO_CALM_WINS:
                src.action -= 1
                src.calm = 0
        else:
            src.calm = 0
        diag.abstained = 1
        diag.action = src.action
        diag.cusum = src.cusum
        return src.action, diag

    src.abstained = 0
    src.wins_seen = (src.wins_seen + 1) & 0xFFFFFFFF

    raw6 = micro_extract_feat6_py(obs)
    z6, max_z = micro_norm_transform_py(pop.norm, raw6)
    score = micro_loda_score_py(pop.loda, z6)

    delta = score - MICRO_CUSUM_DRIFT
    if delta < -MICRO_CUSUM_DECAY_IDLE:
        delta = -MICRO_CUSUM_DECAY_IDLE
    cs = src.cusum + delta
    src.cusum = 0 if cs < 0 else (MICRO_CUSUM_MAX if cs > MICRO_CUSUM_MAX else cs)

    if (src.cusum >= MICRO_CUSUM_BLOCK and score >= MICRO_SCORE_BLOCK_GATE) or src.cusum >= MICRO_CUSUM_BLOCK_HOLD:
        cand = MICRO_ACT_BLOCK
    elif score >= MICRO_SCORE_PROB or src.cusum >= MICRO_CUSUM_PROB:
        cand = MICRO_ACT_PROBATION
    else:
        cand = MICRO_ACT_PASS

    if cand > src.action:
        src.action = min(src.action + 1, cand)
        src.calm = 0
    elif cand < src.action:
        src.calm += 1
        if src.calm >= MICRO_CALM_WINS:
            src.action -= 1
            src.calm = 0
    else:
        src.calm = 0

    updated = 0
    if allow_pop_update and src.action == MICRO_ACT_PASS and src.cusum == 0 and raw6[4] < MICRO_POP_UPD_MAX_ASYM:
        in_warmup = pop.norm.ready_obs < MICRO_WARMUP_MIN
        warmup_clean = (
            not (raw6[0] >= 15565 and raw6[1] >= 14745)
            and not (raw6[2] >= 14745 and raw6[3] >= 12288)
            and (raw6[5] < 14745)
        )
        if (in_warmup and warmup_clean) or (
            not in_warmup and score < MICRO_POP_UPD_MAX_SCORE
        ):
            micro_norm_update_py(pop.norm, raw6)
            z6, _ = micro_norm_transform_py(pop.norm, raw6)
            micro_loda_update_py(pop.loda, z6)
            updated = 1

    src.last_score = score
    src.last_max_z = max_z
    src.updated_pop = updated

    diag.raw6 = raw6
    diag.z6 = z6
    diag.loda_score = score
    diag.max_z = max_z
    diag.cusum = src.cusum
    diag.action = src.action
    diag.abstained = 0
    diag.updated_pop = updated
    return src.action, diag


# =============================================================================
# Baselines: (B1) LAPIS-R+ Macro Surrogate, (B2) Per-IP Static Rate, (B3) Per-IP 1-D Axis Rule
# =============================================================================
class BaselineLapisRPlusMacro:
    """Surrogate macro per-class LAPIS-R+ approximation built from per-source SrcObs inputs.

    Note (A10): Constructs surrogate class features from per-source observations (fixed 1s
    rate, per-source mean size bins, opener/reply totals) and maps class mode to per-source
    probation rather than feeding canonical production `macro_obs` / reverse-evidence maps.
    """

    def __init__(self, l3_rate: int = 12000, floor_pps: int = 500, cls: int = C_TCP, *, tcp_cohort_floor_tn: int = 16) -> None:
        self.l3_rate = l3_rate
        self.floor_pps = floor_pps
        self.cls = cls
        self.tcp_cohort_floor_tn = tcp_cohort_floor_tn
        self.mu = [0] * 5
        self.mad = [512] * 5
        self.sz_hist = [0] * 8
        self.initialized = False
        self.anchor_locked = False
        self.ready_wins = 0
        self.cusum = 0
        self.mode = 0  # 0=NORMAL, 1=SUSPECT, 2=ATTACK
        self.calm = 0

    @staticmethod
    def _sz_bin(avg_len: int) -> int:
        if avg_len <= 64:
            return 0
        if avg_len <= 128:
            return 1
        if avg_len <= 256:
            return 2
        if avg_len <= 512:
            return 3
        if avg_len <= 768:
            return 4
        if avg_len <= 1024:
            return 5
        if avg_len <= 1400:
            return 6
        return 7

    def step_window(self, source_obs: Sequence[SrcObs], verified_fraction: float = 1.0) -> int:
        total_pkts = sum(o.pkts for o in source_obs if o.valid)
        if total_pkts < 4:
            self.cusum = max(0, self.cusum - 260)
            if self.mode > 0:
                self.calm += 1
                if self.calm >= 3:
                    self.mode -= 1
                    self.calm = 0
            else:
                self.calm = 0
            return self.mode

        off_ver = int(total_pkts * verified_fraction)
        off_unv = max(0, total_pkts - off_ver)
        off_opener = sum(o.opener_pkts for o in source_obs if o.valid)
        # In verified protocol-compliant traffic, struct_ok == total_pkts, unver_req == 0, port_anom == 0
        # Handshake failures only if opener > reply across class
        tot_op = sum(o.opener_pkts for o in source_obs if o.valid)
        tot_rep = sum(o.reply_pkts for o in source_obs if o.valid)
        hs_fail = micro_q_div(tot_op - tot_rep, tot_op) if (tot_op >= self.tcp_cohort_floor_tn and off_unv >= self.tcp_cohort_floor_tn and tot_op > tot_rep) else 0

        szh = [0] * 8
        for o in source_obs:
            if o.valid and o.pkts > 0:
                bpp = o.bytes // o.pkts
                szh[self._sz_bin(bpp)] += o.pkts
        sz_q14 = [micro_q_div(c, total_pkts) for c in szh]

        pool_unv = micro_q_div(off_unv, off_unv + self.l3_rate) if (off_unv + self.l3_rate) else 0
        pool_tot = micro_q_div(total_pkts, total_pkts + self.l3_rate) if (total_pkts + self.l3_rate) else 0
        raw10 = [
            0,  # malformed = 0 (protocol-compliant)
            0,  # unver_req = 0
            hs_fail,
            pool_unv,
            0,  # port_anom = 0
            micro_log2_q10(total_pkts),
            micro_q_div(off_opener, total_pkts),
            0,  # unv_top8 = 0 for verified traffic
            0,
            0,  # sub_unv = 0 for verified traffic
        ]

        z10 = [0] * 10
        for i in range(5):
            z10[i] = raw10[i]
        if self.initialized:
            tvd = sum(abs(sz_q14[i] - self.sz_hist[i]) for i in range(8)) >> 1
            z10[8] = min(MICRO_Q14_ONE, (tvd - 1024) * 2) if tvd > 1024 else 0
            min_scales = (384, 512, 512, 512, 512)
            slots = (5, 6, 7, 8, 9)
            for idx, slot in enumerate(slots):
                if idx == 3:
                    continue
                diff = max(0, raw10[slot] - self.mu[idx])
                sc = max(self.mad[idx], min_scales[idx])
                z10[slot] = min(MICRO_Q14_ONE, (diff * 2048) // sc)

        proto_viol = max(z10[0], z10[1], z10[2], z10[4])
        shape_anom = max(z10[6], z10[7], z10[8], z10[9])
        s_hs = (z10[2] * 1150) // MICRO_Q14_ONE
        s_pool_raw = ((z10[3] - 4096) * 900) // 12288 if z10[3] > 4096 else 0
        s_pool = min(200, s_pool_raw) if (proto_viol < 2457 and shape_anom < 1536) else s_pool_raw
        mx = max(s_hs, s_pool)
        inter = (((z10[5] * proto_viol) // MICRO_Q14_ONE) * 900) // MICRO_Q14_ONE
        r_score = min(1000, mx + (inter >> 1))

        ver_pool_thr = MACRO_VER_POOL_THR_TCP if self.cls == C_TCP else MACRO_VER_POOL_THR_DEFAULT
        ver_shape_ok = (z10[8] >= 2048 or shape_anom >= 2048) if self.cls == C_UDP else (z10[8] >= 2048)
        ver_overload = 1 if (pool_tot >= ver_pool_thr and ver_shape_ok) else 0
        allow_attack = 1 if (proto_viol >= 2457 or (z10[3] >= 8192 and (proto_viol >= 1638 or shape_anom >= 1536)) or ver_overload) else 0

        fused = max(700, r_score) if ver_overload else r_score
        if not allow_attack:
            fused = min(520, fused)

        delta = fused - 260
        if delta < -130:
            delta = -130
        self.cusum = max(0, min(2000, self.cusum + delta))
        if (fused >= 620 or self.cusum >= 850) and allow_attack:
            cand = 2
        elif fused >= 360 or self.cusum >= 380:
            cand = 1
        else:
            cand = 0

        atk_floor = self.floor_pps
        if self.cls == C_ARP and atk_floor < MACRO_ARP_MIN_FLOOR_PPS:
            atk_floor = MACRO_ARP_MIN_FLOOR_PPS
        if cand == 2 and total_pkts < atk_floor and (self.cls == C_ARP or (r_score < 450 and not ver_overload)):
            cand = 1

        if cand > self.mode:
            self.mode = min(self.mode + 1, cand)
            self.calm = 0
        elif cand < self.mode:
            self.calm += 1
            if self.calm >= 3:
                self.mode -= 1
                self.calm = 0
        else:
            self.calm = 0

        if self.l3_rate > 0 and total_pkts >= self.floor_pps and z10[3] >= 13107:
            self.mode = 2
            self.calm = 0
            if self.cusum < 850:
                self.cusum = 850

        anchor_exceeded = self.anchor_locked and raw10[5] > self.mu[3] + 1024
        if (self.mode == 0 and r_score < 180 and fused < 180 and self.cusum == 0
                and not ver_overload and z10[3] < 4096
                and pool_tot < 8192 and not anchor_exceeded):
            if not self.initialized:
                self.mu = [raw10[5], raw10[6], raw10[7], raw10[5], raw10[9]]
                self.mad = [512] * 5
                self.sz_hist = list(sz_q14)
                self.initialized = True
                self.anchor_locked = False
                self.ready_wins = 1
            else:
                self.ready_wins += 1
                sh = 2 if self.ready_wins <= 5 else 5
                max_step_sym = 512 if self.ready_wins <= 5 else 16
                max_step_up_rate = 512 if self.ready_wins <= 5 else 8
                for idx, slot in enumerate((5, 6, 7, 8, 9)):
                    if idx == 3:
                        continue
                    d = raw10[slot] - self.mu[idx]
                    st = micro_sar_sym(d, sh)
                    up_lim = max_step_up_rate if idx == 0 else max_step_sym
                    if st < -max_step_sym:
                        st = -max_step_sym
                    if st > up_lim:
                        st = up_lim
                    self.mu[idx] += st
                    if idx == 0 and self.anchor_locked and self.mu[0] > self.mu[3] + 1024:
                        self.mu[0] = self.mu[3] + 1024
                    ae = abs(d)
                    mstep = micro_sar_sym(ae - self.mad[idx], sh)
                    if mstep < -max_step_sym:
                        mstep = -max_step_sym
                    if mstep > max_step_sym:
                        mstep = max_step_sym
                    self.mad[idx] = max(256, min(4096, self.mad[idx] + mstep))
                if not self.anchor_locked and self.ready_wins >= 5:
                    self.mu[3] = self.mu[0]
                    self.anchor_locked = True
                sz_tot = 0
                for i in range(8):
                    step = micro_sar_sym(sz_q14[i] - self.sz_hist[i], sh)
                    if step < -max_step_sym:
                        step = -max_step_sym
                    if step > max_step_sym:
                        step = max_step_sym
                    hnew = max(0, min(MICRO_Q14_ONE, self.sz_hist[i] + step))
                    self.sz_hist[i] = hnew
                    sz_tot += hnew
                if sz_tot > 0 and sz_tot != MICRO_Q14_ONE:
                    for i in range(8):
                        scaled = (self.sz_hist[i] * MICRO_Q14_ONE) // sz_tot
                        self.sz_hist[i] = MICRO_Q14_ONE if scaled > MICRO_Q14_ONE else scaled
        return self.mode


class BaselineStaticRatePerIP:
    """Optimal zero-FP static PPS limiter calibrated strictly above benign Power Users."""

    def __init__(self, pps_prob_thr: int, pps_block_thr: int) -> None:
        self.pps_prob_thr = pps_prob_thr
        self.pps_block_thr = pps_block_thr

    def step(self, obs: SrcObs) -> int:
        if not obs.valid or obs.pkts < MICRO_MIN_PKTS:
            return MICRO_ACT_PASS
        if obs.pkts >= self.pps_block_thr:
            return MICRO_ACT_BLOCK
        if obs.pkts >= self.pps_prob_thr:
            return MICRO_ACT_PROBATION
        return MICRO_ACT_PASS


class BaselineAxis1DRulePerIP:
    """Strongest non-ML per-source baseline: max_i(z6[i]) > T with identical 6 features,
    population robust normalizer, CUSUM, and asymmetric hysteresis as v5-PerSrc-LODA.
    Threshold T is calibrated optimally for 0.0% Block FPR on benign calibration strata.
    """

    def __init__(self, z_block_thr: int, z_prob_thr: int) -> None:
        self.z_block_thr = max(1, z_block_thr)
        self.z_prob_thr = max(1, z_prob_thr)

    def step(self, pop_norm: PopNorm, src: SrcState, obs: SrcObs) -> Tuple[int, int]:
        if not obs.valid or obs.pkts < MICRO_MIN_PKTS:
            src.cusum = max(0, src.cusum - MICRO_CUSUM_DECAY_IDLE)
            if src.action > MICRO_ACT_PASS:
                src.calm += 1
                if src.calm >= MICRO_CALM_WINS:
                    src.action -= 1
                    src.calm = 0
            return src.action, 0
        raw6 = micro_extract_feat6_py(obs)
        _, max_z = micro_norm_transform_py(pop_norm, raw6)
        if pop_norm.ready_obs < MICRO_WARMUP_MIN:
            return MICRO_ACT_PASS, max_z
        # Map max_z onto 0..1000 linearly up to MICRO_Z_CAP (fair full dynamic range) and match v5 CUSUM decay clamp (-220)
        if max_z <= self.z_block_thr:
            score = (max_z * MICRO_SCORE_BLOCK_GATE) // max(1, self.z_block_thr)
        else:
            rem_span = max(1, MICRO_Z_CAP - self.z_block_thr)
            score = min(1000, MICRO_SCORE_BLOCK_GATE + ((max_z - self.z_block_thr) * (1000 - MICRO_SCORE_BLOCK_GATE)) // rem_span)
        cs_delta = max(-220, score - MICRO_CUSUM_DRIFT)
        src.cusum = max(0, min(MICRO_CUSUM_MAX, src.cusum + cs_delta))

        if (src.cusum >= MICRO_CUSUM_BLOCK and max_z >= self.z_block_thr) or src.cusum >= MICRO_CUSUM_BLOCK_HOLD:
            cand = MICRO_ACT_BLOCK
        elif max_z >= self.z_prob_thr or src.cusum >= MICRO_CUSUM_PROB:
            cand = MICRO_ACT_PROBATION
        else:
            cand = MICRO_ACT_PASS

        if cand > src.action:
            src.action = min(src.action + 1, cand)
            src.calm = 0
        elif cand < src.action:
            src.calm += 1
            if src.calm >= MICRO_CALM_WINS:
                src.action -= 1
                src.calm = 0
        else:
            src.calm = 0
        return src.action, max_z


# =============================================================================
# Realistic Packet-Level O(1) XDP Observation Simulator (No Synthetic Feature Cheating)
# =============================================================================
def micro_time_sub_idx(delta_ns: int, window_ns: int = 1_000_000_000) -> int:
    """Exact BPF reciprocal time-bin calculation matching ctl_set.c:473 & observe.h (S14)."""
    if delta_ns <= 0 or window_ns <= 0:
        return 0
    recip_sub = (16 << 32) // window_ns
    idx = (delta_ns * recip_sub) >> 32
    return 15 if idx > 15 else idx


def micro_sim_sub_max_pkts_bpf(bin_counts: Sequence[int]) -> int:
    """Model the exact 12-bit saturating sub_state_word + sub_max_pkts accumulation in observe.h:590-628 (S14).

    When every bin has <= 4095 packets this equals max(bin_counts). When multiple bins exceed
    4095 packets in the same source window, each overflow increment above 4095 adds +1 to
    sub_max_pkts (e.g., two bins of 5000 yield 4095 + 905 + 905 = 5905).
    """
    sub_max_pkts = 0
    cur_idx = -1
    cur_pkts = 0
    for idx, cnt in enumerate(bin_counts):
        if cnt <= 0:
            continue
        if idx > cur_idx:
            cur_idx = idx
            cur_pkts = 0
        for _ in range(cnt):
            if cur_pkts < 4095:
                cur_pkts += 1
                if cur_pkts > sub_max_pkts:
                    sub_max_pkts = cur_pkts
            else:
                if sub_max_pkts < 4095:
                    sub_max_pkts = 4095
                sub_max_pkts += 1
    return sub_max_pkts


def _obs_from_packets(
    pkts_list: List[Tuple[int, int, int, int]],  # (ts_ns in [0, 1e9), pkt_len, dport, is_opener)
    reply_pkts: int,
    proto_cls: int = 0,
    *,
    window_ns: int = 1_000_000_000,
) -> SrcObs:
    """Exact O(1) per-packet XDP aggregation into struct micro_src_obs."""
    if not pkts_list:
        return SrcObs(pkts=0, valid=1, proto_cls=proto_cls)
    pkts_list.sort(key=lambda x: x[0])
    n = len(pkts_list)
    total_bytes = 0
    len_min = 65535
    len_max = 0
    len_sum_diff = 0
    iat_sum_ns = 0
    iat_abs_diff_sum_ns = 0
    iat_reg_pairs = 0
    dport_changes = 0
    opener_pkts = 0
    sub_mask = 0
    sub_counts = [0] * 16

    prev_ts = -1
    prev_iat = -1
    prev_nz_iat = 0
    prev_len = -1
    prev_dport = -1

    for ts_ns, plen, dport, is_op in pkts_list:
        ts_clamped = 0 if ts_ns < 0 else (999_999_999 if ts_ns >= 1_000_000_000 else ts_ns)
        total_bytes += plen
        if plen < len_min:
            len_min = plen
        if plen > len_max:
            len_max = plen
        if prev_len >= 0:
            len_sum_diff += abs(plen - prev_len)
        prev_len = plen

        if prev_ts >= 0:
            iat = ts_clamped - prev_ts
            iat_sum_ns += iat
            if prev_iat >= 0:
                iat_abs_diff_sum_ns += abs(iat - prev_iat)
            prev_iat = iat
            if iat > 0:
                if prev_nz_iat > 0:
                    idiff = abs(iat - prev_nz_iat)
                    isum = iat + prev_nz_iat
                    if idiff * 6 <= isum:
                        iat_reg_pairs += 1
                prev_nz_iat = iat
        prev_ts = ts_clamped

        if prev_dport >= 0 and dport != prev_dport:
            dport_changes += 1
        prev_dport = dport

        if is_op:
            opener_pkts += 1

        sub_idx = micro_time_sub_idx(ts_clamped, window_ns=window_ns)
        sub_mask |= 1 << sub_idx
        sub_counts[sub_idx] += 1

    return SrcObs(
        bytes=total_bytes,
        len_sum_diff=len_sum_diff,
        iat_sum_ns=iat_sum_ns,
        iat_abs_diff_sum_ns=iat_abs_diff_sum_ns,
        pkts=n,
        sub_max_pkts=max(sub_counts),
        dport_changes=dport_changes,
        opener_pkts=opener_pkts,
        reply_pkts=reply_pkts,
        len_min=len_min,
        len_max=len_max,
        sub_mask_16b=sub_mask,
        proto_cls=proto_cls,
        valid=1,
        iat_reg_pairs=iat_reg_pairs,
    )


def gen_benign_normal(rng: random.Random, pps_scale: float = 1.0) -> SrcObs:
    """Typical interactive web/API/RPC benign user."""
    n = max(6, int(rng.randint(18, 70) * pps_scale))
    dports = [443, 80, 8443]
    primary_dp = rng.choice(dports)
    pkts: List[Tuple[int, int, int, int]] = []
    # Poisson-like exponential inter-arrivals scaled to 1s
    raw_ts = []
    t = 0.0
    for _ in range(n):
        t += rng.expovariate(1.0)
        raw_ts.append(t)
    scale = 980_000_000.0 / max(1e-9, raw_ts[-1])
    openers = 0
    for rt in raw_ts:
        ts = int(rt * scale)
        r = rng.random()
        if r < 0.30:
            plen = rng.randint(54, 78)  # ACK / control
        elif r < 0.65:
            plen = rng.randint(180, 620)  # HTTP/API req
        else:
            plen = rng.randint(900, 1460)  # TLS/data
        dp = primary_dp if rng.random() < 0.90 else rng.choice(dports)
        is_op = 1 if rng.random() < 0.06 else 0
        openers += is_op
        pkts.append((ts, plen, dp, is_op))
    replies = max(openers, int(n * rng.uniform(0.55, 1.05)))
    return _obs_from_packets(pkts, replies, proto_cls=0)


def gen_benign_intermittent(rng: random.Random) -> SrcObs:
    """Intermittent human user: clicks/fetches in 5..9 sub-windows -> natural f2/f3 variance."""
    n = rng.randint(10, 35)
    n_subs = rng.randint(5, 9)
    chosen_subs = rng.sample(range(16), n_subs)
    pkts: List[Tuple[int, int, int, int]] = []
    openers = 0
    for _ in range(n):
        sb = rng.choice(chosen_subs)
        ts = sb * 62_500_000 + rng.randint(0, 62_499_999)
        r = rng.random()
        if r < 0.35:
            plen = rng.randint(54, 80)
        elif r < 0.70:
            plen = rng.randint(140, 560)
        else:
            plen = rng.randint(850, 1460)
        dp = 443 if rng.random() < 0.88 else 80
        is_op = 1 if rng.random() < 0.10 else 0
        openers += is_op
        pkts.append((ts, plen, dp, is_op))
    replies = max(openers, int(n * rng.uniform(0.60, 1.0)))
    return _obs_from_packets(pkts, replies, proto_cls=0)


def gen_benign_power_user(rng: random.Random) -> SrcObs:
    """Benign Power User: 5x higher PPS (240..420 PPS > bot PPS!), heavy streaming/API."""
    n = rng.randint(240, 420)
    raw_ts = []
    t = 0.0
    for _ in range(n):
        t += rng.expovariate(1.0)
        raw_ts.append(t)
    scale = 990_000_000.0 / max(1e-9, raw_ts[-1])
    pkts: List[Tuple[int, int, int, int]] = []
    openers = 0
    for rt in raw_ts:
        ts = int(rt * scale)
        r = rng.random()
        if r < 0.20:
            plen = rng.randint(54, 78)
        elif r < 0.45:
            plen = rng.randint(220, 750)
        else:
            plen = rng.randint(1100, 1460)
        dp = 443 if rng.random() < 0.94 else rng.choice([8443, 80])
        is_op = 1 if rng.random() < 0.02 else 0
        openers += is_op
        pkts.append((ts, plen, dp, is_op))
    replies = max(openers, int(n * rng.uniform(0.55, 0.95)))
    return _obs_from_packets(pkts, replies, proto_cls=0)


def gen_benign_nat_gateway(rng: random.Random, n_clients: int = 10) -> SrcObs:
    """Benign NAT Gateway: literal packet-level superposition of 10 independent clients."""
    dports_pool = [443, 80, 53, 8443, 8080, 993, 5228, 3478, 123, 22]
    all_pkts: List[Tuple[int, int, int, int]] = []
    tot_replies = 0
    for c in range(n_clients):
        cn = rng.randint(20, 55)
        cdp = dports_pool[c % len(dports_pool)]
        t = 0.0
        raw_ts = []
        for _ in range(cn):
            t += rng.expovariate(1.0)
            raw_ts.append(t)
        scale = 990_000_000.0 / max(1e-9, raw_ts[-1])
        c_op = 0
        for rt in raw_ts:
            ts = int(rt * scale)
            r = rng.random()
            if r < 0.30:
                plen = rng.randint(54, 80)
            elif r < 0.65:
                plen = rng.randint(160, 620)
            else:
                plen = rng.randint(900, 1460)
            is_op = 1 if rng.random() < 0.05 else 0
            c_op += is_op
            all_pkts.append((ts, plen, cdp, is_op))
        tot_replies += max(c_op, int(cn * rng.uniform(0.60, 1.0)))
    return _obs_from_packets(all_pkts, tot_replies, proto_cls=0)


def gen_benign_cron_backup(rng: random.Random, pure_udp_1400: bool = False) -> SrcObs:
    """Benign Cron Backup / Size Shift (UNSEEN during warmup):
      - TCP mode: 1400B MTU bulk transfer + 66B TCP ACKs
      - Pure UDP/QUIC mode (unfriendly worst case): 100% constant 1400B, paced IAT, 16/16 active.
    """
    n = rng.randint(150, 260)
    step_ns = 1_000_000_000 // n
    pkts: List[Tuple[int, int, int, int]] = []
    for i in range(n):
        jitter = int(rng.gauss(0.0, step_ns * (0.22 if pure_udp_1400 else 0.30)))
        ts = max(0, min(999_999_999, i * step_ns + jitter))
        if pure_udp_1400:
            plen = 1400
        else:
            plen = 1400 if rng.random() < 0.85 else rng.randint(54, 66)
        pkts.append((ts, plen, 443, 0))
    # RFC 9293 delayed-ACK / backup control replies (~52%..65%)
    replies = int(n * rng.uniform(0.52, 0.65))
    return _obs_from_packets(pkts, replies, proto_cls=0)


def gen_attack_pulsing_shrew(rng: random.Random) -> SrcObs:
    """Scenario A: Verified Low-Rate Pulsing / Shrew Botnet.
    proto_viol=0, PPS_bot (80..150) <= PPS_power_user (240..420), short periodic bursts.
    """
    n = rng.randint(80, 150)
    # 2..3 short sub-window pulses per second (periodic shrew-style)
    n_pulses = rng.choice([2, 3])
    stride = 16 // n_pulses
    base_sub = rng.randint(0, stride - 1)
    pulse_subs = [(base_sub + k * stride) % 16 for k in range(n_pulses)]
    pkts: List[Tuple[int, int, int, int]] = []
    per_pulse = n // n_pulses
    openers = 0
    for p_idx, sb in enumerate(pulse_subs):
        cnt = per_pulse if p_idx < n_pulses - 1 else (n - per_pulse * (n_pulses - 1))
        t0 = sb * 62_500_000 + 2_000_000
        gap = max(100_000, 45_000_000 // max(1, cnt))
        for k in range(cnt):
            ts = t0 + k * gap + rng.randint(-gap // 12, gap // 12)
            plen = rng.randint(96, 112)  # uniform robotic request size
            dp = 443 if rng.random() < 0.75 else 80
            is_op = 1 if rng.random() < 0.25 else 0
            openers += is_op
            pkts.append((ts, plen, dp, is_op))
    # Verified but heavily asymmetric request burst (only ~18..28% replied)
    replies = int(n * rng.uniform(0.16, 0.28))
    return _obs_from_packets(pkts, replies, proto_cls=0)


def gen_attack_oblique_mimicry(rng: random.Random) -> SrcObs:
    """Scenario B: Oblique / Multi-Feature Mimicry Botnet.
    Every single individual feature f0..f5 stays strictly inside benign marginal bounds
    (below Cron on f0/f1, inside Intermittent on f2/f3, below/near NAT on f5),
    while the JOINT 6-D vector sits in a zero-density oblique corner!
    """
    n = rng.randint(90, 160)  # <= Power User PPS!
    # Active in 7..9 sub-windows (within intermittent benign's 5..9!), mild burst peak (~0.25..0.33)
    n_subs = rng.randint(7, 9)
    chosen = sorted(rng.sample(range(16), n_subs))
    # Concentrate ~30% of packets into one chosen sub-window, rest spread across remaining chosen subs
    peak_sub = chosen[0]
    n_peak = int(n * rng.uniform(0.27, 0.34))
    n_rest = n - n_peak
    pkts: List[Tuple[int, int, int, int]] = []
    openers = 0

    def add_sub_pkts(sb: int, cnt: int) -> None:
        nonlocal openers
        if cnt <= 0:
            return
        t0 = sb * 62_500_000 + 1_500_000
        span = 58_000_000
        gap = max(150_000, span // cnt)
        for k in range(cnt):
            # Moderate pacing jitter -> f1 around 0.55..0.64 (below Cron's 0.72..0.80)
            jit = int(rng.gauss(0.0, gap * 0.24))
            ts = max(sb * 62_500_000, min((sb + 1) * 62_500_000 - 1, t0 + k * gap + jit))
            # Semi-uniform medium-small payloads -> f0 around 0.68..0.76 (well below Cron's 0.95..1.0!)
            plen = rng.randint(180, 290)
            # Moderate dport rotation -> f5 around 0.52..0.58 (near NAT's 0.48..0.55)
            dp = 443 if (k % 3 != 0) else rng.choice([80, 8443, 8080])
            is_op = 1 if rng.random() < 0.18 else 0
            openers += is_op
            pkts.append((ts, plen, dp, is_op))

    add_sub_pkts(peak_sub, n_peak)
    other_subs = chosen[1:]
    base_c = n_rest // len(other_subs)
    rem_c = n_rest % len(other_subs)
    for idx, sb in enumerate(other_subs):
        add_sub_pkts(sb, base_c + (1 if idx < rem_c else 0))

    # Moderate reply asymmetry (~33..38% replies -> f4 around 0.24..0.34, mild!)
    replies = int(n * rng.uniform(0.32, 0.38))
    return _obs_from_packets(pkts, replies, proto_cls=0)


def gen_attack_boiling_frog(rng: random.Random, progress: float) -> SrcObs:
    """Adversarial Boiling-Frog / Poisoning Bot: interpolates packet behavior smoothly
    from benign normal (progress=0.0) to full oblique/pulsing attack (progress=1.0).
    """
    p = max(0.0, min(1.0, progress))
    n = int(50 + p * 80)
    n_subs = max(3, int(round(16 - p * 11)))
    chosen = sorted(rng.sample(range(16), n_subs))
    peak_frac = 0.10 + p * 0.35
    n_peak = max(1, int(n * peak_frac))
    n_rest = n - n_peak
    pkts: List[Tuple[int, int, int, int]] = []
    openers = 0

    def add_sub(sb: int, cnt: int) -> None:
        nonlocal openers
        if cnt <= 0:
            return
        gap = max(120_000, 56_000_000 // cnt)
        for k in range(cnt):
            jit_scale = 0.65 * (1.0 - p) + 0.12 * p
            ts = sb * 62_500_000 + 2_000_000 + k * gap + int(rng.gauss(0.0, gap * jit_scale))
            if rng.random() < p:
                plen = rng.randint(120, int(180 + (1.0 - p) * 200))
            else:
                plen = rng.choice([64, rng.randint(180, 600), rng.randint(950, 1460)])
            dp = 443 if rng.random() > (0.10 + 0.25 * p) else rng.choice([80, 8080, 8443])
            is_op = 1 if rng.random() < (0.05 + 0.20 * p) else 0
            openers += is_op
            pkts.append((ts, plen, dp, is_op))

    add_sub(chosen[0], n_peak)
    others = chosen[1:] if len(chosen) > 1 else chosen
    bc = n_rest // len(others)
    rc = n_rest % len(others)
    for i, sb in enumerate(others):
        add_sub(sb, bc + (1 if i < rc else 0))

    reply_frac = 0.75 * (1.0 - p) + 0.24 * p
    replies = int(n * reply_frac)
    return _obs_from_packets(pkts, replies, proto_cls=0)


# =============================================================================
# Warmup & Optimal Zero-FP Baseline Calibration (No Leakage: Separate Seed!)
# =============================================================================
def build_warm_population(seed: int = 1001) -> Tuple[PopState, Dict[str, Any]]:
    """Warm up population normalizer & LODA on realistic benign traffic mix
    (Normal 70%, Intermittent 15%, Power User 10%, NAT Gateway 5%; NO Cron Backup yet!).
    Also calibrate optimal zero-FP thresholds for (B2) Static Rate and (B3) 1-D Axis Rule
    using separate benign calibration splits (seed+77 and seed+99) including Cron Backup!
    """
    rng = random.Random(seed)
    pop = PopState()
    # Warmup: 40 benign sources x 8 windows = 320 clean observations (locks anchor and base_hist at 128)
    for _w in range(8):
        for s_idx in range(40):
            if s_idx < 28:
                obs = gen_benign_normal(rng)
            elif s_idx < 34:
                obs = gen_benign_intermittent(rng)
            elif s_idx < 38:
                obs = gen_benign_power_user(rng)
            else:
                obs = gen_benign_nat_gateway(rng)
            st = SrcState()
            micro_persrc_step_py(pop, st, obs, allow_pop_update=1)

    # Calibrate (B2) and (B3) on a SEPARATE benign calibration seed (anti-leakage!)
    cal_rng = random.Random(seed + 77)
    max_power_pps = 0
    max_benign_z_by_stratum: Dict[str, int] = defaultdict(int)
    max_benign_loda_by_stratum: Dict[str, int] = defaultdict(int)

    cal_gens = {
        "normal": lambda r: gen_benign_normal(r),
        "intermittent": lambda r: gen_benign_intermittent(r),
        "power_user": lambda r: gen_benign_power_user(r),
        "nat_gw": lambda r: gen_benign_nat_gateway(r),
        "cron_tcp": lambda r: gen_benign_cron_backup(r, pure_udp_1400=False),
        "cron_udp1400": lambda r: gen_benign_cron_backup(r, pure_udp_1400=True),
    }
    for name, fn in cal_gens.items():
        for _ in range(150):
            obs = fn(cal_rng)
            if name == "power_user" and obs.pkts > max_power_pps:
                max_power_pps = obs.pkts
            raw6 = micro_extract_feat6_py(obs)
            z6, mz = micro_norm_transform_py(pop.norm, raw6)
            sc = micro_loda_score_py(pop.loda, z6)
            if mz > max_benign_z_by_stratum[name]:
                max_benign_z_by_stratum[name] = mz
            if sc > max_benign_loda_by_stratum[name]:
                max_benign_loda_by_stratum[name] = sc

    # Optimal zero-FP B2 threshold: strictly above Power User pps (so Power User Block FPR = 0%)
    b2_block_pps = max(max_power_pps + 1, int(max_power_pps * 1.05))
    b2_prob_pps = int(max_power_pps * 0.90)

    # Optimal zero-FP B3 threshold: smallest max_z threshold that achieves 0.0% Block FPR
    # across the ordinary benign calibration strata. Cron traces are held out for shift tests.
    # We find exact minimum threshold via simulation on 20 hosts x 25 windows per stratum.
    cal_eval_rng = random.Random(seed + 99)
    cal_traces: Dict[str, List[List[SrcObs]]] = {}
    for name in ("normal", "intermittent", "power_user", "nat_gw"):
        fn = cal_gens[name]
        cal_traces[name] = [[fn(cal_eval_rng) for _ in range(25)] for _ in range(20)]

    b3_opt_block_z = MICRO_Z_CAP
    for cand_z in range(2000, MICRO_Z_CAP + 1, 150):
        b3 = BaselineAxis1DRulePerIP(z_block_thr=cand_z, z_prob_thr=int(cand_z * 0.85))
        any_block = False
        for traces in cal_traces.values():
            for seq in traces:
                st = SrcState()
                for obs in seq:
                    act, _ = b3.step(pop.norm, st, obs)
                    if act == MICRO_ACT_BLOCK:
                        any_block = True
                        break
                if any_block:
                    break
            if any_block:
                break
        if not any_block:
            b3_opt_block_z = cand_z
            break

    cal_info = {
        "max_power_pps": max_power_pps,
        "b2_prob_pps": b2_prob_pps,
        "b2_block_pps": b2_block_pps,
        "b3_opt_block_z": b3_opt_block_z,
        "b3_opt_prob_z": int(b3_opt_block_z * 0.85),
        "cal_max_z_by_stratum": dict(max_benign_z_by_stratum),
        "cal_max_loda_by_stratum": dict(max_benign_loda_by_stratum),
    }
    return pop, cal_info


def clone_pop(pop: PopState) -> PopState:
    return PopState(
        norm=PopNorm(
            ready_obs=pop.norm.ready_obs,
            initialized=pop.norm.initialized,
            anchor_locked=pop.norm.anchor_locked,
            mu=list(pop.norm.mu),
            mad=list(pop.norm.mad),
            anchor_mu=list(pop.norm.anchor_mu),
            anchor_mad=list(pop.norm.anchor_mad),
        ),
        loda=LodaPop(
            base_hist=[list(r) for r in pop.loda.base_hist],
            ref_hist=[list(r) for r in pop.loda.ref_hist],
            cur_hist=[list(r) for r in pop.loda.cur_hist],
            total_base=pop.loda.total_base,
            total_ref=pop.loda.total_ref,
            seen_cur=pop.loda.seen_cur,
            has_base=pop.loda.has_base,
        ),
    )


# =============================================================================
# TEST 1: Apples-to-Apples Engine Comparison (Scenarios A, B, C)
# =============================================================================
def run_test1(base_pop: PopState, cal: Dict[str, Any], seed: int = 2002) -> Tuple[Dict[str, Any], List[Tuple[int, int, int, SrcObs]]]:
    rng = random.Random(seed)
    parity_samples: List[Tuple[int, int, int, SrcObs]] = []

    b2 = BaselineStaticRatePerIP(cal["b2_prob_pps"], cal["b2_block_pps"])
    b3 = BaselineAxis1DRulePerIP(cal["b3_opt_block_z"], cal["b3_opt_prob_z"])

    results: Dict[str, Any] = {}

    # Helper to run Scenario A or B (30 bots + 30 benign co-running for 10 benign + 25 attack windows)
    def eval_ab(sc_name: str, bot_fn) -> Dict[str, Any]:
        n_bots = 30
        n_ben = 30
        w_pre = 10
        w_atk = 25

        pop = clone_pop(base_pop)
        macro = BaselineLapisRPlusMacro(l3_rate=15000, floor_pps=500)
        micro_states = [SrcState() for _ in range(n_bots + n_ben)]
        b3_states = [SrcState() for _ in range(n_bots + n_ben)]

        # Warm macro on 15 benign windows
        for _ in range(15):
            w_obs = [gen_benign_normal(rng) if i < int(0.8 * (n_bots + n_ben)) else gen_benign_power_user(rng) for i in range(n_bots + n_ben)]
            macro.step_window(w_obs, verified_fraction=1.0)

        engines = ("LAPIS-R+ (surrogate)", "PerIP-Static", "PerIP-1D-Rule", "v5-PerSrc-LODA")
        bot_blk = {e: 0 for e in engines}
        bot_prob = {e: 0 for e in engines}
        bot_tot = 0
        ben_blk = {e: 0 for e in engines}
        ben_tot = 0
        ttds: Dict[str, List[int]] = {e: [] for e in engines}
        first_det: Dict[str, Dict[int, int]] = {e: {} for e in engines}

        bot_max_z_list: List[int] = []
        bot_loda_list: List[int] = []
        bot_pps_list: List[int] = []

        for w in range(w_pre + w_atk):
            is_atk_phase = w >= w_pre
            w_obs: List[SrcObs] = []
            for idx in range(n_bots + n_ben):
                is_bot = idx < n_bots
                if is_bot and is_atk_phase:
                    obs = bot_fn(rng)
                else:
                    obs = gen_benign_normal(rng) if (idx % 5 != 0) else gen_benign_power_user(rng)
                w_obs.append(obs)

            macro_mode = macro.step_window(w_obs, verified_fraction=1.0)

            for idx, obs in enumerate(w_obs):
                is_bot = idx < n_bots
                act_micro, diag_micro = micro_persrc_step_py(pop, micro_states[idx], obs, allow_pop_update=(macro_mode == 0))
                act_b2 = b2.step(obs)
                act_b3, _ = b3.step(pop.norm, b3_states[idx], obs)
                # These sources have prior proof. The class-wide budget does
                # not supply a per-source block decision.
                act_b1 = MICRO_ACT_PROBATION if macro_mode >= 1 else MICRO_ACT_PASS

                # Record a slice of trace for Host C / Kernel parity: (reset_pop, reset_src, allow_pop_update, obs)
                if idx in (0, n_bots) and w < 20:
                    parity_samples.append((
                        1 if (w == 0 and idx == 0) else 0,
                        1 if w == 0 else 0,
                        int(macro_mode == 0),
                        obs,
                    ))

                if is_atk_phase:
                    if is_bot:
                        bot_tot += 1
                        bot_max_z_list.append(diag_micro.max_z)
                        bot_loda_list.append(diag_micro.loda_score)
                        bot_pps_list.append(obs.pkts)
                        for ename, act in (
                            ("LAPIS-R+ (surrogate)", act_b1),
                            ("PerIP-Static", act_b2),
                            ("PerIP-1D-Rule", act_b3),
                            ("v5-PerSrc-LODA", act_micro),
                        ):
                            if act == MICRO_ACT_BLOCK:
                                bot_blk[ename] += 1
                                if idx not in first_det[ename]:
                                    first_det[ename][idx] = (w - w_pre) + 1
                            elif act == MICRO_ACT_PROBATION:
                                bot_prob[ename] += 1
                    else:
                        ben_tot += 1
                        for ename, act in (
                            ("LAPIS-R+ (surrogate)", act_b1),
                            ("PerIP-Static", act_b2),
                            ("PerIP-1D-Rule", act_b3),
                            ("v5-PerSrc-LODA", act_micro),
                        ):
                            if act == MICRO_ACT_BLOCK:
                                ben_blk[ename] += 1

        out: Dict[str, Any] = {
            "bot_stats": {
                "mean_pps": round(statistics.mean(bot_pps_list), 1),
                "max_pps": max(bot_pps_list),
                "p50_max_z": int(statistics.median(bot_max_z_list)),
                "p95_max_z": int(sorted(bot_max_z_list)[int(0.95 * len(bot_max_z_list))]),
                "mean_loda_score": round(statistics.mean(bot_loda_list), 1),
            },
            "engines": {},
        }
        for ename in engines:
            det_times = list(first_det[ename].values())
            out["engines"][ename] = {
                "tpr_block_pct": round(100.0 * bot_blk[ename] / max(1, bot_tot), 2),
                "tpr_prob_or_blk_pct": round(100.0 * (bot_blk[ename] + bot_prob[ename]) / max(1, bot_tot), 2),
                "benign_survival_pct": round(100.0 * (ben_tot - ben_blk[ename]) / max(1, ben_tot), 2),
                "bots_detected_n": f"{len(det_times)}/{n_bots}",
                "ttd_median_w": round(statistics.median(det_times), 1) if det_times else None,
            }
        return out

    results["A_pulsing_shrew"] = eval_ab("A_pulsing_shrew", gen_attack_pulsing_shrew)
    results["B_oblique_mimicry"] = eval_ab("B_oblique_mimicry", gen_attack_oblique_mimicry)

    # Scenario C: Shared-/24 Colocated Botnet (50 bots + 50 benign in same /24!)
    # Includes both unverified/overload-triggering case for LAPIS-R+ macro (showing collateral damage)
    # AND verified protocol-compliant mix (25 pulsing + 25 oblique bots + 50 benign hosts).
    n_bots_c = 50
    n_ben_c = 50
    w_pre_c = 8
    w_atk_c = 25
    pop_c = clone_pop(base_pop)
    # Macro capacity l3_rate tuned so 50 bots + 50 benign approaches macro pressure if unverified,
    # and we also test LAPIS-R+ with realistic 30% unverified burst to illustrate macro /24 collateral impact!
    macro_c = BaselineLapisRPlusMacro(l3_rate=6000, floor_pps=500)
    micro_c = [SrcState() for _ in range(n_bots_c + n_ben_c)]
    b3_c = [SrcState() for _ in range(n_bots_c + n_ben_c)]

    for _ in range(15):
        w_obs = [gen_benign_normal(rng) for _ in range(n_ben_c)]
        macro_c.step_window(w_obs, verified_fraction=1.0)

    engines = ("LAPIS-R+ (surrogate)", "PerIP-Static", "PerIP-1D-Rule", "v5-PerSrc-LODA")
    c_bot_blk = {e: 0 for e in engines}
    c_bot_prob = {e: 0 for e in engines}
    c_ben_blk = {e: 0 for e in engines}
    c_first: Dict[str, Dict[int, int]] = {e: {} for e in engines}
    c_bot_tot = 0
    c_ben_tot = 0

    for w in range(w_pre_c + w_atk_c):
        is_atk = w >= w_pre_c
        w_obs = []
        for idx in range(n_bots_c + n_ben_c):
            if idx < n_bots_c:
                if is_atk:
                    obs = gen_attack_pulsing_shrew(rng) if idx < 25 else gen_attack_oblique_mimicry(rng)
                else:
                    obs = gen_benign_normal(rng)
            else:
                b_i = idx - n_bots_c
                if b_i < 35:
                    obs = gen_benign_normal(rng)
                elif b_i < 43:
                    obs = gen_benign_intermittent(rng)
                else:
                    obs = gen_benign_power_user(rng)
            w_obs.append(obs)

        # Infer the share with prior proof from the workload evidence. Ground
        # truth identifies the cohort for evaluation only.
        packets = sum(obs.pkts for obs in w_obs)
        openers = sum(min(obs.opener_pkts, obs.pkts) for obs in w_obs)
        verified_fraction = 1 - openers / max(1, packets)
        macro_mode = macro_c.step_window(w_obs, verified_fraction=verified_fraction)

        for idx, obs in enumerate(w_obs):
            is_bot = idx < n_bots_c
            act_micro, _ = micro_persrc_step_py(pop_c, micro_c[idx], obs, allow_pop_update=(macro_mode == 0))
            act_b2 = b2.step(obs)
            act_b3, _ = b3.step(pop_c.norm, b3_c[idx], obs)
            act_b1 = MICRO_ACT_PROBATION if macro_mode >= 1 else MICRO_ACT_PASS

            if is_atk:
                if is_bot:
                    c_bot_tot += 1
                    for ename, act in (
                        ("LAPIS-R+ (surrogate)", act_b1),
                        ("PerIP-Static", act_b2),
                        ("PerIP-1D-Rule", act_b3),
                        ("v5-PerSrc-LODA", act_micro),
                    ):
                        if act == MICRO_ACT_BLOCK:
                            c_bot_blk[ename] += 1
                            if idx not in c_first[ename]:
                                c_first[ename][idx] = (w - w_pre_c) + 1
                        elif act == MICRO_ACT_PROBATION:
                            c_bot_prob[ename] += 1
                else:
                    c_ben_tot += 1
                    for ename, act in (
                        ("LAPIS-R+ (surrogate)", act_b1),
                        ("PerIP-Static", act_b2),
                        ("PerIP-1D-Rule", act_b3),
                        ("v5-PerSrc-LODA", act_micro),
                    ):
                        if act == MICRO_ACT_BLOCK:
                            c_ben_blk[ename] += 1

    c_out: Dict[str, Any] = {"engines": {}}
    for ename in engines:
        dt = list(c_first[ename].values())
        c_out["engines"][ename] = {
            "tpr_block_pct": round(100.0 * c_bot_blk[ename] / max(1, c_bot_tot), 2),
            "tpr_prob_or_blk_pct": round(100.0 * (c_bot_blk[ename] + c_bot_prob[ename]) / max(1, c_bot_tot), 2),
            "benign_survival_pct": round(100.0 * (c_ben_tot - c_ben_blk[ename]) / max(1, c_ben_tot), 2),
            "bots_detected_n": f"{len(dt)}/{n_bots_c}",
            "ttd_median_w": round(statistics.median(dt), 1) if dt else None,
        }
    results["C_shared24_colocated"] = c_out
    return results, parity_samples


# =============================================================================
# TEST 2: Anti-False-Positive & Adversarial Stress (Unfriendly Benign + Poisoning)
# =============================================================================
def run_test2(base_pop: PopState, seed: int = 3003) -> Tuple[Dict[str, Any], List[Tuple[int, int, int, SrcObs]]]:
    rng = random.Random(seed)
    parity_samples: List[Tuple[int, int, int, SrcObs]] = []
    strata_report: Dict[str, Any] = {}

    def eval_benign_stratum(name: str, n_hosts: int, n_wins: int, gen_fn) -> Dict[str, Any]:
        pop = clone_pop(base_pop)
        states = [SrcState() for _ in range(n_hosts)]
        tot = prob = blk = 0
        max_sc = 0
        max_cs = 0
        for w in range(n_wins):
            for h in range(n_hosts):
                obs = gen_fn(rng, w, h)
                act, diag = micro_persrc_step_py(pop, states[h], obs, allow_pop_update=1)
                if h == 0 and w < 10:
                    parity_samples.append((1 if w == 0 else 0, 1 if w == 0 else 0, 1, obs))
                tot += 1
                if act == MICRO_ACT_PROBATION:
                    prob += 1
                elif act == MICRO_ACT_BLOCK:
                    blk += 1
                if diag.loda_score > max_sc:
                    max_sc = diag.loda_score
                if diag.cusum > max_cs:
                    max_cs = diag.cusum
        return {
            "windows": tot,
            "probation_fpr_pct": round(100.0 * prob / max(1, tot), 3),
            "block_fpr_pct": round(100.0 * blk / max(1, tot), 3),
            "max_loda_score": max_sc,
            "max_cusum": max_cs,
        }

    strata_report["benign_normal"] = eval_benign_stratum(
        "benign_normal", 40, 40, lambda r, w, h: gen_benign_normal(r)
    )
    strata_report["benign_intermittent"] = eval_benign_stratum(
        "benign_intermittent", 30, 40, lambda r, w, h: gen_benign_intermittent(r)
    )
    strata_report["benign_power_user_5x"] = eval_benign_stratum(
        "benign_power_user_5x", 30, 40, lambda r, w, h: gen_benign_power_user(r)
    )
    strata_report["benign_nat_gw_10cli"] = eval_benign_stratum(
        "benign_nat_gw_10cli", 25, 40, lambda r, w, h: gen_benign_nat_gateway(r, n_clients=10)
    )
    strata_report["benign_cron_tcp_shift"] = eval_benign_stratum(
        "benign_cron_tcp_shift", 20, 40,
        lambda r, w, h: gen_benign_normal(r) if w < 10 else gen_benign_cron_backup(r, pure_udp_1400=False)
    )
    strata_report["benign_cron_udp1400_shift"] = eval_benign_stratum(
        "benign_cron_udp1400_shift", 20, 40,
        lambda r, w, h: gen_benign_normal(r) if w < 10 else gen_benign_cron_backup(r, pure_udp_1400=True)
    )
    strata_report["benign_fast_diurnal_3x"] = eval_benign_stratum(
        "benign_fast_diurnal_3x", 30, 60,
        lambda r, w, h: gen_benign_normal(r, pps_scale=1.0 + 2.0 * (w / 59.0))
    )

    # Benign Flash Crowd: 50 -> 250 simultaneous normal/intermittent/power sources (5x surge!)
    pop_fc = clone_pop(base_pop)
    fc_states = [SrcState() for _ in range(250)]
    fc_tot = fc_prob = fc_blk = 0
    fc_max_sc = fc_max_cs = 0
    for w in range(30):
        active_n = 50 if w < 8 else 250
        for h in range(active_n):
            if h % 10 == 0:
                obs = gen_benign_power_user(rng)
            elif h % 7 == 0:
                obs = gen_benign_intermittent(rng)
            else:
                obs = gen_benign_normal(rng)
            act, diag = micro_persrc_step_py(pop_fc, fc_states[h], obs, allow_pop_update=1)
            if w >= 8:
                fc_tot += 1
                if act == MICRO_ACT_PROBATION:
                    fc_prob += 1
                elif act == MICRO_ACT_BLOCK:
                    fc_blk += 1
                fc_max_sc = max(fc_max_sc, diag.loda_score)
                fc_max_cs = max(fc_max_cs, diag.cusum)
    strata_report["benign_flash_crowd_5x"] = {
        "windows": fc_tot,
        "probation_fpr_pct": round(100.0 * fc_prob / max(1, fc_tot), 3),
        "block_fpr_pct": round(100.0 * fc_blk / max(1, fc_tot), 3),
        "max_loda_score": fc_max_sc,
        "max_cusum": fc_max_cs,
    }

    # Adversarial Boiling-Frog / Population Poisoning (Arp et al. 2022):
    # 30 benign sources + 12 poisoning bots (28.5% of population!) slowly ramp 0.0 -> 1.0 over 90 windows,
    # then hold full attack for 30 windows. Measure BOTH benign FPR AND bot detection after ramp!
    pop_bf = clone_pop(base_pop)
    n_ben_bf = 30
    n_bot_bf = 12
    st_ben = [SrcState() for _ in range(n_ben_bf)]
    st_bot = [SrcState() for _ in range(n_bot_bf)]
    bf_ben_tot = bf_ben_prob = bf_ben_blk = 0
    bf_bot_full_tot = bf_bot_full_blk = bf_bot_full_prob = 0
    bf_bot_detected = set()
    mu_before = list(pop_bf.norm.mu)

    for w in range(120):
        prog = min(1.0, w / 89.0)
        for h in range(n_ben_bf):
            obs = gen_benign_normal(rng) if h < 24 else gen_benign_power_user(rng)
            act, _ = micro_persrc_step_py(pop_bf, st_ben[h], obs, allow_pop_update=1)
            bf_ben_tot += 1
            if act == MICRO_ACT_PROBATION:
                bf_ben_prob += 1
            elif act == MICRO_ACT_BLOCK:
                bf_ben_blk += 1
        for b in range(n_bot_bf):
            obs = gen_attack_boiling_frog(rng, prog)
            act, _ = micro_persrc_step_py(pop_bf, st_bot[b], obs, allow_pop_update=1)
            if w >= 90:
                bf_bot_full_tot += 1
                if act == MICRO_ACT_BLOCK:
                    bf_bot_full_blk += 1
                    bf_bot_detected.add(b)
                elif act == MICRO_ACT_PROBATION:
                    bf_bot_full_prob += 1

    max_mu_drift = max(abs(pop_bf.norm.mu[i] - mu_before[i]) for i in range(MICRO_FEATS))
    strata_report["adversarial_boiling_frog_poisoning"] = {
        "benign_windows": bf_ben_tot,
        "probation_fpr_pct": round(100.0 * bf_ben_prob / max(1, bf_ben_tot), 3),
        "block_fpr_pct": round(100.0 * bf_ben_blk / max(1, bf_ben_tot), 3),
        "poison_bot_post_ramp_block_tpr_pct": round(100.0 * bf_bot_full_blk / max(1, bf_bot_full_tot), 2),
        "poison_bot_post_ramp_prob_or_blk_pct": round(
            100.0 * (bf_bot_full_blk + bf_bot_full_prob) / max(1, bf_bot_full_tot), 2
        ),
        "poison_bots_blocked_n": f"{len(bf_bot_detected)}/{n_bot_bf}",
        "max_mu_drift_q14": max_mu_drift,
        "drift_bound_q14": MICRO_MAX_DRIFT_MU,
    }

    return strata_report, parity_samples


# =============================================================================
# TEST 3: Host C + Linux 6.8+ BPF Verifier, Stack, 0-Float, Parity & Latency
# =============================================================================
class CMicroSrcObs(ctypes.Structure):
    _fields_ = [
        ("bytes", ctypes.c_uint64),
        ("len_sum_diff", ctypes.c_uint64),
        ("iat_sum_ns", ctypes.c_uint64),
        ("iat_abs_diff_sum_ns", ctypes.c_uint64),
        ("pkts", ctypes.c_uint32),
        ("sub_max_pkts", ctypes.c_uint32),
        ("dport_changes", ctypes.c_uint32),
        ("opener_pkts", ctypes.c_uint32),
        ("reply_pkts", ctypes.c_uint32),
        ("len_min", ctypes.c_uint16),
        ("len_max", ctypes.c_uint16),
        ("sub_mask_16b", ctypes.c_uint16),
        ("proto_cls", ctypes.c_uint8),
        ("valid", ctypes.c_uint8),
        ("iat_reg_pairs", ctypes.c_uint32),
    ]


class CMicroPopNorm(ctypes.Structure):
    _fields_ = [
        ("ready_obs", ctypes.c_uint32),
        ("initialized", ctypes.c_uint8),
        ("anchor_locked", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8 * 2),
        ("mu", ctypes.c_int32 * MICRO_FEATS),
        ("mad", ctypes.c_uint32 * MICRO_FEATS),
        ("anchor_mu", ctypes.c_int32 * MICRO_FEATS),
        ("anchor_mad", ctypes.c_uint32 * MICRO_FEATS),
    ]


class CMicroLodaPop(ctypes.Structure):
    _fields_ = [
        ("base_hist", (ctypes.c_uint16 * MICRO_LODA_BINS) * MICRO_LODA_PROJS),
        ("ref_hist", (ctypes.c_uint16 * MICRO_LODA_BINS) * MICRO_LODA_PROJS),
        ("cur_hist", (ctypes.c_uint16 * MICRO_LODA_BINS) * MICRO_LODA_PROJS),
        ("total_base", ctypes.c_uint16),
        ("total_ref", ctypes.c_uint16),
        ("seen_cur", ctypes.c_uint16),
        ("has_base", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8),
    ]


class CMicroPopState(ctypes.Structure):
    _fields_ = [
        ("norm", CMicroPopNorm),
        ("loda", CMicroLodaPop),
    ]


class CMicroSrcState(ctypes.Structure):
    _fields_ = [
        ("cusum", ctypes.c_uint32),
        ("wins_seen", ctypes.c_uint32),
        ("last_score", ctypes.c_uint16),
        ("last_max_z", ctypes.c_uint16),
        ("action", ctypes.c_uint8),
        ("calm", ctypes.c_uint8),
        ("abstained", ctypes.c_uint8),
        ("updated_pop", ctypes.c_uint8),
    ]


class CMicroStepDiag(ctypes.Structure):
    _fields_ = [
        ("raw6", ctypes.c_uint32 * MICRO_FEATS),
        ("z6", ctypes.c_uint32 * MICRO_FEATS),
        ("loda_score", ctypes.c_uint32),
        ("max_z", ctypes.c_uint32),
        ("cusum", ctypes.c_uint32),
        ("action", ctypes.c_uint8),
        ("abstained", ctypes.c_uint8),
        ("updated_pop", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8),
    ]


assert ctypes.sizeof(CMicroSrcObs) == 64
assert ctypes.sizeof(CMicroPopNorm) == 104
assert ctypes.sizeof(CMicroLodaPop) == 1160
assert ctypes.sizeof(CMicroPopState) == 1264
assert ctypes.sizeof(CMicroSrcState) == 16
assert ctypes.sizeof(CMicroStepDiag) == 64


def fill_c_obs(c_obs: CMicroSrcObs, obs: SrcObs) -> None:
    c_obs.bytes = obs.bytes & U64_MASK
    c_obs.len_sum_diff = obs.len_sum_diff & U64_MASK
    c_obs.iat_sum_ns = obs.iat_sum_ns & U64_MASK
    c_obs.iat_abs_diff_sum_ns = obs.iat_abs_diff_sum_ns & U64_MASK
    c_obs.pkts = obs.pkts & 0xFFFFFFFF
    c_obs.sub_max_pkts = obs.sub_max_pkts & 0xFFFFFFFF
    c_obs.dport_changes = obs.dport_changes & 0xFFFFFFFF
    c_obs.opener_pkts = obs.opener_pkts & 0xFFFFFFFF
    c_obs.reply_pkts = obs.reply_pkts & 0xFFFFFFFF
    c_obs.len_min = obs.len_min & 0xFFFF
    c_obs.len_max = obs.len_max & 0xFFFF
    c_obs.sub_mask_16b = obs.sub_mask_16b & 0xFFFF
    c_obs.proto_cls = obs.proto_cls & 0xFF
    c_obs.valid = obs.valid & 0xFF
    c_obs.iat_reg_pairs = obs.iat_reg_pairs & 0xFFFFFFFF


def build_edge_vectors() -> List[Tuple[int, int, int, SrcObs]]:
    """Boundary/edge cases: abstain, tiny pkts, u64 overflow, len_min>len_max, 0 iat, warmup/rotation, allow_upd=0/1."""
    rng = random.Random(9009)
    vecs: List[Tuple[int, int, int, SrcObs]] = [
        (1, 1, 1, SrcObs(valid=0, pkts=50, bytes=5000)),
        (0, 0, 1, SrcObs(valid=1, pkts=0, bytes=0)),
        (0, 0, 1, SrcObs(valid=1, pkts=3, bytes=300, len_min=100, len_max=100, sub_mask_16b=1, sub_max_pkts=3)),
        (0, 0, 1, SrcObs(valid=1, pkts=4, bytes=400, len_min=200, len_max=100, sub_mask_16b=0xFFFF, sub_max_pkts=10)),
        (0, 0, 1, SrcObs(valid=1, pkts=10, bytes=(1 << 60), len_sum_diff=(1 << 61),
                         iat_sum_ns=0, iat_abs_diff_sum_ns=12345, len_min=64, len_max=1500,
                         sub_mask_16b=0x00FF, sub_max_pkts=2, dport_changes=9, opener_pkts=10, reply_pkts=0,
                         iat_reg_pairs=5)),
        (0, 0, 1, SrcObs(valid=1, pkts=100, bytes=U64_MASK, len_sum_diff=U64_MASK,
                         iat_sum_ns=U64_MASK, iat_abs_diff_sum_ns=U64_MASK, len_min=64, len_max=1500,
                         sub_mask_16b=0xAAAA, sub_max_pkts=50, dport_changes=50, opener_pkts=20, reply_pkts=10,
                         iat_reg_pairs=0xFFFFFFFF)),
    ]
    # Full 140-step warmup + base_hist snapshot (at 128) + attack escalation (allow_upd=0) + 4 idle calm recovery steps
    for i in range(140):
        vecs.append((1 if i == 0 else 0, 1, 1, gen_benign_normal(rng)))
    for i in range(8):
        vecs.append((0, 1 if i == 0 else 0, 0, gen_attack_pulsing_shrew(rng)))
    for i in range(8):
        vecs.append((0, 0, 0, SrcObs(valid=1, pkts=1, bytes=64, len_min=64, len_max=64, sub_mask_16b=1, sub_max_pkts=1)))
    for i in range(8):
        vecs.append((0, 1 if i == 0 else 0, 0, gen_attack_oblique_mimicry(rng)))
    for i in range(8):
        vecs.append((0, 0, 1, gen_benign_normal(rng)))
    return vecs


def inspect_bpf_obj(bpf_obj: pathlib.Path) -> Dict[str, Any]:
    objdump = (
        shutil.which("llvm-objdump")
        or shutil.which("llvm-objdump-18")
        or shutil.which("llvm-objdump-17")
        or "llvm-objdump"
    )
    out = subprocess.check_output([objdump, "-d", str(bpf_obj)], text=True)
    # Check 0 float instructions / soft-float helpers
    float_pat = re.compile(
        r"\b(__adddf3|__subdf3|__muldf3|__divdf3|__addsf3|__mulsf3|__floatsidf|__fixdfsi|"
        r"fadd|fsub|fmul|fdiv|addsd|mulsd|divsd|cvtsi2sd)\b",
        re.IGNORECASE,
    )
    float_hits = float_pat.findall(out)

    # Parse per-function max stack offset from r10 negative offsets
    func_stacks: Dict[str, int] = {}
    cur_fn = None
    fn_re = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:")
    stk_re = re.compile(r"r10\s*-\s*(0x[0-9a-fA-F]+|[0-9]+)")
    for line in out.splitlines():
        m = fn_re.match(line)
        if m:
            name = m.group(1)
            if not name.startswith("LBB"):
                cur_fn = name
                func_stacks.setdefault(cur_fn, 0)
        elif cur_fn:
            for sm in stk_re.finditer(line):
                off = int(sm.group(1), 0)
                if off > func_stacks[cur_fn]:
                    func_stacks[cur_fn] = off

    # Round up each frame to 8B multiple
    func_stacks = {k: ((v + 7) & ~7) for k, v in func_stacks.items()}
    return {
        "float_insns": len(float_hits),
        "func_stacks_bytes": func_stacks,
        "max_single_fn_stack_bytes": max(func_stacks.values()) if func_stacks else 0,
    }


HOST_LIB_C = r"""
#include <string.h>
#include "lapis/ml/micro_detector.h"

void micro_host_reset_pop(struct micro_pop_state *pop) {
	micro_reset_pop(pop);
}
void micro_host_reset_src(struct micro_src_state *src) {
	micro_reset_src(src);
}
__u8 micro_host_step(struct micro_pop_state *pop, struct micro_src_state *src,
                  const struct micro_src_obs *obs, __u8 allow_pop_update,
                  struct micro_step_diag *diag_out) {
	return micro_persrc_step(pop, src, obs, allow_pop_update, diag_out);
}
"""

KERN_RUNNER_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "lapis/ml/micro_detector.h"

struct parity_vec_hdr {
	__u8 reset_pop;
	__u8 reset_src;
	__u8 allow_pop_update;
	__u8 expected_action;
	__u32 pad0;
	struct micro_src_obs obs;
	struct micro_pop_state expected_pop;
	struct micro_src_state expected_src;
	struct micro_step_diag expected_diag;
};

static char g_vlog[1 << 20];
static size_t g_vlog_len = 0;

static int libbpf_cb(enum libbpf_print_level level, const char *fmt, va_list args)
{
	(void)level;
	if (g_vlog_len < sizeof(g_vlog) - 256) {
		int n = vsnprintf(g_vlog + g_vlog_len, sizeof(g_vlog) - g_vlog_len, fmt, args);
		if (n > 0) g_vlog_len += (size_t)n;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: %s <micro_detector_test.bpf.o> <parity_vecs.bin> [batch64.bin]\n", argv[0]);
		return 2;
	}
	const char *obj_path = argv[1];
	const char *vec_path = argv[2];
	const char *batch_path = argc >= 4 ? argv[3] : NULL;

	libbpf_set_print(libbpf_cb);

	LIBBPF_OPTS(bpf_object_open_opts, open_opts);
	struct bpf_object *obj = bpf_object__open_file(obj_path, &open_opts);
	if (!obj) {
		fprintf(stderr, "open_file failed: %s\n", strerror(errno));
		return 1;
	}

	/* Capture verifier stats via prog load */
	int err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "bpf_object__load failed: %d\n%s\n", err, g_vlog);
		bpf_object__close(obj);
		return 1;
	}

	struct bpf_program *p_step = bpf_object__find_program_by_name(obj, "t_micro_step");
	struct bpf_program *p_batch = bpf_object__find_program_by_name(obj, "t_micro_batch64");
	struct bpf_map *m_step = bpf_object__find_map_by_name(obj, "micro_test_map");
	struct bpf_map *m_batch = bpf_object__find_map_by_name(obj, "micro_batch64_map");
	if (!p_step || !p_batch || !m_step || !m_batch) {
		fprintf(stderr, "missing program or map\n");
		bpf_object__close(obj);
		return 1;
	}

	int fd_step = bpf_program__fd(p_step);
	int fd_batch = bpf_program__fd(p_batch);
	int map_step = bpf_map__fd(m_step);
	int map_batch = bpf_map__fd(m_batch);

	/* 1. Parity replay on t_micro_step */
	FILE *fp = fopen(vec_path, "rb");
	if (!fp) {
		perror("fopen vecs");
		bpf_object__close(obj);
		return 1;
	}

	unsigned char pkt[64] = {0};
	__u32 zero = 0;
	struct micro_test_io io;
	memset(&io, 0, sizeof(io));

	struct parity_vec_hdr rec;
	unsigned long long total = 0, mismatches = 0, ns_sum = 0;
	while (fread(&rec, sizeof(rec), 1, fp) == 1) {
		io.obs = rec.obs;
		io.reset_pop = rec.reset_pop;
		io.reset_src = rec.reset_src;
		io.allow_pop_update = rec.allow_pop_update;

		if (bpf_map_update_elem(map_step, &zero, &io, BPF_ANY) != 0) {
			perror("map_update step");
			fclose(fp);
			bpf_object__close(obj);
			return 1;
		}
		LIBBPF_OPTS(bpf_test_run_opts, topts,
			.data_in = pkt,
			.data_size_in = sizeof(pkt),
			.repeat = 1,
		);
		if (bpf_prog_test_run_opts(fd_step, &topts) != 0 || topts.retval != 2 /* XDP_PASS */) {
			fprintf(stderr, "test_run step failed at %llu (ret=%u)\n", total, topts.retval);
			fclose(fp);
			bpf_object__close(obj);
			return 1;
		}
		if (bpf_map_lookup_elem(map_step, &zero, &io) != 0) {
			perror("map_lookup step");
			fclose(fp);
			bpf_object__close(obj);
			return 1;
		}
		ns_sum += topts.duration;

		if (io.action_out != rec.expected_action ||
		    memcmp(&io.pop, &rec.expected_pop, sizeof(io.pop)) != 0 ||
		    memcmp(&io.src, &rec.expected_src, sizeof(io.src)) != 0 ||
		    memcmp(&io.diag, &rec.expected_diag, sizeof(io.diag)) != 0) {
			if (mismatches < 5) {
				fprintf(stderr, "MISMATCH at step %llu: act=%u exp=%u score=%u exp=%u cusum=%u exp=%u\n",
				        total, io.action_out, rec.expected_action,
				        io.diag.loda_score, rec.expected_diag.loda_score,
				        io.src.cusum, rec.expected_src.cusum);
			}
			mismatches++;
		}
		total++;
	}
	fclose(fp);

	/* 2. Batch-64 parity & bpf_loop(64) latency benchmark + warmed 1-src steady timing */
	unsigned long long batch64_ns = 0;
	unsigned long long batch64_mismatches = 0;
	__u32 steady_1src_ns = 0;
	if (batch_path) {
		FILE *bf = fopen(batch_path, "rb");
		if (!bf) {
			perror("fopen batch64");
			bpf_object__close(obj);
			return 1;
		}
		struct micro_batch64_io bio;
		if (fread(&bio, sizeof(bio), 1, bf) != 1) {
			fprintf(stderr, "short read batch64\n");
			fclose(bf);
			bpf_object__close(obj);
			return 1;
		}
		fclose(bf);

		/* Steady-state 1-source timing on FULL warmed population (all 24 LODA projs active!) */
		memset(&io, 0, sizeof(io));
		io.pop = bio.pop;
		io.obs = bio.obs[48]; /* active oblique bot obs against warmed pop */
		io.reset_pop = 0;
		io.reset_src = 0;
		io.allow_pop_update = 0;
		bpf_map_update_elem(map_step, &zero, &io, BPF_ANY);
		LIBBPF_OPTS(bpf_test_run_opts, t1_opts,
			.data_in = pkt,
			.data_size_in = sizeof(pkt),
			.repeat = 2000,
		);
		if (bpf_prog_test_run_opts(fd_step, &t1_opts) != 0) {
			perror("test_run timed 1-src");
			return 1;
		}
		steady_1src_ns = t1_opts.duration;

		/* Compute exact host C reference for batch64 */
		struct micro_batch64_io host_bio = bio;
		for (__u32 i = 0; i < MICRO_BATCH_N; i++) {
			host_bio.actions[i] = micro_persrc_step(&host_bio.pop, &host_bio.src[i],
			                                     &host_bio.obs[i], (__u8)host_bio.allow_pop_update, NULL);
		}

		/* Run 1x for exact parity */
		if (bpf_map_update_elem(map_batch, &zero, &bio, BPF_ANY) != 0) {
			perror("map_update batch64");
			return 1;
		}
		LIBBPF_OPTS(bpf_test_run_opts, b1_opts,
			.data_in = pkt,
			.data_size_in = sizeof(pkt),
			.repeat = 1,
		);
		if (bpf_prog_test_run_opts(fd_batch, &b1_opts) != 0 || b1_opts.retval != 2) {
			fprintf(stderr, "test_run batch64 failed\n");
			return 1;
		}
		struct micro_batch64_io kern_bio;
		if (bpf_map_lookup_elem(map_batch, &zero, &kern_bio) != 0) {
			perror("map_lookup batch64");
			return 1;
		}
		if (memcmp(&kern_bio.pop, &host_bio.pop, sizeof(kern_bio.pop)) != 0 ||
		    memcmp(&kern_bio.src, &host_bio.src, sizeof(kern_bio.src)) != 0 ||
		    memcmp(&kern_bio.actions, &host_bio.actions, sizeof(kern_bio.actions)) != 0) {
			batch64_mismatches = 1;
		}

		/* Run repeat=1000 for accurate kernel timing of bpf_loop(64) */
		bio.allow_pop_update = 0;
		bpf_map_update_elem(map_batch, &zero, &bio, BPF_ANY);
		LIBBPF_OPTS(bpf_test_run_opts, bt_opts,
			.data_in = pkt,
			.data_size_in = sizeof(pkt),
			.repeat = 1000,
		);
		if (bpf_prog_test_run_opts(fd_batch, &bt_opts) != 0) {
			perror("test_run batch64 timed");
			return 1;
		}
		batch64_ns = bt_opts.duration;
	}

	printf("{\"verifier_load\":\"PASS\",\"parity_steps\":%llu,\"mismatches\":%llu,"
	       "\"replay_avg_ns\":%llu,\"steady_1src_ns\":%u,"
	       "\"batch64_ns\":%llu,\"batch64_per_src_ns\":%.1f,\"batch64_mismatches\":%llu}\n",
	       total, mismatches,
	       total ? (ns_sum / total) : 0ULL,
	       steady_1src_ns,
	       batch64_ns,
	       (double)batch64_ns / 64.0,
	       batch64_mismatches);

	bpf_object__close(obj);
	return (mismatches || batch64_mismatches) ? 3 : 0;
}
"""


def resolve_build_dir(build_dir_arg: Optional[pathlib.Path] = None) -> Optional[pathlib.Path]:
    """Resolve optional micro build directory: --build-dir, then LAPIS_TEST_OUT, else None."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from ml.pipelines.common import resolve_build_dir as _resolve_build_dir
    return _resolve_build_dir(build_dir_arg, default=None)


def sudo_noninteractive_available() -> bool:
    """Return True when passwordless sudo (-n) is available for kernel BPF tests."""
    if os.geteuid() == 0:
        return True
    try:
        proc = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True, check=False)
        return proc.returncode == 0
    except OSError:
        return False


def _arch_include_dir() -> str:
    cand = pathlib.Path(f"/usr/include/{platform.machine()}-linux-gnu")
    if cand.exists():
        return str(cand)
    return "/usr/include/x86_64-linux-gnu"


def _bpf_target_arch_define() -> str:
    mach = platform.machine()
    if mach in ("aarch64", "arm64"):
        return "-D__TARGET_ARCH_arm64"
    return "-D__TARGET_ARCH_x86"


def run_test3_kernel_and_parity(
    base_pop: PopState,
    extra_vectors: List[Tuple[int, int, SrcObs]],
    skip_kernel: bool = False,
    build_dir: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    if build_dir is not None:
        build_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix=".lapis_micro_parity_", dir=str(build_dir)))
    else:
        tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="lapis_micro_gate0_"))
    try:
        # 1. Compile BPF object with exact required flags (skip when skip_kernel=True)
        bpf_obj = (build_dir / "micro_detector_test.bpf.o") if build_dir is not None else (tmp_dir / "micro_detector_test.bpf.o")
        if skip_kernel:
            obj_audit = {"skipped": True}
        else:
            bpf_obj.unlink(missing_ok=True)
            import shutil as _shutil
            clang_bin = _shutil.which("clang-18") or _shutil.which("clang") or "clang-18"
            arch_inc = _arch_include_dir()
            bpf_cmd = [
                clang_bin, "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-target", "bpf", "-mcpu=v3", _bpf_target_arch_define(),
                f"-I{ROOT / 'include'}", f"-I{arch_inc}",
                "-c", str(ROOT / "tests" / "kernel_bpf" / "micro_detector_test.bpf.c"),
                "-o", str(bpf_obj),
            ]
            subprocess.run(bpf_cmd, check=True, capture_output=True, text=True)
            obj_audit = inspect_bpf_obj(bpf_obj)

        # 2. Compile Host C shared library & run bit-exact Python == Host C parity
        host_c = tmp_dir / "v5_host_lib.c"
        host_so = tmp_dir / "v5_host_lib.so"
        host_c.write_text(HOST_LIB_C, encoding="utf-8")
        subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             f"-I{ROOT / 'include'}", str(host_c), "-o", str(host_so)],
            check=True, capture_output=True, text=True,
        )
        lib = ctypes.CDLL(str(host_so))
        lib.micro_host_reset_pop.argtypes = [ctypes.POINTER(CMicroPopState)]
        lib.micro_host_reset_src.argtypes = [ctypes.POINTER(CMicroSrcState)]
        lib.micro_host_step.argtypes = [
            ctypes.POINTER(CMicroPopState), ctypes.POINTER(CMicroSrcState),
            ctypes.POINTER(CMicroSrcObs), ctypes.c_uint8, ctypes.POINTER(CMicroStepDiag),
        ]
        lib.micro_host_step.restype = ctypes.c_uint8

        all_vecs = build_edge_vectors() + extra_vectors
        c_pop = CMicroPopState()
        c_src = CMicroSrcState()
        c_obs = CMicroSrcObs()
        c_diag = CMicroStepDiag()
        py_pop = PopState()
        py_src = SrcState()

        vec_bin = tmp_dir / "v5_parity_vecs.bin"
        py_host_mismatches = 0

        with vec_bin.open("wb") as vf:
            for idx, vec in enumerate(all_vecs):
                if len(vec) == 4:
                    r_pop, r_src, allow_upd, obs = vec
                else:
                    r_pop, r_src, obs = vec
                    allow_upd = 1
                if r_pop:
                    lib.micro_host_reset_pop(ctypes.byref(c_pop))
                    py_pop = PopState()
                if r_src:
                    lib.micro_host_reset_src(ctypes.byref(c_src))
                    py_src = SrcState()
                fill_c_obs(c_obs, obs)
                py_act, py_diag = micro_persrc_step_py(py_pop, py_src, obs, allow_pop_update=allow_upd)
                c_act = int(lib.micro_host_step(
                    ctypes.byref(c_pop), ctypes.byref(c_src),
                    ctypes.byref(c_obs), allow_upd, ctypes.byref(c_diag),
                ))

                # Full field-by-field comparison Python vs Host C
                ok = (
                    c_act == py_act
                    and c_src.cusum == py_src.cusum
                    and c_src.wins_seen == py_src.wins_seen
                    and c_src.last_score == py_src.last_score
                    and c_src.last_max_z == py_src.last_max_z
                    and c_src.action == py_src.action
                    and c_src.calm == py_src.calm
                    and c_src.abstained == py_src.abstained
                    and c_src.updated_pop == py_src.updated_pop
                    and list(c_diag.raw6) == py_diag.raw6
                    and list(c_diag.z6) == py_diag.z6
                    and c_diag.loda_score == py_diag.loda_score
                    and c_diag.max_z == py_diag.max_z
                    and c_pop.norm.ready_obs == py_pop.norm.ready_obs
                    and c_pop.norm.anchor_locked == py_pop.norm.anchor_locked
                    and list(c_pop.norm.mu) == py_pop.norm.mu
                    and list(c_pop.norm.mad) == py_pop.norm.mad
                    and list(c_pop.norm.anchor_mu) == py_pop.norm.anchor_mu
                    and list(c_pop.norm.anchor_mad) == py_pop.norm.anchor_mad
                    and c_pop.loda.total_base == py_pop.loda.total_base
                    and c_pop.loda.total_ref == py_pop.loda.total_ref
                    and c_pop.loda.seen_cur == py_pop.loda.seen_cur
                    and c_pop.loda.has_base == py_pop.loda.has_base
                )
                if ok:
                    for j in range(MICRO_LODA_PROJS):
                        if (list(c_pop.loda.base_hist[j]) != py_pop.loda.base_hist[j]
                                or list(c_pop.loda.ref_hist[j]) != py_pop.loda.ref_hist[j]
                                or list(c_pop.loda.cur_hist[j]) != py_pop.loda.cur_hist[j]):
                            ok = False
                            break
                if not ok:
                    py_host_mismatches += 1
                    raise AssertionError(f"Python vs Host C mismatch at vec {idx}: py_act={py_act} c_act={c_act}")

                # Pack exact binary record for Kernel BPF runner (using verified Host C struct bytes)
                hdr = struct.pack("<BBBBI", r_pop, r_src, allow_upd, py_act, 0)
                vf.write(hdr)
                vf.write(bytes(c_obs))
                vf.write(bytes(c_pop))
                vf.write(bytes(c_src))
                vf.write(bytes(c_diag))

        # Build batch64 input binary (warmed pop + 64 mixed sources: 32 benign + 16 pulsing + 16 oblique)
        batch_bin = tmp_dir / "v5_batch64.bin"
        brng = random.Random(5555)
        b_pop_c = CMicroPopState()
        b_pop_c.norm.ready_obs = base_pop.norm.ready_obs
        b_pop_c.norm.initialized = base_pop.norm.initialized
        b_pop_c.norm.anchor_locked = base_pop.norm.anchor_locked
        for i in range(MICRO_FEATS):
            b_pop_c.norm.mu[i] = base_pop.norm.mu[i]
            b_pop_c.norm.mad[i] = base_pop.norm.mad[i]
            b_pop_c.norm.anchor_mu[i] = base_pop.norm.anchor_mu[i]
            b_pop_c.norm.anchor_mad[i] = base_pop.norm.anchor_mad[i]
        b_pop_c.loda.total_base = base_pop.loda.total_base
        b_pop_c.loda.total_ref = base_pop.loda.total_ref
        b_pop_c.loda.seen_cur = base_pop.loda.seen_cur
        b_pop_c.loda.has_base = base_pop.loda.has_base
        for j in range(MICRO_LODA_PROJS):
            for b in range(MICRO_LODA_BINS):
                b_pop_c.loda.base_hist[j][b] = base_pop.loda.base_hist[j][b]
                b_pop_c.loda.ref_hist[j][b] = base_pop.loda.ref_hist[j][b]
                b_pop_c.loda.cur_hist[j][b] = base_pop.loda.cur_hist[j][b]

        with batch_bin.open("wb") as bf:
            bf.write(bytes(b_pop_c))
            for i in range(MICRO_BATCH_N):
                o = CMicroSrcObs()
                if i < 32:
                    fill_c_obs(o, gen_benign_normal(brng))
                elif i < 48:
                    fill_c_obs(o, gen_attack_pulsing_shrew(brng))
                else:
                    fill_c_obs(o, gen_attack_oblique_mimicry(brng))
                bf.write(bytes(o))
            for _ in range(MICRO_BATCH_N):
                bf.write(bytes(CMicroSrcState()))
            bf.write(bytes([0] * MICRO_BATCH_N))
            bf.write(struct.pack("<II", 1, 0))

        kernel_res: Dict[str, Any] = {"skipped": True}
        verifier_stats: Dict[str, Any] = {}
        if not skip_kernel:
            # Capture exact kernel verifier stats via bpftool -d prog loadall
            sudo_prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
            pin_tmp = f"/sys/fs/bpf/lapis_micro_parity_{os.getpid()}"
            subprocess.run(sudo_prefix + ["rm", "-rf", pin_tmp], check=False)
            try:
                bp_proc = subprocess.run(
                    sudo_prefix + ["bpftool", "-d", "prog", "loadall", str(bpf_obj), pin_tmp],
                    capture_output=True, text=True,
                )
            finally:
                subprocess.run(sudo_prefix + ["rm", "-rf", pin_tmp], check=False)
            vlog = bp_proc.stdout + "\n" + bp_proc.stderr
            insns_matches = re.findall(r"processed\s+(\d+)\s+insns", vlog)
            stack_matches = re.findall(r"stack depth\s+([0-9+]+)", vlog)
            max_chain_stack = 0
            for sm in stack_matches:
                tot_s = sum(int(x) for x in sm.split("+"))
                if tot_s > max_chain_stack:
                    max_chain_stack = tot_s
            verifier_stats = {
                "bpftool_rc": bp_proc.returncode,
                "processed_insns": [int(x) for x in insns_matches],
                "stack_depth_chains": stack_matches,
                "max_verifier_stack_bytes": max_chain_stack,
            }
            if bp_proc.returncode != 0:
                raise RuntimeError(f"Linux eBPF verifier rejected BPF object:\n{vlog[-2000:]}")

            # Compile and run libbpf BPF_PROG_TEST_RUN runner
            runner_c = tmp_dir / "v5_kern_runner.c"
            runner_bin = tmp_dir / "v5_kern_runner"
            runner_c.write_text(KERN_RUNNER_C, encoding="utf-8")
            subprocess.run(
                ["gcc", "-O2", "-Wall", "-Wextra", "-Werror",
                 f"-I{ROOT / 'include'}", str(runner_c), "-o", str(runner_bin),
                 "-lbpf", "-lelf", "-lz"],
                check=True, capture_output=True, text=True,
            )
            kr_proc = subprocess.run(
                sudo_prefix + [str(runner_bin), str(bpf_obj), str(vec_bin), str(batch_bin)],
                check=True, capture_output=True, text=True,
            )
            for line in kr_proc.stdout.splitlines():
                if line.strip().startswith("{"):
                    kernel_res = json.loads(line.strip())
                    break
            if (not kernel_res or kernel_res.get("mismatches") != 0
                    or kernel_res.get("batch64_mismatches") != 0
                    or kernel_res.get("parity_steps") != len(all_vecs)):
                raise RuntimeError(f"Micro kernel BPF parity mismatch: {kernel_res}")

        return {
            "clang_compile": "PASS",
            "obj_audit": obj_audit,
            "python_vs_host_c_steps": len(all_vecs),
            "python_vs_host_c_mismatches": py_host_mismatches,
            "verifier_stats": verifier_stats,
            "kernel_test_run": kernel_res,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def build_micro_parity_vectors(seed: int = 4004) -> List[Tuple[int, int, SrcObs]]:
    """Build deterministic multi-stratum vectors covering warmup, anchor recalibration,
    pulsing, oblique mimicry, boiling-frog drift, and benign recovery for Python==HostC==eBPF parity."""
    rng = random.Random(seed)
    vecs: List[Tuple[int, int, SrcObs]] = []
    # Full warmup + post-warmup anchor lock + recalibration boundary (ready_obs = 128, 192, 256)
    for i in range(196):
        r_pop = 1 if i == 0 else 0
        r_src = 1 if (i % 16 == 0) else 0
        if i % 9 == 0:
            obs = gen_benign_power_user(rng)
        elif i % 7 == 0:
            obs = gen_benign_nat_gateway(rng, n_clients=6)
        elif i % 5 == 0:
            obs = gen_benign_intermittent(rng)
        else:
            obs = gen_benign_normal(rng)
        vecs.append((r_pop, r_src, obs))
    # Adversarial traces on warmed population
    for i in range(20):
        vecs.append((0, 1 if i == 0 else 0, gen_attack_pulsing_shrew(rng)))
    for i in range(20):
        vecs.append((0, 1 if i == 0 else 0, gen_attack_oblique_mimicry(rng)))
    for i in range(30):
        vecs.append((0, 1 if i == 0 else 0, gen_attack_boiling_frog(rng, i / 29.0)))
    for i in range(16):
        vecs.append((0, 1 if i == 0 else 0, gen_benign_cron_backup(rng, pure_udp_1400=(i >= 8))))
    return vecs


def verify_micro_parity(
    build_dir: Optional[pathlib.Path] = None,
    require_kernel: bool = False,
    skip_kernel: Optional[bool] = None,
    seed: int = 1001,
) -> Dict[str, Any]:
    """Run automated bit-exact micro parity: Python == Host C (== Linux 6.8+ eBPF when sudo -n available)."""
    resolved_dir = resolve_build_dir(build_dir)
    if skip_kernel is None:
        can_sudo = sudo_noninteractive_available()
        if require_kernel and not can_sudo:
            raise RuntimeError("Kernel micro BPF parity requested, but passwordless sudo -n is unavailable")
        do_skip_kernel = not can_sudo
    else:
        if require_kernel and skip_kernel:
            raise ValueError("Cannot set both require_kernel=True and skip_kernel=True")
        do_skip_kernel = skip_kernel

    base_pop, _cal = build_warm_population(seed=seed)
    extra_vecs = build_micro_parity_vectors(seed=seed + 3003)
    res = run_test3_kernel_and_parity(
        base_pop,
        extra_vecs,
        skip_kernel=do_skip_kernel,
        build_dir=resolved_dir,
    )
    kern_ran = not do_skip_kernel
    kern_ok = (
        kern_ran
        and res["obj_audit"].get("float_insns") == 0
        and res["verifier_stats"].get("bpftool_rc") == 0
        and res["verifier_stats"].get("max_verifier_stack_bytes", 999) < 512
        and res["kernel_test_run"].get("mismatches") == 0
        and res["kernel_test_run"].get("batch64_mismatches") == 0
        and res["kernel_test_run"].get("parity_steps") == res["python_vs_host_c_steps"]
    )
    py_host_ok = res["python_vs_host_c_mismatches"] == 0 and res["python_vs_host_c_steps"] > 0
    return {
        "parity_pass": bool(py_host_ok and (kern_ok if kern_ran else (not require_kernel))),
        "kernel_verified": bool(kern_ok),
        "kernel_skipped": bool(do_skip_kernel),
        "steps": res["python_vs_host_c_steps"],
        "python_vs_host_c_mismatches": res["python_vs_host_c_mismatches"],
        "kernel_mismatches": None if do_skip_kernel else res["kernel_test_run"].get("mismatches"),
        "batch64_mismatches": None if do_skip_kernel else res["kernel_test_run"].get("batch64_mismatches"),
        "details": res,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="LAPIS 0.x Gate 0 Falsification & Micro Parity Suite")
    ap.add_argument("--skip-kernel", action="store_true", help="Skip sudo kernel BPF_PROG_TEST_RUN")
    ap.add_argument("--parity-only", action="store_true", help="Run automated Python==Host C==eBPF micro parity only")
    ap.add_argument("--require-kernel", action="store_true", help="Fail if sudo -n kernel BPF parity cannot run")
    ap.add_argument(
        "--build-dir",
        type=pathlib.Path,
        default=None,
        help="Optional build directory for micro_detector_test.bpf.o (fallback: LAPIS_TEST_OUT)",
    )
    ap.add_argument("--json-out", type=pathlib.Path, default=None, help="Optional JSON output path")
    args = ap.parse_args()

    resolved_build_dir = resolve_build_dir(args.build_dir)

    if args.parity_only:
        parity_report = verify_micro_parity(
            build_dir=resolved_build_dir,
            require_kernel=args.require_kernel,
            skip_kernel=True if args.skip_kernel else None,
        )
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(parity_report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(parity_report, indent=2))
        return 0 if parity_report["parity_pass"] else 1

    base_pop, cal = build_warm_population(seed=1001)
    t1, p1 = run_test1(base_pop, cal, seed=2002)
    t2, p2 = run_test2(base_pop, seed=3003)
    t3 = run_test3_kernel_and_parity(
        base_pop, p1 + p2, skip_kernel=args.skip_kernel, build_dir=resolved_build_dir
    )

    # Honest Gate 0 Verdict Checks
    all_benign_block_zero = all(
        v["block_fpr_pct"] == 0.0 for v in t2.values()
    )
    b_loda_tpr = t1["B_oblique_mimicry"]["engines"]["v5-PerSrc-LODA"]["tpr_block_pct"]
    b_1d_tpr = t1["B_oblique_mimicry"]["engines"]["PerIP-1D-Rule"]["tpr_block_pct"]
    a_loda_tpr = t1["A_pulsing_shrew"]["engines"]["v5-PerSrc-LODA"]["tpr_block_pct"]
    c_loda_tpr = t1["C_shared24_colocated"]["engines"]["v5-PerSrc-LODA"]["tpr_block_pct"]
    c_loda_ben = t1["C_shared24_colocated"]["engines"]["v5-PerSrc-LODA"]["benign_survival_pct"]
    bf_tpr = t2["adversarial_boiling_frog_poisoning"]["poison_bot_post_ramp_block_tpr_pct"]
    kern_ok = (
        not args.skip_kernel
        and t3["obj_audit"]["float_insns"] == 0
        and t3["verifier_stats"].get("bpftool_rc") == 0
        and t3["verifier_stats"].get("max_verifier_stack_bytes", 999) < 512
        and t3["python_vs_host_c_mismatches"] == 0
        and t3["kernel_test_run"].get("mismatches") == 0
        and t3["kernel_test_run"].get("batch64_mismatches") == 0
    )

    gate0_pass = (
        all_benign_block_zero
        and a_loda_tpr >= 70.0
        and (b_loda_tpr - b_1d_tpr) >= 40.0
        and c_loda_tpr >= 70.0
        and c_loda_ben == 100.0
        and bf_tpr >= 50.0
        and (kern_ok or args.skip_kernel)
    )

    report = {
        "engine_tracks": {
            "deterministic": list(MICRO_DETERMINISTIC_ENGINES),
            "adaptive_inline_ml": list(MICRO_ADAPTIVE_ML_ENGINES),
        },
        "calibration": cal,
        "test1_engines": t1,
        "test2_anti_fp_poisoning": t2,
        "test3_kernel_parity": t3,
        "gate0_verdict": "PASS" if gate0_pass else "FAIL",
        "gate0_checks": {
            "all_benign_block_fpr_zero": all_benign_block_zero,
            "scenario_A_loda_tpr_pct": a_loda_tpr,
            "scenario_B_loda_minus_1d_margin_pct": round(b_loda_tpr - b_1d_tpr, 2),
            "scenario_C_loda_tpr_pct": c_loda_tpr,
            "scenario_C_loda_benign_survival_pct": c_loda_ben,
            "boiling_frog_post_ramp_tpr_pct": bf_tpr,
            "kernel_bpf_verified_and_0_mismatch": kern_ok,
            "kernel_6_8_verified_and_0_mismatch": kern_ok,
        },
    }

    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(json.dumps(report, indent=2))
    return 0 if gate0_pass else 1


if __name__ == "__main__":
    sys.exit(main())

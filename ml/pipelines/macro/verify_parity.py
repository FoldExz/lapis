#!/usr/bin/env python3
"""LAPIS 0.x Two-Track Parity Verification Harness (Python_int == Host C == Kernel BPF).

Track A (Strict 0-mismatch bit-exact parity):
  Compares Canonical Pure-Integer Python against Host C (include/macro_detector.h) and
  (with --kernel) Kernel BPF (t_macro_step via BPF_PROG_TEST_RUN) across:
    1. Boundary / edge unit vectors (abstain gates, u64 overflow, negative sar_floor,
       HST 32-window rotation, floor_pps guard, verified overload, hard override)
    2. All 5 Stress Audit scenarios (750 x 2 = 1,500 steps)
    3. All 13 real PCAP calibrate pairs in eval_results_v2/compare_v2 (1,385 x 2 = 2,770 steps)
    4. Full Gate 0 synthetic holdout (61,840 x 2 = 123,680 steps)

Track B (Gate 0 Float Reference Comparison):
  Runs unedited gate0_v4_decision.py (math.log2 + round) on the identical holdout,
  stress scenarios, and 13 PCAP windows, reporting mode mismatches (expected: 0)
  and bounded fixed-point deltas (a_score/r_score <= 1, fused <= 2).
"""

from __future__ import annotations

import argparse
import ctypes
import importlib.util
import json
import math
import os
import pathlib
import random
import shutil
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[3]
DEFAULT_GATE0_DIR = pathlib.Path(
    os.environ.get("LAPIS_GATE0_DIR") or (ROOT / "ml" / "pipelines" / "macro")
)

sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "macro"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))

from workload_corpus import PcapV3Extractor, build_split_episodes, discover_pcap_pairs  # type: ignore
from observation_spec import (  # type: ignore
    CLS_NAMES,
    C_ARP,
    C_DNS,
    C_ICMP,
    C_N,
    C_TCP,
    C_UDP,
    L_NS,
    M_ATTACK,
    M_NORMAL,
    M_SUSPECT,
    V3Observation,
)

U64_MASK = 0xFFFFFFFFFFFFFFFF
Q14 = 16384
MACRO_MIN_PKTS = 4
MACRO_ARP_MIN_FLOOR_PPS = 25

MACRO_ENG_R_PLUS = 0
MACRO_ENG_DT = 1
MACRO_ENG_RF = 2
MACRO_ENG_MLP = 3
MACRO_ENG_HST = 4
MACRO_ENG_LODA = 5
MACRO_ENG_N = 6
MACRO_ENG_NAMES = ("LAPIS-R+", "v4-DT", "v4-RF", "v4-MLP", "v4A-HST", "v4A-LODA")
DETERMINISTIC_ENGINES = ("LAPIS-R+",)
SUPERVISED_ML_ENGINES = ("v4-DT", "v4-RF", "v4-MLP")
ONLINE_ML_ENGINES = ("v4A-HST", "v4A-LODA")


def resolve_build_dir(build_dir_arg: Optional[pathlib.Path] = None) -> pathlib.Path:
    """Resolve build directory: explicit --build-dir, then LAPIS_TEST_OUT, then build."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from ml.pipelines.common import resolve_build_dir as _resolve_build_dir
    res = _resolve_build_dir(build_dir_arg, default="build")
    assert res is not None
    return res

MACRO_LOG2_Q15_TAB = [round(math.log2(1.0 + i / 256.0) * 32768.0) for i in range(257)]

_MACRO_MODELS_CACHE: Optional[Dict[str, Any]] = None


def load_macro_models() -> Dict[str, Any]:
    global _MACRO_MODELS_CACHE
    if _MACRO_MODELS_CACHE is None:
        p = ROOT / "src" / "models" / "macro_models.json"
        _MACRO_MODELS_CACHE = json.loads(p.read_text(encoding="utf-8"))
    return _MACRO_MODELS_CACHE


def macro_sigmoid_0_1000_int(x_q10: int) -> int:
    if x_q10 <= -8192:
        return 0
    if x_q10 >= 8192:
        return 1000
    tab = load_macro_models()["sigmoid_tab"]
    u = x_q10 + 8192
    idx = (u >> 8) & 63
    frac = u & 255
    y0 = tab[idx]
    y1 = tab[idx + 1]
    return y0 + (((y1 - y0) * frac) >> 8)


def macro_eval_dt_tree_int(tree: Dict[str, Any], z10: List[int]) -> int:
    nodes = tree["nodes"]
    idx = 0
    for _ in range(6):
        if idx >= len(nodes):
            return 0
        n = nodes[idx]
        if n["is_leaf"]:
            return min(1000, int(n["score"]))
        f = n["feat"]
        if not 0 <= f < 4:
            return 0
        nxt = n["left"] if z10[6 + f] <= n["thr"] else n["right"]
        if nxt <= idx or nxt >= len(nodes):
            return 0
        idx = nxt
    return 0


def macro_score_dt_int(z10: List[int], cls: int) -> int:
    if cls >= C_N:
        return 0
    return macro_eval_dt_tree_int(load_macro_models()["dt"][cls], z10)


def macro_score_rf_int(z10: List[int], cls: int) -> int:
    if cls >= C_N:
        return 0
    trees = load_macro_models()["rf"][cls]
    return sum(macro_eval_dt_tree_int(t, z10) for t in trees) // len(trees)


def macro_score_mlp_int(z10: List[int], cls: int) -> int:
    if cls >= C_N:
        return 0
    m = load_macro_models()["mlp"][cls]
    w1, b1, w2, b2 = m["w1"], m["b1"], m["w2"], m["b2"]
    logit_q24 = b2 * 1024
    for h in range(len(b1)):
        acc = b1[h] * 1024
        wh = w1[h]
        for f in range(4):
            acc += z10[6 + f] * wh[f]
        h_q14 = (acc >> 10) if acc > 0 else 0
        logit_q24 += h_q14 * w2[h]
    return macro_sigmoid_0_1000_int(logit_q24 >> 14)


class CanonicalLODA:
    def __init__(self) -> None:
        self.ref_hist = [[0] * 8 for _ in range(16)]
        self.cur_hist = [[0] * 8 for _ in range(16)]
        self.seen_cur = 0
        self.total_ref = 0

    @staticmethod
    def _bin_idx(j: int, vec4: List[int]) -> int:
        pr = load_macro_models()["loda_projs"][j & 15]
        w = pr["w"]
        p = w[0] * vec4[0] + w[1] * vec4[1] + w[2] * vec4[2] + w[3] * vec4[3]
        if p <= pr["p_min"]:
            return 0
        rel = p - pr["p_min"]
        b = (rel * pr["inv_step"]) >> 32
        return 7 if b >= 8 else b

    def score(self, vec4: List[int]) -> int:
        if self.total_ref < 3:
            return 0
        log_denom = macro_log2_q10(self.total_ref + 7)
        nll_sum = 0
        for j in range(16):
            b = self._bin_idx(j, vec4)
            log_num = macro_log2_q10(self.ref_hist[j][b])
            nll_sum += (log_denom - log_num) if log_denom > log_num else 0
        avg_nll = nll_sum >> 4
        # Exact Q10 log2(0.45*total_ref + 1) = log2(45*total_ref + 100) - log2(100) (MATH-AUD-05).
        log_45_num = macro_log2_q10(self.total_ref * 45 + 99)
        log_45 = (log_45_num - 6803) if log_45_num > 6803 else 0
        nll_floor = (log_denom - log_45) if log_denom > log_45 else 0
        if avg_nll <= nll_floor:
            return 0
        span = (log_denom - nll_floor) if log_denom > nll_floor else 1
        sc = ((avg_nll - nll_floor) * 1000) // span
        return 1000 if sc > 1000 else sc

    def update(self, vec4: List[int]) -> None:
        for j in range(16):
            b = self._bin_idx(j, vec4)
            self.cur_hist[j][b] += 1
            if self.total_ref < 32:
                self.ref_hist[j][b] += 1
        self.seen_cur += 1
        if self.total_ref < 32:
            self.total_ref += 1
        if self.seen_cur >= 32:
            for j in range(16):
                for b in range(8):
                    self.ref_hist[j][b] = self.cur_hist[j][b]
                    self.cur_hist[j][b] = 0
            self.total_ref = self.seen_cur
            self.seen_cur = 0


# Box-consistent Half-Space Tree splits (A16-7: 128/128 reachable leaves, mirrors macro_detector.h).
MACRO_HST_DEFAULT_SPLITS: List[List[Tuple[int, int]]] = [
    [(0, 3685), (2, 7288), (1, 5562), (0, 1093), (3, 3796), (0, 6991), (1, 9631), (0, 792), (1, 12204), (3, 1661), (3, 11140), (2, 3382), (1, 3971), (3, 8850), (2, 5823)],
    [(1, 8790), (0, 4795), (3, 4860), (2, 8911), (2, 3987), (3, 3168), (0, 9477), (0, 3220), (2, 13367), (1, 2327), (0, 12529), (1, 12678), (0, 7090), (0, 5008), (2, 10704)],
    [(2, 5940), (2, 2643), (1, 7650), (0, 6079), (1, 5953), (3, 9492), (2, 13270), (1, 8589), (3, 10016), (0, 8444), (3, 7662), (0, 6732), (2, 9769), (3, 9758), (3, 5616)],
    [(2, 5563), (1, 12473), (2, 13846), (3, 12836), (3, 9206), (1, 5542), (3, 4765), (0, 5072), (1, 7634), (1, 14984), (0, 9580), (3, 13039), (3, 11945), (2, 15486), (0, 5152)],
    [(2, 8849), (0, 8084), (3, 5867), (0, 3329), (2, 5869), (1, 11593), (0, 8165), (1, 5780), (2, 3092), (0, 14650), (2, 7465), (0, 5108), (2, 12875), (1, 4225), (1, 12571)],
    [(0, 4679), (3, 4409), (1, 5379), (0, 3132), (1, 7618), (3, 6746), (1, 13420), (2, 9813), (1, 10453), (3, 7795), (1, 11211), (0, 9789), (0, 11839), (1, 11807), (1, 14026)],
    [(0, 4240), (1, 4380), (0, 13710), (2, 4436), (1, 9061), (3, 6786), (1, 12631), (3, 7257), (3, 9945), (1, 5702), (0, 2613), (2, 10215), (3, 12530), (0, 15623), (0, 14368)],
    [(3, 8835), (0, 7349), (1, 6392), (3, 2915), (3, 3270), (2, 10855), (1, 9007), (3, 2237), (0, 1883), (0, 9920), (1, 6000), (3, 14322), (0, 12095), (0, 10824), (1, 13586)],
]


def macro_sar_sym(x: int, shift: int) -> int:
    if x >= 0:
        return x >> shift
    return -((-x) >> shift)


def macro_fls64(x: int) -> int:
    return (x & U64_MASK).bit_length()


def macro_log2_q10(x: int) -> int:
    x &= U64_MASK
    if x == 0:
        return 0
    if x == U64_MASK:
        return 65536
    v = (x + 1) & U64_MASK
    msb = macro_fls64(v) - 1
    if msb <= 8:
        idx = (v << (8 - msb)) & 0xFF
        y_q15 = MACRO_LOG2_Q15_TAB[idx]
    else:
        s = msb - 8
        idx = (v >> s) & 0xFF
        frac = ((v >> (s - 8)) & 0xFF) if s >= 8 else ((v & ((1 << s) - 1)) << (8 - s))
        y0 = MACRO_LOG2_Q15_TAB[idx]
        y1 = MACRO_LOG2_Q15_TAB[idx + 1]
        y_q15 = y0 + (((y1 - y0) * frac) >> 8)
    return min(65536, (msb << 10) + ((y_q15 + 16) >> 5))


def macro_q_div(a: int, b: int) -> int:
    a &= U64_MASK
    b &= U64_MASK
    if b == 0 or a == 0:
        return 0
    if a >= b:
        return Q14
    if a <= (U64_MASK >> 14):
        return (a << 14) // b
    rem = a
    q = 0
    for _ in range(14):
        carry = rem >> 63
        rem = (rem << 1) & U64_MASK
        q <<= 1
        if carry or rem >= b:
            rem = (rem - b) & U64_MASK
            q |= 1
    return q


def macro_q_sat(a: int, b: int) -> int:
    """Q14 saturated ratio floor(16384 * a / (a + b)) matching C v4_q_sat.

    Note (S15): when a + b overflows uint64, both C and Python halve operands
    (a >> 1) / ((a >> 1) + (b >> 1) + ((a & 1) & (b & 1))), which matches C
    bit-for-bit and differs from unbounded rational floor(16384 * a / (a + b))
    by at most +/-1 Q14 unit at uint64 overflow boundaries.
    """
    a &= U64_MASK
    b &= U64_MASK
    if a == 0:
        return 0
    if b == 0:
        return Q14
    den = (a + b) & U64_MASK
    if den < a:
        return macro_q_div(a >> 1, ((a >> 1) + (b >> 1) + ((a & 1) & (b & 1))) & U64_MASK)
    return macro_q_div(a, den)


def macro_sar_floor(x: int, shift: int) -> int:
    return x >> shift


def macro_fnv1a64_u16_grid(grid: List[List[int]]) -> int:
    raw = b"".join(struct.pack("<H", val & 0xFFFF) for row in grid for val in row)
    h = 14695981039346656037
    for b in raw:
        h ^= b
        h = (h * 1099511628211) & U64_MASK
    return h


class CanonicalNorm:
    def __init__(self) -> None:
        self.ready_wins = 0
        self.mu = [0] * 5
        self.mad = [0] * 5
        self.sz_hist = [0] * 8
        self.initialized = 0
        self.anchor_locked = 0

    def transform(self, raw10: List[int], sz_q14: List[int]) -> List[int]:
        out = list(raw10[:5])
        if not self.initialized:
            return out + [0, 0, 0, 0, 0]
        tvd_sum = sum(abs(sz_q14[i] - self.sz_hist[i]) for i in range(8))
        tvd = tvd_sum >> 1
        z8 = min(Q14, (tvd - 1024) * 2) if tvd > 1024 else 0
        min_scales = [384, 512, 512, 512, 512]
        z = list(out) + [0, 0, 0, z8, 0]
        for idx, slot in ((0, 5), (1, 6), (2, 7), (4, 9)):
            val = raw10[slot]
            diff = max(0, val - self.mu[idx])
            scale = max(min_scales[idx], self.mad[idx])
            z[slot] = min(Q14, (diff * 2048) // scale)
        return z

    def update(self, raw10: List[int], sz_q14: List[int]) -> None:
        if not self.initialized:
            self.mu = [raw10[5], raw10[6], raw10[7], raw10[5], raw10[9]]
            self.mad = [512] * 5
            self.sz_hist = list(sz_q14)
            self.initialized = 1
            self.anchor_locked = 0
            self.ready_wins = 1
            return
        if self.ready_wins < 0xFFFFFFFF:
            self.ready_wins += 1
        shift = 2 if self.ready_wins <= 5 else 5
        max_step_sym = 512 if self.ready_wins <= 5 else 16
        max_step_up_rate = 512 if self.ready_wins <= 5 else 8
        for idx, slot in ((0, 5), (1, 6), (2, 7), (4, 9)):
            delta = raw10[slot] - self.mu[idx]
            step = macro_sar_sym(delta, shift)
            up_lim = max_step_up_rate if idx == 0 else max_step_sym
            if step > up_lim:
                step = up_lim
            if step < -max_step_sym:
                step = -max_step_sym
            self.mu[idx] += step
            if idx == 0 and self.anchor_locked and self.mu[0] > self.mu[3] + 1024:
                self.mu[0] = self.mu[3] + 1024
            abs_err = abs(delta)
            mstep = max(-max_step_sym, min(max_step_sym, macro_sar_sym(abs_err - self.mad[idx], shift)))
            mnew = self.mad[idx] + mstep
            self.mad[idx] = max(256, min(4096, mnew))
        if not self.anchor_locked and self.ready_wins >= 5:
            self.mu[3] = self.mu[0]
            self.anchor_locked = 1
        sz_tot = 0
        for i in range(8):
            step = macro_sar_sym(sz_q14[i] - self.sz_hist[i], shift)
            hnew = self.sz_hist[i] + max(-max_step_sym, min(max_step_sym, step))
            hnew = max(0, min(Q14, hnew))
            self.sz_hist[i] = hnew
            sz_tot += hnew
        if sz_tot > 0 and sz_tot != Q14:
            for i in range(8):
                scaled = (self.sz_hist[i] * Q14) // sz_tot
                self.sz_hist[i] = Q14 if scaled > Q14 else scaled


class CanonicalHST:
    def __init__(self) -> None:
        self.ref_mass = [[0] * 16 for _ in range(8)]
        self.cur_mass = [[0] * 16 for _ in range(8)]
        self.seen_cur = 0
        self.total_ref = 0

    @staticmethod
    def _leaf_idx(t: int, vec4: List[int]) -> int:
        node = 0
        splits = MACRO_HST_DEFAULT_SPLITS[t]
        for _ in range(4):
            d, thr = splits[node]
            node = (node * 2 + 1) if vec4[d] < thr else (node * 2 + 2)
        return (node - 15) & 15

    def score(self, vec4: List[int]) -> int:
        if self.total_ref < 3:
            return 0
        mass_sum = sum(self.ref_mass[t][self._leaf_idx(t, vec4)] for t in range(8))
        sub = (mass_sum * 100000) // (8 * self.total_ref * 45)
        return 0 if sub >= 1000 else (1000 - sub)

    def update(self, vec4: List[int]) -> None:
        for t in range(8):
            leaf = self._leaf_idx(t, vec4)
            self.cur_mass[t][leaf] += 1
            if self.total_ref < 32:
                self.ref_mass[t][leaf] += 1
        self.seen_cur += 1
        if self.total_ref < 32:
            self.total_ref += 1
        if self.seen_cur >= 32:
            for t in range(8):
                for l in range(16):
                    self.ref_mass[t][l] = self.cur_mass[t][l]
                    self.cur_mass[t][l] = 0
            self.total_ref = self.seen_cur
            self.seen_cur = 0


def macro_extract_shared10_int(obs: Dict[str, Any]) -> Tuple[List[int], List[int], int, int]:
    off_pkts = obs["off_pkts"] & U64_MASK
    P = off_pkts if off_pkts else 1
    dt_ns = (obs["dt_ns"] & U64_MASK) or L_NS
    r_pps = min(U64_MASK, (off_pkts * L_NS) // dt_ns)

    off_ver_pre = obs["off_ver_pre"] & U64_MASK
    N = (off_pkts - off_ver_pre) if off_pkts > off_ver_pre else 0
    r_unv = min(U64_MASK, (N * L_NS) // dt_ns)

    off_struct_ok = obs["off_struct_ok"] & U64_MASK
    M = (off_pkts - off_struct_ok) if off_pkts > off_struct_ok else 0

    raw0 = macro_q_div(M, P)
    raw1 = macro_q_div(obs["off_unver_req"], P)
    cls = obs["cls"]
    if cls == C_TCP:
        if obs["blind_egress"]:
            raw2 = 0
        else:
            T = obs["rev_synack_tx"] & U64_MASK
            F = (T - obs["hs_ack_matched"]) if T > obs["hs_ack_matched"] else 0
            raw2 = macro_q_div(F, T) if (T >= 16 and N >= 16) else 0
    elif cls == C_DNS:
        T = off_pkts
        F = obs["dns_bad_or_incomp"] & U64_MASK
        raw2 = macro_q_div(F, T) if T >= 4 else 0
    elif cls == C_ICMP:
        T = off_pkts
        F = obs["icmp_bad_err_or_unp"] & U64_MASK
        raw2 = macro_q_div(F, T) if T >= 4 else 0
    elif cls == C_ARP:
        T = off_pkts
        F = obs["arp_unsol_reply"] & U64_MASK
        raw2 = macro_q_div(F, T) if T >= 2 else 0
    else:
        if obs["blind_egress"]:
            raw2 = 0
        else:
            T = obs["udp_srv_new"] & U64_MASK
            F = (T - obs["rev_udp_promoted"]) if T > obs["rev_udp_promoted"] else 0
            raw2 = macro_q_div(F, T) if T >= 4 else 0

    l3 = (obs["l3_rate"] & U64_MASK) or 1
    raw3 = macro_q_sat(r_unv, l3)
    pool_tot = macro_q_sat(r_pps, l3)
    raw4 = macro_q_div(obs["off_port_anom"], P)
    raw5 = macro_log2_q10(r_pps)
    raw6 = macro_q_div(obs["off_opener"], P)
    raw7 = macro_q_div(min(obs["unv_top8"] & U64_MASK, P), P)
    peak = max(obs["sub_unv"]) if obs["sub_unv"] else 0
    raw9 = macro_q_div(max(0, 16 * peak - N), 16 * peak) if (peak > 0 and N >= 8) else 0

    sz_sum = sum(obs["szh"])
    sz_q14 = [macro_q_div(c, sz_sum) if sz_sum > 0 else 0 for c in obs["szh"]]
    raw10 = [raw0, raw1, raw2, raw3, raw4, raw5, raw6, raw7, 0, raw9]
    return raw10, sz_q14, r_pps, pool_tot


def macro_protocol_risk_score_int(z10: List[int], pool_tot: int, cls: int = C_TCP) -> Tuple[int, int, int]:
    proto_viol = max(z10[0], z10[1], z10[2], z10[4])
    shape_anom = max(z10[6], z10[7], z10[8], z10[9])
    s_mal = (z10[0] * 1200) // Q14
    s_unvr = (z10[1] * 1100) // Q14
    s_hs = (z10[2] * 1150) // Q14
    s_port = (z10[4] * 1100) // Q14
    s_pool_raw = ((z10[3] - 4096) * 900) // 12288 if z10[3] > 4096 else 0
    s_pool = 200 if (proto_viol < 2457 and shape_anom < 1536 and s_pool_raw > 200) else s_pool_raw
    inter = (((z10[5] * proto_viol) // Q14) * 900) // Q14
    r_score = min(1000, max(s_mal, s_unvr, s_hs, s_pool, s_port) + (inter >> 1))
    ver_pool_thr = 12288 if cls == C_TCP else 8192
    ver_shape_ok = (z10[8] >= 2048 or shape_anom >= 2048) if cls == C_UDP else (z10[8] >= 2048)
    ver_overload = 1 if (pool_tot >= ver_pool_thr and ver_shape_ok) else 0
    allow_attack = 1 if (
        proto_viol >= 2457
        or (z10[3] >= 8192 and (proto_viol >= 1638 or shape_anom >= 1536))
        or ver_overload
    ) else 0
    return r_score, ver_overload, allow_attack


class CanonicalMacroController:
    def __init__(self, use_hst: bool = False, *, engine: Optional[int] = None,
                 auto_rebaseline_w: Optional[int] = None) -> None:
        if engine is not None:
            self.engine = int(engine)
        else:
            self.engine = MACRO_ENG_HST if use_hst else MACRO_ENG_R_PLUS
        self.use_hst = 1 if self.engine == MACRO_ENG_HST else 0
        self.auto_rebaseline_w = auto_rebaseline_w
        self._clean_sus_streak = 0
        self.norm = CanonicalNorm()
        self.hst = CanonicalHST()
        self.loda = CanonicalLODA()
        self.cusum = 0
        self.mode = M_NORMAL
        self.calm = 0
        self.abstained = 0
        self.last_diag: Dict[str, Any] = {}

    def step(self, obs: Dict[str, Any]) -> int:
        if not obs["valid"] or obs["x_missing"] > 0:
            z10_abs = [0] * 10
            if obs["l3_rate"] > 0 and obs["off_pkts"] > 0 and obs["dt_ns"] >= 50_000_000:
                dt_ns = obs["dt_ns"] & U64_MASK
                off_pkts = obs["off_pkts"] & U64_MASK
                r_pps = min(U64_MASK, (off_pkts * L_NS) // dt_ns)
                off_ver_pre = obs["off_ver_pre"] & U64_MASK
                N = (off_pkts - off_ver_pre) if off_pkts > off_ver_pre else 0
                r_unv = min(U64_MASK, (N * L_NS) // dt_ns)
                z3 = macro_q_sat(r_unv, obs["l3_rate"] & U64_MASK)
                z10_abs[3] = z3
                if r_pps >= obs["floor_pps"] and z3 >= 13107:
                    self.mode = M_ATTACK
                    self.calm = 0
                    if self.cusum < 850:
                        self.cusum = 850
            self.abstained = 1
            self._clean_sus_streak = 0
            self.last_diag = {
                "r_score": 0, "a_score": 0, "fused": 0,
                "z10": z10_abs, "abstained": 1,
                "learned": 0, "learn_reject_reasons": ["invalid_or_missing_observation"],
            }
            return self.mode
        if obs["off_pkts"] < MACRO_MIN_PKTS:
            self.abstained = 1
            self._clean_sus_streak = 0
            self.cusum = (self.cusum - 260) if self.cusum > 260 else 0
            if self.mode > M_NORMAL:
                self.calm += 1
                if self.calm >= 3:
                    self.mode -= 1
                    self.calm = 0
            else:
                self.calm = 0
            self.last_diag = {
                "r_score": 0, "a_score": 0, "fused": 0,
                "z10": [0] * 10, "abstained": 1,
                "learned": 0, "learn_reject_reasons": ["idle_below_min_pkts"],
            }
            return self.mode
        self.abstained = 0
        raw10, sz_q14, r_pps, pool_tot = macro_extract_shared10_int(obs)
        z10 = self.norm.transform(raw10, sz_q14)
        dt_ns = (obs["dt_ns"] & U64_MASK) or L_NS
        l3 = (obs["l3_rate"] & U64_MASK) or 1
        off_ver_pre = obs["off_ver_pre"] & U64_MASK
        r_ver = min(U64_MASK, (off_ver_pre * L_NS) // dt_ns)
        pool_ver = macro_q_sat(r_ver, l3)
        r_score, ver_overload, allow_attack = macro_protocol_risk_score_int(z10, pool_ver, obs["cls"])

        a_score = 0
        fused = r_score
        if self.norm.ready_wins >= 3:
            if self.engine == MACRO_ENG_DT:
                a_score = macro_score_dt_int(z10, obs["cls"])
            elif self.engine == MACRO_ENG_RF:
                a_score = macro_score_rf_int(z10, obs["cls"])
            elif self.engine == MACRO_ENG_MLP:
                a_score = macro_score_mlp_int(z10, obs["cls"])
            elif self.engine == MACRO_ENG_HST:
                a_score = self.hst.score(z10[6:10])
            elif self.engine == MACRO_ENG_LODA:
                a_score = self.loda.score(z10[6:10])
            fused = min(1000, r_score + (a_score * 45) // 100)
        if ver_overload and fused < 700:
            fused = 700
        if not allow_attack and fused > 520:
            fused = 520

        delta = fused - 260
        if delta < -130:
            delta = -130
        self.cusum = max(0, min(2000, self.cusum + delta))

        if (fused >= 620 or self.cusum >= 850) and allow_attack:
            cand = M_ATTACK
        elif fused >= 360 or self.cusum >= 380:
            cand = M_SUSPECT
        else:
            cand = M_NORMAL

        atk_floor = obs["floor_pps"]
        if obs["cls"] == C_ARP and atk_floor < MACRO_ARP_MIN_FLOOR_PPS:
            atk_floor = MACRO_ARP_MIN_FLOOR_PPS
        if cand == M_ATTACK and r_pps < atk_floor and (obs["cls"] == C_ARP or (r_score < 450 and not ver_overload)):
            cand = M_SUSPECT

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

        if obs["l3_rate"] > 0 and r_pps >= obs["floor_pps"] and z10[3] >= 13107:
            self.mode = M_ATTACK
            self.calm = 0
            if self.cusum < 850:
                self.cusum = 850

        if self.mode == M_SUSPECT and r_score == 0 and not ver_overload and z10[3] < 4096:
            self._clean_sus_streak += 1
        else:
            self._clean_sus_streak = 0

        learn_reject_reasons: List[str] = []
        if self.mode != M_NORMAL:
            learn_reject_reasons.append("mode_not_normal")
        if r_score >= 180:
            learn_reject_reasons.append("r_score_ge_180")
        if fused >= 180:
            learn_reject_reasons.append("fused_ge_180")
        if a_score >= 250:
            learn_reject_reasons.append("a_score_ge_250")
        if self.cusum != 0:
            learn_reject_reasons.append("cusum_nonzero")
        if ver_overload:
            learn_reject_reasons.append("ver_overload")
        if z10[3] >= 4096:
            learn_reject_reasons.append("z3_ge_4096")
        if pool_tot >= 8192:
            learn_reject_reasons.append("pool_tot_ge_8192")
        if self.norm.anchor_locked and raw10[5] > self.norm.mu[3] + 1024:
            learn_reject_reasons.append("anchor_exceeded")

        normal_upd = not learn_reject_reasons
        auto_upd = (self.auto_rebaseline_w is not None and self._clean_sus_streak >= self.auto_rebaseline_w)
        learned = 0
        if normal_upd or auto_upd:
            learned = 1
            self.norm.update(raw10, sz_q14)
            if self.engine == MACRO_ENG_HST:
                z_after = self.norm.transform(raw10, sz_q14)
                self.hst.update(z_after[6:10])
            elif self.engine == MACRO_ENG_LODA:
                z_after = self.norm.transform(raw10, sz_q14)
                self.loda.update(z_after[6:10])
            if auto_upd and not normal_upd:
                self.cusum = max(0, self.cusum - 260)

        self.last_diag = {
            "r_score": r_score,
            "a_score": a_score,
            "fused": fused,
            "z10": z10,
            "abstained": 0,
            "learned": learned,
            "learn_reject_reasons": learn_reject_reasons,
            "ver_overload": int(bool(ver_overload)),
        }
        return self.mode


# ---- ctypes bindings for Host C verification ----
class CMacroObs(ctypes.Structure):
    _fields_ = [
        ("dt_ns", ctypes.c_uint64),
        ("off_pkts", ctypes.c_uint64),
        ("off_bytes", ctypes.c_uint64),
        ("off_struct_ok", ctypes.c_uint64),
        ("off_ver_pre", ctypes.c_uint64),
        ("off_opener", ctypes.c_uint64),
        ("off_unver_req", ctypes.c_uint64),
        ("off_port_anom", ctypes.c_uint64),
        ("unv_top8", ctypes.c_uint64),
        ("hs_ack_matched", ctypes.c_uint64),
        ("rev_synack_tx", ctypes.c_uint64),
        ("udp_srv_new", ctypes.c_uint64),
        ("rev_udp_promoted", ctypes.c_uint64),
        ("dns_bad_or_incomp", ctypes.c_uint64),
        ("icmp_bad_err_or_unp", ctypes.c_uint64),
        ("arp_unsol_reply", ctypes.c_uint64),
        ("l3_rate", ctypes.c_uint64),
        ("floor_pps", ctypes.c_uint64),
        ("szh", ctypes.c_uint32 * 8),
        ("sub_unv", ctypes.c_uint32 * 16),
        ("cls", ctypes.c_uint32),
        ("x_missing", ctypes.c_uint32),
        ("valid", ctypes.c_uint8),
        ("blind_egress", ctypes.c_uint8),
        ("pad", ctypes.c_uint8 * 6),
    ]


class CMacroNormState(ctypes.Structure):
    _fields_ = [
        ("ready_wins", ctypes.c_uint32),
        ("mu", ctypes.c_int32 * 5),
        ("mad", ctypes.c_uint32 * 5),
        ("sz_hist", ctypes.c_uint16 * 8),
        ("initialized", ctypes.c_uint8),
        ("pad", ctypes.c_uint8 * 3),
    ]


class CMacroHstState(ctypes.Structure):
    _fields_ = [
        ("ref_mass", (ctypes.c_uint16 * 16) * 8),
        ("cur_mass", (ctypes.c_uint16 * 16) * 8),
        ("seen_cur", ctypes.c_uint16),
        ("total_ref", ctypes.c_uint16),
    ]


class CMacroStepDiag(ctypes.Structure):
    _fields_ = [
        ("r_pps", ctypes.c_uint64),
        ("raw10", ctypes.c_uint32 * 10),
        ("z10", ctypes.c_uint32 * 10),
        ("pool_tot", ctypes.c_uint32),
        ("r_score", ctypes.c_uint32),
        ("a_score", ctypes.c_uint32),
        ("fused", ctypes.c_uint32),
        ("cusum", ctypes.c_uint32),
        ("mode", ctypes.c_uint8),
        ("abstained", ctypes.c_uint8),
        ("ver_overload", ctypes.c_uint8),
        ("allow_attack", ctypes.c_uint8),
        ("updated", ctypes.c_uint8),
        ("override_triggered", ctypes.c_uint8),
        ("pad", ctypes.c_uint8 * 6),
    ]


class CMacroClsState(ctypes.Structure):
    _fields_ = [
        ("norm", CMacroNormState),
        ("hst", CMacroHstState),
        ("cusum", ctypes.c_uint32),
        ("mode", ctypes.c_uint8),
        ("calm", ctypes.c_uint8),
        ("shadow_mode", ctypes.c_uint8),
        ("abstained", ctypes.c_uint8),
        ("eval_count", ctypes.c_uint32),
        ("diag", CMacroStepDiag),
    ]


PARITY_REC_FMT = "<BBBBB3x18Q8I16IIIBB6xIIII10II5i5I8HBB2xHH4xQQ"
assert ctypes.sizeof(CMacroObs) == 256
assert ctypes.sizeof(CMacroNormState) == 64
assert ctypes.sizeof(CMacroHstState) == 516
assert ctypes.sizeof(CMacroStepDiag) == 120
assert ctypes.sizeof(CMacroClsState) == 712
assert struct.calcsize(PARITY_REC_FMT) == 408

HOST_C_WRAPPER = r"""
#include <string.h>
#include <linux/types.h>

static _Thread_local __u32 (*candidate_score)(const __u32 z10[10]);
#define LAPIS_MACRO_CANDIDATE_SCORE candidate_score
#include "lapis/ml/macro_detector.h"

void macro_host_set_candidate(__u32 (*score)(const __u32 z10[10]))
{
    candidate_score = score;
}

__u32 macro_host_score(const __u32 z10[10], __u32 cls, __u8 engine)
{
    struct macro_cls_state st = {};
    memcpy(st.diag.z10, z10, sizeof(st.diag.z10));
    if (engine == MACRO_ENG_DT) return macro_score_dt(&st, cls);
    if (engine == MACRO_ENG_RF) return macro_score_rf(&st, cls);
    if (engine == MACRO_ENG_MLP) return macro_score_mlp(&st, cls);
    return 0;
}

void macro_host_reset(struct macro_cls_state *st)
{
    memset(st, 0, sizeof(*st));
}

__u8 macro_host_step(struct macro_cls_state *st, const struct macro_obs *obs, __u8 use_hst)
{
    return macro_mode_step(st, obs, use_hst);
}
"""


MacroCandidateScore = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))


def compile_host_lib(tmpdir: pathlib.Path, model_dir: pathlib.Path | None = None) -> ctypes.CDLL:
    src = tmpdir / "macro_host_wrap.c"
    so = tmpdir / "libmacro_host.so"
    src.write_text(HOST_C_WRAPPER, encoding="utf-8")
    subprocess.run(
        [
            "cc", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unknown-pragmas", "-shared", "-fPIC",
            f"-I{ROOT / 'include'}", f"-I{model_dir or ROOT / 'src/models'}", str(src), "-o", str(so),
        ],
        check=True,
    )
    lib = ctypes.CDLL(str(so))
    lib.macro_host_reset.argtypes = [ctypes.POINTER(CMacroClsState)]
    lib.macro_host_reset.restype = None
    lib.macro_host_step.argtypes = [
        ctypes.POINTER(CMacroClsState),
        ctypes.POINTER(CMacroObs),
        ctypes.c_uint8,
    ]
    lib.macro_host_step.restype = ctypes.c_uint8
    lib.macro_host_set_candidate.argtypes = [ctypes.c_void_p]
    lib.macro_host_set_candidate.restype = None
    lib.macro_host_score.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, ctypes.c_uint8]
    lib.macro_host_score.restype = ctypes.c_uint32
    return lib


def obs_dict_from_v3(obs: V3Observation, *, x_missing: int = 0) -> Dict[str, Any]:
    return {
        "dt_ns": int(obs.dt_ns),
        "off_pkts": int(obs.off_pkts),
        "off_bytes": int(obs.off_bytes),
        "off_struct_ok": int(obs.off_struct_ok),
        "off_ver_pre": int(obs.off_ver_pre),
        "off_opener": int(obs.off_opener),
        "off_unver_req": int(obs.off_unver_req),
        "off_port_anom": int(obs.off_port_anom),
        "unv_top8": int(obs.unv_top8),
        "hs_ack_matched": int(obs.hs_ack_matched),
        "rev_synack_tx": int(obs.rev_synack_tx),
        "udp_srv_new": int(obs.udp_srv_new),
        "rev_udp_promoted": int(obs.rev_udp_promoted),
        "dns_bad_or_incomp": int(obs.dns_bad_or_incomp),
        "icmp_bad_err_or_unp": int(obs.icmp_bad_err_or_unp),
        "arp_unsol_reply": int(obs.arp_unsol_reply),
        "l3_rate": int(obs.l3_rate),
        "floor_pps": int(obs.floor_pps),
        "szh": [int(v) for v in obs.szh],
        "sub_unv": [int(v) for v in obs.sub_unv],
        "cls": int(obs.cls),
        "x_missing": int(x_missing),
        "valid": 1 if obs.valid else 0,
        "blind_egress": 1 if obs.blind_egress else 0,
    }


def fill_c_obs(c_obs: CMacroObs, d: Dict[str, Any]) -> None:
    c_obs.dt_ns = d["dt_ns"] & U64_MASK
    c_obs.off_pkts = d["off_pkts"] & U64_MASK
    c_obs.off_bytes = d["off_bytes"] & U64_MASK
    c_obs.off_struct_ok = d["off_struct_ok"] & U64_MASK
    c_obs.off_ver_pre = d["off_ver_pre"] & U64_MASK
    c_obs.off_opener = d["off_opener"] & U64_MASK
    c_obs.off_unver_req = d["off_unver_req"] & U64_MASK
    c_obs.off_port_anom = d["off_port_anom"] & U64_MASK
    c_obs.unv_top8 = d["unv_top8"] & U64_MASK
    c_obs.hs_ack_matched = d["hs_ack_matched"] & U64_MASK
    c_obs.rev_synack_tx = d["rev_synack_tx"] & U64_MASK
    c_obs.udp_srv_new = d["udp_srv_new"] & U64_MASK
    c_obs.rev_udp_promoted = d["rev_udp_promoted"] & U64_MASK
    c_obs.dns_bad_or_incomp = d["dns_bad_or_incomp"] & U64_MASK
    c_obs.icmp_bad_err_or_unp = d["icmp_bad_err_or_unp"] & U64_MASK
    c_obs.arp_unsol_reply = d["arp_unsol_reply"] & U64_MASK
    c_obs.l3_rate = d["l3_rate"] & U64_MASK
    c_obs.floor_pps = d["floor_pps"] & U64_MASK
    for i in range(8):
        c_obs.szh[i] = d["szh"][i] & 0xFFFFFFFF
    for i in range(16):
        c_obs.sub_unv[i] = d["sub_unv"][i] & 0xFFFFFFFF
    c_obs.cls = d["cls"] & 0xFFFFFFFF
    c_obs.x_missing = d["x_missing"] & 0xFFFFFFFF
    c_obs.valid = d["valid"] & 0xFF
    c_obs.blind_egress = d["blind_egress"] & 0xFF


def pack_parity_rec(reset_state: int, engine: int, obs: Dict[str, Any], ctrl: CanonicalMacroController) -> bytes:
    d = ctrl.last_diag
    if engine == MACRO_ENG_LODA:
        ref_h = macro_fnv1a64_u16_grid(ctrl.loda.ref_hist)
        cur_h = macro_fnv1a64_u16_grid(ctrl.loda.cur_hist)
        seen_cur = ctrl.loda.seen_cur
        total_ref = ctrl.loda.total_ref
    else:
        ref_h = macro_fnv1a64_u16_grid(ctrl.hst.ref_mass)
        cur_h = macro_fnv1a64_u16_grid(ctrl.hst.cur_mass)
        seen_cur = ctrl.hst.seen_cur
        total_ref = ctrl.hst.total_ref
    return struct.pack(
        PARITY_REC_FMT,
        reset_state,
        engine,
        ctrl.mode,
        ctrl.calm,
        ctrl.abstained,
        obs["dt_ns"] & U64_MASK,
        obs["off_pkts"] & U64_MASK,
        obs["off_bytes"] & U64_MASK,
        obs["off_struct_ok"] & U64_MASK,
        obs["off_ver_pre"] & U64_MASK,
        obs["off_opener"] & U64_MASK,
        obs["off_unver_req"] & U64_MASK,
        obs["off_port_anom"] & U64_MASK,
        obs["unv_top8"] & U64_MASK,
        obs["hs_ack_matched"] & U64_MASK,
        obs["rev_synack_tx"] & U64_MASK,
        obs["udp_srv_new"] & U64_MASK,
        obs["rev_udp_promoted"] & U64_MASK,
        obs["dns_bad_or_incomp"] & U64_MASK,
        obs["icmp_bad_err_or_unp"] & U64_MASK,
        obs["arp_unsol_reply"] & U64_MASK,
        obs["l3_rate"] & U64_MASK,
        obs["floor_pps"] & U64_MASK,
        *(v & 0xFFFFFFFF for v in obs["szh"]),
        *(v & 0xFFFFFFFF for v in obs["sub_unv"]),
        obs["cls"] & 0xFFFFFFFF,
        obs["x_missing"] & 0xFFFFFFFF,
        obs["valid"] & 0xFF,
        obs["blind_egress"] & 0xFF,
        ctrl.cusum,
        d["r_score"],
        d["a_score"],
        d["fused"],
        *d["z10"],
        ctrl.norm.ready_wins,
        *ctrl.norm.mu,
        *ctrl.norm.mad,
        *ctrl.norm.sz_hist,
        ctrl.norm.initialized,
        ctrl.norm.anchor_locked,
        seen_cur,
        total_ref,
        ref_h,
        cur_h,
    )


def build_edge_episodes() -> List[List[Dict[str, Any]]]:
    def mk(cls: int = C_TCP, **kw: Any) -> Dict[str, Any]:
        base = {
            "dt_ns": L_NS, "off_pkts": 5000, "off_bytes": 5000 * 500,
            "off_struct_ok": 5000, "off_ver_pre": 4500, "off_opener": 200,
            "off_unver_req": 0, "off_port_anom": 0, "unv_top8": 100,
            "hs_ack_matched": 180, "rev_synack_tx": 180, "udp_srv_new": 0,
            "rev_udp_promoted": 0, "dns_bad_or_incomp": 0,
            "icmp_bad_err_or_unp": 0, "arp_unsol_reply": 0,
            "l3_rate": 10000, "floor_pps": 500,
            "szh": [1200, 300, 0, 0, 0, 500, 1500, 1500],
            "sub_unv": [31] * 16, "cls": cls, "x_missing": 0,
            "valid": 1, "blind_egress": 0,
        }
        base.update(kw)
        return base

    # Ep 1: Abstain gates + u64 overflow guard + Hard Override
    ep1 = [
        mk(valid=0),
        mk(valid=1, x_missing=1),
        mk(off_pkts=0, off_struct_ok=0, off_ver_pre=0, szh=[0] * 8, sub_unv=[0] * 16),
        mk(off_pkts=3, off_struct_ok=3, off_ver_pre=3, szh=[3, 0, 0, 0, 0, 0, 0, 0], sub_unv=[0] * 16),
        mk(off_pkts=4, off_struct_ok=4, off_ver_pre=4, szh=[4, 0, 0, 0, 0, 0, 0, 0], sub_unv=[0] * 16),
        mk(off_pkts=1 << 62, off_struct_ok=1 << 62, off_ver_pre=1 << 62, dt_ns=1, l3_rate=1 << 60),
        mk(off_pkts=U64_MASK, off_struct_ok=U64_MASK, off_ver_pre=0, l3_rate=1000, floor_pps=500),
        mk(off_pkts=1 << 51, off_struct_ok=1 << 51, off_ver_pre=0, l3_rate=1000, floor_pps=500),
        mk(off_pkts=620178945462304768, off_struct_ok=620178945462304768, off_ver_pre=0, l3_rate=1000, floor_pps=500),
        mk(off_pkts=(U64_MASK // L_NS) * 4 + 3, off_struct_ok=(U64_MASK // L_NS) * 4 + 3, off_ver_pre=0, dt_ns=4, l3_rate=1000, floor_pps=500),
        mk(off_pkts=(1 << 63) - 1, off_struct_ok=(1 << 63) - 1, off_ver_pre=0, dt_ns=1 << 63, l3_rate=1000, floor_pps=500),
    ]
    # Ep 2: 36-window warmup -> negative delta floor shift -> HST rotation (total_ref 0->2->3->32) -> verified overload
    ep2 = [mk(off_pkts=5000 + (i % 5) * 200, off_ver_pre=4500) for i in range(10)]
    ep2 += [mk(off_pkts=2500, off_ver_pre=2300, off_opener=50) for _ in range(10)]
    ep2 += [mk(off_pkts=5000, off_ver_pre=4500) for _ in range(16)]
    ep2 += [mk(cls=C_UDP, off_pkts=15000, off_struct_ok=15000, off_ver_pre=15000,
               off_opener=0, l3_rate=4000, floor_pps=500,
               szh=[0, 0, 0, 0, 0, 0, 15000, 0], sub_unv=[0] * 16) for _ in range(4)]
    # Ep 3: floor_pps guard (r_pps < floor_pps, r_score < 450)
    ep3 = [
        mk(cls=C_DNS, off_pkts=100, off_struct_ok=100, off_ver_pre=0, off_opener=0,
           off_unver_req=30, dns_bad_or_incomp=30, l3_rate=50, floor_pps=500,
           szh=[100, 0, 0, 0, 0, 0, 0, 0], sub_unv=[100] + [0] * 15)
        for _ in range(6)
    ]
    # Ep 4: C_TCP X_HS_FAIL cohort floor (T >= 16 and N >= 16)
    ep4 = [
        # N=6, T=16, hs_ack_matched=6 -> raw2 == 0 (benign bursty warmup immunity)
        mk(cls=C_TCP, off_pkts=60, off_struct_ok=60, off_ver_pre=54, off_opener=16,
           rev_synack_tx=16, hs_ack_matched=6, l3_rate=1000, floor_pps=500,
           szh=[60, 0, 0, 0, 0, 0, 0, 0], sub_unv=[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        # N=15, T=16, hs_ack_matched=0 -> raw2 == 0 (just below N=16 floor)
        mk(cls=C_TCP, off_pkts=60, off_struct_ok=60, off_ver_pre=45, off_opener=16,
           rev_synack_tx=16, hs_ack_matched=0, l3_rate=1000, floor_pps=500,
           szh=[60, 0, 0, 0, 0, 0, 0, 0], sub_unv=[15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        # N=16, T=15, hs_ack_matched=0 -> raw2 == 0 (just below T=16 floor)
        mk(cls=C_TCP, off_pkts=60, off_struct_ok=60, off_ver_pre=44, off_opener=16,
           rev_synack_tx=15, hs_ack_matched=0, l3_rate=1000, floor_pps=500,
           szh=[60, 0, 0, 0, 0, 0, 0, 0], sub_unv=[16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        # N=16, T=16, hs_ack_matched=0 -> raw2 == 16384 (SYN flood sensitivity preserved)
        mk(cls=C_TCP, off_pkts=60, off_struct_ok=60, off_ver_pre=44, off_opener=16,
           rev_synack_tx=16, hs_ack_matched=0, l3_rate=1000, floor_pps=500,
           szh=[60, 0, 0, 0, 0, 0, 0, 0], sub_unv=[16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        # N=16, T=16, hs_ack_matched=8 -> raw2 == 8192 (partial handshake failure)
        mk(cls=C_TCP, off_pkts=60, off_struct_ok=60, off_ver_pre=44, off_opener=16,
           rev_synack_tx=16, hs_ack_matched=8, l3_rate=1000, floor_pps=500,
           szh=[60, 0, 0, 0, 0, 0, 0, 0], sub_unv=[16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    ]
    return [ep1, ep2, ep3, ep4]


def load_gate0_modules(gate0_dir: pathlib.Path, *, required: bool = False) -> Tuple[Any, Any]:
    import observation_spec
    import workload_corpus
    sys.modules.setdefault("v3_corpus", workload_corpus)
    sys.modules.setdefault("v3_spec", observation_spec)
    g_path = gate0_dir / "gate0_v4_decision.py"
    s_path = gate0_dir / "gate0_stress_audit.py"
    if not g_path.exists() or not s_path.exists():
        if required:
            raise FileNotFoundError(f"Gate 0 reference scripts not found in {gate0_dir}")
        return None, None
    sys.path.insert(0, str(gate0_dir))
    spec_g = importlib.util.spec_from_file_location("gate0_v4_decision", g_path)
    spec_s = importlib.util.spec_from_file_location("gate0_stress_audit", s_path)
    assert spec_g and spec_g.loader and spec_s and spec_s.loader
    g_mod = importlib.util.module_from_spec(spec_g)
    s_mod = importlib.util.module_from_spec(spec_s)
    spec_g.loader.exec_module(g_mod)
    spec_s.loader.exec_module(s_mod)
    return g_mod, s_mod


class _SyntheticStressGen:
    """Standalone deterministic stress observation generator used when legacy Gate 0 scripts are absent."""

    _TCP_PROFILES: Dict[str, Tuple[int, ...]] = {
        "default": (25, 10, 8, 7, 5, 10, 20, 15),
        "api": (30, 25, 20, 15, 5, 3, 1, 1),
        "backup": (10, 2, 1, 1, 2, 4, 30, 50),
    }
    _UDP_BENIGN_WEIGHTS: Tuple[int, ...] = (15, 55, 20, 5, 2, 1, 1, 1)

    @staticmethod
    def _weighted_hist(weights: Sequence[int], total: int) -> List[int]:
        if total <= 0:
            return [0] * 8
        w_sum = sum(weights) or 1
        hist = [(total * w) // w_sum for w in weights]
        rem = total - sum(hist)
        idx = 0
        while rem > 0:
            hist[idx % 8] += 1
            rem -= 1
            idx += 1
        return hist

    @staticmethod
    def _even_sub16(total: int) -> Tuple[int, ...]:
        if total <= 0:
            return (0,) * 16
        q, r = divmod(total, 16)
        return tuple(q + (1 if i < r else 0) for i in range(16))

    def make_tcp(
        self,
        rate: int,
        atk_frac: float = 0.0,
        *,
        sz_profile: str = "default",
        top8_frac: Optional[float] = None,
        l3_rate: int = 10000,
        floor_pps: int = 500,
    ) -> V3Observation:
        total = max(MACRO_MIN_PKTS, int(rate))
        af = max(0.0, min(1.0, float(atk_frac)))
        atk_pkts = int(round(total * af))
        ben_pkts = max(0, total - atk_pkts)
        ben_ver = int(round(ben_pkts * 0.92))
        ben_open = max(1, int(round(ben_pkts * 0.04))) if ben_pkts > 0 else 0
        off_ver_pre = ben_ver
        nv = max(0, total - off_ver_pre)

        weights = self._TCP_PROFILES.get(sz_profile, self._TCP_PROFILES["default"])
        szh = self._weighted_hist(weights, ben_pkts)
        szh[0] += atk_pkts

        if top8_frac is not None:
            unv_top8 = max(0, min(total, int(round(total * float(top8_frac)))))
        else:
            unv_top8 = max(0, min(total, int(round(nv * 0.20))))

        avg_sz = 900 if sz_profile == "backup" else (256 if sz_profile == "api" else 512)
        return V3Observation(
            cls=C_TCP,
            dt_ns=L_NS,
            off_pkts=total,
            off_bytes=total * avg_sz,
            off_struct_ok=total,
            off_ver_pre=off_ver_pre,
            off_opener=ben_open + atk_pkts,
            off_unver_req=0,
            off_port_anom=0,
            dport_bits=1,
            szh=tuple(szh),
            sub_unv=self._even_sub16(nv),
            uniq=max(1, total // 20),
            new_src=max(1, atk_pkts // 4 + ben_open // 2),
            unv_top1=unv_top8 // 4,
            unv_top8=unv_top8,
            hs_ack_matched=ben_open,
            rev_synack_tx=ben_open + atk_pkts,
            l3_rate=int(l3_rate),
            floor_pps=int(floor_pps),
            valid=True,
            blind_egress=False,
        )

    def make_udp(
        self,
        rate: int,
        atk_frac: float = 0.0,
        *,
        l3_rate: int = 4000,
        floor_pps: int = 300,
    ) -> V3Observation:
        total = max(MACRO_MIN_PKTS, int(rate))
        af = max(0.0, min(1.0, float(atk_frac)))
        atk_pkts = int(round(total * af))
        ben_pkts = max(0, total - atk_pkts)
        szh = self._weighted_hist(self._UDP_BENIGN_WEIGHTS, ben_pkts)
        szh[6] += atk_pkts
        return V3Observation(
            cls=C_UDP,
            dt_ns=L_NS,
            off_pkts=total,
            off_bytes=ben_pkts * 128 + atk_pkts * 1350,
            off_struct_ok=total,
            off_ver_pre=total,
            off_opener=0,
            off_unver_req=0,
            off_port_anom=0,
            dport_bits=1,
            szh=tuple(szh),
            sub_unv=(0,) * 16,
            uniq=max(1, total // 25),
            new_src=0,
            unv_top1=0,
            unv_top8=0,
            udp_srv_new=0,
            rev_udp_promoted=0,
            l3_rate=int(l3_rate),
            floor_pps=int(floor_pps),
            valid=True,
            blind_egress=False,
        )


def get_stress_generator(s_mod: Any = None) -> Any:
    """Return legacy Gate 0 stress module if available, else built-in synthetic generator."""
    if s_mod is not None and hasattr(s_mod, "make_tcp") and hasattr(s_mod, "make_udp"):
        return s_mod
    return _SyntheticStressGen()


def build_stress_episodes(s_mod: Any = None) -> Dict[str, List[Tuple[V3Observation, int]]]:
    gen = get_stress_generator(s_mod)
    s1 = [(gen.make_tcp(5000, 0.0), 0) for _ in range(30)]
    rate = 5000.0
    for w in range(120):
        rate *= 1.01
        frac = min(0.18, 0.001 + 0.0015 * w)
        s1.append((gen.make_tcp(int(rate), frac), 1))

    s2 = [(gen.make_udp(1000, 0.0, l3_rate=4000), 0) for _ in range(30)]
    rate = 1000.0
    for w in range(120):
        rate *= 1.02
        frac = max(0.0, (rate - 1000.0) / rate)
        s2.append((gen.make_udp(int(rate), frac, l3_rate=4000), 1))

    s3 = [(gen.make_tcp(2000, 0.0, l3_rate=15000), 0) for _ in range(30)]
    for w in range(120):
        r = int(2000 + (4000 * w) / 120)
        s3.append((gen.make_tcp(r, 0.0, l3_rate=15000), 0))
    for _ in range(60):
        s3.append((gen.make_tcp(6000, 0.0, l3_rate=15000), 0))

    s4 = [(gen.make_tcp(3000, 0.0, sz_profile="api", top8_frac=0.10, l3_rate=15000), 0) for _ in range(30)]
    for _ in range(60):
        s4.append((gen.make_tcp(4500, 0.0, sz_profile="backup", top8_frac=0.65, l3_rate=15000), 0))

    s5 = [(gen.make_tcp(5000, 0.0), 0) for _ in range(30)]
    for w in range(120):
        on = (w % 7) < 3
        s5.append((gen.make_tcp(6500 if on else 5000, 0.15 if on else 0.0), 1 if on else 0))

    return {
        "1_strict_bf_syn": s1,
        "2_strict_bf_udp": s2,
        "3_diurnal_drift": s3,
        "4_cron_size_shift": s4,
        "5_pulsing_evasion": s5,
    }


def check_c_vs_py(
    lib: ctypes.CDLL,
    c_st: CMacroClsState,
    c_obs: CMacroObs,
    obs_d: Dict[str, Any],
    py_ctrl: CanonicalMacroController,
    engine: int,
    reset_state: bool,
    step_label: str,
) -> int:
    if reset_state:
        lib.macro_host_reset(ctypes.byref(c_st))
    fill_c_obs(c_obs, obs_d)
    py_mode = py_ctrl.step(obs_d)
    c_mode = int(lib.macro_host_step(ctypes.byref(c_st), ctypes.byref(c_obs), engine))

    d = py_ctrl.last_diag
    if c_mode != py_mode or c_st.mode != py_mode or c_st.calm != py_ctrl.calm:
        raise AssertionError(f"{step_label}: mode/calm mismatch C=({c_mode},{c_st.mode},{c_st.calm}) Py=({py_mode},{py_ctrl.calm})")
    if c_st.abstained != py_ctrl.abstained or c_st.cusum != py_ctrl.cusum:
        raise AssertionError(f"{step_label}: abst/cusum mismatch C=({c_st.abstained},{c_st.cusum}) Py=({py_ctrl.abstained},{py_ctrl.cusum})")
    if c_st.diag.r_score != d["r_score"] or c_st.diag.a_score != d["a_score"] or c_st.diag.fused != d["fused"]:
        raise AssertionError(
            f"{step_label}: score mismatch C=({c_st.diag.r_score},{c_st.diag.a_score},{c_st.diag.fused}) "
            f"Py=({d['r_score']},{d['a_score']},{d['fused']})"
        )
    if list(c_st.diag.z10) != d["z10"]:
        raise AssertionError(f"{step_label}: z10 mismatch C={list(c_st.diag.z10)} Py={d['z10']}")
    if (c_st.norm.ready_wins != py_ctrl.norm.ready_wins or
            c_st.norm.initialized != py_ctrl.norm.initialized or
            c_st.norm.pad[0] != py_ctrl.norm.anchor_locked or
            list(c_st.norm.mu) != py_ctrl.norm.mu or
            list(c_st.norm.mad) != py_ctrl.norm.mad or
            list(c_st.norm.sz_hist) != py_ctrl.norm.sz_hist):
        raise AssertionError(f"{step_label}: norm mismatch")
    if engine == MACRO_ENG_LODA:
        if c_st.hst.seen_cur != py_ctrl.loda.seen_cur or c_st.hst.total_ref != py_ctrl.loda.total_ref:
            raise AssertionError(f"{step_label}: loda meta mismatch")
        c_ref = [c_st.hst.ref_mass[r][c] for r in range(8) for c in range(16)]
        c_cur = [c_st.hst.cur_mass[r][c] for r in range(8) for c in range(16)]
        p_ref = [v for row in py_ctrl.loda.ref_hist for v in row]
        p_cur = [v for row in py_ctrl.loda.cur_hist for v in row]
        if c_ref != p_ref or c_cur != p_cur:
            raise AssertionError(f"{step_label}: loda hist mismatch")
    else:
        if c_st.hst.seen_cur != py_ctrl.hst.seen_cur or c_st.hst.total_ref != py_ctrl.hst.total_ref:
            raise AssertionError(f"{step_label}: hst meta mismatch")
        for t in range(8):
            if list(c_st.hst.ref_mass[t]) != py_ctrl.hst.ref_mass[t] or list(c_st.hst.cur_mass[t]) != py_ctrl.hst.cur_mass[t]:
                raise AssertionError(f"{step_label}: hst mass mismatch at tree {t}")
    return py_mode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", action="store_true", help="Also run Kernel BPF t_macro_step parity via kern_test")
    ap.add_argument(
        "--build-dir",
        type=pathlib.Path,
        default=None,
        help="Build directory containing kern_test and lapis.test.bpf.o (fallback: LAPIS_TEST_OUT, then build)",
    )
    ap.add_argument("--gate0-dir", type=pathlib.Path, default=DEFAULT_GATE0_DIR)
    ap.add_argument("--require-gate0", action="store_true", help="Fail if legacy Gate 0 reference scripts are absent")
    ap.add_argument("--out-json", type=pathlib.Path, default=ROOT / "ml" / "results" / "macro_parity_report.json")
    ap.add_argument("--pcap-dir", type=pathlib.Path, default=ROOT / "experiments/results/pcap_calibration_fixtures")
    ap.add_argument("--allow-no-pcap", action="store_true")
    args = ap.parse_args()

    import tempfile
    build_dir = resolve_build_dir(args.build_dir)
    build_dir.mkdir(parents=True, exist_ok=True)
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix=".v4_parity_", dir=str(build_dir)))

    try:
        lib = compile_host_lib(tmp_root)
        c_st = CMacroClsState()
        c_obs = CMacroObs()

        g_mod, s_mod = load_gate0_modules(args.gate0_dir, required=args.require_gate0)
        holdout_eps = build_split_episodes("holdout", seed_base=3003)
        stress_seqs = build_stress_episodes(s_mod)

        pcap_windows = []
        for sc, _origin, ingress, egress in discover_pcap_pairs(args.pcap_dir, args.allow_no_pcap):
            wins = PcapV3Extractor().replay_timed_pair(ingress, egress)
            pcap_windows.append((sc, wins))

        bin_path = tmp_root / "v4_parity_vectors.bin"
        total_steps = 0
        counts_by_suite: Dict[str, int] = defaultdict(int)

        with bin_path.open("wb") as bf:
            # 1. Edge vectors (all 6 engines)
            ep4_expected_raw2 = (0, 0, 0, Q14, Q14 // 2)
            for eng in range(MACRO_ENG_N):
                for ep_idx, ep in enumerate(build_edge_episodes()):
                    ctrl = CanonicalMacroController(engine=eng)
                    for w_idx, obs_d in enumerate(ep):
                        reset = (w_idx == 0)
                        check_c_vs_py(lib, c_st, c_obs, obs_d, ctrl, eng, reset, f"edge/e{eng}/ep{ep_idx}/w{w_idx}")
                        if ep_idx == 3:
                            exp_r2 = ep4_expected_raw2[w_idx]
                            if ctrl.last_diag["z10"][2] != exp_r2 or c_st.diag.raw10[2] != exp_r2:
                                raise AssertionError(
                                    f"edge/e{eng}/ep3/w{w_idx}: X_HS_FAIL cohort floor mismatch "
                                    f"py={ctrl.last_diag['z10'][2]} c={c_st.diag.raw10[2]} exp={exp_r2}"
                                )
                        bf.write(pack_parity_rec(1 if reset else 0, eng, obs_d, ctrl))
                        total_steps += 1
                        counts_by_suite["edge"] += 1

            # 2. Stress scenarios (all 6 engines)
            for eng in range(MACRO_ENG_N):
                for name, seq in stress_seqs.items():
                    ctrl = CanonicalMacroController(engine=eng)
                    for w_idx, (obs, _lbl) in enumerate(seq):
                        obs_d = obs_dict_from_v3(obs)
                        reset = (w_idx == 0)
                        check_c_vs_py(lib, c_st, c_obs, obs_d, ctrl, eng, reset, f"stress/{name}/e{eng}/w{w_idx}")
                        bf.write(pack_parity_rec(1 if reset else 0, eng, obs_d, ctrl))
                        total_steps += 1
                        counts_by_suite["stress"] += 1

            # 3. 13 Real PCAP calibrate runs (all 6 engines)
            for eng in range(MACRO_ENG_N):
                for sc, wins in pcap_windows:
                    for cls in range(C_N):
                        ctrl = CanonicalMacroController(engine=eng)
                        first = True
                        for w_idx, (_s, _e, classes) in enumerate(wins):
                            obs = classes.get(cls)
                            if obs is None or not obs.valid or obs.off_pkts < 4:
                                continue
                            obs_d = obs_dict_from_v3(obs)
                            check_c_vs_py(lib, c_st, c_obs, obs_d, ctrl, eng, first, f"pcap/{sc}/c{cls}/e{eng}/w{w_idx}")
                            bf.write(pack_parity_rec(1 if first else 0, eng, obs_d, ctrl))
                            first = False
                            total_steps += 1
                            counts_by_suite["pcap"] += 1

            # 4. Gate 0 Holdout (full 61,840 x 6 = 371,040 steps)
            holdout_int_metrics: Dict[str, Dict[str, float]] = {}
            for eng in range(MACRO_ENG_N):
                eng_name = MACRO_ENG_NAMES[eng]
                ben_w = ben_fp = atk_w = atk_tp = 0
                s_fp = defaultdict(lambda: [0, 0])
                s_tp = defaultdict(lambda: [0, 0])
                for ep_idx, ep in enumerate(holdout_eps):
                    ctrl = CanonicalMacroController(engine=eng)
                    first = True
                    for w_idx, (obs, lbl, meta) in enumerate(ep):
                        if not obs.valid:
                            continue
                        obs_d = obs_dict_from_v3(obs)
                        m = check_c_vs_py(lib, c_st, c_obs, obs_d, ctrl, eng, first, f"holdout/ep{ep_idx}/e{eng}/w{w_idx}")
                        bf.write(pack_parity_rec(1 if first else 0, eng, obs_d, ctrl))
                        first = False
                        total_steps += 1
                        counts_by_suite["holdout"] += 1
                        if meta.get("phase") == "eval":
                            sc = meta.get("scenario", "unknown")
                            if lbl == 0:
                                ben_w += 1; s_fp[sc][1] += 1
                                if m == M_ATTACK:
                                    ben_fp += 1; s_fp[sc][0] += 1
                            else:
                                atk_w += 1; s_tp[sc][1] += 1
                                if m == M_ATTACK:
                                    atk_tp += 1; s_tp[sc][0] += 1
                holdout_int_metrics[eng_name] = {
                    "ben_fp": ben_fp,
                    "ben_w": ben_w,
                    "fpr_pct": 100.0 * ben_fp / max(1, ben_w),
                    "flash_fpr_pct": 100.0 * s_fp["flash_crowd"][0] / max(1, s_fp["flash_crowd"][1]),
                    "atk_tp": atk_tp,
                    "atk_w": atk_w,
                    "recall_pct": 100.0 * atk_tp / max(1, atk_w),
                    "low_slow_pct": 100.0 * s_tp["low_and_slow_ramp"][0] / max(1, s_tp["low_and_slow_ramp"][1]),
                    "subtle10g_pct": 100.0 * s_tp["subtle_multi_feat_10g"][0] / max(1, s_tp["subtle_multi_feat_10g"][1]),
                }

        if not counts_by_suite["pcap"] and not args.allow_no_pcap:
            raise RuntimeError(f"No evaluable PCAP windows in {args.pcap_dir}")

        print(f"[Track A] Python_int vs Host C: {total_steps} steps verified, 0 mismatches "
              f"(edge={counts_by_suite['edge']}, stress={counts_by_suite['stress']}, "
              f"pcap={counts_by_suite['pcap']}, holdout={counts_by_suite['holdout']})")

        kernel_res: Optional[Dict[str, Any]] = None
        if args.kernel:
            kern_bin = build_dir / "kern_test"
            bpf_obj = build_dir / "lapis.test.bpf.o"
            # Loading BPF needs privilege (e.g., `sudo -n build/kern_test`).
            cmd = ["sudo", "-n", str(kern_bin), str(bpf_obj), "--v4-parity", str(bin_path)]
            proc = subprocess.run(cmd, text=True, capture_output=True, check=True)
            for line in proc.stdout.splitlines():
                if line.strip().startswith("{"):
                    kernel_res = json.loads(line.strip())
                    break
            if not kernel_res or kernel_res["v4_parity_steps"] != total_steps or kernel_res["mismatches"] != 0:
                raise RuntimeError(f"Kernel BPF parity failed: {proc.stdout}\n{proc.stderr}")
            print(f"[Track A] Kernel BPF (t_macro_step): {kernel_res['v4_parity_steps']} steps verified, "
                  f"0 mismatches, avg BPF duration = {kernel_res['bpf_ns_per_step']} ns/step, "
                  f"per_engine_ns = {kernel_res.get('per_engine_ns')}")

        # Track B: Compare against unedited gate0_macro_decision.py (optional legacy reference)
        delta_stats: Dict[str, Any]
        if g_mod is None:
            rel_g0 = os.path.relpath(args.gate0_dir, ROOT) if args.gate0_dir.is_absolute() else str(args.gate0_dir)
            delta_stats = {"skipped": True, "reason": f"legacy Gate 0 reference scripts not present in {rel_g0}"}
            print(f"[Track B] skipped (legacy Gate 0 scripts not present in {args.gate0_dir}; Track A verified {total_steps} steps with 0 mismatches)")
        else:
            delta_stats = {
                "steps": 0,
                "mode_mismatches": 0,
                "r_score_diffs": 0, "r_score_max_diff": 0,
                "a_score_diffs": 0, "a_score_max_diff": 0,
                "fused_diffs": 0, "fused_max_diff": 0,
                "cusum_diffs": 0, "cusum_max_diff": 0,
            }

            def compare_track_b(obs: V3Observation, c_int: CanonicalMacroController, c_g0: Any) -> None:
                m_int = c_int.step(obs_dict_from_v3(obs))
                raw10_g, sz_g, _rp, pt_g = g_mod.extract_shared10(obs)
                z10_g = c_g0.norm.transform(raw10_g, sz_g)
                r_g, vo_g, aa_g = g_mod.protocol_risk_score(z10_g, pt_g)
                a_g = c_g0.hst.score(z10_g[6:10]) if (c_g0.use_hst and c_g0.hst is not None and c_g0.norm.ready_wins >= 3) else 0
                f_g = min(1000, r_g + (a_g * 45) // 100) if (c_g0.use_hst and c_g0.hst is not None and c_g0.norm.ready_wins >= 3) else r_g
                if vo_g:
                    f_g = max(f_g, 700)
                if not aa_g:
                    f_g = min(f_g, 520)
                m_g0 = c_g0.step(obs)

                d_i = c_int.last_diag
                delta_stats["steps"] += 1
                if m_int != m_g0:
                    delta_stats["mode_mismatches"] += 1
                for k, v_i, v_g in (
                    ("r_score", d_i["r_score"], r_g),
                    ("a_score", d_i["a_score"], a_g),
                    ("fused", d_i["fused"], f_g),
                    ("cusum", c_int.cusum, c_g0.cusum),
                ):
                    df = abs(v_i - v_g)
                    if df > 0:
                        delta_stats[f"{k}_diffs"] += 1
                        if df > delta_stats[f"{k}_max_diff"]:
                            delta_stats[f"{k}_max_diff"] = df

            for use_hst in (False, True):
                for _name, seq in stress_seqs.items():
                    ci, cg = CanonicalMacroController(use_hst), g_mod.CleanModeController(use_hst=use_hst)
                    for obs, _lbl in seq:
                        compare_track_b(obs, ci, cg)
                for _sc, wins in pcap_windows:
                    cis = [CanonicalMacroController(use_hst) for _ in range(C_N)]
                    cgs = [g_mod.CleanModeController(use_hst=use_hst) for _ in range(C_N)]
                    for _s, _e, classes in wins:
                        for cls, obs in classes.items():
                            if obs.valid and obs.off_pkts >= 4:
                                compare_track_b(obs, cis[cls], cgs[cls])
                for ep in holdout_eps:
                    ci, cg = CanonicalMacroController(use_hst), g_mod.CleanModeController(use_hst=use_hst)
                    for obs, _lbl, _meta in ep:
                        if obs.valid and obs.off_pkts >= 4:
                            compare_track_b(obs, ci, cg)

            print(f"[Track B] Canonical_int (post-r2_fixed) vs legacy pre-r2_fixed gate0_v4_decision.py ({delta_stats['steps']} steps): "
                  f"mode_diffs_from_r2_fixed={delta_stats['mode_mismatches']}, "
                  f"r_score_max_diff={delta_stats['r_score_max_diff']} ({delta_stats['r_score_diffs']} diffs), "
                  f"a_score_max_diff={delta_stats['a_score_max_diff']} ({delta_stats['a_score_diffs']} diffs), "
                  f"fused_max_diff={delta_stats['fused_max_diff']} ({delta_stats['fused_diffs']} diffs), "
                  f"cusum_max_diff={delta_stats['cusum_max_diff']} ({delta_stats['cusum_diffs']} diffs)")

        report = {
            "track_a": {
                "total_steps": total_steps,
                "suites": dict(counts_by_suite),
                "stress_generator": "legacy_gate0" if s_mod is not None else "builtin_synthetic",
                "python_vs_host_c_mismatches": 0,
                "kernel_bpf": kernel_res,
                "engine_tracks": {
                    "deterministic": {
                        "engines": list(DETERMINISTIC_ENGINES),
                        "holdout_metrics": {k: holdout_int_metrics[k] for k in DETERMINISTIC_ENGINES},
                    },
                    "adaptive_inline_ml": {
                        "engines": list(ONLINE_ML_ENGINES),
                        "holdout_metrics": {k: holdout_int_metrics[k] for k in ONLINE_ML_ENGINES},
                    },
                    "supervised_ml_reference": {
                        "engines": list(SUPERVISED_ML_ENGINES),
                        "holdout_metrics": {k: holdout_int_metrics[k] for k in SUPERVISED_ML_ENGINES},
                    },
                },
                "holdout_metrics": holdout_int_metrics,
            },
            "track_b_vs_legacy_gate0_float": delta_stats,
        }
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Saved report to {args.out_json}")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

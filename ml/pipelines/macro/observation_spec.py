"""Legacy v3 prototype integer specification for 14-feature macro ML and baseline comparator.

NOTE (MATH-AUD-02/03): This module models the archived v3 14-feature prototype (source-hash
sampled HLLTracker + ElasticSketchHeavy heavy part). The live LAPIS 0.x eBPF Tier 2A
dataplane instead executes the 10-feature Q14 contract in `include/lapis/ml/macro_detector.h`,
Set-Associative Space-Saving (`v5_ss_update` in `src/bpf/ml/observe.h` and `ss_update_keyed`
in `src/bpf/proto/common.h`, Metwally et al. ICDT 2005), and 1/k packet-sampled HLL lower
bounds (`src/bpf/proto/common.h`, `src/bpf/timer.h`).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

Q14_ONE = 16384
Q10_ONE = 1024
L_NS = 1_000_000_000
U64_MASK = 0xFFFFFFFFFFFFFFFF
U32_MASK = 0xFFFFFFFF

C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N = 0, 1, 2, 3, 4, 5
CLS_NAMES = ("C_ARP", "C_ICMP", "C_TCP", "C_UDP", "C_DNS")
M_NORMAL, M_SUSPECT, M_ATTACK = 0, 1, 2

V3_FEAT_NAMES = (
    "V3_BASE_EXC",    # 0
    "V3_UBASE_EXC",   # 1
    "V3_POOL_PRESS",  # 2
    "V3_MALFORM",     # 3
    "V3_UNVR_EXC",    # 4
    "V3_HS_FAIL",     # 5
    "V3_OPEN_EXC",    # 6
    "V3_SZ_TVD",      # 7
    "V3_PORT_ANOM",   # 8
    "V3_CHURN_EXC",   # 9
    "V3_SPRAY_EXC",   # 10
    "V3_UNV_CONC",    # 11
    "V3_SUB_BURST",   # 12
    "V3_ACCEL",       # 13
)
N_V3_FEATS = len(V3_FEAT_NAMES)

HLL_M = 1024
ES_SETS = 64
ES_WAYS = 4
ES_LAMBDA = 8
CAND_N = 1024
ML_LEAF = 255

LN_TAB = [0] * HLL_M
for _z in range(1, HLL_M):
    LN_TAB[_z] = int(round(1024.0 * math.log(1024.0 / _z)))

DEFAULT_FLOOR_PPS = (15, 150, 500, 300, 80)
DEFAULT_L3_RATE = (20, 200, 1000, 1000, 100)


def mix64(x: int) -> int:
    x &= U64_MASK
    x ^= x >> 30
    x = (x * 0xBF58476D1CE4E5B9) & U64_MASK
    x ^= x >> 27
    x = (x * 0x94D049BB133111EB) & U64_MASK
    x ^= x >> 31
    return x


def fls64(x: int) -> int:
    return (x & U64_MASK).bit_length()


def q14_ratio(a: int, b: int) -> int:
    """Bit-exact integer floor(16384 * min(a, b) / b), overflow-safe for all u64."""
    a &= U64_MASK
    b &= U64_MASK
    if b == 0 or a == 0:
        return 0
    if a >= b:
        return Q14_ONE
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


def q14_sat(a: int, b: int) -> int:
    """Bit-exact saturating ratio floor(16384 * a / (a + b)) in u64."""
    a &= U64_MASK
    b &= U64_MASK
    if a == 0:
        return 0
    if b == 0:
        return Q14_ONE
    den = (a + b) & U64_MASK
    if den < a:
        return q14_ratio(a >> 1, ((a >> 1) + (b >> 1) + ((a & 1) & (b & 1))) & U64_MASK)
    return q14_ratio(a, den)


def hll_idx(h: int) -> int:
    return (h >> 54) & (HLL_M - 1)


def hll_rho(h: int) -> int:
    w = ((h << 10) & U64_MASK) | (1 << 9)
    return 64 - fls64(w) + 1


def hll_from(S: int, zeros: int) -> int:
    E = ((755542 << 32) // S) if S else 0
    if E <= 2560 and 0 < zeros <= HLL_M:
        E = 0 if zeros == HLL_M else LN_TAB[zeros & 1023]
    return min(E, U32_MASK)


class HLLTracker:
    """Legacy v3 per-class HLL (M=1024) with source-hash sampling (live eBPF uses packet sampling)."""

    def __init__(self, seed: int = 0x5EED1234):
        self.seed = seed
        self.prev = [0] * HLL_M
        self.cur = [0] * HLL_M
        self.prev_uniq = 0
        self.prev_factor = 1

    def reset_window(self) -> None:
        self.cur = [0] * HLL_M

    def add(self, cls: int, src_id: int, factor: int = 1) -> None:
        h = mix64((src_id ^ ((self.seed << 32) | 0x9E3779B9)) & U64_MASK)
        if factor > 1 and (h & (factor - 1)) != 0:
            return
        j = hll_idx(h)
        rho = hll_rho(h)
        if rho > self.cur[j]:
            self.cur[j] = rho

    def finish_window(self, factor: int = 1, valid: bool = True) -> Tuple[int, int, bool]:
        """Return (uniq, new_src, sampling_step_change)."""
        sc = su = zc = zu = 0
        for j in range(HLL_M):
            cv = self.cur[j]
            uv = max(cv, self.prev[j])
            if cv == 0:
                zc += 1
            if uv == 0:
                zu += 1
            sc += 1 << (32 - min(32, cv & 63))
            su += 1 << (32 - min(32, uv & 63))
            self.prev[j] = cv

        ec = hll_from(sc, zc) * factor
        eu = hll_from(su, zu) * factor
        step_change = (factor != self.prev_factor) or not valid
        new_src = 0 if step_change else max(0, eu - self.prev_uniq)
        self.prev_uniq = ec
        self.prev_factor = factor
        return ec, new_src, step_change


class ElasticSketchHeavy:
    """Legacy v3 Elastic Sketch Heavy Part (Yang et al., SIGCOMM 2018; heavy-part only, no Light Part).

    Not executed in live LAPIS 0.x eBPF dataplane, which runs Set-Associative Space-Saving
    (Metwally et al., ICDT 2005) in `v5_ss_update()` and `ss_update_keyed()`.
    """

    def __init__(self, seed: int = 0x5EED1234, sets: int = ES_SETS, ways: int = ES_WAYS, lam: int = ES_LAMBDA):
        self.seed = seed
        self.sets = sets
        self.ways = ways
        self.lam = lam
        self.reset()

    def reset(self) -> None:
        self.keys = [[0] * self.ways for _ in range(self.sets)]
        self.pos = [[0] * self.ways for _ in range(self.sets)]
        self.neg = [0] * self.sets

    def update(self, cls: int, src_id: int, count: int = 1) -> None:
        key = ((cls + 1) << 56) | (src_id & 0x00FFFFFFFFFFFFFF)
        s = (mix64(key ^ self.seed) >> 40) & (self.sets - 1)
        ks = self.keys[s]
        ps = self.pos[s]
        min_w = 0
        min_c = 0xFFFFFFFF
        for w in range(self.ways):
            if ks[w] == key:
                ps[w] += count
                return
            if ks[w] == 0:
                ks[w] = key
                ps[w] = count
                return
            if ps[w] < min_c:
                min_c = ps[w]
                min_w = w
        self.neg[s] += count
        if self.neg[s] >= self.lam * min_c:
            ks[min_w] = key
            ps[min_w] = count
            self.neg[s] = 0

    def topk(self, cls: int, k: int = 8, scale: int = 1) -> Tuple[int, int, List[Tuple[int, int]]]:
        """Return (top1, topk_sum, sorted_items[(id, est)]) for class `cls`."""
        prefix = (cls + 1) << 56
        items: List[Tuple[int, int]] = []
        for s in range(self.sets):
            for w in range(self.ways):
                key = self.keys[s][w]
                cnt = self.pos[s][w]
                if cnt > 0 and (key & 0xFF00000000000000) == prefix:
                    items.append((key & 0x00FFFFFFFFFFFFFF, cnt * scale))
        items.sort(key=lambda x: x[1], reverse=True)
        top_vals = [v for _, v in items[:k]]
        top1 = top_vals[0] if top_vals else 0
        return top1, sum(top_vals), items


@dataclass
class V3Observation:
    """Pre-action window observation for one protocol class."""

    cls: int
    dt_ns: int
    off_pkts: int
    off_bytes: int
    off_struct_ok: int
    off_ver_pre: int
    off_opener: int
    off_unver_req: int
    off_port_anom: int
    dport_bits: int
    szh: Tuple[int, ...]         # length 8
    sub_unv: Tuple[int, ...]     # length 16 (non-verified packet timestamps)
    uniq: int
    new_src: int
    unv_top1: int
    unv_top8: int
    # Return-path / protocol progress counters (pre-S4 / egress reverse)
    hs_ack_matched: int = 0
    rev_synack_tx: int = 0
    rev_rst_tx: int = 0
    rev_dns_q: int = 0
    udp_srv_new: int = 0
    rev_udp_promoted: int = 0
    udp_srv_active: bool = False
    dns_bad_or_incomp: int = 0
    icmp_bad_err_or_unp: int = 0
    arp_unsol_reply: int = 0
    # Safety / coverage / telemetry
    l3_rate: int = 1000
    floor_pps: int = 500
    l4hit: int = 0               # telemetry & physical L4 override ONLY (never ML input)
    drops: int = 0               # post-action telemetry ONLY (never ML input)
    valid: bool = True
    blind_egress: bool = False
    sketch_factor: int = 1
    sampling_step_change: bool = False


@dataclass
class V3BaselineState:
    """Per-class mode, Page-CUSUM, and Winsorized anti-poisoning baseline state."""

    mode: int = M_NORMAL
    since_epoch: int = 0
    stable: int = 0
    ncold: int = 0
    cusum: int = 0
    prev_nv_rate: int = 0
    prev_srv_syn_resp: int = 0
    prev_hs_ack_matched: int = 0
    base_pps: int = 0
    anchor_pps: int = 0
    base_unv_pps: int = 0
    base_szh_q14: List[int] = field(default_factory=lambda: [0] * 8)
    base_unvr_q14: int = 0
    base_open_q14: int = 0
    base_churn_q14: int = 0
    base_upp_q14: int = 0
    base_unv_top8_q14: int = 0
    base_port_anom_q14: int = 0
    base_burst_q14: int = 0
    base_dport_bits_q14: int = 0
    dist_init_mask: int = 0


def _abs_diff(a: int, b: int) -> int:
    return a - b if a >= b else b - a


def _sub_peak_q14(sub_unv: Sequence[int], nv_pkts: int) -> int:
    if nv_pkts < 16:
        return 0
    sub_max = max(sub_unv) if sub_unv else 0
    num = 16 * sub_max
    if num <= nv_pkts:
        return 0
    return q14_ratio(num - nv_pkts, num)


def feat_calc_v3(obs: V3Observation, ms: V3BaselineState) -> Tuple[List[int], Dict[str, int]]:
    """Compute exact 14-feature Q14 vector (0..16384) and auxiliary scalars."""
    dt = obs.dt_ns if obs.dt_ns > 0 else L_NS
    p = max(0, obs.off_pkts)
    s_ok = min(p, max(0, obs.off_struct_ok))
    v_est = min(s_ok, max(0, obs.off_ver_pre))
    op = min(s_ok - v_est, max(0, obs.off_opener))
    u_req = min(s_ok - v_est - op, max(0, obs.off_unver_req))
    nv = p - v_est  # non-established = Op + U_req + Malformed

    pps = (p * L_NS) // dt
    nv_rate = (nv * L_NS) // dt
    floor_p = max(1, obs.floor_pps)
    floor_u = max(1, floor_p // 4)
    base_p = max(floor_p, ms.base_pps if ms.ncold >= 2 else 0)
    base_u = max(floor_u, ms.base_unv_pps if ms.ncold >= 2 else 0)
    cap_win = (obs.l3_rate * dt) // L_NS

    f = [0] * N_V3_FEATS
    # 0: V3_BASE_EXC
    f[0] = q14_ratio(pps - base_p, pps) if pps > base_p else 0
    # 1: V3_UBASE_EXC
    f[1] = q14_ratio(nv_rate - base_u, nv_rate) if nv_rate > base_u else 0
    # 2: V3_POOL_PRESS (deadband 12.5% of nominal l3_rate)
    if cap_win > 0:
        deadband = cap_win >> 3
        demand_exc = nv - deadband if nv > deadband else 0
        f[2] = q14_sat(demand_exc, cap_win)
    else:
        f[2] = 0

    q_ok = p >= 32
    q_n = nv >= 16

    # 3: V3_MALFORM
    f[3] = (Q14_ONE - q14_ratio(s_ok, p)) if q_ok else 0

    # 4: V3_UNVR_EXC (baseline allowance capped at 25% = 4096)
    unvr_q14 = q14_ratio(u_req, p) if q_ok else 0
    base_unvr_allow = min(ms.base_unvr_q14, 4096) if (ms.ncold >= 2 and (ms.dist_init_mask & 1)) else 0
    f[4] = (unvr_q14 - base_unvr_allow) if unvr_q14 > base_unvr_allow else 0

    # 5: V3_HS_FAIL (class-specific return-path / transaction failure)
    hs_fail = 0
    hs_confirmed = False
    if obs.cls == C_TCP:
        srv_resp_cur = obs.rev_synack_tx + obs.rev_rst_tx
        srv_resp_2w = srv_resp_cur + ms.prev_srv_syn_resp
        hs_ack_2w = obs.hs_ack_matched + ms.prev_hs_ack_matched
        if not obs.blind_egress and srv_resp_2w >= 8:
            hs_confirmed = True
            hs_fail = Q14_ONE - q14_ratio(min(hs_ack_2w, srv_resp_2w), srv_resp_2w)
    elif obs.cls == C_UDP:
        if not obs.blind_egress and obs.udp_srv_active and obs.udp_srv_new >= 8:
            hs_confirmed = True
            hs_fail = Q14_ONE - q14_ratio(min(obs.rev_udp_promoted, obs.udp_srv_new), obs.udp_srv_new)
        elif q_ok:
            hs_fail = q14_ratio(obs.off_port_anom, p)
    elif obs.cls == C_DNS:
        hs_fail = q14_ratio(obs.dns_bad_or_incomp, p) if q_ok else 0
        if not obs.blind_egress and obs.rev_dns_q >= 8:
            hs_confirmed = True
    elif obs.cls == C_ICMP:
        hs_fail = q14_ratio(obs.icmp_bad_err_or_unp, p) if q_ok else 0
    elif obs.cls == C_ARP:
        hs_fail = q14_ratio(obs.arp_unsol_reply, p) if q_ok else 0
    f[5] = hs_fail

    # 6: V3_OPEN_EXC
    q_init = ms.ncold >= 2 and (ms.dist_init_mask & 1)
    open_q14 = q14_ratio(op, p) if q_ok else 0
    if q_ok and q_init:
        f[6] = (open_q14 - ms.base_open_q14) if open_q14 > ms.base_open_q14 else 0
    elif q_ok and obs.cls == C_TCP:
        # Cold-start conservative opener allowance (35% SYN) before baseline warms
        f[6] = (open_q14 - 5734) if open_q14 > 5734 else 0
    else:
        f[6] = 0

    # 7: V3_SZ_TVD (L1/2 TVD across 8 size bins)
    sz_bins_q14 = [q14_ratio(obs.szh[b], p) if q_ok else 0 for b in range(8)]
    if q_ok and q_init:
        tvd_sum = sum(_abs_diff(sz_bins_q14[b], ms.base_szh_q14[b]) for b in range(8))
        f[7] = min(Q14_ONE, tvd_sum >> 1)
    else:
        f[7] = 0

    # 8: V3_PORT_ANOM
    pa_q14 = q14_ratio(obs.off_port_anom, p) if q_ok else 0
    dbits_q14 = min(Q14_ONE, obs.dport_bits * 256) if q_ok else 0
    if q_ok:
        base_pa = ms.base_port_anom_q14 if q_init else 0
        base_db = ms.base_dport_bits_q14 if q_init else 2048  # cold allowance up to 8 dport hash bits
        pa_exc = (pa_q14 - base_pa) if pa_q14 > base_pa else 0
        db_exc = (dbits_q14 - base_db) if dbits_q14 > base_db else 0
        f[8] = (pa_exc + db_exc) >> 1
    else:
        f[8] = 0

    # 9: V3_CHURN_EXC (HLL new_src / uniq)
    churn_q14 = 0
    if obs.uniq >= 16 and not obs.sampling_step_change and obs.valid:
        churn_q14 = q14_ratio(min(obs.new_src, obs.uniq), obs.uniq)
        if ms.ncold >= 2 and (ms.dist_init_mask & 4):
            f[9] = (churn_q14 - ms.base_churn_q14) if churn_q14 > ms.base_churn_q14 else 0
        else:
            f[9] = 0
    else:
        f[9] = 0

    # 10: V3_SPRAY_EXC (uniq / P)
    upp_q14 = q14_ratio(min(obs.uniq, p), p) if (q_ok and obs.uniq > 0) else 0
    if q_ok and obs.uniq > 0 and ms.ncold >= 2 and (ms.dist_init_mask & 2):
        f[10] = (upp_q14 - ms.base_upp_q14) if upp_q14 > ms.base_upp_q14 else 0
    else:
        f[10] = 0

    # 11: V3_UNV_CONC (Elastic Sketch unverified heavy-hitter top-8 share)
    unv_top8_q14 = q14_ratio(min(obs.unv_top8, p), p) if q_ok else 0
    if q_ok and q_init:
        f[11] = (unv_top8_q14 - ms.base_unv_top8_q14) if unv_top8_q14 > ms.base_unv_top8_q14 else 0
    else:
        f[11] = 0

    # 12: V3_SUB_BURST (62.5 ms non-verified peak-to-mean excess)
    burst_q14 = _sub_peak_q14(obs.sub_unv, nv) if q_n else 0
    if q_n and ms.ncold >= 2 and (ms.dist_init_mask & 8):
        f[12] = (burst_q14 - ms.base_burst_q14) if burst_q14 > ms.base_burst_q14 else 0
    elif q_n:
        f[12] = (burst_q14 - 4096) if burst_q14 > 4096 else 0
    else:
        f[12] = 0

    # 13: V3_ACCEL (step acceleration of non-verified rate)
    if ms.ncold >= 1 and nv_rate > ms.prev_nv_rate:
        f[13] = q14_ratio(nv_rate - ms.prev_nv_rate, max(nv_rate, ms.prev_nv_rate) + base_u)
    else:
        f[13] = 0

    aux = {
        "pps": pps,
        "nv_rate": nv_rate,
        "nv_pkts": nv,
        "unvr_q14": unvr_q14,
        "open_q14": open_q14,
        "sz_bins_q14": sz_bins_q14,
        "pa_q14": pa_q14,
        "dbits_q14": dbits_q14,
        "churn_q14": churn_q14,
        "upp_q14": upp_q14,
        "unv_top8_q14": unv_top8_q14,
        "burst_q14": burst_q14,
        "hs_confirmed": int(hs_confirmed),
    }
    return f, aux


# ---------------------------------------------------------------------------
# Candidate Model Family Evaluators (Integer Exact)
# ---------------------------------------------------------------------------

@dataclass
class MonoGBDTModel:
    """Quantized Q10 Mono-GBDT ensemble (trees of depth <= 3)."""

    cls: int
    base_score_q10: int
    trees: List[List[Tuple[int, int, int, int]]]  # per tree: list of (feature, thr_or_leaf, left, right)
    tau_sus_q10: int = 0
    tau_atk_q10: int = 1024
    cusum_indiff_q10: int = 0
    cusum_pos_cap: int = 4096
    cusum_neg_cap: int = 1024
    cusum_sus: int = 2048
    cusum_atk: int = 5120
    cusum_max: int = 8192

    def predict_margin_q10(self, enc: Sequence[int]) -> int:
        total = self.base_score_q10
        for nodes in self.trees:
            idx = 0
            for _ in range(4):
                feat, val, left, right = nodes[idx]
                if feat == ML_LEAF:
                    total += val
                    break
                idx = left if enc[feat] <= val else right
        return total


@dataclass
class QuantizedTreeModel:
    """Quantized Q10 general tree ensemble (for Plain-DT / Plain-RF eBPF depth comparison)."""

    cls: int
    base_score_q10: int
    trees: List[List[Tuple[int, int, int, int]]]
    max_steps: int = 8
    tau_sus_q10: int = 0
    tau_atk_q10: int = 1024
    cusum_indiff_q10: int = 0
    cusum_pos_cap: int = 4096
    cusum_neg_cap: int = 1024
    cusum_sus: int = 2048
    cusum_atk: int = 5120
    cusum_max: int = 8192

    def predict_margin_q10(self, enc: Sequence[int]) -> int:
        total = self.base_score_q10
        for nodes in self.trees:
            idx = 0
            for _ in range(self.max_steps):
                feat, val, left, right = nodes[idx]
                if feat == ML_LEAF:
                    total += val
                    break
                idx = left if enc[feat] <= val else right
        return total


@dataclass
class MonotoneMLPModel:
    """Quantized Q14 non-negative weight MLP (14 -> H -> 1) + residual linear term."""

    cls: int
    w1_q12: List[List[int]]
    b1_q14: List[int]
    w2_q14: List[int]
    wlin_q12: List[int]
    b2_q10: int
    tau_sus_q10: int = 0
    tau_atk_q10: int = 1024
    cusum_indiff_q10: int = 0
    cusum_pos_cap: int = 4096
    cusum_neg_cap: int = 1024
    cusum_sus: int = 2048
    cusum_atk: int = 5120
    cusum_max: int = 8192

    def predict_margin_q10(self, enc: Sequence[int]) -> int:
        # Scale enc[0..13] from Q14 to Q10 (>> 4)
        xq = [int(v) >> 4 for v in enc]
        score = self.b2_q10
        for f in range(N_V3_FEATS):
            score += (xq[f] * self.wlin_q12[f]) >> 12
        for h in range(len(self.w2_q14)):
            acc = self.b1_q14[h] * 256
            wrow = self.w1_q12[h]
            for f in range(N_V3_FEATS):
                acc += xq[f] * wrow[f]
            hid = max(0, acc >> 8)
            score += (hid * self.w2_q14[h]) >> 18
        return score


@dataclass
class QuantizedGA2MModel:
    """Quantized 1D monotone LUT (32 bins/feat) + 2D interaction LUTs (8x8)."""

    cls: int
    lut1d_q10: List[List[int]]                      # shape (14, 32)
    pairs: List[Tuple[int, int]]                    # list of (f_a, f_b)
    lut2d_q10: List[List[List[int]]]                # shape (len(pairs), 8, 8)
    intercept_q10: int
    tau_sus_q10: int = 0
    tau_atk_q10: int = 1024
    cusum_indiff_q10: int = 0
    cusum_pos_cap: int = 4096
    cusum_neg_cap: int = 1024
    cusum_sus: int = 2048
    cusum_atk: int = 5120
    cusum_max: int = 8192

    def predict_margin_q10(self, enc: Sequence[int]) -> int:
        total = self.intercept_q10
        for f in range(N_V3_FEATS):
            b = min(31, int(enc[f]) >> 9)  # 16384 >> 9 == 32 -> clamp 31
            total += self.lut1d_q10[f][b]
        for p_idx, (fa, fb) in enumerate(self.pairs):
            ba = min(7, int(enc[fa]) >> 11)
            bb = min(7, int(enc[fb]) >> 11)
            total += self.lut2d_q10[p_idx][ba][bb]
        return total


# ---------------------------------------------------------------------------
# Safeguard, Page-CUSUM Mode Controller, & Anti-Poisoning Baseline Tracker
# ---------------------------------------------------------------------------

def l4_pressure_v3(obs: V3Observation) -> bool:
    return obs.l4hit >= 2 and obs.l4hit * 100 >= max(1, obs.off_pkts)


def ml_safety_cap_v3(obs: V3Observation, f: Sequence[int], aux: Dict[str, int]) -> int:
    """Proof-Gated Safeguard: locks M_NORMAL only on positive protocol health."""
    if obs.off_pkts == 0:
        return M_NORMAL
    if obs.cls == C_TCP:
        hs_healthy = aux["hs_confirmed"] and f[5] <= 2458 and f[7] <= 8192
    elif obs.cls == C_DNS:
        hs_healthy = f[4] <= 492 and f[5] <= 819
    elif obs.cls == C_UDP:
        if obs.udp_srv_active:
            # Bidirectional QUIC/UDP server sessions with clean shape stay M_NORMAL; server-echo blast opens cap
            hs_healthy = (
                aux["hs_confirmed"] and f[5] <= 2458 and f[4] <= 492
                and f[7] <= 3277 and f[8] <= 1638 and f[6] <= 2458
            ) or (
                f[5] <= 2458 and f[4] <= 492 and f[7] <= 4915
                and f[8] <= 1638 and f[0] < 12288
            )
        else:
            hs_healthy = f[5] <= 1638 and f[6] <= 1638 and f[8] <= 1638 and f[7] <= 6554
    else:  # C_ICMP, C_ARP
        hs_healthy = f[4] <= 492 and f[5] <= 492 and f[6] <= 1638 and f[1] <= 8192 and f[0] < 12288

    verified_healthy = (
        aux["hs_confirmed"]
        and f[5] <= 2458
        and f[4] <= 492
        and f[3] <= 328
        and f[7] <= 3277
        and f[6] <= 2458
        and f[8] <= 1638
        and not l4_pressure_v3(obs)
    )
    if verified_healthy:
        return M_NORMAL
    proto_clean = (
        f[4] <= 492        # V3_UNVR_EXC <= 3%
        and f[3] <= 328    # V3_MALFORM <= 2%
        and f[2] <= 4096   # V3_POOL_PRESS <= 4096 (nv < ~46% L3 capacity)
        and not l4_pressure_v3(obs)
    )
    if proto_clean and hs_healthy:
        return M_NORMAL
    if aux["pps"] < obs.floor_pps:
        return M_SUSPECT
    return M_ATTACK


def proof_gate_attack_v3(obs: V3Observation, f: Sequence[int]) -> bool:
    """Requires physical/protocol, unsolicited/opener, or multi-signal surge before ML M_ATTACK."""
    if (
        f[4] >= 2458       # V3_UNVR_EXC >= 15%
        or f[5] >= 4915    # V3_HS_FAIL >= 30%
        or f[3] >= 1638    # V3_MALFORM >= 10%
        or f[2] >= 4096    # V3_POOL_PRESS >= 4096
        or l4_pressure_v3(obs)
        or (f[4] >= 1229 and (f[1] >= 8192 or f[7] >= 2048 or f[6] >= 1229 or f[9] >= 3277))
    ):
        return True
    if f[0] >= 10923:  # >= 3x baseline rate
        if obs.cls in (C_ICMP, C_ARP):
            return f[1] >= 10923
        if obs.cls == C_TCP:
            return f[6] >= 3277 or f[7] >= 3277 or f[8] >= 2458
        if obs.cls == C_UDP:
            return f[7] >= 4096 or f[8] >= 2458 or f[6] >= 3277 or f[12] >= 6554
        return f[1] >= 10923 or f[7] >= 4096
    return False


def lapis_r_eval(obs: V3Observation, ms: V3BaselineState, relax: bool = False) -> int:
    """Reference LAPIS-R deterministic rule engine (exact timer.h rule_level semantics)."""
    dt = obs.dt_ns if obs.dt_ns > 0 else L_NS
    p = obs.off_pkts
    pps = (p * L_NS) // dt
    base = max(obs.floor_pps, ms.base_pps if ms.ncold >= 2 else 0, 1)
    ratio_pm = (pps * 1000) // base
    unv_legacy = obs.off_unver_req + (obs.off_opener if obs.cls in (C_UDP, C_ICMP, C_ARP) else 0)
    ppsu = (unv_legacy * L_NS) // dt
    pool_pm = (ppsu * 1000) // obs.l3_rate if obs.l3_rate else 0
    if obs.cls == C_TCP:
        # Baseline rule comparator TCP F_VS is 1000 - syn_frac (or low vs when syn flood / unverified)
        if obs.off_opener + obs.off_unver_req >= 8:
            vs_pm = max(0, 1000 - ((obs.off_opener + obs.off_unver_req) * 1000) // max(1, p))
        else:
            vs_pm = 1000
        atk = ratio_pm >= (2000 if relax else 4000) and vs_pm <= (650 if relax else 300)
        sus = ratio_pm >= (1000 if relax else 2000) or vs_pm <= (800 if relax else 600)
    elif obs.cls == C_DNS:
        vs_pm = max(0, 1000 - (obs.off_unver_req * 1000) // max(1, p)) if p >= 8 else 1000
        fl = obs.floor_pps // 2 if relax else obs.floor_pps
        atk = pps >= fl and vs_pm <= (750 if relax else 500)
        sus = vs_pm <= (900 if relax else 800)
    else:
        fl = obs.floor_pps // 2 if relax else obs.floor_pps
        atk = pps >= fl and (ratio_pm >= (2000 if relax else 4000) or pool_pm >= (450 if relax else 900))
        sus = ratio_pm >= (1000 if relax else 2000) or pool_pm >= (300 if relax else 600)
    return M_ATTACK if atk else (M_SUSPECT if sus else M_NORMAL)


def _slew_ewma_u64(cur: int, obs_val: int, cold: bool = False) -> int:
    if cold or cur == 0:
        return obs_val
    if obs_val >= cur:
        step = (obs_val - cur) >> 7
        max_step = max(1, cur >> 7)
        if step > max_step:
            step = max_step
        elif step == 0 and obs_val > cur and cur < 128:
            step = 1
        return cur + step
    return cur - ((cur - obs_val) >> 4)


def _ewma_u16(cur: int, obs_val: int, init_flag: bool, warmup: bool = False) -> int:
    if init_flag:
        return obs_val
    up_shift = 2 if warmup else 6
    dn_shift = 2 if warmup else 4
    if obs_val >= cur:
        return cur + ((obs_val - cur) >> up_shift)
    return cur - ((cur - obs_val) >> dn_shift)


def update_baseline_v3(ms: V3BaselineState, obs: V3Observation, f: Sequence[int], aux: Dict[str, int],
                       ml_raw: int, rule_raw: int) -> None:
    """Winsorized asymmetric slew-limited baseline update (immune to boiling-frog)."""
    proto_clean_cold = (
        obs.valid
        and ms.mode == M_NORMAL
        and f[5] <= 2458   # V3_HS_FAIL <= 15%
        and f[4] <= 819    # V3_UNVR_EXC <= 5%
        and f[3] <= 328    # V3_MALFORM <= 2%
        and f[6] <= 1638   # opener surge guard during cold start
        and f[2] <= 5461   # pool press below saturation
        and not l4_pressure_v3(obs)
    )
    if ms.ncold < 5:
        clean = proto_clean_cold
    else:
        clean = (
            proto_clean_cold
            and ml_raw == M_NORMAL
            and rule_raw == M_NORMAL
            and ms.cusum == 0
            and f[5] <= 1638
            and f[2] <= 4096
        )
    if not clean:
        return

    warmup = ms.ncold < 10
    pps = aux["pps"]
    nv_rate = aux["nv_rate"]

    if ms.ncold == 0:
        ms.base_pps = pps
        ms.anchor_pps = pps
        ms.base_unv_pps = nv_rate
    elif warmup:
        ms.anchor_pps = ms.anchor_pps + ((pps - ms.anchor_pps) >> 2) if pps >= ms.anchor_pps else ms.anchor_pps - ((ms.anchor_pps - pps) >> 2)
        ms.base_pps = ms.base_pps + ((pps - ms.base_pps) >> 2) if pps >= ms.base_pps else ms.base_pps - ((ms.base_pps - pps) >> 2)
        ms.base_unv_pps = ms.base_unv_pps + ((nv_rate - ms.base_unv_pps) >> 2) if nv_rate >= ms.base_unv_pps else ms.base_unv_pps - ((ms.base_unv_pps - nv_rate) >> 2)
    else:
        # Slow anchor (~1024s time constant) caps unverified/churn ramp poisoning
        if pps >= ms.anchor_pps:
            ms.anchor_pps += (pps - ms.anchor_pps) >> 10
        else:
            ms.anchor_pps -= (ms.anchor_pps - pps) >> 9
        cand_pps = _slew_ewma_u64(ms.base_pps, pps, False)
        if (f[6] > 1024 or f[9] > 1024 or f[7] > 1638 or f[1] > 4096) and ms.anchor_pps > 0:
            cap_anchor = ms.anchor_pps + (ms.anchor_pps >> 1)
            if cand_pps > cap_anchor:
                cand_pps = cap_anchor
        ms.base_pps = cand_pps
        ms.base_unv_pps = _slew_ewma_u64(ms.base_unv_pps, nv_rate, False)

    if obs.off_pkts >= 32:
        init_q = (ms.dist_init_mask & 1) == 0
        for b in range(8):
            ms.base_szh_q14[b] = _ewma_u16(ms.base_szh_q14[b], aux["sz_bins_q14"][b], init_q, warmup)
        ms.base_unvr_q14 = _ewma_u16(ms.base_unvr_q14, aux["unvr_q14"], init_q, warmup)
        ms.base_open_q14 = _ewma_u16(ms.base_open_q14, aux["open_q14"], init_q, warmup)
        ms.base_port_anom_q14 = _ewma_u16(ms.base_port_anom_q14, aux["pa_q14"], init_q, warmup)
        ms.base_dport_bits_q14 = _ewma_u16(ms.base_dport_bits_q14, aux["dbits_q14"], init_q, warmup)
        ms.base_unv_top8_q14 = _ewma_u16(ms.base_unv_top8_q14, aux["unv_top8_q14"], init_q, warmup)
        ms.dist_init_mask |= 1
        if obs.uniq > 0:
            init_u = (ms.dist_init_mask & 2) == 0
            ms.base_upp_q14 = _ewma_u16(ms.base_upp_q14, aux["upp_q14"], init_u, warmup)
            ms.dist_init_mask |= 2
    if obs.uniq >= 16 and not obs.sampling_step_change:
        init_c = (ms.dist_init_mask & 4) == 0
        ms.base_churn_q14 = _ewma_u16(ms.base_churn_q14, aux["churn_q14"], init_c, warmup)
        ms.dist_init_mask |= 4
    if aux["nv_pkts"] >= 16:
        init_b = (ms.dist_init_mask & 8) == 0
        ms.base_burst_q14 = _ewma_u16(ms.base_burst_q14, aux["burst_q14"], init_b, warmup)
        ms.dist_init_mask |= 8

    if ms.ncold < 10000 and (obs.off_pkts >= 16 or ms.ncold > 0):
        ms.ncold += 1


def mode_step_v3(
    obs: V3Observation,
    ms: V3BaselineState,
    model: MonoGBDTModel | QuantizedTreeModel | MonotoneMLPModel | QuantizedGA2MModel,
    epoch: int,
) -> Dict[str, int]:
    """Execute one timer window step for V3 ML + Safeguard + Page-CUSUM."""
    f, aux = feat_calc_v3(obs, ms)
    prev = ms.mode
    if not obs.valid:
        return {"mode": ms.mode, "prev": prev, "margin_q10": 0, "cusum": ms.cusum, "cap": M_NORMAL, "ml_raw": 0, "rule_raw": 0}

    margin = model.predict_margin_q10(f)
    # Single-window ML raw level
    if margin >= model.tau_atk_q10:
        ml_raw = M_ATTACK
    elif margin >= model.tau_sus_q10:
        ml_raw = M_SUSPECT
    else:
        ml_raw = M_NORMAL

    # Page-CUSUM update
    delta = margin - model.cusum_indiff_q10
    if delta > model.cusum_pos_cap:
        delta = model.cusum_pos_cap
    elif delta < -model.cusum_neg_cap:
        delta = -model.cusum_neg_cap
    ms.cusum = max(0, min(model.cusum_max, ms.cusum + delta))
    # Cold-boot protection: clean first 2 windows establish baseline without false SUSPECT lock
    cold_boot_clean = (
        ms.ncold < 2
        and f[5] <= 2458
        and f[4] <= 819
        and f[3] <= 328
        and f[6] <= 1638
        and f[2] <= 5461
        and not l4_pressure_v3(obs)
    )
    if cold_boot_clean and ml_raw != M_ATTACK:
        ms.cusum = 0

    if ms.cusum >= model.cusum_atk:
        cusum_lvl = M_ATTACK
    elif ms.cusum >= model.cusum_sus:
        cusum_lvl = M_SUSPECT
    else:
        cusum_lvl = M_NORMAL

    cap = ml_safety_cap_v3(obs, f, aux)
    rule_raw = lapis_r_eval(obs, ms, relax=False)
    rule_stay = lapis_r_eval(obs, ms, relax=True)

    # Combine single-window high-confidence and Page-CUSUM evidence under Safeguard
    want = M_NORMAL if (cold_boot_clean and ml_raw != M_ATTACK) else max(ml_raw, cusum_lvl)
    if want == M_ATTACK and not proof_gate_attack_v3(obs, f):
        want = M_SUSPECT
    want = min(want, cap)

    # Hard physical circuit breaker (L4 exhaustion or unverified L3 >= 95% when not proven healthy)
    hard_pool_pm = (aux["nv_rate"] * 1000 // obs.l3_rate) if obs.l3_rate else 0
    hard_override = aux["pps"] >= obs.floor_pps and (
        l4_pressure_v3(obs) or (obs.l3_rate > 0 and hard_pool_pm >= 950 and cap == M_ATTACK)
    )

    # Mode transitions: up at most 1 step/window unless hard_override; exit requires calm CUSUM + 5 stable windows
    if hard_override:
        ms.mode = M_ATTACK
        ms.stable = 0
        if prev != M_ATTACK:
            ms.since_epoch = epoch
    elif want > prev:
        ms.mode = min(M_ATTACK, prev + 1)
        ms.stable = 0
        ms.since_epoch = epoch
    elif want < prev:
        stay_hold = (margin >= model.tau_sus_q10) or (ms.cusum >= model.cusum_sus) or (rule_stay >= prev and cap >= prev)
        if stay_hold:
            ms.stable = 0
        else:
            ms.stable += 1
            if ms.stable >= 5:
                ms.mode = prev - 1
                ms.stable = 0
                ms.since_epoch = epoch
    else:
        ms.stable = 0

    update_baseline_v3(ms, obs, f, aux, ml_raw, rule_raw)
    ms.prev_nv_rate = aux["nv_rate"]
    ms.prev_srv_syn_resp = obs.rev_synack_tx + obs.rev_rst_tx
    ms.prev_hs_ack_matched = obs.hs_ack_matched

    return {
        "mode": ms.mode,
        "prev": prev,
        "margin_q10": margin,
        "cusum": ms.cusum,
        "cap": cap,
        "ml_raw": ml_raw,
        "cusum_lvl": cusum_lvl,
        "rule_raw": rule_raw,
        "hard_override": int(hard_override),
        "f": f,
    }

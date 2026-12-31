/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS 0.x Per-Source In-Kernel Micro ML Detector (PerSrc-LODA).
 * Pure-integer Q14/Q10/Q8 fixed-point engine shared between Linux 6.8 eBPF
 * and host C / Python parity harnesses.
 *
 * Hard invariants:
 *   - 0 floating-point types or instructions
 *   - Bounded loops with explicit MICRO_NO_UNROLL
 *   - Scale-invariant per-source behavioral features (no raw PPS input)
 *   - Poison-safe gated population normalizer with cold-start drift bounds
 *   - O(1) XDP-collectible per-source observation struct
 *   - Map-backed population model (1264 B global, struct micro_pop_state) + tiny per-source state (16 B)
 */
#ifndef LAPIS_MICRO_DETECTOR_H
#define LAPIS_MICRO_DETECTOR_H

#include "lapis/compat.h"
#ifndef L_COMPILER_BARRIER
#define L_COMPILER_BARRIER() __asm__ __volatile__("" ::: "memory")
#endif

#ifdef __clang__
#define MICRO_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define MICRO_NO_UNROLL
#endif

#ifdef __BPF__
#define MICRO_GLOBAL_FN __noinline
#define MICRO_FN static __noinline
#else
#define MICRO_GLOBAL_FN static __inline__
#define MICRO_FN static __inline__
#endif

#define MICRO_Q14_ONE          16384U
#define MICRO_Q10_ONE          1024U
#define MICRO_FEATS            6U
#define MICRO_LODA_PROJS       24U
#define MICRO_LODA_BINS        8U
#define MICRO_LODA_WIN_SIZE    128U
#define MICRO_WARMUP_MIN       128U
/* A14: Mature counter wrap target (> MICRO_WARMUP_MIN and multiple of 64 so recalibration cadence
 * and post-warmup EMA shift=6 / max_step=16 remain continuous across uint32 wrap). */
#define MICRO_READY_OBS_WRAP   1024U
#define MICRO_MIN_PKTS         4U

/* Winsorized z-score cap (4.0 robust-sigma in Q11/Q14 units).
 * Note (S17): MICRO_LODA_BIN_SHIFT is a legacy nominal constant; active projection
 * binning in micro_loda_bin() uses per-projection 32-bit reciprocal inv_step from
 * MICRO_LODA_BIN_CFG with a 32-bit right-shift. */
#define MICRO_Z_CAP            8192U
#define MICRO_LODA_BIN_SHIFT   19U

/* Cold-start drift bounds (anti-boiling-frog / Arp et al. 2022). */
#define MICRO_MAX_DRIFT_MU     2048
#define MICRO_MIN_MAD          2048U
#define MICRO_MAX_MAD          6144U

/* Poison-safe population update gates (preserve benign diversity while blocking poisoning). */
#define MICRO_POP_UPD_MAX_SCORE 360U
#define MICRO_POP_UPD_MAX_ASYM  4096U

/* Per-source multi-window CUSUM & asymmetric hysteresis thresholds. */
#define MICRO_CUSUM_DRIFT       420
#define MICRO_CUSUM_MAX         2400U
#define MICRO_CUSUM_DECAY_IDLE  220U
#define MICRO_SCORE_PROB        480U
#define MICRO_CUSUM_PROB        420U
#define MICRO_SCORE_BLOCK_GATE  540U
#define MICRO_CUSUM_BLOCK       950U
#define MICRO_CUSUM_BLOCK_HOLD  1250U
#define MICRO_CALM_WINS         3U

enum micro_src_action {
	MICRO_ACT_PASS      = 0,
	MICRO_ACT_PROBATION = 1,
	MICRO_ACT_BLOCK     = 2
};

/* O(1) XDP-collectible per-source window observation (64 bytes). */
struct micro_src_obs {
	__u64 bytes;
	__u64 len_sum_diff;
	__u64 iat_sum_ns;
	__u64 iat_abs_diff_sum_ns;
	__u32 pkts;
	__u32 sub_max_pkts;
	__u32 dport_changes;
	__u32 opener_pkts;
	__u32 reply_pkts;
	__u16 len_min;
	__u16 len_max;
	__u16 sub_mask_16b;
	__u8  proto_cls;
	__u8  valid;
	__u32 iat_reg_pairs; /* count of consecutive IAT pairs with 6*|dt_i - dt_{i-1}| <= dt_i + dt_{i-1} */
};

/* Population-level robust normalizer (EWMA/MAD + cold-start anchor; 104 bytes). */
struct micro_pop_norm {
	__u32 ready_obs;
	__u8  initialized;
	__u8  anchor_locked;
	__u8  pad0[2];
	__s32 mu[MICRO_FEATS];
	__u32 mad[MICRO_FEATS];
	__s32 anchor_mu[MICRO_FEATS];
	__u32 anchor_mad[MICRO_FEATS];
};

/* Population-level 24-projection x 8-bin LODA histograms (1160 bytes). */
struct micro_loda_pop {
	__u16 base_hist[MICRO_LODA_PROJS][MICRO_LODA_BINS];
	__u16 ref_hist[MICRO_LODA_PROJS][MICRO_LODA_BINS];
	__u16 cur_hist[MICRO_LODA_PROJS][MICRO_LODA_BINS];
	__u16 total_base;
	__u16 total_ref;
	__u16 seen_cur;
	__u8  has_base;
	__u8  pad0;
};

/* Global shared population model across classes (1264 bytes; micro_pop_state[0], map-backed). */
struct micro_pop_state {
	struct micro_pop_norm norm;
	struct micro_loda_pop loda;
};

/* Compact per-source ML state for BPF_MAP_TYPE_LRU_HASH (16 bytes). */
struct micro_src_state {
	__u32 cusum;
	__u32 wins_seen;
	__u16 last_score;
	__u16 last_max_z;
	__u8  action;      /* enum micro_src_action */
	__u8  calm;        /* 0..MICRO_CALM_WINS */
	__u8  abstained;   /* 0/1 */
	__u8  updated_pop; /* 0/1 */
};

/* Diagnostic snapshot for host/kernel parity & telemetry (64 bytes). */
struct micro_step_diag {
	__u32 raw6[MICRO_FEATS];
	__u32 z6[MICRO_FEATS];
	__u32 loda_score;
	__u32 max_z;
	__u32 cusum;
	__u8  action;
	__u8  abstained;
	__u8  updated_pop;
	__u8  pad0;
};

/* Standalone BPF_PROG_TEST_RUN I/O struct for single-source parity. */
struct micro_test_io {
	struct micro_src_obs   obs;
	struct micro_pop_state pop;
	struct micro_src_state src;
	struct micro_step_diag diag;
	__u8  action_out;
	__u8  reset_pop;
	__u8  reset_src;
	__u8  allow_pop_update;
	__u32 pad0;
};

/* Batch-64 benchmark I/O struct for bpf_loop(64) latency measurement. */
#define MICRO_BATCH_N 64U
struct micro_batch64_io {
	struct micro_pop_state pop;
	struct micro_src_obs   obs[MICRO_BATCH_N];
	struct micro_src_state src[MICRO_BATCH_N];
	__u8  actions[MICRO_BATCH_N];
	__u32 allow_pop_update;
	__u32 pad0;
};

_Static_assert(sizeof(struct micro_src_obs) == 64 && sizeof(struct micro_src_obs) % 8 == 0, "micro_src_obs layout");
_Static_assert(sizeof(struct micro_pop_norm) == 104 && sizeof(struct micro_pop_norm) % 8 == 0, "micro_pop_norm layout");
_Static_assert(sizeof(struct micro_loda_pop) == 1160 && sizeof(struct micro_loda_pop) % 8 == 0, "micro_loda_pop layout");
_Static_assert(sizeof(struct micro_pop_state) == 1264 && sizeof(struct micro_pop_state) % 8 == 0, "micro_pop_state layout");
_Static_assert(sizeof(struct micro_src_state) == 16 && sizeof(struct micro_src_state) % 8 == 0, "micro_src_state layout");
_Static_assert(sizeof(struct micro_step_diag) == 64 && sizeof(struct micro_step_diag) % 8 == 0, "micro_step_diag layout");
_Static_assert(sizeof(struct micro_test_io) == 1416 && sizeof(struct micro_test_io) % 8 == 0, "micro_test_io layout");

/* round(log2(1.0 + i / 256.0) * 32768.0) for i = 0..256 */
static const __u16 MICRO_LOG2_Q15_TAB[257] = {
	0, 184, 368, 551, 733, 914, 1095, 1275, 1455, 1633, 1811, 1989, 2166, 2342, 2517, 2692,
	2866, 3039, 3212, 3385, 3556, 3727, 3897, 4067, 4236, 4405, 4573, 4740, 4907, 5073, 5239, 5404,
	5568, 5732, 5895, 6058, 6220, 6382, 6543, 6703, 6863, 7023, 7182, 7340, 7498, 7655, 7812, 7968,
	8124, 8279, 8434, 8588, 8742, 8895, 9048, 9200, 9352, 9503, 9654, 9804, 9954, 10104, 10253, 10401,
	10549, 10696, 10843, 10990, 11136, 11282, 11427, 11572, 11716, 11860, 12004, 12147, 12289, 12431, 12573, 12715,
	12855, 12996, 13136, 13276, 13415, 13554, 13692, 13830, 13968, 14105, 14242, 14378, 14514, 14650, 14785, 14920,
	15055, 15189, 15322, 15456, 15589, 15721, 15854, 15986, 16117, 16248, 16379, 16509, 16639, 16769, 16898, 17027,
	17156, 17284, 17412, 17540, 17667, 17794, 17921, 18047, 18173, 18298, 18424, 18548, 18673, 18797, 18921, 19045,
	19168, 19291, 19414, 19536, 19658, 19780, 19901, 20022, 20143, 20263, 20383, 20503, 20623, 20742, 20861, 20980,
	21098, 21216, 21334, 21451, 21568, 21685, 21802, 21918, 22034, 22150, 22265, 22380, 22495, 22610, 22724, 22838,
	22952, 23066, 23179, 23292, 23404, 23517, 23629, 23741, 23852, 23964, 24075, 24186, 24296, 24407, 24517, 24627,
	24736, 24845, 24955, 25063, 25172, 25280, 25388, 25496, 25604, 25711, 25818, 25925, 26031, 26138, 26244, 26350,
	26455, 26561, 26666, 26771, 26876, 26980, 27084, 27188, 27292, 27396, 27499, 27602, 27705, 27808, 27910, 28012,
	28114, 28216, 28318, 28419, 28520, 28621, 28722, 28822, 28922, 29022, 29122, 29222, 29321, 29421, 29520, 29618,
	29717, 29815, 29914, 30012, 30109, 30207, 30304, 30401, 30498, 30595, 30692, 30788, 30884, 30980, 31076, 31172,
	31267, 31362, 31457, 31552, 31647, 31741, 31836, 31930, 32024, 32117, 32211, 32304, 32397, 32490, 32583, 32676,
	32768
};

/* 24 analytic Q8 unit-norm signed projections (A16-6: +/- weights, 192/192 reachable bins):
 *   0..5  : 6 single-axis projections (+256)
 *   6..14 : 9 positive pairwise diagonals (+181, +181)
 *   15..20: 6 signed pairwise anti-diagonals (+181, -181) across all 6 features
 *   21..22: 2 signed 3-axis projections (+148, -148, +148)
 *   23    : 1 grand 6-axis diagonal (+104 x 6)
 */
static const __s16 MICRO_LODA_W[MICRO_LODA_PROJS][MICRO_FEATS] = {
	/* 6 axis projections */
	{ 256,    0,    0,    0,    0,    0},
	{   0,  256,    0,    0,    0,    0},
	{   0,    0,  256,    0,    0,    0},
	{   0,    0,    0,  256,    0,    0},
	{   0,    0,    0,    0,  256,    0},
	{   0,    0,    0,    0,    0,  256},
	/* 9 positive pairwise diagonals */
	{ 181,  181,    0,    0,    0,    0},
	{ 181,    0,  181,    0,    0,    0},
	{ 181,    0,    0,  181,    0,    0},
	{   0,  181,  181,    0,    0,    0},
	{   0,  181,    0,    0,  181,    0},
	{   0,    0,  181,  181,    0,    0},
	{   0,    0,    0,  181,  181,    0},
	{   0,    0,    0,  181,    0,  181},
	{   0,    0,    0,    0,  181,  181},
	/* 6 signed pairwise anti-diagonals (every feature participates with + and -) */
	{-181,    0,    0,    0,  181,    0},
	{ 181,    0,    0,    0,    0, -181},
	{   0, -181,    0,  181,    0,    0},
	{   0,  181,    0,    0,    0, -181},
	{   0,    0,  181,    0, -181,    0},
	{   0,    0,  181,    0,    0, -181},
	/* 2 signed 3-axis projections */
	{ 148,    0, -148,    0,  148,    0},
	{   0,  148,    0, -148,    0,  148},
	/* 1 grand 6-axis diagonal */
	{ 104,  104,  104,  104,  104,  104}
};

/* Per-projection [p_min, inv_step] calibrated to exact [0, MICRO_Z_CAP]^6 range (0/192 dead bins). */
struct micro_loda_bin_cfg {
	__s32 p_min;
	__u32 inv_step;
};

static const struct micro_loda_bin_cfg MICRO_LODA_BIN_CFG[MICRO_LODA_PROJS] = {
	{        0, 16383U}, {        0, 16383U}, {        0, 16383U},
	{        0, 16383U}, {        0, 16383U}, {        0, 16383U},
	{        0, 11586U}, {        0, 11586U}, {        0, 11586U},
	{        0, 11586U}, {        0, 11586U}, {        0, 11586U},
	{        0, 11586U}, {        0, 11586U}, {        0, 11586U},
	{ -1482752, 11586U}, { -1482752, 11586U}, { -1482752, 11586U},
	{ -1482752, 11586U}, { -1482752, 11586U}, { -1482752, 11586U},
	{ -1212416,  9446U}, { -1212416,  9446U},
	{        0,  6721U}
};

static __inline__ __attribute__((always_inline)) __u32 micro_fls64(__u64 x)
{
	__u32 n = 0U;
	if (x >> 32) { n += 32U; x >>= 32; }
	if (x >> 16) { n += 16U; x >>= 16; }
	if (x >> 8)  { n += 8U;  x >>= 8;  }
	if (x >> 4)  { n += 4U;  x >>= 4;  }
	if (x >> 2)  { n += 2U;  x >>= 2;  }
	if (x >> 1)  { n += 1U;  x >>= 1;  }
	return n + (__u32)x;
}

static __inline__ __attribute__((always_inline)) __u32 micro_popcount16(__u16 x)
{
	__u32 v = (__u32)x;
	v = v - ((v >> 1) & 0x5555U);
	v = (v & 0x3333U) + ((v >> 2) & 0x3333U);
	v = (v + (v >> 4)) & 0x0F0FU;
	return (v + (v >> 8)) & 0x1FU;
}

/* Portable signed floor-shift matching Python's (x >> shift) toward -infinity. */
static __inline__ __attribute__((always_inline)) __s32 micro_sar_floor(__s32 x, __u32 shift)
{
	if (x >= 0) return (__s32)((__u32)x >> shift);
	__u32 ux = (__u32)(-(__s64)x);
	return -(__s32)((ux + ((1U << shift) - 1U)) >> shift);
}

/* Symmetric round-toward-zero shift for EMA updates (prevents A16-11 downward ratchet). */
static __inline__ __attribute__((always_inline)) __s32 micro_sar_sym(__s32 x, __u32 shift)
{
	if (x >= 0) return (__s32)((__u32)x >> shift);
	__u32 ux = (__u32)(-(__s64)x);
	return -(__s32)(ux >> shift);
}

/* Overflow-safe floor(a * 16384 / b) clamped to [0, MICRO_Q14_ONE]. */
MICRO_GLOBAL_FN __u32 micro_q_div(__u64 a, __u64 b)
{
	if (!b || !a) return 0U;
	if (a >= b) return MICRO_Q14_ONE;
	if (a <= (~0ULL >> 14)) return (__u32)((a << 14) / b);
	__u64 rem = a, q = 0ULL;
MICRO_NO_UNROLL
	for (int i = 0; i < 14; i++) {
		__u64 carry = rem >> 63;
		rem <<= 1;
		q <<= 1;
		if (carry || rem >= b) {
			rem -= b;
			q |= 1ULL;
		}
	}
	return (__u32)q;
}

/* Pure-integer log2_q10(x + 1) clamped to [0, 65536]. */
MICRO_GLOBAL_FN __u32 micro_log2_q10(__u64 x)
{
	if (x == 0ULL) return 0U;
	if (x == ~0ULL) return 65536U;
	__u64 v = x + 1ULL;
	__u32 msb = micro_fls64(v) - 1U;
	__u32 y_q15;
	if (msb <= 8U) {
		__u32 idx = (__u32)((v << (8U - msb)) & 0xFFU);
		y_q15 = MICRO_LOG2_Q15_TAB[idx];
	} else {
		__u32 s = msb - 8U;
		__u32 idx = (__u32)((v >> s) & 0xFFU);
		__u32 frac = s >= 8U ? (__u32)((v >> (s - 8U)) & 0xFFU)
		                     : (__u32)((v & ((1ULL << s) - 1ULL)) << (8U - s));
		__u32 y0 = MICRO_LOG2_Q15_TAB[idx];
		__u32 y1 = MICRO_LOG2_Q15_TAB[idx + 1U];
		y_q15 = y0 + (((y1 - y0) * frac) >> 8U);
	}
	/* Nearest-integer rounding reduces downward Q10 truncation bias (A16-13). */
	__u32 res = (msb << 10U) + ((y_q15 + 16U) >> 5U);
	return res > 65536U ? 65536U : res;
}

/* Extract 6 scale-invariant behavioral features in Q14 [0, 16384].
 * None of f0..f5 depend on raw absolute PPS.
 */
MICRO_FN void micro_extract_feat6(const struct micro_src_obs *obs, __u32 raw6[MICRO_FEATS])
{
	__u64 pkts = obs->pkts ? (__u64)obs->pkts : 1ULL;
	__u64 lmax = obs->len_max ? (__u64)obs->len_max : 1ULL;
	__u64 lspan = (obs->len_max > obs->len_min) ? (__u64)(obs->len_max - obs->len_min) : 0ULL;

	/* f0: Size uniformity (blend of span uniformity + step-to-step dispersion). */
	__u32 range_unif = MICRO_Q14_ONE - micro_q_div(lspan, lmax);
	__u32 step_unif = MICRO_Q14_ONE;
	if (obs->pkts > 1U) {
		__u64 denom_step = (__u64)(obs->pkts - 1U) * lmax;
		step_unif = MICRO_Q14_ONE - micro_q_div(obs->len_sum_diff, denom_step);
	}
	raw6[0] = (range_unif + step_unif) >> 1U;

	/* f1: Scale-invariant pairwise IAT regularity (6 * |dt_i - dt_{i-1}| <= dt_i + dt_{i-1},
	 * consecutive IAT ratio in [5/7, 7/5]). Exact 1/6 for Poisson at any rate; immune to
	 * inter-burst silent gaps that otherwise dominate L1 nanosecond sums on pulsing bots. */
	raw6[1] = (obs->pkts > 2U)
	          ? micro_q_div((__u64)obs->iat_reg_pairs, (__u64)(obs->pkts - 2U))
	          : MICRO_Q14_ONE;

	/* f3: Temporal sparsity / duty-cycle (1 - popcount16(sub_mask_16b) / 16). */
	__u32 active_subs = micro_popcount16(obs->sub_mask_16b);
	if (active_subs > 16U) active_subs = 16U;
	raw6[3] = (16U - active_subs) << 10U;

	/* f2: Sub-window burst concentration (sub_max_pkts / pkts; A03-3 pigeonhole floor). */
	__u64 smax = (__u64)obs->sub_max_pkts;
	if (active_subs > 0U) {
		__u64 min_smax = (pkts + (__u64)active_subs - 1ULL) / (__u64)active_subs;
		if (smax < min_smax) smax = min_smax;
	}
	if (smax > pkts) smax = pkts;
	raw6[2] = micro_q_div(smax, pkts);

	/* f4: Opener-reply & directional asymmetry (RFC 9293 2:1 delayed-ACK tolerant). */
	__u32 op_unrecip = 0U;
	if (obs->opener_pkts > obs->reply_pkts)
		op_unrecip = micro_q_div((__u64)(obs->opener_pkts - obs->reply_pkts), (__u64)obs->opener_pkts);
	__u64 eff_reply = (__u64)obs->reply_pkts * 2ULL;
	__u32 tx_unrecip = 0U;
	if (pkts > eff_reply)
		tx_unrecip = micro_q_div(pkts - eff_reply, pkts);
	raw6[4] = op_unrecip > tx_unrecip ? op_unrecip : tx_unrecip;

	/* f5: Small-BPP + destination port-churn composite (0 raw PPS dependence). */
	__u64 bpp = obs->bytes / pkts;
	__u32 small_bpp = (bpp < 1500ULL) ? micro_q_div(1500ULL - bpp, 1500ULL) : 0U;
	__u32 churn = (obs->pkts > 1U) ? micro_q_div((__u64)obs->dport_changes, (__u64)(obs->pkts - 1U)) : 0U;
	raw6[5] = (churn + small_bpp) >> 1U;
}

MICRO_FN __u32 micro_norm_transform(const struct micro_pop_norm *n, const __u32 raw6[MICRO_FEATS],
                              __u32 z6[MICRO_FEATS])
{
	__u32 max_z = 0U;
	if (!n->initialized) {
MICRO_NO_UNROLL
		for (__u32 i = 0U; i < MICRO_FEATS; i++)
			z6[i] = 0U;
		return 0U;
	}
MICRO_NO_UNROLL
	for (__u32 i = 0U; i < MICRO_FEATS; i++) {
		__u64 diff = ((__s64)raw6[i] > (__s64)n->mu[i])
		             ? (__u64)((__s64)raw6[i] - (__s64)n->mu[i])
		             : 0ULL;
		__u32 scale = n->mad[i] > MICRO_MIN_MAD ? n->mad[i] : MICRO_MIN_MAD;
		__u64 z = (diff * 2048ULL) / (__u64)scale;
		__u32 zc = z > MICRO_Z_CAP ? MICRO_Z_CAP : (__u32)z;
		z6[i] = zc;
		if (zc > max_z) max_z = zc;
	}
	return max_z;
}

MICRO_FN void micro_norm_update(struct micro_pop_norm *n, const __u32 raw6[MICRO_FEATS])
{
	if (!n->initialized) {
MICRO_NO_UNROLL
		for (__u32 i = 0U; i < MICRO_FEATS; i++) {
			n->mu[i] = (__s32)raw6[i];
			n->mad[i] = MICRO_MIN_MAD;
			n->anchor_mu[i] = (__s32)raw6[i];
			n->anchor_mad[i] = MICRO_MIN_MAD;
		}
		n->initialized = 1U;
		n->anchor_locked = 0U;
		n->ready_obs = 1U;
		return;
	}
	if (n->ready_obs < 0xFFFFFFFFU) n->ready_obs += 1U;
	else n->ready_obs = MICRO_READY_OBS_WRAP;
	__u32 shift = n->ready_obs <= 16U ? 3U : (n->ready_obs <= MICRO_WARMUP_MIN ? 4U : 6U);
	__s32 max_step = n->ready_obs <= MICRO_WARMUP_MIN ? 512 : 16;

MICRO_NO_UNROLL
	for (__u32 i = 0U; i < MICRO_FEATS; i++) {
		__s32 delta = (__s32)raw6[i] - n->mu[i];
		__s32 step = micro_sar_sym(delta, shift);
		if (step < -max_step) step = -max_step;
		if (step > max_step) step = max_step;
		__s32 new_mu = n->mu[i] + step;
		if (n->anchor_locked) {
			__s32 lo = n->anchor_mu[i] - MICRO_MAX_DRIFT_MU;
			__s32 hi = n->anchor_mu[i] + MICRO_MAX_DRIFT_MU;
			if (new_mu < lo) new_mu = lo;
			if (new_mu > hi) new_mu = hi;
		}
		if (new_mu < 0) new_mu = 0;
		if (new_mu > (__s32)MICRO_Q14_ONE) new_mu = (__s32)MICRO_Q14_ONE;
		n->mu[i] = new_mu;

		__u32 abs_err = delta >= 0 ? (__u32)delta : (__u32)(-(__s64)delta);
		__s32 mnew = (__s32)n->mad[i] + micro_sar_sym((__s32)abs_err - (__s32)n->mad[i], shift);
		__u32 mad_hi = MICRO_MAX_MAD;
		if (n->anchor_locked) {
			__u32 a2 = n->anchor_mad[i] * 2U;
			if (a2 < mad_hi) mad_hi = a2;
		}
		if (mnew < (__s32)MICRO_MIN_MAD) mnew = (__s32)MICRO_MIN_MAD;
		if (mnew > (__s32)mad_hi) mnew = (__s32)mad_hi;
		n->mad[i] = (__u32)mnew;
	}

	if (!n->anchor_locked && n->ready_obs >= MICRO_WARMUP_MIN) {
MICRO_NO_UNROLL
		for (__u32 i = 0U; i < MICRO_FEATS; i++) {
			n->anchor_mu[i] = n->mu[i];
			n->anchor_mad[i] = n->mad[i];
		}
		n->anchor_locked = 1U;
	} else if (n->anchor_locked && (n->ready_obs & 63U) == 0U) {
		/* A03-6: Slow bounded anchor recalibration every 64 verified-benign updates so
		 * warmup skew/poisoning decays over time without enabling fast boiling-frog drift. */
MICRO_NO_UNROLL
		for (__u32 i = 0U; i < MICRO_FEATS; i++) {
			__s32 ad = micro_sar_sym(n->mu[i] - n->anchor_mu[i], 4U);
			if (ad < -16) ad = -16;
			if (ad > 16) ad = 16;
			n->anchor_mu[i] += ad;
			__s32 md = micro_sar_sym((__s32)n->mad[i] - (__s32)n->anchor_mad[i], 4U);
			if (md < -16) md = -16;
			if (md > 16) md = 16;
			__s32 am = (__s32)n->anchor_mad[i] + md;
			if (am < (__s32)MICRO_MIN_MAD) am = (__s32)MICRO_MIN_MAD;
			if (am > (__s32)MICRO_MAX_MAD) am = (__s32)MICRO_MAX_MAD;
			n->anchor_mad[i] = (__u32)am;
		}
	}
}

static __inline__ __attribute__((always_inline)) __u32 micro_loda_bin(__u32 j, const __u32 z6[MICRO_FEATS])
{
	if (j >= MICRO_LODA_PROJS) j = 0U;
	const __s16 *w = MICRO_LODA_W[j];
	const struct micro_loda_bin_cfg *cfg = &MICRO_LODA_BIN_CFG[j];
	__s64 p = (__s64)w[0] * (__s64)z6[0] +
	          (__s64)w[1] * (__s64)z6[1] +
	          (__s64)w[2] * (__s64)z6[2] +
	          (__s64)w[3] * (__s64)z6[3] +
	          (__s64)w[4] * (__s64)z6[4] +
	          (__s64)w[5] * (__s64)z6[5];
	if (p <= (__s64)cfg->p_min) return 0U;
	__u64 rel = (__u64)(p - (__s64)cfg->p_min);
	__u64 b = (rel * (__u64)cfg->inv_step) >> 32U;
	return b >= MICRO_LODA_BINS ? (MICRO_LODA_BINS - 1U) : (__u32)b;
}

struct micro_z6 {
	__u32 v[MICRO_FEATS];
};

MICRO_GLOBAL_FN __u32 micro_loda_score(const struct micro_loda_pop *l, const struct micro_z6 *z)
{
	if (!l || !z) return 0U;
	if (l->total_ref < MICRO_WARMUP_MIN) return 0U;
	__s64 score_sum = 0;
MICRO_NO_UNROLL
	for (__u32 j = 0U; j < MICRO_LODA_PROJS; j++) {
		__u32 bin = micro_loda_bin(j, z->v) & (MICRO_LODA_BINS - 1U);
		__u32 total = l->total_ref, cnt = l->ref_hist[j][bin];
		if (l->has_base) {
			cnt += l->base_hist[j][bin];
MICRO_NO_UNROLL
			for (__u32 b = 0U; b < MICRO_LODA_BINS; b++)
				total += l->base_hist[j][b];
		}
		__u32 log_denom = micro_log2_q10((__u64)total + MICRO_LODA_BINS - 1ULL);
		__u32 log_num = micro_log2_q10(cnt);
		__u32 log_floor = micro_log2_q10((total * 35U) / 100U);
		/* Normalize each projection with its own histogram mass before averaging. */
		__u32 nll = log_denom > log_num ? log_denom - log_num : 0U;
		__u32 floor = log_denom > log_floor ? log_denom - log_floor : 0U;
		__u32 span = log_denom > floor ? log_denom - floor : 1U;
		/* ML-AUD-02: Signed excess NLL allows well-supported benign projections to offset
		 * single-feature benign shifts (e.g. constant-MTU cron UDP), while the explicit
		 * z[4] >= 6144 asymmetry floor below continues to catch pure one-way mimicry. */
		if (nll >= floor)
			score_sum += (__s64)(((__u64)(nll - floor) * 1000ULL) / span);
		else
			score_sum -= (__s64)(((__u64)(floor - nll) * 1000ULL) / span);
	}
	__u32 avg_score = score_sum > 0 ? (__u32)((__u64)score_sum / MICRO_LODA_PROJS) : 0U;
	/* C2-P0-6(a): Direct asymmetry floor for pure >=3-sigma one-way mimicry (f4 >= 6144). */
	if (z->v[4] >= 6144U) {
		__u32 asym_floor = 480U + (__u32)(((__u64)(z->v[4] - 6144U) * 320ULL) / 2048ULL);
		if (asym_floor > 800U) asym_floor = 800U;
		if (asym_floor > avg_score) avg_score = asym_floor;
	}
	return avg_score;
}

MICRO_GLOBAL_FN int micro_loda_update(struct micro_loda_pop *l, const struct micro_z6 *z)
{
	if (!l || !z) return 0;
	__u16 inc_ref = (l->total_ref < MICRO_LODA_WIN_SIZE) ? 1U : 0U;
MICRO_NO_UNROLL
	for (__u32 j = 0U; j < MICRO_LODA_PROJS; j++) {
		__u32 bin = micro_loda_bin(j, z->v) & (MICRO_LODA_BINS - 1U);
		l->cur_hist[j][bin]++;
		l->ref_hist[j][bin] += inc_ref;
	}
	l->seen_cur++;
	l->total_ref += inc_ref;

	/* Snapshot frozen cold-start base histogram once first full warmup completes. */
	if (!l->has_base && l->total_ref >= MICRO_LODA_WIN_SIZE) {
MICRO_NO_UNROLL
		for (__u32 j = 0U; j < MICRO_LODA_PROJS; j++) {
MICRO_NO_UNROLL
			for (__u32 b = 0U; b < MICRO_LODA_BINS; b++) {
				l->base_hist[j][b] = l->ref_hist[j][b];
				L_COMPILER_BARRIER();
			}
		}
		l->total_base = l->total_ref;
		l->has_base = 1U;
	}

	if (l->seen_cur >= MICRO_LODA_WIN_SIZE) {
		if (l->has_base) {
			__u32 new_base_tot = 0U;
MICRO_NO_UNROLL
			for (__u32 j = 0U; j < MICRO_LODA_PROJS; j++) {
MICRO_NO_UNROLL
				for (__u32 b = 0U; b < MICRO_LODA_BINS; b++) {
					__u16 cv = l->cur_hist[j][b];
					__u32 cv32 = (__u32)cv;
					/* Prevent clang-18 from folding branchless (cv32 != 0) back into a BPF jump */
					__u32 neg = 0U - cv32;
#ifdef __BPF__
					asm volatile("" : "+r"(neg));
#endif
					__u32 round4 = ((cv32 | neg) >> 31U) << 2U;
					/* A03-6: 7/8 decay blends verified-benign cur_hist into base_hist
					 * so warmup poisoning cannot lock base_hist permanently. */
					__u16 nb = (__u16)(((__u32)l->base_hist[j][b] * 7U + cv32 + round4) >> 3U);
					l->base_hist[j][b] = nb;
					new_base_tot += (__u32)nb;
					l->ref_hist[j][b] = cv;
					l->cur_hist[j][b] = 0U;
					L_COMPILER_BARRIER();
				}
			}
			l->total_base = (__u16)(new_base_tot / MICRO_LODA_PROJS);
		} else {
MICRO_NO_UNROLL
			for (__u32 j = 0U; j < MICRO_LODA_PROJS; j++) {
MICRO_NO_UNROLL
				for (__u32 b = 0U; b < MICRO_LODA_BINS; b++) {
					l->ref_hist[j][b] = l->cur_hist[j][b];
					l->cur_hist[j][b] = 0U;
					L_COMPILER_BARRIER();
				}
			}
		}
		l->total_ref = l->seen_cur;
		l->seen_cur = 0U;
	}
	return 0;
}

/* Bounded zeroing helpers (clang BPF rejects large __builtin_memset calls). */
MICRO_FN void micro_reset_pop(struct micro_pop_state *pop)
{
	if (!pop) return;
	pop->norm.ready_obs = 0U;
	pop->norm.initialized = 0U;
	pop->norm.anchor_locked = 0U;
	pop->norm.pad0[0] = 0U;
	pop->norm.pad0[1] = 0U;
MICRO_NO_UNROLL
	for (__u32 i = 0U; i < MICRO_FEATS; i++) {
		pop->norm.mu[i] = 0;
		pop->norm.mad[i] = 0U;
		pop->norm.anchor_mu[i] = 0;
		pop->norm.anchor_mad[i] = 0U;
		L_COMPILER_BARRIER();
	}
MICRO_NO_UNROLL
	for (__u32 j = 0U; j < MICRO_LODA_PROJS; j++) {
MICRO_NO_UNROLL
		for (__u32 b = 0U; b < MICRO_LODA_BINS; b++) {
			pop->loda.base_hist[j][b] = 0U;
			pop->loda.ref_hist[j][b] = 0U;
			pop->loda.cur_hist[j][b] = 0U;
			L_COMPILER_BARRIER();
		}
	}
	pop->loda.total_base = 0U;
	pop->loda.total_ref = 0U;
	pop->loda.seen_cur = 0U;
	pop->loda.has_base = 0U;
	pop->loda.pad0 = 0U;
}

MICRO_FN void micro_reset_src(struct micro_src_state *src)
{
	if (!src) return;
	src->cusum = 0U;
	src->wins_seen = 0U;
	src->last_score = 0U;
	src->last_max_z = 0U;
	src->action = MICRO_ACT_PASS;
	src->calm = 0U;
	src->abstained = 0U;
	src->updated_pop = 0U;
}

/* Single-source step: evaluate obs against population model and advance per-source state.
 * diag_out may be NULL (e.g. fast batch path).
 */
MICRO_GLOBAL_FN __u8 micro_persrc_step(struct micro_pop_state *pop, struct micro_src_state *src,
                                 const struct micro_src_obs *obs, __u8 allow_pop_update,
                                 struct micro_step_diag *diag_out)
{
	if (!pop || !src || !obs) return MICRO_ACT_PASS;

	if (!obs->valid) {
		src->abstained = 1U;
		src->updated_pop = 0U;
		if (diag_out) {
MICRO_NO_UNROLL
			for (__u32 _zi = 0U; _zi < sizeof(*diag_out); _zi += 8U) {
				__u64 _zz = 0ULL;
				__builtin_memcpy((__u8 *)diag_out + _zi, &_zz, 8U);
				L_COMPILER_BARRIER();
			}
			diag_out->abstained = 1U;
			diag_out->action = src->action;
			diag_out->cusum = src->cusum;
		}
		return src->action;
	}

	if (obs->pkts < MICRO_MIN_PKTS) {
		/* Valid low-activity window: abstain from scoring/baseline, gently decay & recover. */
		src->abstained = 1U;
		src->updated_pop = 0U;
		src->cusum = src->cusum > MICRO_CUSUM_DECAY_IDLE ? (src->cusum - MICRO_CUSUM_DECAY_IDLE) : 0U;
		if (src->action > MICRO_ACT_PASS) {
			src->calm++;
			if (src->calm >= MICRO_CALM_WINS) {
				src->action--;
				src->calm = 0U;
			}
		} else {
			src->calm = 0U;
		}
		if (diag_out) {
MICRO_NO_UNROLL
			for (__u32 _zi = 0U; _zi < sizeof(*diag_out); _zi += 8U) {
				__u64 _zz = 0ULL;
				__builtin_memcpy((__u8 *)diag_out + _zi, &_zz, 8U);
				L_COMPILER_BARRIER();
			}
			diag_out->abstained = 1U;
			diag_out->action = src->action;
			diag_out->cusum = src->cusum;
		}
		return src->action;
	}

	src->abstained = 0U;
	src->wins_seen += 1U;

	__u32 raw6[MICRO_FEATS] = {0};
	struct micro_z6 z6 = {{0}};
	micro_extract_feat6(obs, raw6);
	__u32 max_z = micro_norm_transform(&pop->norm, raw6, z6.v);
	__u32 score = micro_loda_score(&pop->loda, &z6);

	/* Per-source Page's CUSUM update (leaky-bucket calm decay handles pulsed duty-cycles). */
	__s32 delta = (__s32)score - (__s32)MICRO_CUSUM_DRIFT;
	if (delta < -(__s32)MICRO_CUSUM_DECAY_IDLE)
		delta = -(__s32)MICRO_CUSUM_DECAY_IDLE;
	__s32 cs = (__s32)src->cusum + delta;
	src->cusum = cs < 0 ? 0U : (cs > (__s32)MICRO_CUSUM_MAX ? MICRO_CUSUM_MAX : (__u32)cs);

	/* Tiered surgical candidate action: PASS -> PROBATION -> BLOCK. */
	__u8 cand = MICRO_ACT_PASS;
	if ((src->cusum >= MICRO_CUSUM_BLOCK && score >= MICRO_SCORE_BLOCK_GATE) ||
	    src->cusum >= MICRO_CUSUM_BLOCK_HOLD) {
		cand = MICRO_ACT_BLOCK;
	} else if (score >= MICRO_SCORE_PROB || src->cusum >= MICRO_CUSUM_PROB) {
		cand = MICRO_ACT_PROBATION;
	}

	/* Asymmetric hysteresis: escalate <=1 step/win; recover after MICRO_CALM_WINS calm wins. */
	if (cand > src->action) {
		src->action = (__u8)((src->action + 1U < cand) ? (src->action + 1U) : cand);
		src->calm = 0U;
	} else if (cand < src->action) {
		src->calm++;
		if (src->calm >= MICRO_CALM_WINS) {
			src->action--;
			src->calm = 0U;
		}
	} else {
		src->calm = 0U;
	}

	/* Poison-safe gated population update (enforce raw6[4] symmetry even in warmup). */
	__u8 updated = 0U;
	if (allow_pop_update && src->action == MICRO_ACT_PASS && src->cusum == 0U &&
	    raw6[4] < MICRO_POP_UPD_MAX_ASYM) {
		__u8 in_warmup = (pop->norm.ready_obs < MICRO_WARMUP_MIN) ? 1U : 0U;
#ifndef MICRO_WARMUP_MAX_RAW0
#define MICRO_WARMUP_MAX_RAW0 15565U
#endif
#ifndef MICRO_WARMUP_MAX_RAW1
#define MICRO_WARMUP_MAX_RAW1 14745U
#endif
		/* A03-6: Gate extreme synthetic bursts/port-churn out of warmup as well. */
		__u8 warmup_clean = !(raw6[0] >= MICRO_WARMUP_MAX_RAW0 && raw6[1] >= MICRO_WARMUP_MAX_RAW1) &&
		                    !(raw6[2] >= 14745U && raw6[3] >= 12288U) &&
		                    (raw6[5] < 14745U);
		if ((in_warmup && warmup_clean) ||
		    (!in_warmup && score < MICRO_POP_UPD_MAX_SCORE)) {
			micro_norm_update(&pop->norm, raw6);
			micro_norm_transform(&pop->norm, raw6, z6.v);
			micro_loda_update(&pop->loda, &z6);
			updated = 1U;
		}
	}

	src->last_score = (__u16)score;
	src->last_max_z = (__u16)max_z;
	src->updated_pop = updated;

	if (diag_out) {
MICRO_NO_UNROLL
		for (__u32 i = 0U; i < MICRO_FEATS; i++) {
			diag_out->raw6[i] = raw6[i];
			diag_out->z6[i] = z6.v[i];
		}
		diag_out->loda_score = score;
		diag_out->max_z = max_z;
		diag_out->cusum = src->cusum;
		diag_out->action = src->action;
		diag_out->abstained = 0U;
		diag_out->updated_pop = updated;
		diag_out->pad0 = 0U;
	}
	return src->action;
}

#endif /* LAPIS_MICRO_DETECTOR_H */

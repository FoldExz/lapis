/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS v4 pure-integer detection engine (LAPIS-R+ and v4A-HST).
 * Shared between the eBPF dataplane and host C parity/test harnesses.
 *
 * Hard invariants:
 *   - 0 floating-point types or instructions (integer / Q14 / Q10 fixed-point only)
 *   - Bounded loops with explicit unroll control (V4_NO_UNROLL)
 *   - Pre-action inputs only (never reads F_DROP, drops, l4hit, ok_, off_ver, off_unver)
 */
#ifndef LAPIS_V4_H
#define LAPIS_V4_H

#include "lapis/primitives.h"
#include "macro_models.h"

#ifdef __clang__
#define V4_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define V4_NO_UNROLL
#endif

#ifdef __BPF__
#define V4_GLOBAL_FN __noinline
#define V4_FN static __noinline
#else
#define V4_GLOBAL_FN static __inline__
#define V4_FN static __inline__
#endif

#define V4_Q14_ONE        16384U
#define V4_Q10_ONE        1024U
#define V4_L_NS           1000000000ULL
#define V4_HST_TREES      8U
#define V4_HST_DEPTH      4U
#define V4_HST_NODES      15U
#define V4_HST_LEAVES     16U
#define V4_HST_WIN_SIZE   32U
#define V4_MIN_PKTS       4ULL

enum v4_engine {
	V4_ENG_R_PLUS = 0,
	V4_ENG_DT     = 1,
	V4_ENG_RF     = 2,
	V4_ENG_MLP    = 3,
	V4_ENG_HST    = 4,
	V4_ENG_LODA   = 5,
	V4_ENG_N      = 6
};

#define V4_EVAL_MASK_ALL ((1U << V4_ENG_N) - 1U)

struct v4_ctrl_cfg {
	__u8  enforce_enable; /* 0 = shadow-only, 1 = active_engine drives mode_map */
	__u8  active_engine;  /* enum v4_engine (0..5) */
	__u8  eval_mask;      /* bitmask of engines to run (0 -> V4_EVAL_MASK_ALL) */
	__u8  pad0;
	__u32 rebaseline_seq; /* increment to safely reset norm + ml + cusum */
};

/* Pre-action window observation passed to v4_mode_step(). */
struct v4_obs {
	__u64 dt_ns;
	__u64 off_pkts;
	__u64 off_bytes;
	__u64 off_struct_ok;
	__u64 off_ver_pre;
	__u64 off_opener;
	__u64 off_unver_req;
	__u64 off_port_anom;
	__u64 unv_top8;
	__u64 hs_ack_matched;
	__u64 rev_synack_tx;
	__u64 udp_srv_new;
	__u64 rev_udp_promoted;
	__u64 dns_bad_or_incomp;
	__u64 icmp_bad_err_or_unp;
	__u64 arp_unsol_reply;
	__u64 l3_rate;
	__u64 floor_pps;
	__u32 szh[8];
	__u32 sub_unv[16];
	__u32 cls;          /* 0..4 (C_ARP..C_DNS) */
	__u32 x_missing;    /* 0 when window observation is complete; >0 abstains */
	__u8  valid;        /* 0/1 */
	__u8  blind_egress; /* 0/1 */
	__u8  pad[6];
};

struct v4_norm_state {
	__u32 ready_wins;
	__s32 mu[5];        /* rate_log, open, conc, (unused=0), burst */
	__u32 mad[5];
	__u16 sz_hist[8];
	__u8  initialized;
	__u8  pad[3];
};

struct v4_hst_split {
	__u8  dim;          /* 0..3 -> Z_OPEN, Z_CONC, Z_SZ_TVD, Z_BURST */
	__u8  pad;
	__u16 thr;          /* 1536..12288 */
};

struct v4_hst_state {
	__u16 ref_mass[V4_HST_TREES][V4_HST_LEAVES];
	__u16 cur_mass[V4_HST_TREES][V4_HST_LEAVES];
	__u16 seen_cur;
	__u16 total_ref;
};

struct v4_loda_state {
	__u16 ref_hist[V4_LODA_PROJS][V4_LODA_BINS];
	__u16 cur_hist[V4_LODA_PROJS][V4_LODA_BINS];
	__u16 seen_cur;
	__u16 total_ref;
};

struct v4_step_diag {
	__u64 r_pps;
	__u32 raw10[10];    /* raw10[5] can reach 65536 -> __u32 */
	__u32 z10[10];      /* 0..16384 */
	__u32 pool_tot;
	__u32 r_score;
	__u32 a_score;
	__u32 fused;
	__u32 cusum;
	__u8  mode;
	__u8  abstained;
	__u8  ver_overload;
	__u8  allow_attack;
	__u8  updated;
	__u8  override_triggered; /* 1 when Universal Hard Capacity Override fired */
	__u8  pad[6];
};

struct v4_cls_state {
	struct v4_norm_state norm;
	union {
		struct v4_hst_state  hst;
		struct v4_loda_state loda;
	};
	__u32 cusum;        /* 0..2000 */
	__u8  mode;         /* M_NORMAL=0, M_SUSPECT=1, M_ATTACK=2 */
	__u8  calm;         /* 0..3 */
	__u8  shadow_mode;
	__u8  abstained;
	__u32 eval_count;   /* incremented on every v4_mode_step call (verifies W2-08) */
	struct v4_step_diag diag;
};

struct v4_test_io {
	struct v4_obs obs;
	struct v4_cls_state state;
	__u8 engine;        /* enum v4_engine (0..5) */
	__u8 mode_out;
	__u8 reset_state;
	__u8 pad[5];
};

/* Map value structures for live dataplane integration (unpinned per-object maps). */
struct v4_obs_counts {
	__u64 start_ns;
	__u64 off_struct_ok;
	__u64 off_ver_pre;
	__u64 off_opener;
	__u64 off_unver_req;
	__u64 off_port_anom;
	__u64 hs_ack_matched;
	__u64 udp_srv_new;
	__u64 dns_bad_or_incomp;
	__u64 icmp_bad_err_or_unp;
	__u64 arp_unsol_reply;
	__u64 ipv4_frags;
	__u32 sub_unv[16];
	__u32 epoch;
	__u32 pad;
};

struct v4_rev_counts {
	__u64 start_ns;
	__u64 rev_synack_tx;
	__u64 rev_udp_promoted;
	__u32 epoch;
	__u32 pad;
};

#define V4_SS_SETS    16U
#define V4_SS_WAYS    4U
#define V4_SS_ENTRIES (V4_SS_SETS * V4_SS_WAYS) /* 64 slots per (bank, class) */
#define V4_CAND_N     512U

struct v4_ss_ent {
	__u64 key;
	__u32 cnt;
	__u32 err;
};

struct v4_ss_bank {
	__u64 start_ns;
	__u32 epoch;
	__u32 pad;
	struct v4_ss_ent e[V4_SS_ENTRIES];
};

struct v4_scratch_buf {
	struct v4_obs obs;
	struct v4_ss_ent cand[V4_CAND_N];
	__u64 start_loss;
	__u64 retired_loss;
	__u64 rev_synack_tx;
	__u64 rev_udp_promoted;
	__u64 window_ns;
	__u32 l3_rate[C_N];
	__u32 floor_pps[C_N];
	__u32 ncpu;
	__u32 tracked_epoch;
	__u32 last_rebaseline_seq;
	__u8  started;
	__u8  window_complete;
	__u8  blind_egress;
	__u8  pad0;
};

_Static_assert(sizeof(struct v4_ctrl_cfg) == 8, "v4_ctrl_cfg layout");
_Static_assert(sizeof(struct v4_obs) == 256 && sizeof(struct v4_obs) % 8 == 0, "v4_obs layout");
_Static_assert(sizeof(struct v4_norm_state) == 64, "v4_norm_state layout");
_Static_assert(sizeof(struct v4_hst_split) == 4, "v4_hst_split layout");
_Static_assert(sizeof(struct v4_hst_state) == 516, "v4_hst_state layout");
_Static_assert(sizeof(struct v4_loda_state) == 516, "v4_loda_state layout");
_Static_assert(sizeof(struct v4_step_diag) == 120 && sizeof(struct v4_step_diag) % 8 == 0, "v4_step_diag layout");
_Static_assert(sizeof(struct v4_cls_state) == 712 && sizeof(struct v4_cls_state) % 8 == 0, "v4_cls_state layout");
_Static_assert(sizeof(struct v4_test_io) == 976 && sizeof(struct v4_test_io) % 8 == 0, "v4_test_io layout");
_Static_assert(sizeof(struct v4_obs_counts) == 168 && sizeof(struct v4_obs_counts) % 8 == 0, "v4_obs_counts layout");
_Static_assert(sizeof(struct v4_rev_counts) == 32 && sizeof(struct v4_rev_counts) % 8 == 0, "v4_rev_counts layout");
_Static_assert(sizeof(struct v4_ss_ent) == 16 && sizeof(struct v4_ss_ent) % 8 == 0, "v4_ss_ent layout");
_Static_assert(sizeof(struct v4_ss_bank) == 1040 && sizeof(struct v4_ss_bank) % 8 == 0, "v4_ss_bank layout");
_Static_assert(sizeof(struct v4_scratch_buf) == 8544 && sizeof(struct v4_scratch_buf) % 8 == 0, "v4_scratch_buf layout");

/* round(log2(1.0 + i / 256.0) * 32768.0) for i = 0..256 */
static const __u16 V4_LOG2_Q15_TAB[257] = {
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

/* Box-consistent Half-Space Tree splits (A16-7: 128/128 reachable leaves, 0 dead leaves). */
static const struct v4_hst_split V4_HST_DEFAULT_SPLITS[V4_HST_TREES][V4_HST_NODES] = {
	{{0,0,3685}, {2,0,7288}, {1,0,5562}, {0,0,1093}, {3,0,3796}, {0,0,6991}, {1,0,9631}, {0,0,792}, {1,0,12204}, {3,0,1661}, {3,0,11140}, {2,0,3382}, {1,0,3971}, {3,0,8850}, {2,0,5823}},
	{{1,0,8790}, {0,0,4795}, {3,0,4860}, {2,0,8911}, {2,0,3987}, {3,0,3168}, {0,0,9477}, {0,0,3220}, {2,0,13367}, {1,0,2327}, {0,0,12529}, {1,0,12678}, {0,0,7090}, {0,0,5008}, {2,0,10704}},
	{{2,0,5940}, {2,0,2643}, {1,0,7650}, {0,0,6079}, {1,0,5953}, {3,0,9492}, {2,0,13270}, {1,0,8589}, {3,0,10016}, {0,0,8444}, {3,0,7662}, {0,0,6732}, {2,0,9769}, {3,0,9758}, {3,0,5616}},
	{{2,0,5563}, {1,0,12473}, {2,0,13846}, {3,0,12836}, {3,0,9206}, {1,0,5542}, {3,0,4765}, {0,0,5072}, {1,0,7634}, {1,0,14984}, {0,0,9580}, {3,0,13039}, {3,0,11945}, {2,0,15486}, {0,0,5152}},
	{{2,0,8849}, {0,0,8084}, {3,0,5867}, {0,0,3329}, {2,0,5869}, {1,0,11593}, {0,0,8165}, {1,0,5780}, {2,0,3092}, {0,0,14650}, {2,0,7465}, {0,0,5108}, {2,0,12875}, {1,0,4225}, {1,0,12571}},
	{{0,0,4679}, {3,0,4409}, {1,0,5379}, {0,0,3132}, {1,0,7618}, {3,0,6746}, {1,0,13420}, {2,0,9813}, {1,0,10453}, {3,0,7795}, {1,0,11211}, {0,0,9789}, {0,0,11839}, {1,0,11807}, {1,0,14026}},
	{{0,0,4240}, {1,0,4380}, {0,0,13710}, {2,0,4436}, {1,0,9061}, {3,0,6786}, {1,0,12631}, {3,0,7257}, {3,0,9945}, {1,0,5702}, {0,0,2613}, {2,0,10215}, {3,0,12530}, {0,0,15623}, {0,0,14368}},
	{{3,0,8835}, {0,0,7349}, {1,0,6392}, {3,0,2915}, {3,0,3270}, {2,0,10855}, {1,0,9007}, {3,0,2237}, {0,0,1883}, {0,0,9920}, {1,0,6000}, {3,0,14322}, {0,0,12095}, {0,0,10824}, {1,0,13586}}
};

/* Portable signed floor-shift matching Python's (x >> shift) toward -infinity. */
static __inline__ __attribute__((always_inline)) __s32 v4_sar_floor(__s32 x, __u32 shift)
{
	if (x >= 0) return (__s32)((__u32)x >> shift);
	__u32 ux = (__u32)(-(__s64)x);
	return -(__s32)((ux + ((1U << shift) - 1U)) >> shift);
}

/* Symmetric round-toward-zero shift for EMA updates (prevents A16-11 downward ratchet drift). */
static __inline__ __attribute__((always_inline)) __s32 v4_sar_sym(__s32 x, __u32 shift)
{
	if (x >= 0) return (__s32)((__u32)x >> shift);
	__u32 ux = (__u32)(-(__s64)x);
	return -(__s32)(ux >> shift);
}

static __inline__ __attribute__((always_inline)) __s64 v4_sar64_floor(__s64 x, __u32 shift)
{
	if (x >= 0LL) return (__s64)((__u64)x >> shift);
	__u64 ux = (__u64)(-(x + 1LL)) + 1ULL;
	return -(__s64)((ux + ((1ULL << shift) - 1ULL)) >> shift);
}

static __inline__ __attribute__((always_inline)) __s64 v4_relu64(__s64 v)
{
#ifdef __bpf__
	__s64 mask = v;
	asm volatile("%0 s>>= 63" : "+r"(mask));
	return v & ~mask;
#else
	return v > 0LL ? v : 0LL;
#endif
}

static __inline__ __attribute__((always_inline)) __u32 v4_sigmoid_0_1000(__s64 x_q10)
{
	if (x_q10 <= -8192LL) return 0U;
	if (x_q10 >= 8192LL) return 1000U;
	__u32 u = (__u32)(x_q10 + 8192LL);
	__u32 idx = (u >> 8U) & 63U;
	__u32 frac = u & 255U;
	__u32 y0 = V4_SIGMOID_TAB[idx];
	__u32 y1 = V4_SIGMOID_TAB[idx + 1U];
	return y0 + (((y1 - y0) * frac) >> 8U);
}

/* Overflow-safe floor(a * 16384 / b) clamped to [0, V4_Q14_ONE]. */
V4_GLOBAL_FN __u32 v4_q_div(__u64 a, __u64 b)
{
	if (!b || !a) return 0U;
	if (a >= b) return V4_Q14_ONE;
	if (a <= (~0ULL >> 14)) return (__u32)((a << 14) / b);
	__u64 rem = a, q = 0;
V4_NO_UNROLL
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

/* Overflow-safe floor(a * 16384 / (a + b)) in __u64. */
static __inline__ __attribute__((always_inline)) __u32 v4_q_sat(__u64 a, __u64 b)
{
	if (!a) return 0U;
	if (!b) return V4_Q14_ONE;
	__u64 den = a + b;
	if (den < a)
		return v4_q_div(a >> 1, (a >> 1) + (b >> 1) + ((a & 1ULL) & (b & 1ULL)));
	return v4_q_div(a, den);
}

/* Pure-integer log2_q10(x + 1) clamped to [0, 65536]. */
V4_GLOBAL_FN __u32 v4_log2_q10(__u64 x)
{
	if (x == 0ULL) return 0U;
	if (x == ~0ULL) return 65536U;
	__u64 v = x + 1ULL;
	__u32 msb = fls64(v) - 1U;
	__u32 y_q15;
	if (msb <= 8U) {
		__u32 idx = (__u32)((v << (8U - msb)) & 0xFFU);
		y_q15 = V4_LOG2_Q15_TAB[idx];
	} else {
		__u32 s = msb - 8U;
		__u32 idx = (__u32)((v >> s) & 0xFFU);
		__u32 frac = s >= 8U ? (__u32)((v >> (s - 8U)) & 0xFFU)
		                     : (__u32)((v & ((1ULL << s) - 1ULL)) << (8U - s));
		__u32 y0 = V4_LOG2_Q15_TAB[idx];
		__u32 y1 = V4_LOG2_Q15_TAB[idx + 1U];
		y_q15 = y0 + (((y1 - y0) * frac) >> 8U);
	}
	/* Nearest-integer rounding reduces downward Q10 truncation bias (A16-13). */
	__u32 res = (msb << 10U) + ((y_q15 + 16U) >> 5U);
	return res > 65536U ? 65536U : res;
}

/* Exact saturating floor((pkts * V4_L_NS) / dt_ns) clamped to ~0ULL. */
V4_GLOBAL_FN __u64 v4_scale_pps(__u64 pkts, __u64 dt_ns)
{
	if (!pkts) return 0ULL;
	if (!dt_ns) dt_ns = V4_L_NS;
	__u64 q = pkts / dt_ns;
	__u64 rem = pkts % dt_ns;
	if (q > (~0ULL / V4_L_NS)) return ~0ULL;
	__u64 hi = q * V4_L_NS;
	__u64 lo;
	if (rem <= (~0ULL / V4_L_NS)) {
		lo = (rem * V4_L_NS) / dt_ns;
	} else {
		__u64 mq = 0ULL;
		__u64 mr = 0ULL;
V4_NO_UNROLL
		for (__u32 i = 0U; i < 30U; i++) {
			__u32 bit = 29U - i;
			if (mr >= dt_ns - mr) {
				mr -= dt_ns - mr;
				mq = (mq << 1) | 1ULL;
			} else {
				mr <<= 1;
				mq <<= 1;
			}
			if ((V4_L_NS >> bit) & 1ULL) {
				if (mr >= dt_ns - rem) {
					mr -= dt_ns - rem;
					mq++;
				} else {
					mr += rem;
				}
			}
		}
		lo = mq;
	}
	return (lo > ~0ULL - hi) ? ~0ULL : (hi + lo);
}

V4_FN void v4_extract_shared10(const struct v4_obs *obs, __u32 raw10[10], __u16 sz_q14[8],
                               __u64 *r_pps_out, __u32 *pool_tot_out)
{
	__u64 P = obs->off_pkts ? obs->off_pkts : 1ULL;
	__u64 dt_ns = obs->dt_ns ? obs->dt_ns : V4_L_NS;
	__u64 r_pps = v4_scale_pps(obs->off_pkts, dt_ns);
	__u64 N = obs->off_pkts > obs->off_ver_pre ? obs->off_pkts - obs->off_ver_pre : 0ULL;
	__u64 r_unv = v4_scale_pps(N, dt_ns);
	__u64 M = obs->off_pkts > obs->off_struct_ok ? obs->off_pkts - obs->off_struct_ok : 0ULL;

	raw10[0] = v4_q_div(M, P);
	raw10[1] = v4_q_div(obs->off_unver_req, P);

	/* A03-4: blind_egress only masks egress-dependent classes (C_TCP, C_UDP);
	 * ingress-only classes (C_DNS, C_ICMP, C_ARP) preserve raw10[2]. */
	if (obs->cls == C_TCP) {
		if (obs->blind_egress) {
			raw10[2] = 0U;
		} else {
			__u64 T = obs->rev_synack_tx;
			__u64 F = T > obs->hs_ack_matched ? T - obs->hs_ack_matched : 0ULL;
			raw10[2] = (T >= 16ULL && N >= 16ULL) ? v4_q_div(F, T) : 0U;
		}
	} else if (obs->cls == C_DNS) {
		__u64 T = obs->off_pkts;
		__u64 F = obs->dns_bad_or_incomp;
		raw10[2] = T >= 4ULL ? v4_q_div(F, T) : 0U;
	} else if (obs->cls == C_ICMP) {
		__u64 T = obs->off_pkts;
		__u64 F = obs->icmp_bad_err_or_unp;
		raw10[2] = T >= 4ULL ? v4_q_div(F, T) : 0U;
	} else if (obs->cls == C_ARP) {
		__u64 T = obs->off_pkts;
		__u64 F = obs->arp_unsol_reply;
		raw10[2] = T >= 2ULL ? v4_q_div(F, T) : 0U;
	} else {
		if (obs->blind_egress) {
			raw10[2] = 0U;
		} else {
			__u64 T = obs->udp_srv_new;
			__u64 F = T > obs->rev_udp_promoted ? T - obs->rev_udp_promoted : 0ULL;
			raw10[2] = T >= 4ULL ? v4_q_div(F, T) : 0U;
		}
	}

	__u64 l3 = obs->l3_rate ? obs->l3_rate : 1ULL;
	raw10[3] = v4_q_sat(r_unv, l3);
	*pool_tot_out = v4_q_sat(r_pps, l3);
	raw10[4] = v4_q_div(obs->off_port_anom, P);
	raw10[5] = v4_log2_q10(r_pps);
	raw10[6] = v4_q_div(obs->off_opener, P);
	raw10[7] = v4_q_div(obs->unv_top8 < P ? obs->unv_top8 : P, P);
	raw10[8] = 0U;

	__u64 peak = 0ULL;
V4_NO_UNROLL
	for (int i = 0; i < 16; i++) {
		if (obs->sub_unv[i] > peak) peak = obs->sub_unv[i];
	}
	raw10[9] = (peak > 0ULL && N >= 8ULL)
	           ? v4_q_div(16ULL * peak > N ? 16ULL * peak - N : 0ULL, 16ULL * peak)
	           : 0U;

	__u64 sz_sum = 0ULL;
V4_NO_UNROLL
	for (int i = 0; i < 8; i++)
		sz_sum += (__u64)obs->szh[i];
V4_NO_UNROLL
	for (int i = 0; i < 8; i++)
		sz_q14[i] = sz_sum > 0ULL ? (__u16)v4_q_div((__u64)obs->szh[i], sz_sum) : 0U;

	*r_pps_out = r_pps;
}

V4_FN int v4_norm_transform(const struct v4_norm_state *n, const __u32 raw10[10],
                            const __u16 sz_q14[8], __u32 z10[10])
{
V4_NO_UNROLL
	for (int i = 0; i < 5; i++)
		z10[i] = raw10[i];
	if (!n->initialized) {
V4_NO_UNROLL
		for (int i = 5; i < 10; i++)
			z10[i] = 0U;
		return 0;
	}
	__u32 tvd_sum = 0U;
V4_NO_UNROLL
	for (int i = 0; i < 8; i++) {
		__s32 d = (__s32)sz_q14[i] - (__s32)n->sz_hist[i];
		tvd_sum += (__u32)(d >= 0 ? d : -d);
	}
	__u32 tvd = tvd_sum >> 1;
	z10[8] = tvd > 1024U ? (tvd - 1024U) * 2U : 0U;
	if (z10[8] > V4_Q14_ONE) z10[8] = V4_Q14_ONE;

	static const __u32 min_scales[5] = {384U, 512U, 512U, 512U, 512U};
	static const __u8 raw_slots[5] = {5U, 6U, 7U, 8U, 9U};
V4_NO_UNROLL
	for (int idx = 0; idx < 5; idx++) {
		if (idx == 3) continue;
		__u8 slot = raw_slots[idx];
		__u32 val = raw10[slot];
		__u64 diff = ((__s64)val > (__s64)n->mu[idx])
		             ? (__u64)((__s64)val - (__s64)n->mu[idx])
		             : 0ULL;
		__u32 scale = n->mad[idx] > min_scales[idx] ? n->mad[idx] : min_scales[idx];
		__u32 z = (__u32)((diff * 2048ULL) / scale);
		z10[slot] = z > V4_Q14_ONE ? V4_Q14_ONE : z;
	}
	return 1;
}

V4_FN void v4_norm_update(struct v4_norm_state *n, const __u32 raw10[10], const __u16 sz_q14[8])
{
	if (!n->initialized) {
		n->mu[0] = (__s32)raw10[5];
		n->mu[1] = (__s32)raw10[6];
		n->mu[2] = (__s32)raw10[7];
		n->mu[3] = 0;
		n->mu[4] = (__s32)raw10[9];
V4_NO_UNROLL
		for (int i = 0; i < 5; i++)
			n->mad[i] = 512U;
V4_NO_UNROLL
		for (int i = 0; i < 8; i++)
			n->sz_hist[i] = sz_q14[i];
		n->initialized = 1U;
		n->ready_wins = 1U;
		return;
	}
	if (n->ready_wins < 0xFFFFFFFFU) n->ready_wins += 1U;
	/* A03-9 & A16-11: Symmetric shift eliminates downward ratchet on EMA/sz_hist;
	 * post-warmup upward adaptation is rate-limited to resist boiling-frog drift. */
	__u32 shift = n->ready_wins <= 5U ? 2U : 5U;
	__s32 max_step_down = n->ready_wins <= 5U ? 512 : 16;
	__s32 max_step_up = n->ready_wins <= 5U ? 512 : 8;
	static const __u8 raw_slots[5] = {5U, 6U, 7U, 8U, 9U};
V4_NO_UNROLL
	for (int idx = 0; idx < 5; idx++) {
		if (idx == 3) continue;
		__u8 slot = raw_slots[idx];
		__s32 delta = (__s32)raw10[slot] - n->mu[idx];
		__s32 step = v4_sar_sym(delta, shift);
		if (step < -max_step_down) step = -max_step_down;
		if (step > max_step_up) step = max_step_up;
		n->mu[idx] += step;
		__u32 abs_err = delta >= 0 ? (__u32)delta : (__u32)(-(__s64)delta);
		__s32 mstep = v4_sar_sym((__s32)abs_err - (__s32)n->mad[idx], shift);
		if (mstep < -max_step_down) mstep = -max_step_down;
		if (mstep > max_step_up) mstep = max_step_up;
		__s32 mnew = (__s32)n->mad[idx] + mstep;
		if (mnew < 256) mnew = 256;
		if (mnew > 4096) mnew = 4096;
		n->mad[idx] = (__u32)mnew;
	}
V4_NO_UNROLL
	for (int i = 0; i < 8; i++) {
		__s32 diff = (__s32)sz_q14[i] - (__s32)n->sz_hist[i];
		__s32 step = v4_sar_sym(diff, shift);
		if (step < -max_step_down) step = -max_step_down;
		if (step > max_step_up) step = max_step_up;
		__s32 hnew = (__s32)n->sz_hist[i] + step;
		if (hnew < 0) hnew = 0;
		if (hnew > (__s32)V4_Q14_ONE) hnew = (__s32)V4_Q14_ONE;
		n->sz_hist[i] = (__u16)hnew;
	}
}

static __inline__ __attribute__((always_inline)) __u32 v4_hst_leaf_idx(__u32 t, const __u32 vec4[4])
{
	__u32 node = 0U;
	t &= 7U;
V4_NO_UNROLL
	for (__u32 d = 0; d < V4_HST_DEPTH; d++) {
		if (node >= V4_HST_NODES) break;
		struct v4_hst_split s = V4_HST_DEFAULT_SPLITS[t][node];
		__u32 dim = s.dim & 3U;
		node = (vec4[dim] < s.thr) ? (node * 2U + 1U) : (node * 2U + 2U);
	}
	return (node - V4_HST_NODES) & (V4_HST_LEAVES - 1U);
}

V4_FN __u32 v4_hst_score(const struct v4_hst_state *h, const __u32 vec4[4])
{
	if (h->total_ref < 3U) return 0U;
	__u64 mass_sum = 0ULL;
V4_NO_UNROLL
	for (__u32 t = 0; t < V4_HST_TREES; t++) {
		__u32 leaf = v4_hst_leaf_idx(t, vec4);
		mass_sum += (__u64)h->ref_mass[t][leaf & (V4_HST_LEAVES - 1U)];
	}
	__u64 sub = (mass_sum * 100000ULL) / (8ULL * (__u64)h->total_ref * 45ULL);
	return sub >= 1000ULL ? 0U : (__u32)(1000ULL - sub);
}

V4_FN void v4_hst_update(struct v4_hst_state *h, const __u32 vec4[4])
{
V4_NO_UNROLL
	for (__u32 t = 0; t < V4_HST_TREES; t++) {
		__u32 leaf = v4_hst_leaf_idx(t, vec4) & (V4_HST_LEAVES - 1U);
		h->cur_mass[t][leaf]++;
		if (h->total_ref < V4_HST_WIN_SIZE)
			h->ref_mass[t][leaf]++;
	}
	h->seen_cur++;
	if (h->total_ref < V4_HST_WIN_SIZE)
		h->total_ref++;
	if (h->seen_cur >= V4_HST_WIN_SIZE) {
V4_NO_UNROLL
		for (__u32 t = 0; t < V4_HST_TREES; t++) {
V4_NO_UNROLL
			for (__u32 l = 0; l < V4_HST_LEAVES; l++) {
				h->ref_mass[t][l] = h->cur_mass[t][l];
				h->cur_mass[t][l] = 0U;
				L_COMPILER_BARRIER();
			}
		}
		h->total_ref = h->seen_cur;
		h->seen_cur = 0U;
	}
}

static __inline__ __attribute__((always_inline)) __u32 v4_eval_dt_tree(
	const struct v4_dt_tree *tree, const __u32 z10[10])
{
	__u32 idx = 0U;
V4_NO_UNROLL
	for (__u32 d = 0U; d <= V4_DT_MAX_DEPTH; d++) {
		if (idx >= V4_DT_MAX_NODES) return 0U;
		const struct v4_dt_node *n = &tree->nodes[idx];
		if (n->is_leaf) return n->score > 1000U ? 1000U : n->score;
		__u32 f = n->feat;
		if (f >= 4U) return 0U;
		__u32 next = (z10[6U + f] <= n->thr) ? n->left : n->right;
		if (next >= V4_DT_MAX_NODES) return 0U;
#ifdef __BPF__
		asm volatile("" : "+r"(next));
#endif
		if (next <= idx) return 0U;
		idx = next;
	}
	return 0U;
}

V4_GLOBAL_FN __u32 v4_score_dt(const struct v4_cls_state *st, __u32 cls)
{
	if (!st || cls >= C_N) return 0U;
	return v4_eval_dt_tree(&V4_DT_MODELS[cls], st->diag.z10);
}

V4_GLOBAL_FN __u32 v4_score_rf_tree(const struct v4_cls_state *st, __u32 cls, __u32 t)
{
	if (!st || cls >= C_N || t >= V4_RF_TREES) return 0U;
	return v4_eval_dt_tree(&V4_RF_MODELS[cls][t], st->diag.z10);
}

V4_GLOBAL_FN __u32 v4_score_rf(const struct v4_cls_state *st, __u32 cls)
{
	if (!st || cls >= C_N) return 0U;
	__u32 sum = 0U;
V4_NO_UNROLL
	for (__u32 t = 0U; t < V4_RF_TREES; t++) {
		sum += v4_score_rf_tree(st, cls, t);
	}
	return sum / V4_RF_TREES;
}

V4_GLOBAL_FN __u32 v4_score_mlp(const struct v4_cls_state *st, __u32 cls)
{
	if (!st || cls >= C_N) return 0U;
	const struct v4_mlp_cls *m = &V4_MLP_MODELS[cls];
	__s64 logit_q24 = (__s64)m->b2 * 1024LL;
V4_NO_UNROLL
	for (__u32 h = 0U; h < V4_MLP_HIDDEN; h++) {
		__s64 acc = (__s64)m->b1[h] * 1024LL;
V4_NO_UNROLL
		for (__u32 f = 0U; f < 4U; f++) {
			acc += (__s64)st->diag.z10[6U + f] * (__s64)m->w1[h][f];
		}
		__u64 h_q14 = (__u64)v4_relu64(acc) >> 10U;
		logit_q24 += (__s64)h_q14 * (__s64)m->w2[h];
	}
	__s64 logit_q10 = v4_sar64_floor(logit_q24, 14U);
	return v4_sigmoid_0_1000(logit_q10);
}

V4_GLOBAL_FN __u32 v4_loda_bin(__u32 j, __u32 z0, __u32 z1, __u32 z2, __u32 z3)
{
	j &= (V4_LODA_PROJS - 1U);
	const struct v4_loda_proj *pr = &V4_LODA_PROJS_CFG[j];
	__s64 p = (__s64)pr->w[0] * (__s64)z0 +
	          (__s64)pr->w[1] * (__s64)z1 +
	          (__s64)pr->w[2] * (__s64)z2 +
	          (__s64)pr->w[3] * (__s64)z3;
	if (p <= (__s64)pr->p_min) return 0U;
	__u64 rel = (__u64)(p - (__s64)pr->p_min);
	__u64 b = (rel * (__u64)pr->inv_step) >> 32U;
	return b >= V4_LODA_BINS ? (V4_LODA_BINS - 1U) : (__u32)b;
}

V4_GLOBAL_FN __u32 v4_score_loda(const struct v4_cls_state *st)
{
	if (!st) return 0U;
	const struct v4_loda_state *l = &st->loda;
	if (l->total_ref < 3U) return 0U;
	__u32 z0 = st->diag.z10[6];
	__u32 z1 = st->diag.z10[7];
	__u32 z2 = st->diag.z10[8];
	__u32 z3 = st->diag.z10[9];
	__u32 log_denom = v4_log2_q10((__u64)l->total_ref + V4_LODA_BINS - 1ULL);
	__u64 nll_sum = 0ULL;
V4_NO_UNROLL
	for (__u32 j = 0U; j < V4_LODA_PROJS; j++) {
		__u32 bin = v4_loda_bin(j, z0, z1, z2, z3) & (V4_LODA_BINS - 1U);
		__u32 log_num = v4_log2_q10((__u64)l->ref_hist[j][bin]);
		__s64 diff = (__s64)log_denom - (__s64)log_num;
		nll_sum += (__u64)v4_relu64(diff);
	}
	__u32 avg_nll = (__u32)(nll_sum >> 4U);
	__u32 ref_45 = ((__u32)l->total_ref * 45U) / 100U;
	__u32 log_45 = v4_log2_q10((__u64)ref_45);
	__u32 nll_floor = log_denom > log_45 ? (log_denom - log_45) : 0U;
	if (avg_nll <= nll_floor) return 0U;
	__u32 span = log_denom > nll_floor ? (log_denom - nll_floor) : 1U;
	__u64 sc = ((__u64)(avg_nll - nll_floor) * 1000ULL) / (__u64)span;
	return sc > 1000ULL ? 1000U : (__u32)sc;
}

V4_GLOBAL_FN int v4_loda_update(struct v4_cls_state *st, __u32 z0, __u32 z1, __u32 z2, __u32 z3)
{
	if (!st) return 0;
	struct v4_loda_state *l = &st->loda;
	__u16 inc_ref = (l->total_ref < V4_LODA_WIN_SIZE) ? 1U : 0U;
V4_NO_UNROLL
	for (__u32 j = 0U; j < V4_LODA_PROJS; j++) {
		__u32 bin = v4_loda_bin(j, z0, z1, z2, z3) & (V4_LODA_BINS - 1U);
		l->cur_hist[j][bin]++;
		l->ref_hist[j][bin] += inc_ref;
	}
	l->seen_cur++;
	l->total_ref += inc_ref;
	if (l->seen_cur >= V4_LODA_WIN_SIZE) {
V4_NO_UNROLL
		for (__u32 j = 0U; j < V4_LODA_PROJS; j++) {
V4_NO_UNROLL
			for (__u32 b = 0U; b < V4_LODA_BINS; b++) {
				l->ref_hist[j][b] = l->cur_hist[j][b];
				l->cur_hist[j][b] = 0U;
				L_COMPILER_BARRIER();
			}
		}
		l->total_ref = l->seen_cur;
		l->seen_cur = 0U;
	}
	return 0;
}

V4_FN __u32 v4_protocol_risk_score(const __u32 z10[10], __u32 pool_tot, __u32 cls,
                                    __u8 *ver_overload_out, __u8 *allow_attack_out)
{
	__u32 proto_viol = z10[0];
	if (z10[1] > proto_viol) proto_viol = z10[1];
	if (z10[2] > proto_viol) proto_viol = z10[2];
	if (z10[4] > proto_viol) proto_viol = z10[4];

	__u32 shape_anom = z10[6];
	if (z10[7] > shape_anom) shape_anom = z10[7];
	if (z10[8] > shape_anom) shape_anom = z10[8];
	if (z10[9] > shape_anom) shape_anom = z10[9];

	__u64 s_mal  = ((__u64)z10[0] * 1200ULL) / V4_Q14_ONE;
	__u64 s_unvr = ((__u64)z10[1] * 1100ULL) / V4_Q14_ONE;
	__u64 s_hs   = ((__u64)z10[2] * 1150ULL) / V4_Q14_ONE;
	__u64 s_port = ((__u64)z10[4] * 1100ULL) / V4_Q14_ONE;
	__u64 s_pool_raw = z10[3] > 4096U ? (((__u64)(z10[3] - 4096U) * 900ULL) / 12288ULL) : 0ULL;
	__u64 s_pool = (proto_viol < 2457U && shape_anom < 1536U && s_pool_raw > 200ULL) ? 200ULL : s_pool_raw;

	__u64 mx = s_mal;
	if (s_unvr > mx) mx = s_unvr;
	if (s_hs > mx)   mx = s_hs;
	if (s_pool > mx) mx = s_pool;
	if (s_port > mx) mx = s_port;

	__u64 inter = ((((__u64)z10[5] * proto_viol) / V4_Q14_ONE) * 900ULL) / V4_Q14_ONE;
	__u64 r_raw = mx + (inter >> 1);
	__u32 r_score = r_raw > 1000ULL ? 1000U : (__u32)r_raw;

#ifndef V4_VER_POOL_THR_TCP
#define V4_VER_POOL_THR_TCP 12288U
#endif
#ifndef V4_VER_POOL_THR_DEFAULT
#define V4_VER_POOL_THR_DEFAULT 8192U
#endif
	__u32 ver_pool_thr = (cls == C_TCP) ? V4_VER_POOL_THR_TCP : V4_VER_POOL_THR_DEFAULT;
	__u8 ver_shape_ok = (cls == C_UDP) ? (z10[8] >= 2048U || shape_anom >= 2048U) : (z10[8] >= 2048U);
	__u8 ver_overload = (pool_tot >= ver_pool_thr && ver_shape_ok) ? 1U : 0U;
	__u8 allow_attack = (proto_viol >= 2457U ||
	                     (z10[3] >= 8192U && (proto_viol >= 1638U || shape_anom >= 1536U)) ||
	                     ver_overload) ? 1U : 0U;
	*ver_overload_out = ver_overload;
	*allow_attack_out = allow_attack;
	return r_score;
}

V4_FN void v4_online_update_post(struct v4_cls_state *st, const __u16 sz_q14[8], __u8 engine)
{
	v4_norm_update(&st->norm, st->diag.raw10, sz_q14);
	if (engine == V4_ENG_HST || engine == V4_ENG_LODA) {
		__u32 z_after[10];
		int _nt = v4_norm_transform(&st->norm, st->diag.raw10, sz_q14, z_after);
		(void)_nt;
#ifdef __BPF__
		asm volatile("" : "+r"(_nt));
#endif
		if (engine == V4_ENG_HST)
			v4_hst_update(&st->hst, &z_after[6]);
		else
			v4_loda_update(st, z_after[6], z_after[7], z_after[8], z_after[9]);
	}
}

V4_GLOBAL_FN __u8 v4_mode_step(struct v4_cls_state *st, const struct v4_obs *obs, __u8 engine)
{
	if (!st || !obs) return M_NORMAL;
	st->eval_count++;

	L_ZERO_OBJ(&st->diag);
	if (!obs->valid || obs->x_missing > 0U) {
		/* A03-1 & A16-3: Evaluate Universal Hard Capacity Override BEFORE x_missing abstain
		 * so capacity saturation still escalates to M_ATTACK even on incomplete windows. */
		if (obs->l3_rate > 0ULL && obs->off_pkts > 0ULL && obs->dt_ns >= 50000000ULL) {
			__u64 dt_ns = obs->dt_ns;
			__u64 r_pps = v4_scale_pps(obs->off_pkts, dt_ns);
			__u64 N = obs->off_pkts > obs->off_ver_pre ? obs->off_pkts - obs->off_ver_pre : 0ULL;
			__u64 r_unv = v4_scale_pps(N, dt_ns);
			__u32 z3 = v4_q_sat(r_unv, obs->l3_rate);
			st->diag.r_pps = r_pps;
			st->diag.z10[3] = z3;
			if (r_pps >= obs->floor_pps && z3 >= 13107U) {
				st->mode = M_ATTACK;
				st->calm = 0U;
				if (st->cusum < 850U) st->cusum = 850U;
				st->diag.override_triggered = 1U;
			}
		}
		st->abstained = 1U;
		st->diag.abstained = 1U;
		st->diag.mode = st->mode;
		st->diag.cusum = st->cusum;
		return st->mode;
	}
	if (obs->off_pkts < V4_MIN_PKTS) {
		/* Valid, complete idle window (0..3 pkts): do not update normalizer/ML on noisy
		 * tiny-N ratios, but decay CUSUM and recover mode cleanly via asymmetric hysteresis. */
		st->abstained = 1U;
		st->diag.abstained = 1U;
		st->cusum = st->cusum > 260U ? (st->cusum - 260U) : 0U;
		if (st->mode > M_NORMAL) {
			st->calm++;
			if (st->calm >= 3U) {
				st->mode--;
				st->calm = 0U;
			}
		} else {
			st->calm = 0U;
		}
		st->diag.mode = st->mode;
		st->diag.cusum = st->cusum;
		return st->mode;
	}
	st->abstained = 0U;

	__u16 sz_q14[8] = {0};
	__u64 r_pps = 0ULL;
	__u32 pool_tot = 0U;
	v4_extract_shared10(obs, st->diag.raw10, sz_q14, &r_pps, &pool_tot);
	{
		int _nt = v4_norm_transform(&st->norm, st->diag.raw10, sz_q14, st->diag.z10);
		(void)_nt;
#ifdef __BPF__
		asm volatile("" : "+r"(_nt));
#endif
	}

	__u8 ver_overload = 0U, allow_attack = 0U;
	__u32 r_score = v4_protocol_risk_score(st->diag.z10, pool_tot, obs->cls, &ver_overload, &allow_attack);

	__u32 a_score = 0U;
	__u32 fused = r_score;
	if (st->norm.ready_wins >= 3U) {
#if !defined(__BPF__) && defined(LAPIS_MACRO_CANDIDATE_SCORE)
		if (engine >= V4_ENG_DT && engine <= V4_ENG_MLP && LAPIS_MACRO_CANDIDATE_SCORE)
			a_score = LAPIS_MACRO_CANDIDATE_SCORE(st->diag.z10);
		else
#endif
		if (engine == V4_ENG_DT)
			a_score = v4_score_dt(st, obs->cls);
		else if (engine == V4_ENG_RF)
			a_score = v4_score_rf(st, obs->cls);
		else if (engine == V4_ENG_MLP)
			a_score = v4_score_mlp(st, obs->cls);
		else if (engine == V4_ENG_HST)
			a_score = v4_hst_score(&st->hst, &st->diag.z10[6]);
		else if (engine == V4_ENG_LODA)
			a_score = v4_score_loda(st);

		fused = r_score + (a_score * 45U) / 100U;
		if (fused > 1000U) fused = 1000U;
	}
	if (ver_overload && fused < 700U) fused = 700U;
	if (!allow_attack && fused > 520U) fused = 520U;

	__s32 delta = (__s32)fused - 260;
	if (delta < -130) delta = -130;
	__s32 cusum_s = (__s32)st->cusum + delta;
	st->cusum = cusum_s < 0 ? 0U : (cusum_s > 2000 ? 2000U : (__u32)cusum_s);

	__u8 cand;
	if ((fused >= 620U || st->cusum >= 850U) && allow_attack)
		cand = M_ATTACK;
	else if (fused >= 360U || st->cusum >= 380U)
		cand = M_SUSPECT;
	else
		cand = M_NORMAL;

#ifndef V4_ARP_MIN_FLOOR_PPS
#define V4_ARP_MIN_FLOOR_PPS 25ULL
#endif
	__u64 atk_floor = obs->floor_pps;
	if (obs->cls == C_ARP && atk_floor < V4_ARP_MIN_FLOOR_PPS) atk_floor = V4_ARP_MIN_FLOOR_PPS;
	if (cand == M_ATTACK && r_pps < atk_floor &&
	    (obs->cls == C_ARP || (r_score < 450U && !ver_overload)))
		cand = M_SUSPECT;

	if (cand > st->mode) {
		st->mode = (__u8)((st->mode + 1U < cand) ? (st->mode + 1U) : cand);
		st->calm = 0U;
	} else if (cand < st->mode) {
		st->calm++;
		if (st->calm >= 3U) {
			st->mode--;
			st->calm = 0U;
		}
	} else {
		st->calm = 0U;
	}

	__u8 override_triggered = 0U;
	/* Universal Hard Capacity Saturation Override (RFC 4732; all classes; A16-3 anti-flapping). */
	if (obs->l3_rate > 0ULL && r_pps >= obs->floor_pps && st->diag.z10[3] >= 13107U) {
		st->mode = M_ATTACK;
		st->calm = 0U;
		if (st->cusum < 850U) st->cusum = 850U;
		override_triggered = 1U;
	}

	__u8 updated = 0U;
	/* A03-9: Lock baseline adaptation whenever fused or ML anomaly score is elevated. */
	if (st->mode == M_NORMAL && r_score < 180U && fused < 180U && a_score < 250U &&
	    st->cusum == 0U && !ver_overload && st->diag.z10[3] < 4096U) {
		v4_online_update_post(st, sz_q14, engine);
		updated = 1U;
	}

	st->diag.r_pps = r_pps;
	st->diag.pool_tot = pool_tot;
	st->diag.r_score = r_score;
	st->diag.a_score = a_score;
	st->diag.fused = fused;
	st->diag.cusum = st->cusum;
	st->diag.mode = st->mode;
	st->diag.ver_overload = ver_overload;
	st->diag.allow_attack = allow_attack;
	st->diag.updated = updated;
	st->diag.override_triggered = override_triggered;
	return st->mode;
}

#endif

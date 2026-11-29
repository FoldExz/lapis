#ifndef LAPIS_E13_H
#define LAPIS_E13_H

#include "lapis.h"

#define E13_COMPLETE 31U /* full window, epoch, state, sources and capacity scope */

/* Internal observer snapshot, independent of pinned map layouts. */
struct lapis_e13_observation {
	__u64 bytes_clipped, duration_ns, baseline_q14;
	__u32 offered, unverified, structural, top1, top8, l3_rate, coverage;
};

L_INLINE __u32 lapis_e13_pool(__u64 demand, __u64 duration, __u32 rate)
{
	/* Denominator is demand + duration * rate, at most 97 bits.
	 * Divide with 14 fractional steps to avoid widening the numerator in C. */
	__u64 low_product = (__u64)(__u32)duration * rate;
	__u64 high_product = (duration >> 32) * rate;
	__u64 low = low_product + (high_product << 32);
	__u64 high = (high_product >> 32) + (low < low_product);
	low += demand;
	high += low < demand;

	__u64 rem_low = demand, rem_high = 0;
	__u32 quotient = 0;
#ifdef __bpf__
#pragma clang loop unroll(disable)
#endif
	for (int i = 0; i < 14; i++) {
		rem_high = (rem_high << 1) | (rem_low >> 63);
		rem_low <<= 1;
		quotient <<= 1;
		if (rem_high > high || (rem_high == high && rem_low >= low)) {
			rem_high -= high + (rem_low < low);
			rem_low -= low;
			quotient |= 1;
		}
	}
	return quotient;
}

L_INLINE int lapis_e13_encode(struct feat *enc, const struct lapis_e13_observation *o)
{
	*enc = (struct feat){};
	if (!o || o->coverage != E13_COMPLETE || o->offered < 128 ||
	    !o->duration_ns || !o->baseline_q14 || !o->l3_rate) return -1;
	__u64 p = o->offered, x = p << 14, h = o->baseline_q14;
	if (o->unverified > o->structural || o->structural > p ||
	    !o->top1 || o->top1 > o->top8 || o->top8 > p ||
	    o->top8 > 8ULL * o->top1 || o->bytes_clipped > x ||
	    h > ((__u64)0xffffffffU << 14)) return -1;

	enc->f[F_UNVR] = ((__u64)o->unverified << 14) / p;
	enc->f[F_VS] = ((__u64)o->structural << 14) / p;
	enc->f[F_TOP1] = ((__u64)o->top1 << 14) / p;
	enc->f[F_TOP8] = ((__u64)o->top8 << 14) / p;
	enc->f[F_AVG] = o->bytes_clipped / p;
	enc->f[F_BASE] = x > h ? ((x - h) << 14) / x : 0;
	enc->f[F_POOL] = lapis_e13_pool((__u64)o->unverified * L_NS, o->duration_ns, o->l3_rate);
	return 0;
}

L_INLINE __u32 lapis_e13_cap(__u64 pps, __u32 floor_pps, __u32 unvr,
			     __u32 vs, __u32 vs_min, int no_exhaustion)
{
	int healthy = no_exhaustion && vs >= vs_min;
	if (healthy && unvr <= 50) return M_NORMAL;
	if (pps < floor_pps || (healthy && unvr <= 150)) return M_SUSPECT;
	return M_ATTACK;
}

L_INLINE __u32 lapis_e13_level(int score, int stay)
{
	return score >= (stay ? 500 : 650) ? M_ATTACK :
	       score >= (stay ? 350 : 450) ? M_SUSPECT : M_NORMAL;
}

#endif

/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Integer primitives. Compiles for BPF and for the host (tests compare it against
 * Python reference implementations). No division in anything the packet path calls. */
#ifndef LAPIS_PRIM_H
#define LAPIS_PRIM_H
#include "lapis/types.h"

#define LP static __inline__ __attribute__((always_inline))

/* splitmix64 finalizer */
LP __u64 mix64(__u64 x)
{
	x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
	x ^= x >> 27; x *= 0x94d049bb133111ebULL;
	return x ^ (x >> 31);
}

/* floor(log2(x))+1, 0 for 0. Binary search: no builtin, BPF has no clz. */
LP __u32 fls64(__u64 x)
{
	__u32 n = 0;
	if (x >> 32) { n += 32; x >>= 32; }
	if (x >> 16) { n += 16; x >>= 16; }
	if (x >> 8)  { n += 8;  x >>= 8;  }
	if (x >> 4)  { n += 4;  x >>= 4;  }
	if (x >> 2)  { n += 2;  x >>= 2;  }
	if (x >> 1)  { n += 1;  x >>= 1;  }
	return n + (__u32)x;
}

/* GCRA / virtual scheduling. 1 conforming, 0 nonconforming, -1 contention exhausted.
 * TAT is updated only when conforming (RFC 2697-style policer equivalence, ITU-T I.371).
 * For fixed-cost packets, burst size B corresponds to tau = (B - 1) * T. */
LP int gcra_cas(__u64 *tat, __u64 now, __u64 T, __u64 tau)
{
#pragma clang loop unroll(disable)
	for (int i = 0; i < 16; i++) {
		__u64 old = *(volatile __u64 *)tat;
		if (old > now && old - now > tau)
			return 0;
		__u64 base = old > now ? old : now;
		if (__sync_val_compare_and_swap(tat, old, base + T) == old)
			return 1;
	}
	return -1;
}

/* Variable-length byte-rate GCRA (RFC 2697 CBS token-bucket equivalence, MATH-AUD-01):
 * check-after-add enforces max(TAT, now) + T - now <= tau so instantaneous burst never
 * overshoots the configured byte burst by an extra MTU. */
LP int gcra_cas_after(__u64 *tat, __u64 now, __u64 T, __u64 tau)
{
#pragma clang loop unroll(disable)
	for (int i = 0; i < 16; i++) {
		__u64 old = *(volatile __u64 *)tat;
		__u64 base = old > now ? old : now;
		__u64 next = base + T;
		if (next < base || next - now > tau)
			return 0;
		if (__sync_val_compare_and_swap(tat, old, next) == old)
			return 1;
	}
	return -1;
}

/* Same arithmetic without atomics; only for state owned by the current CPU. */
LP int gcra_local(__u64 *tat, __u64 now, __u64 T, __u64 tau)
{
	__u64 old = *tat;
	if (old > now && old - now > tau)
		return 0;
	*tat = (old > now ? old : now) + T;
	return 1;
}

/* Monotone log-like encoding, 8 steps per octave, used for u16 model inputs. */
LP __u32 q_log2(__u64 x)
{
	if (x < 8)
		return x;
	__u32 l = fls64(x) - 1;
	return (l - 2) * 8 + ((x >> (l - 3)) & 7);
}

/* HyperLogLog (p = 10) register update value: rho of the remaining 54 bits, <= 55. */
LP __u32 hll_idx(__u64 h) { return (__u32)(h >> 54); }
LP __u32 hll_rho(__u64 h)
{
	__u64 w = (h << 10) | (1ULL << 9);        /* sentinel bit bounds rho */
	return 64 - fls64(w) + 1;
}

/* Integer square root by Newton's method: fixed 7 iterations from a guess >= sqrt(v), then a one-step
 * correction. BPF has no conditional move, so a digit-by-digit loop makes 2^32 verifier paths. */
LP __u32 isqrt64(__u64 v)
{
	if (v < 2) return (__u32)v;
	__u64 x = 1ULL << ((fls64(v) + 1) >> 1);
	for (int i = 0; i < 7; i++)
		x = (x + v / x) >> 1;
	if (x > 0xFFFFFFFFULL) x = 0xFFFFFFFFULL;
	if (x * x > v) x--;
	return (__u32)x;
}

LP __u64 gcra_burst_p(const struct gcra_p *g) { return g->T_ns ? g->tau_ns / g->T_ns + 1 : 0; }
/* Compute one CPU's share (num/den) of an aggregate GCRA budget. */
LP void slice_calc(struct slice *s, const struct gcra_p *g, unsigned num, unsigned den)
{
	s->unlimited = !g->T_ns;
	s->T_ns = 0;
	s->tau_ns = 0;
	if (!g->T_ns || !num || !den) return;
	if (num == den) { s->T_ns = g->T_ns; s->tau_ns = g->tau_ns; return; }
	__u64 b = gcra_burst_p(g) * num / den;
	if (!b) b = 1;
	s->T_ns = ((__u64)g->T_ns * den + num - 1) / num;
	s->tau_ns = (b - 1) * s->T_ns;
}

LP void l3_mode_limit(struct gcra_p *g, const struct lapis_cfg *c, __u32 mode)
{
	if (mode >= M_N || !g->T_ns) return;
	__u32 scale = c->l3_scale_pm[mode];
	if (!scale || scale >= 1000) return;
	__u64 burst = gcra_burst_p(g) * scale / 1000;
	if (mode == M_ATTACK) burst /= 4;
	g->T_ns = (g->T_ns * 1000 + scale - 1) / scale;
	g->tau_ns = (burst ? burst - 1 : 0) * g->T_ns;
}

LP int cfg_shared_budget(const struct lapis_cfg *c, __u32 cls, __u32 lv)
{
	if (cls >= C_N || lv >= LV_N) return 0;
	__u32 bit = cls * LV_N + lv;
	return lv == LV_MGMT || ((c->shared_budget_mask[bit >> 6] >> (bit & 63)) & 1ULL);
}

/* Per-CPU shares of one global budget. Every CPU keeps a floor of 1/(4n) of the budget so an idle CPU is never
 * starved; the remainder is split by weight. num[] sums to exactly SHARE_ONE and no share exceeds SHARE_ONE. */
#define SHARE_ONE 65536u
/* All-ones when i < n, zero otherwise. */
LP __u64 share_mask(int i, unsigned n) { return (__u64)(((__s64)i - (__s64)n) >> 63); }
LP void alloc_shares(const __u64 *cnt, __u64 add, unsigned n, __u32 *num)
{
	if (!n || n > LAPIS_MAXCPU) return;
	__u64 floor_ = SHARE_ONE / (4 * n), cap = SHARE_ONE - (__u64)n * floor_, sum = 0, assigned = 0, total, zero;
#pragma clang loop unroll(disable)
	for (int i = 0; i < LAPIS_MAXCPU; i++)
		sum += ((cnt[i] + add) & 0xFFFFFFFFULL) & share_mask(i, n);
	zero = sum ? 0 : 1;
	total = sum + zero * n;
#pragma clang loop unroll(disable)
	for (int i = 0; i < LAPIS_MAXCPU; i++) {
		__u64 m = share_mask(i, n);
		__u64 wi = (((cnt[i] + add) & 0xFFFFFFFFULL) & m) | (zero & (m & 1));
		__u64 v = (floor_ + cap * wi / total) & m;
		num[i] = (__u32)v;
		assigned += v;
	}
	num[0] += (__u32)(SHARE_ONE - assigned);   /* rounding remainder (< n units) goes to CPU 0, which is always active */
}

/* HalfSipHash-2-4 (Aumasson/Bernstein): 64-bit key, 32-bit output, here over exactly three 32-bit words (a 12-byte
 * message). The RST cookie must be a keyed PRF. The previous splitmix64 finalizer is a bijection with no secret
 * structure: an observer holding a few cookies for tuples it controls could solve for the key and forge cookies for
 * spoofed sources. Vectors: scripts/codegen/hsip_ref.py (checked against the published empty-message vector) and tests/host_c/prim_test.c. */
#define LP_ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define LP_HSIPROUND(v0, v1, v2, v3) do {                                                                   \
	v0 += v1; v1 = LP_ROL32(v1, 5); v1 ^= v0; v0 = LP_ROL32(v0, 16);                                     \
	v2 += v3; v3 = LP_ROL32(v3, 8); v3 ^= v2;                                                           \
	v0 += v3; v3 = LP_ROL32(v3, 7); v3 ^= v0;                                                           \
	v2 += v1; v1 = LP_ROL32(v1, 13); v1 ^= v2; v2 = LP_ROL32(v2, 16);                                    \
} while (0)

LP __u32 hsip24_3w(__u64 key, __u32 w0, __u32 w1, __u32 w2)
{
	__u32 k0 = (__u32)key, k1 = (__u32)(key >> 32);
	__u32 v0 = k0, v1 = k1, v2 = 0x6c796765U ^ k0, v3 = 0x74656462U ^ k1, b = 12U << 24;
	v3 ^= w0; LP_HSIPROUND(v0, v1, v2, v3); LP_HSIPROUND(v0, v1, v2, v3); v0 ^= w0;
	v3 ^= w1; LP_HSIPROUND(v0, v1, v2, v3); LP_HSIPROUND(v0, v1, v2, v3); v0 ^= w1;
	v3 ^= w2; LP_HSIPROUND(v0, v1, v2, v3); LP_HSIPROUND(v0, v1, v2, v3); v0 ^= w2;
	v3 ^= b;  LP_HSIPROUND(v0, v1, v2, v3); LP_HSIPROUND(v0, v1, v2, v3); v0 ^= b;
	v2 ^= 0xffU;
	LP_HSIPROUND(v0, v1, v2, v3); LP_HSIPROUND(v0, v1, v2, v3); LP_HSIPROUND(v0, v1, v2, v3); LP_HSIPROUND(v0, v1, v2, v3);
	return v1 ^ v3;
}

/* Keyed RST-cookie helper shared by kernel and host tests to prevent drift. */
LP __u32 chal_cookie(__u64 key, __u32 src, __u32 dst, __u16 sport, __u16 dport)
{
	return hsip24_3w(key, src, dst, ((__u32)sport << 16) | dport);
}

LP __u32 clamp32(__u64 v, __u32 hi) { return v > hi ? hi : (__u32)v; }

#define LP_ROL64(x,n) (((x) << (n)) | ((x) >> (64-(n))))
#define LP_SIPROUND() do { \
 v0 += v1; v1 = LP_ROL64(v1,13); v1 ^= v0; v0 = LP_ROL64(v0,32); \
 v2 += v3; v3 = LP_ROL64(v3,16); v3 ^= v2; \
 v0 += v3; v3 = LP_ROL64(v3,21); v3 ^= v0; \
 v2 += v1; v1 = LP_ROL64(v1,17); v1 ^= v2; v2 = LP_ROL64(v2,32); \
} while (0)
LP __u64 sip24_4w(__u64 k0, __u64 k1, const __u64 w[4])
{
 __u64 v0 = 0x736f6d6570736575ULL ^ k0, v1 = 0x646f72616e646f6dULL ^ k1;
 __u64 v2 = 0x6c7967656e657261ULL ^ k0, v3 = 0x7465646279746573ULL ^ k1;
#pragma unroll
 for (int i=0; i<4; i++) { v3 ^= w[i]; LP_SIPROUND(); LP_SIPROUND(); v0 ^= w[i]; }
 __u64 b = 32ULL << 56;
 v3 ^= b; LP_SIPROUND(); LP_SIPROUND(); v0 ^= b; v2 ^= 0xff;
 LP_SIPROUND(); LP_SIPROUND(); LP_SIPROUND(); LP_SIPROUND();
 return v0 ^ v1 ^ v2 ^ v3;
}
/* A17-5: Non-invertible 128-bit keyed hash (SipHash-2-2) for bucket indexing & sketches.
 * Prevents offline seed recovery and hash-collision DoS against per-source/prefix meters. */
LP __u64 lapis_keyed_hash64(__u64 k0, __u64 k1, __u64 x)
{
 __u64 v0 = 0x736f6d6570736575ULL ^ k0, v1 = 0x646f72616e646f6dULL ^ k1;
 __u64 v2 = 0x6c7967656e657261ULL ^ k0, v3 = 0x7465646279746573ULL ^ k1;
 v3 ^= x; LP_SIPROUND(); LP_SIPROUND(); v0 ^= x;
 v2 ^= 0xffULL;
 LP_SIPROUND(); LP_SIPROUND();
 return v0 ^ v1 ^ v2 ^ v3;
}
/* B08: Keyed (MAC, SPA) pair key in arp_mac; bit 63 separates pair bindings from 48-bit MAC keys. */
LP __u64 lapis_arp_pair_key(__u64 mac, __u32 spa, __u32 seed)
{
 __u64 k0 = ((__u64)seed << 32) | ((__u64)seed ^ 0x9e3779b9U);
 __u64 k1 = 0x517cc1b727220a95ULL ^ ((__u64)spa << 16);
 return lapis_keyed_hash64(k0, k1, mac ^ ((__u64)spa << 32)) | (1ULL << 63);
}
/* A17-3: Keyed RST-cookie PRF supporting dual-secret rotation (secret[0] active, secret[1] prev). */
LP __u32 challenge_cookie_key(const __u64 key[2], const struct pkt *p, __u64 bucket)
{
 const __u64 w[4] = { (__u64)p->src | ((__u64)p->dst << 32),
  (__u64)p->sport | ((__u64)p->dport << 16), bucket, 0x4c41504953525354ULL };
 return (__u32)sip24_4w(key[0], key[1], w);
}
LP __u32 challenge_cookie(const struct lapis_cfg *c, const struct pkt *p, __u64 bucket)
{
 return challenge_cookie_key(c->secret[0], p, bucket);
}
#undef LP_SIPROUND
#undef LP_ROL64
#endif

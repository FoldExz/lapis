/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS 0.x Periodic bpf_timer state machine; one phase per callback (~1 ms apart).
 *
 *   ROTATE  bump epoch                       (window end)
 *   SUM     sum per-CPU counters of OLD bank, conservation check -> valid
 *   HLL0-4  per class: merge HLL registers, unique sources, new sources
 *   HH      merge per-CPU Space-Saving tables into `cand`
 *   DECIDE  Tier 2A macro guard (LAPIS-R+ via macro_eval_mask), mode_map, EV_WINDOW/EV_MODE
 *   MICRO   Tier 2B micro per-source LODA (v5-PerSrc-LODA), micro_src_policy, EV_MICRO_SRC
 *   BLOCK   heavy-hitter blocklist (ATTACK mode only; flat blocked map)
 *   REBAL   per-CPU budget slices from mode and demand (incl. LV_IPV4_FRAG)
 *   END     schedule next rotation on an absolute grid
 */
#ifndef LAPIS_TIMER_H
#define LAPIS_TIMER_H
#include "policy/pipeline.h"
#include "lapis/ml/math_lut.h"

#define GAP_NS 1000000ULL
/* A15-9: Strict-aliasing & alignment-safe zeroing (safe for alignment-1 struct hll_reg). */
#define ZERO_ARR(p) L_ZERO_OBJ(p)

static __always_inline struct tstate *ts_get(void)
{
	__u32 z = 0;
	return bpf_map_lookup_elem(&tstate, &z);
}
static __always_inline __u32 ncpu_of(const struct lapis_cfg *c)
{
	return c->ncpu > LAPIS_MAXCPU ? LAPIS_MAXCPU : c->ncpu;
}

struct win_scan_ctx { __u32 bank, ep, check_gen, busy, mixed; __u64 gen; };
static long win_scan_cb(__u32 cpu, void *vctx)
{
	struct win_scan_ctx *sc = vctx;
	__u32 z = 0, b = sc->bank & 1;
	cpu &= LAPIS_MAXCPU - 1;
	struct win_cpu_s *w = bpf_map_lookup_percpu_elem(&win_cpu, &z, cpu);
	if (!w) return 0;
#if defined(__BPF__) && !defined(__TARGET_ARCH_x86)
	/* The fence below orders a successful scan without fencing the busy path. */
	if (L_READ_ONCE(w->active[b])) {
#else
	if (L_LOAD_ACQ(w->active[b])) {
#endif
		sc->busy = 1;
		return 1;
	}
	L_BARRIER(w->active[b]);
	if (!sc->check_gen) return 0;
	struct bank_tag *tg = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
	if (!tg || L_READ_ONCE(tg->ep[b]) != sc->ep) return 0;
	if (L_READ_ONCE(w->mixed[b])) sc->mixed = 1;
	__u64 g = L_READ_ONCE(w->bank_gen[b]);
	if (g) {
		if (!sc->gen) sc->gen = g;
		else if (sc->gen != g) sc->mixed = 1;
	}
	return 0;
}

/* ROTATE (global subprog: verified once, isolated from async timer callback chain) */
__noinline int ph_rotate(struct tstate *ts, __u32 ncpu, __u64 now)
{
	if (!ts || !ncpu) return -1;
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	__u32 z = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return -1;
	__u32 cur_ep = L_READ_ONCE(e->epoch);
	__u64 cur_ws = L_READ_ONCE(e->ws_ns);
	__u32 next_bank = (cur_ep + 1) & 1;
	struct win_scan_ctx sc = {.bank = next_bank};
	bpf_loop(ncpu, win_scan_cb, &sc, 0);
	if (sc.busy) {
		/* A03-5: Cap busy retries at 16 to prevent livelock. */
		if (ts->ml_retry_pad[0] < 16U) {
			ts->ml_retry_pad[0]++;
			return 1;
		}
		ts->ml_retry_pad[0] = 0U;
		ts->valid = 0U;
		return -1;
	}
	ts->ml_retry_pad[0] = 0U;
	ts->ep_old = cur_ep;
	ts->ws_old = cur_ws;
	ts->we_old = now;
	ts->dt_ns = now > cur_ws ? now - cur_ws : 0;
	ml_on_rotate(cur_ep);
	L_RMW_ADD(e->seq, 1);
	L_WRITE_ONCE(e->ws_ns, now);
	L_RMW_ADD(e->epoch, 1);
	L_RMW_ADD(e->seq, 1);
	return 0;
}

/* SUM */
struct hctx { __u32 k, bank, ep, pos; __u64 k0, k1; };
static long sum_cpu_cb(__u32 cpu, void *vctx)
{
	struct hctx *h = vctx;
	__u32 z = 0, bank = h->bank & 1;
	cpu &= LAPIS_MAXCPU - 1;
	struct bank_tag *tg = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
	struct tstate *ts = ts_get();
	if (!tg || !ts || tg->ep[bank] != h->ep) return 0;
	__u32 bkey = bank;
	struct pc_bank *pb = bpf_map_lookup_percpu_elem(&pcb, &bkey, cpu);
	if (!pb) return 0;
	ts->seen++;
	ts->off_total += pb->off_total;
	ts->v6_off_pkts += pb->v6_off_pkts;
	ts->v6_off_bytes += pb->v6_off_bytes;
	ts->v6_pass_pkts += pb->v6_pass_pkts;
	ts->v6_drop_pkts += pb->v6_drop_pkts;
	ts->v6_ver_pkts += pb->v6_ver_pkts;
	if (pb->sketch_factor > 1) {
		ts->sampled_cpus++;
		if (pb->sketch_factor > ts->sketch_factor) ts->sketch_factor = pb->sketch_factor;
	}
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		struct cagg *a = &ts->c[k];
		a->off_pkts += pb->off_pkts[k]; a->off_bytes += pb->off_bytes[k]; a->off_unver += pb->off_unver[k];
		a->try_ += pb->try_[k]; a->ok_ += pb->ok_[k]; a->drops += pb->drops[k]; a->l4hit += pb->l4hit[k];
		a->off_ver += pb->off_ver[k];
		a->pass_ver += pb->pass_ver[k];
		if (k == C_TCP) {
			a->hs_ack_matched += pb->hs_ack_matched;
			a->raw[F_VS] += pb->tcp_syn;
		}
		/* A16-1: Weight per-CPU rebalancing by post-drop passed packets, not pre-drop floods. */
		a->cpu_pkts[cpu] = pb->off_pkts[k] > pb->drops[k] ? (pb->off_pkts[k] - pb->drops[k]) : 0ULL;
#pragma unroll
		for (int i = 0; i < 8; i++) a->szh[i] += pb->szh[k][i];
#pragma unroll
		for (int i = 0; i < 16; i++) a->sub[i] += pb->sub[k][i];
	}
	return 0;
}

L_GLOBAL int ph_sum(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{
	if (!ts || !c) return -1;
	if (now < ts->we_old) return -1;
	__u32 ep_old = ts->ep_old, bank = ts->ep_old & 1, ncpu = ncpu_of(c);
	__u32 z = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return -1;
	if (L_READ_ONCE(e->epoch) != ep_old + 1) return -1;
	struct win_scan_ctx sc = {.bank = bank, .ep = ep_old, .check_gen = 1};
	bpf_loop(ncpu, win_scan_cb, &sc, 0);
	if (sc.busy) {
		/* A03-5: Cap busy retries at 16 to avoid livelock; advance cleanly with valid=0. */
		if (ts->ml_retry_pad[0] < 16U) {
			ts->ml_retry_pad[0]++;
			return 1;
		}
		ZERO_ARR(&ts->c);
		ts->off_total = 0;
		ts->v6_off_pkts = ts->v6_off_bytes = ts->v6_pass_pkts = ts->v6_drop_pkts = ts->v6_ver_pkts = 0;
		ts->ml_retry_pad[0] = 0U;
		ts->generation_changed = 1U;
		ts->valid = 0U;
		return 0;
	}
	ts->ml_retry_pad[0] = 0U;
	ZERO_ARR(&ts->c);
	ts->off_total = 0;
	ts->v6_off_pkts = ts->v6_off_bytes = ts->v6_pass_pkts = ts->v6_drop_pkts = ts->v6_ver_pkts = 0;
	if (sc.mixed || (sc.gen && sc.gen != ts->window_gen_id)) {
		ts->generation_changed = 1;
		ts->valid = 0;
		return 0;
	}
	ts->prev_sampled = ts->sketch_factor > 1;
	ts->prev_hll_invalid = !ts->valid;
	ts->sketch_factor = ts->sampled_cpus = 0;
	ts->seen = 0;
	struct hctx h = { .bank = bank, .ep = ep_old };
	bpf_loop(ncpu, sum_cpu_cb, &h, 0);
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		ts->hll_pos[k] = 0;
		ts->hll_cpu_pos[k] = 0;
		ts->hll_su[k] = 0;
		ts->hll_sc[k] = 0;
		ts->hll_zu[k] = 0;
		ts->hll_zc[k] = 0;
	}
	__u64 sum = 0;
#pragma unroll
	for (int k = 0; k < C_N; k++) sum += ts->c[k].off_pkts;
	__u64 diff = sum > ts->off_total ? sum - ts->off_total : ts->off_total - sum;
	int conserved = diff == 0;
	int timing = ts->dt_ns >= c->window_ns / 2 && ts->dt_ns <= c->window_ns * 2;
	/* A03-1: Reflect v5 observation completeness in ts->valid once initial epoch completes (ep_old >= 2). */
	struct macro_scratch_buf *macro_sc = bpf_map_lookup_elem(&macro_scratch, &z);
	int obs_complete = (!macro_sc || !macro_sc->started || ts->ep_old <= 1U) ? 1 : (macro_sc->window_complete != 0U);
	ts->valid = conserved && timing && obs_complete;
	return 0;
}

/* HLL */
static __always_inline __u32 hll_from(__u64 S, __u32 zeros)
{
	__u64 E = S ? (755542ULL << 32) / S : 0;
	/* A16-13: Index LN_TAB[1024] explicitly instead of aliasing 1024->0 via & 1023. */
	if (E <= 2560 && zeros) {
		if (zeros == HLL_M)
			E = LN_TAB[HLL_M];
		else if (zeros < HLL_M)
			E = LN_TAB[zeros];
	}
	return E > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)E;
}

static __always_inline __u64 hll_pow32(__u32 r)
{
	if (r > 32) r = 32;
	return 1ULL << (32 - r);
}

struct hll_reg_max_ctx {
	const struct hll_reg *src;
	struct hll_reg *dst;
};

static long hll_reg_max_cb(__u32 j, void *vctx)
{
	struct hll_reg_max_ctx *m = vctx;
	if (j >= HLL_M) return 1;
	__u8 v = m->src->r[j], previous = m->dst->r[j];
	m->dst->r[j] = v > previous ? v : previous;
	return 0;
}

static long hll_cpu_cb(__u32 cpu, void *ctx)
{
	struct hctx *h = ctx;
	__u32 z = 0, bank = h->bank & 1, k = h->k, hi = bank * C_N + k;
	cpu &= LAPIS_MAXCPU - 1;
	struct bank_tag *tag = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
	if (!tag || tag->ep[bank] != h->ep) return 0;
	struct hll_reg *src = bpf_map_lookup_percpu_elem(&hll, &hi, cpu);
	struct hll_reg *dst = bpf_map_lookup_elem(&hll_cur, &k);
	if (!src || !dst) return 0;
	struct hll_reg_max_ctx rm = { .src = src, .dst = dst };
	bpf_loop(HLL_M, hll_reg_max_cb, &rm, 0);
	return 0;
}

struct hll_merge { struct hll_reg *cur, *prev; __u64 Su, Sc; };

static long hll_merge_cb(__u32 j, void *vctx)
{
	struct hll_merge *m = vctx;
	if (j >= HLL_M) return 1;
	__u8 cv = m->cur->r[j], uv = m->prev->r[j];
	if (uv < cv) uv = cv;
	__u32 ru = uv & 63, rc = cv & 63;
	m->Su += hll_pow32(ru) + ((__u64)(ru == 0) << 48);
	m->Sc += hll_pow32(rc) + ((__u64)(rc == 0) << 48);
	m->prev->r[j] = cv;
	return 0;
}

L_GLOBAL int ph_hll(struct tstate *ts, const struct lapis_cfg *c, __u32 k)
{
	if (!ts || !c || k >= C_N) return -1;
	__u32 k1 = k, k2 = k;
	struct hll_reg *cur = bpf_map_lookup_elem(&hll_cur, &k1);
	struct hll_reg *prev = bpf_map_lookup_elem(&hll_prev, &k2);
	if (!cur || !prev) return -1;
	ZERO_ARR(cur);
	struct hctx h = { .k = k, .bank = ts->ep_old & 1, .ep = ts->ep_old };
	bpf_loop(ncpu_of(c), hll_cpu_cb, &h, 0);
	struct hll_merge m = { .cur = cur, .prev = prev };
	bpf_loop(HLL_M, hll_merge_cb, &m, 0);
	const __u64 ZMASK = (1ULL << 48) - 1;
	__u32 ec = hll_from(m.Sc & ZMASK, (__u32)(m.Sc >> 48));
	__u32 eu = hll_from(m.Su & ZMASK, (__u32)(m.Su >> 48));
	__u32 ep = ts->prev_uniq[k];
	/* Under CPU overload sampling (sketch_factor > 1), pk_offered() performs 1/k packet-level
	 * sampling to bypass SipHash cost; ec is therefore an unscaled sampled-source lower bound
	 * (avoiding k-fold inflation of multi-packet flows) and new_src is suppressed to 0. */
	ts->c[k].uniq = ec;
	ts->c[k].new_src = !ts->prev_hll_invalid && !ts->prev_sampled &&
	                   ts->sketch_factor <= 1 && eu > ep ? eu - ep : 0;
	ts->prev_uniq[k] = ec;
	return 0;
}

struct hh_ss_ctx {
	struct tstate *ts;
	const struct ss_bank *sb;
	__u64 factor;
	__u64 k0, k1;
};

/* Space-Saving merge (C1-P1-1: keyed hash + min-(est-err) eviction on 8-probe saturation). */
L_GLOBAL int cand_add_h(struct tstate *ts, __u32 h, __u64 key, __u64 cnt, __u64 err)
{
	if (!ts) return 0;
	h &= (CAND_N - 1);
	__u32 min_i = h;
	__u32 min_v = 0xFFFFFFFFU;
#pragma clang loop unroll(disable)
	for (__u32 p = 0U; p < 8U; p++) {
		__u32 i = (h + p) & (CAND_N - 1);
		struct cand_ent *e = bpf_map_lookup_elem(&cand, &i);
		if (!e) return 0;
		if (e->key == key) {
			__u64 se = (__u64)e->est + cnt;
			__u64 sr = (__u64)e->err + err;
			e->est = se > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)se;
			e->err = sr > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)sr;
			return 0;
		}
		if (!e->key) {
			e->key = key;
			e->est = cnt > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)cnt;
			e->err = err > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)err;
			return 0;
		}
		__u32 v = e->est > e->err ? (e->est - e->err) : 0U;
		if (v < min_v) {
			min_v = v;
			min_i = i;
		}
	}
	__u64 new_v = cnt > err ? (cnt - err) : 0ULL;
	if (new_v > (__u64)min_v) {
		__u32 ei = min_i & (CAND_N - 1);
		struct cand_ent *e = bpf_map_lookup_elem(&cand, &ei);
		if (e) {
			e->key = key;
			e->est = cnt > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)cnt;
			e->err = err > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)err;
		}
	}
	ts->cand_over++;
	return 0;
}

static __always_inline void cand_add(struct tstate *ts, __u64 key, __u64 cnt, __u64 err)
{
	cand_add_h(ts, (__u32)(mix64(key) >> 40), key, cnt, err);
}

static long hh_ss_entry_cb(__u32 i, void *vctx)
{
	struct hh_ss_ctx *sc = vctx;
	if (i >= SS_SETS * SS_WAYS) return 1;
	if (sc->sb->e[i].cnt) {
		__u64 k = sc->sb->e[i].key;
		__u64 hv = cand_key_hash(sc->k0 ^ 0x43414E444848ULL, sc->k1, k);
		cand_add_h(sc->ts, (__u32)(hv >> 40), k,
		           (__u64)sc->sb->e[i].cnt * sc->factor,
		           (__u64)sc->sb->e[i].err * sc->factor);
	}
	return 0;
}

static long hh_cpu_cb(__u32 cpu, void *vctx)
{
	struct hctx *h = vctx;
	__u32 z = 0, bank = h->bank & 1;
	cpu &= LAPIS_MAXCPU - 1;
	struct bank_tag *tg = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
	if (!tg || tg->ep[bank] != h->ep) return 0;
	__u32 bkey = bank;
	struct pc_bank *pb = bpf_map_lookup_percpu_elem(&pcb, &bkey, cpu);
	struct ss_bank *sb = bpf_map_lookup_percpu_elem(&ss, &bkey, cpu);
	struct tstate *ts = ts_get();
	if (!sb || !ts) return 0;
	__u64 factor = (pb && pb->sketch_factor > 1) ? (__u64)pb->sketch_factor : 1ULL;
	struct hh_ss_ctx sctx = { .ts = ts, .sb = sb, .factor = factor, .k0 = h->k0, .k1 = h->k1 };
	bpf_loop(SS_SETS * SS_WAYS, hh_ss_entry_cb, &sctx, 0);
	return 0;
}

static long hh_reset_cb(__u32 i, void *vctx)
{
	(void)vctx;
	if (i >= CAND_N) return 1;
	struct cand_ent *e = bpf_map_lookup_elem(&cand, &i);
	if (e) { e->key = 0; e->est = 0; e->err = 0; }
	return 0;
}

struct hh_scan { struct tstate *ts; };

static long hh_scan_cb(__u32 i, void *vctx)
{
	struct hh_scan *sc = vctx;
	if (i >= CAND_N) return 1;
	struct cand_ent *e = bpf_map_lookup_elem(&cand, &i);
	if (!e || !e->key) return 0;
	__u32 k = (__u32)(e->key >> 56) - 1;
	if (k >= C_N) return 0;
	struct cagg *a = &sc->ts->c[k];
	__u32 v = e->est;
	if (sc->ts->sketch_factor > 1) v = e->est > e->err ? e->est - e->err : 0;
#pragma unroll
	for (int j = 0; j < 8; j++)
		if (v > a->top[j]) { __u32 t = a->top[j]; a->top[j] = v; v = t; }
	return 0;
}

static long prepare_bank_cb(__u32 idx, void *opaque)
{
	const struct hctx *ctx = opaque;
	__u32 cpu = ctx->k + idx;
	if (cpu >= ctx->pos || cpu >= LAPIS_MAXCPU) return 1;
	__u32 zero = 0, bank = ctx->bank & 1;
	struct win_cpu_s *win = bpf_map_lookup_percpu_elem(&win_cpu, &zero, cpu);
	struct bank_tag *tag = bpf_map_lookup_percpu_elem(&btag, &zero, cpu);
	if (!win || !tag || L_READ_ONCE(tag->ep[bank]) != ctx->ep ||
	    L_READ_ONCE(win->active[bank])) return 0;
	bank_zero(bank, cpu);
	L_WRITE_ONCE(win->bank_gen[bank], 0);
	L_WRITE_ONCE(win->mixed[bank], 0);
	L_BARRIER(tag->ep[bank]);
	L_WRITE_ONCE(tag->ep[bank], ctx->ep + 2);
	return 0;
}

static __noinline void prepare_bank_slice(struct tstate *ts, const struct lapis_cfg *c, __u32 slice_idx)
{
	if (!ts || !c) return;
	__u32 ncpu = ncpu_of(c);
	if (!ncpu) return;
	if (ncpu <= 16U && slice_idx > 0U) return;
	__u32 start = (ncpu <= 16U) ? 0U : ((ncpu * slice_idx) >> 2);
	__u32 end = (ncpu <= 16U) ? ncpu : ((ncpu * (slice_idx + 1U)) >> 2);
	if (end <= start) return;
	__u32 zero = 0;
	struct epoch_s *current = bpf_map_lookup_elem(&epoch, &zero);
	if (!current || L_READ_ONCE(current->epoch) != ts->ep_old + 1U) return;
	struct hctx h = { .k = start, .bank = ts->ep_old & 1U, .ep = ts->ep_old, .pos = end };
	bpf_loop(end - start, prepare_bank_cb, &h, 0);
}

/* DECIDE and REBAL still read the old bank's per-CPU counters. */
L_GLOBAL int prepare_old_bank(struct tstate *ts, const struct lapis_cfg *c)
{
	if (!ts || !c) return -1;
#pragma unroll
	for (__u32 slice = 0; slice < 4U; slice++)
		prepare_bank_slice(ts, c, slice);
	return 0;
}

L_GLOBAL int ph_hh(struct tstate *ts, const struct lapis_cfg *c)
{
	if (!ts || !c) return -1;
	ts->cand_over = 0;
	bpf_loop(CAND_N, hh_reset_cb, NULL, 0);
	struct hctx h = { .bank = ts->ep_old & 1, .ep = ts->ep_old,
	                  .k0 = c->secret[0][0], .k1 = c->secret[0][1] };
	bpf_loop(ncpu_of(c), hh_cpu_cb, &h, 0);
	struct hh_scan sc = { .ts = ts };
	bpf_loop(CAND_N, hh_scan_cb, &sc, 0);
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		struct cagg *a = &ts->c[k];
		__u32 s8 = 0;
#pragma unroll
		for (int j = 0; j < 8; j++) s8 += a->top[j];
		a->top1 = a->top[0]; a->top8 = s8;
	}
	return 0;
}

/* DECIDE (Tier 2A Macro Class Guard: LAPIS-R+ / macro_eval_mask) */
__noinline __u32 tclamp(__u64 v, __u32 hi) { return v > hi ? hi : (__u32)v; }

__noinline __u32 f_szmode(struct cagg *a)
{
	if (!a || !a->off_pkts) return 0;
	__u32 m = 0;
	for (int i = 0; i < 8; i++) m = a->szh[i] > m ? a->szh[i] : m;
	return tclamp((__u64)m * 1000 / a->off_pkts, 1000);
}

__noinline __u32 f_burst(struct cagg *a)
{
	if (!a) return 0;
	__u64 off = 0, d2 = 0;
	/* A03-12: Clamp shift < 32 and widen sub[i] to __u64 to prevent u32 >> sh UB. */
	__u32 sh = a->off_pkts >> 24 ? fls64(a->off_pkts) - 24 : 0;
	if (sh > 31U) sh = 31U;
	for (int i = 0; i < 16; i++) off += ((__u64)a->sub[i]) >> sh;
	if (!off) return 0;
	for (int i = 0; i < 16; i++) {
		__s64 d = (__s64)(((__u64)a->sub[i]) >> sh) * 16 - (__s64)off;
		d2 += (__u64)(d * d);
	}
	return tclamp(1000ULL * isqrt64(d2) / (4 * off), 32767);
}

/* Raw window telemetry metrics (for EV_WINDOW observability; never fed into ML). */
static __noinline int feat_calc_raw(struct tstate *ts, const struct lapis_cfg *c, __u32 k)
{
	if (!ts || !c || k >= C_N) return -1;
	struct mode_s *ms = mode_get(ts->policy_slot, k);
	if (!ms) return -1;
	struct cagg *a = &ts->c[k];
	/* A03-12: Guard dt > 0 and use overflow-safe macro_scale_pps(). */
	__u64 dt = ts->dt_ns ? ts->dt_ns : c->window_ns;
	if (!dt) dt = L_NS;
	__u64 off = a->off_pkts;
	__u64 pps = macro_scale_pps(off, dt), ppsu = macro_scale_pps(a->off_unver, dt);
	a->raw[F_PPS] = pps;
	a->raw[F_PPSU] = ppsu;
	a->raw[F_UNVR] = off ? tclamp(a->off_unver * 1000 / off, 1000) : 0;
	a->raw[F_VS] = a->try_ >= 8 ? tclamp(a->ok_ * 1000 / a->try_, 1000) : 1000;
	a->raw[F_NEWSRC] = macro_scale_pps((__u64)a->new_src, dt);
	a->raw[F_UNIQ] = a->uniq;
	a->raw[F_TOP1] = off ? tclamp((__u64)a->top1 * 1000 / off, 1000) : 0;
	a->raw[F_TOP8] = off ? tclamp((__u64)a->top8 * 1000 / off, 1000) : 0;
	a->raw[F_AVG] = off ? tclamp(a->off_bytes / off, 32767) : 0;

	__u64 base = c->floor_pps[k];
	if (ms->ncold >= 10 && ms->baseline_pps > base) base = ms->baseline_pps;
	if (!base) base = 1;
	a->raw[F_BASE] = pps > (~0ULL / 1000ULL) ? 0x7FFFFFFFU : tclamp(pps * 1000ULL / base, 0x7FFFFFFFU);
	a->raw[F_POOL] = c->l3_rate[k] ? (ppsu > (~0ULL / 1000ULL) ? 0x7FFFFFFFU : tclamp(ppsu * 1000ULL / c->l3_rate[k], 0x7FFFFFFFU)) : 0;
	a->raw[F_DROP] = off ? tclamp((__u64)a->drops * 1000 / off, 32767) : 0;
	a->raw[F_SZMODE] = f_szmode(a);
	a->raw[F_BURST] = f_burst(a);
	return 0;
}

static __noinline void emit_window(struct tstate *ts, const struct lapis_cfg *c, __u32 k,
                                   __u32 modes_eng, const struct macro_cls_state *st)
{
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) { ts->ev_drops++; return; }
	L_ZERO_OBJ(ev);
	struct cagg *a = &ts->c[k];
	ev->version = LAPIS_SCHEMA_VERSION;
	ev->type = EV_WINDOW;
	ev->cls = k;
	ev->valid = ts->valid;
	ev->mode = modes_eng & 0xff;
	ev->prev_mode = (modes_eng >> 8) & 0xff;
	ev->enforce = !!(c->flags & F_ENFORCE);
	ev->macro_engine = (__u8)((modes_eng >> 16) & 0xff);
	ev->detection_mode = c->detection_mode;
	ev->ml_ready = ts->ml_ready;
	ev->override_triggered = st ? st->diag.override_triggered : 0U;
	ev->micro_probation_cnt = ts->micro_probation_cnt;
	ev->micro_blocked_cnt = ts->micro_blocked_cnt;
	ev->macro_r_score = st ? st->diag.r_score : 0U;
	ev->macro_cusum = st ? st->diag.cusum : 0U;
	ev->epoch = ts->ep_old;
	ev->start_ns = ts->ws_old;
	ev->end_ns = ts->we_old;
	for (int i = 0; i < NFEAT; i++) ev->raw[i] = a->raw[i];
	ev->off_pkts = a->off_pkts;
	ev->off_unver = a->off_unver;
	ev->drops = a->drops;
	ev->off_ver = a->off_ver;
	ev->pass_ver = a->pass_ver;
	ev->hs_ack_matched = a->hs_ack_matched;
	ev->hs_ack_admitted = k == C_TCP ? a->ok_ : 0;
	ev->cb_ns = ts->cb_max_ns;
	ev->window_gen_id = ts->window_gen_id;
	ev->aux0 = ts->ev_drops;
	ev->aux1 = ts->cand_over;
	ev->sketch_factor = ts->sketch_factor > 1 ? ts->sketch_factor : 1;
	ev->sampled_cpus = ts->sampled_cpus;
	ev->sketch_history_sampled = ts->prev_sampled;
	ev->sketch_history_invalid = ts->prev_hll_invalid;
	bpf_ringbuf_submit(ev, 0);
}

static __noinline void macro_apply_modes(struct tstate *ts, const struct lapis_gen_bundle *b, __u64 now)
{
	if (!ts || !b) return;
	const struct lapis_cfg *c = &b->cfg;
	__u32 eng = c->macro_active_eng < MACRO_ENG_N ? c->macro_active_eng : MACRO_ENG_R_PLUS;
	const __u32 zero = 0;
	const struct micro_pop_state *pop = bpf_map_lookup_elem(&micro_pop_state, &zero);
	if (pop) ts->ml_ready = pop->loda.total_ref >= MICRO_WARMUP_MIN ? 1U : 0U;

#pragma clang loop unroll(disable)
	for (__u32 k = 0; k < C_N; k++) {
		feat_calc_raw(ts, c, k);
		struct mode_s *ms = mode_get(ts->policy_slot, k);
		if (!ms) continue;
		__u32 prev = ms->mode;
		__u32 idx = eng * C_N + k;
		struct macro_cls_state *st = bpf_map_lookup_elem(&macro_state, &idx);
		if (ts->valid) {
			__u32 next_mode = (st && st->mode < M_N) ? st->mode : M_NORMAL;
			if (next_mode != prev) {
				ms->mode = next_mode;
				ms->stable = 0;
				ms->since_epoch = ts->ep_old;
			}
			/* Update baseline_pps telemetry when calm. */
			if (prev == M_NORMAL && ms->mode == M_NORMAL && ts->c[k].raw[F_UNVR] < 600) {
				__u64 pps = ts->c[k].raw[F_PPS];
				if (pps >= ms->baseline_pps) ms->baseline_pps += (pps - ms->baseline_pps) / 8;
				else ms->baseline_pps -= (ms->baseline_pps - pps) / 8;
				if (ms->ncold < 1000) ms->ncold++;
			}
		} else if (st && st->diag.override_triggered) {
			/* Honor Universal Hard Capacity Saturation Override even on invalid/incomplete windows. */
			if (ms->mode != M_ATTACK) {
				ms->mode = M_ATTACK;
				ms->stable = 0;
				ms->since_epoch = ts->ep_old;
			}
		} else if (ts->invalid_run >= FAILSAFE_INVALID_WINDOWS && ms->mode < M_ATTACK) {
			ms->mode++;
			ms->stable = 0;
			ms->since_epoch = ts->ep_old;
			if (st) {
				st->mode = (__u8)ms->mode;
				st->calm = 0;
			}
		}
		emit_window(ts, c, k, ms->mode | (prev << 8) | (eng << 16), st);
		if (ms->mode != prev) {
			struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
			if (ev) {
				L_ZERO_OBJ(ev);
				ev->version = LAPIS_SCHEMA_VERSION;
				ev->type = EV_MODE;
				ev->cls = k;
				ev->valid = ts->valid;
				ev->mode = ms->mode;
				ev->prev_mode = prev;
				ev->macro_engine = (__u8)eng;
				ev->detection_mode = c->detection_mode;
				ev->ml_ready = ts->ml_ready;
				ev->override_triggered = st ? st->diag.override_triggered : 0U;
				ev->epoch = ts->ep_old;
				ev->end_ns = now;
				ev->enforce = !!(c->flags & F_ENFORCE);
				bpf_ringbuf_submit(ev, 0);
			} else ts->ev_drops++;
		}
	}
}

L_GLOBAL int ph_decide(struct tstate *ts, const struct lapis_gen_bundle *b, __u64 now)
{
	if (!ts || !b) return -1;
	/* ML-AUD-06: Apply rebaseline_seq synchronously before returning on generation_changed
	 * so macro state and v6_attack never split-brain with ph_micro's population reset. */
	{
		const __u32 zero = 0;
		struct macro_scratch_buf *sc = bpf_map_lookup_elem(&macro_scratch, &zero);
		if (sc && b->cfg.rebaseline_seq != sc->last_rebaseline_seq) {
			ts->v6_attack = 0;
			ts->v6_state = 0;
			if (ts->generation_changed) {
				sc->last_rebaseline_seq = b->cfg.rebaseline_seq;
				for (__u32 k = 0; k < C_N; k++) {
					struct macro_step_eng_ctx ectx = {
						.sc = sc, .cls = k, .eval_mask = 0U, .do_rebaseline = 1U,
					};
					bpf_loop(MACRO_ENG_N, macro_step_eng_cb, &ectx, 0);
				}
			}
		}
	}
	if (ts->generation_changed) return 0;
	ts->invalid_run = ts->valid ? 0 : ts->invalid_run == 0xffffffffU ? ts->invalid_run : ts->invalid_run + 1;
	macro_decide(ts, b);
	macro_apply_modes(ts, b, now);
	if (ts->valid) {
		__u64 dt = ts->dt_ns ? ts->dt_ns : b->cfg.window_ns;
		__u64 v6_unv_pkts = ts->v6_off_pkts > ts->v6_ver_pkts ? ts->v6_off_pkts - ts->v6_ver_pkts : 0ULL;
		__u64 v6_unv_pps = dt ? macro_scale_pps(v6_unv_pkts, dt) : 0ULL;
		/* AUD-MQ-02 & ML-AUD-05: Pure pre-action v6_attack trigger based strictly on
		 * unverified IPv6 saturation (>= l3_rate[C_UDP]), removing post-action drop-majority feedback. */
		int cond = (b->cfg.l3_rate[C_UDP] > 0 && v6_unv_pps >= b->cfg.l3_rate[C_UDP]);
		__u32 atk_streak = ts->v6_state >> 16;
		__u32 calm_streak = ts->v6_state & 0xffffU;
		if (!ts->v6_attack) {
			atk_streak = cond ? (atk_streak < 0xffffU ? atk_streak + 1 : 0xffffU) : 0;
			calm_streak = 0;
			if (atk_streak >= 2) {
				ts->v6_attack = 1;
				atk_streak = 0;
			}
		} else {
			atk_streak = 0;
			calm_streak = cond ? 0 : (calm_streak < 0xffffU ? calm_streak + 1 : 0xffffU);
			if (calm_streak >= 5) {
				ts->v6_attack = 0;
				calm_streak = 0;
			}
		}
		ts->v6_state = (atk_streak << 16) | calm_streak;
	}
	ts->windows++;
	return 0;
}

/* BLOCK (flat blocked LRU; zero copy across config slots) */
L_GLOBAL int block_key(const struct lapis_cfg *c, __u64 id, __u32 cls, __u64 now, __u8 reason)
{
	if (!c || cls >= C_N) return 0;
	if (cls == C_ARP) {
		if (is_gateway_mac(c, id)) return 0;
	} else if (c->gateway_ip && id == c->gateway_ip) return 0;
	struct skey key = { .id = id, .cls = cls };
	struct tstate *ts = ts_get();
	if (!ts) return 0;
	struct blocked_ent *be = bpf_map_lookup_elem(&blocked, &key);
	struct blocked_ent n = {}, old = {};
	if (be) {
		old.exp_ns = L_READ_ONCE(be->exp_ns);
		old.created_gen_id = L_READ_ONCE(be->created_gen_id);
		old.strikes = L_READ_ONCE(be->strikes);
		old.ttl_s = L_READ_ONCE(be->ttl_s);
		old.last_ns = L_READ_ONCE(be->last_ns);
		if (ts->rejected_gen_id && old.created_gen_id == ts->rejected_gen_id)
			L_ZERO_OBJ(&old);
	}
	int renew = now < old.exp_ns;
	if (renew) {
		n = old;
		__u64 want = now + (__u64)old.ttl_s * L_NS;
		if (old.exp_ns >= want) return 0;
		n.exp_ns = want;
	} else {
		if (old.exp_ns && now < old.exp_ns + (__u64)c->probation_s * L_NS) {
			n.strikes = old.strikes + 1;
			n.ttl_s = old.ttl_s * 2 > c->blockmax_s ? c->blockmax_s : old.ttl_s * 2;
		} else {
			n.strikes = 1;
			n.ttl_s = c->block0_s;
		}
		n.exp_ns = now + (__u64)n.ttl_s * L_NS;
		n.last_ns = now;
	}
	n.created_gen_id = ts->window_gen_id;
	if (be) {
		/* A15-4: Zero exp_ns before updating created_gen_id so blocked_expiry()
		 * can never pair a new created_gen_id with a stale exp_ns. */
		if (!renew || old.created_gen_id != n.created_gen_id) {
			L_WRITE_ONCE(be->exp_ns, 0ULL);
			L_BARRIER(be->created_gen_id);
			L_WRITE_ONCE(be->strikes, n.strikes);
			L_WRITE_ONCE(be->ttl_s, n.ttl_s);
			L_WRITE_ONCE(be->last_ns, n.last_ns);
			L_WRITE_ONCE(be->created_gen_id, n.created_gen_id);
		}
		L_BARRIER(be->exp_ns);
		L_WRITE_ONCE(be->exp_ns, n.exp_ns);
	} else if (bpf_map_update_elem(&blocked, &key, &n, BPF_NOEXIST)) {
		cnt_why(cls, W_FAILOPEN_FULL);
		return 0;
	}
	if (renew) return 0;
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (ev) {
		L_ZERO_OBJ(ev);
		ev->version = LAPIS_SCHEMA_VERSION;
		ev->type = EV_BLOCK;
		ev->cls = cls;
		ev->ip = id;
		ev->end_ns = now;
		ev->aux0 = n.strikes;
		ev->aux1 = n.ttl_s;
		ev->block_reason = reason;
		ev->enforce = !!(c->flags & F_ENFORCE);
		bpf_ringbuf_submit(ev, 0);
	} else ts->ev_drops++;
	return 1;
}

struct blk_ctx { struct tstate *ts; const struct lapis_cfg *c; __u64 now; __u32 thr[C_N]; __u32 nblk; };

static long blk_thr_cb(__u32 k, void *vctx)
{
	struct blk_ctx *bc = vctx;
	if (k >= C_N) return 1;
	struct mode_s *ms = mode_get(bc->ts->policy_slot, k);
	if (!ms || ms->mode != M_ATTACK || k == C_DNS || !bc->ts->valid) return 0;
	struct cagg *a = &bc->ts->c[k];
	__u64 dt = bc->ts->dt_ns ? bc->ts->dt_ns : bc->c->window_ns;
	if (!dt) dt = L_NS;
	__u64 window_packets = (__u64)bc->c->l3_rate[k] * (dt / L_NS) +
	                       ((__u64)bc->c->l3_rate[k] * (dt % L_NS)) / L_NS;
	__u64 fair = window_packets / (a->uniq ? a->uniq : 1);
	__u64 t = fair * bc->c->hh_mult;
	if (t < bc->c->hh_min_pkts[k]) t = bc->c->hh_min_pkts[k];
	bc->thr[k] = t > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)t;
	return 0;
}

static long blk_cand_cb(__u32 i, void *vctx)
{
	struct blk_ctx *bc = vctx;
	if (i >= CAND_N || bc->nblk >= 64) return 1;
	struct cand_ent *e = bpf_map_lookup_elem(&cand, &i);
	if (!e || !e->key) return 0;
	__u32 k = (__u32)(e->key >> 56) - 1;
	if (k >= C_N || !bc->thr[k] || e->est <= e->err ||
	    e->est - e->err <= bc->thr[k]) return 0;
	__u64 id = e->key & 0x00FFFFFFFFFFFFFFULL;
	bc->nblk += block_key(bc->c, id, k, bc->now, BLK_REASON_HH);
	return 0;
}

L_GLOBAL int ph_block(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{
	if (!ts || !c) return -1;
	struct blk_ctx bc = { .ts = ts, .c = c, .now = now, .nblk = 0 };
	bpf_loop(C_N, blk_thr_cb, &bc, 0);
	bpf_loop(CAND_N, blk_cand_cb, &bc, 0);
	return 0;
}

/* REBAL */
struct slice_rebal {
	struct tstate *ts;
	struct gcra_p limit;
	__u64 base, weight_sum;
	__u32 cls, index, ncpu, floor, idle_floor, remaining, assigned;
	__u32 ep_old, bank, is_v6, active_cpus, online_cpus, rem_left, start_cpu;
};

static __always_inline int cpu_active_weight(struct slice_rebal *ctx, __u32 cpu, __u64 *w_out)
{
	__u32 k = ctx->cls, z = 0U, bkey = ctx->bank & 1U;
	if (k >= C_N || cpu >= LAPIS_MAXCPU) return -1;
	struct bank_tag *tg = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
	if (!tg) return -1; /* offline / non-possible CPU in sparse mask (A19-1) */
	__u32 tep = L_READ_ONCE(tg->ep[bkey]);
	if (tep != ctx->ep_old && (ctx->is_v6 || tep != ctx->ep_old + 2U)) return 0; /* online but idle (A19-3) */
	__u64 pkts = 0ULL;
	if (ctx->is_v6) {
		/* A16-5: Rebalance IPv6 budgets using IPv6 passed packets, not IPv4 cpu_pkts. */
		struct pc_bank *pb = bpf_map_lookup_percpu_elem(&pcb, &bkey, cpu);
		pkts = pb ? L_READ_ONCE(pb->v6_pass_pkts) : 0ULL;
	} else {
		/* A16-1: cpu_pkts already excludes S1/S2 pre-dropped packets. */
		pkts = ctx->ts->c[k].cpu_pkts[cpu];
	}
	*w_out = pkts;
	return 1;
}

static long sum_slice_weight(__u32 cpu, void *opaque)
{
	struct slice_rebal *ctx = opaque;
	if (cpu >= LAPIS_MAXCPU) return 1;
	__u64 pkts = 0ULL;
	int st = cpu_active_weight(ctx, cpu, &pkts);
	if (st < 0) return 0;
	ctx->online_cpus++;
	if (st > 0) {
		ctx->active_cpus++;
		ctx->weight_sum += pkts + ctx->base;
	}
	return 0;
}

static long set_slice_share(__u32 cpu, void *opaque)
{
	struct slice_rebal *ctx = opaque;
	if (cpu >= LAPIS_MAXCPU) return 1;
	__u64 pkts = 0ULL;
	int st = cpu_active_weight(ctx, cpu, &pkts);
	if (st < 0) {
		ctx->ts->share[cpu] = 0U;
		return 0;
	}
	__u32 share = 0U;
	if (ctx->active_cpus > 0U) {
		/* Active CPUs share >=93.75% by weight; idle possible CPUs keep tiny idle_floor
		 * so waking CPUs never hit T_ns==0 blackhole while offline CPUs (st<0) get 0. */
		if (st > 0) {
			__u64 weight = pkts + ctx->base;
			__u64 total = ctx->weight_sum ? ctx->weight_sum : (__u64)ctx->active_cpus;
			share = ctx->floor + (__u32)(((__u64)ctx->remaining * weight) / total);
		} else {
			share = ctx->idle_floor;
		}
	} else if (ctx->online_cpus > 0U) {
		/* Completely idle window: split evenly across online/possible CPUs. */
		share = SHARE_ONE / ctx->online_cpus;
	}
	ctx->ts->share[cpu] = share;
	ctx->assigned += share;
	return 0;
}

/* A19-3: Distribute division remainder round-robin starting at epoch-rotated start_cpu. */
static long dist_slice_rem(__u32 step, void *opaque)
{
	struct slice_rebal *ctx = opaque;
	if (!ctx->rem_left || !ctx->ncpu) return 1;
	__u32 index = ((ctx->start_cpu + step) % ctx->ncpu) & (LAPIS_MAXCPU - 1U);
	if (ctx->ts->share[index] > 0U) {
		ctx->ts->share[index] += 1U;
		ctx->rem_left -= 1U;
		if (!ctx->rem_left) return 1;
	}
	return 0;
}

static __always_inline void set_slice_limit(struct slice *s, const struct gcra_p *g,
                                            __u32 share, __u64 gen_id)
{
	struct slice tmp;
	slice_calc(&tmp, g, share, SHARE_ONE);
	L_RMW_ADD(s->seq, 1);
	L_WRITE_ONCE(s->T_ns, tmp.T_ns);
	L_WRITE_ONCE(s->tau_ns, tmp.tau_ns);
	L_WRITE_ONCE(s->unlimited, tmp.unlimited);
	L_WRITE_ONCE(s->gen_id, gen_id);
	L_RMW_ADD(s->seq, 1);
}

static long write_slice(__u32 cpu, void *opaque)
{
	struct slice_rebal *ctx = opaque;
	if (cpu >= LAPIS_MAXCPU || !ctx->ncpu) return 1;
	struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &ctx->index, cpu);
	if (!s) return 0;
	__u32 denom = ctx->online_cpus ? ctx->online_cpus : ctx->ncpu;
	__u32 share = ctx->ts->generation_changed ? (SHARE_ONE / denom) : ctx->ts->share[cpu];
	set_slice_limit(s, &ctx->limit, share, ctx->ts->selected_gen_id);
	return 0;
}

__noinline int apply_slices(struct tstate *ts, const struct gcra_p *g,
                            __u32 k, __u32 lv, __u32 ncpu)
{
	if (!ts || !g || k >= C_N || lv >= LV_N || !ncpu || ncpu > LAPIS_MAXCPU) return 0;
	__u32 is_v6 = (lv == LV_IPV6_CTRL || lv == LV_IPV6_FRAG ||
	               lv == LV_IPV6_PTB || lv == LV_IPV6_L4) ? 1U : 0U;
	__u64 tot_pkts = is_v6 ? ts->v6_pass_pkts :
	                 (ts->c[k].off_pkts > ts->c[k].drops ? (ts->c[k].off_pkts - ts->c[k].drops) : 0ULL);
	struct slice_rebal ctx = {
		.ts = ts, .limit = *g, .base = tot_pkts / ncpu / 4 + 1,
		.cls = k, .index = (ts->policy_slot * C_N + k) * LV_N + lv,
		.ncpu = ncpu,
		.ep_old = ts->ep_old, .bank = ts->ep_old & 1U,
		.is_v6 = is_v6, .start_cpu = ts->ep_old % ncpu,
	};
	bpf_loop(ncpu, sum_slice_weight, &ctx, 0);
	if (!ts->generation_changed) {
		if (ctx.active_cpus > 0U) {
			__u32 idle_cpus = ctx.online_cpus > ctx.active_cpus ? (ctx.online_cpus - ctx.active_cpus) : 0U;
			__u32 idle_floor = (idle_cpus > 0U && ctx.online_cpus > 0U) ? (SHARE_ONE / (16U * ctx.online_cpus)) : 0U;
			if (idle_cpus > 0U && !idle_floor) idle_floor = 1U;
			__u32 pool = SHARE_ONE - idle_cpus * idle_floor;
			ctx.idle_floor = idle_floor;
			ctx.floor = pool / (4U * ctx.active_cpus);
			ctx.remaining = pool - ctx.active_cpus * ctx.floor;
		}
		bpf_loop(ncpu, set_slice_share, &ctx, 0);
		if (SHARE_ONE > ctx.assigned) {
			ctx.rem_left = SHARE_ONE - ctx.assigned;
			bpf_loop(ncpu, dist_slice_rem, &ctx, 0);
		}
	}
	bpf_loop(ncpu, write_slice, &ctx, 0);
	return 0;
}

static __noinline int rebal_one(struct tstate *ts, const struct lapis_cfg *c, __u32 k, __u32 lv)
{
	asm volatile("" : "+r"(k), "+r"(lv));
	if (!ts || !c || k >= C_N || lv >= LV_N) return 0;
	struct gcra_p g;
	if (lv == LV_L3) g = c->l3[k];
	else if (lv == LV_L4) g = c->l4[k];
	else if (lv == LV_DNSU && k == C_DNS) g = c->dns_unm;
	else if (lv == LV_ICMPE && k == C_ICMP) g = c->icmp_err;
	else if (lv == LV_ICMPU && k == C_ICMP) g = c->icmp_unpaired;
	else if ((lv == LV_CHAL || lv == LV_PROOF) && k == C_TCP) g = c->chal;
	else if (lv == LV_IPV4_FRAG && k == C_UDP) g = c->ipv4_frag;
	else if ((lv == LV_IPV6_CTRL && k == C_ICMP) || (lv == LV_IPV6_FRAG && k == C_UDP)) g = c->icmp_unpaired;
	else if (lv == LV_IPV6_PTB && k == C_ICMP) g = c->icmp_err;
	else if (lv == LV_IPV6_L4 && k == C_TCP) g = c->l4[C_TCP];
	else if (lv == LV_IPV6_L4 && k == C_UDP) {
		/* AUD-V6-L3: Tighten aggregate unverified IPv6 pool during v6_attack while keeping
		 * verified IPv6 (k == C_TCP) at full c->l4[C_UDP] headroom. */
		if (ts->v6_attack) {
			g = c->l3[C_UDP];
			l3_mode_limit(&g, c, M_ATTACK);
		} else {
			g = c->l4[C_UDP];
		}
	}
	else if (lv == LV_MGMT && k == C_TCP && c->mgmt.limit.T_ns) g = c->mgmt.limit;
	else return 0;
	if (lv == LV_L3) {
		struct mode_s *ms = mode_get(ts->policy_slot, k);
		l3_mode_limit(&g, c, ms ? L_READ_ONCE(ms->mode) : M_NORMAL);
	} else if (lv == LV_L4 && g.T_ns) {
		/* A16-4: Proportionally tighten LV_L4 (to 75%) when ver_overload drives M_ATTACK. */
		struct mode_s *ms = mode_get(ts->policy_slot, k);
		__u32 eng = c->macro_active_eng < MACRO_ENG_N ? c->macro_active_eng : MACRO_ENG_R_PLUS;
		__u32 idx = eng * C_N + k;
		struct macro_cls_state *st = bpf_map_lookup_elem(&macro_state, &idx);
		if (ms && L_READ_ONCE(ms->mode) == M_ATTACK && st && L_READ_ONCE(st->diag.ver_overload)) {
			__u64 burst = (gcra_burst_p(&g) * 750ULL) / 1000ULL;
			g.T_ns = (g.T_ns * 1000ULL + 749ULL) / 750ULL;
			g.tau_ns = (burst ? burst - 1ULL : 0ULL) * g.T_ns;
		}
	}
	if (cfg_shared_budget(c, k, lv)) {
		__u32 index = (ts->policy_slot * C_N + k) * LV_N + lv;
		struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &index, 0);
		if (s) set_slice_limit(s, &g, SHARE_ONE, ts->selected_gen_id);
		return 0;
	}
	return apply_slices(ts, &g, k, lv, ncpu_of(c));
}

L_GLOBAL int ph_rebal(struct tstate *ts, const struct lapis_cfg *c)
{
	if (!ts || !c) return -1;
#pragma clang loop unroll(disable)
	for (__u32 index = 0; index < C_N * LV_N; index++)
		rebal_one(ts, c, index / LV_N, index % LV_N);
	return 0;
}

/* END / dispatcher */
L_GLOBAL int ph_end(struct tstate *ts, const struct lapis_cfg *c, __u64 now, __u64 *delay)
{
	if (!ts || !c || !delay) return -1;
	__u64 next = ts->we_old + c->window_ns;
	*delay = next > now + GAP_NS ? next - now : GAP_NS;
	return 0;
}

static __always_inline int phase_generation(struct tstate *ts, const struct lapis_gen_bundle *b,
                                            const struct bundle_view *view, __u32 phase)
{
	if (phase == PH_ROTATE) {
		ts->window_gen_id = b->gen_id;
		ts->generation_changed = 0;
	} else if (b->gen_id != ts->window_gen_id) {
		ts->generation_changed = 1;
		ts->valid = 0;
	}
	ts->selected_gen_id = b->gen_id;
	ts->policy_slot = view->slot;
	ts->rejected_gen_id = view->rejected_gen;
	return !ts->generation_changed || phase >= PH_REBAL;
}

static __always_inline __u64 run_phase(struct tstate *ts, const struct lapis_gen_bundle *b,
                                       const struct bundle_view *view, __u32 ph, __u64 now)
{
	__u64 delay = GAP_NS;
	__u32 nxt = ph + 1;
	const struct lapis_cfg *c = &b->cfg;
	if (phase_generation(ts, b, view, ph)) {
		switch (ph) {
		case PH_ROTATE: {
			int rc = ph_rotate(ts, ncpu_of(c), now);
			if (rc) nxt = ph;
			delay = rc < 0 ? c->window_ns : c->settle_ns;
			break;
		}
		case PH_SUM:    if (ph_sum(ts, c, now)) nxt = ph; break;
		case PH_HLL0: case PH_HLL1: case PH_HLL2: case PH_HLL3: case PH_HLL4: ph_hll(ts, c, ph - PH_HLL0); break;
		case PH_HH:     ph_hh(ts, c); break;
		case PH_DECIDE: ph_decide(ts, b, now); break;
		case PH_MICRO:  ph_micro(ts, b, now); break;
		case PH_BLOCK:  ph_block(ts, c, now); break;
		case PH_REBAL:
			if (!ph_rebal(ts, c)) ts->last_rebal_gen_id = b->gen_id;
			prepare_old_bank(ts, c);
			break;
		default:        ph_end(ts, c, now, &delay); nxt = PH_ROTATE; break;
		}
	}
	ts->phase = nxt;
	return delay;
}

/* Separate constant-phase timer callbacks keep each verifier path & stack frame isolated. */
static int tick_rotate_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_sum_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll0_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll1_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll2_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll3_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll4_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hh_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_decide_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_micro_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_block_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_rebal_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_end_cb(void *map, __u32 *key, struct tctl *tc);

static __always_inline int tick_rotate(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ int r = ph_rotate(ts, ncpu_of(c), now); return r < 0 ? -1 : !r; }
static __always_inline int tick_sum(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ int r = ph_sum(ts, c, now); return r < 0 ? -1 : !r; }
static __always_inline int tick_hll0(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 0) < 0 ? -1 : 1; }
static __always_inline int tick_hll1(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 1) < 0 ? -1 : 1; }
static __always_inline int tick_hll2(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 2) < 0 ? -1 : 1; }
static __always_inline int tick_hll3(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 3) < 0 ? -1 : 1; }
static __always_inline int tick_hll4(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 4) < 0 ? -1 : 1; }
static __always_inline void tick_hh(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ (void)now; ph_hh(ts, c); }
static __always_inline void tick_block(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ ph_block(ts, c, now); }
static __always_inline void tick_rebal(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ (void)now; ph_rebal(ts, c); }

#define TICK_SETUP()                                                            \
	(void)map; (void)key;                                                   \
	struct bundle_view view = {};                                           \
	const struct lapis_gen_bundle *b = bundle_select(bpf_ktime_get_boot_ns(), &view); \
	struct tstate *ts = ts_get();                                           \
	if (!tc || !ts || !tc->running) return 0;                               \
	if (!b) {                                                               \
		if (bpf_timer_start(&tc->t, GAP_NS, 0)) tc->running = 0;        \
		return 0;                                                       \
	}                                                                       \
	if (b->cfg.flags & F_PASSIVE) { tc->running = 0; return 0; }            \
	const struct lapis_cfg *c = &b->cfg;                                    \
	__u64 t0 = bpf_ktime_get_boot_ns(), now = t0;

#define TICK_ADVANCE(next, delay)                                               \
	do {                                                                    \
		__u64 dur = bpf_ktime_get_boot_ns() - t0;                       \
		if (dur > ts->cb_max_ns) ts->cb_max_ns = dur;                   \
		if (bpf_timer_set_callback(&tc->t, next) ||                     \
		    bpf_timer_start(&tc->t, (delay), 0)) tc->running = 0;       \
		return 0;                                                       \
	} while (0)

#define TICK_CB(name, phase_id, next_phase, next, step)                         \
static int name(void *map, __u32 *key, struct tctl *tc)                         \
{                                                                               \
	TICK_SETUP();                                                           \
	__u64 delay = GAP_NS;                                                   \
	if (phase_generation(ts, b, &view, phase_id)) { step; }                 \
	ts->phase = next_phase;                                                 \
	TICK_ADVANCE(next, delay);                                              \
}

#define TICK_HLL_CB(name, step, phase_id, next, next_phase)                     \
static int name(void *map, __u32 *key, struct tctl *tc)                         \
{                                                                               \
	TICK_SETUP();                                                           \
	int done = phase_generation(ts, b, &view, phase_id) ? step(ts, c, now) : 1; \
	/* A03-5: Re-arm at PH_ROTATE on transient error instead of permanently killing timer. */ \
	if (done < 0) { ts->valid = 0; ts->phase = PH_ROTATE; TICK_ADVANCE(tick_rotate_cb, c->window_ns); } \
	if (!done) {                                                            \
		__u64 dur = bpf_ktime_get_boot_ns() - t0;                       \
		if (dur > ts->cb_max_ns) ts->cb_max_ns = dur;                   \
		if (bpf_timer_start(&tc->t, GAP_NS, 0)) tc->running = 0;        \
		return 0;                                                       \
	}                                                                       \
	ts->phase = next_phase;                                                 \
	TICK_ADVANCE(next, next_phase == PH_SUM ? c->settle_ns : GAP_NS);       \
}

TICK_HLL_CB(tick_rotate_cb, tick_rotate, PH_ROTATE, tick_sum_cb, PH_SUM)
TICK_HLL_CB(tick_sum_cb, tick_sum, PH_SUM, tick_hll0_cb, PH_HLL0)
TICK_HLL_CB(tick_hll0_cb, tick_hll0, PH_HLL0, tick_hll1_cb, PH_HLL1)
TICK_HLL_CB(tick_hll1_cb, tick_hll1, PH_HLL1, tick_hll2_cb, PH_HLL2)
TICK_HLL_CB(tick_hll2_cb, tick_hll2, PH_HLL2, tick_hll3_cb, PH_HLL3)
TICK_HLL_CB(tick_hll3_cb, tick_hll3, PH_HLL3, tick_hll4_cb, PH_HLL4)
TICK_HLL_CB(tick_hll4_cb, tick_hll4, PH_HLL4, tick_hh_cb, PH_HH)
TICK_CB(tick_hh_cb, PH_HH, PH_DECIDE, tick_decide_cb, tick_hh(ts, c, now))
TICK_CB(tick_decide_cb, PH_DECIDE, PH_MICRO, tick_micro_cb, (void)c; ph_decide(ts, b, now))
TICK_CB(tick_micro_cb, PH_MICRO, PH_BLOCK, tick_block_cb, (void)c; ph_micro(ts, b, now))
TICK_CB(tick_block_cb, PH_BLOCK, PH_REBAL, tick_rebal_cb, tick_block(ts, c, now))
TICK_CB(tick_rebal_cb, PH_REBAL, PH_END, tick_end_cb,
        tick_rebal(ts, c, now); prepare_old_bank(ts, c); ts->last_rebal_gen_id = b->gen_id)
TICK_CB(tick_end_cb, PH_END, PH_ROTATE, tick_rotate_cb, ph_end(ts, c, now, &delay))

#undef TICK_SETUP
#undef TICK_ADVANCE
#undef TICK_HLL_CB
#undef TICK_CB
#endif

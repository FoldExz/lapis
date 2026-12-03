/* Periodic bpf_timer state machine; one phase per callback (~1 ms apart) to bound
 * per-softirq execution time. The same run_phase() is driven synchronously by the test object.
 *
 *   ROTATE  bump epoch                       (window end)
 *   SUM     sum per-CPU counters of the OLD bank, conservation check -> valid
 *   HLL0-4  per class: merge HLL registers, unique sources, new sources vs previous window
 *   HH      merge per-CPU Space-Saving tables into the single `cand` table (timer is its only writer)
 *   DECIDE  features, LAPIS-R / LAPIS-M, mode controller, baseline, window events
 *   BLOCK   heavy-hitter blocklist (ATTACK mode only)
 *   A       LAPIS+A module (optional)
 *   REBAL   per-CPU budget slices from mode and demand
 *   END     schedule the next rotation on an absolute grid                                            */
#ifndef LAPIS_TIMER_H
#define LAPIS_TIMER_H
#include "pktpath.h"
#include "ln_tab.h"
#include "lapis_e13.h"
static __always_inline int run_pc_q14(const struct lapis_q14_mlp *m, const struct feat *enc, __u32 format);
#if LAPIS_ENABLE_PROPOSAL
struct lapis_prop_features;
static __always_inline int run_prop_q14(const struct lapis_prop_mlp *m, const struct lapis_prop_features *enc,
                                  __u32 format);
#define ML_PROP_Q14_CALL run_prop_q14
#endif
#define ML_FN static __noinline
#define ML_Q14_FN __noinline
#define ML_PC_Q14_CALL run_pc_q14
#include "lapis_ml.h"
#undef ML_PROP_Q14_CALL
#undef ML_PC_Q14_CALL
#undef ML_Q14_FN
#undef ML_FN

/* Linux 6.8 treats global BPF subprogram pointer arguments as writable.
 * Copy only the selected MLP into scratch so the verifier can check the
 * arithmetic once, while the published bank stays read-only. */
static __always_inline int run_pc_q14(const struct lapis_q14_mlp *m, const struct feat *enc, __u32 format)
{
	__u32 zero = 0;
	union ml_workspace *scratch = bpf_map_lookup_elem(&ml_scratch, &zero);
	if (!scratch || !m) return -1;
	__builtin_memcpy(&scratch->pc, m, sizeof(*m));
	return lapis_ml_q14(&scratch->pc, enc, format);
}

#if LAPIS_ENABLE_PROPOSAL
static __always_inline int run_prop_q14(const struct lapis_prop_mlp *m, const struct lapis_prop_features *enc,
                                  __u32 format)
{
	__u32 zero = 0;
	union ml_workspace *scratch = bpf_map_lookup_elem(&ml_scratch, &zero);
	if (!scratch || !m) return -1;
	__builtin_memcpy(&scratch->prop, m, sizeof(*m));
	return lapis_ml_prop_q14(&scratch->prop, enc, format);
}
#endif

#define GAP_NS 1000000ULL
#define ZERO_ARR(p) do { _Pragma("clang loop unroll(disable)") for (__u32 _i = 0; _i < sizeof(*(p)) / 8; _i++) ((volatile __u64 *)(p))[_i] = 0; } while (0)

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
	if (L_READ_ONCE(w->active[b])) {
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

#include "v3_capture_timer.h"

/* ROTATE */
static __noinline int ph_rotate(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{
	if (!ts || !c) return -1;
	__u32 z = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return -1;
	__u32 cur_ep = L_READ_ONCE(e->epoch);
	__u64 cur_ws = L_READ_ONCE(e->ws_ns);
	__u32 next_bank = (cur_ep + 1) & 1;
	struct win_scan_ctx sc = {.bank = next_bank};
	bpf_loop(ncpu_of(c), win_scan_cb, &sc, 0);
	if (sc.busy)
		return 1; /* Do not reuse a bank still owned by an earlier packet. */
	ts->ep_old = cur_ep;
	ts->ws_old = cur_ws;
	ts->we_old = now;
	ts->dt_ns = now > cur_ws ? now - cur_ws : 0;
	struct e13_timer_state *shadow = bpf_map_lookup_elem(&e13_timer, &z);
	__u64 *loss = bpf_map_lookup_elem(&e13_loss, &z);
	if (shadow && loss) {
		__u64 count = L_READ_ONCE(*loss);
		shadow->retired_loss = count;
		shadow->window_complete = shadow->started && shadow->tracked_epoch == cur_ep &&
		                          shadow->start_loss == count;
		shadow->start_loss = count;
		shadow->tracked_epoch = cur_ep + 1;
		shadow->started = 1;
	}
	v4_on_rotate(cur_ep);
	L_RMW_ADD(e->seq, 1);
	L_WRITE_ONCE(e->ws_ns, now);
	L_RMW_ADD(e->epoch, 1);
	L_RMW_ADD(e->seq, 1);

	return 0;
}

/* SUM */
struct hctx { __u32 k, bank, ep, pos; };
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
#if LAPIS_ENABLE_PROPOSAL
	ts->a_syn += pb->syn_cnt; ts->a_dns += pb->dns_cnt;
#endif
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		struct cagg *a = &ts->c[k];
		a->off_pkts += pb->off_pkts[k]; a->off_bytes += pb->off_bytes[k]; a->off_unver += pb->off_unver[k];
		a->try_ += pb->try_[k]; a->ok_ += pb->ok_[k]; a->drops += pb->drops[k]; a->l4hit += pb->l4hit[k];
		a->off_ver += pb->off_ver[k];
		a->pass_ver += pb->pass_ver[k];
		if (k == C_TCP) {
			a->hs_ack_matched += pb->hs_ack_matched;
			a->raw[F_VS] += pb->tcp_syn; /* scratch until feat_calc publishes raw features */
		}
		a->cpu_pkts[cpu] = pb->off_pkts[k];
#pragma unroll
		for (int i = 0; i < 8; i++) a->szh[i] += pb->szh[k][i];
#pragma unroll
		for (int i = 0; i < 16; i++) a->sub[i] += pb->sub[k][i];
	}
	return 0;
}

static __noinline int ph_sum(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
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
	if (sc.busy) return 1; /* Retry later; never read a bank with a live writer. */
	if (sc.mixed || (sc.gen && sc.gen != ts->window_gen_id)) {
		ts->generation_changed = 1;
		ts->valid = 0;
		return 0;
	}
	ZERO_ARR(&ts->c);
	ts->off_total = 0;
	ts->v6_off_pkts = ts->v6_off_bytes = ts->v6_pass_pkts = ts->v6_drop_pkts = ts->v6_ver_pkts = 0;
	ts->prev_sampled = ts->sketch_factor > 1;
	ts->prev_hll_invalid = !ts->valid;
	ts->sketch_factor = ts->sampled_cpus = 0;
#if LAPIS_ENABLE_PROPOSAL
	ts->a_syn = 0; ts->a_dns = 0;
#endif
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
	int conserved = diff == 0; /* quiescent banks require exact conservation */
	int timing = ts->dt_ns >= c->window_ns / 2 && ts->dt_ns <= c->window_ns * 2;
	ts->valid = conserved && timing;
	return 0;
}

/* HLL */
static __always_inline __u32 hll_from(__u64 S, __u32 zeros)
{
	__u64 E = S ? (755542ULL << 32) / S : 0;
	if (E <= 2560 && zeros && zeros <= HLL_M) E = LN_TAB[zeros & 1023];
	return E > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)E;
}

static __always_inline __u64 hll_pow32(__u32 r)
{
	if (r > 32) r = 32;
	return 1ULL << (32 - r);
}

#if LAPIS_ENABLE_PROPOSAL
#include "amod.h"   /* LAPIS+A: window-wide 9-feature model (needs hll_from/hll_pow32 above) */
#endif

static long hll_cpu_cb(__u32 cpu, void *ctx)
{
 struct hctx *h = ctx;
 __u32 z=0, bank=h->bank & 1, k=h->k, hi=bank*C_N+k;
 struct bank_tag *tag = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
 if (!tag || tag->ep[bank] != h->ep) return 0;
 struct hll_reg *src = bpf_map_lookup_percpu_elem(&hll, &hi, cpu);
 struct hll_reg *dst = bpf_map_lookup_elem(&hll_cur, &k);
 if (!src || !dst) return 0;
#pragma clang loop unroll(disable)
 for (__u32 j = 0; j < HLL_M; j++) {
	 __u32 index = j & (HLL_M - 1);
	 __u8 v = src->r[index], previous = dst->r[index];
	 dst->r[index] = v > previous ? v : previous;
 }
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

static __noinline int ph_hll(struct tstate *ts, const struct lapis_cfg *c, __u32 k)
{
	if (!ts || !c || k >= C_N) return -1;
	__u32 k1 = k, k2 = k;                           /* map keys live in their own slots, `k` stays a bounded register */
	struct hll_reg *cur = bpf_map_lookup_elem(&hll_cur, &k1);
	struct hll_reg *prev = bpf_map_lookup_elem(&hll_prev, &k2);
	if (!cur || !prev) return -1;
	ZERO_ARR(cur);
	struct hctx h = { .k = k, .bank = ts->ep_old & 1, .ep = ts->ep_old };
	bpf_loop(ncpu_of(c), hll_cpu_cb, &h, 0);
	/* Merge, estimate both sets, and advance the previous-window state in one
	 * bounded pass. Keeping these operations together avoids multiplying
	 * async-callback verifier states across four 1024-register loops. */
	struct hll_merge m = { .cur = cur, .prev = prev };
	bpf_loop(HLL_M, hll_merge_cb, &m, 0);
	const __u64 ZMASK = (1ULL << 48) - 1;
	__u32 ec = hll_from(m.Sc & ZMASK, (__u32)(m.Sc >> 48)), eu = hll_from(m.Su & ZMASK, (__u32)(m.Su >> 48)), ep = ts->prev_uniq[k];
	ts->c[k].uniq = ec;
	ts->c[k].new_src = !ts->prev_hll_invalid && !ts->prev_sampled &&
	                  ts->sketch_factor <= 1 && eu > ep ? eu - ep : 0;
	ts->prev_uniq[k] = ec;
#if LAPIS_ENABLE_PROPOSAL
	if (k == C_N - 1) ph_a_uniq(ts);                      /* all class registers of this window are now merged */
#endif
	return 0;
}

/* Space-Saving merge */
static __always_inline void cand_add(struct tstate *ts, __u64 key, __u32 cnt, __u32 err)
{
	__u32 h = (__u32)(mix64(key) >> 40) & (CAND_N - 1);
#pragma unroll
	for (int p = 0; p < 8; p++) {
		__u32 i = (h + p) & (CAND_N - 1);
		struct cand_ent *e = bpf_map_lookup_elem(&cand, &i);
		if (!e) return;
		if (e->key == key) { e->est += cnt; e->err += err; return; }
		if (!e->key) { e->key = key; e->est = cnt; e->err = err; return; }
	}
	ts->cand_over++;
}

static long hh_cpu_cb(__u32 cpu, void *vctx)
{
	struct hctx *h = vctx;
	__u32 z = 0, bank = h->bank & 1;
	struct bank_tag *tg = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
	if (!tg || tg->ep[bank] != h->ep) return 0;
	__u32 bkey = bank;
	struct ss_bank *sb = bpf_map_lookup_percpu_elem(&ss, &bkey, cpu);
	struct tstate *ts = ts_get();
	if (!sb || !ts) return 0;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < SS_SETS * SS_WAYS; i++)
		if (sb->e[i].cnt)
			cand_add(ts, sb->e[i].key, sb->e[i].cnt, sb->e[i].err);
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

static long prepare_bank_cb(__u32 cpu, void *opaque)
{
	const struct hctx *ctx = opaque;
	__u32 zero = 0, bank = ctx->bank & 1;
	struct win_cpu_s *win = bpf_map_lookup_percpu_elem(&win_cpu, &zero, cpu);
	struct bank_tag *tag = bpf_map_lookup_percpu_elem(&btag, &zero, cpu);
	/* CPUs without traffic in this window can lazily initialize the bank. */
	if (!win || !tag || L_READ_ONCE(tag->ep[bank]) != ctx->ep ||
	    L_READ_ONCE(win->active[bank])) return 0;
	bank_zero(bank, cpu);
	L_WRITE_ONCE(win->bank_gen[bank], 0);
	L_WRITE_ONCE(win->mixed[bank], 0);
	L_BARRIER(tag->ep[bank]);
	L_WRITE_ONCE(tag->ep[bank], ctx->ep + 2);
	return 0;
}

static __noinline int ph_hh(struct tstate *ts, const struct lapis_cfg *c)
{
	if (!ts || !c) return -1;
	ts->cand_over = 0;
	bpf_loop(CAND_N, hh_reset_cb, NULL, 0);
	struct hctx h = { .bank = ts->ep_old & 1, .ep = ts->ep_old };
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
	/* SUM, HLL and HH have finished consuming this retired bank. */
	__u32 zero = 0;
	struct epoch_s *current = bpf_map_lookup_elem(&epoch, &zero);
	if (current && L_READ_ONCE(current->epoch) == h.ep + 1)
		bpf_loop(ncpu_of(c), prepare_bank_cb, &h, 0);
	return 0;
}

/* DECIDE */
/* Each branchy computation is its own global function: the verifier checks it once and the caller sees one
 * scalar result. Inlining everything into one function exploded to 88k states on kernel 6.18. */
__noinline __u32 tclamp(__u64 v, __u32 hi) { return v > hi ? hi : (__u32)v; }

/* Rule-based detector (LAPIS-R): 0 normal, 1 suspect, 2 attack. relax=1 evaluates exit thresholds:
 * ">=" terms are halved, "<=" success terms move half-way to 1000 (hysteresis). */
static __always_inline __s32 rx_hi(__s32 t, int relax) { return (relax && t > 0) ? (__s32)((__u32)t / 2) : t; }
static __always_inline __s32 rx_lo(__s32 t, int relax) { return (relax && t >= 0) ? t + (__s32)((__u32)(1000 - t) / 2) : t; }

#define ML_GATE_CAP_UNVR_PM   150U   /* <= 15% unverified (>= 85% verified, incl. 90% QUIC) -> cap M_SUSPECT */
#define ML_GATE_SAFE_POOL_PM  600U   /* L3 unverified pool < 60% -> no pool exhaustion */
#define ML_GATE_SAFE_VS_PM    700U   /* verification success >= 70% */
#define ML_GATE_DNS_VS_PM     800U   /* DNS RFC 5452 match >= 80% */
#define ML_GATE_MIN_DWELL       3U   /* minimum epochs in current mode to suppress boundary flapping */

static __always_inline int l4_pressure(const struct cagg *a)
{
	/* An isolated drop or a small RSS imbalance is not aggregate pressure. */
	return a->l4hit >= 2 && a->l4hit * 100 >= a->off_pkts;
}

static __always_inline int sampled_calm(const struct tstate *ts, const struct cagg *a)
{
	return ts->sketch_factor > 1 && a->raw[F_UNVR] <= ML_GATE_CAP_UNVR_PM &&
	       a->raw[F_POOL] < ML_GATE_SAFE_POOL_PM && !l4_pressure(a);
}

/* Mode ceiling for legacy E13. These counters include legacy admission
 * observations and are only used by the controller. */
__noinline __u32 ml_safety_cap(struct cagg *a, __u32 floor_pps, __u32 l3_rate, __u32 k)
{
	if (!a || k >= C_N) return M_NORMAL;
	__u64 pps = a->raw[F_PPS];
	__u32 unvr = (__u32)a->raw[F_UNVR];
	__u32 pool = (__u32)a->raw[F_POOL];
	__u32 vs = (__u32)a->raw[F_VS];
	__u32 vs_min = (k == C_DNS) ? ML_GATE_DNS_VS_PM : ML_GATE_SAFE_VS_PM;
	int no_exhaustion = (!l3_rate || pool < ML_GATE_SAFE_POOL_PM) && !l4_pressure(a);
	return lapis_e13_cap(pps, floor_pps, unvr, vs, vs_min, no_exhaustion);
}

static __noinline __u32 rule_level(const struct lapis_cfg *c, struct tstate *ts, __u32 cls, __u32 relax)
{
	if (!c || !ts || cls >= C_N) return 0;
	const struct cagg *a = &ts->c[cls];
	__u64 pps = a->raw[F_PPS];
	__u32 ratio = (__u32)a->raw[F_BASE], vs = (__u32)a->raw[F_VS], pool = (__u32)a->raw[F_POOL];
	/* A sampled, largely verified increase with spare capacity can establish
	 * a new baseline. The old baseline alone cannot keep that class in ATTACK. */
	if (sampled_calm(ts, a)) ratio = 0;
	const struct rule_cfg *r = &c->rule[cls];
	__u32 fl = relax ? c->floor_pps[cls] / 2 : c->floor_pps[cls];
	__s32 ar = rx_hi(r->atk_ratio_pm, relax), sr = rx_hi(r->sus_ratio_pm, relax);
	__s32 av = rx_lo(r->atk_vs_pm, relax), sv = rx_lo(r->sus_vs_pm, relax);
	__s32 ap = rx_hi(r->atk_pool_pm, relax), sp = rx_hi(r->sus_pool_pm, relax);
	int vr = ar >= 0 && (__s32)ratio >= ar, vv = av >= 0 && (__s32)vs <= av, vp = ap >= 0 && (__s32)pool >= ap;
	int atk;
	if (cls == C_TCP)      atk = vr && vv;                  /* pps >= max(floor, 4 x baseline) AND success low */
	else if (cls == C_DNS) atk = pps >= fl && vv;           /* UNMATCHED mass: success low and enough volume */
	else                   atk = pps >= fl && (vp || vr);   /* pool saturation or large deviation */
	if (atk) return 2;
	int sr_ = sr >= 0 && (__s32)ratio >= sr, sv_ = sv >= 0 && (__s32)vs <= sv, sp_ = sp >= 0 && (__s32)pool >= sp;
	int sus;
	if (cls == C_DNS) sus = sv_;
	else if (cls == C_TCP) sus = sr_ || sv_;
	else sus = sp_ || sr_;
	return sus ? 1 : 0;
}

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
	__u32 sh = a->off_pkts >> 24 ? fls64(a->off_pkts) - 24 : 0;
	if (sh > 40) sh = 40;
	for (int i = 0; i < 16; i++) off += a->sub[i] >> sh;
	if (!off) return 0;
	for (int i = 0; i < 16; i++) {
		__s64 d = (__s64)(a->sub[i] >> sh) * 16 - (__s64)off;
		d2 += (__u64)(d * d);
	}
	return tclamp(1000ULL * isqrt64(d2) / (4 * off), 32767);
}

/* Per-class E13 evidence features: raw counters for telemetry, encoded u16 vector for models. */
static __noinline int feat_calc(struct tstate *ts, const struct lapis_cfg *c, __u32 k, __u32 format)
{
	if (!ts || !c || k >= C_N) return -1;
	struct mode_s *ms = mode_get(ts->policy_slot, k);
	if (!ms) return -1;
	struct cagg *a = &ts->c[k];
	struct feat *e = &a->enc;
	__u64 dt = ts->dt_ns ? ts->dt_ns : c->window_ns;
	__u64 off = a->off_pkts;
	__u64 pps = off * L_NS / dt, ppsu = a->off_unver * L_NS / dt;
	a->raw[F_PPS] = pps;
	a->raw[F_PPSU] = ppsu;
	e->f[F_PPS] = q_log2(tclamp(pps, 0xFFFFFFFFU));
	e->f[F_PPSU] = q_log2(tclamp(ppsu, 0xFFFFFFFFU));
	a->raw[F_UNVR] = e->f[F_UNVR] = off ? tclamp(a->off_unver * 1000 / off, 1000) : 0;

	__u32 vs = a->try_ >= 8 ? tclamp(a->ok_ * 1000 / a->try_, 1000) : 1000;
	e->f[F_VS] = k != C_TCP ? vs : off ? tclamp(a->raw[F_VS] * 1000 / off, 1000) : 0;
	a->raw[F_VS] = vs;
	a->raw[F_NEWSRC] = (__u64)a->new_src * L_NS / dt;
	e->f[F_NEWSRC] = q_log2(tclamp(a->raw[F_NEWSRC], 0xFFFFFFFFU));
	a->raw[F_UNIQ] = a->uniq;
	e->f[F_UNIQ] = q_log2(tclamp((__u64)a->uniq * L_NS / dt, 0xFFFFFFFFU));
	a->raw[F_TOP1] = e->f[F_TOP1] = off ? tclamp((__u64)a->top1 * 1000 / off, 1000) : 0;
	a->raw[F_TOP8] = e->f[F_TOP8] = off ? tclamp((__u64)a->top8 * 1000 / off, 1000) : 0;
	a->raw[F_AVG] = e->f[F_AVG] = off ? tclamp(a->off_bytes / off, 32767) : 0;

	__u64 base = c->floor_pps[k];
	if (ms->ncold >= 10 && ms->baseline_pps > base) base = ms->baseline_pps;
	if (!base) base = 1;
	__u32 ratio = tclamp(pps * 1000 / base, 0x7FFFFFFFU);
	__u32 pool = c->l3_rate[k] ? tclamp(ppsu * 1000 / c->l3_rate[k], 0x7FFFFFFFU) : 0;
	a->raw[F_BASE] = ratio;
	a->raw[F_POOL] = pool;
	e->f[F_BASE] = q_log2(ratio);
	e->f[F_POOL] = q_log2(pool);
	a->raw[F_DROP] = off ? tclamp((__u64)a->drops * 1000 / off, 32767) : 0;
	a->raw[F_SZMODE] = e->f[F_SZMODE] = format & ML_E13_ABLATED ? 0 : f_szmode(a);
	a->raw[F_BURST] = e->f[F_BURST] = format & ML_E13_ABLATED ? 0 : f_burst(a);
	e->f[F_DROP] = e->f[14] = e->f[15] = 0;
	if (format == ML_E13_FORMAT5) {
		*e = (struct feat){};
		e->f[14] = ML_E13_FORMAT5;
	}
	return 0;
}

static __noinline void emit_window(struct tstate *ts, const struct lapis_cfg *c, __u32 k, __u32 modes, __u32 sel)
{
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) { ts->ev_drops++; return; }
	struct cagg *a = &ts->c[k];
	ev->abi = LAPIS_ABI; ev->type = EV_WINDOW; ev->cls = k; ev->valid = ts->valid;
	ev->mode = modes & 0xff; ev->prev_mode = modes >> 8; ev->enforce = !!(c->flags & F_ENFORCE); ev->model_sel = sel;
	ev->epoch = ts->ep_old; ev->start_ns = ts->ws_old; ev->end_ns = ts->we_old;
	for (int i = 0; i < NFEAT; i++) ev->raw[i] = a->raw[i];
	for (int i = 0; i < 16; i++) ev->enc[i] = a->enc.f[i];
	ev->enc[14] = a->enc.f[14] ? a->enc.f[14] : ML_E13_P2;
	ev->off_pkts = a->off_pkts; ev->off_unver = a->off_unver; ev->drops = a->drops;
	ev->off_ver = a->off_ver; ev->pass_ver = a->pass_ver;
	ev->hs_ack_matched = a->hs_ack_matched; ev->hs_ack_admitted = k == C_TCP ? a->ok_ : 0;
	ev->cb_ns = ts->cb_max_ns; ev->window_gen_id = ts->window_gen_id;
	ev->aux0 = ts->ev_drops; ev->aux1 = ts->cand_over;
	ev->sketch_factor = ts->sketch_factor > 1 ? ts->sketch_factor : 1;
	ev->sampled_cpus = ts->sampled_cpus;
	ev->sketch_history_sampled = ts->prev_sampled;
	ev->sketch_history_invalid = ts->prev_hll_invalid;
	bpf_ringbuf_submit(ev, 0);
}

/* Mode controller: step up at most one level per window, enforce class PPS floor, require 5 calm
 * windows with hysteresis to step down, and allow hard pool/L4 saturation override. Invalid windows hold state. */
static __noinline int mode_step(struct tstate *ts, const struct lapis_cfg *c, __u32 k, __u32 raw, __u32 stay)
{
	if (!ts || !c || k >= C_N) return -1;
	struct mode_s *ms = mode_get(ts->policy_slot, k);
	if (!ms) return -1;
	struct cagg *a = &ts->c[k];
	__u64 pps = a->raw[F_PPS];
	__u32 pool = (__u32)a->raw[F_POOL], prev = ms->mode;
	/* Retain one unit of evidence across a single quiet window. The pinned field
	 * keeps its ABI name, and the configured threshold still counts full windows. */
	__u32 limit = (c->escalate_windows ? c->escalate_windows : 1) * 2;
	__u32 debt = ms->streak_atk;
	if (raw == M_ATTACK && pps >= c->floor_pps[k])
		debt = debt >= limit - 2 ? limit : debt + 2;
	else if (debt)
		debt--;
	ms->streak_atk = debt;
	__u32 lvl = raw;
	if (lvl == M_ATTACK && (debt < limit || pps < c->floor_pps[k])) lvl = M_SUSPECT;
	__u32 target = lvl > prev + 1 ? prev + 1 : lvl;               /* step up at most one level per window */
	if (target > prev) { ms->mode = target; ms->stable = 0; ms->since_epoch = ts->ep_old; }
	else if (lvl < prev) {
		if (stay >= prev) ms->stable = 0;                         /* exit thresholds not yet met */
		else if (++ms->stable >= 5) { ms->mode = prev - 1; ms->stable = 0; ms->since_epoch = ts->ep_old; }   /* hysteresis exit after 5 calm windows */
	} else ms->stable = 0;
	if (pps >= c->floor_pps[k] && ((c->l3_rate[k] && pool >= 950) || l4_pressure(a))) {
		if (ms->mode != M_ATTACK) ms->since_epoch = ts->ep_old;
		ms->mode = M_ATTACK;
		ms->stable = 0;
	}
	if (prev == M_NORMAL && ms->mode == M_NORMAL && !raw &&
	    a->raw[F_UNVR] < 600 && (ts->sketch_factor <= 1 || sampled_calm(ts, a))) {
		if (pps >= ms->baseline_pps) ms->baseline_pps += (pps - ms->baseline_pps) / 8;     /* EWMA alpha 1/8 */
		else ms->baseline_pps -= (ms->baseline_pps - pps) / 8;
		if (ms->ncold < 1000) ms->ncold++;
	}
	return 0;
}

static __always_inline int predict_class(const struct lapis_ml_bank *ml, __u32 k, __u32 sel, struct cagg *a)
{
	if (!ml || !a || k >= C_N) return -1;
	if (ml->per_class[k].dt.reserved & ML_E13_P2)
		return lapis_ml_predict(ml, k, sel, &a->enc);
	__u16 vs = a->enc.f[F_VS], uniq = a->enc.f[F_UNIQ];
	if (k == C_TCP) a->enc.f[F_VS] = 0;
	a->enc.f[F_UNIQ] = q_log2(a->uniq);
	a->enc.f[F_BASE] = tclamp(a->raw[F_BASE], 32767);
	a->enc.f[F_POOL] = tclamp(a->raw[F_POOL], 32767);
	int score = lapis_ml_predict(ml, k, sel, &a->enc);
	a->enc.f[F_VS] = vs;
	a->enc.f[F_UNIQ] = uniq;
	a->enc.f[F_BASE] = q_log2(a->raw[F_BASE]);
	a->enc.f[F_POOL] = q_log2(a->raw[F_POOL]);
	return score;
}

static __noinline int decide_class_mode(struct tstate *ts, const struct lapis_gen_bundle *b, __u32 k, __u64 now)
{
	if (!ts || !b || k >= C_N) return -1;
	const __u32 v4z = 0;
	const struct v4_ctrl_cfg *vc = bpf_map_lookup_elem(&v4_ctrl, &v4z);
	if (vc && vc->enforce_enable) return 0;
	const struct lapis_cfg *c = &b->cfg;
	struct mode_s *ms = mode_get(ts->policy_slot, k);
	if (!ms) return -1;
	asm volatile("" : "+r"(k));
	if (k >= C_N) return -1;
	struct cagg *a = &ts->c[k];
	__u32 prev = ms->mode, sel = c->model_sel[k], raw, stay;
	if (sel > LAPIS_MODEL_MAX || !ts->valid ||
	    (!LAPIS_ENABLE_PROPOSAL && (c->flags & F_ENFORCE))) sel = 0;
	if (b->ml.per_class[k].dt.reserved == ML_E13_FORMAT5 && sel <= 3) sel = 0;
	int pred = -1;
#if LAPIS_ENABLE_PROPOSAL
	if (sel >= 4) {                                        /* proposal: one window-wide verdict, mapped to this class */
		if (ts->a_pred >= 0) pred = ts->a_pred == (int)(k + 1) ? 1000 : 0;
	} else
#endif
	if (sel) pred = predict_class(&b->ml, k, sel, a);
	if (pred >= 0) {
		raw = lapis_e13_level(pred, 0);
		stay = lapis_e13_level(pred, 1);
		int sampled = ts->sketch_factor > 1 || ts->prev_sampled || ts->prev_hll_invalid;
		if (sel <= 3) {
			__u32 cap = ml_safety_cap(a, c->floor_pps[k], c->l3_rate[k], k);
			__u32 dwell = (ms->since_epoch && ts->ep_old >= ms->since_epoch)
				? (ts->ep_old - ms->since_epoch) : ML_GATE_MIN_DWELL;
			__u32 vs_min = (k == C_DNS) ? ML_GATE_DNS_VS_PM : ML_GATE_SAFE_VS_PM;
			__u32 corroboration = 0;
			if (sampled || (raw == M_ATTACK && cap == M_ATTACK) ||
			    (prev == M_NORMAL && raw == M_SUSPECT && dwell < ML_GATE_MIN_DWELL))
				corroboration = rule_level(c, ts, k, 0);
			if (sampled) {
				/* Sampled source evidence can raise suspicion. Escalation requires
				 * corroboration from rules that use complete offered counters. */
				if (raw == M_ATTACK && corroboration < M_ATTACK) raw = M_SUSPECT;
				if (corroboration > raw) raw = corroboration;
				stay = rule_level(c, ts, k, 1);
			} else if (raw == M_ATTACK && cap == M_ATTACK && corroboration < M_SUSPECT) {
				int pressure = (c->l3_rate[k] && a->raw[F_POOL] >= ML_GATE_SAFE_POOL_PM) ||
					a->raw[F_VS] < vs_min || l4_pressure(a);
				if (!pressure) raw = M_SUSPECT;
			}
			if (raw > cap) raw = cap;
			if (stay > cap) stay = cap;
			if (prev == M_NORMAL && raw == M_SUSPECT && dwell < ML_GATE_MIN_DWELL &&
			    corroboration < M_SUSPECT) {
				raw = M_NORMAL;
			} else if (prev > M_NORMAL && cap >= prev) {
				if (dwell < ML_GATE_MIN_DWELL && stay < prev) {
					stay = prev;
				} else if (!sampled && prev == M_ATTACK && stay < M_ATTACK &&
				           rule_level(c, ts, k, 1) >= M_ATTACK) {
					stay = M_ATTACK;
				}
			}
		} else if (sampled) {
			/* Sampled source evidence can raise suspicion. Escalation requires
			 * corroboration from rules that use complete offered counters. */
			__u32 corroboration = rule_level(c, ts, k, 0);
			if (raw == M_ATTACK && corroboration < M_ATTACK) raw = M_SUSPECT;
			if (corroboration > raw) raw = corroboration;
			stay = rule_level(c, ts, k, 1);
		}
	} else {                                               /* LAPIS-R (also the fallback when no model is deployed) */
		sel = 0;
		raw = rule_level(c, ts, k, 0);
		stay = rule_level(c, ts, k, 1);
	}
	if (ts->valid) mode_step(ts, c, k, raw, stay);
	else if (ts->invalid_run >= FAILSAFE_INVALID_WINDOWS && ms->mode < M_ATTACK) {   /* watchdog: blind, assume the worst */
		ms->mode++; ms->stable = 0; ms->since_epoch = ts->ep_old;
	}
	emit_window(ts, c, k, ms->mode | (prev << 8), sel);
	if (ms->mode != prev) {
		struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
		if (ev) {
			__builtin_memset(ev, 0, sizeof(*ev));
			ev->abi = LAPIS_ABI; ev->type = EV_MODE; ev->cls = k; ev->valid = ts->valid; ev->mode = ms->mode;
			ev->prev_mode = prev; ev->epoch = ts->ep_old; ev->end_ns = now; ev->enforce = !!(c->flags & F_ENFORCE);
			bpf_ringbuf_submit(ev, 0);
		} else ts->ev_drops++;
	}
	return 0;
}

struct e13_merge_ctx {
	struct e13_counts *merged;
	__u64 start_ns;
	__u32 key, epoch;
};

static long e13_merge_cpu(__u32 cpu, void *opaque)
{
	struct e13_merge_ctx *ctx = opaque;
	struct e13_counts *dst = ctx->merged;
	const struct e13_counts *src = bpf_map_lookup_percpu_elem(&e13_offered, &ctx->key, cpu);
	if (!src || !src->offered || src->epoch != ctx->epoch || src->start_ns != ctx->start_ns)
		return 0;
	if (src->incomplete) goto incomplete;
	dst->offered += src->offered;
	dst->structural += src->structural;
	dst->bytes_clipped += src->bytes_clipped;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < E13_SOURCES; i++) {
		const struct e13_source *s = &src->src[i];
		if (!s->count) break;
		if (!e13_source_add(dst, s->id, s->count)) goto incomplete;
	}
	return 0;
incomplete:
	dst->incomplete = 1;
	return 1;
}

static __noinline void e13_top(const struct e13_counts *v, struct lapis_e13_observation *o)
{
	/* Insert each exact count into a running descending top eight. */
	__u32 top[8] = {};
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < E13_SOURCES; i++) {
		__u32 count = v->src[i].count;
		if (!count) break;
#pragma unroll
		for (__u32 j = 0; j < 8; j++) {
			__s64 mask = (__s64)top[j] - count;
#ifdef __bpf__
			asm volatile("%0 s>>= 63" : "+r"(mask));
#else
			mask >>= 63;
#endif
			__u32 swap = (top[j] ^ count) & (__u32)mask;
			top[j] ^= swap;
			count ^= swap;
		}
	}
	o->top1 = top[0];
	o->top8 = top[0] + top[1] + top[2] + top[3] + top[4] + top[5] + top[6] + top[7];
}

static __noinline void e13_shadow(struct tstate *ts, const struct lapis_gen_bundle *b, __u32 k)
{
	const __u32 zero = 0;
	if (!ts || !b || k >= C_N) return;
	struct e13_timer_state *s = bpf_map_lookup_elem(&e13_timer, &zero);
	const __u64 *loss = bpf_map_lookup_elem(&e13_loss, &zero);
	if (!s || !loss) return;
	struct e13_history *h = &s->history[k];
	const struct lapis_cfg *c = &b->cfg;
	if (h->gen != b->gen_id || h->epoch + 1 != ts->ep_old)
		h->windows = 0;
	h->epoch = ts->ep_old;
	h->gen = b->gen_id;
	struct cagg *a = &ts->c[k];
	if (!ts->valid || !s->window_complete || s->tracked_epoch != ts->ep_old + 1 ||
	    s->retired_loss != L_READ_ONCE(*loss) || a->off_pkts > 0xffffffffU || !c->l3_rate[k]) {
		h->windows = 0;
		return;
	}

	struct e13_counts *v = &s->merged;
	__builtin_memset(v, 0, sizeof(*v));
	if (a->off_pkts) {
		struct e13_merge_ctx ctx = {
			.merged = v, .start_ns = ts->ws_old, .key = (ts->ep_old & 1) * C_N + k,
			.epoch = ts->ep_old,
		};
		bpf_loop(ncpu_of(c), e13_merge_cpu, &ctx, 0);
	}
	if (v->incomplete || v->offered != a->off_pkts) {
		h->windows = 0;
		return;
	}
	const __u64 current_q14 = v->offered << 14;
	if (h->windows >= 31 && v->offered >= 128 && c->model_sel[k] <= 3) {
		struct lapis_e13_observation obs = {
			.offered = v->offered, .structural = v->structural, .bytes_clipped = v->bytes_clipped,
			.duration_ns = ts->dt_ns, .baseline_q14 = h->baseline_q14,
			.l3_rate = c->l3_rate[k], .coverage = E13_COMPLETE,
		};
		e13_top(v, &obs);
		int encoded = lapis_e13_encode(&a->enc, &obs);
		a->enc.f[14] = ML_E13_FORMAT5;
		if (!encoded) {
			__u32 sel = c->model_sel[k];
			int score = lapis_ml_predict(&b->ml, k, sel ? sel : 3, &a->enc);
			if (score >= 0) a->enc.f[15] = score + 1;
		}
	}
	h->baseline_q14 = h->windows ? (7 * h->baseline_q14 + current_q14) / 8 : current_q14;
	if (h->windows < 31) h->windows++;
}

/* Extract features and select a mode in sibling calls so their stack frames
 * are never live together in the decision callback. */
static __always_inline int decide_class(struct tstate *ts, const struct lapis_gen_bundle *b,
                                        __u32 k, __u64 now)
{
	if (!ts || !b || k >= C_N) return -1;
	__u32 format = b->ml.per_class[k].dt.reserved;
	if (feat_calc(ts, &b->cfg, k, format)) return -1;
	if (format == ML_E13_FORMAT5) e13_shadow(ts, b, k);
	return decide_class_mode(ts, b, k, now);
}

struct decide_ctx {
	struct tstate *ts;
	const struct lapis_gen_bundle *bundle;
	__u64 now;
};

static long decide_cb(__u32 cls, void *opaque)
{
	struct decide_ctx *ctx = opaque;
	if (cls >= C_N) return 1;
	decide_class(ctx->ts, ctx->bundle, cls, ctx->now);
	return 0;
}

static __noinline void v4_apply_enforce(struct tstate *ts, const struct lapis_gen_bundle *b, __u64 now)
{
	if (!ts || !b) return;
	const __u32 zero = 0;
	const struct v4_ctrl_cfg *vc = bpf_map_lookup_elem(&v4_ctrl, &zero);
	if (!vc || !vc->enforce_enable) return;
	__u32 eng = vc->active_engine < V4_ENG_N ? vc->active_engine : 0U;
	const struct lapis_cfg *c = &b->cfg;
#pragma clang loop unroll(disable)
	for (__u32 k = 0; k < C_N; k++) {
		struct mode_s *ms = mode_get(ts->policy_slot, k);
		if (!ms) continue;
		__u32 prev = ms->mode;
		if (ts->valid) {
			__u32 idx = eng * C_N + k;
			const struct v4_cls_state *st = bpf_map_lookup_elem(&v4_state, &idx);
			__u32 next_mode = (st && st->mode < M_N) ? st->mode : M_NORMAL;
			if (next_mode != prev) {
				ms->mode = next_mode;
				ms->stable = 0;
				ms->since_epoch = ts->ep_old;
			}
		} else if (ts->invalid_run >= FAILSAFE_INVALID_WINDOWS && ms->mode < M_ATTACK) {
			ms->mode++;
			ms->stable = 0;
			ms->since_epoch = ts->ep_old;
		}
		emit_window(ts, c, k, ms->mode | (prev << 8), eng);
		if (ms->mode != prev) {
			struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
			if (ev) {
				__builtin_memset(ev, 0, sizeof(*ev));
				ev->abi = LAPIS_ABI; ev->type = EV_MODE; ev->cls = k; ev->valid = ts->valid;
				ev->mode = ms->mode; ev->prev_mode = prev; ev->epoch = ts->ep_old;
				ev->end_ns = now; ev->enforce = !!(c->flags & F_ENFORCE);
				bpf_ringbuf_submit(ev, 0);
			} else ts->ev_drops++;
		}
	}
}

static __noinline int ph_decide(struct tstate *ts, const struct lapis_gen_bundle *b, __u64 now)
{
	if (!ts || !b) return -1;
	if (ts->generation_changed) return 0;
	ts->invalid_run = ts->valid ? 0 : ts->invalid_run == 0xffffffffU ? ts->invalid_run : ts->invalid_run + 1;
#if LAPIS_ENABLE_PROPOSAL
	ph_a(ts, b, now);
#endif
	struct decide_ctx ctx = {.ts = ts, .bundle = b, .now = now};
	bpf_loop(C_N, decide_cb, &ctx, 0);
	v4_ph_decide(ts, b);
	v4_apply_enforce(ts, b, now);
#if LAPIS_ABI == 12
	if ((b->cfg.flags & (F_PASSIVE | F_V3_OBSERVE)) == F_V3_OBSERVE) v3_emit_capture(b);
#endif
	if (ts->valid) {
		__u64 dt = ts->dt_ns ? ts->dt_ns : b->cfg.window_ns;
		__u64 v6_pps = dt ? ts->v6_off_pkts * L_NS / dt : 0;
		int cond = v6_pps >= b->cfg.floor_pps[C_UDP] && ts->v6_drop_pkts > 0 &&
		           ts->v6_drop_pkts >= ts->v6_pass_pkts;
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

/* BLOCK */
/* Block (or renew) one key. Escalation: strikes double the TTL up to blockmax_s; a source that re-offends within
 * the probation period after expiry gets the next strike; a quiet source starts again at block0_s. */
static __noinline int block_key(const struct lapis_cfg *c, __u64 id, __u32 cls, __u64 now, __u32 src_kind)
{
	if (!c || cls >= C_N) return 0;
	if (cls == C_ARP) {
		if (is_gateway_mac(c, id)) return 0;
		struct arp_ent *ae = bpf_map_lookup_elem(&arp_mac, &id);
		if (ae && now < ae->known_until) return 0;
	} else if (c->gateway_ip && id == c->gateway_ip) return 0;
	struct skey key = { .id = id, .cls = cls };
	struct tstate *ts = ts_get();
	if (!ts) return 0;
	__u32 slot = ts->policy_slot;
	void *blocks = bpf_map_lookup_elem(&blocked, &slot);
	if (!blocks) return 0;
	struct blocked_ent *be = bpf_map_lookup_elem(blocks, &key);
	struct blocked_ent n = {}, old = {};
	if (be) {
		old.exp_ns = L_READ_ONCE(be->exp_ns);
		old.created_gen_id = L_READ_ONCE(be->created_gen_id);
		old.strikes = L_READ_ONCE(be->strikes);
		old.ttl_s = L_READ_ONCE(be->ttl_s);
		old.last_ns = L_READ_ONCE(be->last_ns);
		if (ts->rejected_gen_id && old.created_gen_id == ts->rejected_gen_id)
			return 0;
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
		if (!renew) {
			L_WRITE_ONCE(be->strikes, n.strikes);
			L_WRITE_ONCE(be->ttl_s, n.ttl_s);
			L_WRITE_ONCE(be->last_ns, n.last_ns);
			L_WRITE_ONCE(be->created_gen_id, n.created_gen_id);
		}
		L_BARRIER(be->exp_ns);
		L_WRITE_ONCE(be->exp_ns, n.exp_ns);
	} else if (bpf_map_update_elem(blocks, &key, &n, BPF_NOEXIST)) {
		cnt_why(cls, W_FAILOPEN_FULL);
		return 0;
	}
	if (renew) return 0;
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (ev) {
		__builtin_memset(ev, 0, sizeof(*ev));
		ev->abi = LAPIS_ABI; ev->type = EV_BLOCK; ev->cls = cls; ev->ip = id; ev->end_ns = now;
		ev->aux0 = n.strikes; ev->aux1 = n.ttl_s; ev->model_sel = src_kind;
  ev->enforce = !!(c->flags & F_ENFORCE);
		bpf_ringbuf_submit(ev, 0);
	} else if (ts) ts->ev_drops++;
	return 1;
}

struct blk_ctx { struct tstate *ts; const struct lapis_cfg *c; __u64 now; __u32 thr[C_N]; __u32 nblk; };

static long blk_thr_cb(__u32 k, void *vctx)
{
	struct blk_ctx *bc = vctx;
	if (k >= C_N) return 1;
	struct mode_s *ms = mode_get(bc->ts->policy_slot, k);
	if (!ms || ms->mode != M_ATTACK || k == C_DNS || !bc->ts->valid) return 0;   /* DNS: the guard decides, the reflector IP is not the attacker */
	struct cagg *a = &bc->ts->c[k];
	/* Candidate counts and hh_min_pkts are per window, while l3_rate is PPS. */
	__u64 window_packets = (__u64)bc->c->l3_rate[k] * bc->ts->dt_ns / L_NS;
	/* A sampled cardinality reduces the denominator and raises the minimum
	 * evidence required. Candidate counts remain observed lower bounds. */
	__u64 fair = window_packets / (a->uniq ? a->uniq : 1);
	__u64 t = fair * bc->c->hh_mult;
	if (t < bc->c->hh_min_pkts[k]) t = bc->c->hh_min_pkts[k];
	bc->thr[k] = t > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)t;
	return 0;
}

static long blk_cand_cb(__u32 i, void *vctx)
{
	struct blk_ctx *bc = vctx;
	if (i >= CAND_N || bc->nblk >= 64) return 1;      /* bounded work per window */
	struct cand_ent *e = bpf_map_lookup_elem(&cand, &i);
	if (!e || !e->key) return 0;
	__u32 k = (__u32)(e->key >> 56) - 1;
	if (k >= C_N || !bc->thr[k] || e->est <= e->err ||
	    e->est - e->err <= bc->thr[k]) return 0; /* block only on observed lower-bound mass */
	__u64 id = e->key & 0x00FFFFFFFFFFFFFFULL;

	bc->nblk += block_key(bc->c, id, k, bc->now, 0);
	return 0;
}

static __noinline int ph_block(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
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
	__u32 cls, index, ncpu, floor, remaining, assigned;
};

static __always_inline __u64 cpu_weight(struct slice_rebal *ctx, __u32 cpu)
{
	__u32 k = ctx->cls;
	if (k >= C_N || cpu >= LAPIS_MAXCPU) return 0;
	return (__u32)(ctx->ts->c[k].cpu_pkts[cpu] + ctx->base);
}

static long sum_slice_weight(__u32 cpu, void *opaque)
{
	struct slice_rebal *ctx = opaque;
	ctx->weight_sum += cpu_weight(ctx, cpu);
	return 0;
}

static long set_slice_share(__u32 cpu, void *opaque)
{
	struct slice_rebal *ctx = opaque;
	if (cpu >= LAPIS_MAXCPU) return 1;
	__u64 weight = ctx->weight_sum ? cpu_weight(ctx, cpu) : 1;
	__u64 total = ctx->weight_sum ? ctx->weight_sum : ctx->ncpu;
	__u32 share = total ? ctx->floor + (__u64)ctx->remaining * weight / total : 0;
	ctx->ts->share[cpu] = share;
	ctx->assigned += share;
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
	L_RMW_ADD(s->seq, 1); /* Preserve the meter's GCRA timestamp. */
}

static long write_slice(__u32 cpu, void *opaque)
{
	struct slice_rebal *ctx = opaque;
	if (cpu >= LAPIS_MAXCPU || !ctx->ncpu) return 1;
	struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &ctx->index, cpu);
	if (!s) return 0;
	__u32 share = ctx->ts->generation_changed ? SHARE_ONE / ctx->ncpu : ctx->ts->share[cpu];
	set_slice_limit(s, &ctx->limit, share, ctx->ts->selected_gen_id);
	return 0;
}

__noinline int apply_slices(struct tstate *ts, const struct gcra_p *g,
                            __u32 k, __u32 lv, __u32 ncpu)
{
	if (!ts || !g || k >= C_N || lv >= LV_N || !ncpu || ncpu > LAPIS_MAXCPU) return 0;
	__u32 floor = SHARE_ONE / (4 * ncpu);
	struct slice_rebal ctx = {
		.ts = ts, .limit = *g, .base = ts->c[k].off_pkts / ncpu / 4 + 1,
		.cls = k, .index = (ts->policy_slot * C_N + k) * LV_N + lv,
		.ncpu = ncpu, .floor = floor, .remaining = SHARE_ONE - ncpu * floor,
	};
	if (!ts->generation_changed) {
		bpf_loop(ncpu, sum_slice_weight, &ctx, 0);
		bpf_loop(ncpu, set_slice_share, &ctx, 0);
		ts->share[0] += SHARE_ONE - ctx.assigned;
	}
	bpf_loop(ncpu, write_slice, &ctx, 0);
	return 0;
}

static __noinline int rebal_one(struct tstate *ts, const struct lapis_cfg *c, __u32 k, __u32 lv)
{
	/* Keep these bounds visible after LLVM folds the caller's division. */
	asm volatile("" : "+r"(k), "+r"(lv));
	if (!ts || !c || k >= C_N || lv >= LV_N) return 0;
	struct gcra_p g;
	if (lv == LV_L3) g = c->l3[k];
	else if (lv == LV_L4) g = c->l4[k];
	else if (lv == LV_DNSU && k == C_DNS) g = c->dns_unm;
	else if (lv == LV_ICMPE && k == C_ICMP) g = c->icmp_err;
	else if (lv == LV_ICMPU && k == C_ICMP) g = c->icmp_unpaired;
	else if ((lv == LV_CHAL || lv == LV_PROOF) && k == C_TCP) g = c->chal;
	else if ((lv == LV_IPV6_CTRL && k == C_ICMP) || (lv == LV_IPV6_FRAG && k == C_UDP)) g = c->icmp_unpaired;
	else if (lv == LV_IPV6_PTB && k == C_ICMP) g = c->icmp_err;
	else if (lv == LV_IPV6_L4 && (k == C_UDP || k == C_TCP)) g = c->l4[C_UDP];
	else if (lv == LV_MGMT && k == C_TCP && c->mgmt.limit.T_ns) g = c->mgmt.limit;
	else return 0;
	if (lv == LV_L3) {
		struct mode_s *ms = mode_get(ts->policy_slot, k);
		l3_mode_limit(&g, c, ms ? L_READ_ONCE(ms->mode) : M_NORMAL);
	}
	if (cfg_shared_budget(c, k, lv)) {
		__u32 index = (ts->policy_slot * C_N + k) * LV_N + lv;
		struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &index, 0);
		if (s) set_slice_limit(s, &g, SHARE_ONE, ts->selected_gen_id);
		return 0;
	}
	return apply_slices(ts, &g, k, lv, ncpu_of(c));
}

static __always_inline int ph_rebal(struct tstate *ts, const struct lapis_cfg *c)
{
#pragma clang loop unroll(disable)
	for (__u32 index = 0; index < C_N * LV_N; index++)
		rebal_one(ts, c, index / LV_N, index % LV_N);
	return 0;
}

/* END / dispatcher */

static __noinline int ph_end(struct tstate *ts, const struct lapis_cfg *c, __u64 now, __u64 *delay)
{
	if (!ts || !c || !delay) return -1;
	__u64 next = ts->we_old + c->window_ns;                 /* absolute grid: no drift */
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
		case PH_ROTATE: if (ph_rotate(ts, c, now)) nxt = ph; delay = c->settle_ns; break;
		case PH_SUM:    if (ph_sum(ts, c, now)) nxt = ph; break;
		case PH_HLL0: case PH_HLL1: case PH_HLL2: case PH_HLL3: case PH_HLL4: ph_hll(ts, c, ph - PH_HLL0); break;
		case PH_HH:     ph_hh(ts, c); break;
		case PH_DECIDE: ph_decide(ts, b, now); break;
		case PH_BLOCK:  ph_block(ts, c, now); break;
		case PH_REBAL:
			if (!ph_rebal(ts, c)) ts->last_rebal_gen_id = b->gen_id;
			break;
		default:        ph_end(ts, c, now, &delay); nxt = PH_ROTATE; break;
		}
	}
	ts->phase = nxt;
	return delay;
}

/* Keep each timer callback tied to one constant phase. A dynamic phase
 * dispatcher makes the verifier explore every heavy phase from one async
 * callback and can exceed BPF_COMPLEXITY_LIMIT_INSNS. */
static int tick_rotate_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_sum_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll0_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll1_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll2_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll3_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hll4_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_hh_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_decide_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_block_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_rebal_cb(void *map, __u32 *key, struct tctl *tc);
static int tick_end_cb(void *map, __u32 *key, struct tctl *tc);
static __always_inline int tick_rotate(struct tstate *ts, const struct lapis_cfg *c, __u64 now)
{ int r = ph_rotate(ts, c, now); return r < 0 ? -1 : !r; }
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

#define TICK_SETUP()                                                         \
	(void)map; (void)key;                                                  \
	struct bundle_view view = {};                                          \
	const struct lapis_gen_bundle *b = bundle_select(bpf_ktime_get_boot_ns(), &view); \
	struct tstate *ts = ts_get();                                         \
	if (!tc || !ts || !tc->running) return 0;                               \
	if (!b) {                                                            \
		if (bpf_timer_start(&tc->t, GAP_NS, 0)) tc->running = 0;       \
		return 0;                                                    \
	}                                                                    \
	if (b->cfg.flags & F_PASSIVE) { tc->running = 0; return 0; }          \
	const struct lapis_cfg *c = &b->cfg;                                  \
	__u64 t0 = bpf_ktime_get_ns(), now = t0;

#define TICK_ADVANCE(next, delay)                                             \
	do {                                                                    \
		__u64 dur = bpf_ktime_get_ns() - t0;                             \
		if (dur > ts->cb_max_ns) ts->cb_max_ns = dur;                     \
		if (bpf_timer_set_callback(&tc->t, next) ||                       \
		    bpf_timer_start(&tc->t, (delay), 0)) tc->running = 0;         \
		return 0;                                                        \
	} while (0)

#define TICK_CB(name, phase_id, next_phase, next, step)                        \
static int name(void *map, __u32 *key, struct tctl *tc)                         \
{                                                                              \
	TICK_SETUP();                                                          \
	__u64 delay = GAP_NS;                                                   \
	if (phase_generation(ts, b, &view, phase_id)) { step; }                 \
	ts->phase = next_phase;                                                 \
	TICK_ADVANCE(next, delay);                                              \
}

#define TICK_HLL_CB(name, step, phase_id, next, next_phase)                     \
static int name(void *map, __u32 *key, struct tctl *tc)                         \
{                                                                              \
	TICK_SETUP();                                                          \
	int done = phase_generation(ts, b, &view, phase_id) ? step(ts, c, now) : 1; \
	if (done < 0) { tc->running = 0; return 0; }                            \
	if (!done) TICK_ADVANCE(name, GAP_NS);                                  \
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
TICK_CB(tick_decide_cb, PH_DECIDE, PH_BLOCK, tick_block_cb, (void)c; ph_decide(ts, b, now))
TICK_CB(tick_block_cb, PH_BLOCK, PH_REBAL, tick_rebal_cb, tick_block(ts, c, now))
TICK_CB(tick_rebal_cb, PH_REBAL, PH_END, tick_end_cb,
        tick_rebal(ts, c, now); ts->last_rebal_gen_id = b->gen_id)
TICK_CB(tick_end_cb, PH_END, PH_ROTATE, tick_rotate_cb, ph_end(ts, c, now, &delay))

#undef TICK_SETUP
#undef TICK_ADVANCE
#undef TICK_HLL_CB
#undef TICK_CB
#endif

/* Periodic path (path B). A bpf_timer state machine; one phase per callback, ~1 ms apart, so no single
 * softirq callback runs long (spec 8.1). The same run_phase() is driven synchronously by the test object.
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
#include "models.h"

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

/* ================================================================ ROTATE */
__noinline int ph_rotate(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{
	if (!ts || !c) return -1;
	__u32 z = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return -1;
 bpf_spin_lock(&e->lock);
 __u32 next_bank = (e->epoch + 1) & 1;
 if (e->writers[next_bank]) {
  bpf_spin_unlock(&e->lock);
  return 1; /* Do not reuse a bank still owned by an earlier packet. */
 }
 ts->ep_old = e->epoch;
 ts->ws_old = e->ws_ns;
 ts->we_old = now;
 ts->dt_ns = now > e->ws_ns ? now - e->ws_ns : 0;
 e->ws_ns = now;
 e->epoch++;
 bpf_spin_unlock(&e->lock);

	return 0;
}

/* ================================================================ SUM */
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
	ts->a_syn += pb->syn_cnt; ts->a_dns += pb->dns_cnt;
#pragma unroll
	for (int k = 0; k < C_N; k++) {
		struct cagg *a = &ts->c[k];
		a->off_pkts += pb->off_pkts[k]; a->off_bytes += pb->off_bytes[k]; a->off_unver += pb->off_unver[k];
		a->try_ += pb->try_[k]; a->ok_ += pb->ok_[k]; a->drops += pb->drops[k]; a->l4hit += pb->l4hit[k];
		a->cpu_pkts[cpu] = pb->off_pkts[k];
#pragma unroll
		for (int i = 0; i < 8; i++) a->szh[i] += pb->szh[k][i];
#pragma unroll
		for (int i = 0; i < 16; i++) a->sub[i] += pb->sub[k][i];
	}
	return 0;
}

__noinline int ph_sum(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{
	if (!ts || !c) return -1;
	if (now < ts->we_old) return -1;
	__u32 ep_old = ts->ep_old, bank = ts->ep_old & 1, ncpu = ncpu_of(c);
 __u32 z = 0;
 struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
 if (!e) return -1;
 bpf_spin_lock(&e->lock);
 __u32 busy = e->writers[bank];
 __u32 current = e->epoch;
 bpf_spin_unlock(&e->lock);
 if (current != ep_old + 1) return -1;
 if (busy) return 1; /* Retry later; never read a bank with a live writer. */
	ZERO_ARR(&ts->c);
	ts->off_total = 0;
	ts->a_syn = 0; ts->a_dns = 0;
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

/* ================================================================ HLL */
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

#include "amod.h"   /* LAPIS+A: window-wide 9-feature model (needs hll_from/hll_pow32 above) */

struct reg_merge { struct hll_reg *dst, *src; };
static long hll_reg_cb(__u32 j, void *ctx)
{
 struct reg_merge *m = ctx;
 if (j >= HLL_M) return 1;
 __u8 v = m->src->r[j];
 if (m->dst->r[j] < v) m->dst->r[j] = v;
 return 0;
}
static long hll_cpu_cb(__u32 cpu, void *ctx)
{
 struct hctx *h = ctx;
 __u32 z=0, bank=h->bank & 1, k=h->k, hi=bank*C_N+k;
 struct bank_tag *tag = bpf_map_lookup_percpu_elem(&btag, &z, cpu);
 if (!tag || tag->ep[bank] != h->ep) return 0;
 struct hll_reg *src = bpf_map_lookup_percpu_elem(&hll, &hi, cpu);
 struct hll_reg *dst = bpf_map_lookup_elem(&hll_cur, &k);
 if (!src || !dst) return 0;
 struct reg_merge m = { .dst=dst, .src=src };
 bpf_loop(HLL_M, hll_reg_cb, &m, 0);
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

__noinline int ph_hll(struct tstate *ts, struct lapis_cfg *c, __u32 k)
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
	ts->c[k].new_src = eu > ep ? eu - ep : 0;       /* |now \ prev| = |now u prev| - |prev| */
	ts->prev_uniq[k] = ec;
	if (k == C_N - 1) ph_a_uniq(ts);                      /* all class registers of this window are now merged */
	return 0;
}

/* ================================================================ Space-Saving merge */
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
#pragma unroll
	for (int j = 0; j < 8; j++)
		if (v > a->top[j]) { __u32 t = a->top[j]; a->top[j] = v; v = t; }
	return 0;
}

__noinline int ph_hh(struct tstate *ts, struct lapis_cfg *c)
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
	return 0;
}

/* ================================================================ DECIDE */
/* Each branchy computation is its own global function: the verifier checks it once and the caller sees one
 * scalar result. Inlining everything into one function exploded to 88k states on kernel 6.18. */
__noinline __u32 tclamp(__u64 v, __u32 hi) { return v > hi ? hi : (__u32)v; }

/* LAPIS-R (spec 7.4). 0 normal, 1 suspect-level, 2 attack-level. relax=1 evaluates the exit thresholds:
 * ">=" terms are halved, "<=" success terms move half-way to 1000 (hysteresis). */
static __always_inline __s32 rx_hi(__s32 t, int relax) { return (relax && t > 0) ? (__s32)((__u32)t / 2) : t; }
static __always_inline __s32 rx_lo(__s32 t, int relax) { return (relax && t >= 0) ? t + (__s32)((__u32)(1000 - t) / 2) : t; }

__noinline __u32 rule_level(struct lapis_cfg *c, struct tstate *ts, __u32 cls, __u32 relax)
{
	if (!c || !ts || cls >= C_N) return 0;
	const struct cagg *a = &ts->c[cls];
	__u64 pps = a->raw[F_PPS];
	__u32 ratio = (__u32)a->raw[F_BASE], vs = (__u32)a->raw[F_VS], pool = (__u32)a->raw[F_POOL];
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

/* Evidence features E13 (spec 9). Raw values for the log, encoded u16 vector for the models. */
__noinline int feat_calc(struct tstate *ts, struct lapis_cfg *c, __u32 k)
{
	if (!ts || !c || k >= C_N) return -1;
	__u32 mkey = k;
	struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mkey);
	if (!ms) return -1;
	struct cagg *a = &ts->c[k];
	__u64 dt = ts->dt_ns ? ts->dt_ns : c->window_ns, off = a->off_pkts;
	__u64 pps = off * L_NS / dt, ppsu = a->off_unver * L_NS / dt, newsrc = (__u64)a->new_src * L_NS / dt;
	__u32 unver = off ? tclamp(a->off_unver * 1000 / off, 1000) : 0;
	__u32 vs = a->try_ >= 8 ? tclamp(a->ok_ * 1000 / a->try_, 1000) : 1000;     /* < 8 attempts: no evidence = healthy */
	__u32 top1 = off ? tclamp((__u64)a->top1 * 1000 / off, 1000) : 0;
	__u32 top8 = off ? tclamp((__u64)a->top8 * 1000 / off, 1000) : 0;
	__u32 avg = off ? tclamp(a->off_bytes / off, 32767) : 0;
	__u32 szm = f_szmode(a), burst = f_burst(a);
	__u64 base = c->floor_pps[k];
	if (ms->ncold >= 10 && ms->baseline_pps > base) base = ms->baseline_pps;      /* cold start: floor stands in */
	if (!base) base = 1;
	__u32 ratio = tclamp(pps * 1000 / base, 32767);
	__u32 pool = c->l3_rate[k] ? tclamp(ppsu * 1000 / c->l3_rate[k], 32767) : 0;
	__u32 drop = off ? tclamp((__u64)a->drops * 1000 / off, 32767) : 0;
	a->raw[F_PPS] = pps; a->raw[F_PPSU] = ppsu; a->raw[F_UNVR] = unver; a->raw[F_VS] = vs; a->raw[F_NEWSRC] = newsrc;
	a->raw[F_UNIQ] = a->uniq; a->raw[F_TOP1] = top1; a->raw[F_TOP8] = top8; a->raw[F_AVG] = avg; a->raw[F_SZMODE] = szm;
	a->raw[F_BURST] = burst; a->raw[F_BASE] = ratio; a->raw[F_POOL] = pool; a->raw[F_DROP] = drop;
	struct feat *e = &a->enc;
	e->f[F_PPS] = q_log2(tclamp(pps, 0xFFFFFFFFU)); e->f[F_PPSU] = q_log2(tclamp(ppsu, 0xFFFFFFFFU));
	e->f[F_UNVR] = unver; e->f[F_VS] = (k == C_TCP) ? 0 : vs;   /* G2: fitur 4 SYN bergantung tantangan, belum masuk M */ e->f[F_NEWSRC] = q_log2(tclamp(newsrc, 0xFFFFFFFFU));
	e->f[F_UNIQ] = q_log2(a->uniq); e->f[F_TOP1] = top1; e->f[F_TOP8] = top8; e->f[F_AVG] = avg; e->f[F_SZMODE] = szm;
	e->f[F_BURST] = burst; e->f[F_BASE] = ratio; e->f[F_POOL] = pool;
	e->f[F_DROP] = 0;                                  /* G2: post-aksi, tetap di raw dan R_hard, bukan masukan M */
	e->f[14] = e->f[15] = 0;
	return 0;
}

static __always_inline void emit_window(struct tstate *ts, struct lapis_cfg *c, __u32 k, __u32 mode, __u32 prev, __u32 sel)
{
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) { ts->ev_drops++; return; }
	struct cagg *a = &ts->c[k];
	ev->abi = LAPIS_ABI; ev->type = EV_WINDOW; ev->cls = k; ev->valid = ts->valid;
	ev->mode = mode; ev->prev_mode = prev; ev->enforce = !!(c->flags & F_ENFORCE); ev->model_sel = sel;
	ev->epoch = ts->ep_old; ev->start_ns = ts->ws_old; ev->end_ns = ts->we_old;
	for (int i = 0; i < NFEAT; i++) ev->raw[i] = a->raw[i];
	for (int i = 0; i < 16; i++) ev->enc[i] = a->enc.f[i];
	ev->off_pkts = a->off_pkts; ev->off_unver = a->off_unver; ev->drops = a->drops;
	ev->cb_ns = ts->cb_max_ns; ev->ip = 0; ev->aux0 = ts->seen; ev->aux1 = ts->cand_over;
	bpf_ringbuf_submit(ev, 0);
}

/* Mode controller (spec 8.4 / 7.4 table). Guards: G1 rise one level per window, G2 floor, G3 exit after 5 calm
 * windows with hysteresis, G4 R_hard overrides the model. An invalid window never moves the mode. */
__noinline int mode_step(struct tstate *ts, struct lapis_cfg *c, __u32 k, __u32 raw, __u32 stay)
{
	if (!ts || !c || k >= C_N) return -1;
	__u32 mkey = k;
	struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mkey);
	if (!ms) return -1;
	struct cagg *a = &ts->c[k];
	__u64 pps = a->raw[F_PPS];
	__u32 pool = (__u32)a->raw[F_POOL], prev = ms->mode;
	ms->streak_atk = raw == 2 ? ms->streak_atk + 1 : 0;
	__u32 lvl = raw;
	if (raw == 2 && ms->streak_atk < 2) lvl = 1;                  /* attack needs two consecutive windows */
	if (lvl == 2 && pps < c->floor_pps[k]) lvl = 1;               /* G2 */
	__u32 target = lvl > prev + 1 ? prev + 1 : lvl;               /* G1 */
	if (target > prev) { ms->mode = target; ms->stable = 0; ms->since_epoch = ts->ep_old; }
	else if (lvl < prev) {
		if (stay >= prev) ms->stable = 0;                         /* exit thresholds not yet met */
		else if (++ms->stable >= 5) { ms->mode = prev - 1; ms->stable = 0; ms->since_epoch = ts->ep_old; }   /* G3 */
	} else ms->stable = 0;
	if ((c->l3_rate[k] && pool >= 950) || a->l4hit) {             /* G4: R_hard */
		if (ms->mode != M_ATTACK) ms->since_epoch = ts->ep_old;
		ms->mode = M_ATTACK;
	}
	if (prev == M_NORMAL && ms->mode == M_NORMAL) {               /* baseline only from clean windows */
		if (pps >= ms->baseline_pps) ms->baseline_pps += (pps - ms->baseline_pps) / 8;     /* EWMA alpha 1/8 */
		else ms->baseline_pps -= (ms->baseline_pps - pps) / 8;
		if (ms->ncold < 1000) ms->ncold++;
	}
	return 0;
}

__noinline int decide_class(struct tstate *ts, struct lapis_cfg *c, __u32 k, __u64 now)
{
	if (!ts || !c || k >= C_N) return -1;
	if (feat_calc(ts, c, k)) return -1;
	__u32 mkey = k;
	struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mkey);
	if (!ms) return -1;
	asm volatile("" : "+r"(k));
	if (k >= C_N) return -1;
	struct cagg *a = &ts->c[k];
	__u32 prev = ms->mode, sel = c->model_sel[k] & 7, raw, stay;
	int pred = -1;
	if (sel >= 4) {                                        /* proposal: one window-wide verdict, mapped to this class */
		if (ts->a_pred >= 0) pred = ts->a_pred == (int)(k + 1) ? 1 : 0;
	} else if (sel && LAPIS_MODELS_READY) pred = lapis_predict(k, sel, &a->enc);
	if (pred >= 0) {                                       /* LAPIS-M: binary attack decision */
		raw = pred ? 2 : 0;
		stay = raw;
	} else {                                               /* LAPIS-R (also the fallback when no model is deployed) */
		sel = 0;
		raw = rule_level(c, ts, k, 0);
		stay = rule_level(c, ts, k, 1);
	}
	if (ts->valid) mode_step(ts, c, k, raw, stay);
	else if (ts->invalid_run >= FAILSAFE_INVALID_WINDOWS && ms->mode < M_ATTACK) {   /* watchdog: blind, assume the worst */
		ms->mode++; ms->stable = 0; ms->since_epoch = ts->ep_old;
	}
	emit_window(ts, c, k, ms->mode, prev, sel);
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

__noinline int ph_decide(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{
	if (!ts || !c) return -1;
	ts->invalid_run = ts->valid ? 0 : ts->invalid_run == 0xffffffffU ? ts->invalid_run : ts->invalid_run + 1;
	ph_a(ts, c, now);
	for (__u32 k = 0; k < C_N; k++)
		decide_class(ts, c, k, now);
	ts->windows++;
	return 0;
}

/* ================================================================ BLOCK */
/* Block (or renew) one key. Escalation: strikes double the TTL up to blockmax_s; a source that re-offends within
 * the probation period after expiry gets the next strike; a quiet source starts again at block0_s. */
__noinline int block_key(struct lapis_cfg *c, __u64 id, __u32 cls, __u64 now, __u32 src_kind)
{
	if (!c || cls >= C_N) return 0;
	if (cls == C_ARP) {
		struct arp_ent *ae = bpf_map_lookup_elem(&arp_mac, &id);
		if (ae && now < ae->known_until) return 0;
	} else if (cls == C_ICMP || cls == C_UDP) {
		struct skey vki = { .id = id, .cls = C_TCP, .pad = 0 };
		struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vki);
		if (ve && now < ve->exp_ns) return 0;
	}
	struct skey key = { .id = id, .cls = cls };
	struct blocked_ent *be = bpf_map_lookup_elem(&blocked, &key);
	struct blocked_ent n = { 0 };
	if (be && now < be->exp_ns) {                           /* still blocked and still heavy: renew, no new strike */
		__u64 want = now + (__u64)be->ttl_s * L_NS;
		if (be->exp_ns < want) be->exp_ns = want;
		return 0;
	}
	if (be && now < be->exp_ns + (__u64)c->probation_s * L_NS) {
		n.strikes = be->strikes + 1;
		n.ttl_s = be->ttl_s * 2 > c->blockmax_s ? c->blockmax_s : be->ttl_s * 2;
	} else {
		n.strikes = 1;
		n.ttl_s = c->block0_s;
	}
	n.exp_ns = now + (__u64)n.ttl_s * L_NS;
	n.last_ns = now;
	if (bpf_map_update_elem(&blocked, &key, &n, BPF_ANY)) {
  cnt_why(cls, W_FAILOPEN_FULL); return 0;
 }
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (ev) {
		__builtin_memset(ev, 0, sizeof(*ev));
		ev->abi = LAPIS_ABI; ev->type = EV_BLOCK; ev->cls = cls; ev->ip = id; ev->end_ns = now;
		ev->aux0 = n.strikes; ev->aux1 = n.ttl_s; ev->model_sel = src_kind;
  ev->enforce = !!(c->flags & F_ENFORCE);
		bpf_ringbuf_submit(ev, 0);
	} else { struct tstate *ts = ts_get(); if (ts) ts->ev_drops++; }
	return 1;
}

struct blk_ctx { struct tstate *ts; struct lapis_cfg *c; __u64 now; __u32 thr[C_N]; __u32 nblk; };

static long blk_thr_cb(__u32 k, void *vctx)
{
	struct blk_ctx *bc = vctx;
	if (k >= C_N) return 1;
	__u32 mkey = k;
	struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mkey);
	if (!ms || ms->mode != M_ATTACK || k == C_DNS || !bc->ts->valid) return 0;   /* DNS: the guard decides, the reflector IP is not the attacker */
	struct cagg *a = &bc->ts->c[k];
	__u64 fair = bc->c->l3_rate[k] / (a->uniq ? a->uniq : 1);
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

__noinline int ph_block(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{
	if (!ts || !c) return -1;
	struct blk_ctx bc = { .ts = ts, .c = c, .now = now, .nblk = 0 };
	bpf_loop(C_N, blk_thr_cb, &bc, 0);
	bpf_loop(CAND_N, blk_cand_cb, &bc, 0);
	return 0;
}

/* ================================================================ REBAL */
__noinline int rebal_one(struct tstate *ts, struct lapis_cfg *c, __u32 k, __u32 lv)
{
	if (!ts || !c || k >= C_N || lv >= LV_N) return 0;
	struct gcra_p g;
	if (lv == LV_L3) g = c->l3[k];
	else if (lv == LV_L4) g = c->l4[k];
	else if (lv == LV_DNSU && k == C_DNS) g = c->dns_unm;
	else if (lv == LV_ICMPE && k == C_ICMP) g = c->icmp_err;
	else if (lv == LV_ICMPU && k == C_ICMP) g = c->icmp_unpaired;
	else if ((lv == LV_CHAL || lv == LV_PROOF) && k == C_TCP) g = c->chal;
	else return 0;
	__u32 mkey = k;
	struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mkey);
	if (lv == LV_L3 && ms && ms->mode < M_N) {              /* mode shrinks only the unverified pool (spec 7.4 table) */
		__u32 sc = c->l3_scale_pm[ms->mode];
		if (sc && sc < 1000 && g.T_ns) {
			__u32 burst = gcra_burst_p(&g) * sc / 1000;
			if (ms->mode == M_ATTACK) {
				burst /= 4;
				if (!burst) burst = 1;
			}
			g.T_ns = (g.T_ns * 1000 + sc - 1) / sc;
			g.tau_ns = (__u64)(burst ? burst - 1 : 0) * g.T_ns;
		}
	}
	__u32 ncpu = ncpu_of(c);
	if (!ncpu) return 0;                                    /* a zero share would mean "unlimited" */
	struct cagg *a = &ts->c[k];
	__u64 base = a->off_pkts / ncpu / 4 + 1;
	alloc_shares(a->cpu_pkts, base, ncpu, ts->share);
	__u32 idx = k * LV_N + lv;
	for (int i = 0; i < LAPIS_MAXCPU; i++) {
		if (i >= (int)ncpu) break;
		struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &idx, i);
		if (!s) continue;
		struct slice tmp;
		slice_calc(&tmp, &g, ts->share[i], SHARE_ONE);
		__sync_fetch_and_add(&s->seq, 1);
		s->T_ns = tmp.T_ns; s->tau_ns = tmp.tau_ns;
		__sync_fetch_and_add(&s->seq, 1);         /* TAT is left alone: only the owner CPU writes it */
	}
	return 0;
}

__noinline int ph_rebal(struct tstate *ts, struct lapis_cfg *c)
{
	for (__u32 k = 0; k < C_N; k++)
		for (__u32 lv = 0; lv < LV_N; lv++)
			rebal_one(ts, c, k, lv);
	return 0;
}

/* ================================================================ END / dispatcher */

__noinline int ph_end(struct tstate *ts, struct lapis_cfg *c, __u64 now, __u64 *delay)
{
	if (!ts || !c || !delay) return -1;
	__u64 next = ts->we_old + c->window_ns;                 /* absolute grid: no drift */
	*delay = next > now + GAP_NS ? next - now : GAP_NS;
	return 0;
}

static __always_inline __u64 run_phase(struct tstate *ts, struct lapis_cfg *c, __u32 ph, __u64 now)
{
	__u64 delay = GAP_NS;
	__u32 nxt = ph + 1;
	switch (ph) {
	case PH_ROTATE: if (ph_rotate(ts, c, now)) nxt = ph; delay = c->settle_ns; break;
	case PH_SUM:    if (ph_sum(ts, c, now)) nxt = ph; break;
	case PH_HLL0: case PH_HLL1: case PH_HLL2: case PH_HLL3: case PH_HLL4: ph_hll(ts, c, ph - PH_HLL0); break;
	case PH_HH:     ph_hh(ts, c); break;
	case PH_DECIDE: ph_decide(ts, c, now); break;
	case PH_BLOCK:  ph_block(ts, c, now); break;
	case PH_REBAL:  ph_rebal(ts, c); break;
	default:        ph_end(ts, c, now, &delay); nxt = PH_ROTATE; break;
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
static __always_inline int tick_rotate(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ int r = ph_rotate(ts, c, now); return r < 0 ? -1 : !r; }
static __always_inline int tick_sum(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ int r = ph_sum(ts, c, now); return r < 0 ? -1 : !r; }
static __always_inline int tick_hll0(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 0) < 0 ? -1 : 1; }
static __always_inline int tick_hll1(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 1) < 0 ? -1 : 1; }
static __always_inline int tick_hll2(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 2) < 0 ? -1 : 1; }
static __always_inline int tick_hll3(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 3) < 0 ? -1 : 1; }
static __always_inline int tick_hll4(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)now; return ph_hll(ts, c, 4) < 0 ? -1 : 1; }
static __always_inline void tick_hh(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)now; ph_hh(ts, c); }
static __always_inline void tick_decide(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ ph_decide(ts, c, now); }
static __always_inline void tick_block(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ ph_block(ts, c, now); }
static __always_inline void tick_rebal(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)now; ph_rebal(ts, c); }
static __always_inline void tick_end(struct tstate *ts, struct lapis_cfg *c, __u64 now)
{ (void)ts; (void)c; (void)now; }

#define TICK_CB(name, step, next_phase, next)                                  \
static int name(void *map, __u32 *key, struct tctl *tc)                       \
{                                                                              \
	(void)map; (void)key;                                                   \
	struct lapis_cfg *c = cfg_active();                                     \
	struct tstate *ts = ts_get();                                           \
	if (!c || !ts || !tc || !tc->running) return 0;                         \
	__u64 t0 = bpf_ktime_get_ns();                                          \
	__u64 now = L_NOW(), delay = GAP_NS;                                    \
	step(ts, c, now);                                                        \
	ts->phase = next_phase;                                                  \
	if (next_phase == PH_ROTATE) ph_end(ts, c, now, &delay);                 \
	else if (next_phase == PH_SUM) delay = c->settle_ns;                    \
	__u64 dur = bpf_ktime_get_ns() - t0;                                    \
	if (dur > ts->cb_max_ns) ts->cb_max_ns = dur;                           \
	if (bpf_timer_set_callback(&tc->t, next)) { tc->running = 0; return 0; }                                   \
	if (bpf_timer_start(&tc->t, delay, 0)) tc->running = 0;                                      \
	return 0;                                                                \
}


#define TICK_HLL_CB(name, step, phase_id, next, next_phase)                    \
static int name(void *map, __u32 *key, struct tctl *tc)                       \
{                                                                              \
	(void)map; (void)key;                                                   \
	struct lapis_cfg *c = cfg_active();                                     \
	struct tstate *ts = ts_get();                                           \
	if (!c || !ts || !tc || !tc->running) return 0;                         \
	__u64 t0 = bpf_ktime_get_ns(), now = L_NOW();                           \
	int done = step(ts, c, now);                                            \
	if (done < 0) { tc->running = 0; return 0; }                                                 \
	__u64 dur = bpf_ktime_get_ns() - t0;                                    \
	if (dur > ts->cb_max_ns) ts->cb_max_ns = dur;                           \
	if (!done) {                                                            \
		if (bpf_timer_set_callback(&tc->t, name)) { tc->running = 0; return 0; }                               \
		if (bpf_timer_start(&tc->t, GAP_NS, 0)) tc->running = 0;                                 \
		return 0;                                                            \
	}                                                                       \
	ts->phase = next_phase;                                                 \
	if (bpf_timer_set_callback(&tc->t, next)) { tc->running = 0; return 0; }                                   \
	if (bpf_timer_start(&tc->t, next_phase == PH_SUM ? c->settle_ns : GAP_NS, 0)) tc->running = 0; \
	return 0;                                                               \
}

TICK_HLL_CB(tick_rotate_cb, tick_rotate, PH_ROTATE, tick_sum_cb, PH_SUM)
TICK_HLL_CB(tick_sum_cb, tick_sum, PH_SUM, tick_hll0_cb, PH_HLL0)
TICK_HLL_CB(tick_hll0_cb, tick_hll0, PH_HLL0, tick_hll1_cb, PH_HLL1)
TICK_HLL_CB(tick_hll1_cb, tick_hll1, PH_HLL1, tick_hll2_cb, PH_HLL2)
TICK_HLL_CB(tick_hll2_cb, tick_hll2, PH_HLL2, tick_hll3_cb, PH_HLL3)
TICK_HLL_CB(tick_hll3_cb, tick_hll3, PH_HLL3, tick_hll4_cb, PH_HLL4)
TICK_HLL_CB(tick_hll4_cb, tick_hll4, PH_HLL4, tick_hh_cb, PH_HH)
TICK_CB(tick_hh_cb, tick_hh, PH_DECIDE, tick_decide_cb)
TICK_CB(tick_decide_cb, tick_decide, PH_BLOCK, tick_block_cb)
TICK_CB(tick_block_cb, tick_block, PH_REBAL, tick_rebal_cb)
TICK_CB(tick_rebal_cb, tick_rebal, PH_END, tick_end_cb)
TICK_CB(tick_end_cb, tick_end, PH_ROTATE, tick_rotate_cb)

#undef TICK_CB
#endif

/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Tier 2A Slow Path: Rotate / Merge / Macro Decide. */
#ifndef LAPIS_BPF_ML_MACRO_PHASE_H
#define LAPIS_BPF_ML_MACRO_PHASE_H

V4_GLOBAL_FN int v5_on_rotate(__u32 cur_ep)
{
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v5_scratch, &zero);
	__u64 *loss = bpf_map_lookup_elem(&v5_loss, &zero);
	if (sc && loss) {
		__u64 count = L_READ_ONCE(*loss);
		sc->retired_loss = count;
		sc->window_complete = sc->started && sc->tracked_epoch == cur_ep &&
		                      sc->start_loss == count;
		sc->start_loss = count;
		sc->tracked_epoch = cur_ep + 1U;
		sc->started = 1U;
	}
	/* Prepare candidate ring for the upcoming epoch bank before bumping epoch. */
	__u32 next_ep = cur_ep + 1U;
	__u32 next_bank = next_ep & 1U;
	struct v5_cand_ring *ring = bpf_map_lookup_elem(&v5_src_cand, &next_bank);
	if (ring) {
		bpf_spin_lock(&ring->lock);
		ring->count = 0U;
		ring->seen_total = 0U;
		ring->epoch = next_ep;
		bpf_spin_unlock(&ring->lock);
	}
	return 0;
}

struct v5_merge_ctx {
	__u64 ws_old;
	__u32 ep_old;
	__u32 key;
};

static long v5_merge_rev_cb(__u32 cpu, void *opaque)
{
	const struct v5_merge_ctx *ctx = opaque;
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v5_scratch, &zero);
	if (!sc) return 1;
	__u32 bank = ctx->key & 1U;
	cpu &= LAPIS_MAXCPU - 1U;
	struct v4_rev_counts *r = bpf_map_lookup_percpu_elem(&v5_rev_bank, &bank, cpu);
	if (!r || L_READ_ONCE(r->epoch) != ctx->ep_old) return 0;
	L_BARRIER(r->epoch);
	if (L_READ_ONCE(r->start_ns) != ctx->ws_old) return 0;
	sc->rev_synack_tx += L_READ_ONCE(r->rev_synack_tx);
	sc->rev_udp_promoted += L_READ_ONCE(r->rev_udp_promoted);
	return 0;
}

static long v5_merge_fwd_cb(__u32 cpu, void *opaque)
{
	const struct v5_merge_ctx *ctx = opaque;
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v5_scratch, &zero);
	if (!sc) return 1;
	__u32 key = ctx->key;
	cpu &= LAPIS_MAXCPU - 1U;
	struct v4_obs_counts *v = bpf_map_lookup_percpu_elem(&v5_obs_bank, &key, cpu);
	if (!v || L_READ_ONCE(v->epoch) != ctx->ep_old) return 0;
	L_BARRIER(v->epoch);
	if (L_READ_ONCE(v->start_ns) != ctx->ws_old) return 0;
	sc->obs.off_struct_ok       += v->off_struct_ok;
	sc->obs.off_ver_pre         += v->off_ver_pre;
	sc->obs.off_opener          += v->off_opener;
	sc->obs.off_unver_req       += v->off_unver_req;
	sc->obs.off_port_anom       += v->off_port_anom;
	sc->obs.hs_ack_matched      += v->hs_ack_matched;
	sc->obs.udp_srv_new         += v->udp_srv_new;
	sc->obs.dns_bad_or_incomp   += v->dns_bad_or_incomp;
	sc->obs.icmp_bad_err_or_unp += v->icmp_bad_err_or_unp;
	sc->obs.arp_unsol_reply     += v->arp_unsol_reply;
V4_NO_UNROLL
	for (__u32 i = 0; i < 16U; i++)
		sc->obs.sub_unv[i] += v->sub_unv[i];
	return 0;
}

struct v5_ss_merge_ctx {
	struct v4_scratch_buf *sc;
	__u64 ws_old;
	__u32 ep_old;
	__u32 key;
	__u32 bank;
	__u32 sampled;
	__u32 fallback_sf;
	__u32 top[8];
};

/* A03-8: Accumulate both cnt and err with 32-bit saturation. */
static __always_inline void v5_ss_cand_add(struct v4_scratch_buf *sc, __u64 key, __u64 cnt, __u64 err)
{
	__u32 h = (__u32)(mix64(key) >> 40) & (V4_CAND_N - 1U);
#pragma unroll
	for (int p = 0; p < 8; p++) {
		__u32 i = (h + (__u32)p) & (V4_CAND_N - 1U);
		struct v4_ss_ent *e = &sc->cand[i];
		if (e->key == key) {
			__u64 scnt = (__u64)e->cnt + cnt;
			__u64 serr = (__u64)e->err + err;
			e->cnt = scnt > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)scnt;
			e->err = serr > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)serr;
			return;
		}
		if (!e->key) {
			e->key = key;
			e->cnt = cnt > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)cnt;
			e->err = err > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)err;
			return;
		}
	}
}

/* A15-6 & A20-7: Acquire-ordered epoch check + synchronized pcb->sketch_factor scaling. */
static long v5_merge_ss_cpu_cb(__u32 cpu, void *opaque)
{
	struct v5_ss_merge_ctx *ctx = opaque;
	cpu &= LAPIS_MAXCPU - 1U;
	__u32 key = ctx->key;
	struct v4_ss_bank *sb = bpf_map_lookup_percpu_elem(&v5_ss_bank, &key, cpu);
	if (!sb || L_READ_ONCE(sb->epoch) != ctx->ep_old) return 0;
	L_BARRIER(sb->epoch);
	if (L_READ_ONCE(sb->start_ns) != ctx->ws_old) return 0;
	__u32 bkey = ctx->bank & 1U;
	struct pc_bank *pb = bpf_map_lookup_percpu_elem(&pcb, &bkey, cpu);
	__u32 sf = pb ? L_READ_ONCE(pb->sketch_factor) : 0U;
	/* Fallback to ts->sketch_factor if prepare_bank_slice(0U) already zeroed pcb[bkey]. */
	if (sf <= 1U && ctx->fallback_sf > 1U) sf = ctx->fallback_sf;
	__u64 factor = sf > 1U ? (__u64)sf : 1ULL;
	if (factor > 1ULL) ctx->sampled = 1U;
V4_NO_UNROLL
	for (__u32 i = 0U; i < V4_SS_ENTRIES; i++) {
		__u64 k = L_READ_ONCE(sb->e[i].key);
		__u32 c = L_READ_ONCE(sb->e[i].cnt);
		__u32 err = L_READ_ONCE(sb->e[i].err);
		if (k && c) v5_ss_cand_add(ctx->sc, k, (__u64)c * factor, (__u64)err * factor);
	}
	return 0;
}

static long v5_merge_ss_scan_cb(__u32 i, void *opaque)
{
	struct v5_ss_merge_ctx *ctx = opaque;
	if (i >= V4_CAND_N) return 1;
	struct v4_ss_ent *e = &ctx->sc->cand[i];
	if (!e->key) return 0;
	__u32 v = ctx->sampled ? (e->cnt > e->err ? (e->cnt - e->err) : 0U) : e->cnt;
#pragma unroll
	for (int j = 0; j < 8; j++) {
		if (v > ctx->top[j]) {
			__u32 t = ctx->top[j];
			ctx->top[j] = v;
			v = t;
		}
	}
	return 0;
}

V4_GLOBAL_FN __u64 v5_merge_ss_cls(struct v4_scratch_buf *sc, const struct tstate *ts,
                                   __u32 key, __u32 ncpu)
{
	if (!sc || !ts || !ncpu) return 0ULL;
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	/* A15-9: Strict-aliasing safe field zeroing of sc->cand. */
V4_NO_UNROLL
	for (__u32 i = 0U; i < V4_CAND_N; i++) {
		sc->cand[i].key = 0ULL;
		sc->cand[i].cnt = 0U;
		sc->cand[i].err = 0U;
		L_COMPILER_BARRIER();
	}
	struct v5_ss_merge_ctx ctx = {
		.sc = sc,
		.ws_old = ts->ws_old,
		.ep_old = ts->ep_old,
		.key = key,
		.bank = ts->ep_old & 1U,
		.sampled = 0U,
		.fallback_sf = ts->sketch_factor,
	};
	bpf_loop(ncpu, v5_merge_ss_cpu_cb, &ctx, 0);
	bpf_loop(V4_CAND_N, v5_merge_ss_scan_cb, &ctx, 0);
	__u64 sum = 0ULL;
#pragma unroll
	for (int j = 0; j < 8; j++)
		sum += (__u64)ctx.top[j];
	return sum;
}

struct v5_step_eng_ctx {
	struct v4_scratch_buf *sc;
	__u32 cls;
	__u8  eval_mask;
	__u8  do_rebaseline;
	__u8  pad[2];
};

static long v5_step_eng_cb(__u32 eng, void *opaque)
{
	struct v5_step_eng_ctx *ctx = opaque;
	if (eng >= V4_ENG_N) return 1;
	__u32 idx = eng * C_N + ctx->cls;
	struct v4_cls_state *st = bpf_map_lookup_elem(&v5_macro_state, &idx);
	if (!st) return 0;
	/* A03-10: Reset all engines uniformly on rebaseline, including inactive ones. */
	if (ctx->do_rebaseline)
		L_ZERO_OBJ(st);
	if (!(ctx->eval_mask & (1U << eng))) return 0;
	(void)v4_mode_step(st, &ctx->sc->obs, (__u8)eng);
	return 0;
}

V4_GLOBAL_FN int v5_build_cls_obs(struct tstate *ts, struct v4_scratch_buf *sc, __u32 k, __u32 ncpu)
{
	if (!ts || !sc || k >= C_N) return 0;
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	__u32 bank = ts->ep_old & 1U;
	__u8 x_missing = (sc->window_complete && !ts->generation_changed) ? 0U : 1U;
	__u8 valid = ts->valid ? 1U : 0U;
	__u64 dt_ns = ts->dt_ns ? ts->dt_ns : sc->window_ns;

	L_ZERO_OBJ(&sc->obs);
	sc->obs.cls = k;
	sc->obs.dt_ns = dt_ns;
	sc->obs.off_pkts = ts->c[k].off_pkts;
	sc->obs.off_bytes = ts->c[k].off_bytes;
	sc->obs.l3_rate = sc->l3_rate[k];
	sc->obs.floor_pps = sc->floor_pps[k];
	sc->obs.valid = valid;
	sc->obs.x_missing = x_missing;
	sc->obs.blind_egress = sc->blind_egress;
V4_NO_UNROLL
	for (__u32 i = 0; i < 8U; i++)
		sc->obs.szh[i] = ts->c[k].szh[i];

	struct v5_merge_ctx mctx = {.ws_old = ts->ws_old, .ep_old = ts->ep_old, .key = bank * C_N + k};
	if (ncpu) bpf_loop(ncpu, v5_merge_fwd_cb, &mctx, 0);
	sc->obs.unv_top8 = (ts->c[k].off_pkts && ncpu)
	                   ? v5_merge_ss_cls(sc, ts, bank * C_N + k, ncpu)
	                   : 0ULL;

	if (k == C_TCP) sc->obs.rev_synack_tx = sc->rev_synack_tx;
	if (k == C_UDP) sc->obs.rev_udp_promoted = sc->rev_udp_promoted;
	return 0;
}

V4_GLOBAL_FN int v5_prepare_epoch(struct tstate *ts, struct v4_scratch_buf *sc, __u32 ncpu)
{
	if (!ts || !sc) return 0;
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	__u32 bank = ts->ep_old & 1U;
	sc->rev_synack_tx = 0ULL;
	sc->rev_udp_promoted = 0ULL;
	struct v5_merge_ctx mctx = {.ws_old = ts->ws_old, .ep_old = ts->ep_old, .key = bank};
	if (ncpu) bpf_loop(ncpu, v5_merge_rev_cb, &mctx, 0);
	return 0;
}

static __always_inline void v5_macro_decide(struct tstate *ts, const struct lapis_gen_bundle *b)
{
	if (!ts || !b) return;
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v5_scratch, &zero);
	if (!sc) return;
	const struct lapis_cfg *c = &b->cfg;
	__u32 ncpu = c->ncpu > LAPIS_MAXCPU ? LAPIS_MAXCPU : c->ncpu;
	sc->ncpu = ncpu;
	sc->window_ns = c->window_ns;
	sc->blind_egress = c->blind_egress;
#pragma unroll
	for (__u32 k = 0; k < C_N; k++) {
		sc->l3_rate[k] = c->l3_rate[k];
		sc->floor_pps[k] = c->floor_pps[k];
	}
	v5_prepare_epoch(ts, sc, ncpu);

	/* W2-08 / W4-01: evaluate ONLY active engines in macro_eval_mask (default: LAPIS-R+ only). */
	__u8 active_eng = c->macro_active_eng < V4_ENG_N ? c->macro_active_eng : V4_ENG_R_PLUS;
	__u8 eval_mask = c->macro_eval_mask ? c->macro_eval_mask : (__u8)(1U << active_eng);
	eval_mask |= (__u8)(1U << active_eng);

	__u8 do_rebaseline = 0U;
	if (c->rebaseline_seq != sc->last_rebaseline_seq) {
		sc->last_rebaseline_seq = c->rebaseline_seq;
		do_rebaseline = 1U;
	}

V4_NO_UNROLL
	for (__u32 k = 0; k < C_N; k++) {
		v5_build_cls_obs(ts, sc, k, ncpu);
		struct v5_step_eng_ctx ectx = {
			.sc = sc,
			.cls = k,
			.eval_mask = eval_mask,
			.do_rebaseline = do_rebaseline,
		};
		bpf_loop(V4_ENG_N, v5_step_eng_cb, &ectx, 0);
	}
}

#endif /* LAPIS_BPF_ML_MACRO_PHASE_H */

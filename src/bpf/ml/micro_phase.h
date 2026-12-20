/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Tier 2B Slow Path: PH_MICRO (v5-PerSrc-LODA over bounded candidate ring). */
#ifndef LAPIS_BPF_ML_MICRO_PHASE_H
#define LAPIS_BPF_ML_MICRO_PHASE_H

struct v5_micro_ctx {
	struct tstate *ts;
	struct v5_pop_state *pop;
	struct v5_cand_ring *ring;
	__u64 now;
	__u32 ep_old;
	__u32 count;
	__u32 prob_ttl_s;
	__u32 blk_ttl_s;
	__u32 prob_cnt;
	__u32 blk_cnt;
	__u32 evals;
	__u8  allow_pop_update;
	__u8  enforce;
	__u8  v5_mode;
	__u8  pad0;
};

static __noinline __u32 v5_update_src_policy(struct v5_micro_ctx *ctx, const struct v5_src_state *st,
                                             __u32 ip, __u8 act, __u8 prev_act)
{
	if (!ctx || !st || (act == V5_ACT_PASS && prev_act == V5_ACT_PASS))
		return V5_PUB_UNCHANGED;
	/* Never extend/re-arm an existing policy TTL while the source is calm and stepping down. */
	if (act == prev_act && st->calm > 0U)
		return V5_PUB_UNCHANGED;
	struct v5_src_policy_ent *pol = bpf_map_lookup_elem(&v5_src_policy, &ip);
	__u64 ttl_s = (act == V5_ACT_BLOCK) ? ctx->blk_ttl_s : (act == V5_ACT_PROBATION) ? ctx->prob_ttl_s : 0ULL;
	__u64 exp_ns = ttl_s ? (ctx->now + ttl_s * L_NS) : 0ULL;
	__u8 enforce_en = (act != V5_ACT_PASS && ctx->v5_mode == V5_MODE_TWOTIER) ? 1U : 0U;
	__u32 mode_pub = (ctx->v5_mode == V5_MODE_TWOTIER) ? V5_PUB_ENFORCED : V5_PUB_SHADOW;
	if (pol) {
		if (!enforce_en) {
			L_WRITE_ONCE(pol->pad, 0U);
			L_BARRIER(pol->exp_ns);
		}
		L_WRITE_ONCE(pol->exp_ns, 0ULL);
		L_BARRIER(pol->action);
		L_WRITE_ONCE(pol->action, act);
		if (act == V5_ACT_PROBATION && prev_act != V5_ACT_PROBATION)
			L_WRITE_ONCE(pol->prob_tat, 0ULL);
		L_WRITE_ONCE(pol->cusum, st->cusum);
		L_WRITE_ONCE(pol->last_score, st->last_score);
		L_WRITE_ONCE(pol->pad, enforce_en);
		L_BARRIER(pol->exp_ns);
		L_WRITE_ONCE(pol->exp_ns, exp_ns);
		return mode_pub;
	} else if (act != V5_ACT_PASS) {
		struct v5_src_policy_ent fresh = {
			.exp_ns = exp_ns,
			.prob_tat = 0ULL,
			.cusum = st->cusum,
			.last_score = st->last_score,
			.action = act,
			.pad = enforce_en,
		};
		if (bpf_map_update_elem(&v5_src_policy, &ip, &fresh, BPF_ANY)) {
			cnt_why(C_UDP, W_FAILOPEN_FULL);
			return V5_PUB_FAILED;
		}
		return mode_pub;
	}
	return V5_PUB_UNCHANGED;
}

static __noinline void v5_emit_src_event(struct v5_micro_ctx *ctx, const struct v5_src_state *st,
                                         __u32 ip, __u64 off_pkts, __u32 meta)
{
	if (!ctx || !st) return;
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		if (ctx->ts) ctx->ts->ev_drops++;
		return;
	}
	__u8 cls = (__u8)(meta & 0xFFU);
	__u8 prev_act = (__u8)((meta >> 8) & 0xFFU);
	__u32 pub_status = (meta >> 16) & 0xFFU;
	L_ZERO_OBJ(ev);
	ev->version = LAPIS_SCHEMA_VERSION;
	ev->type = EV_V5_SRC;
	ev->cls = cls < C_N ? cls : C_UDP;
	ev->valid = ctx->ts ? ctx->ts->valid : 1U;
	ev->enforce = ctx->enforce;
	ev->v5_mode = ctx->v5_mode;
	ev->ml_ready = (ctx->pop && ctx->pop->loda.total_ref >= V5_WARMUP_MIN) ? 1U : 0U;
	ev->src_action = st->action;
	ev->prev_src_action = prev_act;
	ev->loda_score = st->last_score;
	ev->src_cusum = st->cusum;
	ev->epoch = ctx->ts ? ctx->ts->ep_old : 0ULL;
	ev->end_ns = ctx->now;
	ev->off_pkts = off_pkts;
	ev->ip = (__u64)ip;
	ev->aux0 = pub_status;
	bpf_ringbuf_submit(ev, 0);
}

static long v5_micro_cb(__u32 idx, void *opaque)
{
	struct v5_micro_ctx *ctx = opaque;
	if (!ctx || idx >= V5_CAND_MAX || idx >= ctx->count)
		return 1;
	__u32 ip = L_READ_ONCE(ctx->ring->ips[idx]);
	if (!ip) return 0;

	/* A03-12: Compare 31-bit masked epoch against ent->epoch. */
	__u32 ep31 = ctx->ep_old & ~V5_EPOCH_RESET_BIT;
	struct v5_src_live_obs *ent = v5_src_obs_lookup(ctx->ep_old & 1U, &ip);
	if (!ent || L_READ_ONCE(ent->epoch) != ep31)
		return 0;
	L_BARRIER(ent->epoch);

	/* A03-11: Deduplicate candidate ring entries per epoch using bit 3 (V5_OBS_F_EVALUATED)
	 * so duplicate IPs never bypass hysteresis by stepping twice in one epoch. */
	__u32 prev_eval_flags = __sync_fetch_and_or(&ent->flags_word, (1U << 3));
	if (prev_eval_flags & (1U << 3))
		return 0;

	/* A03-2: One-way UDP services are credited proportionally per packet in observe.h;
	 * no blanket per-IP V5_OBS_F_ONE_WAY override here. */
	struct v5_src_obs snap = ent->obs;
	__u64 lw = L_READ_ONCE(ent->len_dport_word);
	snap.len_min = (__u16)(lw & 0xFFFFU);
	snap.len_max = (__u16)((lw >> 16) & 0xFFFFU);
	snap.sub_mask_16b = (__u16)(L_READ_ONCE(ent->sub_state_word) & 0xFFFFU);

	struct v5_src_state *st = bpf_map_lookup_elem(&v5_src_state, &ip);
	if (!st) {
		struct v5_src_state init = {};
		if (bpf_map_update_elem(&v5_src_state, &ip, &init, BPF_NOEXIST) &&
		    !bpf_map_lookup_elem(&v5_src_state, &ip))
			return 0;
		st = bpf_map_lookup_elem(&v5_src_state, &ip);
		if (!st) return 0;
	}

	__u8 prev_act = st->action;
	__u8 act;
	int block_expired = 0;
	/* B04 / PLAN#1 (Opsi A): When a BLOCK cooldown expires, step down to PROBATION,
	 * reset calm, cap residual CUSUM, skip v5_persrc_step() for 1 transition epoch,
	 * and publish V5_ACT_PROBATION immediately to v5_src_policy so benign sources
	 * pass traffic and elicit symmetric replies on the next epoch without re-block loops. */
	if (st->action == V5_ACT_BLOCK) {
		struct v5_src_policy_ent *cur_pol = bpf_map_lookup_elem(&v5_src_policy, &ip);
		__u64 cur_exp = cur_pol ? L_READ_ONCE(cur_pol->exp_ns) : 0ULL;
		if (!cur_pol || (cur_exp > 0ULL && ctx->now >= cur_exp)) {
			st->action = V5_ACT_PROBATION;
			st->calm = 0U;
			st->abstained = 1U;
			st->updated_pop = 0U;
			if (st->cusum > (V5_CUSUM_PROB >> 1))
				st->cusum = (V5_CUSUM_PROB >> 1);
			block_expired = 1;
		}
	}

	if (block_expired)
		act = V5_ACT_PROBATION;
	else
		act = v5_persrc_step(ctx->pop, st, &snap, ctx->allow_pop_update, NULL);
	ctx->evals++;
	if (act == V5_ACT_PROBATION) ctx->prob_cnt++;
	else if (act == V5_ACT_BLOCK) ctx->blk_cnt++;

	__u32 pub_status = v5_update_src_policy(ctx, st, ip, act, prev_act);

	if (act != prev_act || pub_status == V5_PUB_FAILED) {
		__u32 meta = ((__u32)snap.proto_cls & 0xFFU) |
		             (((__u32)prev_act & 0xFFU) << 8) |
		             ((pub_status & 0xFFU) << 16);
		v5_emit_src_event(ctx, st, ip, snap.pkts, meta);
	}
	return 0;
}

static __noinline int ph_micro(struct tstate *ts, const struct lapis_gen_bundle *b, __u64 now)
{
	if (!ts || !b) return -1;
	const struct lapis_cfg *c = &b->cfg;
	const __u32 zero = 0;
	struct v5_pop_state *pop = bpf_map_lookup_elem(&v5_pop_state, &zero);
	if (!pop) return 0;

	if (c->rebaseline_seq != ts->v5_last_rebaseline_seq) {
		v5_reset_pop(pop);
		ts->v5_last_rebaseline_seq = c->rebaseline_seq;
	}

	ts->ml_ready = pop->loda.total_ref >= V5_WARMUP_MIN ? 1U : 0U;
	if (c->v5_mode == V5_MODE_MACRO_ONLY || ts->generation_changed) {
		ts->micro_probation_cnt = 0U;
		ts->micro_blocked_cnt = 0U;
		return 0;
	}

	__u32 bank = ts->ep_old & 1U;
	struct v5_cand_ring *ring = bpf_map_lookup_elem(&v5_src_cand, &bank);
	if (!ring || L_READ_ONCE(ring->epoch) != ts->ep_old) {
		ts->micro_probation_cnt = 0U;
		ts->micro_blocked_cnt = 0U;
		return 0;
	}
	__u32 count = L_READ_ONCE(ring->count);
	if (count > V5_CAND_MAX) count = V5_CAND_MAX;

	/* Allow population baseline updates only when window is valid and all macro classes are NORMAL. */
	__u8 allow_pop = ts->valid ? 1U : 0U;
	if (allow_pop) {
#pragma unroll
		for (__u32 k = 0; k < C_N; k++) {
			struct mode_s *ms = mode_get(ts->policy_slot, k);
			if (ms && L_READ_ONCE(ms->mode) != M_NORMAL) {
				allow_pop = 0U;
				break;
			}
		}
	}

	struct v5_micro_ctx mctx = {
		.ts = ts,
		.pop = pop,
		.ring = ring,
		.now = now,
		.ep_old = ts->ep_old,
		.count = count,
		.prob_ttl_s = c->v5_probation_ttl_s ? c->v5_probation_ttl_s : 15U,
		.blk_ttl_s = c->v5_block_ttl_s ? c->v5_block_ttl_s : 30U,
		.allow_pop_update = allow_pop,
		.enforce = !!(c->flags & F_ENFORCE),
		.v5_mode = c->v5_mode,
	};
	if (count)
		bpf_loop(V5_CAND_MAX, v5_micro_cb, &mctx, 0);

	ts->micro_probation_cnt = mctx.prob_cnt;
	ts->micro_blocked_cnt = mctx.blk_cnt;
	ts->v5_micro_evals += mctx.evals;
	ts->ml_ready = pop->loda.total_ref >= V5_WARMUP_MIN ? 1U : 0U;
	return 0;
}

#endif /* LAPIS_BPF_ML_MICRO_PHASE_H */

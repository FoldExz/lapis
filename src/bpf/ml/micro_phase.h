/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Tier 2B Slow Path: PH_MICRO (v5-PerSrc-LODA over bounded candidate ring). */
#ifndef LAPIS_BPF_ML_MICRO_PHASE_H
#define LAPIS_BPF_ML_MICRO_PHASE_H

struct micro_micro_ctx {
	struct tstate *ts;
	struct micro_pop_state *pop;
	struct micro_cand_ring *ring;
	__u64 now;
	__u32 ep_old;
	__u32 count;
	__u32 prob_ttl_s;
	__u32 blk_ttl_s;
	__u32 prob_cnt;
	__u32 blk_cnt;
	__u32 evals;
	__u8  allow_pop_mask; /* C2-P0-2: per-class NORMAL bitmask (prevents cross-class M_SUSPECT freeze) */
	__u8  enforce;
	__u8  detection_mode;
	__u8  pad0;
};

static __noinline __u32 micro_update_src_policy(struct micro_micro_ctx *ctx, const struct micro_src_state *st,
                                             __u32 ip, __u8 act, __u8 prev_act)
{
	if (!ctx || !st || (act == MICRO_ACT_PASS && prev_act == MICRO_ACT_PASS))
		return MICRO_PUB_UNCHANGED;
	/* Never extend/re-arm an existing policy TTL while the source is calm and stepping down. */
	if (act == prev_act && st->calm > 0U)
		return MICRO_PUB_UNCHANGED;
	struct micro_src_policy_ent *pol = bpf_map_lookup_elem(&micro_src_policy, &ip);
	__u64 ttl_s = (act == MICRO_ACT_BLOCK) ? ctx->blk_ttl_s : (act == MICRO_ACT_PROBATION) ? ctx->prob_ttl_s : 0ULL;
	__u64 exp_ns = ttl_s ? (ctx->now + ttl_s * L_NS) : 0ULL;
	__u8 enforce_en = (act != MICRO_ACT_PASS && ctx->detection_mode == DETECT_MODE_TWOTIER) ? 1U : 0U;
	__u32 mode_pub = (ctx->detection_mode == DETECT_MODE_TWOTIER) ? MICRO_PUB_ENFORCED : MICRO_PUB_SHADOW;
	if (pol) {
		if (!enforce_en) {
			L_WRITE_ONCE(pol->pad, 0U);
			L_BARRIER(pol->exp_ns);
		}
		L_WRITE_ONCE(pol->exp_ns, 0ULL);
		L_BARRIER(pol->action);
		L_WRITE_ONCE(pol->action, act);
		if (act == MICRO_ACT_PROBATION && prev_act != MICRO_ACT_PROBATION)
			L_WRITE_ONCE(pol->prob_tat, 0ULL);
		L_WRITE_ONCE(pol->cusum, st->cusum);
		L_WRITE_ONCE(pol->last_score, st->last_score);
		L_WRITE_ONCE(pol->pad, enforce_en);
		L_BARRIER(pol->exp_ns);
		L_WRITE_ONCE(pol->exp_ns, exp_ns);
		return mode_pub;
	} else if (act != MICRO_ACT_PASS) {
		struct micro_src_policy_ent fresh = {
			.exp_ns = exp_ns,
			.prob_tat = 0ULL,
			.cusum = st->cusum,
			.last_score = st->last_score,
			.action = act,
			.pad = enforce_en,
		};
		if (bpf_map_update_elem(&micro_src_policy, &ip, &fresh, BPF_ANY)) {
			cnt_why(C_UDP, W_FAILOPEN_FULL);
			return MICRO_PUB_FAILED;
		}
		return mode_pub;
	}
	return MICRO_PUB_UNCHANGED;
}

static __noinline void micro_emit_src_event(struct micro_micro_ctx *ctx, const struct micro_src_state *st,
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
	ev->type = EV_MICRO_SRC;
	ev->cls = cls < C_N ? cls : C_UDP;
	ev->valid = ctx->ts ? ctx->ts->valid : 1U;
	ev->enforce = ctx->enforce;
	ev->detection_mode = ctx->detection_mode;
	ev->ml_ready = (ctx->pop && ctx->pop->loda.total_ref >= MICRO_WARMUP_MIN) ? 1U : 0U;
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

static long micro_micro_cb(__u32 idx, void *opaque)
{
	struct micro_micro_ctx *ctx = opaque;
	if (!ctx || idx >= MICRO_CAND_MAX || idx >= ctx->count)
		return 1;
	__u32 ip = L_READ_ONCE(ctx->ring->ips[idx]);
	if (!ip) return 0;

	/* A03-12: Compare 31-bit masked epoch against ent->epoch. */
	__u32 ep31 = ctx->ep_old & ~MICRO_EPOCH_RESET_BIT;
	struct micro_src_live_obs *ent = micro_src_obs_lookup(ctx->ep_old & 1U, &ip);
	if (!ent || L_READ_ONCE(ent->epoch) != ep31 || L_READ_ONCE(ent->key_ip) != ip)
		return 0;
	L_BARRIER(ent->epoch);

	/* A03-11: Deduplicate candidate ring entries per epoch using bit 3 (MICRO_OBS_F_EVALUATED)
	 * so duplicate IPs never bypass hysteresis by stepping twice in one epoch. */
	__u32 prev_eval_flags = __sync_fetch_and_or(&ent->flags_word, (1U << 3));
	if (prev_eval_flags & (1U << 3))
		return 0;

	/* A03-2: One-way UDP services are credited proportionally per packet in observe.h;
	 * no blanket per-IP MICRO_OBS_F_ONE_WAY override here. */
	struct micro_src_obs snap = ent->obs;
	__u64 lw = L_READ_ONCE(ent->len_dport_word);
	snap.len_min = (__u16)(lw & 0xFFFFU);
	snap.len_max = (__u16)((lw >> 16) & 0xFFFFU);
	snap.sub_mask_16b = (__u16)(L_READ_ONCE(ent->sub_state_word) & 0xFFFFU);
	/* C2-P0-1 & ML-AUD-04: Scale probation-drop reply credit ONLY from actual replies on
	 * passing packets; if 100% of packets were probation-shaped (passed == 0), abstain so
	 * zero observed replies cannot manufacture a fake f4=1.0 one-way asymmetry score. */
	__u32 pd = L_READ_ONCE(ent->prob_drop_pkts);
	int prob_blind = 0;
	if (pd > 0U) {
		__u32 passed = snap.pkts > pd ? (snap.pkts - pd) : 0U;
		if (passed == 0U) {
			prob_blind = 1;
		} else if (snap.reply_pkts > 0U) {
			__u32 eff_rep = snap.reply_pkts > passed ? passed : snap.reply_pkts;
			__u64 credit = ((__u64)pd * (__u64)eff_rep) / (__u64)passed;
			__u64 tot_rep = (__u64)snap.reply_pkts + credit;
			snap.reply_pkts = tot_rep > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)tot_rep;
		}
	}

	struct micro_src_state *st = bpf_map_lookup_elem(&micro_src_state, &ip);
	if (!st) {
		struct micro_src_state init = {};
		if (bpf_map_update_elem(&micro_src_state, &ip, &init, BPF_NOEXIST) &&
		    !bpf_map_lookup_elem(&micro_src_state, &ip))
			return 0;
		st = bpf_map_lookup_elem(&micro_src_state, &ip);
		if (!st) return 0;
	}

	__u8 prev_act = st->action;
	__u8 act;
	int block_expired = 0;
	/* B04 / PLAN#1 (Opsi A): When a BLOCK cooldown expires, step down to PROBATION,
	 * reset calm, cap residual CUSUM, skip micro_persrc_step() for 1 transition epoch,
	 * and publish MICRO_ACT_PROBATION immediately to micro_src_policy so benign sources
	 * pass traffic and elicit symmetric replies on the next epoch without re-block loops. */
	if (st->action == MICRO_ACT_BLOCK) {
		struct micro_src_policy_ent *cur_pol = bpf_map_lookup_elem(&micro_src_policy, &ip);
		__u64 cur_exp = cur_pol ? L_READ_ONCE(cur_pol->exp_ns) : 0ULL;
		if (!cur_pol || (cur_exp > 0ULL && ctx->now >= cur_exp)) {
			st->action = MICRO_ACT_PROBATION;
			st->calm = 0U;
			st->abstained = 1U;
			st->updated_pop = 0U;
			if (st->cusum > (MICRO_CUSUM_PROB >> 1))
				st->cusum = (MICRO_CUSUM_PROB >> 1);
			block_expired = 1;
		}
	}

	__u8 cls_allow_pop = (snap.proto_cls < C_N && ((ctx->allow_pop_mask >> snap.proto_cls) & 1U)) ? 1U : 0U;
	if (block_expired)
		act = MICRO_ACT_PROBATION;
	else if (prob_blind) {
		st->abstained = 1U;
		st->updated_pop = 0U;
		act = st->action;
	} else
		act = micro_persrc_step(ctx->pop, st, &snap, cls_allow_pop, NULL);
	ctx->evals++;
	if (act == MICRO_ACT_PROBATION) ctx->prob_cnt++;
	else if (act == MICRO_ACT_BLOCK) ctx->blk_cnt++;

	__u32 pub_status = micro_update_src_policy(ctx, st, ip, act, prev_act);

	if (act != prev_act || pub_status == MICRO_PUB_FAILED) {
		__u32 meta = ((__u32)snap.proto_cls & 0xFFU) |
		             (((__u32)prev_act & 0xFFU) << 8) |
		             ((pub_status & 0xFFU) << 16);
		micro_emit_src_event(ctx, st, ip, snap.pkts, meta);
	}
	return 0;
}

L_GLOBAL int ph_micro(struct tstate *ts, const struct lapis_gen_bundle *b, __u64 now)
{
	if (!ts || !b) return -1;
	const struct lapis_cfg *c = &b->cfg;
	const __u32 zero = 0;
	struct micro_pop_state *pop = bpf_map_lookup_elem(&micro_pop_state, &zero);
	if (!pop) return 0;

	if (c->rebaseline_seq != ts->micro_last_rebaseline_seq) {
		micro_reset_pop(pop);
		ts->micro_last_rebaseline_seq = c->rebaseline_seq;
	}

	ts->ml_ready = pop->loda.total_ref >= MICRO_WARMUP_MIN ? 1U : 0U;
	if (c->detection_mode == DETECT_MODE_MACRO_ONLY || ts->generation_changed) {
		ts->micro_probation_cnt = 0U;
		ts->micro_blocked_cnt = 0U;
		return 0;
	}

	__u32 bank = ts->ep_old & 1U;
	struct micro_cand_ring *ring = bpf_map_lookup_elem(&micro_src_cand, &bank);
	if (!ring || L_READ_ONCE(ring->epoch) != ts->ep_old) {
		ts->micro_probation_cnt = 0U;
		ts->micro_blocked_cnt = 0U;
		return 0;
	}
	__u32 count = L_READ_ONCE(ring->count);
	if (count > MICRO_CAND_MAX) count = MICRO_CAND_MAX;

	/* C2-P0-2: Per-class population baseline update mask (window valid AND source's macro class NORMAL). */
	__u8 allow_pop_mask = 0U;
	if (ts->valid) {
#pragma unroll
		for (__u32 k = 0; k < C_N; k++) {
			struct mode_s *ms = mode_get(ts->policy_slot, k);
			if (!ms || L_READ_ONCE(ms->mode) == M_NORMAL)
				allow_pop_mask |= (__u8)(1U << k);
		}
	}

	struct micro_micro_ctx mctx = {
		.ts = ts,
		.pop = pop,
		.ring = ring,
		.now = now,
		.ep_old = ts->ep_old,
		.count = count,
		.prob_ttl_s = c->micro_probation_ttl_s ? c->micro_probation_ttl_s : 15U,
		.blk_ttl_s = c->micro_block_ttl_s ? c->micro_block_ttl_s : 30U,
		.allow_pop_mask = allow_pop_mask,
		.enforce = !!(c->flags & F_ENFORCE),
		.detection_mode = c->detection_mode,
	};
	if (count)
		bpf_loop(MICRO_CAND_MAX, micro_micro_cb, &mctx, 0);

	ts->micro_probation_cnt = mctx.prob_cnt;
	ts->micro_blocked_cnt = mctx.blk_cnt;
	ts->micro_evals += mctx.evals;
	ts->ml_ready = pop->loda.total_ref >= MICRO_WARMUP_MIN ? 1U : 0U;
	return 0;
}

#endif /* LAPIS_BPF_ML_MICRO_PHASE_H */

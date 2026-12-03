/* LAPIS v4 dataplane observers and periodic decision integration.
 *
 * Hard invariants:
 *   - Pre-Action Invariance: v4_observe_fwd runs strictly BEFORE pk_s1/pk_s2 and
 *     never reads blocked, manual_blocks, ingress_blocks, drops, l4hit, ok_,
 *     off_ver, off_unver, chal_grants, or chal_verified.
 *   - Verifier safety: large structs live in maps (v4_scratch, v4_state, v4_ss_bank);
 *     BPF-side helpers use scalar-extracting shims + global __noinline subprograms
 *     (V4_GLOBAL_FN) taking writable PTR_TO_MAP_VALUE + scalars (BPF_F_RDONLY_PROG-safe).
 */
#ifndef LAPIS_V4_DECIDE_H
#define LAPIS_V4_DECIDE_H

V4_GLOBAL_FN int v4_note_loss(void)
{
	const __u32 zero = 0;
	__u64 *loss = bpf_map_lookup_elem(&v4_loss, &zero);
	if (loss) L_RMW_ADD(*loss, 1);
	return 0;
}

V4_GLOBAL_FN int v4_observe_rev(__u32 is_synack, __u32 is_udp_prom, __u32 ncpu)
{
	if (!is_synack && !is_udp_prom) return 0;
	if (bpf_get_smp_processor_id() >= ncpu) {
		v4_note_loss();
		return -1;
	}
	const __u32 zero = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &zero);
	if (!e) {
		v4_note_loss();
		return -1;
	}
	__u32 ep = 0;
	__u64 ws = 0;
	int ok = 0;
V4_NO_UNROLL
	for (int tries = 0; tries < 8; tries++) {
		__u32 s1 = L_READ_ONCE(e->seq);
		if (s1 & 1U) {
#if !defined(__BPF__) && (defined(__x86_64__) || defined(__i386__))
			__builtin_ia32_pause();
#endif
			continue;
		}
		L_BARRIER(e->seq);
		ep = L_READ_ONCE(e->epoch);
		ws = L_READ_ONCE(e->ws_ns);
		L_BARRIER(e->seq);
		if (s1 == L_READ_ONCE(e->seq)) {
			ok = 1;
			break;
		}
	}
	if (!ok) {
		v4_note_loss();
		return -1;
	}
	__u32 bank = ep & 1U;
	struct v4_rev_counts *r = bpf_map_lookup_elem(&v4_rev_bank, &bank);
	if (!r) {
		v4_note_loss();
		return -1;
	}
	if (r->epoch != ep || r->start_ns != ws) {
		r->start_ns = ws;
		r->rev_synack_tx = 0;
		r->rev_udp_promoted = 0;
		r->epoch = ep;
	}
	if (is_synack) r->rev_synack_tx++;
	if (is_udp_prom) r->rev_udp_promoted++;
	return 0;
}

V4_GLOBAL_FN int v4_ss_update(__u32 key_idx, __u64 packed_id, __u32 seed, __u32 ep, __u64 ws)
{
	if (key_idx >= 2U * C_N) {
		v4_note_loss();
		return -1;
	}
	struct v4_ss_bank *sb = bpf_map_lookup_elem(&v4_ss_bank, &key_idx);
	if (!sb) {
		v4_note_loss();
		return -1;
	}
	if (sb->epoch != ep || sb->start_ns != ws) {
		volatile __u64 *words = (volatile __u64 *)sb->e;
V4_NO_UNROLL
		for (__u32 i = 0; i < sizeof(sb->e) / (sizeof(*words)); i++)
			words[i] = 0ULL;
		sb->epoch = ep;
		sb->start_ns = ws;
	}
	__u32 set = (__u32)(mix64(packed_id ^ seed) >> 40) & (V4_SS_SETS - 1U);
	__u32 base = set * V4_SS_WAYS;
	__u32 minc = 0xFFFFFFFFU;
	struct v4_ss_ent *min_e = 0;
#pragma unroll
	for (int w = 0; w < (int)V4_SS_WAYS; w++) {
		struct v4_ss_ent *e = &sb->e[(base + (__u32)w) & (V4_SS_ENTRIES - 1U)];
		if (e->key == packed_id) {
			e->cnt++;
			return 0;
		}
		if (e->cnt < minc) {
			minc = e->cnt;
			min_e = e;
		}
	}
	if (min_e) {
		min_e->key = packed_id;
		min_e->cnt = minc + 1U;
		min_e->err = minc;
	}
	return 0;
}

V4_GLOBAL_FN int v4_observe_fwd_inner(struct pctx *x, __u64 recip_sub, __u32 ncpu,
                                       __u32 seed, __u32 meta)
{
	if (!x || x->cls >= C_N) return 0;
	if (x->bank >= 2U || bpf_get_smp_processor_id() >= ncpu) {
		v4_note_loss();
		return -1;
	}
	const __u32 k = x->cls;
	const __u32 key = (x->bank & 1U) * C_N + k;
	struct v4_obs_counts *v = bpf_map_lookup_elem(&v4_obs_bank, &key);
	if (!v) {
		v4_note_loss();
		return -1;
	}
	if (v->epoch != x->ep || v->start_ns != x->ws) {
		__builtin_memset(v, 0, sizeof(*v));
		v->epoch = x->ep;
		v->start_ns = x->ws;
	}

	const struct pkt *p = &x->p;
	__u64 d = x->now > x->ws ? x->now - x->ws : 0ULL;
	__u64 si = (d * recip_sub) >> 32;
	if (si > 15ULL) si = 15ULL;
	__u32 sub_idx = (__u32)si & 15U;
	__u64 packed_id = ((__u64)(k + 1U) << 56) | (k == C_ARP ? mac64(p->smac) : (__u64)p->src);

	/* Pre-action S1 structural validity check (independent of blocklists). */
	int struct_ok = 1;
	if (p->is_arp) {
		if (__builtin_memcmp(p->smac, p->sha, 6)) struct_ok = 0;
	} else {
		if (!(meta & 1U))
			struct_ok = 0;
		else if (p->proto == 6 && (!p->is_frag || p->tcp_hlen)) {
			__u8 f = p->tcpflags;
			if (!f || (f & 3U) == 3U || (f & 6U) == 6U) struct_ok = 0;
		} else if (p->proto == 1 && !p->is_frag) {
			__u8 t = p->icmptype;
			if ((t != 0 && t != 3 && t != 8 && t != 11 && t != 12) ||
			    ((t == 0 || t == 8) && p->icmpcode != 0)) {
				struct_ok = 0;
			} else if (t == 3 && p->icmpcode == 4) {
				__u16 mtu = p->icmp_mtu;
				if (!p->quoted.df || p->quoted.total_len <= 68 ||
				    (mtu && (mtu < 68 || mtu >= p->quoted.total_len)))
					struct_ok = 0;
			}
		} else if (p->proto == 17 && p->quic_undersized) {
			struct_ok = 0;
		}
	}

	if (!struct_ok) {
		v->sub_unv[sub_idx]++;
		v4_ss_update(key, packed_id, seed, x->ep, x->ws);
		return 0;
	}
	v->off_struct_ok++;

	int is_ver = 0;
	int is_op = 0;

	if (k == C_TCP) {
		if (!p->is_frag) {
			__u8 f = p->tcpflags;
			struct hs_key fk = inbound_tcp_key(p);
			if ((f & 0x12U) == 0x02U) {
				struct skey vk = lapis_tcp_grant_key(p->src, p->dst, p->dport);
				struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vk);
				__u64 grant = ve ? L_READ_ONCE(ve->exp_ns) : 0ULL;
				if (x->now < grant) is_ver = 1;
				else is_op = 1;
			} else if ((f & 0x17U) == 0x10U) {
				struct hs_ent *e = bpf_map_lookup_elem(&tcp_hs, &fk);
				__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0ULL;
				if (e && !(exp & (HS_ACTIVE_BIT | HS_TRANSIENT)) && exp > x->now &&
				    p->ack == L_READ_ONCE(e->seq) + 1U &&
				    p->seq == L_READ_ONCE(e->client_next)) {
					is_ver = 1;
					v->hs_ack_matched++;
				} else {
					struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &fk);
					if (fe && flow_live(L_READ_ONCE(fe->exp_ns), x->now))
						is_ver = 1;
				}
			} else if ((f & 0x16U) == 0x10U) {
				struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &fk);
				if (fe && flow_live(L_READ_ONCE(fe->exp_ns), x->now))
					is_ver = 1;
			}
		}
	} else if (k == C_DNS) {
		if (!p->qcomplete || !p->dns_ok)
			v->dns_bad_or_incomp++;
		if (p->dns_ok && p->qr && p->qcomplete) {
			struct dnsq_ent *e = bpf_map_lookup_elem(&dns_q, &p->dns_key);
			if (e && x->now < L_READ_ONCE(e->exp_ns)) is_ver = 1;
		}
		if (!is_ver) {
			struct skey vk = {.id = (__u64)p->src, .cls = C_DNS};
			struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vk);
			if (ve && x->now < L_READ_ONCE(ve->exp_ns)) is_ver = 1;
		}
	} else if (k == C_UDP) {
		if (!p->is_frag) {
			int refl_src = (int)((meta >> 2) & 1U);
			int refl_dst = (int)((meta >> 3) & 1U);
			__u32 udp_defdrop = (meta >> 1) & 1U;
			__u32 role = (meta >> 8) & 0xFFU;
			if (refl_src) v->off_port_anom++;
			int client = 0;
			if (!role) {
				if (udp_defdrop) client = 1;
			} else if ((role & SVC_CLIENT) && !(role & SVC_SERVER)) {
				client = 1;
			}
			if (refl_src) client = 1;

			struct u5_key uk = {.remote = p->src, .local = p->dst,
			                    .rport = p->sport, .lport = p->dport, .proto = 17};
			if (!client && (role & SVC_SERVER) && !refl_dst) {
				struct exp_ent *e = bpf_map_lookup_elem(&udp_server, &uk);
				__u64 state = e ? L_READ_ONCE(e->exp_ns) : 0ULL;
				if ((state & HS_ACTIVE_BIT) && x->now < (state & UDP_DEADLINE_MASK)) {
					is_ver = 1;
				} else {
					is_op = 1;
					if (!e || x->now >= (state & UDP_DEADLINE_MASK))
						v->udp_srv_new++;
				}
			} else {
				struct exp_ent *e = bpf_map_lookup_elem(&udp_assoc, &uk);
				if (e && x->now < L_READ_ONCE(e->exp_ns)) is_ver = 1;
				if (!is_ver) {
					struct skey vk = {.id = (__u64)p->src, .cls = C_UDP};
					struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vk);
					if (ve && x->now < L_READ_ONCE(ve->exp_ns)) is_ver = 1;
				}
			}
		}
	} else if (k == C_ICMP) {
		if (!p->is_frag) {
			if (p->icmptype == 8 && p->icmpcode == 0) {
				is_op = 1;
			} else if (p->icmptype == 0) {
				struct echo_key ek = inbound_echo_key(p);
				struct exp_ent *e = bpf_map_lookup_elem(&icmp_echo, &ek);
				if (e && x->now < L_READ_ONCE(e->exp_ns)) is_ver = 1;
				else v->icmp_bad_err_or_unp++;
			} else {
				if (icmp_error_matches(x)) is_ver = 1;
				else v->icmp_bad_err_or_unp++;
			}
			if (!is_ver) {
				struct skey vk = {.id = (__u64)p->src, .cls = C_ICMP};
				struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vk);
				if (ve && x->now < L_READ_ONCE(ve->exp_ns)) is_ver = 1;
			}
		}
	} else if (k == C_ARP) {
		__u64 mac = mac64(p->smac);
		struct arp_ent *ae = bpf_map_lookup_elem(&arp_mac, &mac);
		if (((meta >> 4) & 1U) ||
		    (ae && x->now < L_READ_ONCE(ae->known_until) && (p->arpop == 1 || p->arpop == 2))) {
			is_ver = 1;
		} else if (p->arpop == 1) {
			is_op = 1;
		} else {
			v->arp_unsol_reply++;
		}
	}

	if (is_ver) {
		v->off_ver_pre++;
	} else {
		v->sub_unv[sub_idx]++;
		if (is_op) v->off_opener++;
		else v->off_unver_req++;
		v4_ss_update(key, packed_id, seed, x->ep, x->ws);
	}
	return 0;
}

static __noinline void v4_observe_fwd(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || x->cls >= C_N) return;
	const struct pkt *p = &x->p;
	__u32 k = x->cls;
	__u32 meta = 0;
	if (!p->is_arp) {
		int local = c->topology == TOPOLOGY_HOST
		            ? host_local_v4(c->outside_if, p->src, c->protected_ip)
		            : (p->src & c->inside_mask) == c->inside_net;
		if (!local && (!bogon_src(p->src, c) || x->dhcp))
			meta |= 1U;
		if (k == C_UDP && !p->is_frag) {
			if (reflection_port(c, p->sport)) meta |= (1U << 2);
			if (reflection_port(c, p->dport)) meta |= (1U << 3);
			if (c->flags & F_UDP_DEFDROP)     meta |= (1U << 1);
			struct svc_key sk = {.ip = p->dst, .port = p->dport, .proto = 17};
			__u32 role = lookup_service(c, &sk);
			meta |= ((role & 0xFFU) << 8);
		}
	} else {
		if (is_gateway_mac(c, mac64(p->smac)))
			meta |= (1U << 4);
	}
	v4_observe_fwd_inner(x, c->recip_sub, c->ncpu, c->seed, meta);
}

static __always_inline void v4_on_rotate(__u32 cur_ep)
{
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v4_scratch, &zero);
	__u64 *loss = bpf_map_lookup_elem(&v4_loss, &zero);
	if (!sc || !loss) return;
	__u64 count = L_READ_ONCE(*loss);
	sc->retired_loss = count;
	sc->window_complete = sc->started && sc->tracked_epoch == cur_ep &&
	                      sc->start_loss == count;
	sc->start_loss = count;
	sc->tracked_epoch = cur_ep + 1U;
	sc->started = 1U;
}

struct v4_merge_ctx {
	__u64 ws_old;
	__u32 ep_old;
	__u32 key;
};

static long v4_merge_rev_cb(__u32 cpu, void *opaque)
{
	const struct v4_merge_ctx *ctx = opaque;
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v4_scratch, &zero);
	if (!sc) return 1;
	__u32 bank = ctx->key & 1U;
	cpu &= LAPIS_MAXCPU - 1U;
	struct v4_rev_counts *r = bpf_map_lookup_percpu_elem(&v4_rev_bank, &bank, cpu);
	if (!r || r->epoch != ctx->ep_old || r->start_ns != ctx->ws_old) return 0;
	sc->rev_synack_tx += r->rev_synack_tx;
	sc->rev_udp_promoted += r->rev_udp_promoted;
	return 0;
}

static long v4_merge_fwd_cb(__u32 cpu, void *opaque)
{
	const struct v4_merge_ctx *ctx = opaque;
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v4_scratch, &zero);
	if (!sc) return 1;
	__u32 key = ctx->key;
	cpu &= LAPIS_MAXCPU - 1U;
	struct v4_obs_counts *v = bpf_map_lookup_percpu_elem(&v4_obs_bank, &key, cpu);
	if (!v || v->epoch != ctx->ep_old || v->start_ns != ctx->ws_old) return 0;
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

struct v4_ss_merge_ctx {
	struct v4_scratch_buf *sc;
	__u64 ws_old;
	__u32 ep_old;
	__u32 key;
	__u32 top[8];
};

static __always_inline void v4_ss_cand_add(struct v4_scratch_buf *sc, __u64 key, __u32 cnt)
{
	__u32 h = (__u32)(mix64(key) >> 40) & (V4_CAND_N - 1U);
#pragma unroll
	for (int p = 0; p < 8; p++) {
		__u32 i = (h + (__u32)p) & (V4_CAND_N - 1U);
		struct v4_ss_ent *e = &sc->cand[i];
		if (e->key == key) {
			e->cnt += cnt;
			return;
		}
		if (!e->key) {
			e->key = key;
			e->cnt = cnt;
			return;
		}
	}
}

static long v4_merge_ss_cpu_cb(__u32 cpu, void *opaque)
{
	struct v4_ss_merge_ctx *ctx = opaque;
	cpu &= LAPIS_MAXCPU - 1U;
	__u32 key = ctx->key;
	struct v4_ss_bank *sb = bpf_map_lookup_percpu_elem(&v4_ss_bank, &key, cpu);
	if (!sb || sb->epoch != ctx->ep_old || sb->start_ns != ctx->ws_old) return 0;
V4_NO_UNROLL
	for (__u32 i = 0U; i < V4_SS_ENTRIES; i++) {
		__u64 k = sb->e[i].key;
		__u32 c = sb->e[i].cnt;
		if (k && c) v4_ss_cand_add(ctx->sc, k, c);
	}
	return 0;
}

static long v4_merge_ss_scan_cb(__u32 i, void *opaque)
{
	struct v4_ss_merge_ctx *ctx = opaque;
	if (i >= V4_CAND_N) return 1;
	struct v4_ss_ent *e = &ctx->sc->cand[i];
	if (!e->key) return 0;
	__u32 v = e->cnt;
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

V4_GLOBAL_FN __u64 v4_merge_ss_cls(struct v4_scratch_buf *sc, __u32 key,
                                    __u32 ncpu, __u32 ep_old, __u64 ws_old)
{
	if (!sc || !ncpu) return 0ULL;
	volatile __u64 *words = (volatile __u64 *)sc->cand;
V4_NO_UNROLL
	for (__u32 i = 0U; i < sizeof(sc->cand) / (sizeof(*words)); i++)
		words[i] = 0ULL;
	struct v4_ss_merge_ctx ctx = {
		.sc = sc,
		.ws_old = ws_old,
		.ep_old = ep_old,
		.key = key,
	};
	bpf_loop(ncpu, v4_merge_ss_cpu_cb, &ctx, 0);
	bpf_loop(V4_CAND_N, v4_merge_ss_scan_cb, &ctx, 0);
	__u64 sum = 0ULL;
#pragma unroll
	for (int j = 0; j < 8; j++)
		sum += (__u64)ctx.top[j];
	return sum;
}

struct v4_step_eng_ctx {
	struct v4_scratch_buf *sc;
	__u32 cls;
	__u8  eval_mask;
	__u8  do_rebaseline;
	__u8  hst_mode;
	__u8  pad;
};

static long v4_step_eng_cb(__u32 eng, void *opaque)
{
	struct v4_step_eng_ctx *ctx = opaque;
	if (eng >= V4_ENG_N) return 1;
	if (!(ctx->eval_mask & (1U << eng))) return 0;
	__u32 idx = eng * C_N + ctx->cls;
	struct v4_cls_state *st = bpf_map_lookup_elem(&v4_state, &idx);
	if (!st) return 0;
	if (ctx->do_rebaseline)
		__builtin_memset(st, 0, sizeof(*st));
	__u8 m = v4_mode_step(st, &ctx->sc->obs, (__u8)eng);
	if (eng == V4_ENG_HST) ctx->hst_mode = m;
	return 0;
}

V4_GLOBAL_FN int v4_build_cls_obs(struct tstate *ts, struct v4_scratch_buf *sc, __u32 k, __u32 ncpu)
{
	if (!ts || !sc || k >= C_N) return 0;
	__u32 bank = ts->ep_old & 1U;
	__u8 x_missing = (sc->window_complete && !ts->generation_changed) ? 0U : 1U;
	__u8 valid = ts->valid ? 1U : 0U;
	__u64 dt_ns = ts->dt_ns ? ts->dt_ns : sc->window_ns;

	__builtin_memset(&sc->obs, 0, sizeof(sc->obs));
	sc->obs.cls = k;
	sc->obs.dt_ns = dt_ns;
	sc->obs.off_pkts = ts->c[k].off_pkts;
	sc->obs.off_bytes = ts->c[k].off_bytes;
	sc->obs.l3_rate = sc->l3_rate[k];
	sc->obs.floor_pps = sc->floor_pps[k];
	sc->obs.valid = valid;
	sc->obs.x_missing = x_missing;
	/* Assumes DIR_REV (TOPOLOGY_INLINE) or lapis_egress/lapis_egress_tc (TOPOLOGY_HOST)
	 * is attached; ABI 10 struct lapis_cfg has no blind_egress flag. */
	sc->obs.blind_egress = 0U;
V4_NO_UNROLL
	for (__u32 i = 0; i < 8U; i++)
		sc->obs.szh[i] = ts->c[k].szh[i];

	struct v4_merge_ctx mctx = {.ws_old = ts->ws_old, .ep_old = ts->ep_old, .key = bank * C_N + k};
	if (ncpu) bpf_loop(ncpu, v4_merge_fwd_cb, &mctx, 0);
	sc->obs.unv_top8 = (ts->c[k].off_pkts && ncpu)
	                   ? v4_merge_ss_cls(sc, bank * C_N + k, ncpu, ts->ep_old, ts->ws_old)
	                   : 0ULL;

	if (k == C_TCP) sc->obs.rev_synack_tx = sc->rev_synack_tx;
	if (k == C_UDP) sc->obs.rev_udp_promoted = sc->rev_udp_promoted;
	return 0;
}

V4_GLOBAL_FN int v4_prepare_epoch(struct tstate *ts, struct v4_scratch_buf *sc, __u32 ncpu)
{
	if (!ts || !sc) return 0;
	__u32 bank = ts->ep_old & 1U;
	sc->rev_synack_tx = 0ULL;
	sc->rev_udp_promoted = 0ULL;
	struct v4_merge_ctx mctx = {.ws_old = ts->ws_old, .ep_old = ts->ep_old, .key = bank};
	if (ncpu) bpf_loop(ncpu, v4_merge_rev_cb, &mctx, 0);
	return 0;
}

static __always_inline void v4_ph_decide(struct tstate *ts, const struct lapis_gen_bundle *b)
{
	if (!ts || !b) return;
	const __u32 zero = 0;
	struct v4_scratch_buf *sc = bpf_map_lookup_elem(&v4_scratch, &zero);
	if (!sc) return;
	__u32 ncpu = b->cfg.ncpu > LAPIS_MAXCPU ? LAPIS_MAXCPU : b->cfg.ncpu;
	sc->ncpu = ncpu;
	sc->window_ns = b->cfg.window_ns;
#pragma unroll
	for (__u32 k = 0; k < C_N; k++) {
		sc->l3_rate[k] = b->cfg.l3_rate[k];
		sc->floor_pps[k] = b->cfg.floor_pps[k];
	}
	v4_prepare_epoch(ts, sc, ncpu);

	const struct v4_ctrl_cfg *vc = bpf_map_lookup_elem(&v4_ctrl, &zero);
	__u8 eval_mask = (vc && vc->eval_mask) ? vc->eval_mask : V4_EVAL_MASK_ALL;
	if (vc && vc->enforce_enable && vc->active_engine < V4_ENG_N)
		eval_mask |= (__u8)(1U << vc->active_engine);
	__u8 do_rebaseline = 0U;
	if (vc && vc->rebaseline_seq != sc->last_rebaseline_seq) {
		sc->last_rebaseline_seq = vc->rebaseline_seq;
		do_rebaseline = 1U;
	}

V4_NO_UNROLL
	for (__u32 k = 0; k < C_N; k++) {
		v4_build_cls_obs(ts, sc, k, ncpu);
		struct v4_step_eng_ctx ectx = {
			.sc = sc,
			.cls = k,
			.eval_mask = eval_mask,
			.do_rebaseline = do_rebaseline,
			.hst_mode = M_NORMAL,
		};
		bpf_loop(V4_ENG_N, v4_step_eng_cb, &ectx, 0);
		__u32 idx_r = k;
		struct v4_cls_state *st_r = bpf_map_lookup_elem(&v4_state, &idx_r);
		if (st_r) st_r->shadow_mode = ectx.hst_mode;
	}
}

#endif

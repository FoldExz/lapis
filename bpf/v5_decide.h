/* LAPIS v5 (ABI 15) Two-Tier Dataplane Observers & Periodic Decision Integration.
 *
 * Tier 2A (Macro Class Guard — LAPIS-R+ / selectable via macro_eval_mask):
 *   - Strictly pre-action: v5_observe_fwd runs BEFORE pk_s1/pk_s2.
 *   - Closes W2-08/W4-01 (only evaluates active engines in macro_eval_mask),
 *     W2-09 (win_cpu pin + store-release barrier on v5_rev_bank),
 *     W2-10 (explicit blind_egress propagation), W2-07 (IPv4 fragment observation).
 *
 * Tier 2B (Micro Per-Source In-Kernel ML — v5-PerSrc-LODA):
 *   - Zero spoofed LRU allocation (Wang et al. 2022): v5_observe_src_fwd is ONLY
 *     called after S1+S2+S3 for verified / verified_host (non-spoofed) IPv4 traffic.
 *   - Pure O(1) fast-path updates into 2-bank epoch-rotated LRU_HASH (v5_src_obs_{0,1})
 *     and bounded 64-entry candidate ring (v5_src_cand).
 *   - Separate timer phase PH_MICRO runs bpf_loop(V5_CAND_MAX) calling v5_persrc_step(),
 *     updates v5_src_policy (PASS / PROBATION / BLOCK), and emits EV_V5_SRC on change.
 */
#ifndef LAPIS_V5_DECIDE_H
#define LAPIS_V5_DECIDE_H

/* --------------------------------------------------------------------------
 * Tier 2A: Pre-Action Macro Observers
 * -------------------------------------------------------------------------- */
V4_GLOBAL_FN int v5_note_loss(void)
{
	const __u32 zero = 0;
	__u64 *loss = bpf_map_lookup_elem(&v5_loss, &zero);
	if (loss) L_RMW_ADD(*loss, 1);
	return 0;
}

/* Dekker-pinned reverse observer with store-release barrier before r->epoch (closes W2-09). */
V4_GLOBAL_FN int v5_observe_rev(__u32 is_synack, __u32 is_udp_prom, __u32 ncpu)
{
	if (!is_synack && !is_udp_prom) return 0;
	if (bpf_get_smp_processor_id() >= ncpu) {
		v5_note_loss();
		return -1;
	}
	const __u32 zero = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &zero);
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &zero);
	if (!e || !w) {
		v5_note_loss();
		return -1;
	}
	__u32 ep = 0, bank = 0;
	__u64 ws = 0;
	int pinned = 0;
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
		if (s1 != L_READ_ONCE(e->seq)) continue;
		bank = ep & 1U;
		L_RMW_ADD(w->active[bank & 1U], 1U);
		if (L_READ_ONCE(e->seq) == s1 && L_READ_ONCE(e->epoch) == ep) {
			pinned = 1;
			break;
		}
		L_RMW_ADD(w->active[bank & 1U], (__u32)-1);
	}
	if (!pinned) {
		v5_note_loss();
		return -1;
	}
	__u32 bkey = bank & 1U;
	struct v4_rev_counts *r = bpf_map_lookup_elem(&v5_rev_bank, &bkey);
	if (!r) {
		L_RMW_ADD(w->active[bank & 1U], (__u32)-1);
		v5_note_loss();
		return -1;
	}
	if (L_READ_ONCE(r->epoch) != ep || L_READ_ONCE(r->start_ns) != ws) {
		L_WRITE_ONCE(r->start_ns, ws);
		L_WRITE_ONCE(r->rev_synack_tx, 0ULL);
		L_WRITE_ONCE(r->rev_udp_promoted, 0ULL);
		L_BARRIER(r->epoch);
		L_WRITE_ONCE(r->epoch, ep);
	}
	if (is_synack) L_WRITE_ONCE(r->rev_synack_tx, r->rev_synack_tx + 1ULL);
	if (is_udp_prom) L_WRITE_ONCE(r->rev_udp_promoted, r->rev_udp_promoted + 1ULL);
	L_BARRIER(w->active[bank & 1U]);
	L_RMW_ADD(w->active[bank & 1U], (__u32)-1);
	return 0;
}

V4_GLOBAL_FN int v5_ss_update(__u32 key_idx, __u64 packed_id, __u32 seed, __u32 ep, __u64 ws)
{
	if (key_idx >= 2U * C_N) {
		v5_note_loss();
		return -1;
	}
	struct v4_ss_bank *sb = bpf_map_lookup_elem(&v5_ss_bank, &key_idx);
	if (!sb) {
		v5_note_loss();
		return -1;
	}
	if (sb->epoch != ep || sb->start_ns != ws) {
		volatile __u64 *words = (volatile __u64 *)sb->e;
V4_NO_UNROLL
		for (__u32 i = 0; i < sizeof(sb->e) / (sizeof(*words)); i++)
			words[i] = 0ULL;
		sb->start_ns = ws;
		L_BARRIER(sb->epoch);
		sb->epoch = ep;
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

V4_GLOBAL_FN int v5_observe_fwd_inner(struct pctx *x, __u64 recip_sub, __u32 ncpu,
                                      __u32 seed, __u32 meta)
{
	if (!x || x->cls >= C_N) return 0;
	if (x->bank >= 2U || bpf_get_smp_processor_id() >= ncpu) {
		v5_note_loss();
		return -1;
	}
	const __u32 k = x->cls;
	const __u32 key = (x->bank & 1U) * C_N + k;
	struct v4_obs_counts *v = bpf_map_lookup_elem(&v5_obs_bank, &key);
	if (!v) {
		v5_note_loss();
		return -1;
	}
	if (v->epoch != x->ep || v->start_ns != x->ws) {
		__builtin_memset(v, 0, sizeof(*v));
		v->start_ns = x->ws;
		L_BARRIER(v->epoch);
		v->epoch = x->ep;
	}

	const struct pkt *p = &x->p;
	__u64 d = x->now > x->ws ? x->now - x->ws : 0ULL;
	__u64 si = (d * recip_sub) >> 32;
	if (si > 15ULL) si = 15ULL;
	__u32 sub_idx = (__u32)si & 15U;
	__u64 packed_id = ((__u64)(k + 1U) << 56) | (k == C_ARP ? mac64(p->smac) : (__u64)p->src);

	if (!p->is_arp && p->is_frag)
		v->ipv4_frags++;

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
		v5_ss_update(key, packed_id, seed, x->ep, x->ws);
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
				/* Active table is separate from udp_pending (W2-05). */
				struct exp_ent *ae = bpf_map_lookup_elem(&udp_server, &uk);
				__u64 astate = ae ? L_READ_ONCE(ae->exp_ns) : 0ULL;
				if ((astate & HS_ACTIVE_BIT) && x->now < (astate & UDP_DEADLINE_MASK)) {
					is_ver = 1;
				} else {
					is_op = 1;
					struct exp_ent *pe = bpf_map_lookup_elem(&udp_pending, &uk);
					__u64 pstate = pe ? L_READ_ONCE(pe->exp_ns) : 0ULL;
					if (!pe || x->now >= (pstate & UDP_DEADLINE_MASK))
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
		v5_ss_update(key, packed_id, seed, x->ep, x->ws);
	}
	return 0;
}

static __noinline void v5_observe_fwd(struct pctx *x, const struct lapis_cfg *c)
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
	v5_observe_fwd_inner(x, c->recip_sub, c->ncpu, c->seed, meta);
}

/* --------------------------------------------------------------------------
 * Tier 2B: O(1) Per-Source Behavioral Observer (Verified / Non-Spoofed Only)
 * -------------------------------------------------------------------------- */
static __always_inline struct v5_src_live_obs *v5_src_obs_lookup(__u32 bank, const __u32 *ip)
{
	return (bank & 1U) ? bpf_map_lookup_elem(&v5_src_obs_1, ip)
	                   : bpf_map_lookup_elem(&v5_src_obs_0, ip);
}

static __always_inline long v5_src_obs_insert(__u32 bank, const __u32 *ip,
                                              const struct v5_src_live_obs *val)
{
	return (bank & 1U) ? bpf_map_update_elem(&v5_src_obs_1, ip, val, BPF_ANY)
	                   : bpf_map_update_elem(&v5_src_obs_0, ip, val, BPF_ANY);
}

static __always_inline void v5_cand_push(__u32 bank, __u32 ep, __u32 ip)
{
	__u32 b = bank & 1U;
	struct v5_cand_ring *ring = bpf_map_lookup_elem(&v5_src_cand, &b);
	if (!ring) return;
	__u32 cur_ep = L_READ_ONCE(ring->epoch);
	if (cur_ep != ep) {
		if (__sync_val_compare_and_swap(&ring->epoch, cur_ep, ep) == cur_ep)
			L_WRITE_ONCE(ring->count, 0U);
	}
	if (L_READ_ONCE(ring->count) >= V5_CAND_MAX) return;
	__u32 idx = __sync_fetch_and_add(&ring->count, 1U);
	if (idx < V5_CAND_MAX)
		L_WRITE_ONCE(ring->ips[idx], ip);
}

/* Pure O(1) per-source behavioral update. ONLY called for verified/non-spoofed IPv4 sources
 * that passed S1+S2+S3 (Wang et al. 2022: spoofed floods allocate 0 entries). */
V5_GLOBAL_FN int v5_observe_src_fwd_inner(struct pctx *x, __u64 recip_sub,
                                          __u32 is_opener, __u32 one_way)
{
	if (!x || x->bank >= 2U || x->cls >= C_N || x->p.is_arp || x->p.is_frag)
		return 0;
	__u32 ip = x->p.src;
	if (!ip) return 0;

	__u64 d = x->now > x->ws ? x->now - x->ws : 0ULL;
	__u64 si = (d * recip_sub) >> 32;
	if (si > 15ULL) si = 15ULL;
	__u32 sub_idx = (__u32)si & 15U;
	__u16 plen16 = x->p.len > 65535U ? 65535U : (__u16)x->p.len;
	__u16 dport = x->p.dport;

	struct v5_src_live_obs *ent = v5_src_obs_lookup(x->bank, &ip);
	if (!ent) {
		struct v5_src_live_obs init = {
			.obs = {
				.bytes = plen16,
				.pkts = 1U,
				.sub_max_pkts = 1U,
				.opener_pkts = is_opener ? 1U : 0U,
				.len_min = plen16,
				.len_max = plen16,
				.sub_mask_16b = (__u16)(1U << sub_idx),
				.proto_cls = (__u8)x->cls,
				.valid = 1U,
			},
			.last_ts_ns = x->now,
			.epoch = x->ep,
			.flags_word = one_way ? V5_OBS_F_ONE_WAY : 0U,
			.last_len = plen16,
			.last_dport = dport,
			.cur_sub_pkts = 1U,
			.cur_sub_idx = (__u8)sub_idx,
		};
		(void)v5_src_obs_insert(x->bank, &ip, &init);
		return 0;
	}

	if (L_READ_ONCE(ent->epoch) != x->ep) {
		ent->obs.bytes = plen16;
		ent->obs.len_sum_diff = 0ULL;
		ent->obs.iat_sum_ns = 0ULL;
		ent->obs.iat_abs_diff_sum_ns = 0ULL;
		ent->obs.pkts = 1U;
		ent->obs.sub_max_pkts = 1U;
		ent->obs.dport_changes = 0U;
		ent->obs.opener_pkts = is_opener ? 1U : 0U;
		ent->obs.reply_pkts = 0U;
		ent->obs.len_min = plen16;
		ent->obs.len_max = plen16;
		ent->obs.sub_mask_16b = (__u16)(1U << sub_idx);
		ent->obs.proto_cls = (__u8)x->cls;
		ent->obs.valid = 1U;
		ent->obs.pad0 = 0U;
		ent->last_ts_ns = x->now;
		ent->prev_iat_ns = 0ULL;
		ent->flags_word = one_way ? V5_OBS_F_ONE_WAY : 0U;
		ent->last_len = plen16;
		ent->last_dport = dport;
		ent->cur_sub_pkts = 1U;
		ent->cur_sub_idx = (__u8)sub_idx;
		L_BARRIER(ent->epoch);
		L_WRITE_ONCE(ent->epoch, x->ep);
		return 0;
	}

	ent->obs.bytes += plen16;
	ent->obs.pkts += 1U;
	if (plen16 < ent->obs.len_min) ent->obs.len_min = plen16;
	if (plen16 > ent->obs.len_max) ent->obs.len_max = plen16;
	__u16 prev_l = ent->last_len;
	ent->obs.len_sum_diff += plen16 >= prev_l ? (__u64)(plen16 - prev_l) : (__u64)(prev_l - plen16);
	ent->last_len = plen16;

	__u64 iat = x->now >= ent->last_ts_ns ? (x->now - ent->last_ts_ns) : 0ULL;
	ent->obs.iat_sum_ns += iat;
	if (ent->flags_word & V5_OBS_F_HAS_IAT) {
		__u64 piat = ent->prev_iat_ns;
		ent->obs.iat_abs_diff_sum_ns += iat >= piat ? (iat - piat) : (piat - iat);
	} else {
		ent->flags_word |= V5_OBS_F_HAS_IAT;
	}
	ent->prev_iat_ns = iat;
	ent->last_ts_ns = x->now;

	ent->obs.sub_mask_16b |= (__u16)(1U << sub_idx);
	if (sub_idx == ent->cur_sub_idx) {
		if (ent->cur_sub_pkts < 65535U) ent->cur_sub_pkts++;
	} else {
		ent->cur_sub_idx = (__u8)sub_idx;
		ent->cur_sub_pkts = 1U;
	}
	if ((__u32)ent->cur_sub_pkts > ent->obs.sub_max_pkts)
		ent->obs.sub_max_pkts = (__u32)ent->cur_sub_pkts;

	if (dport != ent->last_dport) {
		ent->obs.dport_changes += 1U;
		ent->last_dport = dport;
	}
	if (is_opener)
		ent->obs.opener_pkts += 1U;
	if (one_way)
		ent->flags_word |= V5_OBS_F_ONE_WAY;

	if (ent->obs.pkts >= V5_MIN_SRC_PKTS &&
	    !(L_READ_ONCE(ent->flags_word) & V5_OBS_F_IN_CAND)) {
		__u32 prev_f = __sync_fetch_and_or(&ent->flags_word, V5_OBS_F_IN_CAND);
		if (!(prev_f & V5_OBS_F_IN_CAND))
			v5_cand_push(x->bank, x->ep, ip);
	}
	return 0;
}

static __always_inline void v5_observe_src_fwd(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || c->v5_mode == V5_MODE_MACRO_ONLY) return;
	if (x->p.is_arp || x->p.is_frag || !(x->ver || x->host_ver)) return;
	if (x->p.src == c->protected_ip || (c->gateway_ip && x->p.src == c->gateway_ip)) return;
	__u32 is_opener = 0U;
	if (x->p.proto == 6 && (x->p.tcpflags & 0x12U) == 0x02U) is_opener = 1U;
	else if (x->p.proto == 1 && x->p.icmptype == 8 && x->p.icmpcode == 0) is_opener = 1U;
	else if (x->p.proto == 17 && x->udp_server == 1) is_opener = 1U;
	v5_observe_src_fwd_inner(x, c->recip_sub, is_opener, x->one_way);
}

/* Reverse-path reply attribution: LOOKUP ONLY (0 allocation) for sources already tracked. */
V5_GLOBAL_FN int v5_observe_src_rev(__u32 remote_ip)
{
	if (!remote_ip) return 0;
	const __u32 zero = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &zero);
	if (!e) return 0;
	__u32 ep = L_READ_ONCE(e->epoch);
	struct v5_src_live_obs *ent = v5_src_obs_lookup(ep & 1U, &remote_ip);
	if (ent && L_READ_ONCE(ent->epoch) == ep)
		L_RMW_ADD(ent->obs.reply_pkts, 1U);
	return 0;
}

/* --------------------------------------------------------------------------
 * Tier 2A Slow Path: Rotate / Merge / Macro Decide
 * -------------------------------------------------------------------------- */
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
		L_WRITE_ONCE(ring->count, 0U);
		L_BARRIER(ring->epoch);
		L_WRITE_ONCE(ring->epoch, next_ep);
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

struct v5_ss_merge_ctx {
	struct v4_scratch_buf *sc;
	__u64 ws_old;
	__u32 ep_old;
	__u32 key;
	__u32 top[8];
};

static __always_inline void v5_ss_cand_add(struct v4_scratch_buf *sc, __u64 key, __u32 cnt)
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

static long v5_merge_ss_cpu_cb(__u32 cpu, void *opaque)
{
	struct v5_ss_merge_ctx *ctx = opaque;
	cpu &= LAPIS_MAXCPU - 1U;
	__u32 key = ctx->key;
	struct v4_ss_bank *sb = bpf_map_lookup_percpu_elem(&v5_ss_bank, &key, cpu);
	if (!sb || sb->epoch != ctx->ep_old || sb->start_ns != ctx->ws_old) return 0;
V4_NO_UNROLL
	for (__u32 i = 0U; i < V4_SS_ENTRIES; i++) {
		__u64 k = sb->e[i].key;
		__u32 c = sb->e[i].cnt;
		if (k && c) v5_ss_cand_add(ctx->sc, k, c);
	}
	return 0;
}

static long v5_merge_ss_scan_cb(__u32 i, void *opaque)
{
	struct v5_ss_merge_ctx *ctx = opaque;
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

V4_GLOBAL_FN __u64 v5_merge_ss_cls(struct v4_scratch_buf *sc, __u32 key,
                                   __u32 ncpu, __u32 ep_old, __u64 ws_old)
{
	if (!sc || !ncpu) return 0ULL;
	volatile __u64 *words = (volatile __u64 *)sc->cand;
V4_NO_UNROLL
	for (__u32 i = 0U; i < sizeof(sc->cand) / (sizeof(*words)); i++)
		words[i] = 0ULL;
	struct v5_ss_merge_ctx ctx = {
		.sc = sc,
		.ws_old = ws_old,
		.ep_old = ep_old,
		.key = key,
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
	if (!(ctx->eval_mask & (1U << eng))) return 0;
	__u32 idx = eng * C_N + ctx->cls;
	struct v4_cls_state *st = bpf_map_lookup_elem(&v5_macro_state, &idx);
	if (!st) return 0;
	if (ctx->do_rebaseline)
		__builtin_memset(st, 0, sizeof(*st));
	(void)v4_mode_step(st, &ctx->sc->obs, (__u8)eng);
	return 0;
}

V4_GLOBAL_FN int v5_build_cls_obs(struct tstate *ts, struct v4_scratch_buf *sc, __u32 k, __u32 ncpu)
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
	sc->obs.blind_egress = sc->blind_egress;
V4_NO_UNROLL
	for (__u32 i = 0; i < 8U; i++)
		sc->obs.szh[i] = ts->c[k].szh[i];

	struct v5_merge_ctx mctx = {.ws_old = ts->ws_old, .ep_old = ts->ep_old, .key = bank * C_N + k};
	if (ncpu) bpf_loop(ncpu, v5_merge_fwd_cb, &mctx, 0);
	sc->obs.unv_top8 = (ts->c[k].off_pkts && ncpu)
	                   ? v5_merge_ss_cls(sc, bank * C_N + k, ncpu, ts->ep_old, ts->ws_old)
	                   : 0ULL;

	if (k == C_TCP) sc->obs.rev_synack_tx = sc->rev_synack_tx;
	if (k == C_UDP) sc->obs.rev_udp_promoted = sc->rev_udp_promoted;
	return 0;
}

V4_GLOBAL_FN int v5_prepare_epoch(struct tstate *ts, struct v4_scratch_buf *sc, __u32 ncpu)
{
	if (!ts || !sc) return 0;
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

/* --------------------------------------------------------------------------
 * Tier 2B Slow Path: PH_MICRO (v5-PerSrc-LODA over bounded candidate ring)
 * -------------------------------------------------------------------------- */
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

static __noinline void v5_update_src_policy(struct v5_micro_ctx *ctx, const struct v5_src_state *st,
                                            __u32 ip, __u8 act, __u8 prev_act)
{
	if (!ctx || !st || (act == V5_ACT_PASS && prev_act == V5_ACT_PASS))
		return;
	struct v5_src_policy_ent *pol = bpf_map_lookup_elem(&v5_src_policy, &ip);
	__u64 ttl_s = (act == V5_ACT_BLOCK) ? ctx->blk_ttl_s : (act == V5_ACT_PROBATION) ? ctx->prob_ttl_s : 0ULL;
	__u64 exp_ns = ttl_s ? (ctx->now + ttl_s * L_NS) : 0ULL;
	if (pol) {
		L_WRITE_ONCE(pol->action, act);
		L_WRITE_ONCE(pol->cusum, st->cusum);
		L_WRITE_ONCE(pol->last_score, st->last_score);
		L_BARRIER(pol->exp_ns);
		L_WRITE_ONCE(pol->exp_ns, exp_ns);
	} else if (act != V5_ACT_PASS) {
		struct v5_src_policy_ent fresh = {
			.exp_ns = exp_ns,
			.prob_tat = 0ULL,
			.cusum = st->cusum,
			.last_score = st->last_score,
			.action = act,
		};
		(void)bpf_map_update_elem(&v5_src_policy, &ip, &fresh, BPF_ANY);
	}
}

static __noinline void v5_emit_src_event(struct v5_micro_ctx *ctx, const struct v5_src_state *st,
                                         __u32 ip, __u8 cls, __u8 prev_act)
{
	if (!ctx || !st) return;
	struct lapis_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		if (ctx->ts) ctx->ts->ev_drops++;
		return;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->abi = LAPIS_ABI;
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
	ev->ip = (__u64)ip;
	bpf_ringbuf_submit(ev, 0);
}

static long v5_micro_cb(__u32 idx, void *opaque)
{
	struct v5_micro_ctx *ctx = opaque;
	if (!ctx || idx >= V5_CAND_MAX || idx >= ctx->count)
		return 1;
	__u32 ip = L_READ_ONCE(ctx->ring->ips[idx]);
	if (!ip) return 0;

	struct v5_src_live_obs *ent = v5_src_obs_lookup(ctx->ep_old & 1U, &ip);
	if (!ent || L_READ_ONCE(ent->epoch) != ctx->ep_old)
		return 0;

	/* Respect configured 1-way fire-and-forget UDP services (no f4 asymmetry FP). */
	if (ent->flags_word & V5_OBS_F_ONE_WAY) {
		ent->obs.reply_pkts = ent->obs.pkts;
		ent->obs.opener_pkts = 0U;
	}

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
	__u8 act = v5_persrc_step(ctx->pop, st, &ent->obs, ctx->allow_pop_update, NULL);
	ctx->evals++;
	if (act == V5_ACT_PROBATION) ctx->prob_cnt++;
	else if (act == V5_ACT_BLOCK) ctx->blk_cnt++;

	v5_update_src_policy(ctx, st, ip, act, prev_act);

	if (act != prev_act)
		v5_emit_src_event(ctx, st, ip, ent->obs.proto_cls, prev_act);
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

#endif /* LAPIS_V5_DECIDE_H */

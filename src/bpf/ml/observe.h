/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Tier 2A & Tier 2B pre-action dataplane observers. */
#ifndef LAPIS_BPF_ML_OBSERVE_H
#define LAPIS_BPF_ML_OBSERVE_H

/* --------------------------------------------------------------------------
 * Tier 2A: Pre-Action Macro Observers
 * -------------------------------------------------------------------------- */
MACRO_GLOBAL_FN int macro_note_loss(void)
{
	const __u32 zero = 0;
	__u64 *loss = bpf_map_lookup_elem(&macro_loss, &zero);
	if (loss) L_RMW_ADD(*loss, 1);
	return 0;
}

struct ml_rev_pin_ctx {
	struct epoch_s *e;
	struct win_cpu_s *w;
	__u32 ep;
	__u32 bank;
	__u64 ws;
	int pinned;
};

static long ml_rev_pin_cb(__u32 idx, void *opaque)
{
	struct ml_rev_pin_ctx *c = opaque;
	(void)idx;
	__u32 s1 = L_READ_ONCE(c->e->seq);
	if (s1 & 1U) {
#if !defined(__BPF__) && (defined(__x86_64__) || defined(__i386__))
		__builtin_ia32_pause();
#else
		L_COMPILER_BARRIER();
#endif
		return 0;
	}
	L_BARRIER(c->e->seq);
	__u32 ep = L_READ_ONCE(c->e->epoch);
	__u64 ws = L_READ_ONCE(c->e->ws_ns);
	L_BARRIER(c->e->seq);
	if (s1 != L_READ_ONCE(c->e->seq)) return 0;
	__u32 bank = ep & 1U;
	L_RMW_ADD(c->w->active[bank & 1U], 1U);
	if (L_READ_ONCE(c->e->seq) == s1 && L_READ_ONCE(c->e->epoch) == ep) {
		c->ep = ep;
		c->bank = bank;
		c->ws = ws;
		c->pinned = 1;
		return 1;
	}
	L_RMW_ADD(c->w->active[bank & 1U], (__u32)-1);
	return 0;
}

/* Dekker-pinned reverse observer with store-release barrier before r->epoch (closes W2-09). */
MACRO_GLOBAL_FN int macro_observe_rev(__u32 is_synack, __u32 is_udp_prom, __u32 ncpu)
{
	if (!is_synack && !is_udp_prom) return 0;
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	if (!ncpu || bpf_get_smp_processor_id() >= ncpu) {
		macro_note_loss();
		return -1;
	}
	const __u32 zero = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &zero);
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &zero);
	if (!e || !w) {
		macro_note_loss();
		return -1;
	}
	/* A03-1: Bounded 32-retry seqlock pin via bpf_loop (preserves exact retries, O(1) verifier cost). */
	struct ml_rev_pin_ctx pctx = {.e = e, .w = w};
#ifdef __BPF__
	bpf_loop(32, ml_rev_pin_cb, &pctx, 0);
#else
	for (__u32 tries = 0; tries < 32; tries++)
		if (ml_rev_pin_cb(tries, &pctx)) break;
#endif
	if (!pctx.pinned) {
		macro_note_loss();
		return -1;
	}
	__u32 ep = pctx.ep, bank = pctx.bank & 1U;
	__u64 ws = pctx.ws;
	__u32 bkey = bank & 1U;
	struct macro_rev_counts *r = bpf_map_lookup_elem(&macro_rev_bank, &bkey);
	if (!r) {
		L_RMW_ADD(w->active[bank & 1U], (__u32)-1);
		macro_note_loss();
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

struct macro_ss_zero_ctx { struct macro_ss_bank_s *sb; };

static long macro_ss_zero_cb(__u32 i, void *opaque)
{
	struct macro_ss_zero_ctx *z = opaque;
	if (i >= MACRO_SS_ENTRIES) return 1;
	z->sb->e[i].key = 0ULL;
	z->sb->e[i].cnt = 0U;
	z->sb->e[i].err = 0U;
	return 0;
}

MACRO_GLOBAL_FN int macro_ss_update(__u32 key_idx, __u64 packed_id, __u32 ss_set, __u32 ep, __u64 ws)
{
	if (key_idx >= 2U * C_N) {
		macro_note_loss();
		return -1;
	}
	struct macro_ss_bank_s *sb = bpf_map_lookup_elem(&macro_ss_bank, &key_idx);
	if (!sb) {
		macro_note_loss();
		return -1;
	}
	if (sb->epoch != ep || sb->start_ns != ws) {
		struct macro_ss_zero_ctx zc = {.sb = sb};
#ifdef __BPF__
		bpf_loop(MACRO_SS_ENTRIES, macro_ss_zero_cb, &zc, 0);
#else
		for (__u32 i = 0; i < MACRO_SS_ENTRIES; i++)
			macro_ss_zero_cb(i, &zc);
#endif
		L_WRITE_ONCE(sb->start_ns, ws);
		L_BARRIER(sb->epoch);
		L_WRITE_ONCE(sb->epoch, ep);
	}
	__u32 set = ss_set & (MACRO_SS_SETS - 1U);
	__u32 base = set * MACRO_SS_WAYS;
	__u32 minc = 0xFFFFFFFFU;
	struct macro_ss_ent *min_e = 0;
#pragma unroll
	for (int w = 0; w < (int)MACRO_SS_WAYS; w++) {
		struct macro_ss_ent *e = &sb->e[(base + (__u32)w) & (MACRO_SS_ENTRIES - 1U)];
		if (e->key == packed_id) {
			if (e->cnt < 0xFFFFFFFFU) e->cnt++;
			return 0;
		}
		if (e->cnt < minc) {
			minc = e->cnt;
			min_e = e;
		}
	}
	if (min_e) {
		min_e->key = packed_id;
		min_e->cnt = minc < 0xFFFFFFFFU ? (minc + 1U) : 0xFFFFFFFFU;
		min_e->err = minc;
	}
	return 0;
}

MACRO_GLOBAL_FN int macro_observe_fwd_inner(struct pctx *x, __u64 recip_sub, __u32 ncpu,
                                      __u32 ss_set, __u32 meta)
{
	if (!x || x->cls >= C_N) return 0;
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	if (x->bank >= 2U || !ncpu || bpf_get_smp_processor_id() >= ncpu) {
		macro_note_loss();
		return -1;
	}
	const __u32 k = x->cls;
	const __u32 key = (x->bank & 1U) * C_N + k;
	struct macro_obs_counts *v = bpf_map_lookup_elem(&macro_obs_bank, &key);
	if (!v) {
		macro_note_loss();
		return -1;
	}
	if (L_READ_ONCE(v->epoch) != x->ep || L_READ_ONCE(v->start_ns) != x->ws) {
		L_ZERO_OBJ(v);
		L_WRITE_ONCE(v->start_ns, x->ws);
		L_BARRIER(v->epoch);
		L_WRITE_ONCE(v->epoch, x->ep);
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
		if (mac64(p->smac) != mac64(p->sha)) struct_ok = 0;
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
		if (!x->skip_sketch) macro_ss_update(key, packed_id, ss_set, x->ep, x->ws);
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
				int hs_match = 0;
				if (e && !(exp & (HS_ACTIVE_BIT | HS_TRANSIENT)) && exp > x->now) {
					/* B23 / A15-6: Acquire barrier + seqlock re-check on tcp_hs entry. */
					L_BARRIER(e->exp_ns);
					__u32 hs_seq = L_READ_ONCE(e->seq);
					__u32 hs_cnext = L_READ_ONCE(e->client_next);
					L_BARRIER(e->exp_ns);
					if (L_READ_ONCE(e->exp_ns) == exp &&
					    p->ack == hs_seq + 1U && p->seq == hs_cnext)
						hs_match = 1;
				}
				if (hs_match) {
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
		if (!p->is_frag || (p->first_frag && p->proto == 17)) {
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
					if (!p->is_frag) {
						struct exp_ent *pe = bpf_map_lookup_elem(&udp_pending, &uk);
						__u64 pstate = pe ? L_READ_ONCE(pe->exp_ns) : 0ULL;
						if (!(role & SVC_ONE_WAY) && (!pe || x->now >= (pstate & UDP_DEADLINE_MASK)))
							v->udp_srv_new++;
					}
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
		} else {
			/* AUD-S41-FRAGOBS: Structurally valid non-first/non-UDP fragments lack L4 ports;
			 * classify as unverified opener (raw10[6], still capped by LV_IPV4_FRAG 50 pps GCRA
			 * and l3_rate capacity override) instead of hard off_unver_req protocol violation so
			 * low-rate benign valid fragments (S4.1) do not self-trigger C_UDP M_ATTACK. */
			is_op = 1;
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
		if ((meta >> 4) & 1U) {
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
		if (!x->skip_sketch) macro_ss_update(key, packed_id, ss_set, x->ep, x->ws);
	}
	return 0;
}

static __noinline void macro_observe_fwd(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || x->cls >= C_N) return;
	const struct pkt *p = &x->p;
	__u32 k = x->cls;
	__u32 meta = 0;
	if (!p->is_arp) {
		int local = c->topology == TOPOLOGY_HOST
		            ? host_local_v4(c->outside_if, p->src, c->protected_ip)
		            : (c->inside_mask && (p->src & c->inside_mask) == c->inside_net);
		if (!local && (!bogon_src(p->src, c) || x->dhcp))
			meta |= 1U;
		if (k == C_UDP && (!p->is_frag || (p->first_frag && p->proto == 17))) {
			if (reflection_port(c, p->sport)) meta |= (1U << 2);
			if (reflection_port(c, p->dport)) meta |= (1U << 3);
			if (c->flags & F_UDP_DEFDROP)     meta |= (1U << 1);
			struct svc_key sk = {.ip = p->dst, .port = p->dport, .proto = 17};
			__u32 role = lookup_service(c, &sk);
			x->svc_role = (__u16)(role & 0xFFFFU);
			x->svc_cached = 1;
			meta |= ((role & 0xFFU) << 8);
		}
	} else {
		if (is_gateway_mac(c, mac64(p->smac)) || arp_is_onlink_known(x, c))
			meta |= (1U << 4);
	}
	__u64 raw_id = k == C_ARP ? mac64(p->smac) : (__u64)p->src;
	__u32 ss_set = idx_src_cfg(c, raw_id, k, 40) & (MACRO_SS_SETS - 1U);
	macro_observe_fwd_inner(x, c->recip_sub, c->ncpu, ss_set, meta);
}

/* --------------------------------------------------------------------------
 * Tier 2B: O(1) Per-Source Behavioral Observer (Verified / Non-Spoofed Only)
 * -------------------------------------------------------------------------- */
static __always_inline struct micro_src_live_obs *micro_src_obs_lookup(__u32 bank, const __u32 *ip)
{
	return (bank & 1U) ? bpf_map_lookup_elem(&micro_src_obs_1, ip)
	                   : bpf_map_lookup_elem(&micro_src_obs_0, ip);
}

static __always_inline long micro_src_obs_insert(__u32 bank, const __u32 *ip,
                                              const struct micro_src_live_obs *val)
{
	return (bank & 1U) ? bpf_map_update_elem(&micro_src_obs_1, ip, val, BPF_NOEXIST)
	                   : bpf_map_update_elem(&micro_src_obs_0, ip, val, BPF_NOEXIST);
}

static __always_inline void micro_cand_push(__u32 bank, __u32 ep, __u32 ip)
{
	__u32 b = bank & 1U;
	struct micro_cand_ring *ring = bpf_map_lookup_elem(&micro_src_cand, &b);
	if (!ring) return;
	bpf_spin_lock(&ring->lock);
	if (ring->epoch != ep) {
		ring->epoch = ep;
		ring->count = 0U;
		ring->seen_total = 0U;
	}
	ring->seen_total += 1U;
	if (ring->count < MICRO_CAND_MAX) {
		__u64 idx64 = ring->count;
		ring->count += 1U;
		asm volatile("" : "+r"(idx64));
		idx64 &= (MICRO_CAND_MAX - 1ULL);
		ring->ips[idx64] = ip;
	} else {
		/* Reservoir sampling prevents early-epoch FIFO starvation across > MICRO_CAND_MAX sources. */
		__u32 total = ring->seen_total;
		__u32 h = (__u32)mix64(((__u64)ip << 32) ^ ((__u64)total << 1) ^ ep);
		__u32 slot = total ? (__u32)(((__u64)h * (__u64)total) >> 32) : MICRO_CAND_MAX;
		if (slot < MICRO_CAND_MAX) {
			__u64 idx64 = slot;
			asm volatile("" : "+r"(idx64));
			idx64 &= (MICRO_CAND_MAX - 1ULL);
			ring->ips[idx64] = ip;
		}
	}
	bpf_spin_unlock(&ring->lock);
}

/* Pure O(1) per-source behavioral update. ONLY called for verified/non-spoofed IPv4 sources
 * that passed S1+S2+S3 (Wang et al. 2022: spoofed floods allocate 0 entries). */
MICRO_GLOBAL_FN int micro_observe_src_fwd_inner(struct pctx *x, __u64 recip_sub, __u32 ncpu,
                                          __u32 flags, __u64 hash_key)
{
	__u32 is_opener = flags & 1U;
	__u32 one_way = (flags >> 1U) & 3U;
	if (!x || x->bank >= 2U || x->cls >= C_N || x->p.is_arp || x->p.is_frag)
		return 0;
	/* A15-3 / A19-1: Guard against CPU ID >= nr_cpu_ids. */
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	if (!ncpu || bpf_get_smp_processor_id() >= ncpu)
		return 0;
	__u32 ip = x->p.src;
	if (!ip) return 0;

	/* A03-12: Mask epoch to 31 bits so wraparound never collides with MICRO_EPOCH_RESET_BIT. */
	__u32 ep31 = x->ep & ~MICRO_EPOCH_RESET_BIT;

	__u64 d = x->now > x->ws ? x->now - x->ws : 0ULL;
	__u64 si = (d * recip_sub) >> 32;
	if (si > 15ULL) si = 15ULL;
	__u32 sub_idx = (__u32)si & 15U;
	__u16 plen16 = x->p.len > 65535U ? 65535U : (__u16)x->p.len;
	__u16 dport = x->p.dport;

	struct micro_src_live_obs *ent = micro_src_obs_lookup(x->bank, &ip);
	if (!ent) {
		__u64 init_len_word = ((__u64)plen16) | ((__u64)plen16 << 16) |
		                      ((__u64)plen16 << 32) | ((__u64)dport << 48);
		/* A03-2: Credit one_way proportionally per packet (reply_pkts) instead of sticky IP flag. */
		struct micro_src_live_obs init = {
			.obs = {
				.bytes = plen16,
				.pkts = 1U,
				.sub_max_pkts = 1U,
				.opener_pkts = (is_opener && !one_way) ? 1U : 0U,
				.reply_pkts = (one_way == 1U) ? 1U : 0U,
				.len_min = plen16,
				.len_max = plen16,
				.sub_mask_16b = (__u16)(1U << sub_idx),
				.proto_cls = (__u8)x->cls,
				.valid = 1U,
			},
			.last_ts_ns = x->now,
			.len_dport_word = init_len_word,
			.sub_state_word = (1U << sub_idx),
			.epoch = ep31,
			.flags_word = 0U,
			.prob_drop_pkts = (one_way == 2U) ? 1U : 0U,
			.sub_word64 = ((__u64)1U << 32) | (__u64)sub_idx,
			.key_ip = ip,
		};
		long rc = micro_src_obs_insert(x->bank, &ip, &init);
		if (!rc || rc != -EEXIST) {
			__u32 iat_idx = (__u32)mix64((__u64)ip ^ hash_key) & (MICRO_IAT_PCPU_SLOTS - 1U);
			struct micro_iat_slot *islot = bpf_map_lookup_elem(&micro_iat_pcpu, &iat_idx);
			if (islot) {
				islot->ip = ip;
				islot->epoch = ep31;
				islot->last_ts_ns = x->now;
				islot->prev_iat_ns = 0ULL;
			}
			return 0;
		}
		ent = micro_src_obs_lookup(x->bank, &ip);
		if (!ent) return 0;
	}

	__u32 cur_ep = L_READ_ONCE(ent->epoch);
	if (cur_ep != ep31) {
		if (cur_ep & MICRO_EPOCH_RESET_BIT)
			return 0;
		if (__sync_val_compare_and_swap(&ent->epoch, cur_ep, ep31 | MICRO_EPOCH_RESET_BIT) != cur_ep)
			return 0;
		ent->obs.bytes = plen16;
		ent->obs.len_sum_diff = 0ULL;
		ent->obs.iat_sum_ns = 0ULL;
		ent->obs.iat_abs_diff_sum_ns = 0ULL;
		ent->obs.pkts = 1U;
		ent->obs.sub_max_pkts = 1U;
		ent->obs.dport_changes = 0U;
		ent->obs.opener_pkts = (is_opener && !one_way) ? 1U : 0U;
		ent->obs.reply_pkts = (one_way == 1U) ? 1U : 0U;
		ent->obs.len_min = plen16;
		ent->obs.len_max = plen16;
		ent->obs.sub_mask_16b = (__u16)(1U << sub_idx);
		ent->obs.proto_cls = (__u8)x->cls;
		ent->obs.valid = 1U;
		ent->obs.iat_reg_pairs = 0U;
		ent->last_ts_ns = x->now;
		ent->prev_iat_ns = 0ULL;
		ent->len_dport_word = ((__u64)plen16) | ((__u64)plen16 << 16) |
		                      ((__u64)plen16 << 32) | ((__u64)dport << 48);
		ent->sub_state_word = (1U << sub_idx);
		ent->flags_word = 0U;
		ent->prob_drop_pkts = (one_way == 2U) ? 1U : 0U;
		ent->sub_word64 = ((__u64)1U << 32) | (__u64)sub_idx;
		L_WRITE_ONCE(ent->key_ip, ip);
		L_BARRIER(ent->epoch);
		L_WRITE_ONCE(ent->epoch, ep31);
		{
			__u32 iat_idx = (__u32)mix64((__u64)ip ^ hash_key) & (MICRO_IAT_PCPU_SLOTS - 1U);
			struct micro_iat_slot *islot = bpf_map_lookup_elem(&micro_iat_pcpu, &iat_idx);
			if (islot) {
				islot->ip = ip;
				islot->epoch = ep31;
				islot->last_ts_ns = x->now;
				islot->prev_iat_ns = 0ULL;
			}
		}
		return 0;
	}
	L_BARRIER(ent->epoch);
	if (L_READ_ONCE(ent->key_ip) != ip)
		return 0;

	__sync_fetch_and_add(&ent->obs.bytes, plen16);
	__u32 new_pkts = __sync_add_and_fetch(&ent->obs.pkts, 1U);

	/* Atomic CAS update for len_min, len_max, last_len, and last_dport (A03-11: guard CAS success). */
	__u16 old_last_len = plen16;
	__u16 old_dport = dport;
	int lw_ok = 0;
#pragma unroll
	for (int tries = 0; tries < 3; tries++) {
		__u64 cur_lw = L_READ_ONCE(ent->len_dport_word);
		__u16 lmin = (__u16)(cur_lw & 0xFFFFU);
		__u16 lmax = (__u16)((cur_lw >> 16) & 0xFFFFU);
		__u16 lprev = (__u16)((cur_lw >> 32) & 0xFFFFU);
		__u16 dp = (__u16)((cur_lw >> 48) & 0xFFFFU);
		__u16 nmin = plen16 < lmin ? plen16 : lmin;
		__u16 nmax = plen16 > lmax ? plen16 : lmax;
		__u64 next_lw = ((__u64)nmin) | ((__u64)nmax << 16) |
		                ((__u64)plen16 << 32) | ((__u64)dport << 48);
		if (__sync_val_compare_and_swap(&ent->len_dport_word, cur_lw, next_lw) == cur_lw) {
			old_last_len = lprev;
			old_dport = dp;
			lw_ok = 1;
			break;
		}
	}
	if (lw_ok) {
		__u64 len_diff = plen16 >= old_last_len ? (__u64)(plen16 - old_last_len) : (__u64)(old_last_len - plen16);
		if (len_diff) __sync_fetch_and_add(&ent->obs.len_sum_diff, len_diff);
		if (dport != old_dport) __sync_fetch_and_add(&ent->obs.dport_changes, 1U);
	}

	/* AUD-S71-MQ-IAT: Lockless per-CPU IAT tracker eliminates cross-CPU RSS timestamp races
	 * when multi-socket sources split across RX queues (exact Poisson-invariant under thinning).
	 * Keyed by per-boot c->secret[0][0] to resist offline adversarial slot-collision crafting. */
	{
		__u32 iat_idx = (__u32)mix64((__u64)ip ^ hash_key) & (MICRO_IAT_PCPU_SLOTS - 1U);
		struct micro_iat_slot *islot = bpf_map_lookup_elem(&micro_iat_pcpu, &iat_idx);
		if (islot) {
			if (islot->ip != ip || islot->epoch != ep31) {
				islot->ip = ip;
				islot->epoch = ep31;
				islot->last_ts_ns = x->now;
				islot->prev_iat_ns = 0ULL;
			} else {
				__u64 iat = x->now >= islot->last_ts_ns ? (x->now - islot->last_ts_ns) : 0ULL;
				if (x->now > islot->last_ts_ns) islot->last_ts_ns = x->now;
				if (iat) {
					__sync_fetch_and_add(&ent->obs.iat_sum_ns, iat);
					/* AUD-S71-NAPI-FLOOR: Clamp sub-NAPI coalescing jitter (<65.5 us) to NAPI
					 * poll granularity so back-to-back micro-bursts are not shattered by 500ns
					 * CPU loop jitter, while benign Poisson traffic (mean IAT >> 1ms) is invariant. */
					__u64 iat_eff = iat < 65536ULL ? 65536ULL : iat;
					__u64 old_piat = islot->prev_iat_ns;
					islot->prev_iat_ns = iat_eff;
					if (old_piat) {
						__u64 idiff = iat_eff >= old_piat ? (iat_eff - old_piat) : (old_piat - iat_eff);
						if (idiff) __sync_fetch_and_add(&ent->obs.iat_abs_diff_sum_ns, idiff);
						__u64 isum = iat_eff + old_piat;
						if (isum >= iat_eff && idiff <= (~0ULL / 6ULL) && (idiff * 6ULL) <= isum)
							__sync_fetch_and_add(&ent->obs.iat_reg_pairs, 1U);
					}
				}
			}
		}
	}

	/* Keep the bin, mask and saturating count in one atomic update.
	 * A03-3: Propagate counts above 12-bit 4095 saturation into 32-bit sub_max_pkts. */
	__sync_fetch_and_or(&ent->sub_state_word, 1U << sub_idx);
	__u32 new_sub_pkts = 0U;
#pragma unroll
	for (int tries = 0; tries < 3; tries++) {
		__u64 sw64 = L_READ_ONCE(ent->sub_word64);
		__u32 idx = (__u32)sw64;
		__u32 pkts;
		if (sub_idx > idx) {
			pkts = 1U;
			idx = sub_idx;
		} else if (sub_idx == idx) {
			pkts = (__u32)(sw64 >> 32);
			if (pkts < 0xFFFFFFFFU)
				pkts++;
		} else {
			break;
		}
		__u64 next_sw64 = ((__u64)pkts << 32) | (__u64)idx;
		if (__sync_val_compare_and_swap(&ent->sub_word64, sw64, next_sw64) == sw64) {
			new_sub_pkts = pkts;
			break;
		}
	}
	if (new_sub_pkts > 0U) {
#pragma unroll
		for (int tries = 0; tries < 3; tries++) {
			__u32 smax = L_READ_ONCE(ent->obs.sub_max_pkts);
			if (new_sub_pkts <= smax) break;
			if (__sync_val_compare_and_swap(&ent->obs.sub_max_pkts, smax, new_sub_pkts) == smax)
				break;
		}
	}

	/* A03-2 & C2-P0-1: Credit 1-way UDP services proportionally; for W_DROP_ML_PROBATION
	 * (one_way == 2), count dropped packets separately in prob_drop_pkts so micro_phase.h
	 * scales reply credit ONLY from actual replies observed on passing packets. */
	if (one_way == 1U)
		__sync_fetch_and_add(&ent->obs.reply_pkts, 1U);
	else if (one_way == 2U)
		__sync_fetch_and_add(&ent->prob_drop_pkts, 1U);
	else if (is_opener)
		__sync_fetch_and_add(&ent->obs.opener_pkts, 1U);

	if (new_pkts >= MICRO_MIN_SRC_PKTS && !(L_READ_ONCE(ent->flags_word) & MICRO_OBS_F_IN_CAND)) {
		__u32 prev_f = __sync_fetch_and_or(&ent->flags_word, MICRO_OBS_F_IN_CAND);
		if (!(prev_f & MICRO_OBS_F_IN_CAND))
			micro_cand_push(x->bank, x->ep, ip);
	}
	return 0;
}

static __always_inline void micro_observe_src_fwd(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || c->detection_mode == DETECT_MODE_MACRO_ONLY) return;
	if (x->p.is_arp || x->p.is_frag || !(x->ver || x->host_ver) || is_mgmt_exempt(c, &x->p)) return;
	if (x->p.src == c->protected_ip || (c->gateway_ip && x->p.src == c->gateway_ip)) return;
	/* ML-AUD-04: Pre-action invariance (never branch on macro mode); require non-UDP
	 * return-path proof (host_ver) for blind udp_server==2 uniformly across all modes. */
	if (x->udp_server == 2 && !x->host_ver)
		return;
	__u32 is_opener = 0U;
	if (x->p.proto == 6 && (x->p.tcpflags & 0x12U) == 0x02U) is_opener = 1U;
	else if (x->p.proto == 1 && x->p.icmptype == 8 && x->p.icmpcode == 0) is_opener = 1U;
	else if (x->p.proto == 17 && x->udp_server == 1) is_opener = 1U;
	micro_observe_src_fwd_inner(x, c->recip_sub, c->ncpu,
	                            (is_opener & 1U) | (((__u32)x->one_way & 3U) << 1U),
	                            c->secret[0][0]);
}

/* Pre-action Tier-2B observation for packets dropped by W_DROP_ML_PROBATION (GCRA shaping):
 * prevents post-action shaping from distorting intra-burst IAT/burst features (Arp et al.,
 * USENIX Security 2022) while preserving Wang et al. (2022) zero-spoofed-LRU-allocation
 * (only already-verified sources with an active micro_src_policy entry can trigger probation drops). */
static __always_inline void micro_observe_src_fwd_prob_drop(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || c->detection_mode != DETECT_MODE_TWOTIER) return;
	if (x->p.is_arp || x->p.is_frag || is_mgmt_exempt(c, &x->p)) return;
	if (x->p.src == c->protected_ip || (c->gateway_ip && x->p.src == c->gateway_ip)) return;
	__u32 is_opener = 0U;
	if (x->p.proto == 6 && (x->p.tcpflags & 0x12U) == 0x02U) is_opener = 1U;
	else if (x->p.proto == 1 && x->p.icmptype == 8 && x->p.icmpcode == 0) is_opener = 1U;
	else if (x->p.proto == 17 && x->udp_server == 1) is_opener = 1U;
	micro_observe_src_fwd_inner(x, c->recip_sub, c->ncpu,
	                            (is_opener & 1U) | (2U << 1U),
	                            c->secret[0][0]);
}

/* Reverse-path reply attribution: LOOKUP ONLY (0 allocation) with Dekker bank pinning. */
MICRO_GLOBAL_FN int micro_observe_src_rev(__u32 remote_ip, __u32 ncpu)
{
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	if (!remote_ip || !ncpu || bpf_get_smp_processor_id() >= ncpu) return 0;
	const __u32 zero = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &zero);
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &zero);
	if (!e || !w) return 0;
	struct ml_rev_pin_ctx pctx = {.e = e, .w = w};
#ifdef __BPF__
	bpf_loop(32, ml_rev_pin_cb, &pctx, 0);
#else
	for (__u32 tries = 0; tries < 32; tries++)
		if (ml_rev_pin_cb(tries, &pctx)) break;
#endif
	if (!pctx.pinned)
		return 0;
	__u32 ep = pctx.ep, bank = pctx.bank & 1U;
	__u32 ep31 = ep & ~MICRO_EPOCH_RESET_BIT;
	struct micro_src_live_obs *ent = micro_src_obs_lookup(bank, &remote_ip);
	if (ent && L_READ_ONCE(ent->epoch) == ep31 && L_READ_ONCE(ent->key_ip) == remote_ip) {
		L_BARRIER(ent->epoch);
		__sync_fetch_and_add(&ent->obs.reply_pkts, 1U);
	}
	L_RMW_ADD(w->active[bank], (__u32)-1);
	return 0;
}

#endif /* LAPIS_BPF_ML_OBSERVE_H */

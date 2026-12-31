/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_BPF_L3_IPV4_H
#define LAPIS_BPF_L3_IPV4_H

#include "lapis/net/ipv4.h"

static __always_inline int lapis_forward_guard(struct xdp_md *ctx, struct pctx *x, const struct lapis_cfg *c)
{
	switch (x->cls) {
	case C_TCP:
		g_tcp(x);
		if (c->topology == TOPOLOGY_HOST) host_tcp_tier1(ctx, x);
		return 0;
	case C_DNS:  return g_dns(x);
	case C_UDP:
		if (x->dhcp) return 0;
		if (x->p.proto == 17 && (!x->p.is_frag || x->p.first_frag) &&
		    host_strict_sockets(c)) {
			const struct pkt *p = &x->p;
			struct bpf_sock_tuple tuple = {.ipv4 = {.saddr = p->src, .daddr = p->dst,
			                  .sport = bpf_htons(p->sport), .dport = bpf_htons(p->dport)}};
			struct bpf_sock *sk = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
			if (!sk) return W_DROP_GUARD;
			bpf_sk_release(sk);
		}
		int why = g_udp(x, c);
		if (!why && x->p.first_frag && x->p.proto == 17 && x->p.sport == 53 &&
		    !slice_ok(x, c, LV_DNSU, C_DNS)) return W_DROP_DNS_UNM;
		return why;
	case C_ICMP: return g_icmp(x);
	case C_ARP:  return g_arp(x, c);
	}
	return 0;
}

static __noinline void pk_offered_proof(struct pctx *x, const struct lapis_cfg *c, int sketch)
{
	__u32 k = x->cls;
	struct pc_bank *pb = pcb_get(x->bank);
	if (!pb || k >= C_N) return;
	/* C1-P0-3: exclude unmatched C_DNS from host_ok and keep host_ver-only traffic visible to HH sketch. */
	int host_ok = x->host_ver && !x->udp_refl && !x->p.is_frag &&
	              (k == C_UDP || (k == C_ICMP && x->p.icmptype == 8 && x->p.icmpcode == 0));
	if (x->ver) {
		pb->off_ver[k]++;
	} else if (host_ok) {
		pb->off_ver[k]++;
		if (sketch && !x->skip_sketch) ss_update_cfg(x->bank, k, x->key.id, c);
	} else {
		pb->off_unver[k]++;
		if (sketch && !x->skip_sketch) ss_update_cfg(x->bank, k, x->key.id, c);
	}
}

static __always_inline int forward_registered(struct xdp_md *ctx, struct pctx *x,
                                              const struct lapis_cfg *c,
                                              __u8 enforced, __u32 ing)
{
	lazy_reset(x->bank, x->ep, x->gen_id);
	pk_offered(x, c);
	macro_observe_fwd(x, c);
	int w = pk_s1(x, c);
	if (!w) w = pk_s2(x, c);
	if (w) {
		if (w == W_DROP_ML_PROBATION)
			micro_observe_src_fwd_prob_drop(x, c);
		/* A16-1: S1/S2 pre-drops must never be counted as verified/pass_ver;
		 * pb->drops[k] is incremented in verdict_drop() so timer.h rebalancing
		 * discounts S1/S2 pre-drops cleanly without altering shared dataplane structs. */
		x->ver = 0;
		x->host_ver = 0;
		pk_offered_proof(x, c, 0);
		return verdict_drop(x, c, w);
	}
	w = lapis_forward_guard(ctx, x, c);
	if (!w && c->mgmt.limit.T_ns && x->cls == C_TCP) classify_management(x, c);

	int rst_proof = 0;
	if (!w && x->cls == C_TCP && x->p.proto == 6 && !x->p.is_frag && x->p.tcpflags == 0x04) {
		struct mode_s *mode = mode_get(x->policy_slot, C_TCP);
		__u32 since = mode ? L_READ_ONCE(mode->since_epoch) : 0;
		/* A01-9: Guard x->ep >= since to prevent unsigned underflow on epoch wrap/reset. */
		if (x->stale || (mode && L_READ_ONCE(mode->mode) != M_NORMAL) ||
		    (since && x->ep >= since && (__u64)(x->ep - since) * c->window_ns < 2 * CHAL_BUCKET_NS)) {
			/* C1-P0-1: Verify SipHash-2-4 cookie directly without sharing SYN METER_OFF_CHAL buckets. */
			rst_proof = tcp_rst_peek(x, c);
		}
	}

	pk_offered_proof(x, c, 1);
	if (w) return verdict_drop(x, c, w);

	/* Tier 2B O(1) per-source observer: ONLY runs for verified / verified_host (non-spoofed)
	 * traffic that passed S1+S2+S3 -> 0 spoofed LRU allocations (Wang et al. 2022). */
	micro_observe_src_fwd(x, c);

	if (x->cls == C_TCP && x->p.proto == 6 && !x->p.is_frag &&
	    (x->p.tcpflags & 0x17) == 0x02 && !x->ver) {
		int t = tcp_challenge(ctx, x, c);
		if (t) return t;
	}
	w = pk_budget(x, c);
	if (w) return verdict_drop(x, c, w);
	if (rst_proof) {
		tcp_rst_admit(x, c);
		return XDP_DROP;
	}
	/* C1-P0-5: Evaluate POST_DDOS ACL before pk_admit() & W_PASS_* so DROP/REJECT neither
	 * mutates admission maps nor double-counts why_cnt. */
	int post_verdict = XDP_PASS;
	if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
		post_verdict = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
		if (post_verdict == XDP_DROP || post_verdict == XDP_TX)
			return post_verdict;
	}
	w = pk_admit(x, c);
	if (w) return verdict_drop(x, c, w);
	cnt_why(x->cls, x->mgmt ? W_PASS_MGMT : x->cls == C_DNS ? (x->dnsmatch ? W_PASS_DNS_MATCH : W_PASS_DNS_BUDGET) :
	                x->flow ? W_PASS_FLOW : x->ver ? W_PASS_VERIFIED : W_PASS_BUDGET);
	return post_verdict;
}

#endif

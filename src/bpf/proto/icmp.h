/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* ICMPv4 forward guard, echo admission, and reverse echo tracking. */
#ifndef LAPIS_PATH_PROTO_ICMP_H
#define LAPIS_PATH_PROTO_ICMP_H

#include "proto/common.h"

static __always_inline struct echo_key inbound_echo_key(const struct pkt *p)
{
	return (struct echo_key){.remote = p->src, .local = p->dst, .id = p->icmpid, .seq = p->icmpseq};
}

static __always_inline int icmp_error_matches(const struct pctx *x)
{
	const struct quoted_ipv4 *q = &x->p.quoted;
	if (q->src != x->p.dst) return 0;
	if (q->proto == 6) {
		struct hs_key key = {.cip = q->dst, .sip = q->src, .cport = q->dport, .sport = q->sport};
		struct flow_ent *flow = bpf_map_lookup_elem(&tcp_flow, &key);
		if (flow && flow_live(L_READ_ONCE(flow->exp_ns), x->now)) return 1;
		struct hs_ent *hs = bpf_map_lookup_elem(&tcp_hs, &key);
		if (!hs) return 0;
		__u64 state = L_READ_ONCE(hs->exp_ns);
		if ((state & HS_TRANSIENT) || x->now >= (state & ~HS_ACTIVE_BIT)) return 0;
		L_BARRIER(hs->exp_ns);
		__u32 hs_seq = L_READ_ONCE(hs->seq);
		L_BARRIER(hs->exp_ns);
		return hs_seq == x->p.quoted_tcp_seq && state == L_READ_ONCE(hs->exp_ns);
	}
	if (q->proto == 17) {
		struct u5_key key = {.remote = q->dst, .local = q->src, .rport = q->dport,
		                     .lport = q->sport, .proto = 17};
		struct exp_ent *udp = bpf_map_lookup_elem(&udp_quote, &key);
		return udp && x->now < L_READ_ONCE(udp->exp_ns);
	}
	if (q->proto == 1) {
		struct echo_key key = {.remote = q->dst, .local = q->src, .id = q->icmpid, .seq = q->icmpseq};
		struct exp_ent *echo = bpf_map_lookup_elem(&icmp_echo, &key);
		return echo && x->now < L_READ_ONCE(echo->exp_ns);
	}
	return 0;
}

static __noinline int g_icmp(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	__u8 t = p->icmptype;
	struct pc_bank *pb = pcb_get(x->bank);
	if (t == 0) {
		if (pb) pb->try_[C_ICMP]++;
		struct echo_key k = inbound_echo_key(p);
		struct exp_ent *e = bpf_map_lookup_elem(&icmp_echo, &k);
		__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0;
		if (x->now < exp) peek_proof(x, PROOF_ECHO, exp);
		return 0;
	}
	if (t == 3 || t == 11 || t == 12) {
		if (t == 3 && p->icmpcode == 4) {
			__u16 mtu = p->icmp_mtu;
			if (!p->quoted.df || p->quoted.total_len <= 68 ||
			    (mtu && (mtu < 68 || mtu >= p->quoted.total_len))) return W_DROP_GUARD;
		}
		if (!icmp_error_matches(x)) return W_DROP_GUARD;
		x->special = SP_ICMPERR;
	}
	return 0;
}

static __always_inline int admit_icmp_echo(const struct pctx *x, __u64 exp)
{
	struct echo_key key = inbound_echo_key(&x->p);
	struct exp_ent *e = bpf_map_lookup_elem(&icmp_echo, &key);
	return e && exp && __sync_val_compare_and_swap(&e->exp_ns, exp, 0) == exp;
}

#endif

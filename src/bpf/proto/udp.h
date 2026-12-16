/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* UDP forward guard, split pending/active server tracking, and reverse evidence. */
#ifndef LAPIS_PATH_PROTO_UDP_H
#define LAPIS_PATH_PROTO_UDP_H

#include "proto/common.h"
#include "proto/dns.h"

static __noinline int reflection_port(const struct lapis_cfg *c, __u16 port)
{
	const __u16 common[] = {19, 69, 123, 161, 389, 1900, 3702, 5353, 5683, 11211};
	__u32 matches = 0;
#pragma unroll
	for (unsigned i = 0; i < sizeof(common) / sizeof(common[0]); i++)
		matches |= (__u32)(port ^ common[i]) - 1;
#pragma unroll
	for (int i = 0; i < NREFL; i++)
		matches |= (__u32)(port ^ c->refl_port[i]) - 1;
	return port && (matches >> 31);
}

/* UDP: allow-list, client mode, reflection ports, fragments, split pending/active server LRU (W2-05). */
static __noinline int g_udp(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	if (p->is_frag) {
		struct mode_s *mu = mode_get(x->policy_slot, C_UDP);
		struct mode_s *md = mode_get(x->policy_slot, C_DNS);
		__u32 original = p->proto == 6 ? C_TCP : p->proto == 1 ? C_ICMP : C_UDP;
		struct mode_s *mp = mode_get(x->policy_slot, original);
		if ((mu && mu->mode == M_ATTACK) || (md && md->mode == M_ATTACK) || (mp && mp->mode == M_ATTACK))
			return W_DROP_FRAG;
		if (!p->first_frag || p->proto != 17) return 0;
	}
	if (p->first_frag && p->sport == 53 && p->dns_ok && p->qr && p->qcomplete) {
		const struct dnsq_ent *dns = bpf_map_lookup_elem(&dns_q, &p->dns_key);
		if (dns && x->now < L_READ_ONCE(dns->exp_ns))
			return 0;
	}
	if (p->quic_undersized) return W_DROP_GUARD;
	struct svc_key sk = {};
	sk.ip = p->dst; sk.port = p->dport; sk.proto = 17;
	__u32 role = x->svc_cached ? (__u32)x->svc_role : lookup_service(c, &sk);
	if (role & SVC_ONE_WAY) x->one_way = 1;
	int client = 0;
	if (!role) {
		if (c->flags & F_UDP_DEFDROP) client = 1;
	} else if ((role & SVC_CLIENT) && !(role & SVC_SERVER)) {
		client = 1;
	}
	if (reflection_port(c, p->sport)) {
		client = 1;
		x->udp_refl = 1;
	}
	if (!client) {
		if (!p->is_frag && (role & SVC_SERVER) && !reflection_port(c, p->dport)) {
			struct u5_key key = {.remote = p->src, .local = p->dst,
			                     .rport = p->sport, .lport = p->dport, .proto = 17};
			/* W2-05: check active-only udp_server table; never allocate here on ingress. */
			struct exp_ent *e = bpf_map_lookup_elem(&udp_server, &key);
			__u64 state = e ? L_READ_ONCE(e->exp_ns) : 0;
			if ((state & HS_ACTIVE_BIT) && x->now < (state & UDP_DEADLINE_MASK)) {
				x->ver = 1;
				x->udp_server = 2; /* active session */
			} else {
				x->udp_server = 1; /* pending/new -> touches udp_pending only */
			}
		}
		return 0;
	}
	if (pb && !p->is_frag) pb->try_[C_UDP]++;
	struct u5_key k = {};
	k.remote = p->src; k.local = p->dst; k.rport = p->sport; k.lport = p->dport; k.proto = 17;
	struct exp_ent *e = bpf_map_lookup_elem(&udp_assoc, &k);
	__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0;
	if (x->now < exp) {
		if (!p->is_frag) peek_proof(x, PROOF_UDP, exp);
		return 0;
	}
	return W_DROP_GUARD;
}

static __always_inline void admit_udp_server(const struct pctx *x)
{
	/* W2-05: active sessions refresh udp_server; pending traffic ONLY writes udp_pending. */
	if (x->udp_server == 2) {
		const struct pkt *p = &x->p;
		struct u5_key key = {.remote = p->src, .local = p->dst,
		                     .rport = p->sport, .lport = p->dport, .proto = 17};
		struct exp_ent *e = bpf_map_lookup_elem(&udp_server, &key);
		if (e) {
			__u64 state = L_READ_ONCE(e->exp_ns);
			__u64 deadline = state & UDP_DEADLINE_MASK;
			if ((state & HS_ACTIVE_BIT) && x->now < deadline &&
			    deadline - x->now <= ASSOC_TTL_NS / 2) {
				__u64 next = deadline | HS_ACTIVE_BIT | UDP_SEEN;
				if (next != state) __sync_val_compare_and_swap(&e->exp_ns, state, next);
			}
		}
	} else if (x->udp_server == 1) {
		const struct pkt *p = &x->p;
		struct u5_key key = {.remote = p->src, .local = p->dst,
		                     .rport = p->sport, .lport = p->dport, .proto = 17};
		struct exp_ent *e = bpf_map_lookup_elem(&udp_pending, &key);
		__u64 first = (x->now + TTL_STATE_NS) & UDP_DEADLINE_MASK;
		if (!e) {
			struct exp_ent pending = {.exp_ns = first};
			bpf_map_update_elem(&udp_pending, &key, &pending, BPF_NOEXIST);
		} else {
			__u64 state = L_READ_ONCE(e->exp_ns);
			__u64 deadline = state & UDP_DEADLINE_MASK, next = state;
			if (x->now >= deadline)
				next = first;
			else if ((state & UDP_PHASE_MASK) == UDP_REPLIED)
				next = first | UDP_SECOND;
			if (next != state) __sync_val_compare_and_swap(&e->exp_ns, state, next);
		}
	}
}

#endif

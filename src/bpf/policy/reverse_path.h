/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Reverse-path egress evidence handlers and dispatcher (TCP, UDP/DNS, ICMP). */
#ifndef LAPIS_PATH_REVERSE_H
#define LAPIS_PATH_REVERSE_H

#include "proto/tcp.h"
#include "proto/udp.h"
#include "proto/icmp.h"

static __always_inline void reverse_tcp(const struct pkt *p, const struct lapis_cfg *c,
                                        __u64 now, __u32 vh_ttl)
{
	__u8 f = p->tcpflags;
	struct hs_key k = {};
	k.cip = p->dst; k.sip = p->src; k.cport = p->dport; k.sport = p->sport;
	if (f & 0x04) {
		drain_tcp_on_rst(&k, now);
	} else if ((f & 0x03) == 0x02) {
		struct hs_ent v = {.seq = p->seq, .client_next = p->ack, .exp_ns = now + TTL_STATE_NS};
		if (!(f & 0x10)) {
			__u32 payload = p->ip_pl;
			if (payload == 65535) payload = p->len - p->l3_off - p->ihl;
			v.client_next = p->seq + 1 + (payload - p->tcp_hlen);
			v.exp_ns = (now + FLOW_NEW_NS) | HS_ACTIVE_BIT;
		} else {
			macro_observe_rev(1U, 0U, c->ncpu);
		}
		record_handshake(&k, &v);
	} else if (f & 0x10) {
		__u64 idle = (__u64)c->flow_idle_s * L_NS;
		struct flow_ent *e = bpf_map_lookup_elem(&tcp_flow, &k);
		if (!e || !L_READ_ONCE(e->exp_ns)) {
			complete_active_tcp(p, &k, now, idle, vh_ttl);
			return;
		}
		if (f & 0x01) {
#pragma unroll
			for (int i = 0; i < 3; i++) {
				__u64 old = L_READ_ONCE(e->exp_ns);
				__u64 deadline = old & FLOW_DEADLINE_MASK;
				if (!flow_live(old, now)) break;
				if (deadline > now + FLOW_CLOSE_NS)
					deadline = now + FLOW_CLOSE_NS;
				__u64 closing = deadline | (old & FLOW_PROOF_MASK) | FLOW_CLOSING_BIT;
				if (__sync_val_compare_and_swap(&e->exp_ns, old, closing) == old)
					break;
			}
		} else {
			__u64 old = L_READ_ONCE(e->exp_ns);
			__u64 deadline = old & FLOW_DEADLINE_MASK;
			if (!(old & FLOW_CLOSING_BIT) && flow_live(old, now) && deadline < now + idle / 2)
				__sync_val_compare_and_swap(&e->exp_ns, old, (now + idle) | (old & FLOW_PROOF_MASK));
		}
	}
}

static __always_inline void reverse_dns(const struct pkt *p, __u64 now)
{
	if (!(p->dns_ok && !p->qr && p->qcomplete))
		return;
	struct dnsq_ent v = {.qfp = p->qfp, .exp_ns = now + TTL_STATE_NS};
	struct dnsq_ent *entry = bpf_map_lookup_elem(&dns_q, &p->dns_key);
	long rc = entry ? 0 : bpf_map_update_elem(&dns_q, &p->dns_key, &v, BPF_NOEXIST);
	if (rc)
		entry = bpf_map_lookup_elem(&dns_q, &p->dns_key);
	if (entry) refresh_expiry(&entry->exp_ns, v.exp_ns);
	else if (rc) cnt_why(C_DNS, W_FAILOPEN_FULL);
}

static __always_inline void reverse_udp(const struct pkt *p, const struct lapis_cfg *c,
                                        __u64 now, __u32 policy_slot)
{
	struct u5_key key = {.remote = p->dst, .local = p->src, .rport = p->dport,
	                     .lport = p->sport, .proto = 17};
	if (store_expiry(&udp_quote, &key, now + TTL_STATE_NS, now + 2 * TTL_STATE_NS))
		cnt_why(C_UDP, W_FAILOPEN_FULL);
	if (p->dport == 53) {
		reverse_dns(p, now);
		return;
	}
	struct svc_key sk = {};
	sk.ip = p->src; sk.port = p->sport; sk.proto = 17;
	if (lookup_service(c, &sk) & SVC_SERVER) {
		if (p->quic_undersized || reflection_port(c, p->sport) ||
		    reflection_port(c, p->dport)) return;
		/* W2-05: refresh active udp_server if already promoted, else advance udp_pending. */
		struct exp_ent *ae = bpf_map_lookup_elem(&udp_server, &key);
		__u64 astate = ae ? L_READ_ONCE(ae->exp_ns) : 0;
		if ((astate & HS_ACTIVE_BIT) && now < (astate & UDP_DEADLINE_MASK)) {
			if ((astate & UDP_PHASE_MASK) == UDP_SEEN) {
				__u64 next = ((now + ASSOC_TTL_NS) & UDP_DEADLINE_MASK) | HS_ACTIVE_BIT;
				__sync_val_compare_and_swap(&ae->exp_ns, astate, next);
			}
			return;
		}
		struct exp_ent *pe = bpf_map_lookup_elem(&udp_pending, &key);
		__u64 pstate = pe ? L_READ_ONCE(pe->exp_ns) : 0;
		if (pe && now < (pstate & UDP_DEADLINE_MASK)) {
			__u64 phase = pstate & UDP_PHASE_MASK;
			if (phase == UDP_FIRST) {
				/* ML-AUD-03: Observe reverse UDP reply pre-action even during SUSPECT/ATTACK
				 * so raw10[2] does not lock in M_ATTACK; freeze applies strictly to udp_server promotion. */
				__u64 next = ((now + TTL_STATE_NS) & UDP_DEADLINE_MASK) | UDP_REPLIED;
				if (__sync_val_compare_and_swap(&pe->exp_ns, pstate, next) == pstate)
					macro_observe_rev(0U, 1U, c->ncpu);
			} else if (phase == UDP_SECOND) {
				/* Freeze new blind UDP server promotions during SUSPECT/ATTACK unless host holds
				 * non-UDP return-path proof (verified_host), closing Blind Spoofed UDP Bypass. */
				struct mode_s *ms = mode_get(policy_slot, C_UDP);
				if (ms && L_READ_ONCE(ms->mode) != M_NORMAL) {
					struct verified_host_ent *vh = bpf_map_lookup_elem(&verified_host, &p->dst);
					if (!vh || L_READ_ONCE(vh->exp_ns) <= now)
						return;
				}
				struct exp_ent active = {
					.exp_ns = ((now + ASSOC_TTL_NS) & UDP_DEADLINE_MASK) | HS_ACTIVE_BIT,
				};
				if (!bpf_map_update_elem(&udp_server, &key, &active, BPF_ANY))
					bpf_map_delete_elem(&udp_pending, &key);
			}
		}
	} else if (store_expiry(&udp_assoc, &key, now + ASSOC_TTL_NS / 2, now + ASSOC_TTL_NS)) {
		cnt_why(C_UDP, W_FAILOPEN_FULL);
	}
}

static __always_inline void reverse_icmp(const struct pkt *p, __u64 now)
{
	if (p->icmptype != 8 || p->icmpcode)
		return;
	struct echo_key k = {};
	k.remote = p->dst; k.local = p->src; k.id = p->icmpid; k.seq = p->icmpseq;
	struct exp_ent v = { .exp_ns = now + TTL_STATE_NS };
	struct exp_ent *entry = bpf_map_lookup_elem(&icmp_echo, &k);
	long rc = entry ? 0 : bpf_map_update_elem(&icmp_echo, &k, &v, BPF_NOEXIST);
	if (rc)
		entry = bpf_map_lookup_elem(&icmp_echo, &k);
	if (entry) refresh_expiry(&entry->exp_ns, v.exp_ns);
	else if (rc) cnt_why(C_ICMP, W_FAILOPEN_FULL);
}

/* Packets from the protected host never face budgets. They feed protocol evidence & reply_pkts. */
L_GLOBAL int pk_reverse(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	__u64 now = x->now;
	if (p->is_frag) return 0;
	if (c->detection_mode != DETECT_MODE_MACRO_ONLY)
		micro_observe_src_rev(p->dst, c->ncpu);
	__u32 vh_ttl = c->micro_ver_host_ttl_s ? c->micro_ver_host_ttl_s : c->ttl_ver_s;
	if (p->proto == 6)
		reverse_tcp(p, c, now, vh_ttl);
	else if (p->proto == 17)
		reverse_udp(p, c, now, x->policy_slot);
	else if (p->proto == 1)
		reverse_icmp(p, now);
	return 0;
}

#endif

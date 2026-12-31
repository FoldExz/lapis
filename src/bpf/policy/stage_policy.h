/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Stages S1 (sanity) and S2 (ACL, manual/dynamic blocklists, policy, and proofs). */
#ifndef LAPIS_PATH_S1_S2_POLICY_H
#define LAPIS_PATH_S1_S2_POLICY_H

#include "proto/common.h"

/* S1 sanity */
static __always_inline int bogon_src(__u32 src_be, const struct lapis_cfg *c)
{
	if (c->outside_mask && (src_be & c->outside_mask) == c->outside_net) return 0;
#pragma unroll
	for (int i = 0; i < NBOGON_ALLOW; i++)
		if (c->allow_mask[i] && (src_be & c->allow_mask[i]) == c->allow_net[i])
			return 0;
	__u32 s = bpf_ntohl(src_be);
	if ((s >> 24) == 0 || (s >> 24) == 10 || (s >> 24) == 127) return 1;
	if ((s & 0xFFC00000U) == 0x64400000U) return 1;
	if ((s >> 16) == 0xA9FE || (s >> 16) == 0xC0A8) return 1;
	if ((s & 0xFFF00000U) == 0xAC100000U) return 1;
	if ((s >> 8) == 0xC00000 || (s >> 8) == 0xC00002 || (s >> 8) == 0xC05863) return 1;
	if ((s & 0xFFFE0000U) == 0xC6120000U) return 1;
	if ((s >> 8) == 0xC63364 || (s >> 8) == 0xCB0071) return 1;
	if ((s >> 28) >= 0xE) return 1;
	return 0;
}

static __noinline int pk_s1(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	if (x->dir == DIR_FWD) {
		if (p->is_arp) {
			if (mac64(p->smac) != mac64(p->sha)) return W_DROP_SPOOF;
			return 0;
		}
		if (c->topology == TOPOLOGY_HOST ? host_local_v4(c->outside_if, p->src, c->protected_ip) :
		    (c->inside_mask && (p->src & c->inside_mask) == c->inside_net)) return W_DROP_SPOOF;
		if (bogon_src(p->src, c) && !x->dhcp) return W_DROP_BOGON;
	}
	if (p->proto == 6 && (!p->is_frag || p->tcp_hlen)) {
		__u8 f = p->tcpflags;
		if (!f || (f & 3) == 3 || (f & 6) == 6) return W_DROP_FLAGS;
	}
	if (x->dir == DIR_FWD && p->proto == 1 && !p->is_frag) {
		__u8 t = p->icmptype;
		if ((t != 0 && t != 3 && t != 8 && t != 11 && t != 12) ||
		    ((t == 0 || t == 8) && p->icmpcode != 0))
			return W_DROP_ICMPT;
	}
	return 0;
}

/* S2 */
static __always_inline int block_source_match(struct lapis_ops_block_key key, __u32 src, __u64 now)
{
	const struct lapis_ops_block_val *val = bpf_map_lookup_elem(&ops_blocks, &key);
	if (val && now < L_READ_ONCE(val->expires[0]))
		return 1;
	__builtin_memcpy(key.addr, &src, 4);
	val = bpf_map_lookup_elem(&ops_blocks, &key);
	return val && now < L_READ_ONCE(val->expires[0]);
}

static __always_inline int block_port_match(struct lapis_ops_block_key key, __u32 src, __u64 now)
{
	if (key.dport && block_source_match(key, src, now))
		return 1;
	key.dport = 0;
	return block_source_match(key, src, now);
}

/* A02-3: verify L2 gateway MAC (when configured) in addition to L3 gateway_ip. */
static __always_inline int is_verified_gateway_src(const struct lapis_cfg *c, const struct pkt *p)
{
	if (!c || !p || p->is_arp || !c->gateway_ip || p->src != c->gateway_ip)
		return 0;
	if (c->topology == TOPOLOGY_HOST) {
		const struct lapis_local_scope *scope = host_scope_metadata(host_scope());
		if (scope && scope->ifindex == c->outside_if && mac64(scope->gateway_mac))
			return mac64(p->smac) == mac64(scope->gateway_mac);
	}
	return 1;
}

/* A20-1 / A20-2 & PARSE-AUD-05: exempt management TCP flow (never fragments/UDP/ICMP)
 * from ops/dynamic/ML blocks so spoofed non-mgmt packets from mgmt.src cannot bypass S2. */
static __always_inline int is_mgmt_exempt(const struct lapis_cfg *c, const struct pkt *p)
{
	if (!c || !p || p->is_arp || p->is_frag || p->proto != 6 || !c->mgmt.limit.T_ns || !c->mgmt.src)
		return 0;
	if (p->src != c->mgmt.src)
		return 0;
	if (c->mgmt.dst && p->dst != c->mgmt.dst)
		return 0;
	if (c->mgmt.port && p->dport != c->mgmt.port && p->sport != c->mgmt.port)
		return 0;
	return 1;
}

struct subnet_block_ctx {
	const struct lapis_ops_block_ctrl *ctrl;
	const struct pkt *p;
	__u64 now;
	__u32 count;
	__u32 bkey;
	int non_first_frag;
	int matched;
	int flipped;
};

static long subnet_block_cb(__u32 i, void *opaque)
{
	struct subnet_block_ctx *s = opaque;
	if (i >= s->count || i >= LAPIS_PREFIX_BLOCK_MAX) return 1;
	const struct lapis_ops_prefix_ent *rule = &s->ctrl->prefixes[i];
	if (s->now >= L_READ_ONCE(rule->exp_ns)) return 0;
	if (rule->proto != s->p->proto &&
	    (rule->proto != BLOCK_TCP_UDP || s->p->proto == BLOCK_ICMP_ECHO))
		return 0;
	/* A02-2: non-initial IPv4 fragments carry dport=0; do not bypass IP/subnet blocks. */
	if (rule->dport && !s->non_first_frag && rule->dport != s->p->dport) return 0;
	if ((s->p->src & rule->src_mask) != rule->src) return 0;
	if ((s->p->dst & rule->dst_mask) != rule->dst) return 0;
	/* Verify bank did not flip while scanning this bank (B23: order rule reads before gate check). */
	__u32 gidx = LAPIS_OPS_CTRL_GATE;
	const struct lapis_ops_block_ctrl *gctrl = bpf_map_lookup_elem(&ops_block_ctrl, &gidx);
	if (gctrl) {
		L_BARRIER(gctrl->gate);
		if (((L_READ_ONCE(gctrl->gate) >> LAPIS_GATE_BANK_SHIFT) & 1U) != s->bkey) {
			s->flipped = 1;
			return 1;
		}
	}
	s->matched = 1;
	return 1;
}

static __noinline int subnet_blocked(const struct pkt *p, __u64 now, __u32 bank)
{
	__u32 bkey = bank & 1U;
	/* CONC-AUD-05: Retry once on the newly active bank if a flip occurs mid-scan. */
	for (int attempt = 0; attempt < 2; attempt++) {
		const struct lapis_ops_block_ctrl *ctrl = bpf_map_lookup_elem(&ops_block_ctrl, &bkey);
		if (!ctrl) return 0;
		/* A02-8: consistent read of bank header + verify active bank did not flip mid-scan. */
		__u64 latest = L_READ_ONCE(ctrl->gate);
		L_BARRIER(ctrl->count);
		if (latest && now >= latest)
			return 0;
		__u32 count = L_READ_ONCE(ctrl->count);
		L_BARRIER(ctrl->gate);
		if (!count || latest != L_READ_ONCE(ctrl->gate)) {
			bkey = 1U - bkey;
			continue;
		}
		if (count > LAPIS_PREFIX_BLOCK_MAX)
			count = LAPIS_PREFIX_BLOCK_MAX;
		struct subnet_block_ctx s = {
			.ctrl = ctrl, .p = p, .now = now,
			.count = count, .bkey = bkey,
			.non_first_frag = p->is_frag && !p->first_frag,
			.matched = 0, .flipped = 0,
		};
#ifdef __BPF__
		bpf_loop(LAPIS_PREFIX_BLOCK_MAX, subnet_block_cb, &s, 0);
#else
		for (__u32 i = 0; i < count; i++)
			if (subnet_block_cb(i, &s)) break;
#endif
		if (!s.flipped)
			return s.matched;
		bkey = 1U - bkey;
	}
	return 0;
}

static __always_inline int dynamic_blocks_active(__u64 now, __u32 *bank_out)
{
	__u32 idx = LAPIS_OPS_CTRL_GATE;
	const struct lapis_ops_block_ctrl *ctrl = bpf_map_lookup_elem(&ops_block_ctrl, &idx);
	__u64 raw = ctrl ? L_READ_ONCE(ctrl->gate) : 0ULL;
	if (bank_out) *bank_out = (__u32)((raw >> LAPIS_GATE_BANK_SHIFT) & 1U);
	if ((raw & ~LAPIS_GATE_BANK_BIT) == 0ULL) return (int)LAPIS_GATE_ALL;
	__u32 mask = (__u32)((raw >> LAPIS_GATE_MASK_SHIFT) & LAPIS_GATE_MASK_BITS);
	if (mask) {
		/* A02-8: wrap-safe 58-bit modular time comparison. */
		__u64 expires = raw & LAPIS_GATE_EXP_MASK;
		__u64 now58 = now & LAPIS_GATE_EXP_MASK;
		if ((__s64)((expires - now58) << 6) <= 0) return 0;
		return (int)mask;
	}
	__u64 expires = raw & ~LAPIS_GATE_BANK_BIT;
	if (now >= expires) return 0;
	return (int)LAPIS_GATE_ALL;
}

static __noinline int ingress_blocked(const struct lapis_cfg *c, const struct pkt *p,
                                      __u64 now, int dynamic, __u32 bank)
{
	if (p->is_arp || !dynamic || is_mgmt_exempt(c, p) ||
	    is_verified_gateway_src(c, p) || (c->gateway_ip && p->dst == c->gateway_ip))
		return 0;
	struct lapis_ops_block_key key = {
		.kind = LAPIS_OPS_KIND_INGRESS,
		.proto = p->proto,
		.dport = p->dport,
	};
	__builtin_memcpy(key.addr + 4, &p->dst, 4);
	if (p->proto == BLOCK_ICMP_ECHO) {
		/* A02-2: non-initial IPv4 ICMP fragments have icmptype=0; still enforce IP/subnet blocks. */
		if ((!p->is_frag || p->first_frag) && (p->icmptype != 8 || p->icmpcode != 0))
			return 0;
		return ((dynamic & LAPIS_GATE_INGRESS) && block_source_match(key, p->src, now)) ||
		       ((dynamic & LAPIS_GATE_PREFIX) && subnet_blocked(p, now, bank));
	}
	if (p->proto != 6 && p->proto != 17)
		return 0;
	if ((dynamic & LAPIS_GATE_INGRESS) && block_port_match(key, p->src, now))
		return 1;
	key.proto = BLOCK_TCP_UDP;
	return ((dynamic & LAPIS_GATE_INGRESS) && block_port_match(key, p->src, now)) ||
	       ((dynamic & LAPIS_GATE_PREFIX) && subnet_blocked(p, now, bank));
}

/* A15-4: consistent snapshot of (created_gen_id, exp_ns) pair preventing torn reads. */
static __always_inline __u64 blocked_expiry(const struct skey *key, const struct pctx *x)
{
	struct blocked_ent *be = bpf_map_lookup_elem(&blocked, key);
	if (!be) return 0;
#pragma unroll
	for (int tries = 0; tries < 3; tries++) {
		__u64 gen1 = L_READ_ONCE(be->created_gen_id);
		L_BARRIER(be->exp_ns);
		__u64 exp1 = L_READ_ONCE(be->exp_ns);
		L_BARRIER(be->created_gen_id);
		__u64 gen2 = L_READ_ONCE(be->created_gen_id);
		L_BARRIER(be->exp_ns);
		__u64 exp2 = L_READ_ONCE(be->exp_ns);
		if (gen1 == gen2 && exp1 == exp2) {
			if (x->rejected_gen && gen1 == x->rejected_gen)
				return 0;
			return exp1;
		}
	}
	return 0;
}

L_GLOBAL int pk_s2(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	__u64 now = x->now;
	__u32 k = x->cls;
	if (k >= C_N) return 0;
	x->key.cls = k;
	x->key.id = k == C_ARP ? mac64(p->smac) : (__u64)p->src;
	__u32 bank = 0;
	int dynamic = !p->is_arp ? dynamic_blocks_active(now, &bank) : 0;
	if (ingress_blocked(c, p, now, dynamic, bank))
		return W_DROP_BLOCKED;
	int is_gw = is_verified_gateway_src(c, p);
	int is_mgmt_src = is_mgmt_exempt(c, p);
	__u32 manual_class = p->is_frag ? (__u32)classify_ipv4_l4(p, x->dir) : k;
	if ((dynamic & LAPIS_GATE_MANUAL) && manual_class >= C_ICMP && manual_class < C_N &&
	    p->src != c->protected_ip && !is_gw && !is_mgmt_src) {
		struct lapis_ops_block_key mkey = { .kind = LAPIS_OPS_KIND_MANUAL };
		__builtin_memcpy(mkey.addr, &p->src, 4);
		const struct lapis_ops_block_val *manual = bpf_map_lookup_elem(&ops_blocks, &mkey);
		if (manual) {
			switch (manual_class) {
			case C_ICMP:
				if (now < L_READ_ONCE(manual->expires[0])) return W_DROP_BLOCKED;
				break;
			case C_TCP:
				if (now < L_READ_ONCE(manual->expires[1])) return W_DROP_BLOCKED;
				break;
			case C_UDP:
				if (now < L_READ_ONCE(manual->expires[2])) return W_DROP_BLOCKED;
				break;
			case C_DNS:
				if (now < L_READ_ONCE(manual->expires[3])) return W_DROP_BLOCKED;
				break;
			default: break;
			}
			/* A02-2: non-initial UDP fragments (sport=dport=0) must not bypass manual C_DNS block. */
			if (p->is_frag && !p->first_frag && p->proto == 17 &&
			    now < L_READ_ONCE(manual->expires[C_DNS - C_ICMP]))
				return W_DROP_BLOCKED;
		}
	}
	if (k == C_ARP) {
		/* PARSE-AUD-05: Gateway MAC shortcut requires matching gateway_ip and RFC 5227 non-spoofed SPA;
		 * verified on-link (MAC, SPA) pairs remain exempt from dynamic MAC block per B08,
		 * while unverified/spoofed ARP (incl. gateway_mac + spoofed SPA) drops when blocked. */
		int gw_ok = is_gateway_mac(c, x->key.id) &&
		            p->src && p->src != p->tpa &&
		            (!c->gateway_ip || p->src == c->gateway_ip) &&
		            !arp_spoof_check(p, c, x->key.id);
		if (gw_ok || arp_is_onlink_known(x, c)) {
			x->ver = 1;
			return 0;
		}
		if (blocked_expiry(&x->key, x) > now)
			return W_DROP_BLOCKED;
	}

	/* A16-2: evaluate verified established tcp_flow BEFORE Tier-2B micro_src_policy & dynamic blocked
	 * so a single misbehaving client behind CGNAT never severs existing legitimate TCP sessions. */
	if (k == C_TCP && !p->is_frag && (p->tcpflags & 0x16) == 0x10) {
		struct hs_key fk = { .cip = p->src, .sip = p->dst, .cport = p->sport, .sport = p->dport };
		struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &fk);
		if (fe && flow_live(L_READ_ONCE(fe->exp_ns), now)) {
			x->ver = 1;
			x->ver_ent = 0;
			x->flow = 1;
			return 0;
		}
	}

	/* Stage S2 surgical per-source policy from Tier 2B (v5-PerSrc-LODA). */
	if (!is_gw && !is_mgmt_src && !p->is_arp && c->detection_mode == DETECT_MODE_TWOTIER) {
		struct micro_src_policy_ent *pol = bpf_map_lookup_elem(&micro_src_policy, &p->src);
		if (pol && now < L_READ_ONCE(pol->exp_ns)) {
			L_BARRIER(pol->exp_ns);
			__u8 act = L_READ_ONCE(pol->pad) ? L_READ_ONCE(pol->action) : MICRO_ACT_PASS;
			x->micro_ml_act = act;
			if (act == MICRO_ACT_BLOCK)
				return W_DROP_ML_BLOCK;
			if (act == MICRO_ACT_PROBATION && c->probation_rl.T_ns &&
			    !gres(gcra_cas(&pol->prob_tat, now, c->probation_rl.T_ns, c->probation_rl.tau_ns), 0, k))
				return W_DROP_ML_PROBATION;
		}
	}

	/* Flat blocked map (no ARRAY_OF_MAPS slot lookup; closes W4-04). */
	__u64 exp = (is_gw || is_mgmt_src) ? 0 : blocked_expiry(&x->key, x);
	if (!is_gw && !is_mgmt_src && p->is_frag) {
		struct skey transport = x->key;
		/* A02-1: map ICMP fragments to C_ICMP so they cannot bypass dynamic blocked entries. */
		transport.cls = p->proto == 6 ? C_TCP : p->proto == 1 ? C_ICMP : C_DNS;
		__u64 transport_exp = blocked_expiry(&transport, x);
		if (transport_exp > exp) exp = transport_exp;
	}
	if (exp) {
		if (now < exp)
			return W_DROP_BLOCKED;
		if (now < exp + (__u64)c->probation_s * L_NS) x->prob = 1;
	}
	int tcp_syn = k == C_TCP && !p->is_frag && (p->tcpflags & 0x17) == 0x02;
	if (k != C_ARP && (k != C_TCP || tcp_syn)) {
		struct skey vk = x->key;
		if (k == C_TCP) vk = lapis_tcp_grant_key(p->src, p->dst, p->dport);
		struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vk);
		__u64 grant = ve ? L_READ_ONCE(ve->exp_ns) : 0;
		if (tcp_syn && now >= grant &&
		    (c->flags & (F_ENFORCE | F_CHALLENGE)) == (F_ENFORCE | F_CHALLENGE)) {
			ve = bpf_map_lookup_elem(&chal_grants, &vk);
			grant = ve ? L_READ_ONCE(ve->exp_ns) : 0;
			if (now >= grant) {
				ve = bpf_map_lookup_elem(&chal_verified, &vk);
				grant = ve ? L_READ_ONCE(ve->exp_ns) : 0;
			}
		}
		if (now < grant) {
			x->ver = 1;
			x->ver_ent = 1;
		}
	}
	/* Cross-class verified host priority (W2-02 / C1-P0-3 / AUD-TCP-01): return-path proven host
	 * gets verified tier for benign ICMP/UDP and new-port TCP SYNs during M_ATTACK instead of
	 * fighting spoofed IPs in LV_L3 or global LV_CHAL (bounded by per-host l1u/l1v/tcp_cps and
	 * disabled during ver_overload or probation). Unmatched C_DNS remains excluded. */
	if (!x->ver && !p->is_frag && !x->prob && (k == C_ICMP || k == C_UDP || tcp_syn)) {
		struct verified_host_ent *vh = bpf_map_lookup_elem(&verified_host, &p->src);
		if (vh && now < L_READ_ONCE(vh->exp_ns) &&
		    (L_READ_ONCE(vh->proof_mask) & PROOF_STRONG_MASK)) {
			if (tcp_syn) {
				struct mode_s *ms = mode_get(x->policy_slot, C_TCP);
				if (ms && L_READ_ONCE(ms->mode) >= M_SUSPECT && !cls_ver_overload(c, C_TCP)) {
					x->ver = 1;
					x->ver_ent = 1;
				}
			} else {
				x->host_ver = 1;
			}
		}
	}
	return 0;
}

#endif

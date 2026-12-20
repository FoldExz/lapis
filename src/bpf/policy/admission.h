/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Stages S4 (hierarchical GCRA budgets) and S5 (proof admission/commit). */
#ifndef LAPIS_PATH_BUDGET_ADMIT_H
#define LAPIS_PATH_BUDGET_ADMIT_H

#include "proto/common.h"
#include "proto/arp.h"
#include "proto/icmp.h"
#include "proto/dns.h"
#include "proto/udp.h"
#include "proto/tcp.h"

/* S4 hierarchical budget */
static __noinline int unverified_source_ok(const struct pctx *x, const struct lapis_cfg *c, __u32 k)
{
	struct gcra_p g = c->l1u[k];
	if (!g.T_ns) return 1;
	if (x->prob) g.T_ns *= 2;
	__u32 i = METER_OFF_UNV + x->policy_slot * LAPIS_UNV_BUD + (idx_src(x->key.id, k, c->seed, 48) & (LAPIS_UNV_BUD - 1));
	__u64 *t = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &i));
	return !t || gres(gcra_cas(t, x->now, g.T_ns, g.tau_ns), 0, k);
}

static __noinline int unverified_budget(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	__u32 k = x->cls;
	if (k >= C_N) return 0;
	if (k == C_DNS && !slice_ok(x, c, LV_DNSU, C_DNS)) return W_DROP_DNS_UNM;
	if (k == C_ICMP && x->p.icmptype == 0 && !slice_ok(x, c, LV_ICMPU, C_ICMP)) return W_DROP_GUARD;
	if (!unverified_source_ok(x, c, k)) return W_DROP_L1;
	struct gcra_p g2 = c->l2[k];
	if (g2.T_ns) {
		struct mode_s *ms = mode_get(x->policy_slot, k);
		__u32 mode = ms ? L_READ_ONCE(ms->mode) : M_NORMAL;
		if (mode == M_SUSPECT) {
			g2.T_ns <<= 2;
			g2.tau_ns >>= 1;
		} else if (mode == M_ATTACK) {
			g2.T_ns <<= 3;
			g2.tau_ns >>= 3;
		}
		__u32 prefix = x->p.src & bpf_htonl(0xFFFFFF00U);
		__u32 j = METER_OFF_PFX + x->policy_slot * LAPIS_PFX_BUD + (idx_src(prefix, k, c->seed, 50) & (LAPIS_PFX_BUD - 1));
		__u64 *q = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &j));
		if (q && !gres(gcra_cas(q, x->now, g2.T_ns, g2.tau_ns), 0, k)) return W_DROP_L2;
	}
	return slice_ok(x, c, LV_L3, k) ? 0 : W_DROP_L3;
}

static __always_inline int cls_ver_overload(const struct lapis_cfg *c, __u32 k)
{
	if (!c || k >= C_N) return 0;
	__u32 eng = c->macro_active_eng < V4_ENG_N ? c->macro_active_eng : 0U;
	__u32 idx = eng * C_N + k;
	const struct v4_cls_state *st = bpf_map_lookup_elem(&v5_macro_state, &idx);
	return st && L_READ_ONCE(st->diag.ver_overload);
}

L_GLOBAL int pk_budget(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	__u32 k = x->cls;
	if (k >= C_N || x->dir == DIR_REV || x->special == SP_DONE) return 0;
	if (x->special == SP_IPV6) {
		/* A16-5: map each IPv6 budget level to its dedicated pool without cross-class mixing. */
		__u32 pool;
		if (x->v6_level == LV_IPV6_FRAG)
			pool = C_UDP;
		else if (x->v6_level == LV_IPV6_CTRL || x->v6_level == LV_IPV6_PTB)
			pool = C_ICMP;
		else
			pool = x->ver ? C_TCP : C_UDP;
		if (!slice_ok(x, c, x->v6_level, pool)) {
			if (x->v6_level == LV_IPV6_FRAG) return W_DROP_FRAG;
			if (x->v6_level == LV_IPV6_CTRL || x->v6_level == LV_IPV6_PTB) return W_DROP_L3;
			return W_DROP_L4;
		}
		return 0;
	}
	if (x->special == SP_ARP) {
		if (x->ver) {
			/* B08: Single MAC key (x->key.id) enforces strict per-MAC arp_known budget
			 * without per-SPA GCRA bucket amplification. */
			if (!proof_budget(x, c, &c->arp_known)) return W_DROP_L1;
		} else if (!slice_ok(x, c, LV_L3, C_ARP)) {
			return W_DROP_L3;
		}
		return slice_ok(x, c, LV_L4, C_ARP) ? 0 : W_DROP_L4;
	}
	if (x->special == SP_ICMPERR) {
		if (!unverified_source_ok(x, c, k)) return W_DROP_L1;
		if (!(x->p.icmptype == 3 && x->p.icmpcode == 4) && !slice_ok(x, c, LV_ICMPE, C_ICMP))
			return W_DROP_L3;
		return slice_ok(x, c, LV_L4, k) ? 0 : W_DROP_L4;
	}
	if (x->mgmt) return slice_ok(x, c, LV_MGMT, C_TCP) ? 0 : W_DROP_MGMT;

	/* W2-07 / A16-5: dedicated IPv4 fragment budget in all modes (first & non-first),
	 * and charge transport class budgets (C_TCP/C_ICMP) rather than starving C_UDP. */
	__u32 bk = k;
	if (!x->p.is_arp && x->p.is_frag) {
		if (!slice_ok(x, c, LV_IPV4_FRAG, C_UDP))
			return W_DROP_FRAG;
		if (x->p.proto == 6) bk = C_TCP;
		else if (x->p.proto == 1) bk = C_ICMP;
	}

	/* A16-4 / A16-1: detect verified-traffic overload so LV_L4 is throttled proportionally
	 * and host_ver is NOT promoted past LV_L3 during ver_overload. */
	int ver_ov = cls_ver_overload(c, bk);

	/* W2-02: cross-class verified host priority for benign stateless classes during M_ATTACK. */
	int use_host_ver = 0;
	if (!ver_ov && !x->ver && x->host_ver && !x->udp_refl && !x->p.is_frag &&
	    (bk == C_UDP || bk == C_DNS || (bk == C_ICMP && x->p.icmptype == 8 && x->p.icmpcode == 0))) {
		struct mode_s *ms = mode_get(x->policy_slot, bk);
		if (ms && L_READ_ONCE(ms->mode) == M_ATTACK)
			use_host_ver = 1;
	}

	if (x->ver || use_host_ver) {
		int tcp_syn = bk == C_TCP && !x->p.is_frag && x->ver_ent;
		if (tcp_syn && !unverified_source_ok(x, c, bk)) {
			ver_syn_abuse(x, c);
			return W_DROP_L1;
		}
		struct gcra_p l1v = c->l1v[bk];
		if (ver_ov && !x->flow && l1v.T_ns) {
			l1v.T_ns <<= 1;
			l1v.tau_ns >>= 1;
		}
		__u32 saved_cls = x->cls;
		x->cls = bk;
		int pb_ok = proof_budget(x, c, &l1v);
		x->cls = saved_cls;
		if (!pb_ok) {
			if (tcp_syn) ver_syn_abuse(x, c);
			return W_DROP_L1;
		}
	} else {
		__u32 saved_cls = x->cls;
		x->cls = bk;
		int verdict = unverified_budget(x, c);
		x->cls = saved_cls;
		if (verdict) return verdict;
	}
	if (!slice_ok(x, c, LV_L4, bk))
		return W_DROP_L4;
	/* A16-4: under ver_overload, proportionally tighten LV_L4 for non-established-flow traffic. */
	if (ver_ov && !x->flow && !slice_ok(x, c, LV_L4, bk))
		return W_DROP_L4;
	const struct pkt *p = &x->p;
	if (c->tcp_cps_count && p->proto == 6 && (!p->is_frag || p->first_frag) &&
	    ((p->tcpflags & 0x17) == 0x02 || (p->first_frag && !p->tcp_hlen)) &&
	    !tcp_cps_ok(x, c)) return W_DROP_TCP_CPS;
	return 0;
}

/* S5 commit */
L_GLOBAL int pk_admit(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || x->cls >= C_N) return 0;
	__u64 exp = x->proof_exp;
	int claimed = 0;
	switch (x->proof) {
	case PROOF_TCP:  claimed = admit_tcp(x, c); break;
	case PROOF_DNS:  claimed = admit_dns(x, exp); break;
	case PROOF_ECHO: claimed = admit_icmp_echo(x, exp); break;
	case PROOF_UDP:  claimed = 1; break;
	default:         claimed = x->special == SP_ARP && x->ver; break;
	}
	admit_udp_server(x);
	if (x->proof != PROOF_NONE && !claimed) {
		x->ver = x->prior_ver;
		if (x->mgmt) {
			x->mgmt = 0;
			int w = pk_budget(x, c);
			if (w) return w;
		} else if (!x->ver) return unverified_budget(x, c);
	}
	struct pc_bank *pb = pcb_get(x->bank);
	if (pb) {
		__u32 k = x->cls;
		if (k < C_N) {
			if (claimed) pb->ok_[k]++;
			if (x->ver) pb->pass_ver[k]++;
		}
	}
	return 0;
}

#endif

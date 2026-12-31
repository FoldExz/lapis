/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS 0.x Ingress XDP packet path. Stage order is binding:
 *   parse -> scope (W2-06 full-subnet ARP) -> classify -> OFFERED (pre-action)
 *   -> Tier 2A macro_observe_fwd (pre-action) -> S1 sanity -> S2 blocked / micro_src_policy / verified / verified_host (W2-02)
 *   -> S3 protocol guards (W2-05 split udp_pending/udp_server) -> Tier 2B micro_observe_src_fwd (verified only; 0 spoofed alloc)
 *   -> S4 budgets (W2-07 LV_IPV4_FRAG, W2-02 host_ver tier) -> S5 commit -> PASS
 */
#ifndef LAPIS_PKTPATH_H
#define LAPIS_PKTPATH_H
#include "bundle.h"
#include "lapis/primitives.h"
#include "lapis/parse/parse.h"
#include "lapis/net/ipv4.h"
#include "lapis/net/ipv6.h"
#include <linux/tcp.h>

#include "proto/common.h"
#include "acl/actions.h"
#include "proto/arp.h"
#include "policy/stage_policy.h"
#include "proto/icmp.h"
#include "proto/dns.h"
#include "proto/udp.h"
#include "proto/tcp.h"
#include "policy/admission.h"
#include "ml/decide.h"
#include "policy/reverse_path.h"

static __always_inline int pass_unmetered(struct pctx *x, const struct lapis_cfg *c)
{
	if (x) x->special = SP_DONE;
	return pk_budget(x, c) ? XDP_DROP : XDP_PASS;
}

static __always_inline int verdict_drop(struct pctx *x, const struct lapis_cfg *c, __u32 why)
{
	__u32 cls = why == W_DROP_TCP_CPS ? C_TCP : why == W_DROP_DNS_UNM ? C_DNS : x->cls;
	cnt_why(cls, why);
	struct pc_bank *pb = pcb_get(x->bank);
	if (pb && x->cls < C_N) {
		pb->drops[x->cls]++;
		if (why == W_DROP_L4) pb->l4hit[x->cls]++;
	}
	return (c->flags & F_ENFORCE) ? XDP_DROP : pass_unmetered(x, c);
}

struct win_enter_ctx {
	struct epoch_s *e;
	struct win_cpu_s *w;
	__u32 ep;
	__u32 bank;
	__u64 ws;
	int pinned;
};

static long window_enter_cb(__u32 idx, void *opaque)
{
	struct win_enter_ctx *c = opaque;
	(void)idx;
#if defined(__BPF__)
	__u32 s1 = L_READ_ONCE(c->e->seq);
#else
	__u32 s1 = L_LOAD_ACQ(c->e->seq);
#endif
	if (s1 & 1) {
#if !defined(__BPF__) && (defined(__x86_64__) || defined(__i386__))
		__builtin_ia32_pause();
#endif
		return 0;
	}
	L_BARRIER(c->e->seq);
	__u32 ep = L_READ_ONCE(c->e->epoch);
	__u64 ws = L_READ_ONCE(c->e->ws_ns);
	L_BARRIER(c->e->seq);
	__u32 s2 = L_READ_ONCE(c->e->seq);
	if (s1 != s2) return 0;
	__u32 bank = ep & 1U;
	L_RMW_ADD(c->w->active[bank], 1);
	if (L_READ_ONCE(c->e->seq) == s1 && L_READ_ONCE(c->e->epoch) == ep) {
		c->ep = ep;
		c->ws = ws;
		c->bank = bank;
		c->pinned = 1;
		return 1;
	}
	L_RMW_ADD(c->w->active[bank], (__u32)-1);
	return 0;
}

static __noinline void window_enter(struct epoch_s *e, struct pctx *x)
{
	__u32 z = 0;
	x->bank = WINDOW_UNPINNED;
	/* A15-3: guard cpu >= ncpu so out-of-range CPUs never pin or corrupt window state. */
	__u32 slot = x->policy_slot & 1U;
	const struct lapis_gen_bundle *b = bpf_map_lookup_elem(&cfg_bundles, &slot);
	__u32 ncpu = b ? b->cfg.ncpu : 0U;
	if (!ncpu || ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	if (bpf_get_smp_processor_id() >= ncpu) goto unpinned;
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &z);
	if (!w) goto unpinned;
	struct win_enter_ctx wctx = {.e = e, .w = w};
#ifdef __BPF__
	bpf_loop(64, window_enter_cb, &wctx, 0);
#else
	for (__u32 tries = 0; tries < 64; tries++)
		if (window_enter_cb(tries, &wctx)) break;
#endif
	if (wctx.pinned) {
		x->ep = wctx.ep;
		x->ws = wctx.ws;
		x->bank = wctx.bank & 1U;
		return;
	}
unpinned:
	cnt_why(C_N, W_FAILOPEN_CAS);
}

static __always_inline void window_leave(struct epoch_s *e, __u32 bank)
{
	(void)e;
	if (bank >= WINDOW_UNPINNED) return;
	__u32 z = 0;
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &z);
	if (w) L_RMW_ADD(w->active[bank & 1], (__u32)-1);
}

L_GLOBAL int acl_post_ddos_verdict(struct xdp_md *ctx, struct pctx *x, __u8 enforced,
                                   const struct lapis_cfg *c, __u32 ingress_ifindex);

#include "l3/ipv4.h"
#include "l3/ipv6.h"

L_GLOBAL int acl_reject_response_source_ok(const struct lapis_cfg *c,
                                            __u32 ingress_ifindex,
                                            const struct lapis_pkt_meta *m)
{
	if (!m)
		return 0;
	if (m->l4_proto == 6)
		return 1;
	if (!c ||
	    (ingress_ifindex != c->outside_if &&
	     !(c->topology == TOPOLOGY_INLINE && ingress_ifindex == c->inside_if)))
		return 0;
	void *scope = host_scope();
	const struct lapis_local_scope *metadata = host_scope_metadata(scope);
	if (!metadata || metadata->ifindex != ingress_ifindex)
		return 0;
	if (m->l3_proto == LAPIS_L3_IPV4)
		return host_local_v4(ingress_ifindex, m->dst4, 0);
	if (m->l3_proto == LAPIS_L3_IPV6) {
		return local_v6(scope, m->dst6);
	}
	return 0;
}

L_GLOBAL int acl_post_ddos_verdict(struct xdp_md *ctx, struct pctx *x, __u8 enforced,
                                   const struct lapis_cfg *c, __u32 ingress_ifindex)
{
	if (!ctx || !x)
		return XDP_PASS;
	__u64 now = x->now ? x->now : L_NOW();
	int aact = acl_eval_stage_xdp(ctx, x,
	                              acl_pack_stage(x->policy_slot, LAPIS_ACL_DIR_INGRESS,
	                                             LAPIS_ACL_HOOK_XDP, LAPIS_ACL_STAGE_POST_DDOS),
	                              enforced, now);
	if (aact == LAPIS_ACL_ACT_DROP) {
		cnt_why(C_N, W_DROP_ACL);
		return enforced ? XDP_DROP : XDP_PASS;
	}
	if (aact == LAPIS_ACL_ACT_REJECT) {
		cnt_why(C_N, W_DROP_ACL);
		return enforced ? acl_build_reject_xdp(ctx, x, now,
		                                      acl_reject_response_source_ok(c, ingress_ifindex,
		                                                                    &x->acl_meta))
		                : XDP_PASS;
	}
	if (aact != LAPIS_ACL_ACT_NONE && enforced) {
		if (x->acl_res.remark_dscp != LAPIS_ACL_DSCP_NONE)
			(void)acl_remark_dscp_xdp(ctx, x, x->acl_res.remark_dscp);
		if (aact == LAPIS_ACL_ACT_REDIRECT) {
			/* A14-5: XDP DEVMAP cannot redirect to ingress; fail-closed if ,ingress flag is set. */
			if (x->acl_res.redirect_id & LAPIS_ACL_REDIRECT_INGRESS_F) {
				cnt_why(C_N, W_DROP_ACL);
				return XDP_DROP;
			}
			int rrc = (int)bpf_redirect_map(&acl_devmap, x->acl_res.redirect_id, XDP_DROP);
			if (rrc == XDP_DROP)
				cnt_why(C_N, W_DROP_ACL);
			return rrc;
		}
	}
	return XDP_PASS;
}

static __always_inline int lapis_process(struct xdp_md *ctx, const struct lapis_gen_bundle *b, const struct bundle_view *view)
{
	__u32 z = 0;
	const struct lapis_cfg *c = &b->cfg;
	struct pctx *x = bpf_map_lookup_elem(&pctx_scratch, &z);
	if (!x) return XDP_ABORTED;
	__builtin_memset(&x->now, 0, offsetof(struct pctx, v6) - offsetof(struct pctx, now));
	x->rejected_gen = view->rejected_gen;
	x->policy_slot = view->slot;
	x->gen_id = b->gen_id;
	__u32 ing = L_INGRESS(ctx);
	x->dir = (c->topology == TOPOLOGY_INLINE && ing == c->inside_if) ? DIR_REV : DIR_FWD;
	__u8 enforced = !!(c->flags & F_ENFORCE);

	/* Pre-DDoS ACL (stage=0): runs BEFORE non-IPv4 early return (supports eth-acl-type),
	 * BEFORE window_enter/pk_offered/macro_observe_fwd (strict Pre-Action Invariance),
	 * and applies to both outside_if and inline inside_if. */
	int has_pre = acl_bind_lookup(x->policy_slot, LAPIS_ACL_DIR_INGRESS, LAPIS_ACL_HOOK_XDP,
	                              LAPIS_ACL_STAGE_PRE_DDOS, ing) != 0;
	int has_post = acl_bind_lookup(x->policy_slot, LAPIS_ACL_DIR_INGRESS, LAPIS_ACL_HOOK_XDP,
	                               LAPIS_ACL_STAGE_POST_DDOS, ing) != 0;
	int acl_malformed = 0;
	x->acl_meta.meta_flags = 0;
	if (has_pre || has_post) {
		int prc = acl_parse_xdp_meta(ctx, ing, x);
		if (prc < 0) {
			/* Truncated/malformed frame with ACL active: fail-closed under F_ENFORCE. */
			acl_malformed = 1;
			cnt_why(C_N, W_DROP_MALFORMED);
			if (enforced)
				return XDP_DROP;
		} else if (prc > 0) {
			if (has_post)
				x->acl_meta.meta_flags |= LAPIS_META_F_HAS_POST;
			if (has_pre) {
				__u64 acl_now = L_NOW();
				int aact = acl_eval_stage_xdp(ctx, x,
				                              acl_pack_stage(x->policy_slot, LAPIS_ACL_DIR_INGRESS,
				                                             LAPIS_ACL_HOOK_XDP, LAPIS_ACL_STAGE_PRE_DDOS),
				                              enforced, acl_now);
				if (aact == LAPIS_ACL_ACT_DROP) {
					cnt_why(C_N, W_DROP_ACL);
					if (enforced)
						return XDP_DROP;
					/* Observe mode (ADR-08): fall through to Anti-DDoS/ML pipeline. */
				} else if (aact == LAPIS_ACL_ACT_REJECT) {
					cnt_why(C_N, W_DROP_ACL);
					if (enforced)
						return acl_build_reject_xdp(ctx, x, acl_now,
						                            acl_reject_response_source_ok(c, ing,
						                                                                  &x->acl_meta));
				} else if (aact == LAPIS_ACL_ACT_PERMIT_BYPASS && enforced) {
					if (x->acl_res.remark_dscp != LAPIS_ACL_DSCP_NONE)
						(void)acl_remark_dscp_xdp(ctx, x, x->acl_res.remark_dscp);
					/* Preserve reverse-path observation when an enforced bypass exits early.
					 * PARSE-AUD-03: Enforce in_scope + pk_s1 before mutating reverse-path maps. */
					if (c->topology == TOPOLOGY_INLINE && ing == c->inside_if) {
						int rr = lapis_parse_xdp(ctx, &x->p);
						if (rr == 1 && !x->p.is_arp && in_scope(&x->p, c, ing)) {
							x->now = acl_now;
							if (!pk_s1(x, c))
								pk_reverse(x, c);
						} else if (rr == 0 && (c->flags & F_IPV6_GUARD_L4)) {
							observe_ipv6_inline(ctx, x);
						}
					}
					return XDP_PASS;
				} else if (aact != LAPIS_ACL_ACT_NONE && enforced) {
					if (x->acl_res.remark_dscp != LAPIS_ACL_DSCP_NONE)
						(void)acl_remark_dscp_xdp(ctx, x, x->acl_res.remark_dscp);
					if (aact == LAPIS_ACL_ACT_REDIRECT) {
						if (x->acl_res.redirect_id & LAPIS_ACL_REDIRECT_INGRESS_F) {
							cnt_why(C_N, W_DROP_ACL);
							return XDP_DROP;
						}
						int rrc = (int)bpf_redirect_map(&acl_devmap, x->acl_res.redirect_id, XDP_DROP);
						if (rrc == XDP_DROP)
							cnt_why(C_N, W_DROP_ACL);
						return rrc;
					}
				}
			}
		}
	}

	int r = lapis_parse_xdp(ctx, &x->p);
	if (r == 0) {
		if (c->flags & F_IPV6_GUARD_L4) {
			if (ing == c->outside_if) {
				int act = guard_ipv6(ctx, x, c);
				if (act) {
					if (act == XDP_PASS && (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST))
						return acl_post_ddos_verdict(ctx, x, enforced, c, ing);
					return act;
				}
			}
		}
		if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
			int pv = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
			if (pv != XDP_PASS)
				return pv;
		}
		if ((c->flags & F_IPV6_GUARD_L4) && c->topology == TOPOLOGY_INLINE && ing == c->inside_if)
			observe_ipv6_inline(ctx, x);
		cnt_why(C_N, W_UNSUPPORTED);
		return pass_unmetered(x, c);
	}
	if (r < 0) {
		x->cls = C_N;
		if (!acl_malformed)
			cnt_why(C_N, W_DROP_MALFORMED);
		if (enforced && ing == c->outside_if)
			return XDP_DROP;
		if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
			int pv = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
			if (pv != XDP_PASS)
				return pv;
		}
		return pass_unmetered(x, c);
	}
	if (x->p.dhcp_reply_header) x->dhcp = host_dhcp_reply(&x->p, c, ing);
	if (!x->dhcp && !in_scope(&x->p, c, ing)) {
		__u64 now = L_NOW();
		__u32 bank = 0;
		int dyn = ing == c->outside_if ? dynamic_blocks_active(now, &bank) : 0;
		if (ing == c->outside_if &&
		    ingress_blocked(c, &x->p, now, dyn, bank)) {
			int cls = classify(&x->p, DIR_FWD);
			cnt_why(cls < 0 ? C_N : (__u32)cls, W_DROP_BLOCKED);
			if (enforced)
				return XDP_DROP;
			if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
				int pv = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
				if (pv != XDP_PASS)
					return pv;
			}
			return pass_unmetered(x, c);
		}
		if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
			int pv = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
			if (pv != XDP_PASS)
				return pv;
		}
		cnt_why(C_N, W_OUT_OF_SCOPE);
		return pass_unmetered(x, c);
	}
	int cls = classify(&x->p, x->dir);
	if (cls < 0) {
		if (x->dir == DIR_FWD && (c->flags & (F_ENFORCE | F_DROP_UNSUP)) == (F_ENFORCE | F_DROP_UNSUP)) {
			cnt_why(C_N, W_DROP_PROTO);
			return XDP_DROP;
		}
		if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
			int pv = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
			if (pv != XDP_PASS)
				return pv;
		}
		cnt_why(C_N, W_UNSUPPORTED);
		return pass_unmetered(x, c);
	}
	x->cls = cls;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return pass_unmetered(x, c);
	x->now = L_NOW();

	if (x->dir == DIR_REV) {
		int w = pk_s1(x, c);
		if (w) {
			cnt_why(x->cls, w);
			if (enforced)
				return XDP_DROP;
			if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
				int pv = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
				if (pv != XDP_PASS)
					return pv;
			}
			return pass_unmetered(x, c);
		}
		if (pk_budget(x, c)) return XDP_DROP;
		if (x->acl_meta.meta_flags & LAPIS_META_F_HAS_POST) {
			int pv = acl_post_ddos_verdict(ctx, x, enforced, c, ing);
			if (pv != XDP_PASS)
				return pv;
		}
		pk_reverse(x, c);
		cnt_why(x->cls, W_PASS_REVERSE);
		return XDP_PASS;
	}
	window_enter(e, x);
	if (x->bank >= WINDOW_UNPINNED) {
		/* A15-7: keep policy enforcement active unpinned without bank writes,
		 * and populate ep/ws so epoch-difference checks never underflow. */
		x->ep = L_READ_ONCE(e->epoch);
		x->ws = L_READ_ONCE(e->ws_ns);
	}
	x->stale = x->ep >= 2 && x->now > x->ws &&
	           x->now - x->ws > (__u64)STALE_WINDOWS * c->window_ns;
	int verdict = forward_registered(ctx, x, c, enforced, ing);
	window_leave(e, x->bank);
	return verdict;
}
#endif

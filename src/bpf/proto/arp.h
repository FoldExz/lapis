/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* ARP guard and known-MAC tracking. */
#ifndef LAPIS_PATH_PROTO_ARP_H
#define LAPIS_PATH_PROTO_ARP_H

#include "proto/common.h"

static __always_inline void mark_mac_known(const __u8 *mac, __u32 spa, __u64 until, __u32 seed)
{
	__u64 m = mac64(mac);
	struct arp_ent *entry = bpf_map_lookup_elem(&arp_mac, &m);
	if (!entry) {
		struct arp_ent value = {.grant = until, .known_until = until};
		long rc = bpf_map_update_elem(&arp_mac, &m, &value, BPF_NOEXIST);
		if (rc == -EEXIST) entry = bpf_map_lookup_elem(&arp_mac, &m);
		else if (rc) cnt_why(C_ARP, W_FAILOPEN_FULL);
	}
	if (entry)
		refresh_expiry(&entry->known_until, until);

	/* B08: Bind the exact proven (MAC, SPA) pair in arp_mac (bit-63 tagged key, grant == spa)
	 * so known MACs cannot spoof arbitrary unproven on-link SPAs. */
	if (spa) {
		__u64 pk = lapis_arp_pair_key(m, spa, seed);
		struct arp_ent *pe = bpf_map_lookup_elem(&arp_mac, &pk);
		if (pe && L_READ_ONCE(pe->grant) == (__u64)spa) {
			refresh_expiry(&pe->known_until, until);
		} else {
			struct arp_ent pval = {.grant = (__u64)spa, .known_until = until};
			if (bpf_map_update_elem(&arp_mac, &pk, &pval, BPF_ANY))
				cnt_why(C_ARP, W_FAILOPEN_FULL);
		}
	}
}

static __always_inline int arp_spoof_check(const struct pkt *p, const struct lapis_cfg *c, __u64 mac)
{
	/* A12-2: Anti-spoof for Gratuitous ARP / gateway_ip / local IP hijacking (RFC 5227). */
	if (!p->src)
		return 0;
	if (c->topology == TOPOLOGY_HOST) {
		if (host_local_v4(c->outside_if, p->src, c->protected_ip))
			return 1;
		const struct lapis_local_scope *scope = host_scope_metadata(host_scope());
		if (scope && scope->ifindex == c->outside_if) {
			__u64 gw_mac = mac64(scope->gateway_mac);
			__u32 gw_ip = c->gateway_ip ? c->gateway_ip : scope->gateway;
			if (gw_ip && p->src == gw_ip && gw_mac && mac != gw_mac)
				return 1;
		}
	} else if (p->src == c->protected_ip) {
		return 1;
	}
	return 0;
}

/* RFC 826 ("Packet Reception", p. 6): ARP is strictly link-local; target must be local/on-link. */
static __always_inline int arp_tpa_on_link(const struct pkt *p, const struct lapis_cfg *c)
{
	if (c->topology == TOPOLOGY_HOST) {
		if (host_local_v4(c->outside_if, p->tpa, c->protected_ip))
			return 1;
	} else if (c->protected_ip && p->tpa == c->protected_ip) {
		return 0;
	}
	if (c->gateway_ip && p->tpa == c->gateway_ip)
		return 1;
	if (c->outside_mask && (p->tpa & c->outside_mask) == (c->outside_net & c->outside_mask))
		return 1;
	return 0;
}

static __always_inline int arp_spa_on_link_or_verified(const struct pkt *p, const struct lapis_cfg *c,
                                                       __u64 now)
{
	/* RFC 5227 s.2.1/2.3: ARP Probe (SPA==0) and Gratuitous Announcement (SPA==TPA)
	 * must stay in the unverified rate-limited pool, never bypassing dynamic blocks. */
	if (!p->src || p->src == p->tpa)
		return 0;
	if (c->outside_mask && (p->src & c->outside_mask) == (c->outside_net & c->outside_mask))
		return 1;
	struct verified_host_ent *vh = bpf_map_lookup_elem(&verified_host, &p->src);
	if (vh && now < L_READ_ONCE(vh->exp_ns) && (L_READ_ONCE(vh->proof_mask) & PROOF_STRONG_MASK))
		return 1;
	return 0;
}

/* Pair-bound on-link ARP peer verification (RFC 826 + RFC 5227 s.2.6 + B08):
 * requires an exact proven (MAC, SPA) binding in arp_mac, valid on-link/verified SPA,
 * on-link TPA, non-spoofed SPA, and either ARP Request (op=1) or unicast solicited ARP Reply. */
L_GLOBAL int arp_is_onlink_known(const struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c)
		return 0;
	const struct pkt *p = &x->p;
	__u64 mac = mac64(p->smac);
	if (!(p->arpop == 1 || (p->arpop == 2 && !p->eth_bcast)))
		return 0;
	if (arp_spoof_check(p, c, mac))
		return 0;
	if (!arp_tpa_on_link(p, c) || !arp_spa_on_link_or_verified(p, c, x->now))
		return 0;
	__u64 pk = lapis_arp_pair_key(mac, p->src, c->seed);
	struct arp_ent *pae = bpf_map_lookup_elem(&arp_mac, &pk);
	return pae && x->now < L_READ_ONCE(pae->known_until) &&
	       L_READ_ONCE(pae->grant) == (__u64)p->src;
}

static __noinline int g_arp(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	__u64 mac = x->key.id;
	if (arp_spoof_check(p, c, mac))
		return W_DROP_SPOOF;
	if (pb) pb->try_[C_ARP]++;
	x->special = SP_ARP;
	if (!x->ver && arp_is_onlink_known(x, c))
		x->ver = 1;
	return 0;
}

#endif

/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* ARP guard and known-MAC tracking. */
#ifndef LAPIS_PATH_PROTO_ARP_H
#define LAPIS_PATH_PROTO_ARP_H

#include "proto/common.h"

static __always_inline void mark_mac_known(const __u8 *mac, __u64 until)
{
	__u64 m = mac64(mac);
	struct arp_ent *entry = bpf_map_lookup_elem(&arp_mac, &m);
	if (!entry) {
		struct arp_ent value = {.grant = until, .known_until = until};
		long rc = bpf_map_update_elem(&arp_mac, &m, &value, BPF_NOEXIST);
		if (!rc) return;
		if (rc == -EEXIST) entry = bpf_map_lookup_elem(&arp_mac, &m);
		if (!entry) { cnt_why(C_ARP, W_FAILOPEN_FULL); return; }
	}
	refresh_expiry(&entry->known_until, until);
}

static __noinline int g_arp(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	__u64 mac = x->key.id;
	/* A12-2: Anti-spoof for Gratuitous ARP / gateway_ip / local IP hijacking (RFC 5227). */
	if (p->src) {
		if (c->topology == TOPOLOGY_HOST) {
			if (host_local_v4(c->outside_if, p->src, c->protected_ip))
				return W_DROP_SPOOF;
			const struct lapis_local_scope *scope = host_scope_metadata(host_scope());
			if (scope && scope->ifindex == c->outside_if) {
				__u64 gw_mac = mac64(scope->gateway_mac);
				__u32 gw_ip = c->gateway_ip ? c->gateway_ip : scope->gateway;
				if (gw_ip && p->src == gw_ip && gw_mac && mac != gw_mac)
					return W_DROP_SPOOF;
			}
		} else if (p->src == c->protected_ip) {
			return W_DROP_SPOOF;
		}
	}
	struct arp_ent *ae = bpf_map_lookup_elem(&arp_mac, &mac);
	if (pb) pb->try_[C_ARP]++;
	x->special = SP_ARP;
	if (ae && x->now < L_READ_ONCE(ae->known_until) && (p->arpop == 1 || p->arpop == 2)) {
		x->ver = 1;
	}
	return 0;
}

#endif

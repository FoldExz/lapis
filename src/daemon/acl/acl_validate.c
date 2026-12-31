/* SPDX-License-Identifier: BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Policy Lifecycle, Matching & Anti-Lockout Validation. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "acl_compiler_internal.h"
#include "acl_net_util.h"

static struct lapis_acl_confirm_guard g_confirm_guard;

void acl_set_confirm_probe_guard(const struct lapis_acl_confirm_guard *guard)
{
	if (!guard) {
		memset(&g_confirm_guard, 0, sizeof(g_confirm_guard));
		return;
	}
	g_confirm_guard = *guard;
	if (g_confirm_guard.allow_count > LAPIS_ACL_CONFIRM_ALLOW_MAX)
		g_confirm_guard.allow_count = LAPIS_ACL_CONFIRM_ALLOW_MAX;
}

const struct lapis_acl_confirm_guard *acl_get_confirm_probe_guard(void)
{
	return &g_confirm_guard;
}

__u32 acl_int_mask_from_plen(__u8 plen)
{
	if (plen == 0) return 0U;
	if (plen >= 32) return ~0U;
	return htonl(~0U << (32U - plen));
}

__u8 acl_int_plen_from_mask(__u32 mask_be)
{
	__u32 m = ntohl(mask_be);
	__u8 n = 0;
	while (m & 0x80000000U) {
		n++;
		m <<= 1;
	}
	return n;
}

static int ip4_in_cidr(__u32 ip_be, const struct lapis_acl_cidr4 *c)
{
	__u32 m = acl_int_mask_from_plen(c->prefixlen);
	return (ip_be & m) == (c->ip & m);
}

void acl_policy_init(struct lapis_acl_policy *p)
{
	if (p) memset(p, 0, sizeof(*p));
}

void acl_compiled_free(struct lapis_acl_compiled *c)
{
	if (!c) return;
	free(c->lpm_v4);
	free(c->lpm_v6);
	free(c->ep_v4);
	free(c->ep_v6);
	free(c->aux);
	free(c->tss);
	free(c->ext_rules);
	free(c->meter_init);
	free(c->bmp_bank);
	memset(c, 0, sizeof(*c));
}

void acl_int_mask_v6_bytes(const __u8 in[16], __u8 plen, __u8 out[16])
{
	memset(out, 0, 16);
	if (plen > 128) plen = 128;
	unsigned full = plen / 8U, rem = plen % 8U;
	if (full) memcpy(out, in, full);
	if (rem) out[full] = (__u8)(in[full] & (0xFFU << (8U - rem)));
}

int acl_int_ip6_prefix_contains(const __u8 parent[16], __u8 parent_plen, const __u8 child[16])
{
	__u8 masked_parent[16], masked_child[16];
	acl_int_mask_v6_bytes(parent, parent_plen, masked_parent);
	acl_int_mask_v6_bytes(child, parent_plen, masked_child);
	return memcmp(masked_child, masked_parent, 16) == 0;
}

static int rule_matches_ip4_set(const struct lapis_acl_policy *pol, __u64 set_mask,
                                __u8 has_cidr, const struct lapis_acl_cidr4 *cidr, __u32 ip_be)
{
	if (!set_mask && !has_cidr)
		return 1; /* wildcard matches all IPv4 */
	if (has_cidr && ip4_in_cidr(ip_be, cidr))
		return 1;
	if (set_mask && pol) {
		for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS; s++) {
			if (!(set_mask & (1ULL << s)) || !pol->pfx_sets[s].used)
				continue;
			for (unsigned i = 0; i < pol->pfx_sets[s].count; i++) {
				if (ip4_in_cidr(ip_be, &pol->pfx_sets[s].cidrs[i]))
					return 1;
			}
		}
	}
	return 0;
}

/* A06-2: Match BPF eval.h semantics: port-range AND port-set must BOTH match when both are present. */
static int rule_matches_port(const struct lapis_acl_policy *pol, __u64 set_mask,
                             int has_rng, __u16 pmin, __u16 pmax, __u16 port)
{
	if (has_rng && (port < pmin || port > pmax))
		return 0;
	if (set_mask) {
		if (!pol)
			return 0;
		int found = 0;
		for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS && !found; s++) {
			if (!(set_mask & (1ULL << s)) || !pol->port_sets[s].used)
				continue;
			for (unsigned i = 0; i < pol->port_sets[s].count && i < LAPIS_ACL_MAX_RANGES; i++) {
				if (port >= pol->port_sets[s].ranges[i].first &&
				    port <= pol->port_sets[s].ranges[i].last) {
					found = 1;
					break;
				}
			}
		}
		if (!found)
			return 0;
	}
	return 1;
}

static int rule_matches_probe_port(const struct lapis_acl_policy *pol, __u64 set_mask,
                                   int has_rng, __u16 pmin, __u16 pmax,
                                   __u16 probe_port, int must_cover_all_ports)
{
	if (probe_port)
		return rule_matches_port(pol, set_mask, has_rng, pmin, pmax, probe_port);
	if (must_cover_all_ports)
		return !has_rng && !set_mask;
	if (has_rng && pmin > pmax)
		return 0;
	if (!set_mask)
		return 1;
	if (!pol)
		return 0;
	for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS; s++) {
		if (!(set_mask & (1ULL << s)) || !pol->port_sets[s].used)
			continue;
		for (unsigned i = 0; i < pol->port_sets[s].count && i < LAPIS_ACL_MAX_RANGES; i++) {
			const struct lapis_acl_port_range *range = &pol->port_sets[s].ranges[i];
			if ((!has_rng || (range->last >= pmin && range->first <= pmax)) &&
			    range->first <= range->last)
				return 1;
		}
	}
	return 0;
}

static int rule_matches_proto(const struct lapis_acl_policy *pol,
                              const struct lapis_acl_rule_spec *r, __u8 proto)
{
	if ((r->match_flags & LAPIS_ACE_F_L4_PROTO) && r->l4_proto != proto)
		return 0;
	if (r->proto_set_req && pol) {
		int found = 0;
		for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS && !found; s++) {
			if (!(r->proto_set_req & (1ULL << s)) || !pol->proto_sets[s].used)
				continue;
			for (unsigned i = 0; i < pol->proto_sets[s].count; i++) {
				if (pol->proto_sets[s].protos[i] == proto) {
					found = 1;
					break;
				}
			}
		}
		if (!found) return 0;
	}
	return 1;
}

static int rule_is_non_ipv4(const struct lapis_acl_rule_spec *r)
{
	if ((r->match_flags & LAPIS_ACE_F_L3_PROTO) && r->l3_proto != LAPIS_L3_IPV4)
		return 1;
	if ((r->match_flags & LAPIS_ACE_F_ETHERTYPE) && r->ethertype != 0x0800)
		return 1;
	if (r->has_src_cidr6 || r->has_dst_cidr6 || r->ipv6_ext_req)
		return 1;
	if (r->has_ext) {
		if (r->ext.flags & (LAPIS_EXT_F_SRC6_MASK | LAPIS_EXT_F_DST6_MASK | LAPIS_EXT_F_V6_FLOW))
			return 1;
		if ((r->ext.flags & LAPIS_EXT_F_L3_PROTO) && r->ext.l3_proto != LAPIS_L3_IPV4)
			return 1;
		if ((r->ext.flags & LAPIS_EXT_F_ETHERTYPE) && r->ext.ethertype != 0x0800)
			return 1;
	}
	return 0;
}

static int rule_action_can_drop(const struct lapis_acl_rule_spec *r)
{
	if (r->action == LAPIS_ACL_ACT_DROP || r->action == LAPIS_ACL_ACT_REJECT ||
	    r->action == LAPIS_ACL_ACT_REDIRECT)
		return 1;
	/* CTRL-AUD-02: Accept-only rate-limited PERMIT can drop 100% of mgmt/probe/ARP flows. */
	if ((r->action == LAPIS_ACL_ACT_PERMIT_INSPECT || r->action == LAPIS_ACL_ACT_PERMIT_BYPASS) &&
	    r->rl_mode != 0)
		return 1;
	return 0;
}

static int rule_matches_explicit_arp(const struct lapis_acl_rule_spec *r)
{
	if (r->match_flags & LAPIS_ACE_F_DISABLED)
		return 0;
	return ((r->match_flags & LAPIS_ACE_F_L3_PROTO) && r->l3_proto == LAPIS_L3_ARP) ||
	       ((r->match_flags & LAPIS_ACE_F_ETHERTYPE) && r->ethertype == 0x0806) ||
	       (r->has_ext &&
	        (((r->ext.flags & LAPIS_EXT_F_L3_PROTO) && r->ext.l3_proto == LAPIS_L3_ARP) ||
	         ((r->ext.flags & LAPIS_EXT_F_ETHERTYPE) && r->ext.ethertype == 0x0806)));
}

static int rule_permits_arp(const struct lapis_acl_rule_spec *r)
{
	if (!rule_matches_explicit_arp(r))
		return 0;
	if (r->action != LAPIS_ACL_ACT_PERMIT_INSPECT && r->action != LAPIS_ACL_ACT_PERMIT_BYPASS)
		return 0;
	if (r->rl_mode || r->sched_mask || r->smac_set_req || r->dmac_set_req ||
	    r->pay_len || (r->match_flags & LAPIS_ACE_F_VLAN))
		return 0;
	return 1;
}

static int rule_locks_out_flow(const struct lapis_cfg *cfg,
                               const struct lapis_acl_policy *pol,
                               const struct lapis_acl_rule_spec *r,
                               __u8 dir)
{
	if (r->match_flags & LAPIS_ACE_F_DISABLED)
		return 0;
	if (!rule_action_can_drop(r))
		return 0;
	if (rule_is_non_ipv4(r))
		return 0;

	/* 1. Management channel protection (exact TCP 3-tuple src -> dst:port). */
	if (cfg->mgmt.limit.T_ns && cfg->mgmt.src && cfg->mgmt.dst && cfg->mgmt.port) {
		__u32 ms = dir == LAPIS_ACL_DIR_INGRESS ? cfg->mgmt.src : cfg->mgmt.dst;
		__u32 md = dir == LAPIS_ACL_DIR_INGRESS ? cfg->mgmt.dst : cfg->mgmt.src;
		int ext_src_ok = !(r->has_ext && (r->ext.flags & LAPIS_EXT_F_SRC4_MASK)) ||
		                 ((ms & r->ext.src4_mask) == (r->ext.src4_val & r->ext.src4_mask));
		int ext_dst_ok = !(r->has_ext && (r->ext.flags & LAPIS_EXT_F_DST4_MASK)) ||
		                 ((md & r->ext.dst4_mask) == (r->ext.dst4_val & r->ext.dst4_mask));
		if (rule_matches_proto(pol, r, 6) && ext_src_ok && ext_dst_ok &&
		    rule_matches_ip4_set(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, ms) &&
		    rule_matches_ip4_set(pol, r->dst_pfx_set_req, r->has_dst_cidr, &r->dst_cidr, md)) {
			int port_hit = dir == LAPIS_ACL_DIR_INGRESS
				? rule_matches_port(pol, r->dport_set_req, !!(r->match_flags & LAPIS_ACE_F_DPORT_RNG),
				                    r->dport_min, r->dport_max, (__u16)cfg->mgmt.port)
				: rule_matches_port(pol, r->sport_set_req, !!(r->match_flags & LAPIS_ACE_F_SPORT_RNG),
				                    r->sport_min, r->sport_max, (__u16)cfg->mgmt.port);
			if (port_hit)
				return 1;
		}
	}

	/* 2. Gateway IP protection (explicit CIDR/set or ext IPv4 mask targeting gateway as src or dst). */
	if (cfg->gateway_ip) {
		int narrow_src = r->has_src_cidr || r->src_pfx_set_req != 0;
		int narrow_dst = r->has_dst_cidr || r->dst_pfx_set_req != 0;
		if (narrow_src && rule_matches_ip4_set(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, cfg->gateway_ip))
			return 2;
		if (narrow_dst && rule_matches_ip4_set(pol, r->dst_pfx_set_req, r->has_dst_cidr, &r->dst_cidr, cfg->gateway_ip))
			return 2;
		if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_SRC4_MASK) &&
		    (cfg->gateway_ip & r->ext.src4_mask) == (r->ext.src4_val & r->ext.src4_mask))
			return 2;
		if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_DST4_MASK) &&
		    (cfg->gateway_ip & r->ext.dst4_mask) == (r->ext.dst4_val & r->ext.dst4_mask))
			return 2;
	}

	/* 3. Protected IP as source on ingress (avoid self-lockout / hairpin break). */
	if (dir == LAPIS_ACL_DIR_INGRESS && cfg->protected_ip) {
		int narrow_src = r->has_src_cidr || r->src_pfx_set_req != 0;
		if (narrow_src && rule_matches_ip4_set(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, cfg->protected_ip))
			return 3;
		if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_SRC4_MASK) &&
		    (cfg->protected_ip & r->ext.src4_mask) == (r->ext.src4_val & r->ext.src4_mask))
			return 3;
	}
	return 0;
}

static int rule_permits_mgmt(const struct lapis_cfg *cfg,
                             const struct lapis_acl_policy *pol,
                             const struct lapis_acl_rule_spec *r,
                             __u8 dir)
{
	if (r->action != LAPIS_ACL_ACT_PERMIT_INSPECT && r->action != LAPIS_ACL_ACT_PERMIT_BYPASS)
		return 0;
	if ((r->match_flags & LAPIS_ACE_F_DISABLED) ||
	    ((r->match_flags & LAPIS_ACE_F_L3_PROTO) && r->l3_proto != LAPIS_L3_IPV4) ||
	    ((r->match_flags & LAPIS_ACE_F_ETHERTYPE) && r->ethertype != 0x0800) ||
	    r->has_src_cidr6 || r->has_dst_cidr6 ||
	    (r->match_flags & (LAPIS_ACE_F_VLAN | LAPIS_ACE_F_ICMP_TYPE)) ||
	    r->dscp_mask || r->ttl_op || r->tcp_flags_op ||
	    r->frag_mask || (r->op_flags & 0xF0U) || r->ipv6_ext_req ||
	    r->icmp_set_req || r->rl_mode ||
	    r->has_ext || r->pay_len || r->sched_mask || r->ct_req ||
	    r->smac_set_req || r->dmac_set_req || r->src_user_grp_req ||
	    r->dst_user_grp_req || r->src_dev_grp_req || r->dst_dev_grp_req || r->app_grp_req)
		return 0; /* conservative: disabled/non-IPv4/rate-limited/restricted permit cannot guarantee mgmt */
	/* Ephemeral peer port on ingress (or client sport on egress) must not be restricted. */
	if (dir == LAPIS_ACL_DIR_INGRESS &&
	    ((r->match_flags & LAPIS_ACE_F_SPORT_RNG) || r->sport_set_req))
		return 0;
	if (dir == LAPIS_ACL_DIR_EGRESS &&
	    ((r->match_flags & LAPIS_ACE_F_DPORT_RNG) || r->dport_set_req))
		return 0;
	if (!cfg->mgmt.limit.T_ns || !cfg->mgmt.src || !cfg->mgmt.dst || !cfg->mgmt.port)
		return 1;
	__u32 ms = dir == LAPIS_ACL_DIR_INGRESS ? cfg->mgmt.src : cfg->mgmt.dst;
	__u32 md = dir == LAPIS_ACL_DIR_INGRESS ? cfg->mgmt.dst : cfg->mgmt.src;
	if (!rule_matches_proto(pol, r, 6)) return 0;
	if (!rule_matches_ip4_set(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, ms)) return 0;
	if (!rule_matches_ip4_set(pol, r->dst_pfx_set_req, r->has_dst_cidr, &r->dst_cidr, md)) return 0;
	if (dir == LAPIS_ACL_DIR_INGRESS)
		return rule_matches_port(pol, r->dport_set_req, !!(r->match_flags & LAPIS_ACE_F_DPORT_RNG),
		                         r->dport_min, r->dport_max, (__u16)cfg->mgmt.port);
	return rule_matches_port(pol, r->sport_set_req, !!(r->match_flags & LAPIS_ACE_F_SPORT_RNG),
	                         r->sport_min, r->sport_max, (__u16)cfg->mgmt.port);
}

const struct lapis_acl_def *acl_int_find_acl_def(const struct lapis_acl_policy *pol, __u32 acl_id)
{
	if (!pol) return NULL;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++)
		if (pol->acls[i].used && pol->acls[i].acl_id == acl_id)
			return &pol->acls[i];
	return NULL;
}

static int cidr4_overlaps_net(__u32 net_be, __u32 mask_be, const struct lapis_acl_cidr4 *c)
{
	__u32 cm = acl_int_mask_from_plen(c->prefixlen);
	__u32 common = mask_be & cm;
	return (net_be & common) == (c->ip & common);
}

static int cidr4_covers_net(__u32 net_be, __u32 mask_be, const struct lapis_acl_cidr4 *c)
{
	__u32 cm = acl_int_mask_from_plen(c->prefixlen);
	if (ntohl(cm) > ntohl(mask_be))
		return 0; /* rule prefix is more specific than protected network */
	return (net_be & cm) == (c->ip & cm);
}

static int rule_overlaps_ip4_net(const struct lapis_acl_policy *pol, __u64 set_mask,
                                 __u8 has_cidr, const struct lapis_acl_cidr4 *cidr,
                                 __u32 net_be, __u32 mask_be)
{
	if (!set_mask && !has_cidr)
		return 1;
	if (has_cidr && cidr4_overlaps_net(net_be, mask_be, cidr))
		return 1;
	if (set_mask && pol) {
		for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS; s++) {
			if (!(set_mask & (1ULL << s)) || !pol->pfx_sets[s].used)
				continue;
			for (unsigned i = 0; i < pol->pfx_sets[s].count && i < 32; i++) {
				if (cidr4_overlaps_net(net_be, mask_be, &pol->pfx_sets[s].cidrs[i]))
					return 1;
			}
		}
	}
	return 0;
}

static int rule_covers_ip4_net(const struct lapis_acl_policy *pol, __u64 set_mask,
                               __u8 has_cidr, const struct lapis_acl_cidr4 *cidr,
                               __u32 net_be, __u32 mask_be)
{
	if (!set_mask && !has_cidr)
		return 1;
	if (has_cidr && cidr4_covers_net(net_be, mask_be, cidr))
		return 1;
	if (set_mask && pol) {
		for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS; s++) {
			if (!(set_mask & (1ULL << s)) || !pol->pfx_sets[s].used)
				continue;
			for (unsigned i = 0; i < pol->pfx_sets[s].count && i < 32; i++) {
				if (cidr4_covers_net(net_be, mask_be, &pol->pfx_sets[s].cidrs[i]))
					return 1;
			}
		}
	}
	return 0;
}

/* A20-1: Check whether a rule blocks or permits a confirm_probe TCP flow (peer_net/peer_mask <-> dst_ip:port). */
static int rule_blocks_probe_flow(const struct lapis_acl_policy *pol,
                                  const struct lapis_acl_rule_spec *r,
                                  __u8 dir, __u32 peer_net, __u32 peer_mask,
                                  __u32 probe_dst, __u16 probe_port)
{
	if (r->match_flags & LAPIS_ACE_F_DISABLED)
		return 0;
	if (!rule_action_can_drop(r))
		return 0;
	if (rule_is_non_ipv4(r))
		return 0;
	if (!rule_matches_proto(pol, r, 6))
		return 0;
	if (dir == LAPIS_ACL_DIR_INGRESS) {
		if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_SRC4_MASK) &&
		    (((peer_net ^ r->ext.src4_val) & peer_mask & r->ext.src4_mask) != 0))
			return 0;
		if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_DST4_MASK) &&
		    ((probe_dst & r->ext.dst4_mask) != (r->ext.dst4_val & r->ext.dst4_mask)))
			return 0;
		if (!rule_overlaps_ip4_net(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, peer_net, peer_mask))
			return 0;
		if (!rule_matches_ip4_set(pol, r->dst_pfx_set_req, r->has_dst_cidr, &r->dst_cidr, probe_dst))
			return 0;
		return rule_matches_probe_port(pol, r->dport_set_req, !!(r->match_flags & LAPIS_ACE_F_DPORT_RNG),
		                               r->dport_min, r->dport_max, probe_port, 0);
	}
	if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_SRC4_MASK) &&
	    ((probe_dst & r->ext.src4_mask) != (r->ext.src4_val & r->ext.src4_mask)))
		return 0;
	if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_DST4_MASK) &&
	    (((peer_net ^ r->ext.dst4_val) & peer_mask & r->ext.dst4_mask) != 0))
		return 0;
	if (!rule_matches_ip4_set(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, probe_dst))
		return 0;
	if (!rule_overlaps_ip4_net(pol, r->dst_pfx_set_req, r->has_dst_cidr, &r->dst_cidr, peer_net, peer_mask))
		return 0;
	return rule_matches_probe_port(pol, r->sport_set_req, !!(r->match_flags & LAPIS_ACE_F_SPORT_RNG),
	                               r->sport_min, r->sport_max, probe_port, 0);
}

static int rule_permits_probe_flow(const struct lapis_acl_policy *pol,
                                   const struct lapis_acl_rule_spec *r,
                                   __u8 dir, __u32 peer_net, __u32 peer_mask,
                                   __u32 probe_dst, __u16 probe_port)
{
	if (r->action != LAPIS_ACL_ACT_PERMIT_INSPECT && r->action != LAPIS_ACL_ACT_PERMIT_BYPASS)
		return 0;
	if ((r->match_flags & LAPIS_ACE_F_DISABLED) ||
	    ((r->match_flags & LAPIS_ACE_F_L3_PROTO) && r->l3_proto != LAPIS_L3_IPV4) ||
	    ((r->match_flags & LAPIS_ACE_F_ETHERTYPE) && r->ethertype != 0x0800) ||
	    r->has_src_cidr6 || r->has_dst_cidr6 ||
	    (r->match_flags & (LAPIS_ACE_F_VLAN | LAPIS_ACE_F_ICMP_TYPE)) ||
	    r->dscp_mask || r->ttl_op || r->tcp_flags_op ||
	    r->frag_mask || (r->op_flags & 0xF0U) || r->ipv6_ext_req ||
	    r->icmp_set_req || r->rl_mode ||
	    r->has_ext || r->pay_len || r->sched_mask || r->ct_req ||
	    r->smac_set_req || r->dmac_set_req || r->src_user_grp_req ||
	    r->dst_user_grp_req || r->src_dev_grp_req || r->dst_dev_grp_req || r->app_grp_req)
		return 0;
	if (dir == LAPIS_ACL_DIR_INGRESS &&
	    ((r->match_flags & LAPIS_ACE_F_SPORT_RNG) || r->sport_set_req))
		return 0;
	if (dir == LAPIS_ACL_DIR_EGRESS &&
	    ((r->match_flags & LAPIS_ACE_F_DPORT_RNG) || r->dport_set_req))
		return 0;
	if (!rule_matches_proto(pol, r, 6))
		return 0;
	if (dir == LAPIS_ACL_DIR_INGRESS) {
		if (!rule_covers_ip4_net(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, peer_net, peer_mask))
			return 0;
		if (!rule_matches_ip4_set(pol, r->dst_pfx_set_req, r->has_dst_cidr, &r->dst_cidr, probe_dst))
			return 0;
		return rule_matches_probe_port(pol, r->dport_set_req, !!(r->match_flags & LAPIS_ACE_F_DPORT_RNG),
		                               r->dport_min, r->dport_max, probe_port, 1);
	}
	if (!rule_matches_ip4_set(pol, r->src_pfx_set_req, r->has_src_cidr, &r->src_cidr, probe_dst))
		return 0;
	if (!rule_covers_ip4_net(pol, r->dst_pfx_set_req, r->has_dst_cidr, &r->dst_cidr, peer_net, peer_mask))
		return 0;
	return rule_matches_probe_port(pol, r->sport_set_req, !!(r->match_flags & LAPIS_ACE_F_SPORT_RNG),
	                               r->sport_min, r->sport_max, probe_port, 1);
}

static int ipv4_is_always_forbidden(__u32 ip_be, const struct lapis_cfg *cfg)
{
	__u32 h = ntohl(ip_be);
	if ((h & 0xFF000000U) == 0x00000000U) return 1; /* 0.0.0.0/8 */
	if ((h & 0xFF000000U) == 0x7F000000U) return 1; /* 127.0.0.0/8 */
	if ((h & 0xF0000000U) == 0xE0000000U) return 1; /* 224.0.0.0/4 multicast + 240/4 reserved */
	if (cfg) {
		if ((cfg->mgmt.src && ip_be == cfg->mgmt.src) ||
		    (cfg->mgmt.dst && ip_be == cfg->mgmt.dst) ||
		    (cfg->gateway_ip && ip_be == cfg->gateway_ip) ||
		    (cfg->protected_ip && ip_be == cfg->protected_ip))
			return 1;
	}
	const struct lapis_acl_confirm_guard *probe = acl_get_confirm_probe_guard();
	if (probe && probe->enabled) {
		if (probe->dst_ip && ip_be == probe->dst_ip)
			return 1;
		if (probe->has_allowlist) {
			for (unsigned i = 0; i < probe->allow_count && i < LAPIS_ACL_CONFIRM_ALLOW_MAX; i++) {
				if (probe->allow_mask[i] &&
				    (ip_be & probe->allow_mask[i]) == (probe->allow_net[i] & probe->allow_mask[i]))
					return 1;
			}
		}
	}
	return 0;
}

static int ipv4_is_rfc6890_private(__u32 ip_be)
{
	__u32 h = ntohl(ip_be);
	if ((h & 0xFF000000U) == 0x0A000000U) return 1; /* 10.0.0.0/8 */
	if ((h & 0xFFC00000U) == 0x64400000U) return 1; /* 100.64.0.0/10 */
	if ((h & 0xFFFF0000U) == 0xA9FE0000U) return 1; /* 169.254.0.0/16 */
	if ((h & 0xFFF00000U) == 0xAC100000U) return 1; /* 172.16.0.0/12 */
	if ((h & 0xFFFFFF00U) == 0xC0000000U) return 1; /* 192.0.0.0/24 */
	if ((h & 0xFFFF0000U) == 0xC0A80000U) return 1; /* 192.168.0.0/16 */
	return 0;
}

static int ipv6_is_always_forbidden(const __u8 ip[16])
{
	static const __u8 zero16[16] = {0};
	static const __u8 loop16[16] = {0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1};
	if (memcmp(ip, zero16, 16) == 0) return 1; /* ::/128 */
	if (memcmp(ip, loop16, 16) == 0) return 1; /* ::1/128 */
	if (ip[0] == 0xFFU) return 1;              /* ff00::/8 multicast */
	if (lapis_is_ipv4_mapped_v6(ip, 128)) return 1;  /* ::ffff:0:0/96 */
	return 0;
}

static int ipv6_is_rfc6890_private(const __u8 ip[16])
{
	if ((ip[0] & 0xFEU) == 0xFCU) return 1;                   /* fc00::/7 ULA */
	if (ip[0] == 0xFEU && (ip[1] & 0xC0U) == 0x80U) return 1; /* fe80::/10 link-local */
	return 0;
}

int acl_fqdn_hostname_valid(const char *h)
{
	size_t n = h ? strlen(h) : 0;
	if (n == 0 || n >= 128) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)h[i];
		if (!isalnum(c) && c != '.' && c != '-' && c != '_')
			return 0;
	}
	return 1;
}

static int fqdn_is_local_alias(const char *h)
{
	if (!strcasecmp(h, "localhost")) return 1;
	size_t n = strlen(h);
	if (n >= 10 && !strcasecmp(h + n - 10, ".localhost")) return 1;
	if (n >= 6 && !strcasecmp(h + n - 6, ".local")) return 1;
	return 0;
}

int acl_validate_fqdn_alias(const char *host_s, int allow_priv,
                            const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	if (!acl_fqdn_hostname_valid(host_s)) return -EINVAL;
	{
		struct in_addr a4;
		struct in6_addr a6;
		if ((inet_pton(AF_INET, host_s, &a4) == 1 && ipv4_is_always_forbidden(a4.s_addr, cfg)) ||
		    (inet_pton(AF_INET6, host_s, &a6) == 1 && ipv6_is_always_forbidden(a6.s6_addr))) {
			if (err && err_sz)
				snprintf(err, err_sz, "RFC 6890 forbidden/mgmt address: '%s' cannot be overridden", host_s);
			return -EACCES;
		}
		if (!allow_priv &&
		    (fqdn_is_local_alias(host_s) ||
		     (inet_pton(AF_INET, host_s, &a4) == 1 && ipv4_is_rfc6890_private(a4.s_addr)) ||
		     (inet_pton(AF_INET6, host_s, &a6) == 1 && ipv6_is_rfc6890_private(a6.s6_addr)))) {
			if (err && err_sz)
				snprintf(err, err_sz, "RFC 6890 bogon/mgmt guardrail: '%s' rejected (pass --allow-private to override)", host_s);
			return -EACCES;
		}
	}
	return 0;
}

int acl_validate_antilockout(const struct lapis_cfg *cfg,
                                 const struct lapis_acl_policy *policy,
                                 char *err, size_t err_sz)
{
	if (!cfg || !policy) return 0;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
		const struct lapis_acl_fqdn_def *fq = &policy->fqdns[i];
		if (!fq->used) continue;
		int rc = acl_validate_fqdn_alias(fq->hostname, fq->flags & LAPIS_FQDN_F_ALLOW_PRIVATE, cfg, err, err_sz);
		if (rc) return rc;
	}


	/* Prepare confirm_probe protected peer list (A20-1). */
	__u32 probe_nets[LAPIS_ACL_CONFIRM_ALLOW_MAX];
	__u32 probe_masks[LAPIS_ACL_CONFIRM_ALLOW_MAX];
	unsigned probe_cnt = 0;
	int probe_active = (g_confirm_guard.enabled && g_confirm_guard.dst_ip);
	if (probe_active) {
		if (g_confirm_guard.has_allowlist && g_confirm_guard.allow_count > 0) {
			unsigned lim = g_confirm_guard.allow_count;
			if (lim > LAPIS_ACL_CONFIRM_ALLOW_MAX) lim = LAPIS_ACL_CONFIRM_ALLOW_MAX;
			for (unsigned i = 0; i < lim; i++) {
				probe_nets[probe_cnt] = g_confirm_guard.allow_net[i];
				probe_masks[probe_cnt] = g_confirm_guard.allow_mask[i];
				probe_cnt++;
			}
		} else if (cfg->mgmt.src) {
			probe_nets[0] = cfg->mgmt.src;
			probe_masks[0] = ~0U;
			probe_cnt = 1;
		} else {
			probe_nets[0] = 0;
			probe_masks[0] = 0;
			probe_cnt = 1;
		}
	}

	for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++) {
		const struct lapis_acl_attach_def *att = &policy->attaches[a];
		if (!att->used) continue;

		/* Find companion device-global attachment (match compiler's last-match selection). */
		const struct lapis_acl_attach_def *gl_att = NULL;
		if (att->ifindex != 0) {
			for (unsigned g = 0; g < LAPIS_ACL_MAX_ATTACH; g++) {
				const struct lapis_acl_attach_def *ga = &policy->attaches[g];
				if (ga->used && ga->ifindex == 0 && ga->dir == att->dir &&
				    ga->hook == att->hook && ga->stage == att->stage)
					gl_att = ga;
			}
		}
		const struct lapis_acl_attach_def *order[2];
		if (att->global_first) {
			order[0] = gl_att;
			order[1] = att;
		} else {
			order[0] = att;
			order[1] = gl_att;
		}

		__u64 earliest_permit_mgmt = UINT64_MAX;
		__u64 earliest_drop_mgmt = UINT64_MAX;
		__u64 earliest_permit_arp = UINT64_MAX;
		__u64 earliest_drop_arp = UINT64_MAX;
		__u64 earliest_permit_probe[LAPIS_ACL_CONFIRM_ALLOW_MAX];
		__u64 earliest_drop_probe[LAPIS_ACL_CONFIRM_ALLOW_MAX];
		for (unsigned pi = 0; pi < probe_cnt; pi++) {
			earliest_permit_probe[pi] = UINT64_MAX;
			earliest_drop_probe[pi] = UINT64_MAX;
		}
		__u8 att_def_override = 0;
		__u8 last_acl_def = 0;
		__u32 order_seq = 0;

		for (int pass = 0; pass < 2; pass++) {
			const struct lapis_acl_attach_def *cur = order[pass];
			if (!cur) continue;
			if (!att_def_override && cur->def_act) att_def_override = cur->def_act;
			for (unsigned ci = 0; ci < cur->acl_count && ci < LAPIS_ACL_MAX_CHAIN_ACLS; ci++) {
				const struct lapis_acl_def *def = acl_int_find_acl_def(policy, cur->acl_ids[ci]);
				if (!def) continue;
				if (def->def_act) last_acl_def = def->def_act;
				for (unsigned ri = 0; ri < def->rule_count; ri++) {
					const struct lapis_acl_rule_spec *r = &def->rules[ri];
					__u64 eff_seq = ((__u64)order_seq << 32) | (__u64)r->seq;
					if (rule_permits_mgmt(cfg, policy, r, att->dir)) {
						if (eff_seq < earliest_permit_mgmt)
							earliest_permit_mgmt = eff_seq;
					}
					int lo = rule_locks_out_flow(cfg, policy, r, att->dir);
					if (lo == 2 || lo == 3) {
						if (err && err_sz)
							snprintf(err, err_sz, "anti-lockout: ACL %u seq %u blocks gateway/protected IP",
							         def->acl_id, r->seq);
						return -EACCES;
					}
					if (lo == 1 && eff_seq < earliest_drop_mgmt)
						earliest_drop_mgmt = eff_seq;
					if (rule_permits_arp(r) && eff_seq < earliest_permit_arp)
						earliest_permit_arp = eff_seq;
					if (rule_matches_explicit_arp(r) && rule_action_can_drop(r) &&
					    eff_seq < earliest_drop_arp)
						earliest_drop_arp = eff_seq;
					if (probe_active) {
						for (unsigned pi = 0; pi < probe_cnt; pi++) {
							if (rule_permits_probe_flow(policy, r, att->dir,
							                            probe_nets[pi], probe_masks[pi],
							                            g_confirm_guard.dst_ip, g_confirm_guard.port) &&
							    eff_seq < earliest_permit_probe[pi])
								earliest_permit_probe[pi] = eff_seq;
							if (rule_blocks_probe_flow(policy, r, att->dir,
							                           probe_nets[pi], probe_masks[pi],
							                           g_confirm_guard.dst_ip, g_confirm_guard.port) &&
							    eff_seq < earliest_drop_probe[pi])
								earliest_drop_probe[pi] = eff_seq;
						}
					}
				}
				order_seq++;
			}
		}

		__u8 eff_def = att_def_override ? att_def_override : last_acl_def;
		/* CTRL-AUD-03: Block explicit PRE_DDOS ARP drops that break gateway/mgmt L2 resolution. */
		if (att->dir == LAPIS_ACL_DIR_INGRESS && att->hook == LAPIS_ACL_HOOK_XDP &&
		    att->stage == LAPIS_ACL_STAGE_PRE_DDOS &&
		    (cfg->gateway_ip || cfg->mgmt.src || probe_active)) {
			if (earliest_drop_arp != UINT64_MAX && earliest_drop_arp <= earliest_permit_arp) {
				if (err && err_sz)
					snprintf(err, err_sz, "anti-lockout: ARP DROP rule shadows gateway/management resolution");
				return -EACCES;
			}
		}
		if (cfg->mgmt.limit.T_ns && cfg->mgmt.src && cfg->mgmt.dst && cfg->mgmt.port) {
			if (earliest_drop_mgmt != UINT64_MAX && earliest_drop_mgmt <= earliest_permit_mgmt) {
				if (err && err_sz)
					snprintf(err, err_sz, "anti-lockout: DROP rule shadows management access");
				return -EACCES;
			}
			if ((eff_def == LAPIS_ACL_ACT_DROP || eff_def == LAPIS_ACL_ACT_REJECT) &&
			    earliest_permit_mgmt == UINT64_MAX) {
				if (err && err_sz)
					snprintf(err, err_sz, "anti-lockout: default-action DROP requires explicit management PERMIT");
				return -EACCES;
			}
		}
		if (probe_active) {
			for (unsigned pi = 0; pi < probe_cnt; pi++) {
				if (earliest_drop_probe[pi] != UINT64_MAX &&
				    earliest_drop_probe[pi] <= earliest_permit_probe[pi]) {
					if (err && err_sz)
						snprintf(err, err_sz, "anti-lockout: DROP rule shadows confirm_probe access");
					return -EACCES;
				}
				if ((eff_def == LAPIS_ACL_ACT_DROP || eff_def == LAPIS_ACL_ACT_REJECT) &&
				    earliest_permit_probe[pi] == UINT64_MAX) {
					if (err && err_sz)
						snprintf(err, err_sz, "anti-lockout: default-action DROP requires explicit confirm_probe PERMIT");
					return -EACCES;
				}
			}
		}
	}
	return 0;
}

static int proto_has_ports(__u8 p)
{
	return p == 6 || p == 17;
}

/* Returns: 1 if all populated proto-sets in mask contain at least one matching proto
 * (or if no referenced set is populated yet), 0 if any populated set has ZERO matches. */
static int proto_set_compatible(const struct lapis_acl_policy *pol, __u64 mask,
                                int want_tcp, int want_ports, int want_icmp)
{
	if (!pol || !mask) return 1;
	int any_populated = 0;
	int any_match = 0;
	for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS; s++) {
		if (!(mask & (1ULL << s))) continue;
		const struct lapis_acl_proto_set_def *ps = &pol->proto_sets[s];
		if (!ps->used || ps->count == 0) continue;
		any_populated = 1;
		for (unsigned i = 0; i < ps->count && i < 32; i++) {
			__u8 pr = ps->protos[i];
			if (want_tcp && pr == 6) any_match = 1;
			if (want_ports && proto_has_ports(pr)) any_match = 1;
			if (want_icmp && (pr == 1 || pr == 58)) any_match = 1;
		}
	}
	return !any_populated || any_match;
}

int acl_validate_rule_cross_field(const struct lapis_acl_policy *pol,
                                  const struct lapis_acl_rule_spec *r,
                                  char *err, size_t err_sz)
{
	if (!r) return -EINVAL;
	/* Validate min <= max on all range fields to prevent semantic inversion (e.g. vlan_neq/isid_neq). */
	if (((r->match_flags & LAPIS_ACE_F_SPORT_RNG) && r->sport_min > r->sport_max) ||
	    ((r->match_flags & LAPIS_ACE_F_DPORT_RNG) && r->dport_min > r->dport_max) ||
	    ((r->match_flags & LAPIS_ACE_F_VLAN) && r->vlan_min > r->vlan_max) ||
	    (r->has_ext && (r->ext.flags & LAPIS_EXT_F_MPLS_LABEL) && r->ext.mpls_label_min > r->ext.mpls_label_max) ||
	    (r->has_ext && (r->ext.flags & LAPIS_EXT_F_MPLS_TTL) && r->ext.mpls_ttl_min > r->ext.mpls_ttl_max) ||
	    (r->has_ext && (r->ext.flags & LAPIS_EXT_F_ISID) && r->ext.isid_min > r->ext.isid_max) ||
	    (r->has_ext && (r->ext.flags & LAPIS_EXT_F_PKT_LEN) && r->ext.pkt_len_min > r->ext.pkt_len_max) ||
	    (r->has_ext && (r->ext.flags & LAPIS_EXT_F_INNER_VLAN) && r->ext.inner_vlan_min > r->ext.inner_vlan_max) ||
	    (r->has_ext && (r->ext.flags & LAPIS_EXT_F_TCP_WIN) && r->ext.tcp_win_min > r->ext.tcp_win_max) ||
	    (r->has_ext && (r->ext.flags & LAPIS_EXT_F_TCP_DOFF) && r->ext.tcp_doff_min > r->ext.tcp_doff_max)) {
		if (err && err_sz) snprintf(err, err_sz, "invalid inverted range (min > max)");
		return -EINVAL;
	}
	int has_v4 = r->has_src_cidr || r->has_dst_cidr ||
		(r->has_ext && (r->ext.flags & (LAPIS_EXT_F_SRC4_MASK | LAPIS_EXT_F_DST4_MASK)));
	int has_v6 = r->has_src_cidr6 || r->has_dst_cidr6 || r->ipv6_ext_req ||
		(r->has_ext && (r->ext.flags & (LAPIS_EXT_F_V6_FLOW | LAPIS_EXT_F_SRC6_MASK | LAPIS_EXT_F_DST6_MASK)));
	if (has_v4 && has_v6) {
		if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: cannot mix IPv4 and IPv6 fields");
		return -EINVAL;
	}

	/* A06-9 / A14-7: Reconcile base and extended l3_proto / ethertype / MPLS invariants. */
	int has_l3 = !!(r->match_flags & LAPIS_ACE_F_L3_PROTO) ||
		(r->has_ext && (r->ext.flags & LAPIS_EXT_F_L3_PROTO));
	__u8 eff_l3 = (r->match_flags & LAPIS_ACE_F_L3_PROTO) ? r->l3_proto : r->ext.l3_proto;
	if ((r->match_flags & LAPIS_ACE_F_L3_PROTO) &&
	    r->has_ext && (r->ext.flags & LAPIS_EXT_F_L3_PROTO) &&
	    r->l3_proto != r->ext.l3_proto) {
		if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: conflicting l3_proto between base and ext");
		return -EINVAL;
	}
	int has_eth = !!(r->match_flags & LAPIS_ACE_F_ETHERTYPE) ||
		(r->has_ext && (r->ext.flags & LAPIS_EXT_F_ETHERTYPE));
	__u16 eff_eth = (r->match_flags & LAPIS_ACE_F_ETHERTYPE) ? r->ethertype : r->ext.ethertype;
	if ((r->match_flags & LAPIS_ACE_F_ETHERTYPE) &&
	    r->has_ext && (r->ext.flags & LAPIS_EXT_F_ETHERTYPE) &&
	    r->ethertype != r->ext.ethertype) {
		if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: conflicting ethertype between base and ext");
		return -EINVAL;
	}
	int has_mpls_ext = r->has_ext && (r->ext.flags & (LAPIS_EXT_F_MPLS_LABEL | LAPIS_EXT_F_MPLS_TC |
	                                                  LAPIS_EXT_F_MPLS_BOS | LAPIS_EXT_F_MPLS_TTL));
	int eth_is_mpls = has_eth && (eff_eth == 0x8847U || eff_eth == 0x8848U);
	if (has_mpls_ext && has_eth && !eth_is_mpls) {
		if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: MPLS match requires MPLS EtherType (0x8847/0x8848)");
		return -EINVAL;
	}

	__u8 fop = LAPIS_ACE_FRAG_OP(r);
	if (has_l3) {
		if (eff_l3 == LAPIS_L3_IPV4) {
			/* A14-7: MPLS (0x8847/0x8848) encapsulates IPv4/IPv6 with outer ethertype retained. */
			if (has_v6 || ((r->match_flags & LAPIS_ACE_F_L4_PROTO) && r->l4_proto == 58) ||
			    (has_eth && eff_eth != 0x0800U && !eth_is_mpls)) {
				if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: IPv4 rule incompatible with IPv6/ICMPv6/EtherType");
				return -EINVAL;
			}
		} else if (eff_l3 == LAPIS_L3_IPV6) {
			if (has_v4 || ((r->match_flags & LAPIS_ACE_F_L4_PROTO) && r->l4_proto == 1) ||
			    (has_eth && eff_eth != 0x86DDU && !eth_is_mpls)) {
				if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: IPv6 rule incompatible with IPv4/ICMPv4/EtherType");
				return -EINVAL;
			}
			if (((fop == LAPIS_FRAG_OP_MASK) && (r->frag_mask & LAPIS_FRAG_DF) && (r->frag_req & LAPIS_FRAG_DF)) ||
			    ((fop == LAPIS_FRAG_OP_MATCH) && (r->frag_req & LAPIS_FRAG_DF))) {
				if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: IPv6 has no DF fragment bit");
				return -EINVAL;
			}
		} else if (eff_l3 == LAPIS_L3_ARP) {
			int has_ip_ext = r->has_ext && (r->ext.flags & (LAPIS_EXT_F_ECN | LAPIS_EXT_F_V6_FLOW |
			                                                LAPIS_EXT_F_ICMP_TYPE | LAPIS_EXT_F_ICMP_CODE |
			                                                LAPIS_EXT_F_ICMP_REST | LAPIS_EXT_F_TCP_WIN |
			                                                LAPIS_EXT_F_TCP_DOFF | LAPIS_EXT_F_SRC4_MASK |
			                                                LAPIS_EXT_F_DST4_MASK | LAPIS_EXT_F_SRC6_MASK |
			                                                LAPIS_EXT_F_DST6_MASK | LAPIS_EXT_F_MPLS_LABEL |
			                                                LAPIS_EXT_F_MPLS_TC | LAPIS_EXT_F_MPLS_BOS |
			                                                LAPIS_EXT_F_MPLS_TTL));
			if (has_v4 || has_v6 || has_ip_ext || (has_eth && eff_eth != 0x0806U) ||
			    (r->match_flags & (LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_SPORT_RNG | LAPIS_ACE_F_DPORT_RNG | LAPIS_ACE_F_ICMP_TYPE)) ||
			    r->sport_set_req || r->dport_set_req || r->proto_set_req || r->icmp_set_req ||
			    r->tcp_flags_op || r->dscp_mask || r->ttl_op || r->ct_req ||
			    r->frag_mask || fop != LAPIS_FRAG_OP_MASK) {
				if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: ARP rule cannot match L3/L4 IP/MPLS fields");
				return -EINVAL;
			}
		}
	}

	if (pol && has_l3) {
		__u64 pmask = r->src_pfx_set_req | r->dst_pfx_set_req;
		for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS && pmask; s++) {
			if (!(pmask & (1ULL << s))) continue;
			int has4 = pol->pfx_sets[s].used && pol->pfx_sets[s].count > 0;
			int has6 = pol->pfx6_sets[s].used && pol->pfx6_sets[s].count > 0;
			if (eff_l3 == LAPIS_L3_IPV4 && has6 && !has4) {
				if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: IPv4 rule references IPv6-only prefix-set %u", s);
				return -EINVAL;
			}
			if (eff_l3 == LAPIS_L3_IPV6 && has4 && !has6) {
				if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: IPv6 rule references IPv4-only prefix-set %u", s);
				return -EINVAL;
			}
		}
	}

	/* A14-3: Include LAPIS_FRAG_LF and operator-aware non-initial fragment detection. */
	int non_first_frag = 0;
	if (fop == LAPIS_FRAG_OP_MASK) {
		if (((r->frag_mask & LAPIS_FRAG_ISF) && (r->frag_req & LAPIS_FRAG_ISF) && !(r->frag_req & LAPIS_FRAG_FF)) ||
		    ((r->frag_mask & LAPIS_FRAG_LF) && (r->frag_req & LAPIS_FRAG_LF)))
			non_first_frag = 1;
	} else if (fop == LAPIS_FRAG_OP_MATCH) {
		if (((r->frag_req & LAPIS_FRAG_ISF) && !(r->frag_req & LAPIS_FRAG_FF)) ||
		    (r->frag_req & LAPIS_FRAG_LF))
			non_first_frag = 1;
	} else if (fop == LAPIS_FRAG_OP_ANY) {
		if (r->frag_req && !(r->frag_req & ~(LAPIS_FRAG_ISF | LAPIS_FRAG_LF)))
			non_first_frag = 1;
	}

	int has_tcp = r->tcp_flags_op != LAPIS_TCP_OP_OFF ||
		(r->has_ext && (r->ext.flags & (LAPIS_EXT_F_TCP_WIN | LAPIS_EXT_F_TCP_DOFF)));
	int has_ports = (r->match_flags & (LAPIS_ACE_F_SPORT_RNG | LAPIS_ACE_F_DPORT_RNG)) ||
		r->sport_set_req || r->dport_set_req;
	int has_icmp = (r->match_flags & LAPIS_ACE_F_ICMP_TYPE) || r->icmp_set_req ||
		(r->has_ext && (r->ext.flags & (LAPIS_EXT_F_ICMP_TYPE | LAPIS_EXT_F_ICMP_CODE | LAPIS_EXT_F_ICMP_REST)));

	if (non_first_frag && (has_tcp || has_ports || has_icmp)) {
		if (err && err_sz)
			snprintf(err, err_sz, "RFC 9899 cross-field: non-initial fragment cannot combine with TCP flags/ports/ICMP");
		return -EINVAL;
	}
	if (has_icmp) {
		if ((r->match_flags & LAPIS_ACE_F_L4_PROTO) && r->l4_proto != 1 && r->l4_proto != 58) {
			if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: ICMP fields require proto=icmp or icmpv6");
			return -EINVAL;
		}
		if (!(r->match_flags & LAPIS_ACE_F_L4_PROTO) && (!r->proto_set_req || !proto_set_compatible(pol, r->proto_set_req, 0, 0, 1))) {
			if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: ICMP fields incompatible with proto-set");
			return -EINVAL;
		}
		if (has_ports || has_tcp) {
			if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: ICMP fields cannot combine with TCP/UDP ports or TCP flags");
			return -EINVAL;
		}
	}
	if (has_tcp) {
		if ((r->match_flags & LAPIS_ACE_F_L4_PROTO) && r->l4_proto != 6) {
			if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: TCP flags/window/doff require proto=tcp");
			return -EINVAL;
		}
		if (!(r->match_flags & LAPIS_ACE_F_L4_PROTO) && (!r->proto_set_req || !proto_set_compatible(pol, r->proto_set_req, 1, 0, 0))) {
			if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: TCP fields incompatible with proto-set");
			return -EINVAL;
		}
	}
	if (has_ports) {
		if ((r->match_flags & LAPIS_ACE_F_L4_PROTO) && !proto_has_ports(r->l4_proto)) {
			if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: port/port-set invalid for protocol without ports");
			return -EINVAL;
		}
		if (!(r->match_flags & LAPIS_ACE_F_L4_PROTO) && (!r->proto_set_req || !proto_set_compatible(pol, r->proto_set_req, 0, 1, 0))) {
			if (err && err_sz) snprintf(err, err_sz, "RFC 9899 cross-field: port/port-set incompatible with proto-set");
			return -EINVAL;
		}
	}
	if (r->rl_mode && r->action != LAPIS_ACL_ACT_PERMIT_INSPECT && r->action != LAPIS_ACL_ACT_PERMIT_BYPASS) {
		if (err && err_sz) snprintf(err, err_sz, "rate-limit is only permitted on accept rules (RFC 9899)");
		return -EINVAL;
	}
	return 0;
}

int acl_validate_policy_rules(const struct lapis_acl_policy *pol,
                              char *err, size_t err_sz)
{
	if (!pol) return 0;
	for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++) {
		const struct lapis_acl_attach_def *att = &pol->attaches[a];
		if (!att->used) continue;
		if ((att->dir == LAPIS_ACL_DIR_INGRESS && att->hook != LAPIS_ACL_HOOK_XDP) ||
		    (att->dir == LAPIS_ACL_DIR_EGRESS &&
		     (att->hook != LAPIS_ACL_HOOK_TC || att->stage != LAPIS_ACL_STAGE_POST_DDOS))) {
			if (err && err_sz)
				snprintf(err, err_sz, "invalid attach layer: ingress requires xdp, egress requires tc post");
			return -EINVAL;
		}
		if (att->stage == LAPIS_ACL_STAGE_PRE_DDOS && att->def_act == LAPIS_ACL_ACT_PERMIT_BYPASS) {
			if (err && err_sz)
				snprintf(err, err_sz, "default-action permit-bypass is not allowed on pre stage");
			return -EINVAL;
		}
	}
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++) {
		const struct lapis_acl_def *def = &pol->acls[i];
		if (!def->used) continue;
		for (unsigned ri = 0; ri < def->rule_count && ri < LAPIS_ACL_MAX_RULES_DEF; ri++) {
			int rc = acl_validate_rule_cross_field(pol, &def->rules[ri], err, err_sz);
			if (rc) return rc;
		}
	}
	for (unsigned s = 0; s < LAPIS_ACL_MAX_SCHEDULES; s++) {
		const struct lapis_acl_sched_def *sc = &pol->schedules[s];
		if (!sc->used) continue;
		if (!sc->days_mask || sc->days_mask > 0x7FU ||
		    sc->start_hour > 23 || sc->start_min > 59 ||
		    sc->end_hour > 24 || sc->end_min > 59 ||
		    (sc->end_hour == 24 && sc->end_min != 0)) {
			if (err && err_sz) snprintf(err, err_sz, "invalid schedule %u parameters", s);
			return -EINVAL;
		}
	}
	return 0;
}

struct an_jb {
	char *p;
	size_t cap;
	size_t len;
	int overflow;
};

static void an_fmt(struct an_jb *b, const char *fmt, ...)
{
	if (b->overflow || b->len >= b->cap) { b->overflow = 1; return; }
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= b->cap - b->len) { b->overflow = 1; return; }
	b->len += (size_t)n;
}

static int rule_subsumes(const struct lapis_acl_rule_spec *a, const struct lapis_acl_rule_spec *b)
{
	if ((a->match_flags & LAPIS_ACE_F_DISABLED) || (b->match_flags & LAPIS_ACE_F_DISABLED))
		return 0;
	if (a->rl_mode || a->pay_len || a->has_ext)
		return 0;
	if (a->ct_req && a->ct_req != b->ct_req)
		return 0;
	if (a->sched_mask && (!b->sched_mask || (b->sched_mask & ~a->sched_mask) != 0))
		return 0;
	if ((a->match_flags & LAPIS_ACE_F_ETHERTYPE) &&
	    (!(b->match_flags & LAPIS_ACE_F_ETHERTYPE) || a->ethertype != b->ethertype))
		return 0;
	if ((a->match_flags & LAPIS_ACE_F_L3_PROTO) &&
	    (!(b->match_flags & LAPIS_ACE_F_L3_PROTO) || a->l3_proto != b->l3_proto))
		return 0;
	if ((a->match_flags & LAPIS_ACE_F_L4_PROTO) &&
	    (!(b->match_flags & LAPIS_ACE_F_L4_PROTO) || a->l4_proto != b->l4_proto))
		return 0;
	/* Prefix match uses OR semantics between inline CIDR and pfx_set_req in BPF eval.h:
	 * every prefix alternative in b must be covered by a. */
	if (a->has_src_cidr || a->has_src_cidr6 || a->src_pfx_set_req) {
		if (!b->has_src_cidr && !b->has_src_cidr6 && !b->src_pfx_set_req)
			return 0;
		if (b->has_src_cidr &&
		    (!a->has_src_cidr || a->src_cidr.prefixlen > b->src_cidr.prefixlen ||
		     !ip4_in_cidr(b->src_cidr.ip, &a->src_cidr)))
			return 0;
		if (b->has_src_cidr6 &&
		    (!a->has_src_cidr6 || a->src_cidr6.prefixlen > b->src_cidr6.prefixlen ||
		     !acl_int_ip6_prefix_contains(a->src_cidr6.ip, a->src_cidr6.prefixlen, b->src_cidr6.ip)))
			return 0;
		if (b->src_pfx_set_req && (b->src_pfx_set_req & ~a->src_pfx_set_req) != 0)
			return 0;
	}
	if (a->has_dst_cidr || a->has_dst_cidr6 || a->dst_pfx_set_req) {
		if (!b->has_dst_cidr && !b->has_dst_cidr6 && !b->dst_pfx_set_req)
			return 0;
		if (b->has_dst_cidr &&
		    (!a->has_dst_cidr || a->dst_cidr.prefixlen > b->dst_cidr.prefixlen ||
		     !ip4_in_cidr(b->dst_cidr.ip, &a->dst_cidr)))
			return 0;
		if (b->has_dst_cidr6 &&
		    (!a->has_dst_cidr6 || a->dst_cidr6.prefixlen > b->dst_cidr6.prefixlen ||
		     !acl_int_ip6_prefix_contains(a->dst_cidr6.ip, a->dst_cidr6.prefixlen, b->dst_cidr6.ip)))
			return 0;
		if (b->dst_pfx_set_req && (b->dst_pfx_set_req & ~a->dst_pfx_set_req) != 0)
			return 0;
	}
	if ((a->match_flags & LAPIS_ACE_F_SPORT_RNG) &&
	    (!(b->match_flags & LAPIS_ACE_F_SPORT_RNG) || a->sport_min > b->sport_min || a->sport_max < b->sport_max))
		return 0;
	if ((a->match_flags & LAPIS_ACE_F_DPORT_RNG) &&
	    (!(b->match_flags & LAPIS_ACE_F_DPORT_RNG) || a->dport_min > b->dport_min || a->dport_max < b->dport_max))
		return 0;
	if ((a->match_flags & LAPIS_ACE_F_VLAN) &&
	    (!(b->match_flags & LAPIS_ACE_F_VLAN) || a->vlan_neq || b->vlan_neq ||
	     a->vlan_min > b->vlan_min || a->vlan_max < b->vlan_max))
		return 0;
	if ((a->match_flags & LAPIS_ACE_F_ICMP_TYPE) &&
	    (!(b->match_flags & LAPIS_ACE_F_ICMP_TYPE) || a->icmp_type != b->icmp_type))
		return 0;
	if (a->dscp_mask && ((b->dscp_mask & a->dscp_mask) != a->dscp_mask ||
	                     (b->dscp_val & a->dscp_mask) != (a->dscp_val & a->dscp_mask)))
		return 0;
	if (a->ttl_op && (a->ttl_op != b->ttl_op || a->ttl_val != b->ttl_val))
		return 0;
	if (a->tcp_flags_op && (a->tcp_flags_op != b->tcp_flags_op ||
	                        a->tcp_flags_val != b->tcp_flags_val ||
	                        a->tcp_flags_mask != b->tcp_flags_mask))
		return 0;
	{
		__u8 a_fop = LAPIS_ACE_FRAG_OP(a), b_fop = LAPIS_ACE_FRAG_OP(b);
		int a_has_frag = (a_fop != LAPIS_FRAG_OP_MASK || a->frag_mask != 0);
		if (a_has_frag) {
			int b_has_frag = (b_fop != LAPIS_FRAG_OP_MASK || b->frag_mask != 0);
			if (!b_has_frag || a_fop != b_fop || a->frag_req != b->frag_req ||
			    (a_fop == LAPIS_FRAG_OP_MASK && a->frag_mask != b->frag_mask))
				return 0;
		}
	}
	if (a->ipv6_ext_req && (b->ipv6_ext_req & a->ipv6_ext_req) != a->ipv6_ext_req)
		return 0;
	if (a->sport_set_req && (!b->sport_set_req || (b->sport_set_req & ~a->sport_set_req) != 0))
		return 0;
	if (a->dport_set_req && (!b->dport_set_req || (b->dport_set_req & ~a->dport_set_req) != 0))
		return 0;
	if (a->proto_set_req && (!b->proto_set_req || (b->proto_set_req & ~a->proto_set_req) != 0))
		return 0;
	if (a->icmp_set_req || a->smac_set_req || a->dmac_set_req ||
	    a->src_user_grp_req || a->dst_user_grp_req ||
	    a->src_dev_grp_req || a->dst_dev_grp_req || a->app_grp_req)
		return 0;
	return 1;
}

struct an_flat {
	__u32 acl_id;
	__u64 flat_seq;
	const struct lapis_acl_rule_spec *spec;
};

static int cmp_an_flat(const void *pa, const void *pb)
{
	const struct an_flat *a = pa, *b = pb;
	if (a->flat_seq != b->flat_seq) return a->flat_seq < b->flat_seq ? -1 : 1;
	return 0;
}

int acl_analyze_to_json(const struct lapis_cfg *cfg,
                        const struct lapis_acl_policy *pol,
                        int has_dns_svc,
                        char *out, size_t out_sz)
{
	if (!pol || !out || out_sz < 128) return -EINVAL;
	struct lapis_acl_compiled *comp = calloc(1, sizeof(*comp));
	if (!comp) return -ENOMEM;
	char comp_err[256] = "";
	int comp_rc = acl_compile(cfg, pol, comp, comp_err, sizeof(comp_err));

	struct an_jb b = { .p = out, .cap = out_sz };
	an_fmt(&b, "{\"compile_ok\":%s", comp_rc == 0 ? "true" : "false");
	if (comp_rc != 0) {
		an_fmt(&b, ",\"compile_error\":\"");
		for (const char *p = comp_err; *p; p++)
			if (*p != '"' && *p != '\\' && (unsigned char)*p >= 0x20) an_fmt(&b, "%c", *p);
		an_fmt(&b, "\"");
	}
	an_fmt(&b, ",\"metrics\":{\"binds\":%u,\"rules\":%u,\"tuples\":%u,\"tss\":%u,"
	           "\"complex\":%u,\"ext\":%u,\"lpm_v4\":%u,\"lpm_v6\":%u},\"findings\":[",
	       comp->bind_count, comp->rule_count, comp->tuple_count, comp->tss_count,
	       comp->complex_count, comp->ext_count, comp->lpm_v4_count, comp->lpm_v6_count);

	int nfind = 0;

	/* 1. Detect intra-ACL & inter-ACL shadowing per attachment target. */
	struct an_flat *flat = calloc(LAPIS_ACL_MAX_RULES, sizeof(*flat));
	if (flat) {
		for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH && nfind < 64; a++) {
			const struct lapis_acl_attach_def *if_att = &pol->attaches[a];
			if (!if_att->used) continue;
			const struct lapis_acl_attach_def *gl_att = NULL;
			if (if_att->ifindex != 0) {
				for (unsigned g = 0; g < LAPIS_ACL_MAX_ATTACH; g++) {
					const struct lapis_acl_attach_def *ga = &pol->attaches[g];
					if (ga->used && ga->ifindex == 0 && ga->dir == if_att->dir &&
					    ga->hook == if_att->hook && ga->stage == if_att->stage)
						gl_att = ga;
				}
			}
			const struct lapis_acl_attach_def *order[2];
			if (if_att->global_first) { order[0] = gl_att; order[1] = if_att; }
			else                      { order[0] = if_att; order[1] = gl_att; }
			__u32 nflat = 0, order_seq = 0;
			for (int pass = 0; pass < 2; pass++) {
				const struct lapis_acl_attach_def *cur = order[pass];
				if (!cur) continue;
				for (unsigned ci = 0; ci < cur->acl_count && ci < LAPIS_ACL_MAX_CHAIN_ACLS; ci++) {
					const struct lapis_acl_def *def = acl_int_find_acl_def(pol, cur->acl_ids[ci]);
					if (!def) {
						an_fmt(&b, "%s{\"kind\":\"missing_acl\",\"severity\":\"error\","
						           "\"acl_id\":%u,\"ifindex\":%u}",
						       nfind++ ? "," : "", cur->acl_ids[ci], if_att->ifindex);
						continue;
					}
					for (unsigned ri = 0; ri < def->rule_count && nflat < LAPIS_ACL_MAX_RULES; ri++) {
						flat[nflat++] = (struct an_flat){
							.acl_id = def->acl_id,
							.flat_seq = ((__u64)order_seq << 32) | (__u64)def->rules[ri].seq,
							.spec = &def->rules[ri],
						};
					}
					order_seq++;
				}
			}
			qsort(flat, nflat, sizeof(*flat), cmp_an_flat);
			for (__u32 i = 0; i < nflat && nfind < 64; i++) {
				for (__u32 j = i + 1; j < nflat && nfind < 64; j++) {
					if (rule_subsumes(flat[i].spec, flat[j].spec)) {
						int inter = flat[i].acl_id != flat[j].acl_id;
						an_fmt(&b, "%s{\"kind\":\"%s\",\"severity\":\"warning\","
						           "\"ifindex\":%u,\"dir\":\"%s\",\"stage\":\"%s\","
						           "\"shadowing_acl\":%u,\"shadowing_seq\":%u,"
						           "\"shadowed_acl\":%u,\"shadowed_seq\":%u}",
						       nfind++ ? "," : "",
						       inter ? "inter_acl_shadowing" : "intra_acl_shadowing",
						       if_att->ifindex,
						       if_att->dir == LAPIS_ACL_DIR_EGRESS ? "egress" : "ingress",
						       if_att->stage == LAPIS_ACL_STAGE_PRE_DDOS ? "pre" : "post",
						       flat[i].acl_id, flat[i].spec->seq,
						       flat[j].acl_id, flat[j].spec->seq);
					}
				}
			}
		}
		free(flat);
	}

	/* 2. Detect REF_EMPTY_SET references & DNS frag-miss conflict. */
	int any_frag_drop = 0, any_port53 = has_dns_svc;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++) {
		const struct lapis_acl_def *def = &pol->acls[i];
		if (!def->used) continue;
		if (def->frag_miss_act == 0 || def->frag_miss_act == LAPIS_ACL_ACT_DROP)
			any_frag_drop = 1;
		for (unsigned ri = 0; ri < def->rule_count && ri < LAPIS_ACL_MAX_RULES_DEF; ri++) {
			const struct lapis_acl_rule_spec *r = &def->rules[ri];
			if (((r->match_flags & LAPIS_ACE_F_DPORT_RNG) && r->dport_min <= 53 && r->dport_max >= 53) ||
			    ((r->match_flags & LAPIS_ACE_F_SPORT_RNG) && r->sport_min <= 53 && r->sport_max >= 53))
				any_port53 = 1;
			for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS && nfind < 64; s++) {
				__u64 bit = 1ULL << s;
				if ((r->src_pfx_set_req & bit) &&
				    (!pol->pfx_sets[s].used || pol->pfx_sets[s].count == 0) &&
				    (!pol->pfx6_sets[s].used || pol->pfx6_sets[s].count == 0)) {
					an_fmt(&b, "%s{\"kind\":\"ref_empty_set\",\"severity\":\"warning\",\"set_type\":\"pfx\",\"set_idx\":%u,\"acl_id\":%u,\"seq\":%u}",
					       nfind++ ? "," : "", s, def->acl_id, r->seq);
				}
				if ((r->dst_pfx_set_req & bit) &&
				    (!pol->pfx_sets[s].used || pol->pfx_sets[s].count == 0) &&
				    (!pol->pfx6_sets[s].used || pol->pfx6_sets[s].count == 0)) {
					an_fmt(&b, "%s{\"kind\":\"ref_empty_set\",\"severity\":\"warning\",\"set_type\":\"pfx\",\"set_idx\":%u,\"acl_id\":%u,\"seq\":%u}",
					       nfind++ ? "," : "", s, def->acl_id, r->seq);
				}
				if (((r->sport_set_req | r->dport_set_req) & bit) &&
				    (!pol->port_sets[s].used || pol->port_sets[s].count == 0)) {
					an_fmt(&b, "%s{\"kind\":\"ref_empty_set\",\"severity\":\"warning\",\"set_type\":\"port\",\"set_idx\":%u,\"acl_id\":%u,\"seq\":%u}",
					       nfind++ ? "," : "", s, def->acl_id, r->seq);
				}
				if ((r->proto_set_req & bit) &&
				    (!pol->proto_sets[s].used || pol->proto_sets[s].count == 0)) {
					an_fmt(&b, "%s{\"kind\":\"ref_empty_set\",\"severity\":\"warning\",\"set_type\":\"proto\",\"set_idx\":%u,\"acl_id\":%u,\"seq\":%u}",
					       nfind++ ? "," : "", s, def->acl_id, r->seq);
				}
			}
		}
	}
	if (any_frag_drop && any_port53 && nfind < 64) {
		an_fmt(&b, "%s{\"kind\":\"frag_dns_conflict\",\"severity\":\"warning\","
		           "\"detail\":\"frag-miss-action=drop active alongside DNS port 53\"}",
		       nfind++ ? "," : "");
	}

	an_fmt(&b, "]}\n");
	acl_compiled_free(comp);
	free(comp);
	return b.overflow ? -ENOSPC : (int)b.len;
}

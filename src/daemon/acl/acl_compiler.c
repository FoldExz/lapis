/* LAPIS Programmable eBPF ACL — Sub-Gate 1A Policy Compiler Implementation. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>


#include "acl_compiler_internal.h"

static __u64 acl_comp_mono_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0ULL;
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}


/* Helper to insert/OR a CIDR into the LPM prefix table. */
static int add_lpm_v4_entry(struct lapis_acl_compiled *out, __u32 ip_be, __u8 plen, __u64 bit)
{
	__u32 masked = ip_be & acl_int_mask_from_plen(plen);
	for (__u32 i = 0; i < out->lpm_v4_count; i++) {
		if (out->lpm_v4[i].key.prefixlen == plen && out->lpm_v4[i].key.ip4 == masked) {
			out->lpm_v4[i].mask |= bit;
			return 0;
		}
	}
	if (out->lpm_v4_count >= LAPIS_ACL_MAX_LPM_V4)
		return -ENOSPC;
	if (out->lpm_v4_count == out->lpm_v4_cap) {
		__u32 ncap = out->lpm_v4_cap ? out->lpm_v4_cap * 2U : 256U;
		if (ncap > LAPIS_ACL_MAX_LPM_V4) ncap = LAPIS_ACL_MAX_LPM_V4;
		struct lapis_acl_lpm_v4_ent *p = realloc(out->lpm_v4, ncap * sizeof(*p));
		if (!p) return -ENOMEM;
		out->lpm_v4 = p;
		out->lpm_v4_cap = ncap;
	}
	out->lpm_v4[out->lpm_v4_count++] = (struct lapis_acl_lpm_v4_ent){
		.key = { .prefixlen = plen, .ip4 = masked },
		.mask = bit,
	};
	return 0;
}

static int cmp_lpm_v4(const void *a, const void *b)
{
	const struct lapis_acl_lpm_v4_ent *ea = a, *eb = b;
	if (ea->key.prefixlen != eb->key.prefixlen)
		return ea->key.prefixlen < eb->key.prefixlen ? -1 : 1;
	if (ea->key.ip4 != eb->key.ip4)
		return ea->key.ip4 < eb->key.ip4 ? -1 : 1;
	return 0;
}

/* Prefix-inclusion bitmap propagation (ADR-02 / RFC 9899):
 * Every more-specific prefix inherits the set bitmask of all encompassing parent prefixes
 * so a single LPM_TRIE lookup returns the exact union of matching prefix-sets. */
static void propagate_lpm_v4_inheritance(struct lapis_acl_compiled *out)
{
	if (out->lpm_v4_count < 2)
		return;
	qsort(out->lpm_v4, out->lpm_v4_count, sizeof(*out->lpm_v4), cmp_lpm_v4);
	for (__u32 i = 0; i < out->lpm_v4_count; i++) {
		__u32 plen_p = out->lpm_v4[i].key.prefixlen;
		__u32 ip_p = out->lpm_v4[i].key.ip4;
		__u32 m_p = acl_int_mask_from_plen((__u8)plen_p);
		__u64 mask_p = out->lpm_v4[i].mask;
		for (__u32 j = i + 1; j < out->lpm_v4_count; j++) {
			if (out->lpm_v4[j].key.prefixlen <= plen_p)
				continue;
			if ((out->lpm_v4[j].key.ip4 & m_p) == ip_p)
				out->lpm_v4[j].mask |= mask_p;
		}
	}
}

static int add_lpm_v6_entry(struct lapis_acl_compiled *out, const __u8 ip6[16], __u8 plen, __u64 bit)
{
	__u8 masked[16];
	acl_int_mask_v6_bytes(ip6, plen, masked);
	for (__u32 i = 0; i < out->lpm_v6_count; i++) {
		if (out->lpm_v6[i].key.prefixlen == plen && !memcmp(out->lpm_v6[i].key.ip6, masked, 16)) {
			out->lpm_v6[i].mask |= bit;
			return 0;
		}
	}
	if (out->lpm_v6_count >= LAPIS_ACL_MAX_LPM_V6)
		return -ENOSPC;
	if (out->lpm_v6_count == out->lpm_v6_cap) {
		__u32 ncap = out->lpm_v6_cap ? out->lpm_v6_cap * 2U : 256U;
		if (ncap > LAPIS_ACL_MAX_LPM_V6) ncap = LAPIS_ACL_MAX_LPM_V6;
		struct lapis_acl_lpm_v6_ent *p = realloc(out->lpm_v6, ncap * sizeof(*p));
		if (!p) return -ENOMEM;
		out->lpm_v6 = p;
		out->lpm_v6_cap = ncap;
	}
	struct lapis_acl_lpm_v6_ent ent;
	memset(&ent, 0, sizeof(ent));
	ent.key.prefixlen = plen;
	memcpy(ent.key.ip6, masked, 16);
	ent.mask = bit;
	out->lpm_v6[out->lpm_v6_count++] = ent;
	return 0;
}

static int cmp_lpm_v6(const void *a, const void *b)
{
	const struct lapis_acl_lpm_v6_ent *ea = a, *eb = b;
	if (ea->key.prefixlen != eb->key.prefixlen)
		return ea->key.prefixlen < eb->key.prefixlen ? -1 : 1;
	return memcmp(ea->key.ip6, eb->key.ip6, 16);
}

static void propagate_lpm_v6_inheritance(struct lapis_acl_compiled *out)
{
	if (out->lpm_v6_count < 2)
		return;
	qsort(out->lpm_v6, out->lpm_v6_count, sizeof(*out->lpm_v6), cmp_lpm_v6);
	for (__u32 i = 0; i < out->lpm_v6_count; i++) {
		__u8 plen_p = (__u8)out->lpm_v6[i].key.prefixlen;
		__u64 mask_p = out->lpm_v6[i].mask;
		for (__u32 j = i + 1; j < out->lpm_v6_count; j++) {
			if (out->lpm_v6[j].key.prefixlen <= plen_p)
				continue;
			if (acl_int_ip6_prefix_contains(out->lpm_v6[i].key.ip6, plen_p, out->lpm_v6[j].key.ip6))
				out->lpm_v6[j].mask |= mask_p;
		}
	}
}

static int add_tss_entry(struct lapis_acl_compiled *out, const struct lapis_acl_tss_key *k,
                         const struct lapis_ace *ace)
{
	for (__u32 i = 0; i < out->tss_count; i++) {
		if (!memcmp(&out->tss[i].key, k, sizeof(*k)))
			return -EEXIST; /* collision -> caller spills to acl_complex_rules */
	}
	if (out->tss_count >= LAPIS_ACL_MAX_RULES)
		return -ENOSPC;
	if (out->tss_count == out->tss_cap) {
		__u32 ncap = out->tss_cap ? out->tss_cap * 2U : 256U;
		if (ncap > LAPIS_ACL_MAX_RULES) ncap = LAPIS_ACL_MAX_RULES;
		struct lapis_acl_tss_ent *p = realloc(out->tss, ncap * sizeof(*p));
		if (!p) return -ENOMEM;
		out->tss = p;
		out->tss_cap = ncap;
	}
	out->tss[out->tss_count++] = (struct lapis_acl_tss_ent){ .key = *k, .ace = *ace };
	return 0;
}

static int is_single_bit(__u64 v) { return v != 0 && (v & (v - 1ULL)) == 0; }

struct flat_rule_item {
	struct lapis_acl_rule_spec spec;
	__u32 orig_acl_id;
	__u32 orig_seq;
	__u32 expand_group; /* A14-6: non-zero shared group for vlan-neq/isid-neq siblings */
	__u64 flat_seq; /* ADR-01: 64-bit ((__u64)order_seq << 32) | orig_seq */
};

static int cmp_flat_rule(const void *a, const void *b)
{
	const struct flat_rule_item *ra = a, *rb = b;
	if (ra->flat_seq != rb->flat_seq)
		return ra->flat_seq < rb->flat_seq ? -1 : 1;
	if (ra->orig_acl_id != rb->orig_acl_id)
		return ra->orig_acl_id < rb->orig_acl_id ? -1 : 1;
	if (ra->orig_seq != rb->orig_seq)
		return ra->orig_seq < rb->orig_seq ? -1 : 1;
	return (int)ra->spec.action - (int)rb->spec.action;
}

/* Allocate a single-bit prefix set ID for inline CIDRs (reuses identical inline CIDR only). */
struct inline_alloc {
	int next_pfx_bit;
	int next_pfx6_bit;
	int next_port_bit;
	int next_proto_bit;
	struct lapis_acl_cidr4 pfx_cidrs[LAPIS_ACL_MAX_SETS];
	__u8 pfx_used[LAPIS_ACL_MAX_SETS];
	__u8 pfx_is_inline_cidr[LAPIS_ACL_MAX_SETS];  /* A06-1: never collide 0.0.0.0/0 with defined/FQDN slots */
	struct lapis_acl_cidr6 pfx6_cidrs[LAPIS_ACL_MAX_SETS];
	__u8 pfx6_used[LAPIS_ACL_MAX_SETS];
	__u8 pfx6_is_inline_cidr[LAPIS_ACL_MAX_SETS]; /* A06-1: never collide ::/0 with defined/FQDN slots */
};

static int alloc_inline_pfx6_bit(struct inline_alloc *ia, struct lapis_acl_compiled *out,
                                 const struct lapis_acl_cidr6 *c, __u64 *bit_out)
{
	__u8 masked[16];
	acl_int_mask_v6_bytes(c->ip, c->prefixlen, masked);
	for (int b = 0; b < (int)LAPIS_ACL_MAX_SETS; b++) {
		if (ia->pfx6_used[b] && ia->pfx6_is_inline_cidr[b] &&
		    ia->pfx6_cidrs[b].prefixlen == c->prefixlen &&
		    !memcmp(ia->pfx6_cidrs[b].ip, masked, 16)) {
			*bit_out = 1ULL << b;
			return 0;
		}
	}
	while (ia->next_pfx6_bit < (int)LAPIS_ACL_MAX_SETS && ia->pfx6_used[ia->next_pfx6_bit])
		ia->next_pfx6_bit++;
	if (ia->next_pfx6_bit >= (int)LAPIS_ACL_MAX_SETS)
		return -ENOSPC;
	int b = ia->next_pfx6_bit++;
	ia->pfx6_used[b] = 1;
	ia->pfx6_is_inline_cidr[b] = 1;
	memcpy(ia->pfx6_cidrs[b].ip, masked, 16);
	ia->pfx6_cidrs[b].prefixlen = c->prefixlen;
	*bit_out = 1ULL << b;
	return add_lpm_v6_entry(out, masked, c->prefixlen, *bit_out);
}

static int alloc_inline_pfx_bit(struct inline_alloc *ia, struct lapis_acl_compiled *out,
                                const struct lapis_acl_cidr4 *c, __u64 *bit_out)
{
	__u32 masked = c->ip & acl_int_mask_from_plen(c->prefixlen);
	for (int b = 0; b < (int)LAPIS_ACL_MAX_SETS; b++) {
		if (ia->pfx_used[b] && ia->pfx_is_inline_cidr[b] &&
		    ia->pfx_cidrs[b].prefixlen == c->prefixlen &&
		    ia->pfx_cidrs[b].ip == masked) {
			*bit_out = 1ULL << b;
			return 0;
		}
	}
	while (ia->next_pfx_bit < (int)LAPIS_ACL_MAX_SETS && ia->pfx_used[ia->next_pfx_bit])
		ia->next_pfx_bit++;
	if (ia->next_pfx_bit >= (int)LAPIS_ACL_MAX_SETS)
		return -ENOSPC;
	int b = ia->next_pfx_bit++;
	ia->pfx_used[b] = 1;
	ia->pfx_is_inline_cidr[b] = 1;
	ia->pfx_cidrs[b] = (struct lapis_acl_cidr4){ .ip = masked, .prefixlen = c->prefixlen };
	*bit_out = 1ULL << b;
	return add_lpm_v4_entry(out, masked, c->prefixlen, *bit_out);
}

static int compile_chain(struct lapis_acl_compiled *out, struct inline_alloc *ia,
                         const struct lapis_cfg *cfg,
                         __u8 non_strict_isid,
                         __u32 eff_acl_id, __u8 dir, __u8 hook, __u8 stage, __u32 ifindex,
                         __u8 def_act, __u8 frag_miss_act,
                         struct flat_rule_item *items, __u32 nitems,
                         char *err, size_t err_sz)
{
	if (out->bind_count >= LAPIS_ACL_MAX_BINDS) {
		if (err && err_sz) snprintf(err, err_sz, "too many ACL bindings (> %u)", LAPIS_ACL_MAX_BINDS);
		return -ENOSPC;
	}
	qsort(items, nitems, sizeof(*items), cmp_flat_rule);

	__u16 tuple_off = (__u16)out->tuple_count;
	__u16 ntuples = 0;
	__u16 complex_off = (__u16)out->complex_count;
	__u16 ncomplex = 0;

	__u32 *item_rule_idx = nitems ? calloc(nitems, sizeof(__u32)) : NULL;
	if (nitems && !item_rule_idx)
		return -ENOMEM;

	for (__u32 i = 0; i < nitems; i++) {
		const struct lapis_acl_rule_spec *r = &items[i].spec;
		int reused_rule_idx = 0;
		__u32 rule_idx = 0;
		/* A14-6: Share one rule_idx (meter bucket & stats counter) across rate-limited or 4x Cartesian expansions. */
		if (items[i].expand_group != 0) {
			for (__u32 prev = 0; prev < i; prev++) {
				if (items[prev].expand_group == items[i].expand_group) {
					rule_idx = item_rule_idx[prev];
					reused_rule_idx = 1;
					break;
				}
			}
		}
		if (!reused_rule_idx) {
			if (out->rule_count >= LAPIS_ACL_MAX_RULES) {
				if (err && err_sz) snprintf(err, err_sz, "ACL rules exceed MAX_RULES (%u)", LAPIS_ACL_MAX_RULES);
				free(item_rule_idx);
				return -ENOSPC;
			}
			rule_idx = out->rule_count++;
			out->origins[rule_idx] = (struct lapis_acl_rule_origin){
				.orig_acl_id = items[i].orig_acl_id,
				.orig_seq = items[i].orig_seq,
				.dir = dir,
				.stage = stage,
				.action = r->action,
				.ifindex = ifindex,
			};
		}
		item_rule_idx[i] = rule_idx;

		struct lapis_ace ace;
		memset(&ace, 0, sizeof(ace));
		ace.acl_id = eff_acl_id;
		ace.rule_idx = rule_idx;
		ace.seq = i + 1U; /* monotonic strictly increasing per flattened chain */
		ace.ext_idx = LAPIS_ACL_EXT_NONE;
		ace.remark_dscp = r->has_remark_dscp ? (r->remark_dscp & 0x3FU) : LAPIS_ACL_DSCP_NONE;
		ace.redirect_id = r->redirect_id;
		ace.action = r->action;
		if (r->action < LAPIS_ACL_ACT_PERMIT_INSPECT || r->action > LAPIS_ACL_ACT_REDIRECT) {
			if (err && err_sz) snprintf(err, err_sz, "invalid ACL rule action (%u)", (unsigned)r->action);
			{ free(item_rule_idx); return -EINVAL; }
		}

		if (r->action == LAPIS_ACL_ACT_REDIRECT) {
			__u32 tgt = r->redirect_id & ~LAPIS_ACL_REDIRECT_INGRESS_F;
			if (!tgt) {
				if (err && err_sz) snprintf(err, err_sz, "REDIRECT rule requires redirect-if=IFINDEX");
				{ free(item_rule_idx); return -EINVAL; }
			}
			if (dir == LAPIS_ACL_DIR_EGRESS && !(r->redirect_id & LAPIS_ACL_REDIRECT_INGRESS_F) &&
			    ((ifindex != 0 && tgt == ifindex) ||
			     (ifindex == 0 && cfg && (tgt == cfg->outside_if || (cfg->inside_if && tgt == cfg->inside_if))))) {
				if (err && err_sz)
					snprintf(err, err_sz, "E_ACL_REDIRECT_LOOP: TC egress redirect to same interface without ingress flag");
				{ free(item_rule_idx); return -EINVAL; }
			}
			if (dir == LAPIS_ACL_DIR_INGRESS) {
				int seen = 0;
				for (__u32 ri = 0; ri < out->redirect_count; ri++)
					if (out->redirect_targets[ri] == tgt) { seen = 1; break; }
				if (!seen) {
					if (out->redirect_count >= LAPIS_ACL_MAX_REDIRECT) {
						if (err && err_sz) snprintf(err, err_sz, "REDIRECT devmap capacity exceeded (%u)", LAPIS_ACL_MAX_REDIRECT);
						{ free(item_rule_idx); return -ENOSPC; }
					}
					out->redirect_targets[out->redirect_count++] = tgt;
				}
			}
		}
		ace.ddos_stage = stage;
		ace.match_flags = r->match_flags;
		ace.ethertype = r->ethertype;
		ace.l3_proto = r->l3_proto;
		ace.l4_proto = r->l4_proto;
		ace.icmp_type = r->icmp_type;
		ace.vlan_min = r->vlan_min;
		ace.vlan_max = r->vlan_max;
		ace.sport_min = r->sport_min;
		ace.sport_max = r->sport_max;
		ace.dport_min = r->dport_min;
		ace.dport_max = r->dport_max;
		ace.dscp_val = r->dscp_val;
		ace.dscp_mask = r->dscp_mask;
		ace.ttl_op = r->ttl_op;
		ace.ttl_val = r->ttl_val;
		ace.tcp_flags_op = r->tcp_flags_op;
		ace.tcp_flags_val = r->tcp_flags_val;
		ace.tcp_flags_mask = r->tcp_flags_mask;
		ace.frag_req = r->frag_req;
		ace.frag_mask = r->frag_mask;
		ace.op_flags = r->op_flags;
		ace.log_mode = r->log_mode;
		ace.log_id = r->log_id;
		ace.ipv6_ext_req = r->ipv6_ext_req;
		ace.src_pfx_req = r->src_pfx_set_req;
		ace.dst_pfx_req = r->dst_pfx_set_req;
		ace.sport_set_req = r->sport_set_req;
		ace.dport_set_req = r->dport_set_req;
		ace.proto_set_req = r->proto_set_req;
		ace.icmp_set_req = r->icmp_set_req;
		ace.sched_mask = r->sched_mask;
		ace.smac_set_req = r->smac_set_req;
		ace.dmac_set_req = r->dmac_set_req;
		ace.src_user_grp_req = r->src_user_grp_req;
		ace.dst_user_grp_req = r->dst_user_grp_req;
		ace.src_dev_grp_req = r->src_dev_grp_req;
		ace.dst_dev_grp_req = r->dst_dev_grp_req;
		ace.app_grp_req = r->app_grp_req;
		ace.ct_req = r->ct_req;

		if (r->pay_len) {
			if (r->pay_len > LAPIS_ACL_PAY_LEN_MAX ||
			    r->pay_off > LAPIS_ACL_PAY_OFF_MAX ||
			    r->pay_anchor > 2 ||
			    LAPIS_ACE_PAY_OP(r) > LAPIS_PAY_OP_ANY) {
				if (err && err_sz)
					snprintf(err, err_sz, "invalid payload-match parameters (len=%u off=%u anchor=%u)",
					         (unsigned)r->pay_len, (unsigned)r->pay_off, (unsigned)r->pay_anchor);
				{ free(item_rule_idx); return -EINVAL; }
			}
			ace.pay_anchor = r->pay_anchor;
			ace.pay_off = r->pay_off;
			ace.pay_len = r->pay_len;
			memcpy(ace.pay_pat, r->pay_pat, sizeof(ace.pay_pat));
			memcpy(ace.pay_mask, r->pay_mask, sizeof(ace.pay_mask));
		}

		if (r->rl_mode) {
			if (r->action != LAPIS_ACL_ACT_PERMIT_INSPECT &&
			    r->action != LAPIS_ACL_ACT_PERMIT_BYPASS) {
				if (err && err_sz)
					snprintf(err, err_sz, "rate-limit is only permitted on accept rules (RFC 9899)");
				{ free(item_rule_idx); return -EINVAL; }
			}
			if (r->rl_mode > 2 || r->rl_rate == 0) {
				if (err && err_sz)
					snprintf(err, err_sz, "invalid rate-limit mode/rate");
				{ free(item_rule_idx); return -EINVAL; }
			}
			__u64 T_ns = 0, tau_ns = 0;
			__u64 burst = r->rl_burst ? r->rl_burst : r->rl_rate;
			if (r->rl_mode == 1) {
				/* bytes/sec -> Q12 fixed-point ns/byte */
				__uint128_t num = ((__uint128_t)L_NS) << LAPIS_ACL_RL_BPS_SHIFT;
				__uint128_t q = num / r->rl_rate;
				T_ns = q ? (q > UINT64_MAX ? UINT64_MAX : (__u64)q) : 1ULL;
				__uint128_t bns = ((__uint128_t)burst * (__uint128_t)L_NS) / r->rl_rate;
				tau_ns = bns > (3600ULL * L_NS) ? (3600ULL * L_NS) : (__u64)bns;
			} else {
				/* packets/sec -> ns/pkt */
				T_ns = L_NS / r->rl_rate;
				if (!T_ns) T_ns = 1ULL;
				__uint128_t bns = (__uint128_t)burst * (__uint128_t)T_ns;
				tau_ns = bns > (3600ULL * L_NS) ? (3600ULL * L_NS) : (__u64)bns;
			}
			ace.rl_mode = r->rl_mode;
			ace.rate_limit.T_ns = T_ns;
			ace.rate_limit.tau_ns = tau_ns;
			if (out->meter_init && !reused_rule_idx) {
				out->meter_init[rule_idx].rl_tat_ns = 0;
				out->meter_init[rule_idx].rl_T_ns = T_ns;
				out->meter_init[rule_idx].rl_tau_ns = tau_ns;
			}
		}

		if (r->has_ext && r->ext.flags) {
			if ((r->ext.flags & LAPIS_EXT_F_ISID) && !non_strict_isid && r->ext.isid_max > 65535U) {
				if (err && err_sz)
					snprintf(err, err_sz, "E_ACL_ISID_RANGE: RFC 9899 isid-filter requires 0..65535 (set strict_rfc9899_isid=false for 24-bit)");
				{ free(item_rule_idx); return -EINVAL; }
			}
			if (out->ext_count >= LAPIS_ACL_MAX_EXT || !out->ext_rules) {
				if (err && err_sz)
					snprintf(err, err_sz, "extended match capacity exceeded (%u)", LAPIS_ACL_MAX_EXT);
				{ free(item_rule_idx); return -ENOSPC; }
			}
			ace.ext_idx = out->ext_count;
			out->ext_rules[out->ext_count++] = r->ext;
		}

		if (r->has_src_cidr) {
			__u64 bit = 0;
			int rc = alloc_inline_pfx_bit(ia, out, &r->src_cidr, &bit);
			if (rc) {
				if (err && err_sz) snprintf(err, err_sz, "IPv4 prefix-set capacity exceeded (64 bits)");
				{ free(item_rule_idx); return rc; }
			}
			ace.src_pfx_req |= bit;
		}
		if (r->has_dst_cidr) {
			__u64 bit = 0;
			int rc = alloc_inline_pfx_bit(ia, out, &r->dst_cidr, &bit);
			if (rc) {
				if (err && err_sz) snprintf(err, err_sz, "IPv4 prefix-set capacity exceeded (64 bits)");
				{ free(item_rule_idx); return rc; }
			}
			ace.dst_pfx_req |= bit;
		}
		if (r->has_src_cidr6) {
			__u64 bit = 0;
			int rc = alloc_inline_pfx6_bit(ia, out, &r->src_cidr6, &bit);
			if (rc) {
				if (err && err_sz) snprintf(err, err_sz, "IPv6 prefix-set capacity exceeded (64 bits)");
				{ free(item_rule_idx); return rc; }
			}
			ace.src_pfx_req |= bit;
		}
		if (r->has_dst_cidr6) {
			__u64 bit = 0;
			int rc = alloc_inline_pfx6_bit(ia, out, &r->dst_cidr6, &bit);
			if (rc) {
				if (err && err_sz) snprintf(err, err_sz, "IPv6 prefix-set capacity exceeded (64 bits)");
				{ free(item_rule_idx); return rc; }
			}
			ace.dst_pfx_req |= bit;
		}

		/* Attempt canonical TSS placement if rule uses single-bit sets (no multi-bit OR mask),
		 * no non-canonical range collisions, and does not target trailing last fragments
		 * (BPF acl_frag_lf_cb only scans acl_complex_rules). */
		__u8 fop = LAPIS_ACE_FRAG_OP(&ace);
		int targets_lf = ((fop == LAPIS_FRAG_OP_MASK && (ace.frag_mask & LAPIS_FRAG_LF) &&
		                   (ace.frag_req & LAPIS_FRAG_LF)) ||
		                  ((fop == LAPIS_FRAG_OP_MATCH || fop == LAPIS_FRAG_OP_ANY) &&
		                   (ace.frag_req & LAPIS_FRAG_LF)));
		int can_tss = (!ace.src_pfx_req || is_single_bit(ace.src_pfx_req)) &&
		              (!ace.dst_pfx_req || is_single_bit(ace.dst_pfx_req)) &&
		              (!ace.sport_set_req || is_single_bit(ace.sport_set_req)) &&
		              (!ace.dport_set_req || is_single_bit(ace.dport_set_req)) &&
		              (!ace.src_user_grp_req || is_single_bit(ace.src_user_grp_req)) &&
		              (!ace.dst_dev_grp_req || is_single_bit(ace.dst_dev_grp_req)) &&
		              (!ace.app_grp_req || is_single_bit(ace.app_grp_req)) &&
		              !ace.ipv6_ext_req && !targets_lf &&
		              !(ace.match_flags & (LAPIS_ACE_F_SPORT_RNG | LAPIS_ACE_F_DPORT_RNG)) &&
		              (!(ace.match_flags & LAPIS_ACE_F_VLAN) || ace.vlan_min == ace.vlan_max);

		int placed_tss = 0;
		if (can_tss) {
			struct lapis_acl_tuple_def td;
			memset(&td, 0, sizeof(td));
			td.acl_id = eff_acl_id;
			if (ace.match_flags & LAPIS_ACE_F_L3_PROTO)  td.field_mask |= LAPIS_TUPLE_F_L3_PROTO;
			if (ace.match_flags & LAPIS_ACE_F_L4_PROTO)  td.field_mask |= LAPIS_TUPLE_F_L4_PROTO;
			if (ace.match_flags & LAPIS_ACE_F_ETHERTYPE) td.field_mask |= LAPIS_TUPLE_F_ETHERTYPE;
			if (ace.match_flags & LAPIS_ACE_F_VLAN)      td.field_mask |= LAPIS_TUPLE_F_VLAN;
			if (ace.src_pfx_req)      { td.field_mask |= LAPIS_TUPLE_F_SRC_PFX;   td.src_pfx_bit = ace.src_pfx_req; }
			if (ace.dst_pfx_req)      { td.field_mask |= LAPIS_TUPLE_F_DST_PFX;   td.dst_pfx_bit = ace.dst_pfx_req; }
			if (ace.sport_set_req)    { td.field_mask |= LAPIS_TUPLE_F_SPORT_SET; td.sport_set_bit = ace.sport_set_req; }
			if (ace.dport_set_req)    { td.field_mask |= LAPIS_TUPLE_F_DPORT_SET; td.dport_set_bit = ace.dport_set_req; }
			if (ace.src_user_grp_req) { td.field_mask |= LAPIS_TUPLE_F_SRC_UGRP;  td.src_user_grp_bit = ace.src_user_grp_req; }
			if (ace.dst_dev_grp_req)  { td.field_mask |= LAPIS_TUPLE_F_DST_DGRP;  td.dst_dev_grp_bit = ace.dst_dev_grp_req; }
			if (ace.app_grp_req)      { td.field_mask |= LAPIS_TUPLE_F_APP_GRP;   td.app_grp_bit = ace.app_grp_req; }

			/* Reuse existing tuple definition in this ACL slice if identical. */
			__u32 found_tid = LAPIS_ACL_SEQ_NONE;
			for (__u16 t = 0; t < ntuples; t++) {
				const struct lapis_acl_tuple_def *et = &out->tuples[tuple_off + t];
				if (et->field_mask == td.field_mask &&
				    et->src_pfx_bit == td.src_pfx_bit &&
				    et->dst_pfx_bit == td.dst_pfx_bit &&
				    et->sport_set_bit == td.sport_set_bit &&
				    et->dport_set_bit == td.dport_set_bit &&
				    et->src_user_grp_bit == td.src_user_grp_bit &&
				    et->dst_dev_grp_bit == td.dst_dev_grp_bit &&
				    et->app_grp_bit == td.app_grp_bit) {
					found_tid = et->tuple_id;
					break;
				}
			}
			int new_tuple = 0;
			if (found_tid == LAPIS_ACL_SEQ_NONE &&
			    ntuples < LAPIS_ACL_MAX_TUPLES_PER_ACL &&
			    out->tuple_count < LAPIS_ACL_MAX_TUPLES) {
				found_tid = ntuples;
				td.tuple_id = found_tid;
				new_tuple = 1;
			}
			if (found_tid != LAPIS_ACL_SEQ_NONE) {
				struct lapis_acl_tss_key tk;
				memset(&tk, 0, sizeof(tk));
				tk.acl_id = eff_acl_id;
				tk.tuple_id = found_tid;
				if (td.field_mask & LAPIS_TUPLE_F_L3_PROTO)  tk.l3_proto = ace.l3_proto;
				if (td.field_mask & LAPIS_TUPLE_F_L4_PROTO)  tk.l4_proto = ace.l4_proto;
				if (td.field_mask & LAPIS_TUPLE_F_ETHERTYPE) tk.ethertype = ace.ethertype;
				if (td.field_mask & LAPIS_TUPLE_F_VLAN)      tk.outer_vlan = ace.vlan_min;
				if (td.field_mask & LAPIS_TUPLE_F_SRC_PFX)   tk.src_pfx_val = ace.src_pfx_req;
				if (td.field_mask & LAPIS_TUPLE_F_DST_PFX)   tk.dst_pfx_val = ace.dst_pfx_req;
				if (td.field_mask & LAPIS_TUPLE_F_SPORT_SET) tk.sport_set_val = ace.sport_set_req;
				if (td.field_mask & LAPIS_TUPLE_F_DPORT_SET) tk.dport_set_val = ace.dport_set_req;
				if (td.field_mask & LAPIS_TUPLE_F_SRC_UGRP)  tk.src_user_grp_val = ace.src_user_grp_req;
				if (td.field_mask & LAPIS_TUPLE_F_DST_DGRP)  tk.dst_dev_grp_val = ace.dst_dev_grp_req;
				if (td.field_mask & LAPIS_TUPLE_F_APP_GRP)   tk.app_grp_val = ace.app_grp_req;

				int rc = add_tss_entry(out, &tk, &ace);
				if (rc == 0) {
					if (new_tuple) {
						out->tuples[out->tuple_count++] = td;
						ntuples++;
					}
					placed_tss = 1;
				} else if (rc != -EEXIST) {
					{ free(item_rule_idx); return rc; }
				}
			}
		}

		if (!placed_tss) {
			if (ncomplex >= LAPIS_ACL_MAX_COMPLEX_PER_ACL ||
			    out->complex_count >= LAPIS_ACL_MAX_COMPLEX) {
				if (err && err_sz)
					snprintf(err, err_sz, "complex rule capacity exceeded (%u per ACL / %u total)",
					         LAPIS_ACL_MAX_COMPLEX_PER_ACL, LAPIS_ACL_MAX_COMPLEX);
				{ free(item_rule_idx); return -ENOSPC; }
			}
			out->complex_rules[out->complex_count++] = ace;
			ncomplex++;
		}
	}

	struct lapis_acl_bind_ent be;
	memset(&be, 0, sizeof(be));
	be.key.dir = dir;
	be.key.hook = hook;
	be.key.stage = stage;
	be.key.ifindex = ifindex;
	be.val.acl_id = eff_acl_id;
	be.val.tuple_off = tuple_off;
	be.val.ntuples = ntuples;
	be.val.complex_off = complex_off;
	be.val.ncomplex = ncomplex;
	if (stage == LAPIS_ACL_STAGE_PRE_DDOS && def_act == LAPIS_ACL_ACT_PERMIT_BYPASS) {
		if (err && err_sz)
			snprintf(err, err_sz, "default-action permit-bypass is not allowed on pre stage");
		{ free(item_rule_idx); return -EINVAL; }
	}
	be.val.def_act = def_act ? def_act : LAPIS_ACL_ACT_PERMIT_INSPECT;
	be.val.frag_miss_act = frag_miss_act ? frag_miss_act : LAPIS_ACL_ACT_DROP;
	be.val.flags = LAPIS_ACL_BIND_F_ACTIVE;
	out->binds[out->bind_count++] = be;
	free(item_rule_idx);
	return 0;
}

int acl_compiled_merge_ep4(struct lapis_acl_compiled *out,
                               const struct lapis_acl_lpm_v4_key *key,
                               const struct lapis_acl_ep_val *val)
{
	if (!out || !key || !val) return -EINVAL;
	struct lapis_acl_lpm_v4_key norm = *key;
	if (norm.prefixlen > 32) norm.prefixlen = 32;
	norm.ip4 &= acl_int_mask_from_plen((__u8)norm.prefixlen);
	for (__u32 i = 0; i < out->ep_v4_count; i++) {
		if (out->ep_v4[i].key.prefixlen == norm.prefixlen &&
		    out->ep_v4[i].key.ip4 == norm.ip4) {
			__u64 added_u = val->user_grp_mask & ~out->ep_v4[i].val.user_grp_mask;
			__u64 added_d = val->dev_grp_mask & ~out->ep_v4[i].val.dev_grp_mask;
			out->ep_v4[i].val.user_grp_mask |= val->user_grp_mask;
			out->ep_v4[i].val.dev_grp_mask |= val->dev_grp_mask;
			if (val->exp_ns && (added_u || added_d)) {
				if (!out->ep_v4[i].val.exp_ns || val->exp_ns < out->ep_v4[i].val.exp_ns)
					out->ep_v4[i].val.exp_ns = val->exp_ns;
			} else if (!val->exp_ns && (val->user_grp_mask || val->dev_grp_mask) &&
			           !(out->ep_v4[i].val.user_grp_mask & ~val->user_grp_mask) &&
			           !(out->ep_v4[i].val.dev_grp_mask & ~val->dev_grp_mask)) {
				out->ep_v4[i].val.exp_ns = 0;
			} else if (val->exp_ns && out->ep_v4[i].val.exp_ns &&
			           val->exp_ns > out->ep_v4[i].val.exp_ns &&
			           (val->user_grp_mask || val->dev_grp_mask) &&
			           !(out->ep_v4[i].val.user_grp_mask & ~val->user_grp_mask) &&
			           !(out->ep_v4[i].val.dev_grp_mask & ~val->dev_grp_mask)) {
				out->ep_v4[i].val.exp_ns = val->exp_ns;
			}
			return 0;
		}
	}
	if (out->ep_v4_count >= LAPIS_ACL_MAX_EP_V4) return -ENOSPC;
	if (out->ep_v4_count == out->ep_v4_cap) {
		__u32 ncap = out->ep_v4_cap ? out->ep_v4_cap * 2U : 32U;
		if (ncap > LAPIS_ACL_MAX_EP_V4) ncap = LAPIS_ACL_MAX_EP_V4;
		struct lapis_acl_ep4_ent *p = realloc(out->ep_v4, ncap * sizeof(*p));
		if (!p) return -ENOMEM;
		out->ep_v4 = p;
		out->ep_v4_cap = ncap;
	}
	out->ep_v4[out->ep_v4_count++] = (struct lapis_acl_ep4_ent){ .key = norm, .val = *val };
	return 0;
}

static int add_ep_v6_entry(struct lapis_acl_compiled *out,
                           const struct lapis_acl_cidr6 *cidr,
                           const struct lapis_acl_ep_val *val)
{
	struct lapis_acl_lpm_v6_key norm;
	memset(&norm, 0, sizeof(norm));
	norm.prefixlen = cidr->prefixlen > 128 ? 128 : cidr->prefixlen;
	acl_int_mask_v6_bytes(cidr->ip, (__u8)norm.prefixlen, norm.ip6);
	for (__u32 i = 0; i < out->ep_v6_count; i++) {
		if (out->ep_v6[i].key.prefixlen == norm.prefixlen &&
		    memcmp(out->ep_v6[i].key.ip6, norm.ip6, 16) == 0) {
			__u64 added_u = val->user_grp_mask & ~out->ep_v6[i].val.user_grp_mask;
			__u64 added_d = val->dev_grp_mask & ~out->ep_v6[i].val.dev_grp_mask;
			out->ep_v6[i].val.user_grp_mask |= val->user_grp_mask;
			out->ep_v6[i].val.dev_grp_mask |= val->dev_grp_mask;
			if (val->exp_ns && (added_u || added_d)) {
				if (!out->ep_v6[i].val.exp_ns || val->exp_ns < out->ep_v6[i].val.exp_ns)
					out->ep_v6[i].val.exp_ns = val->exp_ns;
			} else if (!val->exp_ns && (val->user_grp_mask || val->dev_grp_mask) &&
			           !(out->ep_v6[i].val.user_grp_mask & ~val->user_grp_mask) &&
			           !(out->ep_v6[i].val.dev_grp_mask & ~val->dev_grp_mask)) {
				out->ep_v6[i].val.exp_ns = 0;
			} else if (val->exp_ns && out->ep_v6[i].val.exp_ns &&
			           val->exp_ns > out->ep_v6[i].val.exp_ns &&
			           (val->user_grp_mask || val->dev_grp_mask) &&
			           !(out->ep_v6[i].val.user_grp_mask & ~val->user_grp_mask) &&
			           !(out->ep_v6[i].val.dev_grp_mask & ~val->dev_grp_mask)) {
				out->ep_v6[i].val.exp_ns = val->exp_ns;
			}
			return 0;
		}
	}
	if (out->ep_v6_count >= LAPIS_ACL_MAX_EP_V6) return -ENOSPC;
	if (out->ep_v6_count == out->ep_v6_cap) {
		__u32 ncap = out->ep_v6_cap ? out->ep_v6_cap * 2U : 32U;
		if (ncap > LAPIS_ACL_MAX_EP_V6) ncap = LAPIS_ACL_MAX_EP_V6;
		struct lapis_acl_ep6_ent *p = realloc(out->ep_v6, ncap * sizeof(*p));
		if (!p) return -ENOMEM;
		out->ep_v6 = p;
		out->ep_v6_cap = ncap;
	}
	out->ep_v6[out->ep_v6_count++] = (struct lapis_acl_ep6_ent){ .key = norm, .val = *val };
	return 0;
}

static int add_aux_entry(struct lapis_acl_compiled *out,
                         const struct lapis_acl_aux_key *key,
                         const struct lapis_acl_aux_val *val)
{
	struct lapis_acl_aux_key norm = *key;
	norm.slot = 0;
	for (__u32 i = 0; i < out->aux_count; i++) {
		if (memcmp(&out->aux[i].key, &norm, sizeof(norm)) == 0) {
			out->aux[i].val.mask0 |= val->mask0;
			out->aux[i].val.mask1 |= val->mask1;
			if (!out->aux[i].val.exp_ns || !val->exp_ns)
				out->aux[i].val.exp_ns = 0;
			else if (val->exp_ns > out->aux[i].val.exp_ns)
				out->aux[i].val.exp_ns = val->exp_ns;
			return 0;
		}
	}
	if (out->aux_count >= LAPIS_ACL_MAX_AUX) return -ENOSPC;
	if (out->aux_count == out->aux_cap) {
		__u32 ncap = out->aux_cap ? out->aux_cap * 2U : 32U;
		if (ncap > LAPIS_ACL_MAX_AUX) ncap = LAPIS_ACL_MAX_AUX;
		struct lapis_acl_aux_ent *p = realloc(out->aux, ncap * sizeof(*p));
		if (!p) return -ENOMEM;
		out->aux = p;
		out->aux_cap = ncap;
	}
	out->aux[out->aux_count++] = (struct lapis_acl_aux_ent){ .key = norm, .val = *val };
	return 0;
}

/* A14-2: Propagate both permanent and active TTL parent endpoint-group bitmasks &
 * effective expiry into more-specific children, while skipping already-expired entries. */
static void ep_apply_parent_val(struct lapis_acl_ep_val *child,
                                const struct lapis_acl_ep_val *parent)
{
	__u64 added_u = parent->user_grp_mask & ~child->user_grp_mask;
	__u64 added_d = parent->dev_grp_mask & ~child->dev_grp_mask;
	child->user_grp_mask |= parent->user_grp_mask;
	child->dev_grp_mask  |= parent->dev_grp_mask;
	if (parent->exp_ns != 0 && (added_u || added_d)) {
		if (child->exp_ns == 0 || parent->exp_ns < child->exp_ns)
			child->exp_ns = parent->exp_ns;
	}
}

void acl_compiled_propagate_ep_v4(struct lapis_acl_compiled *out)
{
	if (!out) return;
	__u64 now = acl_comp_mono_ns();
	/* Remove already-expired entries first so they never shadow active parent prefixes. */
	__u32 kept = 0;
	for (__u32 i = 0; i < out->ep_v4_count; i++) {
		if (out->ep_v4[i].val.exp_ns != 0 && now != 0 && out->ep_v4[i].val.exp_ns <= now)
			continue;
		if (kept != i) out->ep_v4[kept] = out->ep_v4[i];
		kept++;
	}
	out->ep_v4_count = kept;

	if (out->ep_v4_count < 2) return;
	struct lapis_acl_ep_val *orig = malloc(out->ep_v4_count * sizeof(*orig));
	if (!orig) return;
	for (__u32 i = 0; i < out->ep_v4_count; i++) orig[i] = out->ep_v4[i].val;
	for (int pass = 0; pass < 2; pass++) {
		for (__u32 c = 0; c < out->ep_v4_count; c++) {
			for (__u32 p = 0; p < out->ep_v4_count; p++) {
				if (p == c || out->ep_v4[p].key.prefixlen >= out->ep_v4[c].key.prefixlen)
					continue;
				if ((pass == 0) != (orig[p].exp_ns == 0))
					continue;
				__u32 m = acl_int_mask_from_plen((__u8)out->ep_v4[p].key.prefixlen);
				if ((out->ep_v4[c].key.ip4 & m) == (out->ep_v4[p].key.ip4 & m))
					ep_apply_parent_val(&out->ep_v4[c].val, &orig[p]);
			}
		}
	}
	free(orig);
}

static void propagate_ep_v4_inheritance(struct lapis_acl_compiled *out)
{
	acl_compiled_propagate_ep_v4(out);
}

static void propagate_ep_v6_inheritance(struct lapis_acl_compiled *out)
{
	if (!out) return;
	__u64 now = acl_comp_mono_ns();
	__u32 kept = 0;
	for (__u32 i = 0; i < out->ep_v6_count; i++) {
		if (out->ep_v6[i].val.exp_ns != 0 && now != 0 && out->ep_v6[i].val.exp_ns <= now)
			continue;
		if (kept != i) out->ep_v6[kept] = out->ep_v6[i];
		kept++;
	}
	out->ep_v6_count = kept;

	if (out->ep_v6_count < 2) return;
	struct lapis_acl_ep_val *orig = malloc(out->ep_v6_count * sizeof(*orig));
	if (!orig) return;
	for (__u32 i = 0; i < out->ep_v6_count; i++) orig[i] = out->ep_v6[i].val;
	for (int pass = 0; pass < 2; pass++) {
		for (__u32 c = 0; c < out->ep_v6_count; c++) {
			for (__u32 p = 0; p < out->ep_v6_count; p++) {
				if (p == c || out->ep_v6[p].key.prefixlen >= out->ep_v6[c].key.prefixlen)
					continue;
				if ((pass == 0) != (orig[p].exp_ns == 0))
					continue;
				if (acl_int_ip6_prefix_contains(out->ep_v6[p].key.ip6, (__u8)out->ep_v6[p].key.prefixlen,
				                                out->ep_v6[c].key.ip6))
					ep_apply_parent_val(&out->ep_v6[c].val, &orig[p]);
			}
		}
	}
	free(orig);
}

int acl_compile(const struct lapis_cfg *cfg,
                    const struct lapis_acl_policy *policy,
                    struct lapis_acl_compiled *out,
                    char *err, size_t err_sz)
{
	if (!out) return -EINVAL;
	memset(out, 0, sizeof(*out));
	out->bmp_bank = calloc(LAPIS_ACL_BMP_BANK_STRIDE, sizeof(__u64));
	out->ext_rules = calloc(LAPIS_ACL_MAX_EXT, sizeof(*out->ext_rules));
	out->meter_init = calloc(LAPIS_ACL_MAX_RULES, sizeof(*out->meter_init));
	if (!out->bmp_bank || !out->ext_rules || !out->meter_init) {
		acl_compiled_free(out);
		return -ENOMEM;
	}

	if (policy) {
		int vrc = acl_validate_policy_rules(policy, err, err_sz);
		if (vrc) { acl_compiled_free(out); return vrc; }
	}
	if (cfg && policy) {
		int vrc = acl_validate_antilockout(cfg, policy, err, err_sz);
		if (vrc) { acl_compiled_free(out); return vrc; }
	}

	struct inline_alloc ia;
	memset(&ia, 0, sizeof(ia));

	/* 1. Compile explicit RFC 9899 defined-sets into LPM & bmp_bank. */
	if (policy) {
		for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS; s++) {
			if (policy->pfx_sets[s].used) {
				ia.pfx_used[s] = 1;
				for (unsigned i = 0; i < policy->pfx_sets[s].count && i < 32; i++) {
					int rc = add_lpm_v4_entry(out, policy->pfx_sets[s].cidrs[i].ip,
					                          policy->pfx_sets[s].cidrs[i].prefixlen, 1ULL << s);
					if (rc) { acl_compiled_free(out); return rc; }
				}
			}
			if (policy->pfx6_sets[s].used) {
				ia.pfx6_used[s] = 1;
				for (unsigned i = 0; i < policy->pfx6_sets[s].count && i < 32; i++) {
					int rc = add_lpm_v6_entry(out, policy->pfx6_sets[s].cidrs[i].ip,
					                          policy->pfx6_sets[s].cidrs[i].prefixlen, 1ULL << s);
					if (rc) { acl_compiled_free(out); return rc; }
				}
			}
			if (policy->port_sets[s].used) {
				for (unsigned i = 0; i < policy->port_sets[s].count && i < LAPIS_ACL_MAX_RANGES; i++) {
					__u32 lo = policy->port_sets[s].ranges[i].first;
					__u32 hi = policy->port_sets[s].ranges[i].last;
					for (__u32 p = lo; p <= hi && p <= 65535U; p++)
						out->bmp_bank[LAPIS_ACL_BMP_PORT_OFF + p] |= (1ULL << s);
				}
			}
			if (policy->proto_sets[s].used) {
				for (unsigned i = 0; i < policy->proto_sets[s].count && i < 32; i++) {
					__u32 pr = policy->proto_sets[s].protos[i];
					out->bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + pr] |= (1ULL << s);
				}
			}
			__u64 now_ep = acl_comp_mono_ns();
			if (policy->ep_v4[s].used &&
			    (!policy->ep_v4[s].val.exp_ns || !now_ep || policy->ep_v4[s].val.exp_ns > now_ep)) {
				struct lapis_acl_lpm_v4_key ek = {
					.prefixlen = policy->ep_v4[s].cidr.prefixlen,
					.ip4 = policy->ep_v4[s].cidr.ip,
				};
				int rc = acl_compiled_merge_ep4(out, &ek, &policy->ep_v4[s].val);
				if (rc) { acl_compiled_free(out); return rc; }
			}
			if (policy->ep_v6[s].used &&
			    (!policy->ep_v6[s].val.exp_ns || !now_ep || policy->ep_v6[s].val.exp_ns > now_ep)) {
				int rc = add_ep_v6_entry(out, &policy->ep_v6[s].cidr, &policy->ep_v6[s].val);
				if (rc) { acl_compiled_free(out); return rc; }
			}
			if (policy->aux[s].used &&
			    (!policy->aux[s].val.exp_ns || !now_ep || policy->aux[s].val.exp_ns > now_ep)) {
				int rc = add_aux_entry(out, &policy->aux[s].key, &policy->aux[s].val);
				if (rc) { acl_compiled_free(out); return rc; }
			}
		}
		/* Reserve FQDN target prefix-set indices so inline rule CIDRs never collide. */
		for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
			if (!policy->fqdns[i].used || policy->fqdns[i].pfx_set_idx >= LAPIS_ACL_MAX_SETS)
				continue;
			if (policy->fqdns[i].is_v6) ia.pfx6_used[policy->fqdns[i].pfx_set_idx] = 1;
			else                        ia.pfx_used[policy->fqdns[i].pfx_set_idx] = 1;
		}
	}

	/* Reserve high bitmap bits dynamically for legacy cfg->acl adapter (ADR-01). */
	int next_dyn_port_set = 63;
	int proto_tcp_udp_bit = 63;
	while (proto_tcp_udp_bit >= 0 && policy && policy->proto_sets[proto_tcp_udp_bit].used)
		proto_tcp_udp_bit--;

	/* 2. Collect unique attachment points (dir, hook, stage, ifindex) and flatten multi-ACL + global. */
	struct attach_target {
		__u8 dir, hook, stage;
		__u32 ifindex;
	} targets[LAPIS_ACL_MAX_ATTACH + 2];
	unsigned ntargets = 0;

	if (policy) {
		for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++) {
			const struct lapis_acl_attach_def *att = &policy->attaches[a];
			if (!att->used) continue;
			int dup = 0;
			for (unsigned t = 0; t < ntargets; t++) {
				if (targets[t].dir == att->dir && targets[t].hook == att->hook &&
				    targets[t].stage == att->stage && targets[t].ifindex == att->ifindex) {
					dup = 1;
					break;
				}
			}
			if (!dup && ntargets < LAPIS_ACL_MAX_ATTACH) {
				targets[ntargets++] = (struct attach_target){
					.dir = att->dir, .hook = att->hook, .stage = att->stage, .ifindex = att->ifindex
				};
			}
		}
	}

	/* Ensure legacy cfg->acl[32] gets a PRE_DDOS ingress binding on outside_if (or global 0). */
	__u32 legacy_if = (cfg && cfg->outside_if) ? cfg->outside_if : 0;
	if (cfg && cfg->acl_count > 0) {
		int found = 0;
		for (unsigned t = 0; t < ntargets; t++) {
			if (targets[t].dir == LAPIS_ACL_DIR_INGRESS &&
			    targets[t].hook == LAPIS_ACL_HOOK_XDP &&
			    targets[t].stage == LAPIS_ACL_STAGE_PRE_DDOS &&
			    targets[t].ifindex == legacy_if) {
				found = 1;
				break;
			}
		}
		if (!found) {
			targets[ntargets++] = (struct attach_target){
				.dir = LAPIS_ACL_DIR_INGRESS,
				.hook = LAPIS_ACL_HOOK_XDP,
				.stage = LAPIS_ACL_STAGE_PRE_DDOS,
				.ifindex = legacy_if,
			};
		}
	}

	__u32 eff_acl_id = 1;
	const __u32 flat_cap = LAPIS_ACL_MAX_RULES;
	struct flat_rule_item *flat = calloc(flat_cap, sizeof(*flat));
	if (!flat) {
		acl_compiled_free(out);
		return -ENOMEM;
	}
	__u8 non_strict_isid = policy ? policy->non_strict_rfc9899_isid : 0;
	for (unsigned t = 0; t < ntargets; t++) {
		__u32 nflat = 0;
		__u8 att_def_override = 0;
		__u8 last_acl_def = 0;
		__u8 frag_miss = LAPIS_ACL_ACT_DROP;
		__u32 order_seq = 0;
		__u32 next_expand_group = 1;

		const struct lapis_acl_attach_def *if_att = NULL, *gl_att = NULL;
		if (policy) {
			for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++) {
				const struct lapis_acl_attach_def *att = &policy->attaches[a];
				if (!att->used || att->dir != targets[t].dir ||
				    att->hook != targets[t].hook || att->stage != targets[t].stage)
					continue;
				if (att->ifindex == targets[t].ifindex)
					if_att = att;
				else if (att->ifindex == 0 && targets[t].ifindex != 0)
					gl_att = att;
			}
		}

		/* Flatten order: default interface-first, optional global-first (RFC 8519 §4.1 + RFC 9899 App. A.3). */
		const struct lapis_acl_attach_def *order[2];
		if (if_att && if_att->global_first) {
			order[0] = gl_att;
			order[1] = if_att;
		} else {
			order[0] = if_att;
			order[1] = gl_att;
		}
		for (int pass = 0; pass < 2; pass++) {
			const struct lapis_acl_attach_def *att = order[pass];
			if (!att) continue;
			if (att->def_act) att_def_override = att->def_act;
			for (unsigned ci = 0; ci < att->acl_count && ci < LAPIS_ACL_MAX_CHAIN_ACLS; ci++) {
				const struct lapis_acl_def *def = acl_int_find_acl_def(policy, att->acl_ids[ci]);
				if (!def) continue;
				/* ADR-01: inherit def_act from LAST ACL in chain unless attachment overrides. */
				if (def->def_act) last_acl_def = def->def_act;
				if (def->frag_miss_act) frag_miss = def->frag_miss_act;
				for (unsigned ri = 0; ri < def->rule_count && ri < LAPIS_ACL_MAX_RULES_DEF; ri++) {
					const struct lapis_acl_rule_spec *rs = &def->rules[ri];
					__u64 fseq = ((__u64)order_seq << 32) | (__u64)rs->seq;
					int v_exp = (rs->vlan_neq && (rs->match_flags & LAPIS_ACE_F_VLAN));
					int i_exp = (rs->isid_neq && rs->has_ext && (rs->ext.flags & LAPIS_EXT_F_ISID));
					int share_group = (v_exp || i_exp) && rs->rl_mode != 0;
					__u32 eg = share_group ? next_expand_group++ : 0U;
					/* Compiler-resolved vlan-filter + isid-filter neq Cartesian expansion (Plan §2.3). */
					struct lapis_acl_rule_spec v_stage[2];
					unsigned nv = 0;
					if (rs->vlan_neq && (rs->match_flags & LAPIS_ACE_F_VLAN)) {
						if (rs->vlan_min > 0) {
							v_stage[nv] = *rs;
							v_stage[nv].vlan_neq = 0; v_stage[nv].vlan_min = 0; v_stage[nv].vlan_max = rs->vlan_min - 1U;
							nv++;
						}
						if (rs->vlan_max < 4095U) {
							v_stage[nv] = *rs;
							v_stage[nv].vlan_neq = 0; v_stage[nv].vlan_min = rs->vlan_max + 1U; v_stage[nv].vlan_max = 4095U;
							nv++;
						}
						if (!nv) {
							if (err && err_sz) snprintf(err, err_sz, "vacuous vlan-neq covering entire 0..4095 domain");
							free(flat);
							acl_compiled_free(out);
							return -EINVAL;
						}
					} else {
						v_stage[0] = *rs;
						nv = 1;
					}
					for (unsigned vi = 0; vi < nv; vi++) {
						const struct lapis_acl_rule_spec *vr = &v_stage[vi];
						if (vr->isid_neq && vr->has_ext && (vr->ext.flags & LAPIS_EXT_F_ISID)) {
							__u32 max_isid = non_strict_isid ? 0xFFFFFFU : 65535U;
							if (vr->ext.isid_max > max_isid) {
								if (err && err_sz)
									snprintf(err, err_sz, "E_ACL_ISID_RANGE: RFC 9899 isid-filter requires 0..65535");
								free(flat);
								acl_compiled_free(out);
								return -EINVAL;
							}
							__u32 need = (vr->ext.isid_min > 0 ? 1U : 0U) + (vr->ext.isid_max < max_isid ? 1U : 0U);
							if (!need) {
								if (err && err_sz) snprintf(err, err_sz, "vacuous isid-neq covering entire I-SID domain");
								free(flat);
								acl_compiled_free(out);
								return -EINVAL;
							}
							if (nflat + need > flat_cap) {
								if (err && err_sz) snprintf(err, err_sz, "flattened ACL exceeds rule limit");
								free(flat);
								acl_compiled_free(out);
								return -ENOSPC;
							}
							if (vr->ext.isid_min > 0) {
								struct lapis_acl_rule_spec lo_s = *vr;
								lo_s.isid_neq = 0; lo_s.ext.isid_min = 0; lo_s.ext.isid_max = vr->ext.isid_min - 1U;
								flat[nflat++] = (struct flat_rule_item){
									.spec = lo_s, .orig_acl_id = def->acl_id,
									.orig_seq = rs->seq, .expand_group = eg, .flat_seq = fseq,
								};
							}
							if (vr->ext.isid_max < max_isid) {
								struct lapis_acl_rule_spec hi_s = *vr;
								hi_s.isid_neq = 0; hi_s.ext.isid_min = vr->ext.isid_max + 1U; hi_s.ext.isid_max = max_isid;
								flat[nflat++] = (struct flat_rule_item){
									.spec = hi_s, .orig_acl_id = def->acl_id,
									.orig_seq = rs->seq, .expand_group = eg, .flat_seq = fseq,
								};
							}
						} else {
							if (nflat >= flat_cap) {
								if (err && err_sz) snprintf(err, err_sz, "flattened ACL exceeds rule limit");
								free(flat);
								acl_compiled_free(out);
								return -ENOSPC;
							}
							flat[nflat++] = (struct flat_rule_item){
								.spec = *vr,
								.orig_acl_id = def->acl_id,
								.orig_seq = rs->seq,
								.expand_group = eg,
								.flat_seq = fseq,
							};
						}
					}
				}
				order_seq++;
			}
		}
		__u8 def_act = att_def_override ? att_def_override : last_acl_def;

		/* Append legacy cfg->acl[32] rules via adapter on PRE_DDOS ingress outside_if. */
		if (cfg && cfg->acl_count > 0 &&
		    targets[t].dir == LAPIS_ACL_DIR_INGRESS &&
		    targets[t].hook == LAPIS_ACL_HOOK_XDP &&
		    targets[t].stage == LAPIS_ACL_STAGE_PRE_DDOS &&
		    targets[t].ifindex == legacy_if) {
			for (unsigned i = 0; i < cfg->acl_count && i < LAPIS_ACL_MAX; i++) {
				const struct acl_rule *lr = &cfg->acl[i];
				if (nflat >= flat_cap) {
					if (err && err_sz) snprintf(err, err_sz, "flattened ACL exceeds rule limit (legacy rules)");
					free(flat);
					acl_compiled_free(out);
					return -ENOSPC;
				}
				struct lapis_acl_rule_spec s;
				memset(&s, 0, sizeof(s));
				s.seq = 900000U + i;
				s.action = LAPIS_ACL_ACT_DROP;
				s.ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS;
				s.match_flags = LAPIS_ACE_F_L3_PROTO;
				s.l3_proto = LAPIS_L3_IPV4;
				if (lr->src_mask) {
					s.has_src_cidr = 1;
					s.src_cidr.ip = lr->src;
					s.src_cidr.prefixlen = acl_int_plen_from_mask(lr->src_mask);
				}
				if (lr->dst_mask) {
					s.has_dst_cidr = 1;
					s.dst_cidr.ip = lr->dst;
					s.dst_cidr.prefixlen = acl_int_plen_from_mask(lr->dst_mask);
				}
				if (lr->proto == BLOCK_TCP_UDP) {
					if (proto_tcp_udp_bit < 0) {
						if (err && err_sz) snprintf(err, err_sz, "no free proto-set bit for legacy BLOCK_TCP_UDP");
						free(flat);
						acl_compiled_free(out);
						return -ENOSPC;
					}
					out->bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 6] |= (1ULL << proto_tcp_udp_bit);
					out->bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 17] |= (1ULL << proto_tcp_udp_bit);
					s.proto_set_req = (1ULL << proto_tcp_udp_bit);
				} else if (lr->proto == BLOCK_ICMP_ECHO) {
					s.match_flags |= LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_ICMP_TYPE;
					s.l4_proto = 1;
					s.icmp_type = 8;
				} else if (lr->proto) {
					s.match_flags |= LAPIS_ACE_F_L4_PROTO;
					s.l4_proto = lr->proto;
				}
				if (lr->nports == 1) {
					s.match_flags |= LAPIS_ACE_F_DPORT_RNG;
					s.dport_min = lr->ports[0].first;
					s.dport_max = lr->ports[0].last;
				} else if (lr->nports > 1) {
					/* Find an unused high bit in bmp_bank for multi-interval port-set. */
					while (next_dyn_port_set >= 0 && policy && policy->port_sets[next_dyn_port_set].used)
						next_dyn_port_set--;
					if (next_dyn_port_set < 0) {
						if (err && err_sz) snprintf(err, err_sz, "no free port-set bit for legacy multi-port block rule");
						free(flat);
						acl_compiled_free(out);
						return -ENOSPC;
					}
					__u64 pbit = 1ULL << next_dyn_port_set--;
					for (unsigned pi = 0; pi < lr->nports && pi < LAPIS_ACL_INTERVALS; pi++) {
						for (__u32 p = lr->ports[pi].first; p <= lr->ports[pi].last && p <= 65535U; p++)
							out->bmp_bank[LAPIS_ACL_BMP_PORT_OFF + p] |= pbit;
					}
					s.dport_set_req = pbit;
				}
				flat[nflat++] = (struct flat_rule_item){
					.spec = s,
					.orig_acl_id = 0,
					.orig_seq = s.seq,
					.flat_seq = ((__u64)order_seq << 32) | (__u64)s.seq,
				};
			}
		}

		int rc = compile_chain(out, &ia, cfg, non_strict_isid, eff_acl_id++, targets[t].dir, targets[t].hook,
		                       targets[t].stage, targets[t].ifindex, def_act, frag_miss,
		                       flat, nflat, err, err_sz);
		if (rc) {
			free(flat);
			acl_compiled_free(out);
			return rc;
		}
	}
	free(flat);

	/* 3. Propagate LPM prefix-inclusion bitmasks (parent -> all more-specific children). */
	propagate_lpm_v4_inheritance(out);
	propagate_lpm_v6_inheritance(out);
	propagate_ep_v4_inheritance(out);
	propagate_ep_v6_inheritance(out);
	return 0;
}

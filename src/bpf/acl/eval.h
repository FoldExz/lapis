/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Verifier-Safe Evaluator (Sub-Gate 2.1).
 *
 * Semantics & Guarantees:
 *  - RFC 8519 ordered-by user: deterministic first-match by smallest seq across TSS + Complex.
 *  - Strict acl_id scoping via lapis_acl_bind slices (tuple_off/ntuples <= 16, complex_off/ncomplex <= 32).
 *  - Mandatory TINY|SPLIT fail-closed guard BEFORE acl_frag_cache lookup (closes fragment-cache evasion).
 *  - Stage/slot/dir/gen_id isolated acl_frag_cache (32-bit Frag ID, RFC 4443 §2.4(e) REJECT->DROP on frags,
 *    default PERMIT_INSPECT caching, and GCRA rate-limit execution on frag cache hit).
 *  - Full acl_ext_match (24 extended match predicates) & RFC 9899 payload-match (32 B anchor+skip+op).
 *  - Comprehensive non-initial fragment (ISF && !FF) & missing-L4 (l4_off == 0) guard across all matchers.
 *  - 2-slot isolated acl_stats + BPF_F_MMAPABLE acl_meters (GCRA bps/pps accept-only + per-rule log limiter).
 *  - RingBuf EV_ACL_LOG (96 B) carrying enforced (0=Observe, 1=Enforce) & rl_exceeded.
 */
#ifndef LAPIS_ACL_EVAL_H
#define LAPIS_ACL_EVAL_H

#include "acl/parse.h"

static __always_inline int acl_no_l4(const struct lapis_pkt_meta *m)
{
	return (m->l4_off == 0) ||
	       ((m->frag_bits & LAPIS_FRAG_ISF) && !(m->frag_bits & LAPIS_FRAG_FF));
}

static __always_inline int acl_match_ttl(__u8 pkt_ttl, __u8 op, __u8 val)
{
	switch (op) {
	case LAPIS_TTL_OP_OFF: return 1;
	case LAPIS_TTL_OP_EQ:  return pkt_ttl == val;
	case LAPIS_TTL_OP_NEQ: return pkt_ttl != val;
	case LAPIS_TTL_OP_LT:  return pkt_ttl < val;
	case LAPIS_TTL_OP_GT:  return pkt_ttl > val;
	case LAPIS_TTL_OP_LE:  return pkt_ttl <= val;
	case LAPIS_TTL_OP_GE:  return pkt_ttl >= val;
	default:               return 0;
	}
}

static __always_inline int acl_match_tcp_flags(__u8 pkt_flags, __u8 val, __u8 mask, __u8 op)
{
	switch (op) {
	case LAPIS_TCP_OP_OFF:   return 1;
	case LAPIS_TCP_OP_ANY:   return (pkt_flags & (mask ? (val & mask) : val)) != 0;
	case LAPIS_TCP_OP_NOT:   return (pkt_flags & val) == 0;
	case LAPIS_TCP_OP_MATCH: return (pkt_flags & val) == val;
	case LAPIS_TCP_OP_EXACT: return (pkt_flags & mask) == (val & mask);
	default:                 return 0;
	}
}

static __always_inline int acl_match_frag_bits(__u8 pkt_fbits, __u8 req, __u8 mask, __u8 op)
{
	switch (op) {
	case LAPIS_FRAG_OP_MASK:  return !mask || ((pkt_fbits & mask) == (req & mask));
	case LAPIS_FRAG_OP_MATCH: return (pkt_fbits & req) == req;
	case LAPIS_FRAG_OP_NOT:   return (pkt_fbits & req) == 0;
	case LAPIS_FRAG_OP_ANY:   return (pkt_fbits & req) != 0;
	default:                  return 0;
	}
}

L_GLOBAL int acl_match_ace(const struct pctx *x, const struct lapis_ace *ace,
                           __u64 active_sched)
{
	if (!x || !ace)
		return 0;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	if (ace->match_flags & LAPIS_ACE_F_DISABLED)
		return 0;
	if (ace->sched_mask && (active_sched & ace->sched_mask) == 0)
		return 0;

	int no_l4 = acl_no_l4(m);
	int is_ip = (m->l3_proto == LAPIS_L3_IPV4 || m->l3_proto == LAPIS_L3_IPV6);

	if ((ace->match_flags & LAPIS_ACE_F_ETHERTYPE) && m->ethertype != ace->ethertype)
		return 0;
	if ((ace->match_flags & LAPIS_ACE_F_L3_PROTO) && m->l3_proto != ace->l3_proto)
		return 0;
	if ((ace->match_flags & LAPIS_ACE_F_L4_PROTO) && (!is_ip || m->l4_proto != ace->l4_proto))
		return 0;
	if (ace->match_flags & LAPIS_ACE_F_ICMP_TYPE) {
		int valid_icmp = (m->l3_proto == LAPIS_L3_IPV4 && m->l4_proto == 1) ||
		                 (m->l3_proto == LAPIS_L3_IPV6 && m->l4_proto == 58);
		if (no_l4 || !valid_icmp || m->icmp_type != ace->icmp_type)
			return 0;
	}
	if (ace->match_flags & LAPIS_ACE_F_VLAN) {
		if (!(m->meta_flags & LAPIS_META_F_VLAN_PRESENT) ||
		    m->outer_vlan < ace->vlan_min || m->outer_vlan > ace->vlan_max)
			return 0;
	}

	if (ace->src_pfx_req && (m->src_pfx_mask & ace->src_pfx_req) == 0)
		return 0;
	if (ace->dst_pfx_req && (m->dst_pfx_mask & ace->dst_pfx_req) == 0)
		return 0;
	if (ace->proto_set_req && (m->proto_set_mask & ace->proto_set_req) == 0)
		return 0;
	if (ace->icmp_set_req && (no_l4 || (m->icmp_set_mask & ace->icmp_set_req) == 0))
		return 0;
	if (ace->sport_set_req && (no_l4 || (m->sport_set_mask & ace->sport_set_req) == 0))
		return 0;
	if (ace->dport_set_req && (no_l4 || (m->dport_set_mask & ace->dport_set_req) == 0))
		return 0;
	if (ace->smac_set_req && (m->smac_set_mask & ace->smac_set_req) == 0)
		return 0;
	if (ace->dmac_set_req && (m->dmac_set_mask & ace->dmac_set_req) == 0)
		return 0;
	if (ace->src_user_grp_req && (m->src_user_grp_mask & ace->src_user_grp_req) == 0)
		return 0;
	if (ace->dst_user_grp_req && (m->dst_user_grp_mask & ace->dst_user_grp_req) == 0)
		return 0;
	if (ace->src_dev_grp_req && (m->src_dev_grp_mask & ace->src_dev_grp_req) == 0)
		return 0;
	if (ace->dst_dev_grp_req && (m->dst_dev_grp_mask & ace->dst_dev_grp_req) == 0)
		return 0;
	if (ace->app_grp_req && (m->app_grp_mask & ace->app_grp_req) == 0)
		return 0;
	if (ace->ct_req && (m->ct_state & ace->ct_req) == 0)
		return 0;

	if (ace->match_flags & LAPIS_ACE_F_SPORT_RNG) {
		if (no_l4 || (m->l4_proto != 6 && m->l4_proto != 17) ||
		    m->sport < ace->sport_min || m->sport > ace->sport_max)
			return 0;
	}
	if (ace->match_flags & LAPIS_ACE_F_DPORT_RNG) {
		if (no_l4 || (m->l4_proto != 6 && m->l4_proto != 17) ||
		    m->dport < ace->dport_min || m->dport > ace->dport_max)
			return 0;
	}

	if (ace->dscp_mask && (!is_ip || (((m->dscp_ecn >> 2) & ace->dscp_mask) != (ace->dscp_val & ace->dscp_mask))))
		return 0;
	if (ace->ttl_op && (!is_ip || !acl_match_ttl(m->ttl, ace->ttl_op, ace->ttl_val)))
		return 0;
	__u8 fop = LAPIS_ACE_FRAG_OP(ace);
	if ((fop != LAPIS_FRAG_OP_MASK || ace->frag_mask) &&
	    (!is_ip || !acl_match_frag_bits(m->frag_bits, ace->frag_req, ace->frag_mask, fop)))
		return 0;
	if (ace->ipv6_ext_req && (m->ipv6_ext_mask & ace->ipv6_ext_req) != ace->ipv6_ext_req)
		return 0;
	if (ace->tcp_flags_op) {
		if (no_l4 || m->l4_proto != 6)
			return 0;
		if (!acl_match_tcp_flags(m->tcp_flags, ace->tcp_flags_val, ace->tcp_flags_mask, ace->tcp_flags_op))
			return 0;
	}
	return 1;
}

L_GLOBAL int acl_match_ext(const struct pctx *x, __u32 ext_sidx)
{
	if (!x || ext_sidx >= LAPIS_BUNDLE_SLOTS * LAPIS_ACL_MAX_EXT)
		return 0;
	const struct lapis_ace_ext *ext = bpf_map_lookup_elem(&acl_ext_match, &ext_sidx);
	if (!ext)
		return 0;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	__u32 f = ext->flags;
	int no_l4 = acl_no_l4(m);

	if (f & (LAPIS_EXT_F_MPLS_LABEL | LAPIS_EXT_F_MPLS_TC | LAPIS_EXT_F_MPLS_BOS | LAPIS_EXT_F_MPLS_TTL)) {
		if (!(m->meta_flags & LAPIS_META_F_MPLS_PRESENT))
			return 0;
		__u32 lbl = (m->mpls_label >> 12) & 0xFFFFFU;
		__u8 tc = (__u8)((m->mpls_label >> 9) & 7U);
		__u8 bos = (__u8)((m->mpls_label >> 8) & 1U);
		__u8 ttl = (__u8)(m->mpls_label & 0xFFU);
		if ((f & LAPIS_EXT_F_MPLS_LABEL) && (lbl < ext->mpls_label_min || lbl > ext->mpls_label_max))
			return 0;
		if ((f & LAPIS_EXT_F_MPLS_TC) && tc != ext->mpls_tc)
			return 0;
		if ((f & LAPIS_EXT_F_MPLS_BOS) && bos != ext->mpls_bos)
			return 0;
		if ((f & LAPIS_EXT_F_MPLS_TTL) && (ttl < ext->mpls_ttl_min || ttl > ext->mpls_ttl_max))
			return 0;
	}
	if (f & LAPIS_EXT_F_ISID) {
		if (!(m->meta_flags & LAPIS_META_F_PBB_PRESENT) ||
		    m->isid < ext->isid_min || m->isid > ext->isid_max)
			return 0;
	}
	if (f & LAPIS_EXT_F_V6_FLOW) {
		if (m->l3_proto != LAPIS_L3_IPV6 ||
		    ((m->ipv6_flow_label & ext->ipv6_flow_mask) != (ext->ipv6_flow_val & ext->ipv6_flow_mask)))
			return 0;
	}
	if (f & (LAPIS_EXT_F_ICMP_TYPE | LAPIS_EXT_F_ICMP_CODE | LAPIS_EXT_F_ICMP_REST)) {
		int valid_icmp = (m->l3_proto == LAPIS_L3_IPV4 && m->l4_proto == 1) ||
		                 (m->l3_proto == LAPIS_L3_IPV6 && m->l4_proto == 58);
		if (no_l4 || !valid_icmp)
			return 0;
		if ((f & LAPIS_EXT_F_ICMP_TYPE) && m->icmp_type != ext->icmp_type)
			return 0;
		if ((f & LAPIS_EXT_F_ICMP_CODE) && m->icmp_code != ext->icmp_code)
			return 0;
		if ((f & LAPIS_EXT_F_ICMP_REST) &&
		    ((m->icmp_rest & ext->icmp_rest_mask) != (ext->icmp_rest_val & ext->icmp_rest_mask)))
			return 0;
	}
	if (f & LAPIS_EXT_F_SRC4_MASK) {
		if (m->l3_proto != LAPIS_L3_IPV4 ||
		    ((m->src4 & ext->src4_mask) != (ext->src4_val & ext->src4_mask)))
			return 0;
	}
	if (f & LAPIS_EXT_F_DST4_MASK) {
		if (m->l3_proto != LAPIS_L3_IPV4 ||
		    ((m->dst4 & ext->dst4_mask) != (ext->dst4_val & ext->dst4_mask)))
			return 0;
	}
	if (f & LAPIS_EXT_F_SRC6_MASK) {
		if (m->l3_proto != LAPIS_L3_IPV6)
			return 0;
#pragma unroll
		for (int i = 0; i < 16; i++)
			if ((m->src6[i] & ext->src6_mask[i]) != (ext->src6_val[i] & ext->src6_mask[i]))
				return 0;
	}
	if (f & LAPIS_EXT_F_DST6_MASK) {
		if (m->l3_proto != LAPIS_L3_IPV6)
			return 0;
#pragma unroll
		for (int i = 0; i < 16; i++)
			if ((m->dst6[i] & ext->dst6_mask[i]) != (ext->dst6_val[i] & ext->dst6_mask[i]))
				return 0;
	}
	if (f & LAPIS_EXT_F_INNER_VLAN) {
		if (!(m->meta_flags & LAPIS_META_F_QINQ) ||
		    m->inner_vlan < ext->inner_vlan_min || m->inner_vlan > ext->inner_vlan_max)
			return 0;
	}
	if (f & LAPIS_EXT_F_VLAN_PCP) {
		if (!(m->meta_flags & LAPIS_META_F_VLAN_PRESENT) || m->vlan_pcp != ext->vlan_pcp)
			return 0;
	}
	if (f & LAPIS_EXT_F_VLAN_FTYPE) {
		__u8 ft = ext->vlan_frame_type;
		int has_v = !!(m->meta_flags & LAPIS_META_F_VLAN_PRESENT);
		int has_q = !!(m->meta_flags & LAPIS_META_F_QINQ);
		if (ft < 1 || ft > 3 || (ft == 1 && has_v) || (ft == 2 && (!has_v || has_q)) || (ft == 3 && !has_q))
			return 0;
	}
	if (f & LAPIS_EXT_F_PKT_LEN) {
		if (m->pkt_len < (__u32)ext->pkt_len_min || m->pkt_len > (__u32)ext->pkt_len_max)
			return 0;
	}
	if (f & LAPIS_EXT_F_ECN) {
		if ((m->l3_proto != LAPIS_L3_IPV4 && m->l3_proto != LAPIS_L3_IPV6) ||
		    (m->dscp_ecn & 3U) != (ext->ecn & 3U))
			return 0;
	}
	if (f & (LAPIS_EXT_F_TCP_WIN | LAPIS_EXT_F_TCP_DOFF)) {
		if (no_l4 || m->l4_proto != 6)
			return 0;
		if ((f & LAPIS_EXT_F_TCP_WIN) &&
		    (m->tcp_win < ext->tcp_win_min || m->tcp_win > ext->tcp_win_max))
			return 0;
		if ((f & LAPIS_EXT_F_TCP_DOFF) &&
		    (m->tcp_doff < ext->tcp_doff_min || m->tcp_doff > ext->tcp_doff_max))
			return 0;
	}
	if (f & LAPIS_EXT_F_SMAC) {
#pragma unroll
		for (int i = 0; i < 6; i++)
			if ((m->smac[i] & ext->smac_mask[i]) != (ext->smac[i] & ext->smac_mask[i]))
				return 0;
	}
	if (f & LAPIS_EXT_F_DMAC) {
#pragma unroll
		for (int i = 0; i < 6; i++)
			if ((m->dmac[i] & ext->dmac_mask[i]) != (ext->dmac[i] & ext->dmac_mask[i]))
				return 0;
	}
	if ((f & LAPIS_EXT_F_ETHERTYPE) && m->ethertype != ext->ethertype)
		return 0;
	if ((f & LAPIS_EXT_F_L3_PROTO) && m->l3_proto != ext->l3_proto)
		return 0;
	return 1;
}

static __always_inline int acl_match_payload_dp(const struct bpf_dynptr *dp, struct pctx *x,
                                                const struct lapis_ace *ace)
{
	const struct lapis_pkt_meta *m = &x->acl_meta;
	__u32 plen = ace->pay_len;
	if (plen > LAPIS_ACL_PAY_LEN_MAX || ace->pay_off > LAPIS_ACL_PAY_OFF_MAX)
		return 0;
	barrier_var(plen);
	if (plen < 1U)
		return 0;

	/* Layer availability & non-initial fragment guard: returns FALSE even for operator=not. */
	__u32 base = 0;
	if (ace->pay_anchor == 0) {
		base = 0;
	} else if (ace->pay_anchor == 1) {
		if (!m->l3_off)
			return 0;
		base = m->l3_off;
	} else if (ace->pay_anchor == 2) {
		if (acl_no_l4(m))
			return 0;
		base = m->l4_off;
	} else {
		return 0;
	}

	__u32 bound = m->pkt_len;
	if (ace->pay_anchor != 0 && m->l3_off) {
		if (m->l3_proto == LAPIS_L3_IPV4) {
			const unsigned char *iph = bpf_dynptr_slice(dp, m->l3_off, x->acl_dyn_buf, 4);
			if (iph) {
				__u32 tot = rd16(iph + 2);
				if (tot >= 20U && (__u32)m->l3_off + tot < bound)
					bound = (__u32)m->l3_off + tot;
			}
		} else if (m->l3_proto == LAPIS_L3_IPV6) {
			const unsigned char *ip6h = bpf_dynptr_slice(dp, m->l3_off, x->acl_dyn_buf, 6);
			if (ip6h) {
				__u32 pay = rd16(ip6h + 4);
				if ((pay > 0U || m->l4_proto == 59U) && (__u32)m->l3_off + 40U + pay < bound)
					bound = (__u32)m->l3_off + 40U + pay;
			}
		}
	}

	__u32 start = base + (__u32)ace->pay_off;
	if (start + plen > bound)
		return 0;

	const unsigned char *ptr = 0;
	if (start + LAPIS_ACL_PAY_LEN_MAX <= bound) {
		ptr = bpf_dynptr_slice(dp, start, x->acl_dyn_buf, LAPIS_ACL_PAY_LEN_MAX);
	} else {
		/* Near packet tail: re-prove [1..32] bound at call site against LLVM reload. */
		if (plen > LAPIS_ACL_PAY_LEN_MAX)
			return 0;
		barrier_var(plen);
		if (plen < 1U)
			return 0;
		if (bpf_dynptr_read(x->acl_dyn_buf, plen, dp, start, 0) == 0)
			ptr = x->acl_dyn_buf;
	}
	if (!ptr)
		return 0;

	int all_match = 1;
	int any_match = 0;
	int has_masked = 0;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < LAPIS_ACL_PAY_LEN_MAX; i++) {
		if (i >= plen)
			break;
		__u8 msk = ace->pay_mask[i];
		if (msk) {
			has_masked = 1;
			if ((ptr[i] & msk) == (ace->pay_pat[i] & msk))
				any_match = 1;
			else
				all_match = 0;
		}
	}
	__u8 op = LAPIS_ACE_PAY_OP(ace);
	if (op == LAPIS_PAY_OP_MATCH) return all_match;
	if (op == LAPIS_PAY_OP_NOT)   return !all_match;
	if (op == LAPIS_PAY_OP_ANY)   return has_masked ? any_match : 1;
	return 0;
}

L_GLOBAL int acl_match_payload_xdp(struct xdp_md *ctx, struct pctx *x, const struct lapis_ace *ace)
{
	if (!ctx || !x || !ace)
		return 0;
	struct bpf_dynptr dp;
	if (bpf_dynptr_from_xdp(ctx, 0, &dp))
		return 0;
	return acl_match_payload_dp(&dp, x, ace);
}

L_GLOBAL int acl_match_payload_skb(struct __sk_buff *skb, struct pctx *x, const struct lapis_ace *ace)
{
	if (!skb || !x || !ace)
		return 0;
	struct bpf_dynptr dp;
	if (bpf_dynptr_from_skb(skb, 0, &dp))
		return 0;
	return acl_match_payload_dp(&dp, x, ace);
}

static __always_inline const struct lapis_acl_bind *acl_bind_lookup(__u32 slot, __u8 dir, __u8 hook,
                                                                    __u8 stage, __u32 ifindex)
{
	struct lapis_acl_bind_key bk;
	__builtin_memset(&bk, 0, sizeof(bk));
	bk.slot = (__u8)(slot & 1U);
	bk.dir = dir;
	bk.hook = hook;
	bk.stage = stage;
	bk.ifindex = ifindex;
	const struct lapis_acl_bind *b = bpf_map_lookup_elem(&acl_bind_map, &bk);
	if (b && (b->flags & LAPIS_ACL_BIND_F_ACTIVE))
		return b;
	if (ifindex != 0) {
		bk.ifindex = 0; /* RFC 9899 App. A.3 device-global fallback */
		b = bpf_map_lookup_elem(&acl_bind_map, &bk);
		if (b && (b->flags & LAPIS_ACL_BIND_F_ACTIVE))
			return b;
	}
	return 0;
}

static __always_inline __u32 acl_pack_stage(__u32 slot, __u8 dir, __u8 hook, __u8 stage)
{
	return (slot & 1U) | ((__u32)dir << 8) | ((__u32)hook << 16) | ((__u32)stage << 24);
}

static __always_inline __u64 acl_frag_key_tag(const struct lapis_acl_frag_key *fk)
{
	__u64 h = 0xcbf29ce484222325ULL;
	__u64 w0 = ((__u64)fk->dir_slot_stage) | ((__u64)fk->l2_tag_hash << 8) |
	           ((__u64)fk->l3_proto << 16) | ((__u64)fk->l4_proto << 24) |
	           ((__u64)fk->ifindex << 32);
	__u64 w1 = ((__u64)fk->ip_id) ^ (((__u64)fk->src[0] << 32) | ((__u64)fk->src[1] << 40) |
	           ((__u64)fk->src[2] << 48) | ((__u64)fk->src[3] << 56));
	__u64 w2 = ((__u64)fk->dst[0]) | ((__u64)fk->dst[1] << 8) |
	           ((__u64)fk->dst[2] << 16) | ((__u64)fk->dst[3] << 24) |
	           ((__u64)fk->dst[4] << 32) | ((__u64)fk->dst[5] << 40) |
	           ((__u64)fk->dst[6] << 48) | ((__u64)fk->dst[7] << 56);
	__u64 w3 = ((__u64)fk->src[12]) | ((__u64)fk->src[13] << 8) |
	           ((__u64)fk->src[14] << 16) | ((__u64)fk->src[15] << 24) |
	           ((__u64)fk->dst[12] << 32) | ((__u64)fk->dst[13] << 40) |
	           ((__u64)fk->dst[14] << 48) | ((__u64)fk->dst[15] << 56);
	h = (h ^ w0) * 0x100000001b3ULL;
	h = (h ^ w1) * 0x100000001b3ULL;
	h = (h ^ w2) * 0x100000001b3ULL;
	h = (h ^ w3) * 0x100000001b3ULL;
	return h ? h : 1ULL;
}

static __always_inline void acl_build_frag_key(const struct lapis_pkt_meta *m, __u32 packed,
                                               struct lapis_acl_frag_key *fk)
{
	__u32 slot = packed & 1U;
	__u8 dir = (__u8)((packed >> 8) & 1U);
	__u8 stage = (__u8)((packed >> 24) & 1U);
	__builtin_memset(fk, 0, sizeof(*fk));
	/* A02-13 & PARSE-AUD-02: encode L2 VLAN/QinQ/I-SID/MPLS presence & folded tag hash into frag key. */
	__u8 l2_bits = 0;
	if (m->meta_flags & LAPIS_META_F_MPLS_PRESENT) l2_bits |= (1U << 3);
	if (m->meta_flags & LAPIS_META_F_VLAN_PRESENT) l2_bits |= (1U << 5);
	if (m->meta_flags & LAPIS_META_F_QINQ)         l2_bits |= (1U << 6);
	if (m->meta_flags & LAPIS_META_F_PBB_PRESENT)  l2_bits |= (1U << 7);
	fk->dir_slot_stage = (__u8)(dir | (slot << 2) | (stage << 4) | l2_bits);
	__u32 tag_mix = ((__u32)m->outer_vlan * 2654435761U) ^
	                ((__u32)m->inner_vlan * 2246822519U) ^
	                (m->isid * 3266489917U) ^
	                (m->mpls_label * 1597334677U);
	fk->l2_tag_hash = (__u8)((tag_mix >> 24) ^ (tag_mix >> 16) ^ (tag_mix >> 8) ^ tag_mix);
	fk->l3_proto = m->l3_proto;
	/* RFC 8200 §4.5: IPv6 reassembly identity is (src6, dst6, 32-bit ip_id), independent of
	 * FragHdr.NextHeader vs inner L4 protocol when DestOpts/AH follows the Fragment Header. */
	fk->l4_proto = (m->l3_proto == LAPIS_L3_IPV6) ? 0U : m->l4_proto;
	fk->ifindex = m->ifindex;
	fk->ip_id = m->ip_id;
	if (m->l3_proto == LAPIS_L3_IPV4) {
		__builtin_memcpy(fk->src, &m->src4, 4);
		__builtin_memcpy(fk->src + 4, &m->outer_vlan, 2);
		__builtin_memcpy(fk->src + 6, &m->inner_vlan, 2);
		__builtin_memcpy(fk->src + 8, &m->isid, 4);
		__builtin_memcpy(fk->dst, &m->dst4, 4);
		__builtin_memcpy(fk->dst + 4, &m->mpls_label, 4);
	} else {
		__builtin_memcpy(fk->src, m->src6, 16);
		__builtin_memcpy(fk->dst, m->dst6, 16);
	}
}

L_GLOBAL int acl_frag_lookup(struct pctx *x, __u32 packed, __u64 now)
{
	if (!x)
		return 0;
	struct lapis_acl_frag_key fk;
	acl_build_frag_key(&x->acl_meta, packed, &fk);
	__u64 tag = acl_frag_key_tag(&fk);
	const struct lapis_frag_val *fv = bpf_map_lookup_elem(&acl_frag_cache, &fk);
	if (!fv) {
		x->acl_res.seq = LAPIS_ACL_SEQ_NONE;
		return 0;
	}
	/* CONC-AUD-04: Validate key_tag before and after load to reject torn LRU_HASH node reuse. */
	__u64 t1 = L_READ_ONCE(fv->key_tag);
	L_BARRIER(fv->key_tag);
	__u64 gid = L_READ_ONCE(fv->gen_id);
	__u64 exp = L_READ_ONCE(fv->exp_ns);
	__u32 ridx = L_READ_ONCE(fv->rule_idx);
	__u32 seq = L_READ_ONCE(fv->seq);
	__u32 rid = L_READ_ONCE(fv->redirect_id);
	__u8 act = L_READ_ONCE(fv->action);
	__u8 dscp = L_READ_ONCE(fv->remark_dscp);
	__u8 rl = L_READ_ONCE(fv->rl_mode);
	L_BARRIER(fv->key_tag);
	if (t1 != tag || L_READ_ONCE(fv->key_tag) != tag || gid != x->gen_id || now >= exp) {
		x->acl_res.seq = LAPIS_ACL_SEQ_NONE;
		return 0;
	}
	x->acl_res.acl_id = 0;
	x->acl_res.rule_idx = ridx;
	x->acl_res.seq = seq;
	x->acl_res.log_id = 0;
	x->acl_res.redirect_id = rid;
	x->acl_res.action = act;
	x->acl_res.remark_dscp = dscp;
	x->acl_res.rl_mode = rl;
	x->acl_res.log_mode = 0; /* Do not duplicate ringbuf logs on trailing fragments */
	return 1;
}

L_GLOBAL int acl_frag_store(struct pctx *x, __u32 packed, __u64 now)
{
	if (!x)
		return 0;
	__u8 stage = (__u8)((packed >> 24) & 1U);
	struct lapis_acl_frag_key fk;
	acl_build_frag_key(&x->acl_meta, packed, &fk);
	__u64 tag = acl_frag_key_tag(&fk);
	/* RFC 4443 §2.4(e): never generate ICMP error / RST for non-first fragments -> cache DROP. */
	__u8 cached_act = (x->acl_res.action == LAPIS_ACL_ACT_REJECT)
		? LAPIS_ACL_ACT_DROP : x->acl_res.action;
	/* PARSE-AUD-02: Sticky-DROP prevents a spoofed first fragment from overwriting an active DROP entry. */
	const struct lapis_frag_val *prev = bpf_map_lookup_elem(&acl_frag_cache, &fk);
	if (prev && L_READ_ONCE(prev->key_tag) == tag &&
	    L_READ_ONCE(prev->gen_id) == x->gen_id && now < L_READ_ONCE(prev->exp_ns) &&
	    L_READ_ONCE(prev->action) == LAPIS_ACL_ACT_DROP &&
	    cached_act != LAPIS_ACL_ACT_DROP)
		return 0;
	struct lapis_frag_val fv = {
		.gen_id = x->gen_id,
		.exp_ns = now + LAPIS_ACL_FRAG_TTL_NS,
		.key_tag = tag,
		.rule_idx = x->acl_res.rule_idx,
		.redirect_id = x->acl_res.redirect_id,
		.action = cached_act,
		.remark_dscp = x->acl_res.remark_dscp,
		.ddos_stage = stage,
		.rl_mode = x->acl_res.rl_mode,
		.seq = (x->acl_res.rule_idx == LAPIS_ACL_RULE_NONE) ? LAPIS_ACL_SEQ_NONE : x->acl_res.seq,
	};
	(void)bpf_map_update_elem(&acl_frag_cache, &fk, &fv, BPF_ANY);
	return 0;
}

L_GLOBAL int acl_apply_meter_and_log(struct pctx *x, __u32 packed, __u8 enforced, __u64 now)
{
	if (!x)
		return LAPIS_ACL_ACT_NONE;
	__u32 slot = packed & 1U;
	__u8 dir = (__u8)((packed >> 8) & 1U);
	__u8 hook = (__u8)((packed >> 16) & 1U);
	__u8 stage = (__u8)((packed >> 24) & 1U);
	/* A14-5: TC and later fragments cannot generate REJECT replies. */
	if ((hook == LAPIS_ACL_HOOK_TC || (x->acl_meta.frag_bits & LAPIS_FRAG_LF)) &&
	    x->acl_res.action == LAPIS_ACL_ACT_REJECT)
		x->acl_res.action = LAPIS_ACL_ACT_DROP;
	__u32 rule_idx = x->acl_res.rule_idx;
	if (rule_idx >= LAPIS_ACL_MAX_RULES)
		return (int)x->acl_res.action;

	__u32 sidx = slot * LAPIS_ACL_MAX_RULES + rule_idx;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	struct lapis_acl_stats *st = bpf_map_lookup_elem(&acl_stats, &sidx);
	if (st) {
		st->matched_packets++;
		st->matched_bytes += m->pkt_len;
		st->last_hit_ns = now;
	}

	struct lapis_acl_meters *mt = bpf_map_lookup_elem(&acl_meters, &sidx);
	__u8 rl_exceeded = 0;

	/* RFC 9899 §3.10 accept-only rate-limit (GCRA per ITU-T I.371 / RFC 2697 CBS). */
	if (mt && x->acl_res.rl_mode != 0 &&
	    (x->acl_res.action == LAPIS_ACL_ACT_PERMIT_INSPECT ||
	     x->acl_res.action == LAPIS_ACL_ACT_PERMIT_BYPASS)) {
		__u64 T_ns = L_READ_ONCE(mt->rl_T_ns);
		__u64 tau_ns = L_READ_ONCE(mt->rl_tau_ns);
		__u64 T_pkt = T_ns;
		int rl_res = 1;
		if (x->acl_res.rl_mode == 1) {
			/* bytes/sec in Q12 fixed-point ns/byte; check-after-add enforces strict byte burst. */
			__u64 plen = m->pkt_len ? (__u64)m->pkt_len : 1ULL;
			if (plen > 65535ULL) plen = 65535ULL;
			T_pkt = (T_ns * plen) >> LAPIS_ACL_RL_BPS_SHIFT;
			if (!T_pkt && T_ns) T_pkt = 1ULL;
			if (T_pkt)
				rl_res = gcra_cas_after(&mt->rl_tat_ns, now, T_pkt, tau_ns);
		} else if (T_pkt) {
			rl_res = gcra_cas(&mt->rl_tat_ns, now, T_pkt, tau_ns);
		}
		if (rl_res < 0) {
			/* CONC-AUD-01: CAS contention exhaustion fails open on PERMIT rules (no fake rl_drops). */
			cnt_why(C_N, W_FAILOPEN_CAS);
		} else if (rl_res == 0) {
			if (st) st->rl_drops++;
			x->acl_res.action = LAPIS_ACL_ACT_DROP;
			rl_exceeded = 1;
		}
	}

	/* Per-rule rate-limited RingBuf audit event (EV_ACL_LOG, 96 B). */
	if (x->acl_res.log_mode == 1) {
		int log_ok = 1;
		if (mt)
			log_ok = gcra_cas(&mt->log_tat_ns, now, LAPIS_ACL_LOG_INTERVAL_NS, LAPIS_ACL_LOG_BURST_NS) == 1;
		if (log_ok) {
			struct lapis_acl_log_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
			if (ev) {
				__builtin_memset(ev, 0, sizeof(*ev));
				ev->version = LAPIS_SCHEMA_VERSION;
				ev->type = EV_ACL_LOG;
				ev->ts_ns = now;
				ev->acl_id = x->acl_res.acl_id;
				ev->rule_idx = rule_idx;
				ev->seq = x->acl_res.seq;
				ev->log_id = x->acl_res.log_id;
				ev->ifindex = m->ifindex;
				ev->pkt_len = m->pkt_len;
				if (m->l3_proto == LAPIS_L3_IPV4) {
					__builtin_memcpy(ev->src, &m->src4, 4);
					__builtin_memcpy(ev->dst, &m->dst4, 4);
				} else {
					__builtin_memcpy(ev->src, m->src6, 16);
					__builtin_memcpy(ev->dst, m->dst6, 16);
				}
				ev->sport = m->sport;
				ev->dport = m->dport;
				ev->ethertype = m->ethertype;
				ev->outer_vlan = m->outer_vlan;
				ev->l3_proto = m->l3_proto;
				ev->l4_proto = m->l4_proto;
				ev->action = x->acl_res.action;
				ev->dir = dir;
				ev->ddos_stage = stage;
				ev->enforced = enforced ? 1 : 0;
				ev->frag_bits = m->frag_bits;
				ev->tcp_flags = m->tcp_flags;
				ev->icmp_type = m->icmp_type;
				ev->icmp_code = m->icmp_code;
				ev->rl_exceeded = rl_exceeded;
				bpf_ringbuf_submit(ev, 0);
			}
		}
	}

	return (int)x->acl_res.action;
}

L_GLOBAL __u64 acl_lookup_ep_app(const struct pctx *x, __u32 slot,
                                 __u8 use_src, __u8 wildcard_ip, __u64 now)
{
	if (!x)
		return 0ULL;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	struct lapis_acl_aux_key ak;
	__builtin_memset(&ak, 0, sizeof(ak));
	ak.slot = (__u8)(slot & 1U);
	ak.kind = LAPIS_AUX_EP_APP;
	ak.l4_proto = m->l4_proto;
	ak.port = use_src ? m->sport : m->dport;
	if (!wildcard_ip) {
		ak.l3_proto = m->l3_proto;
		if (m->l3_proto == LAPIS_L3_IPV4) {
			__u32 ip = use_src ? m->src4 : m->dst4;
			__builtin_memcpy(ak.data, &ip, 4);
		} else if (m->l3_proto == LAPIS_L3_IPV6) {
			__builtin_memcpy(ak.data, use_src ? m->src6 : m->dst6, 16);
		}
	}
	const struct lapis_acl_aux_val *av = bpf_map_lookup_elem(&acl_aux_hash, &ak);
	if (av && (!av->exp_ns || now < av->exp_ns))
		return av->mask0;
	return 0ULL;
}

#ifndef V6_L4_STATE_GSO
#define V6_L4_STATE_GSO 2
#endif
#ifndef V6_TCP_SEQ_MASK
#define V6_TCP_SEQ_MASK 0x3fffffffULL
#endif

static __always_inline int acl_v6_flow_active(const struct lapis_pkt_meta *m, __u64 now, __u8 x_dir)
{
	/* A02-4: IPv6 TCP ESTABLISHED requires ACK flag & 30-bit seq/ack window parity with v6_has_l4_flow. */
	if (m->l4_proto == 6 && !(m->tcp_flags & 0x10U))
		return 0;
	struct v6_evidence_key k;
	__builtin_memset(&k, 0, sizeof(k));
	k.proto = m->l4_proto;
	k.gso = V6_L4_STATE_GSO;

	/* Check reverse direction (remote -> local reply against our recorded egress tx). */
	__builtin_memcpy(k.src, m->dst6, 16);
	__builtin_memcpy(k.dst, m->src6, 16);
	k.l4[0] = (__u8)(m->dport >> 8);
	k.l4[1] = (__u8)(m->dport & 0xFFU);
	k.l4[2] = (__u8)(m->sport >> 8);
	k.l4[3] = (__u8)(m->sport & 0xFFU);
	const struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
	if (ent) {
		__u64 exp = L_READ_ONCE(ent->exp_ns);
		if (m->l4_proto == 6) {
			if ((exp & ~V6_TCP_SEQ_MASK) > now) {
				__u32 delta = (m->tcp_ack - (__u32)exp) & (__u32)V6_TCP_SEQ_MASK;
				if (delta <= (16U << 20) || delta >= ((1U << 30) - (16U << 20)))
					return 1;
			}
		} else if (exp > now) {
			return 1;
		}
	}
	if (m->dir != LAPIS_ACL_DIR_EGRESS && x_dir != DIR_REV) return 0;
	__builtin_memcpy(k.src, m->src6, 16);
	__builtin_memcpy(k.dst, m->dst6, 16);
	k.l4[0] = (__u8)(m->sport >> 8);
	k.l4[1] = (__u8)(m->sport & 0xFFU);
	k.l4[2] = (__u8)(m->dport >> 8);
	k.l4[3] = (__u8)(m->dport & 0xFFU);
	ent = bpf_map_lookup_elem(&ipv6_tx, &k);
	if (ent) {
		__u64 exp = L_READ_ONCE(ent->exp_ns);
		if (m->l4_proto == 6) {
			if (!(m->tcp_flags & 0x02U) && (exp & ~V6_TCP_SEQ_MASK) > now)
				return 1;
		} else if (exp > now) {
			return 1;
		}
	}
	return 0;
}

static __always_inline int acl_v6_echo_active(const struct lapis_pkt_meta *m, __u64 now)
{
	struct v6_evidence_key k;
	__builtin_memset(&k, 0, sizeof(k));
	k.proto = 58;
	k.gso = V6_L4_STATE_GSO;
	__builtin_memcpy(k.src, m->dst6, 16);
	__builtin_memcpy(k.dst, m->src6, 16);
	k.l4[4] = (__u8)(m->icmp_rest >> 24);
	k.l4[5] = (__u8)((m->icmp_rest >> 16) & 0xFFU);
	k.l4[6] = (__u8)((m->icmp_rest >> 8) & 0xFFU);
	k.l4[7] = (__u8)(m->icmp_rest & 0xFFU);
	const struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
	return ent && L_READ_ONCE(ent->exp_ns) > now;
}

static __noinline int acl_icmp4_error_related_dp(const struct bpf_dynptr *dp, struct pctx *x, __u64 now)
{
	const struct lapis_pkt_meta *m = &x->acl_meta;
	/* A11-2: bound quote reads by outer IPv4 tot_len (not Ethernet padding wire_len). */
	__u32 pkt_bound = m->pkt_len;
	if (m->l3_off) {
		const unsigned char *oip = bpf_dynptr_slice(dp, m->l3_off, x->acl_dyn_buf, 4);
		if (oip) {
			__u32 otot = rd16(oip + 2);
			if (otot >= 20U && (__u32)m->l3_off + otot < pkt_bound)
				pkt_bound = (__u32)m->l3_off + otot;
		}
	}
	if (!m->payload_off || (__u32)m->payload_off + 28U > pkt_bound)
		return 0;
	const unsigned char *qip = bpf_dynptr_slice(dp, m->payload_off, x->acl_dyn_buf, 20);
	if (!qip || (qip[0] >> 4) != 4)
		return 0;
	__u32 qihl = (__u32)(qip[0] & 0x0FU) * 4U;
	__u32 qtot = rd16(qip + 2);
	__u16 qfrag = rd16(qip + 6);
	/* PARSE-AUD-07: Reject quoted non-first/reserved/DF+MF fragments & truncated tot_len (parity with icmp.h). */
	if (qihl < 20U || qtot < qihl + 8U || (qfrag & 0x9FFFU) || ((qfrag & 0x6000U) == 0x6000U) ||
	    (__u32)m->payload_off + qihl + 8U > pkt_bound)
		return 0;
	__u8 qproto = qip[9];
	__u32 qsrc = 0, qdst = 0;
	__builtin_memcpy(&qsrc, qip + 12, 4);
	__builtin_memcpy(&qdst, qip + 16, 4);
	/* A02-6: strict direction-bound quoted endpoint match (no loose &&). */
	if (m->dir == LAPIS_ACL_DIR_INGRESS ? (qsrc != m->dst4) : (qdst != m->src4))
		return 0;
	const unsigned char *ql4 = bpf_dynptr_slice(dp, (__u32)m->payload_off + qihl, x->acl_dyn_buf, 8);
	if (!ql4)
		return 0;
	if (qproto == 6) {
		__u16 qsp = rd16(ql4), qdp = rd16(ql4 + 2);
		__u32 qseq = rd32(ql4 + 4);
		struct hs_key k1 = { .cip = qdst, .sip = qsrc, .cport = qdp, .sport = qsp };
		const struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &k1);
		if (fe && flow_live(L_READ_ONCE(fe->exp_ns), now))
			return 1;
		struct hs_key k2 = { .cip = qsrc, .sip = qdst, .cport = qsp, .sport = qdp };
		fe = bpf_map_lookup_elem(&tcp_flow, &k2);
		if (fe && flow_live(L_READ_ONCE(fe->exp_ns), now))
			return 1;
		const struct hs_ent *he = bpf_map_lookup_elem(&tcp_hs, &k1);
		if (he) {
			__u64 st = L_READ_ONCE(he->exp_ns);
			L_BARRIER(he->exp_ns);
			__u32 hseq = L_READ_ONCE(he->seq);
			L_BARRIER(he->exp_ns);
			if (!(st & HS_TRANSIENT) && now < (st & ~HS_ACTIVE_BIT) &&
			    hseq == qseq && st == L_READ_ONCE(he->exp_ns))
				return 1;
		}
		he = bpf_map_lookup_elem(&tcp_hs, &k2);
		if (he) {
			__u64 st = L_READ_ONCE(he->exp_ns);
			L_BARRIER(he->exp_ns);
			__u32 cnext = L_READ_ONCE(he->client_next);
			L_BARRIER(he->exp_ns);
			if (!(st & HS_TRANSIENT) && now < (st & ~HS_ACTIVE_BIT) &&
			    (cnext == qseq || cnext == qseq + 1U) && st == L_READ_ONCE(he->exp_ns))
				return 1;
		}
		return 0;
	}
	if (qproto == 17) {
		__u16 qsp = rd16(ql4), qdp = rd16(ql4 + 2);
		struct u5_key uk;
		__builtin_memset(&uk, 0, sizeof(uk));
		uk.remote = qdst; uk.local = qsrc; uk.rport = qdp; uk.lport = qsp; uk.proto = 17;
		const struct exp_ent *ee = bpf_map_lookup_elem(&udp_quote, &uk);
		if (ee && now < L_READ_ONCE(ee->exp_ns))
			return 1;
		ee = bpf_map_lookup_elem(&udp_assoc, &uk);
		if (ee && now < (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK))
			return 1;
		ee = bpf_map_lookup_elem(&udp_server, &uk);
		if (ee && now < (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK))
			return 1;
		uk.remote = qsrc; uk.local = qdst; uk.rport = qsp; uk.lport = qdp;
		ee = bpf_map_lookup_elem(&udp_assoc, &uk);
		if (ee && now < (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK))
			return 1;
		ee = bpf_map_lookup_elem(&udp_server, &uk);
		if (ee && now < (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK))
			return 1;
		return 0;
	}
	if (qproto == 1) {
		if ((ql4[0] != 8U && ql4[0] != 0U) || ql4[1] != 0U)
			return 0;
		struct echo_key ek = { .remote = qdst, .local = qsrc, .id = rd16(ql4 + 4), .seq = rd16(ql4 + 6) };
		const struct exp_ent *ee = bpf_map_lookup_elem(&icmp_echo, &ek);
		if (ee && now < L_READ_ONCE(ee->exp_ns))
			return 1;
		ek.remote = qsrc; ek.local = qdst;
		ee = bpf_map_lookup_elem(&icmp_echo, &ek);
		return ee && now < L_READ_ONCE(ee->exp_ns);
	}
	return 0;
}

struct acl_icmp6_quote_ctx {
	__u32 off, rem;
	__u16 payload;
	__u8 proto;
	__u8 pad;
	__u64 now;
};

static __always_inline void acl_swap_v6_addresses(struct v6_evidence_key *key)
{
	unsigned char src[16];
	__builtin_memcpy(src, key->src, sizeof(src));
	__builtin_memcpy(key->src, key->dst, sizeof(key->src));
	__builtin_memcpy(key->dst, src, sizeof(key->dst));
}

static __noinline int acl_icmp6_quote_evidence_dp(const struct bpf_dynptr *dp, struct pctx *x,
                                                  const struct acl_icmp6_quote_ctx *q)
{
	if (q->rem < 8U || (q->proto != 6 && q->proto != 17 && q->proto != 58))
		return 0;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	const unsigned char *qip6 = bpf_dynptr_slice(dp, m->payload_off, x->acl_dyn_buf, 40);
	if (!qip6)
		return 0;

	struct v6_evidence_key k;
	__builtin_memset(&k, 0, sizeof(k));
	__builtin_memcpy(k.src, qip6 + 8, 16);
	__builtin_memcpy(k.dst, qip6 + 24, 16);
	const unsigned char *ql4 = bpf_dynptr_slice(dp, q->off, x->acl_dyn_buf, 8);
	if (!ql4)
		return 0;
	k.proto = q->proto;
	if (q->proto == 6 || q->proto == 17) {
		/* A01-3: record_v6_ptb stores only 4 port bytes (l4[4..7]==0); keep l4[4..7] zeroed across all lookups. */
		__builtin_memcpy(k.l4, ql4, 4);
		__u32 qseq = rd32(ql4 + 4);
		int ptb_hit = 0;
		k.gso = 0;
		k.payload_len = q->payload;
		const struct exp_ent *ee = bpf_map_lookup_elem(&ipv6_tx, &k);
		if (ee && L_READ_ONCE(ee->exp_ns) > q->now) {
			ptb_hit = 1;
		} else {
			k.gso = 1;
			k.payload_len = 0;
			ee = bpf_map_lookup_elem(&ipv6_tx, &k);
			if (ee) {
				__u64 exp = L_READ_ONCE(ee->exp_ns);
				if ((exp & ~((__u64)0xFFFFU)) > q->now && q->payload <= (__u16)(exp & 0xFFFFU))
					ptb_hit = 1;
			}
		}
		if (ptb_hit && q->proto == 17)
			return 1;

		k.gso = V6_L4_STATE_GSO;
		k.payload_len = 0;
		ee = bpf_map_lookup_elem(&ipv6_tx, &k);
		if (ee) {
			__u64 exp = L_READ_ONCE(ee->exp_ns);
			if (q->proto == 6) {
				if ((exp & ~V6_TCP_SEQ_MASK) > q->now) {
					__u32 d = (qseq - (__u32)exp) & (__u32)V6_TCP_SEQ_MASK;
					if (d <= (16U << 20) || d >= ((1U << 30) - (16U << 20)))
						return 1;
				}
			} else if (exp > q->now) {
				return 1;
			}
		} else if (ptb_hit) {
			/* Parity with v6_ptb_tcp_seq_ok(): allow PTB hit when no live V6_L4_STATE_GSO exists. */
			return 1;
		}

		acl_swap_v6_addresses(&k);
		__u32 qack = 0;
		int have_qack = 0;
		if (q->proto == 6 && q->rem >= 12U) {
			const unsigned char *ql4_12 = bpf_dynptr_slice(dp, q->off, x->acl_dyn_buf, 12);
			if (ql4_12) {
				qack = rd32(ql4_12 + 8);
				have_qack = 1;
			}
		}
		{
			__u8 p0 = k.l4[0], p1 = k.l4[1];
			k.l4[0] = k.l4[2]; k.l4[1] = k.l4[3];
			k.l4[2] = p0; k.l4[3] = p1;
		}
		ee = bpf_map_lookup_elem(&ipv6_tx, &k);
		if (ee) {
			__u64 exp = L_READ_ONCE(ee->exp_ns);
			if (q->proto == 6) {
				if (have_qack && (exp & ~V6_TCP_SEQ_MASK) > q->now) {
					__u32 d = (qack - (__u32)exp) & (__u32)V6_TCP_SEQ_MASK;
					if (d <= (16U << 20) || d >= ((1U << 30) - (16U << 20)))
						return 1;
				}
			} else if (exp > q->now) {
				return 1;
			}
		}
		return 0;
	}

	if ((ql4[0] != 128U && ql4[0] != 129U) || ql4[1] != 0U)
		return 0;
	__builtin_memcpy(k.l4 + 4, ql4 + 4, 4);
	k.gso = V6_L4_STATE_GSO;
	const struct exp_ent *ee = bpf_map_lookup_elem(&ipv6_tx, &k);
	if (ee && L_READ_ONCE(ee->exp_ns) > q->now)
		return 1;
	acl_swap_v6_addresses(&k);
	ee = bpf_map_lookup_elem(&ipv6_tx, &k);
	return ee && L_READ_ONCE(ee->exp_ns) > q->now;
}

static __noinline int acl_icmp6_quote_parse_dp(const struct bpf_dynptr *dp, struct pctx *x,
                                               struct acl_icmp6_quote_ctx *q)
{
	const struct lapis_pkt_meta *m = &x->acl_meta;
	/* A11-2: bound quote reads by outer IPv6 pay_len (not Ethernet padding wire_len). */
	__u32 pkt_bound = m->pkt_len;
	if (m->l3_off) {
		const unsigned char *oip6 = bpf_dynptr_slice(dp, m->l3_off, x->acl_dyn_buf, 6);
		if (oip6) {
			__u32 opay = rd16(oip6 + 4);
			if (opay > 0U && (__u32)m->l3_off + 40U + opay < pkt_bound)
				pkt_bound = (__u32)m->l3_off + 40U + opay;
		}
	}
	if (!m->payload_off || (__u32)m->payload_off + 48U > pkt_bound)
		return 0;
	const unsigned char *qip6 = bpf_dynptr_slice(dp, m->payload_off, x->acl_dyn_buf, 40);
	if (!qip6 || (qip6[0] >> 4) != 6)
		return 0;
	__u16 qpay = rd16(qip6 + 4);
	__u8 qnh = qip6[6];
	/* A02-6: strict direction-bound quoted endpoint match (inline 4x32b avoids BPF memcmp libcall). */
	const __u8 *qa = (m->dir == LAPIS_ACL_DIR_INGRESS) ? qip6 + 8 : qip6 + 24;
	const __u8 *qb = (m->dir == LAPIS_ACL_DIR_INGRESS) ? m->dst6 : m->src6;
	if ((rd32(qa) ^ rd32(qb)) | (rd32(qa + 4) ^ rd32(qb + 4)) |
	    (rd32(qa + 8) ^ rd32(qb + 8)) | (rd32(qa + 12) ^ rd32(qb + 12)))
		return 0;
	/* A11-2: parse IPv6 extension headers in quoted packet rather than hardcoding +40. */
	__u32 qoff = (__u32)m->payload_off + 40U;
	__u32 qrem = pkt_bound - qoff;
	if (qpay > 0U && (__u32)qpay < qrem)
		qrem = (__u32)qpay;
	__u8 qseen = 0U;
#pragma clang loop unroll(disable)
	for (int qi = 0; qi < (int)LAPIS_ACL_V6_EXT_MAX; qi++) {
		if (!acl_is_v6_ext(qnh))
			break;
		if (qnh == 50 || (qnh == 0 && qi > 0) || qrem < 8U)
			return 0;
		const unsigned char *qext = bpf_dynptr_slice(dp, qoff, x->acl_dyn_buf, 8);
		if (!qext)
			return 0;
		__u8 next_qnh = qext[0];
		__u32 qstep = 8U;
		/* PARSE-AUD-07: Reject RH0 (RFC 5095), duplicate ext hdrs, and quoted MF=1 / non-zero frag offset. */
		__u8 qbit = (qnh == 0) ? 1U : (qnh == 43) ? 2U : (qnh == 44) ? 4U : (qnh == 51) ? 8U : 0U;
		if (qbit && (qseen & qbit))
			return 0;
		qseen |= qbit;
		if (qnh == 43 && qext[2] == 0U)
			return 0;
		if (qnh == 44) {
			if (rd16(qext + 2) & 0xFFF9U)
				return 0;
			qstep = 8U;
		} else if (qnh == 51) {
			qstep = ((__u32)qext[1] + 2U) * 4U;
			if (qstep < 16U || (qstep & 7U) != 0U)
				return 0;
		} else {
			qstep = ((__u32)qext[1] + 1U) * 8U;
		}
		if (qstep > qrem)
			return 0;
		qnh = next_qnh;
		qoff += qstep;
		qrem -= qstep;
	}
	q->off = qoff;
	q->rem = qrem;
	q->payload = qpay;
	q->proto = qnh;
	return 1;
}

static __noinline int acl_icmp6_error_related_dp(const struct bpf_dynptr *dp, struct pctx *x, __u64 now)
{
	struct acl_icmp6_quote_ctx q = { .now = now };
	if (!acl_icmp6_quote_parse_dp(dp, x, &q))
		return 0;
	return acl_icmp6_quote_evidence_dp(dp, x, &q);
}

static __noinline int acl_refresh_ct_state_ctx(struct xdp_md *xdp_ctx, struct __sk_buff *skb_ctx,
                                              struct pctx *x, __u64 now)
{
	if (!x)
		return 0;
	struct lapis_pkt_meta *m = &x->acl_meta;
	if (acl_no_l4(m)) {
		m->ct_state = 0;
		return 0;
	}

	if (m->l3_proto == LAPIS_L3_IPV4) {
		if (m->l4_proto == 6) {
			__u8 tf = m->tcp_flags;
			/* Invalid flag combinations (NULL, SYN+FIN, SYN+RST, XMAS) are ALWAYS CT_INVALID. */
			if (!tf || ((tf & 0x03U) == 0x03U) || ((tf & 0x06U) == 0x06U) || ((tf & 0x39U) == 0x29U)) {
				m->ct_state = LAPIS_CT_INVALID;
				return 0;
			}
			struct hs_key hk = { .cip = m->src4, .sip = m->dst4, .cport = m->sport, .sport = m->dport };
			const struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &hk);
			if (!fe || !flow_live(L_READ_ONCE(fe->exp_ns), now)) {
				struct hs_key rk = { .cip = m->dst4, .sip = m->src4, .cport = m->dport, .sport = m->sport };
				fe = bpf_map_lookup_elem(&tcp_flow, &rk);
			}
			if ((((fe && flow_live(L_READ_ONCE(fe->exp_ns), now)) && !(tf & 0x06U) && (tf & 0x10U)) ||
			     x->proof == PROOF_TCP)) {
				m->ct_state = LAPIS_CT_ESTABLISHED;
			} else if ((tf & 0x12U) == 0x02U ||
			           ((m->dir == LAPIS_ACL_DIR_EGRESS || x->dir == DIR_REV) && (tf & 0x12U) == 0x12U)) {
				/* SYN without ACK, or server-side outbound SYN-ACK before pk_reverse() -> CT_NEW */
				m->ct_state = LAPIS_CT_NEW;
			} else {
				const struct hs_ent *he = bpf_map_lookup_elem(&tcp_hs, &hk);
				__u64 hst = he ? L_READ_ONCE(he->exp_ns) : 0ULL;
				if (!he || (hst & HS_TRANSIENT) || (hst & ~HS_ACTIVE_BIT) <= now) {
					struct hs_key rk = { .cip = m->dst4, .sip = m->src4, .cport = m->dport, .sport = m->sport };
					he = bpf_map_lookup_elem(&tcp_hs, &rk);
					hst = he ? L_READ_ONCE(he->exp_ns) : 0ULL;
				}
				m->ct_state = (he && !(hst & HS_TRANSIENT) && (hst & ~HS_ACTIVE_BIT) > now)
					? LAPIS_CT_NEW : LAPIS_CT_INVALID;
			}
		} else if (m->l4_proto == 17) {
			/* Check both directions so inline inside_if and host egress both match udp_assoc/udp_server. */
			struct u5_key uk;
			__builtin_memset(&uk, 0, sizeof(uk));
			uk.remote = m->src4; uk.local = m->dst4; uk.rport = m->sport; uk.lport = m->dport; uk.proto = 17;
			const struct exp_ent *ee = bpf_map_lookup_elem(&udp_assoc, &uk);
			int live = ee && (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK) > now;
			if (!live) {
				ee = bpf_map_lookup_elem(&udp_server, &uk);
				live = ee && (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK) > now;
			}
			if (!live) {
				uk.remote = m->dst4; uk.local = m->src4; uk.rport = m->dport; uk.lport = m->sport;
				ee = bpf_map_lookup_elem(&udp_assoc, &uk);
				live = ee && (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK) > now;
				if (!live) {
					ee = bpf_map_lookup_elem(&udp_server, &uk);
					live = ee && (L_READ_ONCE(ee->exp_ns) & UDP_DEADLINE_MASK) > now;
				}
			}
			m->ct_state = live ? LAPIS_CT_ESTABLISHED : LAPIS_CT_NEW;
		} else if (m->l4_proto == 1) {
			if (m->icmp_type == 0) {
				/* Preserve ESTABLISHED if Anti-DDoS admit_icmp_echo() already consumed icmp_echo. */
				if (x->proof == PROOF_ECHO || m->ct_state == LAPIS_CT_ESTABLISHED) {
					m->ct_state = LAPIS_CT_ESTABLISHED;
				} else {
					struct echo_key ek = {
						.remote = m->src4, .local = m->dst4,
						.id = (__u16)(m->icmp_rest >> 16),
						.seq = (__u16)(m->icmp_rest & 0xFFFFU),
					};
					const struct exp_ent *ee = bpf_map_lookup_elem(&icmp_echo, &ek);
					int live = ee && L_READ_ONCE(ee->exp_ns) > now;
					if (!live) {
						ek.remote = m->dst4; ek.local = m->src4;
						ee = bpf_map_lookup_elem(&icmp_echo, &ek);
						live = ee && L_READ_ONCE(ee->exp_ns) > now;
					}
					m->ct_state = live ? LAPIS_CT_ESTABLISHED : LAPIS_CT_INVALID;
				}
			} else if (m->icmp_type == 3 || m->icmp_type == 11 || m->icmp_type == 12) {
				int rel = (x->special == SP_ICMPERR);
				if (!rel) {
					struct bpf_dynptr dp;
					if (xdp_ctx && bpf_dynptr_from_xdp(xdp_ctx, 0, &dp) == 0)
						rel = acl_icmp4_error_related_dp(&dp, x, now);
					else if (skb_ctx && bpf_dynptr_from_skb(skb_ctx, 0, &dp) == 0)
						rel = acl_icmp4_error_related_dp(&dp, x, now);
				}
				m->ct_state = rel ? LAPIS_CT_RELATED : LAPIS_CT_INVALID;
			} else {
				m->ct_state = LAPIS_CT_NEW;
			}
		} else {
			/* A02-12: parity with IPv6 for non-TCP/UDP/ICMP protocols. */
			m->ct_state = LAPIS_CT_NEW;
		}
	} else if (m->l3_proto == LAPIS_L3_IPV6) {
		if (m->l4_proto == 6) {
			__u8 tf = m->tcp_flags;
			if (!tf || ((tf & 0x03U) == 0x03U) || ((tf & 0x06U) == 0x06U) || ((tf & 0x39U) == 0x29U)) {
				m->ct_state = LAPIS_CT_INVALID;
				return 0;
			}
			if (acl_v6_flow_active(m, now, x->dir))
				m->ct_state = LAPIS_CT_ESTABLISHED;
			else if ((tf & 0x12U) == 0x02U ||
			         ((m->dir == LAPIS_ACL_DIR_EGRESS || x->dir == DIR_REV) && (tf & 0x12U) == 0x12U))
				m->ct_state = LAPIS_CT_NEW;
			else
				m->ct_state = LAPIS_CT_INVALID;
		} else if (m->l4_proto == 17) {
			m->ct_state = acl_v6_flow_active(m, now, x->dir) ? LAPIS_CT_ESTABLISHED : LAPIS_CT_NEW;
		} else if (m->l4_proto == 58) {
			if (m->icmp_type == 129) {
				if (x->proof == PROOF_ECHO || m->ct_state == LAPIS_CT_ESTABLISHED)
					m->ct_state = LAPIS_CT_ESTABLISHED;
				else
					m->ct_state = acl_v6_echo_active(m, now) ? LAPIS_CT_ESTABLISHED : LAPIS_CT_INVALID;
			} else if (m->icmp_type < 128) {
				int rel = (x->special == SP_ICMPERR);
				if (!rel) {
					struct bpf_dynptr dp;
					if (xdp_ctx && bpf_dynptr_from_xdp(xdp_ctx, 0, &dp) == 0)
						rel = acl_icmp6_error_related_dp(&dp, x, now);
					else if (skb_ctx && bpf_dynptr_from_skb(skb_ctx, 0, &dp) == 0)
						rel = acl_icmp6_error_related_dp(&dp, x, now);
				}
				m->ct_state = rel ? LAPIS_CT_RELATED : LAPIS_CT_INVALID;
			} else {
				m->ct_state = LAPIS_CT_NEW;
			}
		} else {
			m->ct_state = LAPIS_CT_NEW;
		}
	}
	return 0;
}

L_GLOBAL int acl_refresh_ct_state(struct pctx *x, __u64 now)
{
	return acl_refresh_ct_state_ctx(0, 0, x, now);
}

/* A14-2: prevent expired /32 or /128 LPM entries from shadowing active parent prefixes. */
static __always_inline const struct lapis_acl_ep_val *
acl_ep_v4_lookup_live(void *ep4, __u32 ip4, __u64 now)
{
	struct lapis_acl_lpm_v4_key k = { .prefixlen = 32, .ip4 = ip4 };
	const struct lapis_acl_ep_val *ev = bpf_map_lookup_elem(ep4, &k);
	if (!ev)
		return 0;
	__u64 exp = L_READ_ONCE(ev->exp_ns);
	if (!exp || now < exp)
		return ev;
	if (bpf_map_delete_elem(ep4, &k) == 0) {
		ev = bpf_map_lookup_elem(ep4, &k);
		if (ev) {
			exp = L_READ_ONCE(ev->exp_ns);
			if (!exp || now < exp)
				return ev;
		}
	}
	return 0;
}

static __always_inline const struct lapis_acl_ep_val *
acl_ep_v6_lookup_live(void *ep6, const __u8 ip6[16], __u64 now)
{
	struct lapis_acl_lpm_v6_key k6;
	__builtin_memset(&k6, 0, sizeof(k6));
	k6.prefixlen = 128;
	__builtin_memcpy(k6.ip6, ip6, 16);
	const struct lapis_acl_ep_val *ev = bpf_map_lookup_elem(ep6, &k6);
	if (!ev)
		return 0;
	__u64 exp = L_READ_ONCE(ev->exp_ns);
	if (!exp || now < exp)
		return ev;
	if (bpf_map_delete_elem(ep6, &k6) == 0) {
		ev = bpf_map_lookup_elem(ep6, &k6);
		if (ev) {
			exp = L_READ_ONCE(ev->exp_ns);
			if (!exp || now < exp)
				return ev;
		}
	}
	return 0;
}

L_GLOBAL int acl_prelookup_ext(struct pctx *x, __u32 slot, __u64 now)
{
	if (!x)
		return 0;
	struct lapis_pkt_meta *m = &x->acl_meta;
	slot &= 1U;
	int no_l4 = acl_no_l4(m);

	/* 1. Endpoint Groups (RFC 10065) with monotonic TTL check (RADIUS Session-Timeout). */
	if (m->l3_proto == LAPIS_L3_IPV4) {
		void *ep4 = bpf_map_lookup_elem(&acl_ep_v4_slots, &slot);
		if (ep4) {
			const struct lapis_acl_ep_val *ev = acl_ep_v4_lookup_live(ep4, m->src4, now);
			if (ev) {
				m->src_user_grp_mask = ev->user_grp_mask;
				m->src_dev_grp_mask = ev->dev_grp_mask;
			}
			ev = acl_ep_v4_lookup_live(ep4, m->dst4, now);
			if (ev) {
				m->dst_user_grp_mask = ev->user_grp_mask;
				m->dst_dev_grp_mask = ev->dev_grp_mask;
			}
		}
	} else if (m->l3_proto == LAPIS_L3_IPV6) {
		void *ep6 = bpf_map_lookup_elem(&acl_ep_v6_slots, &slot);
		if (ep6) {
			const struct lapis_acl_ep_val *ev = acl_ep_v6_lookup_live(ep6, m->src6, now);
			if (ev) {
				m->src_user_grp_mask = ev->user_grp_mask;
				m->src_dev_grp_mask = ev->dev_grp_mask;
			}
			ev = acl_ep_v6_lookup_live(ep6, m->dst6, now);
			if (ev) {
				m->dst_user_grp_mask = ev->user_grp_mask;
				m->dst_dev_grp_mask = ev->dev_grp_mask;
			}
		}
	}

	/* 2. Aux Hash: MAC sets (smac/dmac), direction-aware EP_APP, and ICMP (type, code) sets. */
	struct lapis_acl_aux_key ak;
	__builtin_memset(&ak, 0, sizeof(ak));
	ak.slot = (__u8)slot;
	ak.kind = LAPIS_AUX_MAC_SET;
	__builtin_memcpy(ak.data, m->smac, 6);
	const struct lapis_acl_aux_val *av = bpf_map_lookup_elem(&acl_aux_hash, &ak);
	if (av && (!av->exp_ns || now < av->exp_ns))
		m->smac_set_mask = av->mask0;

	__builtin_memcpy(ak.data, m->dmac, 6);
	av = bpf_map_lookup_elem(&acl_aux_hash, &ak);
	if (av && (!av->exp_ns || now < av->exp_ns))
		m->dmac_set_mask = av->mask0;

	if (!no_l4 && (m->l4_proto == 6 || m->l4_proto == 17) &&
	    (m->l3_proto == LAPIS_L3_IPV4 || m->l3_proto == LAPIS_L3_IPV6)) {
		__u64 am = 0;
		if (m->dir == LAPIS_ACL_DIR_EGRESS) {
			/* Egress: OR all matching server-reply and outbound EP_APP masks (multi-group membership). */
			am |= acl_lookup_ep_app(x, slot, 1, 0, now);
			am |= acl_lookup_ep_app(x, slot, 0, 0, now);
			am |= acl_lookup_ep_app(x, slot, 1, 1, now);
			am |= acl_lookup_ep_app(x, slot, 0, 1, now);
		} else {
			/* Ingress: OR specific (dst, dport) and port-only wildcard EP_APP masks. */
			am |= acl_lookup_ep_app(x, slot, 0, 0, now);
			am |= acl_lookup_ep_app(x, slot, 0, 1, now);
		}
		m->app_grp_mask = am;
	}

	if (!no_l4 && ((m->l3_proto == LAPIS_L3_IPV4 && m->l4_proto == 1) ||
	               (m->l3_proto == LAPIS_L3_IPV6 && m->l4_proto == 58))) {
		__builtin_memset(&ak, 0, sizeof(ak));
		ak.slot = (__u8)slot;
		ak.kind = LAPIS_AUX_ICMP_TC;
		ak.l3_proto = m->l3_proto;
		ak.l4_proto = m->icmp_type;
		ak.port = m->icmp_code;
		av = bpf_map_lookup_elem(&acl_aux_hash, &ak);
		if (av && (!av->exp_ns || now < av->exp_ns))
			m->icmp_set_mask |= av->mask0;
	}
	return 0;
}

struct acl_loop_ctx {
	struct xdp_md *xdp_ctx;
	struct __sk_buff *skb_ctx;
	struct pctx *x;
	__u64 active_sched;
	__u32 slot;
	__u32 acl_id;
	__u32 base;
	__u32 best_seq;
};

static __always_inline void acl_record_best(struct acl_loop_ctx *lc, const struct lapis_ace *ace)
{
	lc->best_seq = ace->seq;
	lc->x->acl_res.acl_id = ace->acl_id;
	lc->x->acl_res.rule_idx = ace->rule_idx;
	lc->x->acl_res.seq = ace->seq;
	lc->x->acl_res.log_id = ace->log_id;
	lc->x->acl_res.redirect_id = ace->redirect_id;
	lc->x->acl_res.action = ace->action;
	lc->x->acl_res.remark_dscp = ace->remark_dscp;
	lc->x->acl_res.rl_mode = ace->rl_mode;
	lc->x->acl_res.log_mode = ace->log_mode;
}

static __always_inline int acl_match_full(struct acl_loop_ctx *lc, const struct lapis_ace *ace, int is_xdp)
{
	if (!acl_match_ace(lc->x, ace, lc->active_sched))
		return 0;
	if (ace->ext_idx != LAPIS_ACL_EXT_NONE) {
		if (ace->ext_idx >= LAPIS_ACL_MAX_EXT)
			return 0;
		__u32 ext_sidx = (lc->slot & 1U) * LAPIS_ACL_MAX_EXT + ace->ext_idx;
		if (!acl_match_ext(lc->x, ext_sidx))
			return 0;
	}
	if (ace->pay_len != 0) {
		int pok = 0;
		if (is_xdp) {
			if (lc->xdp_ctx)
				pok = acl_match_payload_xdp(lc->xdp_ctx, lc->x, ace);
		} else {
			if (lc->skb_ctx)
				pok = acl_match_payload_skb(lc->skb_ctx, lc->x, ace);
		}
		if (!pok)
			return 0;
	}
	return 1;
}

L_GLOBAL int acl_tss_build_key(const struct lapis_pkt_meta *m,
                               const struct lapis_acl_tuple_def *td,
                               __u32 acl_id,
                               struct lapis_acl_tss_key *tk)
{
	if (!m || !td || !tk)
		return 0;
	tk->acl_id = acl_id;
	tk->tuple_id = td->tuple_id;
	if (td->field_mask & LAPIS_TUPLE_F_L3_PROTO)
		tk->l3_proto = m->l3_proto;
	if (td->field_mask & LAPIS_TUPLE_F_L4_PROTO)
		tk->l4_proto = m->l4_proto;
	if (td->field_mask & LAPIS_TUPLE_F_ETHERTYPE)
		tk->ethertype = m->ethertype;
	if (td->field_mask & LAPIS_TUPLE_F_VLAN)
		tk->outer_vlan = m->outer_vlan;
	if (td->field_mask & LAPIS_TUPLE_F_SRC_PFX) {
		tk->src_pfx_val = m->src_pfx_mask & td->src_pfx_bit;
		if (td->src_pfx_bit && !tk->src_pfx_val)
			return 0;
	}
	if (td->field_mask & LAPIS_TUPLE_F_DST_PFX) {
		tk->dst_pfx_val = m->dst_pfx_mask & td->dst_pfx_bit;
		if (td->dst_pfx_bit && !tk->dst_pfx_val)
			return 0;
	}
	if (td->field_mask & LAPIS_TUPLE_F_SPORT_SET) {
		tk->sport_set_val = m->sport_set_mask & td->sport_set_bit;
		if (td->sport_set_bit && !tk->sport_set_val)
			return 0;
	}
	if (td->field_mask & LAPIS_TUPLE_F_DPORT_SET) {
		tk->dport_set_val = m->dport_set_mask & td->dport_set_bit;
		if (td->dport_set_bit && !tk->dport_set_val)
			return 0;
	}
	if (td->field_mask & LAPIS_TUPLE_F_SRC_UGRP) {
		tk->src_user_grp_val = m->src_user_grp_mask & td->src_user_grp_bit;
		if (td->src_user_grp_bit && !tk->src_user_grp_val)
			return 0;
	}
	if (td->field_mask & LAPIS_TUPLE_F_DST_DGRP) {
		tk->dst_dev_grp_val = m->dst_dev_grp_mask & td->dst_dev_grp_bit;
		if (td->dst_dev_grp_bit && !tk->dst_dev_grp_val)
			return 0;
	}
	if (td->field_mask & LAPIS_TUPLE_F_APP_GRP) {
		tk->app_grp_val = m->app_grp_mask & td->app_grp_bit;
		if (td->app_grp_bit && !tk->app_grp_val)
			return 0;
	}
	return 1;
}

static __always_inline long acl_tss_body(__u32 i, void *opaque, int is_xdp)
{
	struct acl_loop_ctx *lc = opaque;
	__u32 slot_start = (lc->slot & 1U) * LAPIS_ACL_MAX_TUPLES;
	__u32 slot_end = slot_start + LAPIS_ACL_MAX_TUPLES;
	__u32 tidx = lc->base + i;
	if (tidx < slot_start || tidx >= slot_end)
		return 1;
	const struct lapis_acl_tuple_def *td = bpf_map_lookup_elem(&acl_tuples, &tidx);
	if (!td || td->acl_id != lc->acl_id)
		return 0;

	__u32 slot = lc->slot & 1U;
	void *tss_map = bpf_map_lookup_elem(&acl_tss_slots, &slot);
	if (!tss_map)
		return 1;

	struct lapis_acl_tss_key tk;
	__builtin_memset(&tk, 0, sizeof(tk));
	if (!acl_tss_build_key(&lc->x->acl_meta, td, lc->acl_id, &tk))
		return 0;

	const struct lapis_ace *ace = bpf_map_lookup_elem(tss_map, &tk);
	if (ace && ace->acl_id == lc->acl_id && ace->seq < lc->best_seq &&
	    acl_match_full(lc, ace, is_xdp))
		acl_record_best(lc, ace);
	return 0;
}

static long acl_tss_xdp_cb(__u32 i, void *opaque) { return acl_tss_body(i, opaque, 1); }
static long acl_tss_skb_cb(__u32 i, void *opaque) { return acl_tss_body(i, opaque, 0); }

static __always_inline long acl_complex_body(__u32 i, void *opaque, int is_xdp)
{
	struct acl_loop_ctx *lc = opaque;
	__u32 slot_start = (lc->slot & 1U) * LAPIS_ACL_MAX_COMPLEX;
	__u32 slot_end = slot_start + LAPIS_ACL_MAX_COMPLEX;
	__u32 cidx = lc->base + i;
	if (cidx < slot_start || cidx >= slot_end)
		return 1;
	const struct lapis_ace *ace = bpf_map_lookup_elem(&acl_complex_rules, &cidx);
	if (!ace || ace->acl_id != lc->acl_id || ace->seq >= lc->best_seq)
		return 0;
	if (acl_match_full(lc, ace, is_xdp))
		acl_record_best(lc, ace);
	return 0;
}

static long acl_complex_xdp_cb(__u32 i, void *opaque) { return acl_complex_body(i, opaque, 1); }
static long acl_complex_skb_cb(__u32 i, void *opaque) { return acl_complex_body(i, opaque, 0); }

/* A14-3: evaluate explicit frag=lf rules on trailing last fragments before frag_cache short-circuit. */
static __always_inline long acl_frag_lf_body(__u32 i, void *opaque, int is_xdp)
{
	struct acl_loop_ctx *lc = opaque;
	__u32 slot_start = (lc->slot & 1U) * LAPIS_ACL_MAX_COMPLEX;
	__u32 slot_end = slot_start + LAPIS_ACL_MAX_COMPLEX;
	__u32 cidx = lc->base + i;
	if (cidx < slot_start || cidx >= slot_end)
		return 1;
	const struct lapis_ace *ace = bpf_map_lookup_elem(&acl_complex_rules, &cidx);
	if (!ace || ace->acl_id != lc->acl_id || ace->seq >= lc->best_seq)
		return 0;
	__u8 fop = LAPIS_ACE_FRAG_OP(ace);
	int targets_lf = ((fop == LAPIS_FRAG_OP_MASK && (ace->frag_mask & LAPIS_FRAG_LF) && (ace->frag_req & LAPIS_FRAG_LF)) ||
	                  ((fop == LAPIS_FRAG_OP_MATCH || fop == LAPIS_FRAG_OP_ANY) && (ace->frag_req & LAPIS_FRAG_LF)));
	if (!targets_lf)
		return 0;
	if (acl_match_full(lc, ace, is_xdp))
		acl_record_best(lc, ace);
	return 0;
}

static long acl_frag_lf_xdp_cb(__u32 i, void *opaque) { return acl_frag_lf_body(i, opaque, 1); }
static long acl_frag_lf_skb_cb(__u32 i, void *opaque) { return acl_frag_lf_body(i, opaque, 0); }

static __always_inline int acl_eval_stage_common(struct xdp_md *xdp_ctx, struct __sk_buff *skb_ctx,
                                                 struct pctx *x, __u32 packed, __u8 enforced, __u64 now)
{
	if (!x)
		return LAPIS_ACL_ACT_NONE;
	struct lapis_pkt_meta *m = &x->acl_meta;
	__u32 slot = packed & 1U;
	__u8 dir = (__u8)((packed >> 8) & 0xFFU);
	__u8 hook = (__u8)((packed >> 16) & 0xFFU);
	__u8 stage = (__u8)((packed >> 24) & 0xFFU);
	__builtin_memset(&x->acl_res, 0, sizeof(x->acl_res));
	x->acl_res.rule_idx = LAPIS_ACL_RULE_NONE;
	x->acl_res.remark_dscp = LAPIS_ACL_DSCP_NONE;

	const struct lapis_acl_bind *bind = acl_bind_lookup(slot, dir, hook, stage, m->ifindex);
	if (!bind)
		return LAPIS_ACL_ACT_NONE;

	/* MANDATORY ORDER (ADR-05): fail-closed TINY|SPLIT BEFORE acl_frag_cache lookup! */
	if (m->frag_bits & (LAPIS_FRAG_TINY | LAPIS_FRAG_SPLIT)) {
		x->acl_res.action = LAPIS_ACL_ACT_DROP;
		return LAPIS_ACL_ACT_DROP;
	}

	/* Non-initial fragment: evaluate explicit frag=lf rules first (A14-3), then acl_frag_cache. */
	if ((m->frag_bits & LAPIS_FRAG_ISF) && !(m->frag_bits & LAPIS_FRAG_FF)) {
		int frag_hit = acl_frag_lookup(x, packed, now);
		if ((m->frag_bits & LAPIS_FRAG_LF) && bind->ncomplex > 0 && bind->complex_off < LAPIS_ACL_MAX_COMPLEX) {
			int was_pre_lf = !!(m->meta_flags & LAPIS_META_F_PRELOOKED);
			acl_prelookup_meta(m, slot);
			if (!was_pre_lf)
				acl_prelookup_ext(x, slot, now);
			__u32 sk_lf = slot * LAPIS_ACL_BMP_BANK_STRIDE + LAPIS_ACL_BMP_SCHED_OFF;
			const __u64 *sp_lf = bpf_map_lookup_elem(&acl_bmp_pool, &sk_lf);
			struct acl_loop_ctx lf_lc = {
				.xdp_ctx = xdp_ctx,
				.skb_ctx = skb_ctx,
				.x = x,
				.active_sched = sp_lf ? L_READ_ONCE(*sp_lf) : 0ULL,
				.slot = slot,
				.acl_id = bind->acl_id,
				.base = slot * LAPIS_ACL_MAX_COMPLEX + (__u32)bind->complex_off,
				.best_seq = x->acl_res.seq,
			};
			__u32 ncf = bind->ncomplex > LAPIS_ACL_MAX_COMPLEX_PER_ACL ? LAPIS_ACL_MAX_COMPLEX_PER_ACL : bind->ncomplex;
			if (xdp_ctx)
				bpf_loop(ncf, acl_frag_lf_xdp_cb, &lf_lc, 0);
			else if (skb_ctx)
				bpf_loop(ncf, acl_frag_lf_skb_cb, &lf_lc, 0);
			if (lf_lc.best_seq != LAPIS_ACL_SEQ_NONE)
				return acl_apply_meter_and_log(x, packed, enforced, now);
		}
		if (frag_hit)
			return acl_apply_meter_and_log(x, packed, enforced, now);
		__u8 fmiss = bind->frag_miss_act ? bind->frag_miss_act : LAPIS_ACL_ACT_DROP;
		if (stage == LAPIS_ACL_STAGE_PRE_DDOS && fmiss == LAPIS_ACL_ACT_PERMIT_BYPASS)
			fmiss = LAPIS_ACL_ACT_PERMIT_INSPECT;
		x->acl_res.action = fmiss;
		return (int)fmiss;
	}

	int was_prelooked = !!(m->meta_flags & LAPIS_META_F_PRELOOKED);
	acl_prelookup_meta(m, slot);
	if (!was_prelooked)
		acl_prelookup_ext(x, slot, now);
	if (!was_prelooked || stage == LAPIS_ACL_STAGE_POST_DDOS)
		acl_refresh_ct_state_ctx(xdp_ctx, skb_ctx, x, now);

	__u32 sk = slot * LAPIS_ACL_BMP_BANK_STRIDE + LAPIS_ACL_BMP_SCHED_OFF;
	const __u64 *sp = bpf_map_lookup_elem(&acl_bmp_pool, &sk);
	__u64 active_sched = sp ? L_READ_ONCE(*sp) : 0ULL;

	struct acl_loop_ctx lc = {
		.xdp_ctx = xdp_ctx,
		.skb_ctx = skb_ctx,
		.x = x,
		.active_sched = active_sched,
		.slot = slot,
		.acl_id = bind->acl_id,
		.base = 0,
		.best_seq = LAPIS_ACL_SEQ_NONE,
	};

	/* Pass 1: Tuple Space Search (capped <= LAPIS_ACL_MAX_TUPLES_PER_ACL = 16). */
	__u32 nt = bind->ntuples;
	if (nt > LAPIS_ACL_MAX_TUPLES_PER_ACL)
		nt = LAPIS_ACL_MAX_TUPLES_PER_ACL;
	if (nt > 0 && bind->tuple_off < LAPIS_ACL_MAX_TUPLES) {
		lc.base = slot * LAPIS_ACL_MAX_TUPLES + (__u32)bind->tuple_off;
		if (xdp_ctx)
			bpf_loop(nt, acl_tss_xdp_cb, &lc, 0);
		else if (skb_ctx)
			bpf_loop(nt, acl_tss_skb_cb, &lc, 0);
	}

	/* Pass 2: Complex / Collision-Spill Rules (capped <= LAPIS_ACL_MAX_COMPLEX_PER_ACL = 32). */
	__u32 nc = bind->ncomplex;
	if (nc > LAPIS_ACL_MAX_COMPLEX_PER_ACL)
		nc = LAPIS_ACL_MAX_COMPLEX_PER_ACL;
	if (nc > 0 && bind->complex_off < LAPIS_ACL_MAX_COMPLEX) {
		lc.base = slot * LAPIS_ACL_MAX_COMPLEX + (__u32)bind->complex_off;
		if (xdp_ctx)
			bpf_loop(nc, acl_complex_xdp_cb, &lc, 0);
		else if (skb_ctx)
			bpf_loop(nc, acl_complex_skb_cb, &lc, 0);
	}

	int act;
	if (lc.best_seq != LAPIS_ACL_SEQ_NONE) {
		act = acl_apply_meter_and_log(x, packed, enforced, now);
	} else {
		/* Default action semantics (RFC 8519, A14-1):
		 *  - Honor operator-configured def_act (including DROP/REJECT) in PRE_DDOS.
		 *  - Only prevent implicit no-match PERMIT_BYPASS on PRE_DDOS (or unset def_act -> PERMIT_INSPECT). */
		if (stage == LAPIS_ACL_STAGE_PRE_DDOS &&
		    (!bind->def_act || bind->def_act == LAPIS_ACL_ACT_PERMIT_BYPASS))
			act = LAPIS_ACL_ACT_PERMIT_INSPECT;
		else
			act = bind->def_act ? (int)bind->def_act : LAPIS_ACL_ACT_PERMIT_INSPECT;
		x->acl_res.action = (__u8)act;
		x->acl_res.rule_idx = LAPIS_ACL_RULE_NONE;
	}

	/* First fragment: cache evaluated verdict (including PERMIT_INSPECT/def_act) for trailing frags. */
	if (m->frag_bits & LAPIS_FRAG_FF)
		acl_frag_store(x, packed, now);

	return act;
}

L_GLOBAL int acl_eval_stage_xdp(struct xdp_md *ctx, struct pctx *x, __u32 packed, __u8 enforced, __u64 now)
{
	return acl_eval_stage_common(ctx, 0, x, packed, enforced, now);
}

L_GLOBAL int acl_eval_stage_skb(struct __sk_buff *skb, struct pctx *x, __u32 packed, __u8 enforced, __u64 now)
{
	return acl_eval_stage_common(0, skb, x, packed, enforced, now);
}

#endif /* LAPIS_ACL_EVAL_H */

/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Sub-Gate 2.3 Enforcement Actions:
 *  - acl_remark_dscp_xdp / acl_remark_dscp_skb: DSCP remark with bpf_dynptr_slice_rdwr +
 *    mandatory bpf_dynptr_write writeback + RFC 1624 incremental IPv4 checksum (preserves ECN).
 *  - acl_build_reject_xdp: RFC 9293 TCP RST, RFC 792/1812 ICMPv4 Dest Unreachable (type 3 code 13),
 *    RFC 4443 ICMPv6 Dest Unreachable (type 1 code 1, up to 1232 B quote) using per-CPU scratch,
 *    preserving VLAN tags (m->l2_len) & 60 B minimum Ethernet frame, guarded by cross-slot
 *    acl_meters[8192] global + [8193..9216] per-src GCRA rate-limiters, with fail-safe fallback to XDP_DROP.
 *  - Enforce-only (ADR-07/08): callers MUST only invoke mutations/reject/redirect when (flags & F_ENFORCE).
 */
#ifndef LAPIS_ACL_ACTIONS_H
#define LAPIS_ACL_ACTIONS_H

#include "acl/eval.h"

static __always_inline __u16 acl_csum_fold(__u32 sum)
{
	sum = (sum & 0xFFFFU) + (sum >> 16);
	sum = (sum & 0xFFFFU) + (sum >> 16);
	return (__u16)(~sum);
}

static __always_inline __u32 acl_csum_add_fixed(const unsigned char *buf, __u32 even_len, __u32 sum)
{
#pragma clang loop unroll(full)
	for (__u32 i = 0; i < even_len; i += 2)
		sum += ((__u32)buf[i] << 8) | (__u32)buf[i + 1U];
	return sum;
}

struct acl_csum_reject_ctx {
	const struct pctx *x;
	__u32 len;
	__u32 sum;
};

static long acl_csum_reject_cb(__u32 idx, void *opaque)
{
	struct acl_csum_reject_ctx *c = opaque;
	__u32 i = idx << 1;
	if (i >= c->len || i >= LAPIS_ACL_REJECT_QUOTE_MAX)
		return 1;
	__u32 word = (__u32)c->x->acl_reject_buf[i] << 8;
	if (i + 1U < c->len && i + 1U < LAPIS_ACL_REJECT_QUOTE_MAX)
		word |= c->x->acl_reject_buf[i + 1U];
	c->sum += word;
	return 0;
}

/* RFC 1071 treats the absent low byte of an odd-length quote as zero. */
L_GLOBAL __u32 acl_csum_reject_buf(const struct pctx *x, __u32 len, __u32 sum)
{
	if (!x)
		return sum;
	if (len > LAPIS_ACL_REJECT_QUOTE_MAX)
		len = LAPIS_ACL_REJECT_QUOTE_MAX;
	struct acl_csum_reject_ctx cctx = { .x = x, .len = len, .sum = sum };
	bpf_loop((len + 1U) >> 1, acl_csum_reject_cb, &cctx, 0);
	return cctx.sum;
}

static __always_inline int acl_remark_dscp_dp(const struct bpf_dynptr *dp, struct pctx *x, __u8 dscp)
{
	if (!x || dscp > 63U)
		return 0;
	struct lapis_pkt_meta *m = &x->acl_meta;
	if (!m->l3_off)
		return 0;

	if (m->l3_proto == LAPIS_L3_IPV4) {
		unsigned char *ip = bpf_dynptr_slice_rdwr(dp, m->l3_off, x->acl_dyn_buf, 20);
		if (!ip)
			return -1;
		__u8 old_tos = ip[1];
		__u8 new_tos = (__u8)((dscp << 2) | (old_tos & 3U));
		if (new_tos != old_tos) {
			__u16 old16 = rd16(ip);
			ip[1] = new_tos;
			__u16 new16 = rd16(ip);
			__u16 old_csum = rd16(ip + 10);
			/* RFC 1624 incremental checksum update */
			__u32 sum = ((~(__u32)old_csum) & 0xFFFFU) +
			            ((~(__u32)old16) & 0xFFFFU) +
			            (__u32)new16;
			__u16 new_csum = acl_csum_fold(sum);
			ip[10] = (__u8)(new_csum >> 8);
			ip[11] = (__u8)(new_csum & 0xFFU);
			if (ip == x->acl_dyn_buf && bpf_dynptr_write(dp, m->l3_off, x->acl_dyn_buf, 20, 0))
				return -1;
			m->dscp_ecn = new_tos;
		}
		return 0;
	}

	if (m->l3_proto == LAPIS_L3_IPV6) {
		unsigned char *ip6 = bpf_dynptr_slice_rdwr(dp, m->l3_off, x->acl_dyn_buf, 4);
		if (!ip6)
			return -1;
		__u8 old_tc = (__u8)(((ip6[0] & 0x0FU) << 4) | (ip6[1] >> 4));
		__u8 new_tc = (__u8)((dscp << 2) | (old_tc & 3U));
		if (new_tc != old_tc) {
			ip6[0] = (__u8)((ip6[0] & 0xF0U) | (new_tc >> 4));
			ip6[1] = (__u8)((ip6[1] & 0x0FU) | ((new_tc & 0x0FU) << 4));
			if (ip6 == x->acl_dyn_buf && bpf_dynptr_write(dp, m->l3_off, x->acl_dyn_buf, 4, 0))
				return -1;
			m->dscp_ecn = new_tc;
		}
		return 0;
	}
	return 0;
}

L_GLOBAL int acl_remark_dscp_xdp(struct xdp_md *ctx, struct pctx *x, __u8 dscp)
{
	if (!ctx || !x || dscp > 63U)
		return 0;
	struct bpf_dynptr dp;
	if (bpf_dynptr_from_xdp(ctx, 0, &dp))
		return -1;
	return acl_remark_dscp_dp(&dp, x, dscp);
}

L_GLOBAL int acl_remark_dscp_skb(struct __sk_buff *skb, struct pctx *x, __u8 dscp)
{
	if (!skb || !x || dscp > 63U)
		return 0;
	struct bpf_dynptr dp;
	if (bpf_dynptr_from_skb(skb, 0, &dp))
		return -1;
	return acl_remark_dscp_dp(&dp, x, dscp);
}

static __always_inline __u32 acl_reject_fmix32(__u32 h)
{
	h ^= h >> 16;
	h *= 0x85EBCA6BU;
	h ^= h >> 13;
	h *= 0xC2B2AE35U;
	h ^= h >> 16;
	return h;
}

L_GLOBAL int acl_reject_rl_allow(const struct pctx *x, __u64 now)
{
	if (!x)
		return 0;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	/* A02-10: Check per-source bucket FIRST with seeded hash so a single attacker
	 * cannot drain the global REJECT token bucket or engineer Knuth collisions. */
	__u32 slot = x->policy_slot & 1U;
	const struct lapis_gen_bundle *b = bpf_map_lookup_elem(&cfg_bundles, &slot);
	__u32 seed = b ? L_READ_ONCE(b->cfg.seed) : 0x9E3779B9U;
	seed ^= (__u32)x->gen_id ^ (__u32)(x->gen_id >> 32);
	__u32 h = 0;
	if (m->l3_proto == LAPIS_L3_IPV4) {
		h = acl_reject_fmix32(m->src4 ^ seed);
	} else {
		__u32 a = acl_reject_fmix32(rd32(m->src6) ^ seed) ^
		          acl_reject_fmix32(rd32(m->src6 + 4) ^ (seed + 0x9E3779B9U)) ^
		          acl_reject_fmix32(rd32(m->src6 + 8) ^ (seed + 0x3C6EF372U)) ^
		          acl_reject_fmix32(rd32(m->src6 + 12) ^ (seed + 0xDAA66D2BU));
		h = acl_reject_fmix32(a);
	}
	__u32 sidx = LAPIS_ACL_METER_REJECT_SRC_OFF + (h & (LAPIS_ACL_METER_REJECT_SRC_N - 1U));
	struct lapis_acl_meters *sm = bpf_map_lookup_elem(&acl_meters, &sidx);
	if (!sm)
		return 0;
	__u64 sT = L_READ_ONCE(sm->rl_T_ns);
	__u64 stau = L_READ_ONCE(sm->rl_tau_ns);
	if (!sT) { sT = LAPIS_ACL_REJECT_SRC_T_NS; stau = LAPIS_ACL_REJECT_SRC_TAU_NS; }
	if (gcra_cas(&sm->rl_tat_ns, now, sT, stau) != 1)
		return 0;
	__u32 gidx = LAPIS_ACL_METER_REJECT_GLOBAL;
	struct lapis_acl_meters *gm = bpf_map_lookup_elem(&acl_meters, &gidx);
	if (!gm)
		return 0;
	__u64 gT = L_READ_ONCE(gm->rl_T_ns);
	__u64 gtau = L_READ_ONCE(gm->rl_tau_ns);
	if (!gT) { gT = LAPIS_ACL_REJECT_GLOB_T_NS; gtau = LAPIS_ACL_REJECT_GLOB_TAU_NS; }
	if (gcra_cas(&gm->rl_tat_ns, now, gT, gtau) != 1)
		return 0;
	return 1;
}

static __always_inline int acl_v6_is_zero_or_lo(const __u8 a[16])
{
	__u32 acc = rd32(a) | rd32(a + 4) | rd32(a + 8);
	if (acc) return 0;
	__u32 last = rd32(a + 12);
	return last == 0U || last == 1U;
}

static __always_inline int acl_v6_eq(const __u8 a[16], const __u8 b[16])
{
	__u32 diff = 0;
#pragma unroll
	for (int i = 0; i < 16; i += 4)
		diff |= rd32(a + i) ^ rd32(b + i);
	return diff == 0U;
}

static __always_inline void wr16(unsigned char *p, __u16 v)
{
	p[0] = (__u8)(v >> 8);
	p[1] = (__u8)(v & 0xFFU);
}

static __always_inline void wr32(unsigned char *p, __u32 v)
{
	p[0] = (__u8)(v >> 24);
	p[1] = (__u8)((v >> 16) & 0xFFU);
	p[2] = (__u8)((v >> 8) & 0xFFU);
	p[3] = (__u8)(v & 0xFFU);
}

L_GLOBAL int acl_reject_guards_ok(const struct pctx *x)
{
	if (!x)
		return 0;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	/* Mandatory fallback-to-DROP guards (RFC 792/1122/1812/4443/9293). */
	if (m->meta_flags & (LAPIS_META_F_MPLS_PRESENT | LAPIS_META_F_PBB_PRESENT))
		return 0;
	if ((m->frag_bits & LAPIS_FRAG_ISF) && !(m->frag_bits & LAPIS_FRAG_FF))
		return 0;
	if (m->l4_off == 0 || (m->l3_proto != LAPIS_L3_IPV4 && m->l3_proto != LAPIS_L3_IPV6))
		return 0;
	if (m->l2_len < 14U || m->l2_len > 22U || m->l3_off != m->l2_len)
		return 0;
	if ((m->dmac[0] & 1U) || (m->smac[0] & 1U)) /* L2 broadcast/multicast DMAC or SMAC */
		return 0;

	if (m->l3_proto == LAPIS_L3_IPV4) {
		__u8 s0 = ((const __u8 *)&m->src4)[0];
		__u8 d0 = ((const __u8 *)&m->dst4)[0];
		if (!m->src4 || !m->dst4 || m->src4 == m->dst4 || m->dst4 == 0xFFFFFFFFU ||
		    s0 >= 224U || d0 >= 224U || s0 == 0 || d0 == 0 || s0 == 127U || d0 == 127U)
			return 0;
		if (m->l4_proto == 1 &&
		    (m->icmp_type == 3 || m->icmp_type == 4 || m->icmp_type == 5 ||
		     m->icmp_type == 11 || m->icmp_type == 12))
			return 0;
	} else {
		/* A02-12: also block IPv4-mapped IPv6 addresses (::ffff:0:0/96) from REJECT. */
		int src_v4m = ((rd32(m->src6) | rd32(m->src6 + 4)) == 0U && rd32(m->src6 + 8) == 0x0000FFFFU);
		int dst_v4m = ((rd32(m->dst6) | rd32(m->dst6 + 4)) == 0U && rd32(m->dst6 + 8) == 0x0000FFFFU);
		if (m->src6[0] == 0xFFU || m->dst6[0] == 0xFFU ||
		    acl_v6_is_zero_or_lo(m->src6) || acl_v6_is_zero_or_lo(m->dst6) ||
		    src_v4m || dst_v4m || acl_v6_eq(m->src6, m->dst6))
			return 0;
		if (m->l4_proto == 58 && (m->icmp_type < 128U || m->icmp_type == 137U))
			return 0;
	}
	if (m->l4_proto == 6 && (m->tcp_flags & 0x04U)) /* RFC 9293: never RST a RST */
		return 0;
	return 1;
}

L_GLOBAL int acl_build_reject_xdp(struct xdp_md *ctx, struct pctx *x, __u64 now,
                                  int local_icmp_source)
{
	if (!ctx || !x)
		return XDP_DROP;
	const struct lapis_pkt_meta *m = &x->acl_meta;
	if (m->l4_proto != 6 && !local_icmp_source)
		return XDP_DROP;
	if (!acl_reject_guards_ok(x) || !acl_reject_rl_allow(x, now))
		return XDP_DROP;

	struct bpf_dynptr dp;
	if (bpf_dynptr_from_xdp(ctx, 0, &dp))
		return XDP_DROP;

	__u32 l2_len = m->l2_len;
	__u32 orig_wire = m->pkt_len;
	if (orig_wire < l2_len + 20U)
		return XDP_DROP;

	/* Prepare swapped Ethernet MAC header (12 B); VLAN tags [12..l2_len-1] remain untouched! */
	unsigned char mac12[12];
	__builtin_memcpy(mac12, m->smac, 6);
	__builtin_memcpy(mac12 + 6, m->dmac, 6);

	/* ---- Path A: TCP -> RFC 9293 TCP RST (IPv4 or IPv6) ---- */
	if (m->l4_proto == 6) {
		unsigned char tcp_in[20];
		if (bpf_dynptr_read(tcp_in, 20, &dp, m->l4_off, 0))
			return XDP_DROP;
		__u32 orig_seq = rd32(tcp_in + 4);
		__u32 orig_ack = rd32(tcp_in + 8);
		__u32 tcp_hlen = (__u32)m->tcp_doff * 4U;
		if (tcp_hlen < 20U) tcp_hlen = 20U;
		__u32 seg_len = 0;
		if (m->l3_proto == LAPIS_L3_IPV4) {
			unsigned char ip4_hdr[4];
			if (bpf_dynptr_read(ip4_hdr, 4, &dp, m->l3_off, 0))
				return XDP_DROP;
			__u32 ip_tot = rd16(ip4_hdr + 2);
			__u32 hdrs = (__u32)m->ihl + tcp_hlen;
			if (ip_tot > hdrs) seg_len = ip_tot - hdrs;
		} else {
			unsigned char ip6_hdr[6];
			if (bpf_dynptr_read(ip6_hdr, 6, &dp, m->l3_off, 0))
				return XDP_DROP;
			__u32 ip6_pl = rd16(ip6_hdr + 4);
			__u32 ext_len = (m->l4_off >= m->l3_off + 40U) ? (m->l4_off - (m->l3_off + 40U)) : 0U;
			if (ip6_pl > ext_len + tcp_hlen) seg_len = ip6_pl - ext_len - tcp_hlen;
		}
		if (m->tcp_flags & 0x02U) seg_len++; /* SYN */
		if (m->tcp_flags & 0x01U) seg_len++; /* FIN */

		__u32 rst_seq, rst_ack;
		__u8 rst_flags;
		if (m->tcp_flags & 0x10U) { /* ACK set -> RST with seq=orig_ack */
			rst_seq = orig_ack;
			rst_ack = 0;
			rst_flags = 0x04U;
		} else { /* no ACK -> RST|ACK with ack=orig_seq+seg_len */
			rst_seq = 0;
			rst_ack = orig_seq + seg_len;
			rst_flags = 0x14U;
		}

		__u32 l3_sz = (m->l3_proto == LAPIS_L3_IPV4) ? 20U : 40U;
		__u32 pkt_end = l2_len + l3_sz + 20U;
		__u32 target_len = pkt_end < 60U ? 60U : pkt_end;
		if (bpf_xdp_adjust_tail(ctx, (int)target_len - (int)orig_wire))
			return XDP_DROP;
		if (bpf_dynptr_from_xdp(ctx, 0, &dp))
			return XDP_DROP;
		if (bpf_dynptr_write(&dp, 0, mac12, 12, 0))
			return XDP_DROP;

		unsigned char tcp_out[20];
		__builtin_memset(tcp_out, 0, sizeof(tcp_out));
		wr16(tcp_out, m->dport);
		wr16(tcp_out + 2, m->sport);
		wr32(tcp_out + 4, rst_seq);
		wr32(tcp_out + 8, rst_ack);
		tcp_out[12] = 0x50U;
		tcp_out[13] = rst_flags;

		if (m->l3_proto == LAPIS_L3_IPV4) {
			unsigned char ip_out[20];
			__builtin_memset(ip_out, 0, sizeof(ip_out));
			ip_out[0] = 0x45U;
			wr16(ip_out + 2, 40U);
			ip_out[6] = 0x40U; /* DF */
			ip_out[8] = 64U;
			ip_out[9] = 6U;
			__builtin_memcpy(ip_out + 12, &m->dst4, 4);
			__builtin_memcpy(ip_out + 16, &m->src4, 4);
			wr16(ip_out + 10, acl_csum_fold(acl_csum_add_fixed(ip_out, 20, 0)));

			__u32 psum = acl_csum_add_fixed(ip_out + 12, 8, 6U + 20U);
			psum = acl_csum_add_fixed(tcp_out, 20, psum);
			wr16(tcp_out + 16, acl_csum_fold(psum));

			if (bpf_dynptr_write(&dp, l2_len, ip_out, 20, 0) ||
			    bpf_dynptr_write(&dp, l2_len + 20U, tcp_out, 20, 0))
				return XDP_DROP;
		} else {
			unsigned char ip6_out[40];
			__builtin_memset(ip6_out, 0, sizeof(ip6_out));
			ip6_out[0] = 0x60U;
			wr16(ip6_out + 4, 20U);
			ip6_out[6] = 6U;
			ip6_out[7] = 64U;
			__builtin_memcpy(ip6_out + 8, m->dst6, 16);
			__builtin_memcpy(ip6_out + 24, m->src6, 16);

			__u32 psum = acl_csum_add_fixed(ip6_out + 8, 32, 6U + 20U);
			psum = acl_csum_add_fixed(tcp_out, 20, psum);
			wr16(tcp_out + 16, acl_csum_fold(psum));

			if (bpf_dynptr_write(&dp, l2_len, ip6_out, 40, 0) ||
			    bpf_dynptr_write(&dp, l2_len + 40U, tcp_out, 20, 0))
				return XDP_DROP;
		}
		if (target_len > pkt_end) {
			unsigned char zpad[8] = {};
			__u32 pad_len = target_len - pkt_end;
			if (pad_len > 8U) pad_len = 8U;
			barrier_var(pad_len);
			if (pad_len < 1U) pad_len = 8U;
			barrier_var(pad_len);
			(void)bpf_dynptr_write(&dp, pkt_end, zpad, pad_len, 0);
		}
		return XDP_TX;
	}

	/* ---- Path B: IPv4 non-TCP -> RFC 792/1812 ICMPv4 Dest Unreachable (Type 3, Code 13) ---- */
	if (m->l3_proto == LAPIS_L3_IPV4) {
		__u32 avail = orig_wire - l2_len;
		unsigned char ip4_len_hdr[4];
		if (bpf_dynptr_read(ip4_len_hdr, 4, &dp, l2_len, 0) == 0) {
			__u32 ip4_tot = rd16(ip4_len_hdr + 2);
			if (ip4_tot >= 20U && ip4_tot < avail)
				avail = ip4_tot;
		}
		__u32 qlen = (__u32)m->ihl + 8U;
		if (qlen > avail) qlen = avail;
		if (qlen < 20U) return XDP_DROP;
		if (qlen > 68U) qlen = 68U;
		barrier_var(qlen);

		if (bpf_dynptr_read(x->acl_reject_buf, qlen, &dp, l2_len, 0))
			return XDP_DROP;

		__u32 ip_tot = 20U + 8U + qlen;
		__u32 pkt_end = l2_len + ip_tot;
		__u32 target_len = pkt_end < 60U ? 60U : pkt_end;
		if (bpf_xdp_adjust_tail(ctx, (int)target_len - (int)orig_wire))
			return XDP_DROP;
		if (bpf_dynptr_from_xdp(ctx, 0, &dp))
			return XDP_DROP;
		if (bpf_dynptr_write(&dp, 0, mac12, 12, 0))
			return XDP_DROP;

		unsigned char ip_out[20];
		__builtin_memset(ip_out, 0, sizeof(ip_out));
		ip_out[0] = 0x45U;
		wr16(ip_out + 2, (__u16)ip_tot);
		ip_out[6] = 0x40U;
		ip_out[8] = 64U;
		ip_out[9] = 1U;
		__builtin_memcpy(ip_out + 12, &m->dst4, 4);
		__builtin_memcpy(ip_out + 16, &m->src4, 4);
		wr16(ip_out + 10, acl_csum_fold(acl_csum_add_fixed(ip_out, 20, 0)));

		unsigned char icmp_out[8] = { 3U, 13U, 0, 0, 0, 0, 0, 0 };
		__u32 isum = acl_csum_add_fixed(icmp_out, 8, 0);
		isum = acl_csum_reject_buf(x, qlen, isum);
		wr16(icmp_out + 2, acl_csum_fold(isum));

		if (qlen > 68U) return XDP_DROP;
		barrier_var(qlen);
		if (qlen < 20U) return XDP_DROP;
		if (bpf_dynptr_write(&dp, l2_len, ip_out, 20, 0) ||
		    bpf_dynptr_write(&dp, l2_len + 20U, icmp_out, 8, 0) ||
		    bpf_dynptr_write(&dp, l2_len + 28U, x->acl_reject_buf, qlen, 0))
			return XDP_DROP;
		return XDP_TX;
	}

	/* ---- Path C: IPv6 non-TCP -> RFC 4443 ICMPv6 Dest Unreachable (Type 1, Code 1, <=128 B quote) ---- */
	__u32 avail6 = orig_wire - l2_len;
	unsigned char ip6_len_hdr[6];
	if (bpf_dynptr_read(ip6_len_hdr, 6, &dp, l2_len, 0) == 0) {
		__u32 ip6_pl = rd16(ip6_len_hdr + 4);
		if (!ip6_pl)
			avail6 = 40U;
		else if (40U + ip6_pl < avail6)
			avail6 = 40U + ip6_pl;
	}
	__u32 qlen6 = avail6 > LAPIS_ACL_REJECT_QUOTE_MAX ? LAPIS_ACL_REJECT_QUOTE_MAX : avail6;
	if (qlen6 < 40U)
		return XDP_DROP;
	barrier_var(qlen6);

	if (bpf_dynptr_read(x->acl_reject_buf, qlen6, &dp, l2_len, 0))
		return XDP_DROP;

	__u32 icmp6_len = 8U + qlen6;
	__u32 target_len6 = l2_len + 40U + icmp6_len;
	if (bpf_xdp_adjust_tail(ctx, (int)target_len6 - (int)orig_wire))
		return XDP_DROP;
	if (bpf_dynptr_from_xdp(ctx, 0, &dp))
		return XDP_DROP;
	if (bpf_dynptr_write(&dp, 0, mac12, 12, 0))
		return XDP_DROP;

	unsigned char ip6_out[40];
	__builtin_memset(ip6_out, 0, sizeof(ip6_out));
	ip6_out[0] = 0x60U;
	wr16(ip6_out + 4, (__u16)icmp6_len);
	ip6_out[6] = 58U;
	ip6_out[7] = 64U;
	__builtin_memcpy(ip6_out + 8, m->dst6, 16);
	__builtin_memcpy(ip6_out + 24, m->src6, 16);

	unsigned char icmp6_out[8] = { 1U, 1U, 0, 0, 0, 0, 0, 0 };
	__u32 c6 = acl_csum_add_fixed(ip6_out + 8, 32, 58U + icmp6_len);
	c6 = acl_csum_add_fixed(icmp6_out, 8, c6);
	c6 = acl_csum_reject_buf(x, qlen6, c6);
	wr16(icmp6_out + 2, acl_csum_fold(c6));

	if (qlen6 > LAPIS_ACL_REJECT_QUOTE_MAX) return XDP_DROP;
	barrier_var(qlen6);
	if (qlen6 < 40U) return XDP_DROP;
	if (bpf_dynptr_write(&dp, l2_len, ip6_out, 40, 0) ||
	    bpf_dynptr_write(&dp, l2_len + 40U, icmp6_out, 8, 0) ||
	    bpf_dynptr_write(&dp, l2_len + 48U, x->acl_reject_buf, qlen6, 0))
		return XDP_DROP;
	return XDP_TX;
}

#endif /* LAPIS_ACL_ACTIONS_H */

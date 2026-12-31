/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Unified Dynptr Packet Metadata Parser (Sub-Gate 2.1).
 *
 * Security & Verifier Guarantees:
 *  - Single unified dynptr parser shared between BPF (__BPF__) and host emulation (100% parity).
 *  - Always zeroes x->acl_meta explicitly (closes per-CPU scratch stale-state leak).
 *  - Uses bpf_dynptr_from_xdp()/bpf_dynptr_from_skb() + bpf_dynptr_slice() from L2 onward
 *    (closes short linear-head xdp.frags / non-linear skb parser-differential bypass).
 *  - VLAN offload (including priority-tagged VID=0 via LAPIS_META_F_VLAN_PRESENT) + QinQ,
 *    IEEE 802.1ah PBB (0x88E7, 24-bit I-SID, keeps B-MAC), and MPLS (0x8847/0x8848, <= 4 LSEs).
 *  - IPv4: rejects tot_len < ihl or tot_len > wire_len - l3_off (tot_len == 0 tolerated ONLY
 *    on EGRESS with GSO); RFC 9899 §3.5 df/isf/ff/lf; RFC 1858/3128 tiny/overlap guard.
 *  - IPv6: bounded extension-header loop (<= 6), full 32-bit Frag ID (RFC 8200 §4.5),
 *    RFC 5095 RH0 & RFC 7112 split-header guard.
 *  - Separates malformed/truncated frames (return -1 -> fail-closed) from valid non-IP frames
 *    (L3_ARP, L3_OTHER -> return 1).
 *  - Guards L4 pre-lookups against non-initial fragments (ISF && !FF) and missing L4 (l4_off == 0).
 */
#ifndef LAPIS_ACL_PARSE_H
#define LAPIS_ACL_PARSE_H

#include "proto/common.h"

#ifdef __BPF__
extern int bpf_dynptr_from_xdp(struct xdp_md *x, __u64 flags, struct bpf_dynptr *ptr) __ksym;
extern int bpf_dynptr_from_skb(struct __sk_buff *s, __u64 flags, struct bpf_dynptr *ptr) __ksym;
extern void *bpf_dynptr_slice(const struct bpf_dynptr *ptr, __u32 offset,
                              void *buffer, __u32 buffer__szk) __ksym;
extern void *bpf_dynptr_slice_rdwr(const struct bpf_dynptr *ptr, __u32 offset,
                                   void *buffer, __u32 buffer__szk) __ksym;
#endif

static __always_inline int acl_is_v6_ext(__u8 nh)
{
	return nh == 0 || nh == 43 || nh == 44 || nh == 50 || nh == 51 || nh == 60 || nh == 135;
}

static __always_inline __u16 acl_v6_ext_bit(__u8 nh)
{
	switch (nh) {
	case 0:   return LAPIS_V6EXT_HOP_BY_HOP;
	case 43:  return LAPIS_V6EXT_ROUTING;
	case 44:  return LAPIS_V6EXT_FRAGMENT;
	case 50:  return LAPIS_V6EXT_ESP;
	case 51:  return LAPIS_V6EXT_AH;
	case 60:  return LAPIS_V6EXT_DEST_OPTS;
	case 135: return LAPIS_V6EXT_MOBILITY;
	default:  return 0;
	}
}

struct acl_v6_ext_state {
	struct pctx *x;
	__u32 l3_off;
	__u32 off;
	__u32 rem;
	__u16 ext_mask;
	__u8 next;
	__u8 fbits;
	__u8 nonfirst;
	__u8 dest_opts_cnt;
	__u8 stop_encrypted;
	__u8 pad0;
};

static __always_inline long acl_v6_ext_step(__u32 idx, const struct bpf_dynptr *dptr,
                                            struct acl_v6_ext_state *s)
{
	struct pctx *x = s->x;
	struct lapis_pkt_meta *m = &x->acl_meta;
	__u8 next = s->next;
	if (!acl_is_v6_ext(next))
		return 1;
	if (next == 0 && idx > 0) {
		/* Hop-by-Hop Options only allowed immediately after IPv6 base header (RFC 8200 §4.1). */
		s->fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	__u16 bit = acl_v6_ext_bit(next);
	/* A11-3 (RFC 8200 §4.1): reject duplicate extension headers (DestOpts allowed at most twice). */
	if (next == 60) {
		if (s->dest_opts_cnt >= 2) {
			s->fbits |= LAPIS_FRAG_SPLIT;
			return 1;
		}
		s->dest_opts_cnt++;
	} else if (s->ext_mask & bit) {
		s->fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	s->ext_mask |= bit;
	if (next == 50) {
		/* ESP payload is encrypted; stop parsing upper headers cleanly. */
		s->stop_encrypted = 1;
		return 1;
	}
	if (s->rem < 8U) {
		s->fbits |= LAPIS_FRAG_SPLIT; /* truncated / RFC 7112 split header chain */
		return 1;
	}
	const unsigned char *ext = bpf_dynptr_slice(dptr, s->off, x->acl_dyn_buf, 8);
	if (!ext) {
		s->fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	__u8 nh = ext[0];
	__u32 step = 8U;
	if (next == 43 && ext[2] == 0) {
		/* RFC 5095 deprecates Routing Header Type 0 -> fail-closed. */
		s->fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	if (next == 44) {
		/* RFC 8200 §4.5 Fragment Header (8 B) with full 32-bit Identification. */
		__u16 fr = rd16(ext + 2);
		__u32 frag_off = (fr & 0xFFF8U) >> 3;
		__u32 mf = fr & 1U;
		m->ip_id = rd32(ext + 4);
		/* RFC 6946: atomic fragments (frag_off==0 && mf==0) are NOT marked ISF. */
		if (frag_off || mf) {
			__u8 fb = s->fbits | LAPIS_FRAG_ISF;
			if (!frag_off && mf)
				fb |= LAPIS_FRAG_FF;
			else if (frag_off && !mf)
				fb |= LAPIS_FRAG_LF;
			if (frag_off)
				s->nonfirst = 1;
			/* A11-4 (RFC 5722 / 8200 §4.5): include unfragmentable ext headers in reassembly
			 * overflow check, flag overlap start==8, non-8B non-final, and 0-len final frag. */
			__u32 frag_pay = s->rem > 8U ? s->rem - 8U : 0U;
			__u32 unfrag_ext = s->off >= s->l3_off + 40U ? (s->off - (s->l3_off + 40U)) : 0U;
			__u32 bad_frag = (frag_off == 1U) |
			                 ((frag_off != 0U) & ((unfrag_ext + frag_off * 8U + frag_pay) > 65535U)) |
			                 ((mf != 0U) & ((frag_pay == 0U) | ((frag_pay & 7U) != 0U))) |
			                 ((frag_off != 0U) & (mf == 0U) & (frag_pay == 0U));
			fb |= bad_frag ? LAPIS_FRAG_TINY : 0U;
			s->fbits = fb;
		}
		step = 8U;
	} else if (next == 51) {
		/* RFC 4302 §3.3.3.2.1: IPv6 AH length must be 8-byte aligned and >= 16 bytes. */
		step = ((__u32)ext[1] + 2U) * 4U;
		if (step < 16U || (step & 7U) != 0U) {
			s->fbits |= LAPIS_FRAG_SPLIT;
			return 1;
		}
	} else {
		step = ((__u32)ext[1] + 1U) * 8U;
	}
	if (step > s->rem) {
		s->fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	if (nh == 0) {
		/* Hop-by-Hop Options cannot follow any extension header (RFC 8200 §4.1). */
		s->fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	s->next = nh;
	s->off += step;
	s->rem -= step;
	return s->nonfirst ? 1 : 0;
}

struct acl_v6_ext_xdp_ctx {
	struct xdp_md *ctx;
	struct acl_v6_ext_state st;
};

struct acl_v6_ext_skb_ctx {
	struct __sk_buff *skb;
	struct acl_v6_ext_state st;
};

static long acl_v6_ext_xdp_cb(__u32 idx, void *opaque)
{
	struct acl_v6_ext_xdp_ctx *c = opaque;
	struct bpf_dynptr dp;
	if (bpf_dynptr_from_xdp(c->ctx, 0, &dp)) {
		c->st.fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	return acl_v6_ext_step(idx, &dp, &c->st);
}

static long acl_v6_ext_skb_cb(__u32 idx, void *opaque)
{
	struct acl_v6_ext_skb_ctx *c = opaque;
	struct bpf_dynptr dp;
	if (bpf_dynptr_from_skb(c->skb, 0, &dp)) {
		c->st.fbits |= LAPIS_FRAG_SPLIT;
		return 1;
	}
	return acl_v6_ext_step(idx, &dp, &c->st);
}

static __always_inline int acl_parse_ipv6_dynptr(const struct bpf_dynptr *dptr,
                                                 struct xdp_md *xdp_ctx,
                                                 struct __sk_buff *skb_ctx,
                                                 __u32 l3_off,
                                                 __u32 wire_len, __u8 dir, struct pctx *x)
{
	struct lapis_pkt_meta *m = &x->acl_meta;
	const unsigned char *ip6 = bpf_dynptr_slice(dptr, l3_off, x->acl_dyn_buf, 40);
	if (!ip6)
		return -1;
	if ((ip6[0] >> 4) != 6)
		return -1;

	__u32 vtcfl = rd32(ip6);
	m->l3_proto = LAPIS_L3_IPV6;
	m->dscp_ecn = (__u8)((vtcfl >> 20) & 0xFFU);
	m->ipv6_flow_label = vtcfl & 0x000FFFFFU;
	m->ttl = ip6[7];
	__u8 next = ip6[6];
	__u32 pay_len = rd16(ip6 + 4);
	__builtin_memcpy(m->src6, ip6 + 8, 16);
	__builtin_memcpy(m->dst6, ip6 + 24, 16);

	if (wire_len < l3_off + 40U)
		return -1;
	__u32 rem_wire = wire_len - l3_off - 40U;
	if (pay_len == 0 && next != 59) {
		/* Tolerate pay_len == 0 ONLY on EGRESS with GSO (BIG TCP / TSO offload). */
		if (dir == LAPIS_ACL_DIR_EGRESS && (m->meta_flags & LAPIS_META_F_GSO))
			pay_len = rem_wire;
		else
			return -1;
	} else if (pay_len > rem_wire) {
		return -1;
	}

	__u32 off = l3_off + 40U;
	__u32 rem = pay_len;
	__u16 ext_mask = 0;
	__u8 fbits = 0;
	int nonfirst = 0;
	int stop_encrypted = 0;

	if (acl_is_v6_ext(next)) {
		if (xdp_ctx) {
			struct acl_v6_ext_xdp_ctx ec = {
				.ctx = xdp_ctx,
				.st = { .x = x, .l3_off = l3_off, .off = off, .rem = rem, .next = next },
			};
			bpf_loop(LAPIS_ACL_V6_EXT_MAX, acl_v6_ext_xdp_cb, &ec, 0);
			off = ec.st.off;
			rem = ec.st.rem;
			ext_mask = ec.st.ext_mask;
			next = ec.st.next;
			fbits = ec.st.fbits;
			nonfirst = ec.st.nonfirst;
			stop_encrypted = ec.st.stop_encrypted;
		} else if (skb_ctx) {
			struct acl_v6_ext_skb_ctx ec = {
				.skb = skb_ctx,
				.st = { .x = x, .l3_off = l3_off, .off = off, .rem = rem, .next = next },
			};
			bpf_loop(LAPIS_ACL_V6_EXT_MAX, acl_v6_ext_skb_cb, &ec, 0);
			off = ec.st.off;
			rem = ec.st.rem;
			ext_mask = ec.st.ext_mask;
			next = ec.st.next;
			fbits = ec.st.fbits;
			nonfirst = ec.st.nonfirst;
			stop_encrypted = ec.st.stop_encrypted;
		}
	}

	if (!(fbits & LAPIS_FRAG_SPLIT) && !nonfirst && !stop_encrypted && acl_is_v6_ext(next)) {
		/* Exceeded max 6 IPv6 extension headers -> fail-closed anti-evasion (RFC 7112). */
		ext_mask |= LAPIS_V6EXT_OVERFLOW;
		fbits |= LAPIS_FRAG_SPLIT;
	}

	m->ipv6_ext_mask = ext_mask;
	m->frag_bits = fbits;
	m->l4_proto = next;

	if (nonfirst || stop_encrypted || (fbits & LAPIS_FRAG_SPLIT))
		return 1; /* l4_off remains 0 -> L4 matchers fail-safe */

	if (next == 6) {
		const unsigned char *tcp = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 20);
		if (!tcp || rem < 20U) {
			if (fbits & LAPIS_FRAG_FF) {
				m->frag_bits |= LAPIS_FRAG_SPLIT; /* RFC 7112: first fragment omits TCP header */
				return 1;
			}
			return -1;
		}
		__u8 doff = (__u8)(tcp[12] >> 4);
		if (doff < 5U || (__u32)doff * 4U > rem)
			return -1;
		m->l4_off = (__u16)off;
		m->sport = rd16(tcp);
		m->dport = rd16(tcp + 2);
		m->tcp_doff = doff;
		m->tcp_flags = tcp[13];
		m->tcp_win = rd16(tcp + 14);
		m->tcp_ack = rd32(tcp + 8);
		m->payload_off = (__u16)(off + (__u32)doff * 4U);
	} else if (next == 17) {
		const unsigned char *udp = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 8);
		if (!udp || rem < 8U) {
			if (fbits & LAPIS_FRAG_FF) {
				m->frag_bits |= LAPIS_FRAG_SPLIT; /* RFC 7112: first fragment omits UDP header */
				return 1;
			}
			return -1;
		}
		/* A11-7: validate UDP header length (RFC 768 / parity with DDoS parser). */
		__u16 uh_len = rd16(udp + 4);
		if (uh_len < 8U || (!(fbits & LAPIS_FRAG_FF) && !(m->meta_flags & LAPIS_META_F_GSO) && (__u32)uh_len > rem))
			return -1;
		m->l4_off = (__u16)off;
		m->sport = rd16(udp);
		m->dport = rd16(udp + 2);
		m->payload_off = (__u16)(off + 8U);
	} else if (next == 58) {
		const unsigned char *ic6 = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 8);
		if (!ic6 || rem < 8U) {
			if (fbits & LAPIS_FRAG_FF) {
				m->frag_bits |= LAPIS_FRAG_SPLIT;
				return 1;
			}
			return -1;
		}
		m->l4_off = (__u16)off;
		m->icmp_type = ic6[0];
		m->icmp_code = ic6[1];
		m->icmp_rest = rd32(ic6 + 4);
		m->payload_off = (__u16)(off + 8U);
	} else {
		m->l4_off = (__u16)off;
		m->payload_off = (__u16)off;
	}
	return 1;
}

struct acl_v4_opt_ctx {
	const struct bpf_dynptr *dptr;
	struct pctx *x;
	__u32 ip_off;
	__u32 opt_off;
	__u32 ihl;
	int err;
};

static long acl_v4_opt_cb(__u32 index, void *ctx)
{
	(void)index;
	struct acl_v4_opt_ctx *c = (struct acl_v4_opt_ctx *)ctx;
	if (c->opt_off >= c->ihl || c->opt_off >= 60U)
		return 1;
	const unsigned char *op1 = bpf_dynptr_slice(c->dptr, c->ip_off + c->opt_off, c->x->acl_dyn_buf, 1);
	if (!op1) {
		c->err = 1;
		return 1;
	}
	__u8 kind = op1[0];
	if (kind == 0U)
		return 1; /* EOL */
	if (kind == 1U) {
		c->opt_off += 1U;
		return 0; /* NOP */
	}
	/* RFC 7126: reject IPv4 Loose/Strict Source Routing options (LSRR 0x83, SSRR 0x89). */
	if (kind == 0x83U || kind == 0x89U || c->opt_off + 2U > c->ihl) {
		c->err = 1;
		return 1;
	}
	const unsigned char *op2 = bpf_dynptr_slice(c->dptr, c->ip_off + c->opt_off, c->x->acl_dyn_buf, 2);
	if (!op2) {
		c->err = 1;
		return 1;
	}
	__u8 olen = op2[1];
	if (olen < 2U || c->opt_off + (__u32)olen > c->ihl) {
		c->err = 1;
		return 1;
	}
	c->opt_off += (__u32)olen;
	return 0;
}

static __always_inline int acl_parse_ipv4_dynptr(const struct bpf_dynptr *dptr, __u32 off,
                                                 __u32 wire_len, __u8 dir, struct pctx *x)
{
	struct lapis_pkt_meta *m = &x->acl_meta;
	const unsigned char *ip = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 20);
	if (!ip)
		return -1;
	if ((ip[0] >> 4) != 4)
		return -1;
	__u32 ihl = (__u32)(ip[0] & 0x0FU) * 4U;
	if (ihl < 20U || wire_len < off + ihl)
		return -1;

	__u32 rem_wire = wire_len - off;
	__u32 total = rd16(ip + 2);
	if (total == 0U) {
		/* total == 0 tolerated ONLY on EGRESS with GSO (TSO/UFO offload). */
		if (dir == LAPIS_ACL_DIR_EGRESS && (m->meta_flags & LAPIS_META_F_GSO))
			total = rem_wire;
		else
			return -1;
	} else if (total < ihl || total > rem_wire) {
		return -1;
	}
	__u32 ip_pl = total - ihl;

	m->l3_proto = LAPIS_L3_IPV4;
	m->dscp_ecn = ip[1];
	m->ip_id = (__u32)rd16(ip + 4);
	m->ttl = ip[8];
	m->l4_proto = ip[9];
	m->ihl = (__u8)ihl;
	__builtin_memcpy(&m->src4, ip + 12, 4);
	__builtin_memcpy(&m->dst4, ip + 16, 4);

	__u16 fr = rd16(ip + 6);
	__u32 frag_off = fr & 0x1FFFU;
	__u32 mf = !!(fr & 0x2000U);
	/* RFC 791 / RFC 3514: reject reserved/evil bit, illegal DF+frag, and non-final frag not 8B-aligned. */
	if (fr & 0x8000U)
		return -1;
	if ((fr & 0x4000U) && (frag_off || mf))
		return -1;
	if (mf && (!ip_pl || (ip_pl & 7U)))
		return -1;

	/* Parity with include/lapis/net/ipv4.h (RFC 7126): reject LSRR/SSRR & malformed IPv4 options. */
	if (ihl > 20U) {
		struct acl_v4_opt_ctx opt_ctx = {
			.dptr = dptr,
			.x = x,
			.ip_off = off,
			.opt_off = 20U,
			.ihl = ihl,
			.err = 0,
		};
		bpf_loop(40, acl_v4_opt_cb, &opt_ctx, 0);
		if (opt_ctx.err)
			return -1;
	}
	__u8 fbits = 0;
	if (fr & 0x4000U)
		fbits |= LAPIS_FRAG_DF;
	if (frag_off || mf) {
		fbits |= LAPIS_FRAG_ISF;
		if (!frag_off && mf)
			fbits |= LAPIS_FRAG_FF;
		else if (frag_off && !mf)
			fbits |= LAPIS_FRAG_LF;

		/* RFC 1858 / RFC 3128 tiny, overlapping, & 0-length final fragment guards. */
		if (frag_off && ((frag_off * 8U + total > 65535U) || (!mf && ip_pl == 0U)))
			fbits |= LAPIS_FRAG_TINY;
		if (m->l4_proto == 6 && (frag_off == 1U || (!frag_off && mf && ip_pl < 20U)))
			fbits |= LAPIS_FRAG_TINY;
		if (m->l4_proto == 17 && (!frag_off && mf && ip_pl < 8U))
			fbits |= LAPIS_FRAG_TINY;
		/* PARSE-AUD-06: Reject all fragmented IPv4 ICMP in parity with DDoS ipv4.h:126. */
		if (m->l4_proto == 1 && (frag_off || mf))
			fbits |= LAPIS_FRAG_TINY;
	}
	m->frag_bits = fbits;

	if (frag_off)
		return 1; /* Non-initial fragment has no L4 header; l4_off stays 0. */

	__u32 l4_off = off + ihl;
	if (m->l4_proto == 6) {
		const unsigned char *tcp = bpf_dynptr_slice(dptr, l4_off, x->acl_dyn_buf, 20);
		if (!tcp || ip_pl < 20U)
			return (fbits & LAPIS_FRAG_FF) ? 1 : -1;
		__u8 doff = (__u8)(tcp[12] >> 4);
		if (doff < 5U || (__u32)doff * 4U > ip_pl)
			return -1;
		m->l4_off = (__u16)l4_off;
		m->sport = rd16(tcp);
		m->dport = rd16(tcp + 2);
		m->tcp_doff = doff;
		m->tcp_flags = tcp[13];
		m->tcp_win = rd16(tcp + 14);
		m->tcp_ack = rd32(tcp + 8);
		m->payload_off = (__u16)(l4_off + (__u32)doff * 4U);
	} else if (m->l4_proto == 17) {
		const unsigned char *udp = bpf_dynptr_slice(dptr, l4_off, x->acl_dyn_buf, 8);
		if (!udp || ip_pl < 8U)
			return (fbits & LAPIS_FRAG_FF) ? 1 : -1;
		/* A11-7: validate UDP header length (RFC 768 / parity with DDoS parser). */
		__u16 uh_len = rd16(udp + 4);
		if (uh_len < 8U || (!(fbits & LAPIS_FRAG_FF) && !(m->meta_flags & LAPIS_META_F_GSO) && (__u32)uh_len > ip_pl))
			return -1;
		m->l4_off = (__u16)l4_off;
		m->sport = rd16(udp);
		m->dport = rd16(udp + 2);
		m->payload_off = (__u16)(l4_off + 8U);
	} else if (m->l4_proto == 1) {
		const unsigned char *icmp = bpf_dynptr_slice(dptr, l4_off, x->acl_dyn_buf, 8);
		if (!icmp || ip_pl < 8U)
			return (fbits & LAPIS_FRAG_FF) ? 1 : -1;
		m->l4_off = (__u16)l4_off;
		m->icmp_type = icmp[0];
		m->icmp_code = icmp[1];
		m->icmp_rest = rd32(icmp + 4);
		m->payload_off = (__u16)(l4_off + 8U);
	} else {
		m->l4_off = (__u16)l4_off;
		m->payload_off = (__u16)l4_off;
	}
	return 1;
}

static __always_inline int acl_parse_dynptr_common(const struct bpf_dynptr *dptr, __u32 wire_len,
                                                   __u32 ifindex, __u8 dir,
                                                   __u8 vlan_present, __u16 vlan_tci,
                                                   __u16 vlan_tpid, __u8 is_gso,
                                                   struct pctx *x)
{
	struct lapis_pkt_meta *m = &x->acl_meta;
#pragma clang loop unroll(disable)
	for (__u32 zi = 0; zi < sizeof(*m) / 8U; zi++)
		((volatile __u64 *)m)[zi] = 0;
	m->ifindex = ifindex;
	m->dir = dir;
	m->pkt_len = wire_len;
	if (is_gso)
		m->meta_flags |= LAPIS_META_F_GSO;

	const unsigned char *eth_hdr = bpf_dynptr_slice(dptr, 0, x->acl_dyn_buf, 14);
	if (!eth_hdr)
		return -1;
	__builtin_memcpy(m->dmac, eth_hdr, 6);
	__builtin_memcpy(m->smac, eth_hdr + 6, 6);
	__u16 eth = rd16(eth_hdr + 12);
	__u32 off = 14U;

	int vlan_depth = 0;
	if (vlan_present) {
		m->meta_flags |= LAPIS_META_F_VLAN_PRESENT;
		m->outer_vlan = vlan_tci & 0x0FFFU;
		m->vlan_pcp = (__u8)((vlan_tci >> 13) & 7U);
		m->vlan_tpid = vlan_tpid ? vlan_tpid : 0x8100U;
		vlan_depth = 1;
	}

#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (!lapis_vlan_ethertype(eth) || vlan_depth >= 2)
			break;
		const unsigned char *vh = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 4);
		if (!vh)
			return -1;
		__u16 tci = rd16(vh);
		if (vlan_depth == 0) {
			m->meta_flags |= LAPIS_META_F_VLAN_PRESENT;
			m->outer_vlan = tci & 0x0FFFU;
			m->vlan_pcp = (__u8)((tci >> 13) & 7U);
			m->vlan_tpid = eth;
		} else {
			m->meta_flags |= LAPIS_META_F_QINQ;
			m->inner_vlan = tci & 0x0FFFU;
		}
		vlan_depth++;
		eth = rd16(vh + 2);
		off += 4U;
	}
	if (lapis_vlan_ethertype(eth))
		return -1; /* Reject >=3 stacked VLAN tags (fail-closed anti-evasion, parity with lapis_parse) */

	/* IEEE 802.1ah PBB (0x88E7): 4B I-TCI (24-bit I-SID) + 12B C-MAC + 2B C-EtherType.
	 * Retains outer B-MAC in smac/dmac for L2 edge filtering while parsing C-L3/L4. */
	if (eth == 0x88E7U) {
		const unsigned char *pbb = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 18);
		if (!pbb)
			return -1;
		m->isid = ((__u32)pbb[1] << 16) | ((__u32)pbb[2] << 8) | (__u32)pbb[3];
		m->meta_flags |= LAPIS_META_F_PBB_PRESENT;
		eth = rd16(pbb + 16);
		off += 18U;
#pragma unroll
		for (int ci = 0; ci < 2; ci++) {
			if (!lapis_vlan_ethertype(eth))
				break;
			const unsigned char *cvh = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 4);
			if (!cvh)
				return -1;
			eth = rd16(cvh + 2);
			off += 4U;
		}
		if (lapis_vlan_ethertype(eth))
			return -1;
	}

	m->ethertype = eth;
	__u16 inner_eth = eth;

	/* MPLS (0x8847 unicast / 0x8848 multicast, max 4 LSEs). */
	if (eth == 0x8847U || eth == 0x8848U) {
		int bos_seen = 0;
		__u32 label = 0;
#pragma unroll
		for (int i = 0; i < 4; i++) {
			const unsigned char *mh = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 4);
			if (!mh)
				return -1;
			__u32 lse = rd32(mh);
			if (i == 0) {
				m->mpls_label = lse;
				m->meta_flags |= LAPIS_META_F_MPLS_PRESENT;
			}
			off += 4U;
			if (lse & 0x00000100U) {
				bos_seen = 1;
				label = lse >> 12;
				break;
			}
		}
		if (!bos_seen)
			return -1; /* Reject >4 stacked MPLS labels (fail-closed anti-evasion) */
		const unsigned char *payload = bpf_dynptr_slice(dptr, off, x->acl_dyn_buf, 14);
		if (!payload || wire_len < off) return -1;
		int inner = lapis_mpls_payload(payload, wire_len - off, label,
		                               dir == LAPIS_ACL_DIR_EGRESS && (m->meta_flags & LAPIS_META_F_GSO));
		if (inner < 0) return -1;
		if (inner) inner_eth = (__u16)inner;
		else {
			m->l2_len = (__u16)off;
			m->l3_off = (__u16)off;
			m->l3_proto = LAPIS_L3_OTHER;
			return 1;
		}
	}

	m->l2_len = (__u16)off;
	m->l3_off = (__u16)off;

	if (inner_eth == 0x0806U) {
		m->l3_proto = LAPIS_L3_ARP;
		return 1;
	}
	if (inner_eth == 0x86DDU)
		return 0x86DDU;
	if (inner_eth == 0x0800U)
		return 0x0800U;

	m->l3_proto = LAPIS_L3_OTHER;
	return 1;
}

L_GLOBAL int acl_parse_ipv4_xdp(struct xdp_md *ctx, __u32 l3_off, __u32 wire_len, struct pctx *x)
{
	if (!ctx || !x)
		return -1;
	struct bpf_dynptr dptr;
	if (bpf_dynptr_from_xdp(ctx, 0, &dptr))
		return -1;
	return acl_parse_ipv4_dynptr(&dptr, l3_off, wire_len, LAPIS_ACL_DIR_INGRESS, x);
}

L_GLOBAL int acl_parse_ipv6_xdp(struct xdp_md *ctx, __u32 l3_off, __u32 wire_len, struct pctx *x)
{
	if (!ctx || !x)
		return -1;
	struct bpf_dynptr dptr;
	if (bpf_dynptr_from_xdp(ctx, 0, &dptr))
		return -1;
	return acl_parse_ipv6_dynptr(&dptr, ctx, 0, l3_off, wire_len, LAPIS_ACL_DIR_INGRESS, x);
}

L_GLOBAL int acl_parse_xdp_meta(struct xdp_md *ctx, __u32 ifindex, struct pctx *x)
{
	if (!ctx || !x)
		return -1;
	struct bpf_dynptr dptr;
	if (bpf_dynptr_from_xdp(ctx, 0, &dptr))
		return -1;
	__u64 blen = bpf_xdp_get_buff_len(ctx);
	__u32 wire_len = blen > 0xFFFFFFFFULL ? 0xFFFFFFFFU : (__u32)blen;
	if (!wire_len) {
		const unsigned char *data = (void *)(long)L_READ_ONCE(ctx->data);
		const unsigned char *end = (void *)(long)L_READ_ONCE(ctx->data_end);
		if (end > data)
			wire_len = (__u32)(end - data);
	}
	int rc = acl_parse_dynptr_common(&dptr, wire_len, ifindex, LAPIS_ACL_DIR_INGRESS,
	                                 0, 0, 0, 0, x);
	if (rc == 0x0800)
		return acl_parse_ipv4_xdp(ctx, x->acl_meta.l3_off, wire_len, x);
	if (rc == 0x86DD)
		return acl_parse_ipv6_xdp(ctx, x->acl_meta.l3_off, wire_len, x);
	return rc;
}

L_GLOBAL int acl_parse_ipv4_skb(struct __sk_buff *skb, __u32 l3_off, __u32 wire_len, struct pctx *x)
{
	if (!skb || !x)
		return -1;
	struct bpf_dynptr dptr;
	if (bpf_dynptr_from_skb(skb, 0, &dptr))
		return -1;
	return acl_parse_ipv4_dynptr(&dptr, l3_off, wire_len, LAPIS_ACL_DIR_EGRESS, x);
}

L_GLOBAL int acl_parse_ipv6_skb(struct __sk_buff *skb, __u32 l3_off, __u32 wire_len, struct pctx *x)
{
	if (!skb || !x)
		return -1;
	struct bpf_dynptr dptr;
	if (bpf_dynptr_from_skb(skb, 0, &dptr))
		return -1;
	return acl_parse_ipv6_dynptr(&dptr, 0, skb, l3_off, wire_len, LAPIS_ACL_DIR_EGRESS, x);
}

L_GLOBAL int acl_parse_skb_meta(struct __sk_buff *skb, struct pctx *x)
{
	if (!skb || !x)
		return -1;
	struct bpf_dynptr dptr;
	if (bpf_dynptr_from_skb(skb, 0, &dptr))
		return -1;
	__u8 vlan_present = 0, is_gso = 0;
	__u16 vlan_tci = 0, vlan_tpid = 0;
#ifdef __BPF__
	if (skb->vlan_present) {
		vlan_present = 1;
		vlan_tci = (__u16)skb->vlan_tci;
		vlan_tpid = bpf_ntohs((__u16)skb->vlan_proto);
	}
	if (skb->gso_size != 0)
		is_gso = 1;
#else
	if (skb->vlan_present) {
		vlan_present = 1;
		vlan_tci = (__u16)skb->vlan_tci;
		vlan_tpid = bpf_ntohs((__u16)skb->vlan_proto);
	}
	if (skb->gso_size != 0)
		is_gso = 1;
#endif
	__u32 wire_len = skb->len;
	int rc = acl_parse_dynptr_common(&dptr, wire_len, skb->ifindex, LAPIS_ACL_DIR_EGRESS,
	                                 vlan_present, vlan_tci, vlan_tpid, is_gso, x);
	if (rc == 0x0800)
		return acl_parse_ipv4_skb(skb, x->acl_meta.l3_off, wire_len, x);
	if (rc == 0x86DD)
		return acl_parse_ipv6_skb(skb, x->acl_meta.l3_off, wire_len, x);
	return rc;
}

L_GLOBAL int acl_prelookup_meta(struct lapis_pkt_meta *m, __u32 slot)
{
	if (!m || (m->meta_flags & LAPIS_META_F_PRELOOKED))
		return 0;
	slot &= 1U;
	m->meta_flags |= LAPIS_META_F_PRELOOKED;

	if (m->l3_proto == LAPIS_L3_IPV4) {
		void *lpm = bpf_map_lookup_elem(&acl_lpm_v4_slots, &slot);
		if (lpm) {
			struct lapis_acl_lpm_v4_key k;
			__builtin_memset(&k, 0, sizeof(k));
			k.prefixlen = 32;
			k.ip4 = m->src4;
			__u64 *sm = bpf_map_lookup_elem(lpm, &k);
			if (sm)
				m->src_pfx_mask = *sm;

			k.ip4 = m->dst4;
			__u64 *dm = bpf_map_lookup_elem(lpm, &k);
			if (dm)
				m->dst_pfx_mask = *dm;
		}
	} else if (m->l3_proto == LAPIS_L3_IPV6) {
		void *lpm6 = bpf_map_lookup_elem(&acl_lpm_v6_slots, &slot);
		if (lpm6) {
			struct lapis_acl_lpm_v6_key k6;
			__builtin_memset(&k6, 0, sizeof(k6));
			k6.prefixlen = 128;
			__builtin_memcpy(k6.ip6, m->src6, 16);
			__u64 *sm = bpf_map_lookup_elem(lpm6, &k6);
			if (sm)
				m->src_pfx_mask = *sm;

			__builtin_memcpy(k6.ip6, m->dst6, 16);
			__u64 *dm = bpf_map_lookup_elem(lpm6, &k6);
			if (dm)
				m->dst_pfx_mask = *dm;
		}
	}

	__u32 base = slot * LAPIS_ACL_BMP_BANK_STRIDE;
	int have_l4 = (m->l4_off != 0) &&
	              !((m->frag_bits & LAPIS_FRAG_ISF) && !(m->frag_bits & LAPIS_FRAG_FF));
	if (m->l3_proto == LAPIS_L3_IPV4 || m->l3_proto == LAPIS_L3_IPV6) {
		__u32 pk = base + LAPIS_ACL_BMP_PROTO_OFF + (__u32)m->l4_proto;
		__u64 *pm = bpf_map_lookup_elem(&acl_bmp_pool, &pk);
		if (pm)
			m->proto_set_mask = *pm;

		if (have_l4 && (m->l4_proto == 6 || m->l4_proto == 17)) {
			__u32 spk = base + LAPIS_ACL_BMP_PORT_OFF + (__u32)m->sport;
			__u64 *spm = bpf_map_lookup_elem(&acl_bmp_pool, &spk);
			if (spm)
				m->sport_set_mask = *spm;

			__u32 dpk = base + LAPIS_ACL_BMP_PORT_OFF + (__u32)m->dport;
			__u64 *dpm = bpf_map_lookup_elem(&acl_bmp_pool, &dpk);
			if (dpm)
				m->dport_set_mask = *dpm;
		} else if (have_l4 && m->l3_proto == LAPIS_L3_IPV4 && m->l4_proto == 1) {
			__u32 ik = base + LAPIS_ACL_BMP_ICMP4_OFF + (__u32)m->icmp_type;
			__u64 *im = bpf_map_lookup_elem(&acl_bmp_pool, &ik);
			if (im)
				m->icmp_set_mask = *im;
		} else if (have_l4 && m->l3_proto == LAPIS_L3_IPV6 && m->l4_proto == 58) {
			__u32 ik = base + LAPIS_ACL_BMP_ICMP6_OFF + (__u32)m->icmp_type;
			__u64 *im = bpf_map_lookup_elem(&acl_bmp_pool, &ik);
			if (im)
				m->icmp_set_mask = *im;
		}
	}
	return 0;
}

#endif /* LAPIS_ACL_PARSE_H */

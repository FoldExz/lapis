/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_IPV6_H
#define LAPIS_IPV6_H

#include "lapis/parse/parse.h"

#define LAPIS_V6_F_FRAG_HDR     (1U << 0) /* Fragment Header (44) present, incl. atomic frag (RFC 6980) */
#define LAPIS_V6_F_HBH_SEEN     (1U << 1) /* Hop-by-Hop Options (0) present */
#define LAPIS_V6_F_ROUTER_ALERT (1U << 2) /* HBH Router Alert option (0x05, len 2, val 0) present */
#define LAPIS_V6_F_ND_BAD_OPT   (1U << 3) /* Malformed ND option (len == 0 or truncated, RFC 4861) */
#define LAPIS_V6_F_ND_HAS_SLLAO (1U << 4) /* ND Source Link-Layer Address option (type 1) present */

struct lapis_v6 {
	struct v6_evidence_key key;
	__u32 tcp_seq, tcp_ack;
	__u16 l4_offset, available, payload_len;
	__u8 hop, fragmented, nonfirst, icmp_type;
	__u8 tcp_flags, nd_target_multicast, quic_undersized, v6_flags;
};

/* A11-1: Use shared L2/L2.5 stripper (VLAN/QinQ, PBB 0x88E7, MPLS 0x8847/0x8848) matching ACL. */
LPP int lapis_v6_offset(const unsigned char *data, const unsigned char *end, __u32 wire_len, int gso)
{
	if (data + 14 > end) return 0;
	__u16 ether = 0;
	const unsigned char *l3 = 0;
	if (lapis_strip_l2_l25(data, end, wire_len, gso, &ether, &l3) < 0) return -1;
	return ether == 0x86dd ? (int)(l3 - data) : 0;
}

/* A11-3: Extension headers per RFC 8200 s.4.1 (incl. ESP 50 & Mobility 135). */
LPP int lapis_v6_extension(__u32 h)
{
	return h == 0 || h == 43 || h == 44 || h == 60 || h == 51 || h == 135 || h == 50;
}

#ifdef __BPF__
LPP int lapis_v6_pull(struct __sk_buff *skb, __u32 l2, __u32 needed,
                      const unsigned char **ip, const unsigned char **end)
{
	if (lapis_skb_prefix(skb, l2 + needed)) return -1;
	const unsigned char *data = (void *)(long)L_READ_ONCE(skb->data);
	const unsigned char *dend = (void *)(long)L_READ_ONCE(skb->data_end);
	__u64 l2_64 = (__u64)l2;
	asm volatile("" : "+r"(l2_64));
	l2_64 &= 0x7fULL;
	if (l2_64 > 64 || data + l2_64 > dend) return -1;
	*end = dend;
	*ip = data + l2_64;
	return 0;
}

struct lapis_v6_nd_opt_ctx {
	const unsigned char *l4, *end;
	__u32 opt_off, payload;
	__u8 flags;
};

static long lapis_v6_nd_opt_cb(__u32 idx, void *opaque)
{
	(void)idx;
	struct lapis_v6_nd_opt_ctx *c = opaque;
	__u32 off = c->opt_off;
	if (off >= c->payload || off > 1500U) return 1;
	__u64 off64 = (__u64)off;
	asm volatile("" : "+r"(off64));
	if (off64 > 1500ULL) return 1;
	const unsigned char *opt = c->l4 + off64;
	asm volatile("" : "+r"(opt));
	if (off + 2U > c->payload || opt + 2 > c->end) {
		c->flags |= LAPIS_V6_F_ND_BAD_OPT;
		return 1;
	}
	__u8 otype = opt[0];
	__u8 olen8 = opt[1];
	__u32 obytes = (__u32)olen8 * 8U;
	if (!olen8 || obytes > 512U || off + obytes > c->payload) {
		c->flags |= LAPIS_V6_F_ND_BAD_OPT;
		return 1;
	}
	c->flags |= (otype == 1U) ? LAPIS_V6_F_ND_HAS_SLLAO : 0U;
	c->opt_off = off + obytes;
	return 0;
}

struct lapis_v6_ext_ctx {
	const unsigned char *ip, *end;
	struct lapis_v6 *out;
	__u32 next, offset, payload;
	int more, err;
	__u8 seen_mask, dest_cnt;
};

static long lapis_v6_ext_linear_cb(__u32 idx, void *opaque)
{
	(void)idx;
	struct lapis_v6_ext_ctx *c = opaque;
	__u32 next = c->next;
	if (!lapis_v6_extension(next) || next == 50)
		return 1;
	__u64 off64 = c->offset;
	asm volatile("" : "+r"(off64));
	if (off64 > 40ULL + 6ULL * 2048ULL) {
		c->err = -1;
		return 1;
	}
	const unsigned char *ext = c->ip + off64;
	asm volatile("" : "+r"(ext));
	if (c->payload < 8 || ext + 8 > c->end) {
		c->err = -1;
		return 1;
	}
	struct lapis_v6 *out = c->out;
	if (next == 0) {
		out->v6_flags |= LAPIS_V6_F_HBH_SEEN;
	} else if (next == 43) {
		if (c->seen_mask & 1U) { c->err = -1; return 1; }
		c->seen_mask |= 1U;
		if (ext[2] == 0) { c->err = -2; return 1; } /* RFC 5095 RH0 */
	} else if (next == 51) {
		if (c->seen_mask & 4U) { c->err = -1; return 1; }
		c->seen_mask |= 4U;
	} else if (next == 135) {
		if (c->seen_mask & 8U) { c->err = -1; return 1; }
		c->seen_mask |= 8U;
	} else if (next == 60) {
		if (++c->dest_cnt > 2) { c->err = -1; return 1; }
	}
	__u32 step;
	if (next == 44) {
		if (c->seen_mask & 2U) { c->err = -1; return 1; }
		c->seen_mask |= 2U;
		out->v6_flags |= LAPIS_V6_F_FRAG_HDR;
		__u16 fragment = rd16(ext + 2);
		__u32 start = fragment & 0xfff8;
		__u32 frag_pay = 40U + out->payload_len - c->offset - 8;
		c->more = fragment & 1;
		if ((c->more && (!frag_pay || (frag_pay & 7))) || (start && !frag_pay) || start == 8 ||
		    (c->offset - 40U) + start + frag_pay > 65535U) {
			c->err = -1;
			return 1;
		}
		if (start || c->more) {
			out->fragmented = 1;
			out->nonfirst = !!start;
		}
		step = 8;
	} else {
		step = next == 51 ? ((__u32)ext[1] + 2) * 4 : ((__u32)ext[1] + 1) * 8;
		if (next == 51 && (step < 16 || (step & 7))) {
			c->err = -1;
			return 1;
		}
	}
	if (step > c->payload || ext + step > c->end) {
		c->err = -1;
		return 1;
	}
	next = ext[0];
	c->next = next;
	c->offset += step;
	c->payload -= step;
	if (next == 0) {
		c->err = -1;
		return 1;
	}
	if (out->nonfirst)
		return 1;
	return 0;
}
#endif

/* A PTB or ICMPv6 error quote may contain less than the original packet length.
 * The caller must still supply each visited header and the first eight transport bytes. */
LPP int lapis_parse_v6_prefix(const unsigned char *ip, const unsigned char *end, __u32 wire_len,
                              int quote, struct lapis_v6 *out, struct __sk_buff *skb, __u32 l2)
{
#ifdef __BPF__
	if (skb && lapis_v6_pull(skb, l2, 40, &ip, &end)) return -1;
#else
	(void)l2;
#endif
	__builtin_memset(out, 0, sizeof(*out));
	if (ip + 40 > end || wire_len < 40 || (ip[0] >> 4) != 6) return -1;
	__u32 payload = rd16(ip + 4), next = ip[6], offset = 40;
	int big_tcp = skb && !payload && wire_len > 40 + 65535 && skb->gso_size &&
	              (next == 6 || next == 0);
	if (big_tcp) payload = wire_len - 40;
	if ((!payload && next != 59) || (!quote && payload > wire_len - 40)) return -1;
	/* PTB evidence stores a 16-bit upper bound on the segmented payload. */
	out->payload_len = payload > 65535 ? 65535 : (__u16)payload;
	if (quote && payload > wire_len - 40) payload = wire_len - 40;
	int more = 0;
	__u8 seen_mask = 0;
	__u8 dest_cnt = 0;
	out->hop = ip[7];
	__builtin_memcpy(out->key.src, ip + 8, 16);
	__builtin_memcpy(out->key.dst, ip + 24, 16);
	/* A11-3: Depth 6 matches ACL parser & RFC 8200 s.4.1 max chain; reject duplicates. */
#ifdef __BPF__
	if (!skb) {
		struct lapis_v6_ext_ctx ectx = {
			.ip = ip, .end = end, .out = out,
			.next = next, .offset = offset, .payload = payload,
			.more = 0, .err = 0, .seen_mask = 0, .dest_cnt = 0,
		};
		bpf_loop(6, lapis_v6_ext_linear_cb, &ectx, 0);
		if (ectx.err) return ectx.err;
		next = ectx.next;
		offset = ectx.offset;
		payload = ectx.payload;
		more = ectx.more;
	} else
#endif
	{
#pragma unroll
	for (int i = 0; i < 6 && lapis_v6_extension(next); i++) {
		if (next == 50) break; /* ESP (50): payload is encrypted; stop here. */
#ifdef __BPF__
		if (skb && lapis_v6_pull(skb, l2, offset + 8, &ip, &end)) return -1;
#endif
		__u64 off64 = offset;
#ifdef __BPF__
		asm volatile("" : "+r"(off64));
#endif
		if (off64 > 40ULL + 6ULL * 2048ULL) return -1;
		const unsigned char *ext = ip + off64;
#ifdef __BPF__
		asm volatile("" : "+r"(ext));
#endif
		if (payload < 8 || ext + 8 > end) return -1;
		if (next == 0) {
			out->v6_flags |= LAPIS_V6_F_HBH_SEEN;
			/* Linux BIG TCP adds a synthetic Jumbo Payload option on egress. */
			if (big_tcp && offset == 40 &&
			    (ext[1] || ext[2] != 0xc2 || ext[3] != 4 || rd32(ext + 4) != wire_len - 40))
				return -1;

		} else if (next == 43) {
			if (seen_mask & 1U) return -1;
			seen_mask |= 1U;
			if (ext[2] == 0) return -2; /* RFC 5095 RH0 */
		} else if (next == 51) {
			if (seen_mask & 4U) return -1;
			seen_mask |= 4U;
		} else if (next == 135) {
			if (seen_mask & 8U) return -1;
			seen_mask |= 8U;
		} else if (next == 60) {
			if (++dest_cnt > 2) return -1;
		}
		__u32 step;
		if (next == 44) {
			if ((seen_mask & 2U) || big_tcp) return -1;
			seen_mask |= 2U;
			out->v6_flags |= LAPIS_V6_F_FRAG_HDR;
			__u16 fragment = rd16(ext + 2);
			__u32 start = fragment & 0xfff8;
			__u32 frag_pay = 40U + out->payload_len - offset - 8;
			more = fragment & 1;
			/* RFC 5722: reject tiny overlapping fragment offset == 8.
			 * RFC 8200 s.4.5: reassembled payload incl. unfragmentable ext headers <= 65535. */
			if ((more && (!frag_pay || (frag_pay & 7))) || (start && !frag_pay) || start == 8 ||
			    (offset - 40U) + start + frag_pay > 65535U)
				return -1;
			/* A11-4 & A01-5: RFC 6946 atomic fragment (offset==0, MF==0) is processed
			 * in isolation as unfragmented; LAPIS_V6_F_FRAG_HDR still guards ND/MLD (RFC 6980). */
			if (start || more) {
				out->fragmented = 1;
				out->nonfirst = !!start;
			}
			step = 8;
		} else {
			step = next == 51 ? ((__u32)ext[1] + 2) * 4 : ((__u32)ext[1] + 1) * 8;
			/* RFC 4302 s.3.3.3.2.1: IPv6 AH must be 8-byte aligned and >= 16 bytes. */
			if (next == 51 && (step < 16 || (step & 7))) return -1;
		}
		if (step > payload || (!skb && ext + step > end)) return -1;
		next = ext[0]; offset += step; payload -= step;
		/* Hop-by-Hop Options can follow only the IPv6 base header. */
		if (next == 0) return -1;
		if (out->nonfirst) break;
	}
	}
	if (!out->nonfirst && next != 50 && lapis_v6_extension(next)) return -2;
	if (big_tcp && next != 6) return -1;
	out->key.proto = next;
	out->l4_offset = offset;
	out->available = payload > 65535 ? 65535 : (__u16)payload;
	if (out->nonfirst || (next != 6 && next != 17 && next != 58)) return 0;
#ifdef __BPF__
	if (skb && lapis_v6_pull(skb, l2, offset + (next == 6 ? 20 : 8), &ip, &end)) return -1;
#endif
	__u64 l4_off64 = offset;
#ifdef __BPF__
	asm volatile("" : "+r"(l4_off64));
#endif
	if (l4_off64 > 40ULL + 6ULL * 2048ULL) return -1;
	const unsigned char *l4 = ip + l4_off64;
#ifdef __BPF__
	asm volatile("" : "+r"(l4));
#endif
	if (next == 6 && !quote) {
		if (payload < 20 || l4 + 20 > end) return -1;
		__u32 header_len = (l4[12] >> 4) * 4;
		if (header_len < 20 || header_len > payload || (!skb && l4 + header_len > end)) return -1;
		out->tcp_flags = l4[13];
		out->tcp_seq = rd32(l4 + 4);
		out->tcp_ack = rd32(l4 + 8);
	} else {
		if (payload < 8 || l4 + 8 > end) return -1;
		if (next == 6) out->tcp_seq = rd32(l4 + 4);
	}
	if (next == 17) {
		__u16 length = rd16(l4 + 4);
		if (length < 8 || (!more && length > 40U + out->payload_len - offset)) return -1;
		if (!skb && !quote && !out->fragmented &&
		    lapis_quic_undersized_initial(l4, end, payload, rd16(l4 + 2), length))
			out->quic_undersized = 1;
	}
	__builtin_memcpy(out->key.l4, l4, 8);
	/* A01-3: Zero l4[4..7] for BOTH TCP (seq) and UDP (len/csum) so ipv6_tx keys stay
	 * per-5-tuple rather than per-segment, preventing LRU thrashing and GSO PMTUD breaks. */
	if (next == 6 || next == 17) __builtin_memset(out->key.l4 + 4, 0, 4);
	if (next == 58) {
		out->icmp_type = l4[0];
		out->key.l4[2] = out->key.l4[3] = 0;
		if (!skb && !quote && payload >= 24 && (out->icmp_type == 135 || out->icmp_type == 136)) {
			if (l4 + 24 > end) return -1;
			out->nd_target_multicast = l4[8] == 0xff;
		}
		/* A12-5: Bounded RFC 4861 ND option validation (reject len==0, detect SLLAO on DAD). */
		if (!skb && !quote && out->icmp_type >= 133 && out->icmp_type <= 136) {
			__u32 opt_off = out->icmp_type == 133 ? 8U : (out->icmp_type == 134 ? 16U : 24U);
#ifdef __BPF__
			struct lapis_v6_nd_opt_ctx nctx = {
				.l4 = l4, .end = end, .opt_off = opt_off, .payload = payload, .flags = 0,
			};
			bpf_loop(16, lapis_v6_nd_opt_cb, &nctx, 0);
			out->v6_flags |= nctx.flags;
			opt_off = nctx.opt_off;
#else
#pragma clang loop unroll(disable)
			for (int oi = 0; oi < 16 && opt_off < payload && opt_off <= 1500U; oi++) {
				const unsigned char *opt = l4 + opt_off;
				if (opt_off + 2U > payload || opt + 2 > end) {
					out->v6_flags |= LAPIS_V6_F_ND_BAD_OPT;
					break;
				}
				__u8 otype = opt[0];
				__u8 olen8 = opt[1];
				__u32 obytes = (__u32)olen8 * 8U;
				if (!olen8 || obytes > 512U || opt_off + obytes > payload) {
					out->v6_flags |= LAPIS_V6_F_ND_BAD_OPT;
					break;
				}
				if (otype == 1U) out->v6_flags |= LAPIS_V6_F_ND_HAS_SLLAO;
				opt_off += obytes;
			}
#endif
			if (opt_off < payload)
				out->v6_flags |= LAPIS_V6_F_ND_BAD_OPT;
		}
	}
	return 0;
}

LPP int lapis_parse_v6(const unsigned char *ip, const unsigned char *end, __u32 wire_len,
                       int quote, struct lapis_v6 *out)
{
	return lapis_parse_v6_prefix(ip, end, wire_len, quote, out, 0, 0);
}

#endif

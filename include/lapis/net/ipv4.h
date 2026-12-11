/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_NET_IPV4_H
#define LAPIS_NET_IPV4_H

#include "lapis/parse/common.h"
#include "lapis/parse/tcp.h"
#include "lapis/parse/udp.h"
#include "lapis/parse/icmp.h"

#ifdef __BPF__
struct lapis_v4_opt_ctx {
	const unsigned char *l3;
	const unsigned char *end;
	__u32 ihl;
	__u32 opt_off; /* upper 4B of 8B slot -> STACK_MISC so bpf_loop converges in 1 state */
	int err;
};

static long lapis_v4_opt_cb(__u32 idx, void *opaque)
{
	(void)idx;
	struct lapis_v4_opt_ctx *c = opaque;
	__u32 opt_off = c->opt_off;
	__u32 ihl = c->ihl;
	if (opt_off < 20U || opt_off >= ihl || opt_off >= 60U)
		return 1;
	__u64 off64 = (__u64)opt_off;
	asm volatile("" : "+r"(off64));
	if (off64 >= 60ULL) {
		c->err = -1;
		return 1;
	}
	const unsigned char *op = c->l3 + off64;
	asm volatile("" : "+r"(op));
	if (op + 1 > c->end) {
		c->err = -1;
		return 1;
	}
	__u8 kind = op[0];
	if (kind == 0)
		return 1;
	if (kind == 1) {
		c->opt_off = opt_off + 1U;
		return 0;
	}
	if (kind == 0x83 || kind == 0x89) {
		c->err = -1;
		return 1;
	}
	if (opt_off + 2U > ihl) {
		c->err = -1;
		return 1;
	}
	asm volatile("" : "+r"(op));
	if (op + 2 > c->end) {
		c->err = -1;
		return 1;
	}
	__u8 olen = op[1];
	if (olen < 2U || opt_off + olen > ihl) {
		c->err = -1;
		return 1;
	}
	c->opt_off = opt_off + olen;
	return 0;
}
#endif

/* The skb may have only a prefix linearized. All reads still use data_end;
 * wire_len is used only to check lengths declared by the IPv4 header. */
LPP int lapis_parse_ipv4(const unsigned char *data, const unsigned char *l3,
			 const unsigned char *end, __u32 wire_len,
			 struct pkt *o, int egress, int gso)
{
	o->l3_off = (__u8)(l3 - data);
	if (l3 + 20 > end) return -1;
	if ((l3[0] >> 4) != 4) return -1;
	__u32 ihl = (l3[0] & 15) * 4;
	if (ihl < 20 || l3 + ihl > end) return -1;
	__u32 total = rd16(l3 + 2);
	if (wire_len < o->l3_off) return -1;
	int big_tcp = !total && gso && l3[9] == 6;
	if (big_tcp) total = wire_len - o->l3_off;
	if (total < ihl || total > wire_len - o->l3_off) return -1;
	__u16 fr = rd16(l3 + 6);
	__u32 off = fr & 0x1fff, mf = !!(fr & 0x2000);
	if ((fr & 0x8000) || (((fr & 0x4000) || big_tcp) && (off || mf)) ||
	    (mf && (!(total - ihl) || ((total - ihl) & 7))) ||
	    (off && (!(total - ihl) || off * 8 + total > 65535))) return -1;
	/* A11-5 / RFC 7126: reject IPv4 Loose/Strict Source Routing options (LSRR 0x83, SSRR 0x89). */
	if (ihl > 20) {
#ifdef __BPF__
		struct lapis_v4_opt_ctx opt_ctx = {
			.l3 = l3,
			.end = end,
			.opt_off = 20U,
			.ihl = ihl,
			.err = 0,
		};
		bpf_loop(40, lapis_v4_opt_cb, &opt_ctx, 0);
		if (opt_ctx.err) return -1;
#else
		__u32 opt_off = 20;
		for (int oi = 0; oi < 40 && opt_off < ihl && opt_off < 60; oi++) {
			const unsigned char *op = l3 + opt_off;
			if (op + 1 > end) return -1;
			__u8 kind = op[0];
			if (kind == 0) break;
			if (kind == 1) { opt_off++; continue; }
			if (kind == 0x83 || kind == 0x89) return -1;
			if (opt_off + 2 > ihl || op + 2 > end) return -1;
			__u8 olen = op[1];
			if (olen < 2 || opt_off + olen > ihl) return -1;
			opt_off += olen;
		}
#endif
	}
	o->proto = l3[9];
	o->ihl = (__u8)ihl;
	__builtin_memcpy(&o->src, l3 + 12, 4);
	__builtin_memcpy(&o->dst, l3 + 16, 4);
	o->is_frag = (off || mf);
	o->first_frag = (!off && mf);
	const unsigned char *l4 = l3 + ihl;
	__u32 pl = total - ihl;
	o->ip_pl = pl > 65535 ? 65535 : (__u16)pl;
	if (off || mf) {
		/* LAPIS has no ICMP reassembly; reject fragmented ICMP. */
		if (o->proto == 1)
			return -1;
		if (o->proto == 6)
			return lapis_parse_tcp_frag(l4, end, off, pl, o);
		if (o->proto == 17)
			return lapis_parse_udp_frag(l4, end, off, pl, o);
		return 1;
	}
	if (o->proto == 6)
		return lapis_parse_tcp(l4, end, pl, egress, o);
	if (o->proto == 17)
		return lapis_parse_udp(l4, end, pl, mf, o);
	if (o->proto == 1)
		return lapis_parse_icmp(l4, end, pl, o);
	return 1;
}

#endif

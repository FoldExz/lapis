/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* ICMPv4 and quoted-payload parser for LAPIS S0 stage. */
#ifndef LAPIS_PARSE_ICMP_H
#define LAPIS_PARSE_ICMP_H

#include "lapis/parse/common.h"

/* ICMP needs a complete quoted IP header and at least eight transport bytes.
 * The inner IP total length can exceed the part carried by the ICMP message. */
LPP void lapis_parse_quote(const unsigned char *inner, const unsigned char *end,
			   __u32 len, struct pkt *pkt)
{
	struct quoted_ipv4 *out = &pkt->quoted;
	if (len < 28 || inner + 28 > end || (inner[0] >> 4) != 4) return;
	__u32 hl = (inner[0] & 15) * 4;
	__u16 fragments = rd16(inner + 6);
	__u16 total = rd16(inner + 2);
	if (hl < 20 || len < hl + 8 || total < hl + 8 ||
	    (fragments & 0x9fff) || (fragments & 0x6000) == 0x6000) return;
	const unsigned char *l4 = inner + hl;
#ifdef __BPF__
	asm volatile("" : "+r"(l4));
#endif
	if (l4 + 8 > end) return;
	__u8 proto = inner[9];
	if (proto == 1) {
		if (l4[0] != 8 || l4[1] != 0) return;
		out->icmpid = rd16(l4 + 4);
		out->icmpseq = rd16(l4 + 6);
	} else if (proto == 6 || proto == 17) {
		out->sport = rd16(l4);
		out->dport = rd16(l4 + 2);
		if (proto == 6) pkt->quoted_tcp_seq = rd32(l4 + 4);
	} else {
		return;
	}
	__builtin_memcpy(&out->src, inner + 12, 4);
	__builtin_memcpy(&out->dst, inner + 16, 4);
	out->proto = proto;
	out->df = !!(fragments & 0x4000);
	out->total_len = total;
}

LPP int lapis_parse_icmp(const unsigned char *l4, const unsigned char *end,
			 __u32 pl, struct pkt *o)
{
	if (pl < 8 || l4 + 8 > end) return o->is_frag ? 1 : -1;
	o->icmptype = l4[0]; o->icmpcode = l4[1];
	o->icmpid = rd16(l4 + 4); o->icmpseq = rd16(l4 + 6);
	if (!o->is_frag && (o->icmptype == 3 || o->icmptype == 11 || o->icmptype == 12))
		lapis_parse_quote(l4 + 8, end, pl - 8, o);
	return 1;
}

#endif

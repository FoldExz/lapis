/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* TCP header and fragment parser for LAPIS S0 stage. */
#ifndef LAPIS_PARSE_TCP_H
#define LAPIS_PARSE_TCP_H

#include "lapis/parse/common.h"

LPP int lapis_parse_tcp_frag(const unsigned char *l4, const unsigned char *end,
			     __u32 off, __u32 pl, struct pkt *o)
{
	/* RFC 1858 and RFC 3128 require inspecting the first TCP header
	 * and rejecting an offset of one. */
	if (off == 1 || (!off && (pl < 20 || l4 + 20 > end)))
		return -1;
	if (!off && pl >= 4 && l4 + 4 <= end) {
		o->sport = rd16(l4);
		o->dport = rd16(l4 + 2);
	}
	if (!off && pl >= 14 && l4 + 14 <= end) {
		o->tcp_hlen = (l4[12] >> 4) * 4;
		/* PARSE-AUD-06: Reject split TCP options (doff*4 > pl) in parity with ACL parse.h. */
		if (o->tcp_hlen < 20 || o->tcp_hlen > pl || l4 + o->tcp_hlen > end) return -1;
		o->tcpflags = l4[13];
	}
	return 1;
}

LPP int lapis_parse_tcp(const unsigned char *l4, const unsigned char *end,
			__u32 pl, int egress, struct pkt *o)
{
	if (pl < 20 || l4 + 20 > end) return o->is_frag ? 1 : -1;
	__u32 hl = (l4[12] >> 4) * 4;
	if (hl < 20 || hl > pl || (!egress && l4 + hl > end)) return -1;
	o->sport = rd16(l4); o->dport = rd16(l4 + 2);
	o->seq = rd32(l4 + 4); o->ack = rd32(l4 + 8);
	o->tcpflags = l4[13]; o->tcp_hlen = (__u16)hl;
	return 1;
}

#endif

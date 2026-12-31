/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* UDP, QUIC initial, DHCP reply, and fragment parser for LAPIS S0 stage. */
#ifndef LAPIS_PARSE_UDP_H
#define LAPIS_PARSE_UDP_H

#include "lapis/parse/common.h"
#include "lapis/parse/dns.h"

/* RFC 9000 s.14.1 & s.17.2 (QUIC v1 0x00000001: Long Header Initial = 0xc0),
 * RFC 9369 s.3.2 (QUIC v2 0x6b3343cf: Initial rotated to type 01 = 0xd0, Retry = 0xc0).
 * Require exact known QUIC version so non-QUIC UDP/443 payloads with high byte 0xc? are not dropped. */
LPP int lapis_quic_undersized_initial(const unsigned char *l4, const unsigned char *end,
				      __u32 avail, __u16 dport, __u32 udp_len)
{
	if (dport != 443 || avail < 13 || udp_len < 13 || udp_len >= 1208)
		return 0;
	/* PARSE-AUD-04: Fail closed on truncated linear head for undersized UDP/443 (<1208B). */
	if (l4 + 13 > end)
		return 1;
	__u8 b0 = l4[8];
	__u32 ver = rd32(l4 + 9);
	/* A12-7: RFC 9000 s.17.2 Long Header (0x80), RFC 9287 Fixed Bit may be 0 or 1,
	 * and RFC 9000 s.15 GREASE versions (0x?a?a?a?a). */
	if (!(b0 & 0x80))
		return 0;
	__u8 ltype = b0 & 0x30;
	return (ver == 0x00000001U && ltype == 0x00) ||
	       (ver == 0x6b3343cfU && ltype == 0x10) ||
	       ((ver & 0x0f0f0f0fU) == 0x0a0a0a0aU && ltype == 0x00);
}

/* A01-4: First UDP fragment must carry the full 8-byte UDP header in linear head. */
LPP int lapis_parse_udp_frag(const unsigned char *l4, const unsigned char *end,
			     __u32 off, __u32 pl, struct pkt *o)
{
	if (!off) {
		if (pl < 8 || l4 + 8 > end)
			return -1;
		__u32 ul = rd16(l4 + 4);
		if (ul < 8)
			return -1;
		o->sport = rd16(l4);
		o->dport = rd16(l4 + 2);
		o->udplen = (__u16)ul;
		if (o->sport == 53) lapis_parse_dns(l4, end, ul < pl ? ul : pl, o);
	}
	return 1;
}

LPP int lapis_parse_udp(const unsigned char *l4, const unsigned char *end,
			__u32 pl, __u32 mf, struct pkt *o)
{
	if (pl < 8 || l4 + 8 > end) return o->is_frag ? 1 : -1;
	__u32 ul = rd16(l4 + 4);
	if (ul < 8 || (!mf && ul > pl)) return -1;
	o->sport = rd16(l4); o->dport = rd16(l4 + 2);
	o->udplen = (__u16)ul;
	/* RFC 9000 s.14.1 / RFC 9369 s.3.2: only client-to-server (dport == 443) Initials must be >= 1200B. */
	if (!o->is_frag && lapis_quic_undersized_initial(l4, end, pl, o->dport, ul))
		o->quic_undersized = 1;
	if (o->sport == 67 && o->dport == 68 && ul >= 8 + 244 && l4 + 8 + 244 <= end) {
		const unsigned char *bootp = l4 + 8;
		/* RFC 2131 fixed BOOTREPLY header for an Ethernet client. */
		if (bootp[0] == 2 && bootp[1] == 1 && bootp[2] == 6 &&
		    rd32(bootp + 236) == 0x63825363U) {
			__builtin_memcpy(o->dhcp_chaddr, bootp + 28, sizeof(o->dhcp_chaddr));
			o->dhcp_reply_header = 1;
		}
	}
	lapis_parse_dns(l4, end, ul, o);
	return 1;
}

#endif

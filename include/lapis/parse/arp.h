/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* ARP header parser for LAPIS S0 stage. */
#ifndef LAPIS_PARSE_ARP_H
#define LAPIS_PARSE_ARP_H

#include "lapis/parse/common.h"

LPP int lapis_parse_arp(const unsigned char *l3, const unsigned char *end,
			__u32 l3_off, struct pkt *o)
{
	if (l3 + 28 > end) return -1;
	__u16 op = rd16(l3 + 6);
	if (rd16(l3) != 1 || rd16(l3 + 2) != 0x0800 || l3[4] != 6 || l3[5] != 4 ||
	    (op != 1 && op != 2))
		return -1;
	/* A12-2: Reject multicast/broadcast or all-zero SHA (RFC 826 / RFC 5227). */
	if ((l3[8] & 1) || !(l3[8] | l3[9] | l3[10] | l3[11] | l3[12] | l3[13]))
		return -1;
	__builtin_memcpy(o->sha, l3 + 8, 6);
	__builtin_memcpy(&o->src, l3 + 14, 4);
	__builtin_memcpy(&o->tpa, l3 + 24, 4);
	/* A12-2: RFC 5227 s.2.1.1 ARP Probe (SPA == 0): must be Request with THA == 0 and TPA != 0. */
	if (!o->src) {
		if (op != 1 || !o->tpa || (l3[18] | l3[19] | l3[20] | l3[21] | l3[22] | l3[23]))
			return -1;
	}
	/* Reject multicast/broadcast THA on ARP Reply (op == 2). */
	if (op == 2 && (l3[18] & 1))
		return -1;
	o->dst = o->tpa;
	o->arpop = (__u8)op;
	o->is_arp = 1;
	o->l3_off = (__u8)l3_off;
	return 1;
}

#endif

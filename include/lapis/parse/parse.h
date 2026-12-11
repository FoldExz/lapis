/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* S0 parser. Bounds are checked against data_end after every step.
 * Return: 1 parsed, 0 unsupported (IPv6, other ethertypes), -1 malformed.
 * A return of 1 does NOT mean the packet is valid traffic, only structurally sound.
 * This is not a checksum validator, an IP reassembler or a DNS resolver. */
#ifndef LAPIS_PARSE_H
#define LAPIS_PARSE_H

#include "lapis/parse/common.h"
#include "lapis/parse/arp.h"
#include "lapis/net/ipv4.h"

/* The skb may have only a prefix linearized. All reads still use data_end;
 * wire_len is used only to check lengths declared by the IPv4 header. */
LPP int lapis_parse_ipv4_prefix(const unsigned char *data, const unsigned char *end,
				__u32 wire_len, struct pkt *o, int egress, int gso)
{
	_Static_assert(sizeof(*o) % 4 == 0, "struct pkt must be 4-byte aligned");
	L_NO_UNROLL
	for (__u32 _zi = 0U; _zi < sizeof(*o); _zi += 4U) {
		__u32 _zz = 0U;
		__builtin_memcpy((__u8 *)o + _zi, &_zz, 4U);
		L_COMPILER_BARRIER();
	}
	__u16 eth = 0;
	const unsigned char *l3 = 0;
	if (lapis_parse_eth_vlan(data, end, wire_len, o, &eth, &l3) < 0)
		return -1;
	if (eth == 0x0806)
		return lapis_parse_arp(l3, end, (__u32)(l3 - data), o);
	if (eth != 0x0800)
		return 0;
	return lapis_parse_ipv4(data, l3, end, wire_len, o, egress, gso);
}

LPP int lapis_parse_prefix(const unsigned char *data, const unsigned char *end,
			   __u32 wire_len, struct pkt *o)
{
	return lapis_parse_ipv4_prefix(data, end, wire_len, o, 0, 0);
}

LPP int lapis_parse_frame(const unsigned char *data, const unsigned char *end, struct pkt *o)
{
	return lapis_parse_prefix(data, end, (__u32)(end - data), o);
}
#endif

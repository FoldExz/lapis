/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Shared L2/VLAN and scalar readers for LAPIS packet parser. */
#ifndef LAPIS_PARSE_COMMON_H
#define LAPIS_PARSE_COMMON_H

#include "lapis/types.h"

#define LPP static __inline__ __attribute__((always_inline))

LPP __u16 rd16(const unsigned char *p) { return ((__u16)p[0] << 8) | p[1]; }
LPP __u32 rd32(const unsigned char *p) { return ((__u32)rd16(p) << 16) | rd16(p + 2); }
LPP int lapis_vlan_ethertype(__u16 eth) { return eth == 0x8100 || eth == 0x88a8 || eth == 0x9100; }

#ifdef __BPF__
#include <bpf/bpf_helpers.h>
LPP int lapis_skb_prefix(struct __sk_buff *skb, __u32 needed)
{
	const unsigned char *data = (void *)(long)L_READ_ONCE(skb->data);
	const unsigned char *end = (void *)(long)L_READ_ONCE(skb->data_end);
	return needed > skb->len || ((__u32)(end - data) < needed && bpf_skb_pull_data(skb, needed));
}
#endif

/* RFC 3032 explicit-null labels identify IP. For other labels RFC 4928
 * describes the first-nibble heuristic and its ambiguity without a control word.
 * The caller supplies the first 14 bytes and the full payload length. */
LPP int lapis_mpls_payload(const unsigned char *payload, __u32 len, __u32 label, int gso)
{
	__u32 version = payload[0] >> 4;
	if ((label == 0U && version != 4U) || (label == 2U && version != 6U))
		return -1;
	if (version == 4U) {
		__u32 ihl = (payload[0] & 15U) * 4U;
		__u32 total = rd16(payload + 2);
		if (ihl >= 20U && ihl <= len &&
		    ((total >= ihl && total <= len) || (gso && !total)))
			return 0x0800;
	} else if (version == 6U) {
		__u32 plen = rd16(payload + 4);
		if (len >= 40U && ((plen <= len - 40U && (plen || payload[6] == 59U)) ||
		                   (gso && !plen)))
			return 0x86DD;
	} else {
		return 0;
	}
	/* Recognize an Ethernet header without a pseudowire control word when
	 * its destination MAC has an IP-like first nibble. Explicit-null labels
	 * never carry Ethernet. */
	__u32 ether = rd16(payload + 12);
	if (label > 2U && !(payload[6] & 1U)) {
		if ((ether == 0x0800U && len >= 34U) ||
		    (ether == 0x86DDU && len >= 54U) ||
		    (ether == 0x0806U && len >= 42U) ||
		    (lapis_vlan_ethertype(ether) && len >= 18U))
			return 0;
	}
	return -1;
}

/* A11-1: Shared L2/L2.5 header stripper (VLAN/QinQ, IEEE 802.1ah PBB 0x88E7, MPLS 0x8847/0x8848)
 * with exact parity against src/bpf/acl/parse.h so DDoS cannot fail-open on PBB/MPLS frames. */
LPP int lapis_strip_l2_l25(const unsigned char *data, const unsigned char *end,
			   __u32 wire_len, int gso, __u16 *eth_out, const unsigned char **l3_out)
{
	if (data + 14 > end)
		return -1;
	__u16 eth = rd16(data + 12);
	const unsigned char *l3 = data + 14;
	if (lapis_vlan_ethertype(eth)) {
		if (l3 + 4 > end) return -1;
		eth = rd16(l3 + 2); l3 += 4;
		if (lapis_vlan_ethertype(eth)) {
			if (l3 + 4 > end) return -1;
			eth = rd16(l3 + 2); l3 += 4;
			if (lapis_vlan_ethertype(eth)) return -1;
		}
	}
	/* IEEE 802.1ah PBB (0x88E7): 4B I-TCI + 12B C-MAC + 2B C-EtherType + up to 2 C-VLANs. */
	if (eth == 0x88E7U) {
		if (l3 + 18 > end) return -1;
		eth = rd16(l3 + 16);
		l3 += 18;
		if (lapis_vlan_ethertype(eth)) {
			if (l3 + 4 > end) return -1;
			eth = rd16(l3 + 2); l3 += 4;
			if (lapis_vlan_ethertype(eth)) {
				if (l3 + 4 > end) return -1;
				eth = rd16(l3 + 2); l3 += 4;
				if (lapis_vlan_ethertype(eth)) return -1;
			}
		}
	}
	/* RFC 3032 MPLS (0x8847 unicast / 0x8848 multicast, max 4 LSEs). */
	if (eth == 0x8847U || eth == 0x8848U) {
		int bos_seen = 0;
		__u32 label = 0;
#pragma unroll
		for (int i = 0; i < 4; i++) {
			if (l3 + 4 > end) return -1;
			__u32 lse = rd32(l3);
			l3 += 4;
			if (lse & 0x00000100U) {
				bos_seen = 1;
				label = lse >> 12;
				break;
			}
		}
		if (!bos_seen || l3 + 14 > end) return -1;
		__u32 offset = (__u32)(l3 - data);
		if (offset > wire_len) return -1;
		int inner = lapis_mpls_payload(l3, wire_len - offset, label, gso);
		if (inner < 0) return -1;
		if (inner) eth = (__u16)inner;
	}
	*eth_out = eth;
	*l3_out = l3;
	return 1;
}

LPP int lapis_parse_eth_vlan(const unsigned char *data, const unsigned char *end,
			     __u32 wire_len, struct pkt *o,
			     __u16 *eth_out, const unsigned char **l3_out)
{
	if (data + 14 > end)
		return -1;
	o->len = wire_len;
	o->eth_bcast = (data[0] & data[1] & data[2] & data[3] & data[4] & data[5]) == 0xff;
	__builtin_memcpy(o->smac, data + 6, 6);
	return lapis_strip_l2_l25(data, end, wire_len, 0, eth_out, l3_out);
}

#endif

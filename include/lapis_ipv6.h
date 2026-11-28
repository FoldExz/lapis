#ifndef LAPIS_IPV6_H
#define LAPIS_IPV6_H

#include "lapis_parse.h"

struct lapis_v6 {
	struct v6_evidence_key key;
	__u16 l4_offset, available, payload_len;
	__u8 hop, fragmented, nonfirst, icmp_type;
	__u8 tcp_flags, nd_target_multicast, quic_undersized;
};

LPP int lapis_v6_offset(const unsigned char *data, const unsigned char *end)
{
	if (data + 14 > end) return 0;
	__u16 ether = rd16(data + 12);
	unsigned offset = 14;
#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (!lapis_vlan_ethertype(ether)) break;
		if (data + offset + 4 > end) return 0;
		ether = rd16(data + offset + 2);
		offset += 4;
	}
	if (lapis_vlan_ethertype(ether)) return -1;
	return ether == 0x86dd ? offset : 0;
}

LPP int lapis_v6_extension(__u32 h)
{
	return h == 0 || h == 43 || h == 44 || h == 60 || h == 51;
}

#ifdef __BPF__
LPP int lapis_v6_pull(struct __sk_buff *skb, __u32 l2, __u32 needed,
                      const unsigned char **ip, const unsigned char **end)
{
	if (lapis_skb_prefix(skb, l2 + needed)) return -1;
	const unsigned char *data = (void *)(long)L_READ_ONCE(skb->data);
	*end = (void *)(long)L_READ_ONCE(skb->data_end);
	*ip = data + l2;
	return 0;
}
#endif

/* A PTB quote may contain less than the original packet length. The caller
 * must still supply each visited header and the first eight transport bytes. */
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
	out->hop = ip[7];
	__builtin_memcpy(out->key.src, ip + 8, 16);
	__builtin_memcpy(out->key.dst, ip + 24, 16);
#pragma clang loop unroll(disable)
	for (int i = 0; i < 4 && lapis_v6_extension(next); i++) {
#ifdef __BPF__
		if (skb && lapis_v6_pull(skb, l2, offset + 8, &ip, &end)) return -1;
#endif
		const unsigned char *ext = ip + offset;
		if (payload < 8 || ext + 8 > end) return -1;
		if (next == 43 && ext[2] == 0) return -2; /* RFC 5095 */
		/* Linux BIG TCP adds a synthetic Jumbo Payload option on egress. */
		if (big_tcp && offset == 40 && next == 0 &&
		    (ext[1] || ext[2] != 0xc2 || ext[3] != 4 || rd32(ext + 4) != wire_len - 40))
			return -1;
		__u32 step;
		if (next == 44) {
			if (out->fragmented || big_tcp) return -1;
			__u16 fragment = rd16(ext + 2);
			__u32 start = fragment & 0xfff8;
			__u32 length = 40U + out->payload_len - offset - 8;
			more = fragment & 1;
			/* The reassembled packet retains only the first fragment's
			 * preceding headers, which may differ from those seen here. */
			if ((more && (!length || (length & 7))) || start + length > 65535)
				return -1;
			out->fragmented = 1;
			out->nonfirst = !!start;
			step = 8;
		} else {
			step = next == 51 ? ((__u32)ext[1] + 2) * 4 : ((__u32)ext[1] + 1) * 8;
			if (next == 51 && step < 12) return -1;
		}
		if (step > payload || (!skb && ext + step > end)) return -1;
		next = ext[0]; offset += step; payload -= step;
		/* Hop-by-Hop Options can follow only the IPv6 base header. */
		if (next == 0) return -1;
		if (out->nonfirst) break;
	}
	if (!out->nonfirst && lapis_v6_extension(next)) return -2;
	if (big_tcp && next != 6) return -1;
	out->key.proto = next;
	out->l4_offset = offset;
	out->available = payload > 65535 ? 65535 : (__u16)payload;
	if (out->nonfirst || (next != 6 && next != 17 && next != 58)) return 0;
#ifdef __BPF__
	if (skb && lapis_v6_pull(skb, l2, offset + (next == 6 ? 20 : 8), &ip, &end)) return -1;
#endif
	const unsigned char *l4 = ip + offset;
	if (next == 6 && !quote) {
		if (payload < 20 || l4 + 20 > end) return -1;
		__u32 header_len = (l4[12] >> 4) * 4;
		if (header_len < 20 || header_len > payload || (!skb && l4 + header_len > end)) return -1;
		out->tcp_flags = l4[13];
	} else {
		if (payload < 8 || l4 + 8 > end) return -1;
	}
	if (next == 17) {
		__u16 length = rd16(l4 + 4);
		if (length < 8 || (!more && length > 40U + out->payload_len - offset)) return -1;
		if (!skb && !quote && !out->fragmented &&
		    lapis_quic_undersized_initial(l4, end, payload, rd16(l4 + 2), length))
			out->quic_undersized = 1;
	}
	__builtin_memcpy(out->key.l4, l4, 8);
	if (next == 17) __builtin_memset(out->key.l4 + 4, 0, 4); /* Keep the tuple stable across offloads. */
	if (next == 58) {
		out->icmp_type = l4[0];
		out->key.l4[2] = out->key.l4[3] = 0;
		if (!skb && !quote && payload >= 24 && (out->icmp_type == 135 || out->icmp_type == 136)) {
			if (l4 + 24 > end) return -1;
			out->nd_target_multicast = l4[8] == 0xff;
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

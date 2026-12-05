/* S0 parser. Bounds are checked against data_end after every step.
 * Return: 1 parsed, 0 unsupported (IPv6, other ethertypes), -1 malformed.
 * A return of 1 does NOT mean the packet is valid traffic, only structurally sound.
 * This is not a checksum validator, an IP reassembler or a DNS resolver. */
#ifndef LAPIS_PARSE_H
#define LAPIS_PARSE_H
#include "lapis.h"

#define LPP static __inline__ __attribute__((always_inline))

LPP __u16 rd16(const unsigned char *p) { return ((__u16)p[0] << 8) | p[1]; }
LPP __u32 rd32(const unsigned char *p) { return ((__u32)rd16(p) << 16) | rd16(p + 2); }
LPP int lapis_vlan_ethertype(__u16 eth) { return eth == 0x8100 || eth == 0x88a8 || eth == 0x9100; }

#ifdef __BPF__
LPP int lapis_skb_prefix(struct __sk_buff *skb, __u32 needed)
{
	const unsigned char *data = (void *)(long)L_READ_ONCE(skb->data);
	const unsigned char *end = (void *)(long)L_READ_ONCE(skb->data_end);
	return needed > skb->len || ((__u32)(end - data) < needed && bpf_skb_pull_data(skb, needed));
}
#endif

/* RFC 9000 s.14.1 & s.17.2 (QUIC v1 0x00000001: Long Header Initial = 0xc0),
 * RFC 9369 s.3.2 (QUIC v2 0x6b3343cf: Initial rotated to type 01 = 0xd0, Retry = 0xc0).
 * Require exact known QUIC version so non-QUIC UDP/443 payloads with high byte 0xc? are not dropped. */
LPP int lapis_quic_undersized_initial(const unsigned char *l4, const unsigned char *end,
				      __u32 avail, __u16 dport, __u32 udp_len)
{
	if (dport != 443 || avail < 13 || udp_len < 13 || l4 + 13 > end || udp_len >= 1208)
		return 0;
	__u8 b0 = l4[8];
	__u32 ver = rd32(l4 + 9);
	return (ver == 0x00000001U && (b0 & 0xf0) == 0xc0) ||
	       (ver == 0x6b3343cfU && (b0 & 0xf0) == 0xd0);
}

/* FNV-1a over a single uncompressed question: label lengths + lower-cased labels
 * + qtype + qclass. With 128 name bytes at most, anything else is
 * "partial" (qcomplete = 0), never a verdict by itself. */
#ifdef __BPF__
/* One callback argument per byte lets the verifier check the bounded
 * transition without exploring all combinations of label lengths. */
struct dns_question_cursor {
	const unsigned char *name, *end;
	struct pkt *out;
	__u32 avail, hash, left;
};

static long dns_question_byte(__u32 index, void *opaque)
{
	struct dns_question_cursor *q = opaque;
	if (index >= 128 || index >= q->avail) return 1;
	__u32 pos = index & 127;
	const unsigned char *n = q->name;
	const unsigned char *end = q->end;
	struct pkt *o = q->out;
	const unsigned char *field = n + pos;
	/* Keep the bounds check and all loads on the same packet pointer. */
	asm volatile("" : "+r"(field));
	if (field + 1 > end) return 1;
	unsigned char c = field[0];
	if (!q->left) {
		if (c & 0xC0) return 1;
		if (!c) {
			if (pos + 5 > q->avail || field + 5 > end) return 1;
			__u32 h = q->hash * 16777619U;
			h = (h ^ field[1]) * 16777619U;
			h = (h ^ field[2]) * 16777619U;
			h = (h ^ field[3]) * 16777619U;
			h = (h ^ field[4]) * 16777619U;
			o->dns_key.question[pos] = 0;
			o->dns_key.question[pos + 1] = field[1];
			o->dns_key.question[pos + 2] = field[2];
			o->dns_key.question[pos + 3] = field[3];
			o->dns_key.question[pos + 4] = field[4];
			o->qfp = h ? h : 1;
			o->qcomplete = 1;
			return 1;
		}
		q->left = c;
	} else {
		q->left--;
		if (c >= 'A' && c <= 'Z') c += 32;
	}
	o->dns_key.question[pos] = c;
	q->hash = (q->hash ^ c) * 16777619U;
	return 0;
}

LPP void dns_question(const unsigned char *n, const unsigned char *end, __u32 avail,
                      struct pkt *o)
{
	struct dns_question_cursor cursor = { .name = n, .end = end, .out = o,
	                                      .avail = avail, .hash = 2166136261U };
	bpf_loop(128, dns_question_byte, &cursor, 0);
}
#else
LPP void dns_question(const unsigned char *n, const unsigned char *end, __u32 avail,
		      struct pkt *o)
{
	__u32 h = 2166136261U, left = 0;
#pragma clang loop unroll(disable)
	for (int i = 0; i < 128; i++) {
		__u32 pos = (__u32)i & 127;
		if (n + pos + 1 > end || pos >= avail)
			return;
		unsigned char c = n[pos];
		if (!left) {
			if (c & 0xC0)
				return;                       /* compression pointer / reserved */
			if (!c) {
				if (pos + 5 > avail || n + pos + 5 > end)
					return;
				h = (h ^ c) * 16777619U;
				h = (h ^ n[pos + 1]) * 16777619U;
				h = (h ^ n[pos + 2]) * 16777619U;
				h = (h ^ n[pos + 3]) * 16777619U;
				h = (h ^ n[pos + 4]) * 16777619U;
				o->dns_key.question[pos] = 0;
				o->dns_key.question[pos + 1] = n[pos + 1];
				o->dns_key.question[pos + 2] = n[pos + 2];
				o->dns_key.question[pos + 3] = n[pos + 3];
				o->dns_key.question[pos + 4] = n[pos + 4];
				o->qfp = h ? h : 1;               /* 0 is reserved for "unknown" */
				o->qcomplete = 1;
				return;
			}
			left = c;
		} else {
			left--;
			if (c >= 'A' && c <= 'Z')
				c += 32;
		}
		o->dns_key.question[pos] = c;
		h = (h ^ c) * 16777619U;
	}
}
#endif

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
	if (hl < 20 || len < hl + 8 || inner + hl + 8 > end ||
	    total < hl + 8 || (fragments & 0x9fff) || (fragments & 0x6000) == 0x6000) return;
	__u8 proto = inner[9];
	const unsigned char *l4 = inner + hl;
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

/* The skb may have only a prefix linearized. All reads still use data_end;
 * wire_len is used only to check lengths declared by the IPv4 header. */
LPP int lapis_parse_ipv4_prefix(const unsigned char *data, const unsigned char *end,
                               __u32 wire_len, struct pkt *o, int egress, int gso)
{
	__builtin_memset(o, 0, sizeof(*o));
	if (data + 14 > end)
		return -1;
	o->len = wire_len;
	o->eth_bcast = (data[0] & data[1] & data[2] & data[3] & data[4] & data[5]) == 0xff;
	__builtin_memcpy(o->smac, data + 6, 6);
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
	if (eth == 0x0806) {
		if (l3 + 28 > end) return -1;
		__u16 op = rd16(l3 + 6);
		if (rd16(l3) != 1 || rd16(l3 + 2) != 0x0800 || l3[4] != 6 || l3[5] != 4 ||
		    (op != 1 && op != 2))
			return -1;
		__builtin_memcpy(o->sha, l3 + 8, 6);
		__builtin_memcpy(&o->src, l3 + 14, 4);
		__builtin_memcpy(&o->tpa, l3 + 24, 4);
		o->dst = o->tpa;
		o->arpop = (__u8)op;
		o->is_arp = 1;
		o->l3_off = (__u8)(l3 - data);
		return 1;
	}
	if (eth != 0x0800)
		return 0;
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
	    (off && (off * 8 + total > 65535))) return -1;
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
		/* RFC 1858 and RFC 3128 require inspecting the first TCP header
		 * and rejecting an offset of one. LAPIS has no ICMP reassembly. */
		if (o->proto == 1 || (o->proto == 6 &&
		    (off == 1 || (!off && (pl < 20 || l4 + 20 > end)))))
			return -1;
		/* First-fragment selectors are for admission only. Fragments never
		 * create protocol evidence. */
		if (!off && pl >= 4 && l4 + 4 <= end) {
			if (o->proto == 6 || o->proto == 17) {
				o->sport = rd16(l4);
				o->dport = rd16(l4 + 2);
			}
			if (o->proto == 6 && pl >= 14 && l4 + 14 <= end) {
				o->tcp_hlen = (l4[12] >> 4) * 4;
				if (o->tcp_hlen < 20) return -1;
				o->tcpflags = l4[13];
			}
			if (o->proto == 17 && pl >= 8 && l4 + 8 <= end && rd16(l4 + 4) < 8)
				return -1;
		}
		return 1;
	}
	if (o->proto == 6) {
		if (pl < 20 || l4 + 20 > end) return o->is_frag ? 1 : -1;
		__u32 hl = (l4[12] >> 4) * 4;
		if (hl < 20 || hl > pl || (!egress && l4 + hl > end)) return -1;
		o->sport = rd16(l4); o->dport = rd16(l4 + 2);
		o->seq = rd32(l4 + 4); o->ack = rd32(l4 + 8);
		o->tcpflags = l4[13]; o->tcp_hlen = (__u16)hl;
	} else if (o->proto == 17) {
		if (pl < 8 || l4 + 8 > end) return o->is_frag ? 1 : -1;
		__u32 ul = rd16(l4 + 4);
		if (ul < 8 || (!mf && ul > pl)) return -1;
		o->sport = rd16(l4); o->dport = rd16(l4 + 2);
		o->udplen = (__u16)ul;
		/* RFC 9000 s.14.1 / RFC 9369 s.3.2: recognize both directions of UDP/443. */
		__u16 quic_port = o->sport == 443 ? o->sport : o->dport;
		if (!o->is_frag && lapis_quic_undersized_initial(l4, end, pl, quic_port, ul))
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
		if ((o->sport == 53 || o->dport == 53) && !o->is_frag && ul >= 20 && l4 + 20 <= end) {
			const unsigned char *d = l4 + 8;
			__u16 bits = rd16(d + 2), qd = rd16(d + 4), an = rd16(d + 6);
			o->dnsid = rd16(d);
			o->qr = !!(bits & 0x8000);
            o->dns_key.cip = o->qr ? o->dst : o->src;
            o->dns_key.sip = o->qr ? o->src : o->dst;
            o->dns_key.cport = o->qr ? o->dport : o->sport;
            o->dns_key.txid = o->dnsid;
			if (!(bits & 0x7800) && (qd || an) &&
			    ((o->sport == 53 && (bits & 0x8000)) || (o->dport == 53 && !(bits & 0x8000))))
				o->dns_ok = 1;
			if (qd == 1)
				dns_question(d + 12, end, ul - 20, o);
		}
	} else if (o->proto == 1) {
		if (pl < 8 || l4 + 8 > end) return o->is_frag ? 1 : -1;
		o->icmptype = l4[0]; o->icmpcode = l4[1];
		o->icmpid = rd16(l4 + 4); o->icmpseq = rd16(l4 + 6);
		if (!o->is_frag && (o->icmptype == 3 || o->icmptype == 11 || o->icmptype == 12))
			lapis_parse_quote(l4 + 8, end, pl - 8, o);
	}
	return 1;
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

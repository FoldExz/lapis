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

/* FNV-1a over a single uncompressed question: label lengths + lower-cased labels
 * + qtype + qclass. Fully unrolled, 128 name bytes at most; anything else is
 * "partial" (qcomplete = 0), never a verdict by itself. */
LPP void dns_question(const unsigned char *n, const unsigned char *end, __u32 avail,
		      struct pkt *o)
{
	__u32 h = 2166136261U, left = 0;
#pragma unroll
	for (int i = 0; i < 128; i++) {
		if (n + i + 1 > end || (__u32)i >= avail)
			return;
		unsigned char c = n[i];
		if (!left) {
			if (c & 0xC0)
				return;                       /* compression pointer / reserved */
			if (!c) {
				if ((__u32)i + 5 > avail || n + i + 5 > end)
					return;
				h = (h ^ c) * 16777619U;
				h = (h ^ n[i + 1]) * 16777619U;
				h = (h ^ n[i + 2]) * 16777619U;
				h = (h ^ n[i + 3]) * 16777619U;
				h = (h ^ n[i + 4]) * 16777619U;
				o->dns_key.question[i] = 0;
				o->dns_key.question[i + 1] = n[i + 1];
				o->dns_key.question[i + 2] = n[i + 2];
				o->dns_key.question[i + 3] = n[i + 3];
				o->dns_key.question[i + 4] = n[i + 4];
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
		o->dns_key.question[i] = c;
		h = (h ^ c) * 16777619U;
	}
}

LPP int lapis_parse_frame(const unsigned char *data, const unsigned char *end, struct pkt *o)
{
	__builtin_memset(o, 0, sizeof(*o));
	if (data + 14 > end)
		return -1;
	o->len = (__u32)(end - data);
	__builtin_memcpy(o->smac, data + 6, 6);
	__u16 eth = rd16(data + 12);
	const unsigned char *l3 = data + 14;
	if (eth == 0x8100 || eth == 0x88a8 || eth == 0x9100) {
		if (l3 + 4 > end) return -1;
		eth = rd16(l3 + 2); l3 += 4;
		if (eth == 0x8100 || eth == 0x88a8 || eth == 0x9100) {
			if (l3 + 4 > end) return -1;
			eth = rd16(l3 + 2); l3 += 4;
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
		return 1;
	}
	if (eth != 0x0800)
		return 0;
	if (l3 + 20 > end) return -1;
	if ((l3[0] >> 4) != 4) return -1;
	__u32 ihl = (l3[0] & 15) * 4;
	if (ihl < 20 || l3 + ihl > end) return -1;
	__u32 total = rd16(l3 + 2);
	if (total < ihl || l3 + total > end) return -1;
	__u16 fr = rd16(l3 + 6);
	__u32 off = fr & 0x1fff, mf = !!(fr & 0x2000);
	if ((fr & 0x8000) || ((fr & 0x4000) && (off || mf)) ||
	    (mf && (!(total - ihl) || ((total - ihl) & 7))) ||
	    (off && (off * 8 + total - ihl > 65535 - 20))) return -1;
	o->proto = l3[9];
	o->ihl = (__u8)ihl;
	__builtin_memcpy(&o->src, l3 + 12, 4);
	__builtin_memcpy(&o->dst, l3 + 16, 4);
	o->is_frag = (off || mf);
	o->first_frag = (!off && mf);
	o->ip_pl = (__u16)(total - ihl);
	if (off || mf)
		return 1;                         /* later fragments carry no L4 header */
	const unsigned char *l4 = l3 + ihl;
	__u32 pl = total - ihl;
	if (o->proto == 6) {
		if (pl < 20 || l4 + 20 > end) return o->is_frag ? 1 : -1;
		__u32 hl = (l4[12] >> 4) * 4;
		if (hl < 20 || hl > pl || l4 + hl > end) return -1;
		o->sport = rd16(l4); o->dport = rd16(l4 + 2);
		o->seq = rd32(l4 + 4); o->ack = rd32(l4 + 8);
		o->tcpflags = l4[13]; o->tcp_hlen = (__u16)hl;
	} else if (o->proto == 17) {
		if (pl < 8 || l4 + 8 > end) return o->is_frag ? 1 : -1;
		__u32 ul = rd16(l4 + 4);
		if (ul < 8 || (!mf && ul > pl)) return -1;
		o->sport = rd16(l4); o->dport = rd16(l4 + 2);
		o->udplen = (__u16)ul;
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
	}
	return 1;
}
#endif

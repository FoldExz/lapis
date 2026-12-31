/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* DNS question fingerprint and header parser for LAPIS S0 stage. */
#ifndef LAPIS_PARSE_DNS_H
#define LAPIS_PARSE_DNS_H

#include "lapis/parse/common.h"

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
	}
	/* A12-6: Preserve wire-case in dns_key.question for DNS 0x20 anti-spoofing,
	 * while keeping diagnostic qfp case-insensitive per RFC 1035. */
	o->dns_key.question[pos] = c;
	unsigned char hc = (c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32) : c;
	q->hash = (q->hash ^ hc) * 16777619U;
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
		}
		o->dns_key.question[pos] = c;
		unsigned char hc = (c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32) : c;
		h = (h ^ hc) * 16777619U;
	}
}
#endif

LPP void lapis_parse_dns(const unsigned char *l4, const unsigned char *end,
			 __u32 ul, struct pkt *o)
{
	if ((o->sport == 53 || o->dport == 53) && (!o->is_frag || (o->first_frag && o->sport == 53)) && ul >= 20 && l4 + 20 <= end) {
		const unsigned char *d = l4 + 8;
		__u16 bits = rd16(d + 2), qd = rd16(d + 4), an = rd16(d + 6);
		o->dnsid = rd16(d);
		o->qr = !!(bits & 0x8000);
		o->dns_key.cip = o->qr ? o->dst : o->src;
		o->dns_key.sip = o->qr ? o->src : o->dst;
		o->dns_key.cport = o->qr ? o->dport : o->sport;
		o->dns_key.txid = o->dnsid;
		/* A12-6: RFC 1035/6891: opcode == 0, reserved Z bit (0x0040) == 0,
		 * queries must have qd == 1, responses must have qd <= 1 and (qd || an). */
		int qd_ok = o->qr ? (qd <= 1 && (qd || an)) : (qd == 1);
		if (!(bits & 0x7840) && qd_ok &&
		    ((o->sport == 53 && (bits & 0x8000)) || (o->dport == 53 && !(bits & 0x8000))))
			o->dns_ok = 1;
		if (qd == 1)
			dns_question(d + 12, end, ul - 20, o);
	}
}

#endif

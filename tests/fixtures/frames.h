/* Shared synthetic frame builders; fixtures deliberately do not validate checksums. */
#ifndef LAPIS_FRAMES_H
#define LAPIS_FRAMES_H
struct frame { unsigned char b[1700]; int n; };
static const unsigned char MAC_N1[6] = { 2, 0, 0, 0, 1, 1 }, MAC_N2[6] = { 2, 0, 0, 0, 2, 2 }, MAC_N3[6] = { 2, 0, 0, 0, 3, 3 };

static void p16(unsigned char *b, int o, unsigned v) { b[o] = v >> 8; b[o + 1] = v; }
static void p32(unsigned char *b, int o, unsigned v) { p16(b, o, v >> 16); p16(b, o + 2, v); }

static int f_eth(struct frame *f, const unsigned char *d, const unsigned char *s, unsigned type)
{
	memset(f->b, 0, sizeof(f->b));
	memcpy(f->b, d, 6); memcpy(f->b + 6, s, 6); p16(f->b, 12, type);
	return 14;
}
/* returns offset of L4; total length patched by f_done() */
static int f_ip(struct frame *f, int o, __u32 src, __u32 dst, int proto, unsigned fragfield)
{
	unsigned char *ip = f->b + o;
	ip[0] = 0x45; ip[8] = 64; ip[9] = proto;
	p16(ip, 6, fragfield);
	memcpy(ip + 12, &src, 4); memcpy(ip + 16, &dst, 4);
	return o + 20;
}
static void f_done(struct frame *f, int len) { f->n = len; p16(f->b, 14 + 2, len - 14); }
static void f_pad(struct frame *f) { if (f->n < 60) { f->n = 60; } }

static inline void f_vlan(struct frame *f, unsigned eth, unsigned vid)
{
	memmove(f->b + 16, f->b + 12, f->n - 12);
	p16(f->b, 12, eth);
	p16(f->b, 14, vid);
	f->n += 4;
}

static inline void f_ipv6(struct frame *f, const __u8 *src, const __u8 *dst,
                          unsigned next, unsigned hop, unsigned payload)
{
	f_eth(f, MAC_N2, MAC_N1, 0x86dd);
	f->n = 54 + payload;
	f->b[14] = 0x60;
	p16(f->b, 18, payload);
	f->b[20] = next;
	f->b[21] = hop;
	memcpy(f->b + 22, src, 16);
	memcpy(f->b + 38, dst, 16);
	if (next == 17 && payload >= 8) p16(f->b, 58, payload);
}

static void f_tcp(struct frame *f, __u32 s, __u32 d, int sp, int dp, unsigned flags, unsigned seq, unsigned ack,
		  const unsigned char *smac)
{
	int o = f_eth(f, MAC_N2, smac, 0x0800);
	o = f_ip(f, o, s, d, 6, 0);
	p16(f->b, o, sp); p16(f->b, o + 2, dp); p32(f->b, o + 4, seq); p32(f->b, o + 8, ack);
	f->b[o + 12] = 5 << 4; f->b[o + 13] = flags; p16(f->b, o + 14, 1000);
	p16(f->b, 16, 40);                 /* IP total length: 20 IP + 20 TCP, no payload, as on the wire */
	f_done(f, o + 20);
}
static void f_udp(struct frame *f, __u32 s, __u32 d, int sp, int dp, int paylen, const unsigned char *smac)
{
	int o = f_eth(f, MAC_N2, smac, 0x0800);
	o = f_ip(f, o, s, d, 17, 0);
	p16(f->b, o, sp); p16(f->b, o + 2, dp); p16(f->b, o + 4, 8 + paylen);
	f_done(f, o + 8 + paylen);
}

static inline void f_dhcp_reply(struct frame *f, __u32 server, __u32 destination,
                                const unsigned char *client)
{
	f_udp(f, server, destination, 67, 68, 244, MAC_N1);
	unsigned char *bootp = f->b + 42;
	bootp[0] = 2;
	bootp[1] = 1;
	bootp[2] = 6;
	memcpy(bootp + 28, client, 6);
	p32(bootp, 236, 0x63825363U);
	bootp[240] = 53;
	bootp[241] = 1;
	bootp[242] = 2;
	bootp[243] = 255;
}

static void f_icmp(struct frame *f, __u32 s, __u32 d, int type, int code, int id, const unsigned char *smac)
{
	int o = f_eth(f, MAC_N2, smac, 0x0800);
	o = f_ip(f, o, s, d, 1, 0);
	f->b[o] = type; f->b[o + 1] = code; p16(f->b, o + 4, id); p16(f->b, o + 6, 1);
	f_done(f, o + 8 + 20);
}
static int wire_name(unsigned char *o, const char *dotted)
{
	int n = 0; const char *p = dotted;
	while (*p) {
		const char *q = strchr(p, '.'); int l = q ? (int)(q - p) : (int)strlen(p);
		o[n++] = l; memcpy(o + n, p, l); n += l; p += l; if (*p == '.') p++;
	}
	o[n++] = 0;
	return n;
}
static void f_dns(struct frame *f, __u32 s, __u32 d, int sp, int dp, unsigned id, int resp, const unsigned char *name, int nlen,
		  const unsigned char *smac)
{
	int o = f_eth(f, MAC_N2, smac, 0x0800);
	o = f_ip(f, o, s, d, 17, 0);
	int dl = 12 + nlen + 4;
	p16(f->b, o, sp); p16(f->b, o + 2, dp); p16(f->b, o + 4, 8 + dl);
	unsigned char *q = f->b + o + 8;
	p16(q, 0, id); p16(q, 2, resp ? 0x8180 : 0x0100); p16(q, 4, 1); p16(q, 6, resp ? 1 : 0);
	memcpy(q + 12, name, nlen); p16(q, 12 + nlen, 16); p16(q, 12 + nlen + 2, 1);
	f_done(f, o + 8 + dl);
}
static void f_arp(struct frame *f, int op, const unsigned char *smac, const unsigned char *sha, __u32 spa, __u32 tpa)
{
	int o = f_eth(f, (const unsigned char[]){ 255, 255, 255, 255, 255, 255 }, smac, 0x0806);
	p16(f->b, o, 1); p16(f->b, o + 2, 0x0800); f->b[o + 4] = 6; f->b[o + 5] = 4; p16(f->b, o + 6, op);
	memcpy(f->b + o + 8, sha, 6); memcpy(f->b + o + 14, &spa, 4); memcpy(f->b + o + 24, &tpa, 4);
	f->n = o + 28; f_pad(f);
}


#endif

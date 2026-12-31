/* LAPIS Programmable eBPF ACL — Policy JSON Parser (Canonical & RFC 8519/9899/10065 YANG-JSON). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "acl_policy_json.h"

static int str_to_act(const char *s, __u8 *out)
{
	if (!strcmp(s, "permit-inspect") || !strcmp(s, "accept") || !strcmp(s, "ietf-access-control-list:accept"))
		{ *out = LAPIS_ACL_ACT_PERMIT_INSPECT; return 0; }
	if (!strcmp(s, "permit-bypass") || !strcmp(s, "bypass"))
		{ *out = LAPIS_ACL_ACT_PERMIT_BYPASS; return 0; }
	if (!strcmp(s, "drop") || !strcmp(s, "ietf-access-control-list:drop"))
		{ *out = LAPIS_ACL_ACT_DROP; return 0; }
	if (!strcmp(s, "reject") || !strcmp(s, "ietf-access-control-list:reject"))
		{ *out = LAPIS_ACL_ACT_REJECT; return 0; }
	if (!strcmp(s, "redirect"))
		{ *out = LAPIS_ACL_ACT_REDIRECT; return 0; }
	return -1;
}

/* ---- Minimal bounded recursive-descent JSON reader (0 external dependencies) ---- */
struct jparse {
	const char *s;
	size_t n;
	size_t i;
	int depth;
	char *err;
	size_t err_sz;
};

static void jp_err(struct jparse *p, const char *msg)
{
	if (p->err && p->err_sz && !p->err[0])
		snprintf(p->err, p->err_sz, "%s", msg);
}

static void jp_ws(struct jparse *p)
{
	while (p->i < p->n && (p->s[p->i] == ' ' || p->s[p->i] == '\t' || p->s[p->i] == '\n' || p->s[p->i] == '\r'))
		p->i++;
}

static int jp_expect(struct jparse *p, char c)
{
	jp_ws(p);
	if (p->i >= p->n || p->s[p->i] != c) return -1;
	p->i++;
	return 0;
}

static int jp_hex4(const char *s, unsigned *out)
{
	unsigned v = 0;
	for (int i = 0; i < 4; i++) {
		char c = s[i];
		unsigned d;
		if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
		else if (c >= 'a' && c <= 'f') d = (unsigned)(10 + c - 'a');
		else if (c >= 'A' && c <= 'F') d = (unsigned)(10 + c - 'A');
		else return -1;
		v = (v << 4) | d;
	}
	*out = v;
	return 0;
}

static int jp_str(struct jparse *p, char *out, size_t out_sz)
{
	jp_ws(p);
	if (p->i >= p->n || p->s[p->i] != '"') return -1;
	p->i++;
	size_t w = 0;
	while (p->i < p->n) {
		unsigned char uc = (unsigned char)p->s[p->i++];
		if (uc == '"') {
			if (out && out_sz) out[w] = '\0';
			return 0;
		}
		/* RFC 8259: unescaped control characters 0x00..0x1F are forbidden. */
		if (uc < 0x20U) return -1;
		if (uc == '\\') {
			if (p->i >= p->n) return -1;
			char esc = p->s[p->i++];
			if (esc == '"' || esc == '\\' || esc == '/') {
				uc = (unsigned char)esc;
			} else if (esc == 'b') { uc = '\b'; }
			else if (esc == 'f') { uc = '\f'; }
			else if (esc == 'n') { uc = '\n'; }
			else if (esc == 'r') { uc = '\r'; }
			else if (esc == 't') { uc = '\t'; }
			else if (esc == 'u') {
				if (p->i + 4 > p->n) return -1;
				unsigned cp = 0;
				if (jp_hex4(p->s + p->i, &cp) != 0) return -1;
				p->i += 4;
				/* Reject NUL (\u0000) and lone UTF-16 surrogates. */
				if (cp == 0 || (cp >= 0xD800U && cp <= 0xDFFFU)) return -1;
				char utf8[3];
				size_t ulen = 0;
				if (cp < 0x80U) {
					utf8[0] = (char)cp; ulen = 1;
				} else if (cp < 0x800U) {
					utf8[0] = (char)(0xC0U | (cp >> 6));
					utf8[1] = (char)(0x80U | (cp & 0x3FU));
					ulen = 2;
				} else {
					utf8[0] = (char)(0xE0U | (cp >> 12));
					utf8[1] = (char)(0x80U | ((cp >> 6) & 0x3FU));
					utf8[2] = (char)(0x80U | (cp & 0x3FU));
					ulen = 3;
				}
				if (out) {
					if (w + ulen >= out_sz) return -1;
					memcpy(out + w, utf8, ulen);
					w += ulen;
				}
				continue;
			} else {
				return -1; /* invalid escape sequence */
			}
		}
		if (out) {
			if (w + 1 >= out_sz) return -1; /* reject silent truncation */
			out[w++] = (char)uc;
		}
	}
	return -1;
}

struct jp_key_set {
	char keys[64][64];
	unsigned n;
};

static int jp_key_add(struct jp_key_set *ks, const char *k)
{
	for (unsigned i = 0; i < ks->n; i++) {
		if (strcmp(ks->keys[i], k) == 0) return -1;
	}
	if (ks->n >= 64)
		return -1;
	snprintf(ks->keys[ks->n], sizeof(ks->keys[0]), "%s", k);
	ks->n++;
	return 0;
}

static __u64 dec_boot_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0)
		return 0ULL;
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static __u64 dec_wall_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0)
		return 0ULL;
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static int dec_read_boot_id(char out[64])
{
	out[0] = '\0';
	int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
	if (fd < 0) return -1;
	ssize_t n = read(fd, out, 63);
	close(fd);
	if (n <= 0) { out[0] = '\0'; return -1; }
	out[n] = '\0';
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' '))
		out[--n] = '\0';
	return n > 0 ? 0 : -1;
}

static int jp_u64(struct jparse *p, __u64 *out)
{
	jp_ws(p);
	if (p->i >= p->n || !isdigit((unsigned char)p->s[p->i])) return -1;
	if (p->s[p->i] == '0' && p->i + 1 < p->n && isdigit((unsigned char)p->s[p->i + 1]))
		return -1;
	__u64 v = 0;
	while (p->i < p->n && isdigit((unsigned char)p->s[p->i])) {
		__u64 d = (__u64)(p->s[p->i++] - '0');
		if (v > (UINT64_MAX - d) / 10ULL) return -1;
		v = v * 10ULL + d;
	}
	*out = v;
	return 0;
}

/* The Web API uses RFC 7951 decimal strings for uint64 masks and rates. */
static int jp_u64_wire(struct jparse *p, __u64 *out)
{
	jp_ws(p);
	int quoted = p->i < p->n && p->s[p->i] == '"';
	if (quoted && (++p->i >= p->n || !isdigit((unsigned char)p->s[p->i]))) return -1;
	if (jp_u64(p, out)) return -1;
	if (quoted && (p->i >= p->n || p->s[p->i++] != '"')) return -1;
	return 0;
}

static int jp_bool(struct jparse *p, int *out)
{
	jp_ws(p);
	if (p->i + 4 <= p->n && !memcmp(p->s + p->i, "true", 4)) { p->i += 4; *out = 1; return 0; }
	if (p->i + 5 <= p->n && !memcmp(p->s + p->i, "false", 5)) { p->i += 5; *out = 0; return 0; }
	return -1;
}

static int jp_skip(struct jparse *p)
{
	if (++p->depth > 32) { jp_err(p, "JSON nesting too deep"); return -1; }
	jp_ws(p);
	if (p->i >= p->n) return -1;
	char c = p->s[p->i];
	int rc = 0;
	if (c == '"') {
		rc = jp_str(p, NULL, 0);
	} else if (c == '{') {
		p->i++;
		jp_ws(p);
		if (p->i < p->n && p->s[p->i] == '}') { p->i++; }
		else {
			for (;;) {
				if (jp_str(p, NULL, 0) || jp_expect(p, ':') || jp_skip(p)) { rc = -1; break; }
				jp_ws(p);
				if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
				if (p->i < p->n && p->s[p->i] == '}') { p->i++; break; }
				rc = -1; break;
			}
		}
	} else if (c == '[') {
		p->i++;
		jp_ws(p);
		if (p->i < p->n && p->s[p->i] == ']') { p->i++; }
		else {
			for (;;) {
				if (jp_skip(p)) { rc = -1; break; }
				jp_ws(p);
				if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
				if (p->i < p->n && p->s[p->i] == ']') { p->i++; break; }
				rc = -1; break;
			}
		}
	} else if (c == 't' && p->i + 4 <= p->n && !memcmp(p->s + p->i, "true", 4)) { p->i += 4; }
	else if (c == 'f' && p->i + 5 <= p->n && !memcmp(p->s + p->i, "false", 5)) { p->i += 5; }
	else if (c == 'n' && p->i + 4 <= p->n && !memcmp(p->s + p->i, "null", 4)) { p->i += 4; }
	else if (c == '-' || isdigit((unsigned char)c)) {
		if (c == '-') p->i++;
		if (p->i >= p->n || !isdigit((unsigned char)p->s[p->i])) { rc = -1; }
		else {
			if (p->s[p->i] == '0') {
				p->i++;
				if (p->i < p->n && isdigit((unsigned char)p->s[p->i])) rc = -1;
			} else {
				while (p->i < p->n && isdigit((unsigned char)p->s[p->i])) p->i++;
			}
			if (!rc && p->i < p->n && p->s[p->i] == '.') {
				p->i++;
				if (p->i >= p->n || !isdigit((unsigned char)p->s[p->i])) rc = -1;
				else while (p->i < p->n && isdigit((unsigned char)p->s[p->i])) p->i++;
			}
			if (!rc && p->i < p->n && (p->s[p->i] == 'e' || p->s[p->i] == 'E')) {
				p->i++;
				if (p->i < p->n && (p->s[p->i] == '+' || p->s[p->i] == '-')) p->i++;
				if (p->i >= p->n || !isdigit((unsigned char)p->s[p->i])) rc = -1;
				else while (p->i < p->n && isdigit((unsigned char)p->s[p->i])) p->i++;
			}
		}
	} else {
		rc = -1;
	}
	p->depth--;
	return rc;
}

static int parse_hex_str(const char *s, __u8 out[32], __u8 *len_out)
{
	size_t n = strlen(s);
	if (!n || (n & 1U) || n > 64) return -1;
	for (size_t i = 0; i < n / 2; i++) {
		unsigned hi, lo;
		char a = s[i * 2], b = s[i * 2 + 1];
		if (a >= '0' && a <= '9') hi = (unsigned)(a - '0');
		else if (a >= 'a' && a <= 'f') hi = (unsigned)(10 + a - 'a');
		else if (a >= 'A' && a <= 'F') hi = (unsigned)(10 + a - 'A');
		else return -1;
		if (b >= '0' && b <= '9') lo = (unsigned)(b - '0');
		else if (b >= 'a' && b <= 'f') lo = (unsigned)(10 + b - 'a');
		else if (b >= 'A' && b <= 'F') lo = (unsigned)(10 + b - 'A');
		else return -1;
		out[i] = (__u8)((hi << 4) | lo);
	}
	*len_out = (__u8)(n / 2);
	return 0;
}

static int parse_cidr4_j(const char *s, struct lapis_acl_cidr4 *out)
{
	if (!s || !s[0]) return -1;
	char buf[64];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *sl = strchr(buf, '/');
	__u8 plen = 32;
	if (sl) {
		*sl++ = '\0';
		if (!isdigit((unsigned char)*sl)) return -1;
		char *end = NULL;
		errno = 0;
		unsigned long v = strtoul(sl, &end, 10);
		if (errno || !*sl || *end || v > 32) return -1;
		plen = (__u8)v;
	}
	struct in_addr a;
	if (inet_pton(AF_INET, buf, &a) != 1) return -1;
	__u32 m = plen == 0 ? 0U : (plen >= 32 ? ~0U : htonl(~0U << (32U - plen)));
	out->ip = a.s_addr & m;
	out->prefixlen = plen;
	return 0;
}

static int parse_cidr6_j(const char *s, struct lapis_acl_cidr6 *out)
{
	if (!s || !s[0]) return -1;
	char buf[96];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *sl = strchr(buf, '/');
	__u8 plen = 128;
	if (sl) {
		*sl++ = '\0';
		if (!isdigit((unsigned char)*sl)) return -1;
		char *end = NULL;
		errno = 0;
		unsigned long v = strtoul(sl, &end, 10);
		if (errno || !*sl || *end || v > 128) return -1;
		plen = (__u8)v;
	}
	struct in6_addr a;
	if (inet_pton(AF_INET6, buf, &a) != 1) return -1;
	/* Reject IPv4-mapped IPv6 addresses (::ffff:0:0/96) per RFC 4291 / anti-bypass. */
	static const __u8 v4_mapped_pfx[12] = {0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF};
	if (plen >= 96 && memcmp(a.s6_addr, v4_mapped_pfx, 12) == 0) return -1;
	memset(out->ip, 0, 16);
	unsigned full = plen / 8U, rem = plen % 8U;
	if (full) memcpy(out->ip, a.s6_addr, full);
	if (rem) out->ip[full] = (__u8)(a.s6_addr[full] & (0xFFU << (8U - rem)));
	out->prefixlen = plen;
	return 0;
}

static int parse_ext_obj(struct jparse *p, struct lapis_acl_rule_spec *r)
{
	if (jp_expect(p, '{')) return -1;
	jp_ws(p);
	if (p->i < p->n && p->s[p->i] == '}') { p->i++; return 0; }
	r->has_ext = 1;
	struct jp_key_set ks = {};
	for (;;) {
		char k[48], sv[68];
		__u8 hbuf[32], hlen = 0;
		if (jp_str(p, k, sizeof(k)) || jp_key_add(&ks, k) || jp_expect(p, ':')) return -1;
		__u64 v = 0;
		if (!strcmp(k, "flags")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->ext.flags = (__u32)v; }
		else if (!strcmp(k, "mpls_min")) { if (jp_u64(p, &v) || v > 0xFFFFFULL) return -1; r->ext.mpls_label_min = (__u32)v; }
		else if (!strcmp(k, "mpls_max")) { if (jp_u64(p, &v) || v > 0xFFFFFULL) return -1; r->ext.mpls_label_max = (__u32)v; }
		else if (!strcmp(k, "mpls_tc")) { if (jp_u64(p, &v) || v > 7ULL) return -1; r->ext.mpls_tc = (__u8)v; }
		else if (!strcmp(k, "mpls_bos")) { if (jp_u64(p, &v) || v > 1ULL) return -1; r->ext.mpls_bos = (__u8)v; }
		else if (!strcmp(k, "mpls_ttl_min")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->ext.mpls_ttl_min = (__u8)v; }
		else if (!strcmp(k, "mpls_ttl_max")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->ext.mpls_ttl_max = (__u8)v; }
		else if (!strcmp(k, "isid_min")) { if (jp_u64(p, &v) || v > 0xFFFFFFULL) return -1; r->ext.isid_min = (__u32)v; }
		else if (!strcmp(k, "isid_max")) { if (jp_u64(p, &v) || v > 0xFFFFFFULL) return -1; r->ext.isid_max = (__u32)v; }
		else if (!strcmp(k, "isid_neq")) { if (jp_u64(p, &v) || v > 1ULL) return -1; r->isid_neq = (__u8)v; }
		else if (!strcmp(k, "ipv6_flow_val")) { if (jp_u64(p, &v) || v > 0xFFFFFULL) return -1; r->ext.ipv6_flow_val = (__u32)v; }
		else if (!strcmp(k, "ipv6_flow_mask")) { if (jp_u64(p, &v) || v > 0xFFFFFULL) return -1; r->ext.ipv6_flow_mask = (__u32)v; }
		else if (!strcmp(k, "icmp_type")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->ext.icmp_type = (__u8)v; }
		else if (!strcmp(k, "icmp_code")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->ext.icmp_code = (__u8)v; }
		else if (!strcmp(k, "icmp_rest_val")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->ext.icmp_rest_val = (__u32)v; }
		else if (!strcmp(k, "icmp_rest_mask")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->ext.icmp_rest_mask = (__u32)v; }
		else if (!strcmp(k, "src4_val")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->ext.src4_val = (__u32)v; }
		else if (!strcmp(k, "src4_mask")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->ext.src4_mask = (__u32)v; }
		else if (!strcmp(k, "dst4_val")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->ext.dst4_val = (__u32)v; }
		else if (!strcmp(k, "dst4_mask")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->ext.dst4_mask = (__u32)v; }
		else if (!strcmp(k, "pkt_len_min")) { if (jp_u64(p, &v) || v > 65535ULL) return -1; r->ext.pkt_len_min = (__u16)v; }
		else if (!strcmp(k, "pkt_len_max")) { if (jp_u64(p, &v) || v > 65535ULL) return -1; r->ext.pkt_len_max = (__u16)v; }
		else if (!strcmp(k, "inner_vlan_min")) { if (jp_u64(p, &v) || v > 4095ULL) return -1; r->ext.inner_vlan_min = (__u16)v; }
		else if (!strcmp(k, "inner_vlan_max")) { if (jp_u64(p, &v) || v > 4095ULL) return -1; r->ext.inner_vlan_max = (__u16)v; }
		else if (!strcmp(k, "vlan_pcp")) { if (jp_u64(p, &v) || v > 7ULL) return -1; r->ext.vlan_pcp = (__u8)v; }
		else if (!strcmp(k, "vlan_ftype")) { if (jp_u64(p, &v) || v > 3ULL) return -1; r->ext.vlan_frame_type = (__u8)v; }
		else if (!strcmp(k, "ecn")) { if (jp_u64(p, &v) || v > 3ULL) return -1; r->ext.ecn = (__u8)v; }
		else if (!strcmp(k, "tcp_win_min")) { if (jp_u64(p, &v) || v > 65535ULL) return -1; r->ext.tcp_win_min = (__u16)v; }
		else if (!strcmp(k, "tcp_win_max")) { if (jp_u64(p, &v) || v > 65535ULL) return -1; r->ext.tcp_win_max = (__u16)v; }
		else if (!strcmp(k, "tcp_doff_min")) { if (jp_u64(p, &v) || v > 15ULL) return -1; r->ext.tcp_doff_min = (__u8)v; }
		else if (!strcmp(k, "tcp_doff_max")) { if (jp_u64(p, &v) || v > 15ULL) return -1; r->ext.tcp_doff_max = (__u8)v; }
		else if (!strcmp(k, "ethertype")) { if (jp_u64(p, &v) || v > 65535ULL) return -1; r->ext.ethertype = (__u16)v; }
		else if (!strcmp(k, "l3_proto")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->ext.l3_proto = (__u8)v; }
		else if (!strcmp(k, "src6_val")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 16) return -1; memcpy(r->ext.src6_val, hbuf, 16); }
		else if (!strcmp(k, "src6_mask")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 16) return -1; memcpy(r->ext.src6_mask, hbuf, 16); }
		else if (!strcmp(k, "dst6_val")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 16) return -1; memcpy(r->ext.dst6_val, hbuf, 16); }
		else if (!strcmp(k, "dst6_mask")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 16) return -1; memcpy(r->ext.dst6_mask, hbuf, 16); }
		else if (!strcmp(k, "smac")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 6) return -1; memcpy(r->ext.smac, hbuf, 6); }
		else if (!strcmp(k, "smac_mask")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 6) return -1; memcpy(r->ext.smac_mask, hbuf, 6); }
		else if (!strcmp(k, "dmac")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 6) return -1; memcpy(r->ext.dmac, hbuf, 6); }
		else if (!strcmp(k, "dmac_mask")) { if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, hbuf, &hlen) || hlen != 6) return -1; memcpy(r->ext.dmac_mask, hbuf, 6); }
		else if (jp_skip(p)) return -1;
		jp_ws(p);
		if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
		if (p->i < p->n && p->s[p->i] == '}') { p->i++; return 0; }
		return -1;
	}
}

static int parse_payload_match_yang(struct jparse *p, struct lapis_acl_rule_spec *r)
{
	if (jp_expect(p, '{')) return -1;
	jp_ws(p);
	if (p->i < p->n && p->s[p->i] == '}') { p->i++; return 0; }
	struct jp_key_set ks = {};
	for (;;) {
		char k[32], sv[128];
		__u64 v = 0;
		if (jp_str(p, k, sizeof(k)) || jp_key_add(&ks, k) || jp_expect(p, ':')) return -1;
		if (!strcmp(k, "offset")) {
			if (jp_str(p, sv, sizeof(sv))) return -1;
			if (!strcmp(sv, "layer2")) r->pay_anchor = 0;
			else if (!strcmp(sv, "layer3")) r->pay_anchor = 1;
			else if (!strcmp(sv, "layer4")) r->pay_anchor = 2;
			else return -1;
		} else if (!strcmp(k, "length")) {
			if (jp_u64(p, &v) || v > LAPIS_ACL_PAY_OFF_MAX) return -1;
			r->pay_off = (__u16)v;
		} else if (!strcmp(k, "pattern")) {
			__u8 plen = 0;
			if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, r->pay_pat, &plen)) return -1;
			r->pay_len = plen;
			memset(r->pay_mask, 0xFF, plen);
		} else if (!strcmp(k, "operator")) {
			if (jp_str(p, sv, sizeof(sv))) return -1;
			__u8 op = 0;
			if (!strcmp(sv, "match")) op = LAPIS_PAY_OP_MATCH;
			else if (!strcmp(sv, "not")) op = LAPIS_PAY_OP_NOT;
			else if (!strcmp(sv, "any")) op = LAPIS_PAY_OP_ANY;
			else return -1;
			r->op_flags = (__u8)((r->op_flags & 0xF0U) | op);
		} else if (jp_skip(p)) {
			return -1;
		}
		jp_ws(p);
		if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
		if (p->i < p->n && p->s[p->i] == '}') { p->i++; return 0; }
		return -1;
	}
}

static int parse_rule_obj(struct jparse *p, struct lapis_acl_rule_spec *r)
{
	memset(r, 0, sizeof(*r));
	if (jp_expect(p, '{')) return -1;
	jp_ws(p);
	if (p->i < p->n && p->s[p->i] == '}') { p->i++; return -1; }
	int have_pay_mask = 0, have_rl_mode = 0;
	__u8 pay_mask_len = 0;
	struct jp_key_set ks = {};
	for (;;) {
		char k[48], sv[128];
		__u64 v = 0;
		if (jp_str(p, k, sizeof(k)) || jp_key_add(&ks, k) || jp_expect(p, ':')) return -1;
		if (!strcmp(k, "seq")) { if (jp_u64(p, &v) || v == 0 || v >= 0xFFFFFFFFULL) return -1; r->seq = (__u32)v; }
		else if (!strcmp(k, "action") || !strcmp(k, "forwarding")) {
			if (jp_str(p, sv, sizeof(sv)) || str_to_act(sv, &r->action)) { jp_err(p, "invalid ACL action"); return -1; }
		} else if (!strcmp(k, "stage")) { if (jp_u64(p, &v) || v > 1ULL) return -1; r->ddos_stage = (__u8)v; }
		else if (!strcmp(k, "match_flags")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->match_flags |= (__u8)v; }
		else if (!strcmp(k, "l3_proto")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->l3_proto = (__u8)v; r->match_flags |= LAPIS_ACE_F_L3_PROTO; }
		else if (!strcmp(k, "l4_proto") || !strcmp(k, "protocol")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->l4_proto = (__u8)v; r->match_flags |= LAPIS_ACE_F_L4_PROTO; }
		else if (!strcmp(k, "ethertype")) { if (jp_u64(p, &v) || v > 65535ULL) return -1; r->ethertype = (__u16)v; r->match_flags |= LAPIS_ACE_F_ETHERTYPE; }
		else if (!strcmp(k, "vlan_min")) { if (jp_u64(p, &v) || v > 4095) return -1; r->vlan_min = (__u16)v; r->match_flags |= LAPIS_ACE_F_VLAN; }
		else if (!strcmp(k, "vlan_max")) { if (jp_u64(p, &v) || v > 4095) return -1; r->vlan_max = (__u16)v; r->match_flags |= LAPIS_ACE_F_VLAN; }
		else if (!strcmp(k, "vlan_neq")) { if (jp_u64(p, &v) || v > 1ULL) return -1; r->vlan_neq = (__u8)v; }
		else if (!strcmp(k, "sport_min")) { if (jp_u64(p, &v) || v > 65535) return -1; r->sport_min = (__u16)v; r->match_flags |= LAPIS_ACE_F_SPORT_RNG; }
		else if (!strcmp(k, "sport_max")) { if (jp_u64(p, &v) || v > 65535) return -1; r->sport_max = (__u16)v; r->match_flags |= LAPIS_ACE_F_SPORT_RNG; }
		else if (!strcmp(k, "dport_min")) { if (jp_u64(p, &v) || v > 65535) return -1; r->dport_min = (__u16)v; r->match_flags |= LAPIS_ACE_F_DPORT_RNG; }
		else if (!strcmp(k, "dport_max")) { if (jp_u64(p, &v) || v > 65535) return -1; r->dport_max = (__u16)v; r->match_flags |= LAPIS_ACE_F_DPORT_RNG; }
		else if (!strcmp(k, "icmp_type")) { if (jp_u64(p, &v) || v > 255) return -1; r->icmp_type = (__u8)v; r->match_flags |= LAPIS_ACE_F_ICMP_TYPE; }
		else if (!strcmp(k, "dscp_val")) { if (jp_u64(p, &v) || v > 63) return -1; r->dscp_val = (__u8)v; }
		else if (!strcmp(k, "dscp_mask")) { if (jp_u64(p, &v) || v > 63) return -1; r->dscp_mask = (__u8)v; }
		else if (!strcmp(k, "ttl_op")) { if (jp_u64(p, &v) || v > 6ULL) return -1; r->ttl_op = (__u8)v; }
		else if (!strcmp(k, "ttl_val")) { if (jp_u64(p, &v) || v > 255) return -1; r->ttl_val = (__u8)v; }
		else if (!strcmp(k, "tcp_flags_op")) { if (jp_u64(p, &v) || v > 4ULL) return -1; r->tcp_flags_op = (__u8)v; }
		else if (!strcmp(k, "tcp_flags_val") || !strcmp(k, "flags-bitmask")) {
			if (jp_u64(p, &v)) return -1;
			if (v > 0xFFULL) { jp_err(p, "E_ACL_UNSUPPORTED_TCP_BIT: TCP byte-12 reserved/AE bits unsupported"); return -1; }
			r->tcp_flags_val = (__u8)v;
			if (!strcmp(k, "flags-bitmask") && !r->tcp_flags_op) {
				r->tcp_flags_op = LAPIS_TCP_OP_MATCH;
				if (!r->tcp_flags_mask) r->tcp_flags_mask = (__u8)v;
			}
		} else if (!strcmp(k, "tcp_flags_mask")) {
			if (jp_u64(p, &v)) return -1;
			if (v > 0xFFULL) { jp_err(p, "E_ACL_UNSUPPORTED_TCP_BIT: TCP byte-12 reserved/AE bits unsupported"); return -1; }
			r->tcp_flags_mask = (__u8)v;
		} else if (!strcmp(k, "frag_req")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->frag_req = (__u8)v; }
		else if (!strcmp(k, "frag_mask")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->frag_mask = (__u8)v; }
		else if (!strcmp(k, "op_flags")) { if (jp_u64(p, &v) || v > 255ULL) return -1; r->op_flags = (__u8)v; }
		else if (!strcmp(k, "ipv6_ext_req")) { if (jp_u64(p, &v) || v > 65535ULL) return -1; r->ipv6_ext_req = (__u16)v; }
		else if (!strcmp(k, "payload-match")) {
			if (parse_payload_match_yang(p, r)) return -1;
		}
		else if (!strcmp(k, "src") || !strcmp(k, "source-ipv4-network")) {
			if (jp_str(p, sv, sizeof(sv)) || parse_cidr4_j(sv, &r->src_cidr)) return -1;
			r->has_src_cidr = 1; r->l3_proto = LAPIS_L3_IPV4; r->match_flags |= LAPIS_ACE_F_L3_PROTO;
		} else if (!strcmp(k, "dst") || !strcmp(k, "destination-ipv4-network")) {
			if (jp_str(p, sv, sizeof(sv)) || parse_cidr4_j(sv, &r->dst_cidr)) return -1;
			r->has_dst_cidr = 1; r->l3_proto = LAPIS_L3_IPV4; r->match_flags |= LAPIS_ACE_F_L3_PROTO;
		} else if (!strcmp(k, "src6") || !strcmp(k, "source-ipv6-network")) {
			if (jp_str(p, sv, sizeof(sv)) || parse_cidr6_j(sv, &r->src_cidr6)) return -1;
			r->has_src_cidr6 = 1; r->l3_proto = LAPIS_L3_IPV6; r->match_flags |= LAPIS_ACE_F_L3_PROTO;
		} else if (!strcmp(k, "dst6") || !strcmp(k, "destination-ipv6-network")) {
			if (jp_str(p, sv, sizeof(sv)) || parse_cidr6_j(sv, &r->dst_cidr6)) return -1;
			r->has_dst_cidr6 = 1; r->l3_proto = LAPIS_L3_IPV6; r->match_flags |= LAPIS_ACE_F_L3_PROTO;
		} else if (!strcmp(k, "src_pfx_set")) { if (jp_u64_wire(p, &v)) return -1; r->src_pfx_set_req = v; }
		else if (!strcmp(k, "dst_pfx_set")) { if (jp_u64_wire(p, &v)) return -1; r->dst_pfx_set_req = v; }
		else if (!strcmp(k, "sport_set")) { if (jp_u64_wire(p, &v)) return -1; r->sport_set_req = v; }
		else if (!strcmp(k, "dport_set")) { if (jp_u64_wire(p, &v)) return -1; r->dport_set_req = v; }
		else if (!strcmp(k, "proto_set")) { if (jp_u64_wire(p, &v)) return -1; r->proto_set_req = v; }
		else if (!strcmp(k, "icmp_set")) { if (jp_u64_wire(p, &v)) return -1; r->icmp_set_req = v; }
		else if (!strcmp(k, "sched_mask") || !strcmp(k, "effective-schedule")) { if (jp_u64_wire(p, &v)) return -1; r->sched_mask = v; }
		else if (!strcmp(k, "smac_set")) { if (jp_u64_wire(p, &v)) return -1; r->smac_set_req = v; }
		else if (!strcmp(k, "dmac_set")) { if (jp_u64_wire(p, &v)) return -1; r->dmac_set_req = v; }
		else if (!strcmp(k, "src_ugrp")) { if (jp_u64_wire(p, &v)) return -1; r->src_user_grp_req = v; }
		else if (!strcmp(k, "dst_ugrp")) { if (jp_u64_wire(p, &v)) return -1; r->dst_user_grp_req = v; }
		else if (!strcmp(k, "src_dgrp")) { if (jp_u64_wire(p, &v)) return -1; r->src_dev_grp_req = v; }
		else if (!strcmp(k, "dst_dgrp")) { if (jp_u64_wire(p, &v)) return -1; r->dst_dev_grp_req = v; }
		else if (!strcmp(k, "app_grp")) { if (jp_u64_wire(p, &v)) return -1; r->app_grp_req = v; }
		else if (!strcmp(k, "ct_req")) { if (jp_u64(p, &v) || (v & ~0x0FULL)) return -1; r->ct_req = (__u8)v; }
		else if (!strcmp(k, "rl_mode")) { if (jp_u64(p, &v) || v > 2ULL) return -1; r->rl_mode = (__u8)v; have_rl_mode = 1; }
		else if (!strcmp(k, "rl_rate") || !strcmp(k, "rate-limit")) {
			if (jp_u64_wire(p, &v)) return -1;
			r->rl_rate = v;
			if (!have_rl_mode && !r->rl_mode && v) r->rl_mode = 1; /* RFC 9899 default: bytes/sec */
		} else if (!strcmp(k, "rl_burst")) { if (jp_u64_wire(p, &v)) return -1; r->rl_burst = v; }
		else if (!strcmp(k, "log_mode")) { if (jp_u64(p, &v) || v > 1ULL) return -1; r->log_mode = (__u8)v; }
		else if (!strcmp(k, "log_id")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->log_id = (__u32)v; }
		else if (!strcmp(k, "log_rate_pps")) { if (jp_u64(p, &v) || v) return -1; }
		else if (!strcmp(k, "log_sample_n")) { if (jp_u64(p, &v) || v) return -1; }
		else if (!strcmp(k, "remark_dscp")) { if (jp_u64(p, &v) || v > 63ULL) return -1; r->has_remark_dscp = 1; r->remark_dscp = (__u8)v; }
		else if (!strcmp(k, "redirect_id")) { if (jp_u64(p, &v) || v > 0xFFFFFFFFULL) return -1; r->redirect_id = (__u32)v; }
		else if (!strcmp(k, "pay_anchor")) { if (jp_u64(p, &v) || v > 2ULL) return -1; r->pay_anchor = (__u8)v; }
		else if (!strcmp(k, "pay_off")) { if (jp_u64(p, &v) || v > LAPIS_ACL_PAY_OFF_MAX) return -1; r->pay_off = (__u16)v; }
		else if (!strcmp(k, "pay_pat")) {
			__u8 plen = 0;
			if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, r->pay_pat, &plen)) return -1;
			r->pay_len = plen;
			int any_m = 0;
			for (__u8 i = 0; i < plen; i++) if (r->pay_mask[i]) { any_m = 1; break; }
			if (!any_m && !have_pay_mask) memset(r->pay_mask, 0xFF, plen);
		} else if (!strcmp(k, "pay_mask")) {
			if (jp_str(p, sv, sizeof(sv)) || parse_hex_str(sv, r->pay_mask, &pay_mask_len)) return -1;
			have_pay_mask = 1;
		} else if (!strcmp(k, "ext")) {
			if (parse_ext_obj(p, r)) return -1;
		} else if (jp_skip(p)) {
			return -1;
		}
		jp_ws(p);
		if (p->i < p->n && p->s[p->i] == ',') { p->i++; continue; }
		if (p->i < p->n && p->s[p->i] == '}') { p->i++; break; }
		return -1;
	}
	if (r->seq == 0) {
		jp_err(p, "ACL rule missing non-zero seq");
		return -1;
	}
	if (r->action < LAPIS_ACL_ACT_PERMIT_INSPECT || r->action > LAPIS_ACL_ACT_REDIRECT) {
		jp_err(p, "ACL rule missing valid action");
		return -1;
	}
	if (have_pay_mask && pay_mask_len != r->pay_len) {
		jp_err(p, "ACL rule pay_mask length mismatches pay_pat length");
		return -1;
	}
	return 0;
}

int acl_policy_from_json(const char *json, size_t len, struct lapis_acl_policy *out,
                         char *err, size_t err_sz)
{
	if (!json || !out || len > LAPIS_ACL_JSON_MAX_BYTES) return -EINVAL;
	if (len > 0 && memchr(json, '\0', len) != NULL) {
		if (err && err_sz) snprintf(err, err_sz, "JSON input contains embedded NUL byte");
		return -EINVAL;
	}
	if (err && err_sz) err[0] = '\0';
	acl_policy_init(out);
	struct jparse p = { .s = json, .n = len, .i = 0, .depth = 0, .err = err, .err_sz = err_sz };
	if (jp_expect(&p, '{')) { jp_err(&p, "expected JSON object"); return -EINVAL; }
	jp_ws(&p);
	if (p.i < p.n && p.s[p.i] == '}') {
		p.i++;
		jp_ws(&p);
		if (p.i != p.n) { jp_err(&p, "trailing garbage after JSON object"); return -EINVAL; }
		const char *legacy = getenv("LAPIS_ALLOW_LEGACY_CONFIG");
		if (legacy && !strcmp(legacy, "1")) return 0;
		jp_err(&p, "ACL policy JSON missing required version field");
		return -EINVAL;
	}

	struct ttl_meta {
		__u8 has_ttl_rem;
		__u8 has_legacy_exp;
		__u64 ttl_rem_ns;
		__u64 legacy_exp_ns;
	};
	struct ttl_meta ep4_ttl[LAPIS_ACL_MAX_SETS] = {};
	struct ttl_meta ep6_ttl[LAPIS_ACL_MAX_SETS] = {};
	struct ttl_meta aux_ttl[LAPIS_ACL_MAX_SETS] = {};
	unsigned ne4_total = 0, ne6_total = 0, nax_total = 0;
	char file_boot_id[64] = "";
	int have_file_boot_id = 0;
	__u64 saved_wall_ns = 0;
	int have_saved_wall = 0;
	int have_version = 0;
	struct jp_key_set top_ks = {};

	unsigned nacls = 0, natts = 0, nfq = 0;
	for (;;) {
		char k[64];
		if (jp_str(&p, k, sizeof(k)) || jp_key_add(&top_ks, k) || jp_expect(&p, ':')) {
			jp_err(&p, "malformed or duplicate top-level JSON key");
			return -EINVAL;
		}
		if (!strcmp(k, "version")) {
			__u64 ver = 0;
			if (jp_u64(&p, &ver) || ver != LAPIS_SCHEMA_VERSION) {
				jp_err(&p, "unsupported ACL policy JSON version");
				return -EINVAL;
			}
			have_version = 1;
		} else if (!strcmp(k, "boot_id")) {
			if (jp_str(&p, file_boot_id, sizeof(file_boot_id))) return -EINVAL;
			have_file_boot_id = 1;
		} else if (!strcmp(k, "saved_wall_ns")) {
			if (jp_u64(&p, &saved_wall_ns)) return -EINVAL;
			have_saved_wall = 1;
		} else if (!strcmp(k, "strict_rfc9899_isid")) {
			int bval = 1;
			if (jp_bool(&p, &bval)) return -EINVAL;
			out->non_strict_rfc9899_isid = bval ? 0 : 1;
		} else if (!strcmp(k, "acls")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					if (nacls >= LAPIS_ACL_MAX_ACLS) { jp_err(&p, "too many ACLs"); return -ENOSPC; }
					struct lapis_acl_def *d = &out->acls[nacls++];
					d->used = 1; d->acl_id = 0;
					d->def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
					d->frag_miss_act = LAPIS_ACL_ACT_DROP;
					int have_acl_id = 0;
					struct jp_key_set acl_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char ak[48], sv[64];
							__u64 v = 0;
							if (jp_str(&p, ak, sizeof(ak)) || jp_key_add(&acl_ks, ak) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(ak, "acl_id")) { if (jp_u64(&p, &v) || v == 0 || v > 0xFFFFFFFFULL) return -EINVAL; d->acl_id = (__u32)v; have_acl_id = 1; }
							else if (!strcmp(ak, "def_act")) {
								if (jp_str(&p, sv, sizeof(sv))) return -EINVAL;
								if (!strcmp(sv, "none")) d->def_act = LAPIS_ACL_ACT_NONE;
								else if (str_to_act(sv, &d->def_act) || d->def_act == LAPIS_ACL_ACT_REDIRECT) return -EINVAL;
							}
							else if (!strcmp(ak, "frag_miss_act")) {
								if (jp_str(&p, sv, sizeof(sv))) return -EINVAL;
								if (!strcmp(sv, "none")) d->frag_miss_act = LAPIS_ACL_ACT_NONE;
								else if (str_to_act(sv, &d->frag_miss_act) ||
								         (d->frag_miss_act != LAPIS_ACL_ACT_DROP && d->frag_miss_act != LAPIS_ACL_ACT_PERMIT_INSPECT)) return -EINVAL;
							}
							else if (!strcmp(ak, "parse_err_act")) {
								if (jp_str(&p, sv, sizeof(sv))) return -EINVAL;
								if (!strcmp(sv, "none")) d->parse_err_act = LAPIS_ACL_ACT_NONE;
								else return -ENOTSUP;
							}
							else if (!strcmp(ak, "rules") || !strcmp(ak, "aces")) {
								if (jp_expect(&p, '[')) return -EINVAL;
								jp_ws(&p);
								if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
								else {
									for (;;) {
										if (d->rule_count >= LAPIS_ACL_MAX_RULES_DEF) { jp_err(&p, "too many rules in ACL"); return -ENOSPC; }
										struct lapis_acl_rule_spec *nr = &d->rules[d->rule_count];
										if (parse_rule_obj(&p, nr))
											return -EINVAL;
										for (unsigned rj = 0; rj < d->rule_count; rj++) {
											if (d->rules[rj].seq == nr->seq) {
												jp_err(&p, "duplicate rule seq in ACL");
												return -EINVAL;
											}
										}
										d->rule_count++;
										jp_ws(&p);
										if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
										if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
										return -EINVAL;
									}
								}
							} else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_acl_id || d->acl_id == 0) { jp_err(&p, "ACL missing acl_id"); return -EINVAL; }
					for (unsigned aj = 0; aj + 1 < nacls; aj++) {
						if (out->acls[aj].acl_id == d->acl_id) { jp_err(&p, "duplicate acl_id"); return -EINVAL; }
					}
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "attaches")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					if (natts >= LAPIS_ACL_MAX_ATTACH) { jp_err(&p, "too many attachments"); return -ENOSPC; }
					struct lapis_acl_attach_def *a = &out->attaches[natts++];
					a->used = 1;
					struct jp_key_set att_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char ak[48], sv[64];
							__u64 v = 0;
							if (jp_str(&p, ak, sizeof(ak)) || jp_key_add(&att_ks, ak) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(ak, "dir")) { if (jp_u64(&p, &v) || v > 1ULL) return -EINVAL; a->dir = (__u8)v; }
							else if (!strcmp(ak, "hook")) { if (jp_u64(&p, &v) || v > 1ULL) return -EINVAL; a->hook = (__u8)v; }
							else if (!strcmp(ak, "stage")) { if (jp_u64(&p, &v) || v > 1ULL) return -EINVAL; a->stage = (__u8)v; }
							else if (!strcmp(ak, "ifindex")) { if (jp_u64(&p, &v) || v > 0xFFFFFFFFULL) return -EINVAL; a->ifindex = (__u32)v; }
							else if (!strcmp(ak, "global_first")) { if (jp_u64(&p, &v) || v > 1ULL) return -EINVAL; a->global_first = (__u8)v; }
							else if (!strcmp(ak, "def_act")) {
								if (jp_str(&p, sv, sizeof(sv))) return -EINVAL;
								if (strcmp(sv, "none") && (str_to_act(sv, &a->def_act) || a->def_act == LAPIS_ACL_ACT_REDIRECT))
									return -EINVAL;
							} else if (!strcmp(ak, "acl_ids")) {
								if (jp_expect(&p, '[')) return -EINVAL;
								jp_ws(&p);
								if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
								else {
									for (;;) {
										if (jp_u64(&p, &v) || v == 0 || v > 0xFFFFFFFFULL) return -EINVAL;
										if (a->acl_count >= LAPIS_ACL_MAX_CHAIN_ACLS) {
											jp_err(&p, "too many acl_ids in attachment chain");
											return -ENOSPC;
										}
										a->acl_ids[a->acl_count++] = (__u32)v;
										jp_ws(&p);
										if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
										if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
										return -EINVAL;
									}
								}
							} else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					for (unsigned aj = 0; aj + 1 < natts; aj++) {
						if (out->attaches[aj].dir == a->dir &&
						    out->attaches[aj].hook == a->hook &&
						    out->attaches[aj].stage == a->stage &&
						    out->attaches[aj].ifindex == a->ifindex) {
							jp_err(&p, "duplicate attachment target");
							return -EINVAL;
						}
					}
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "schedules")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					struct lapis_acl_sched_def sc = { .used = 1, .days_mask = 0x7F };
					unsigned bit = 0;
					int have_bit = 0;
					struct jp_key_set sc_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char sk[48];
							__u64 v = 0;
							if (jp_str(&p, sk, sizeof(sk)) || jp_key_add(&sc_ks, sk) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(sk, "bit")) { if (jp_u64(&p, &v) || v >= LAPIS_ACL_MAX_SCHEDULES) return -EINVAL; bit = (unsigned)v; have_bit = 1; }
							else if (!strcmp(sk, "days_mask")) { if (jp_u64(&p, &v) || v == 0 || v > 0x7FULL) return -EINVAL; sc.days_mask = (__u8)v; }
							else if (!strcmp(sk, "start_hour")) { if (jp_u64(&p, &v) || v > 23) return -EINVAL; sc.start_hour = (__u8)v; }
							else if (!strcmp(sk, "start_min")) { if (jp_u64(&p, &v) || v > 59) return -EINVAL; sc.start_min = (__u8)v; }
							else if (!strcmp(sk, "end_hour")) { if (jp_u64(&p, &v) || v > 24) return -EINVAL; sc.end_hour = (__u8)v; }
							else if (!strcmp(sk, "end_min")) { if (jp_u64(&p, &v) || v > 59) return -EINVAL; sc.end_min = (__u8)v; }
							else if (!strcmp(sk, "name")) { if (jp_str(&p, sc.name, sizeof(sc.name))) return -EINVAL; }
							else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_bit || (sc.end_hour == 24 && sc.end_min != 0)) return -EINVAL;
					if (out->schedules[bit].used) return -EINVAL;
					out->schedules[bit] = sc;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "fqdns")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					if (nfq >= LAPIS_ACL_MAX_FQDNS) return -ENOSPC;
					struct lapis_acl_fqdn_def fq = { .used = 1, .ttl_s = 60 };
					int have_pfx_set = 0;
					struct jp_key_set fq_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char fk[48];
							__u64 v = 0;
							if (jp_str(&p, fk, sizeof(fk)) || jp_key_add(&fq_ks, fk) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(fk, "pfx_set")) { if (jp_u64(&p, &v) || v >= LAPIS_ACL_MAX_SETS) return -EINVAL; fq.pfx_set_idx = (__u8)v; have_pfx_set = 1; }
							else if (!strcmp(fk, "is_v6")) { if (jp_u64(&p, &v) || v > 1ULL) return -EINVAL; fq.is_v6 = (__u8)v; }
							else if (!strcmp(fk, "ttl_s")) { if (jp_u64(&p, &v) || v > 0xFFFFFFFFULL) return -EINVAL; fq.ttl_s = (__u32)(v < 30 ? 30 : v > 86400 ? 86400 : v); }
							else if (!strcmp(fk, "flags")) { if (jp_u64(&p, &v) || (v & ~(unsigned long long)(LAPIS_FQDN_F_ALLOW_PRIVATE | LAPIS_FQDN_F_TRUNCATED | LAPIS_FQDN_F_STALE))) return -EINVAL; fq.flags = (__u8)(v & LAPIS_FQDN_F_ALLOW_PRIVATE); }
							else if (!strcmp(fk, "hostname")) {
								if (jp_str(&p, fq.hostname, sizeof(fq.hostname)) || !fq.hostname[0]) return -EINVAL;
								for (const char *hp = fq.hostname; *hp; hp++) {
									unsigned char hc = (unsigned char)*hp;
									if (!isalnum(hc) && hc != '.' && hc != '-' && hc != '_') return -EINVAL;
								}
							}
							else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_pfx_set || !fq.hostname[0]) { jp_err(&p, "FQDN missing pfx_set or hostname"); return -EINVAL; }
					for (unsigned fj = 0; fj < nfq; fj++) {
						if (out->fqdns[fj].is_v6 == fq.is_v6 &&
						    (out->fqdns[fj].pfx_set_idx == fq.pfx_set_idx ||
						     strcmp(out->fqdns[fj].hostname, fq.hostname) == 0)) {
							jp_err(&p, "duplicate FQDN hostname or pfx_set binding");
							return -EINVAL;
						}
					}
					out->fqdns[nfq++] = fq;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "pfx_sets")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					struct lapis_acl_pfx_set_def ps = { .used = 1 };
					__u32 idx = 0;
					int have_idx = 0;
					struct jp_key_set set_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char pk[32], cs[64]; __u64 v = 0;
							if (jp_str(&p, pk, sizeof(pk)) || jp_key_add(&set_ks, pk) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(pk, "idx")) { if (jp_u64(&p, &v) || v >= LAPIS_ACL_MAX_SETS) return -EINVAL; idx = (__u32)v; have_idx = 1; }
							else if (!strcmp(pk, "cidrs")) {
								if (jp_expect(&p, '[')) return -EINVAL;
								jp_ws(&p);
								if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
								else {
									for (;;) {
										if (ps.count >= 32) return -ENOSPC;
										if (jp_str(&p, cs, sizeof(cs)) || parse_cidr4_j(cs, &ps.cidrs[ps.count])) return -EINVAL;
										ps.count++;
										jp_ws(&p);
										if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
										if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
										return -EINVAL;
									}
								}
							} else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_idx || out->pfx_sets[idx].used) return -EINVAL;
					out->pfx_sets[idx] = ps;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "pfx6_sets")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					struct lapis_acl_pfx6_set_def ps = { .used = 1 };
					__u32 idx = 0;
					int have_idx = 0;
					struct jp_key_set set_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char pk[32], cs[96]; __u64 v = 0;
							if (jp_str(&p, pk, sizeof(pk)) || jp_key_add(&set_ks, pk) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(pk, "idx")) { if (jp_u64(&p, &v) || v >= LAPIS_ACL_MAX_SETS) return -EINVAL; idx = (__u32)v; have_idx = 1; }
							else if (!strcmp(pk, "cidrs")) {
								if (jp_expect(&p, '[')) return -EINVAL;
								jp_ws(&p);
								if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
								else {
									for (;;) {
										if (ps.count >= 32) return -ENOSPC;
										if (jp_str(&p, cs, sizeof(cs)) || parse_cidr6_j(cs, &ps.cidrs[ps.count])) return -EINVAL;
										ps.count++;
										jp_ws(&p);
										if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
										if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
										return -EINVAL;
									}
								}
							} else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_idx || out->pfx6_sets[idx].used) return -EINVAL;
					out->pfx6_sets[idx] = ps;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "port_sets")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					struct lapis_acl_port_set_def ps = { .used = 1 };
					__u32 idx = 0;
					int have_idx = 0;
					struct jp_key_set set_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char pk[32]; __u64 v = 0, lo = 0, hi = 0;
							if (jp_str(&p, pk, sizeof(pk)) || jp_key_add(&set_ks, pk) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(pk, "idx")) { if (jp_u64(&p, &v) || v >= LAPIS_ACL_MAX_SETS) return -EINVAL; idx = (__u32)v; have_idx = 1; }
							else if (!strcmp(pk, "ranges")) {
								if (jp_expect(&p, '[')) return -EINVAL;
								jp_ws(&p);
								if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
								else {
									for (;;) {
										if (ps.count >= LAPIS_ACL_MAX_RANGES) return -ENOSPC;
										if (jp_expect(&p, '[') || jp_u64(&p, &lo) || jp_expect(&p, ',') ||
										    jp_u64(&p, &hi) || jp_expect(&p, ']') || lo > hi || hi > 65535) return -EINVAL;
										ps.ranges[ps.count].first = (__u16)lo;
										ps.ranges[ps.count].last = (__u16)hi;
										ps.count++;
										jp_ws(&p);
										if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
										if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
										return -EINVAL;
									}
								}
							} else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_idx || out->port_sets[idx].used) return -EINVAL;
					out->port_sets[idx] = ps;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "proto_sets")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					struct lapis_acl_proto_set_def ps = { .used = 1 };
					__u32 idx = 0;
					int have_idx = 0;
					struct jp_key_set set_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char pk[32]; __u64 v = 0;
							if (jp_str(&p, pk, sizeof(pk)) || jp_key_add(&set_ks, pk) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(pk, "idx")) { if (jp_u64(&p, &v) || v >= LAPIS_ACL_MAX_SETS) return -EINVAL; idx = (__u32)v; have_idx = 1; }
							else if (!strcmp(pk, "protos")) {
								if (jp_expect(&p, '[')) return -EINVAL;
								jp_ws(&p);
								if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
								else {
									for (;;) {
										if (ps.count >= 32) return -ENOSPC;
										if (jp_u64(&p, &v) || v > 255) return -EINVAL;
										ps.protos[ps.count++] = (__u8)v;
										jp_ws(&p);
										if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
										if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
										return -EINVAL;
									}
								}
							} else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_idx || out->proto_sets[idx].used) return -EINVAL;
					out->proto_sets[idx] = ps;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
		} else if (!strcmp(k, "ep_v4")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			unsigned ne4 = 0;
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					if (ne4 >= LAPIS_ACL_MAX_SETS) return -ENOSPC;
					struct lapis_acl_ep4_def ep = { .used = 1 };
					struct ttl_meta tm = {};
					int have_cidr = 0;
					struct jp_key_set ep_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char ek[32], cs[64]; __u64 v = 0;
							if (jp_str(&p, ek, sizeof(ek)) || jp_key_add(&ep_ks, ek) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(ek, "cidr")) { if (jp_str(&p, cs, sizeof(cs)) || parse_cidr4_j(cs, &ep.cidr)) return -EINVAL; have_cidr = 1; }
							else if (!strcmp(ek, "ugrp")) { if (jp_u64_wire(&p, &v)) return -EINVAL; ep.val.user_grp_mask = v; }
							else if (!strcmp(ek, "dgrp")) { if (jp_u64_wire(&p, &v)) return -EINVAL; ep.val.dev_grp_mask = v; }
							else if (!strcmp(ek, "ttl_rem_ns")) { if (jp_u64_wire(&p, &v)) return -EINVAL; tm.has_ttl_rem = 1; tm.ttl_rem_ns = v; }
							else if (!strcmp(ek, "exp_ns")) { if (jp_u64_wire(&p, &v)) return -EINVAL; tm.has_legacy_exp = 1; tm.legacy_exp_ns = v; }
							else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_cidr) { jp_err(&p, "ep_v4 entry missing cidr"); return -EINVAL; }
					ep4_ttl[ne4] = tm;
					out->ep_v4[ne4++] = ep;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
			ne4_total = ne4;
		} else if (!strcmp(k, "ep_v6")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			unsigned ne6 = 0;
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					if (ne6 >= LAPIS_ACL_MAX_SETS) return -ENOSPC;
					struct lapis_acl_ep6_def ep = { .used = 1 };
					struct ttl_meta tm = {};
					int have_cidr = 0;
					struct jp_key_set ep_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char ek[32], cs[96]; __u64 v = 0;
							if (jp_str(&p, ek, sizeof(ek)) || jp_key_add(&ep_ks, ek) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(ek, "cidr")) { if (jp_str(&p, cs, sizeof(cs)) || parse_cidr6_j(cs, &ep.cidr)) return -EINVAL; have_cidr = 1; }
							else if (!strcmp(ek, "ugrp")) { if (jp_u64_wire(&p, &v)) return -EINVAL; ep.val.user_grp_mask = v; }
							else if (!strcmp(ek, "dgrp")) { if (jp_u64_wire(&p, &v)) return -EINVAL; ep.val.dev_grp_mask = v; }
							else if (!strcmp(ek, "ttl_rem_ns")) { if (jp_u64_wire(&p, &v)) return -EINVAL; tm.has_ttl_rem = 1; tm.ttl_rem_ns = v; }
							else if (!strcmp(ek, "exp_ns")) { if (jp_u64_wire(&p, &v)) return -EINVAL; tm.has_legacy_exp = 1; tm.legacy_exp_ns = v; }
							else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_cidr) { jp_err(&p, "ep_v6 entry missing cidr"); return -EINVAL; }
					ep6_ttl[ne6] = tm;
					out->ep_v6[ne6++] = ep;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
			ne6_total = ne6;
		} else if (!strcmp(k, "aux")) {
			if (jp_expect(&p, '[')) return -EINVAL;
			jp_ws(&p);
			unsigned nax = 0;
			if (p.i < p.n && p.s[p.i] == ']') { p.i++; }
			else {
				for (;;) {
					if (nax >= LAPIS_ACL_MAX_SETS) return -ENOSPC;
					struct lapis_acl_aux_def ax = { .used = 1 };
					struct ttl_meta tm = {};
					int have_kind = 0;
					struct jp_key_set aux_ks = {};
					if (jp_expect(&p, '{')) return -EINVAL;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == '}') { p.i++; }
					else {
						for (;;) {
							char ak[32], ds[68]; __u64 v = 0; __u8 hbuf[32], hlen = 0;
							if (jp_str(&p, ak, sizeof(ak)) || jp_key_add(&aux_ks, ak) || jp_expect(&p, ':')) return -EINVAL;
							if (!strcmp(ak, "kind")) { if (jp_u64(&p, &v) || v < LAPIS_AUX_MAC_SET || v > LAPIS_AUX_ICMP_TC) return -EINVAL; ax.key.kind = (__u8)v; have_kind = 1; }
							else if (!strcmp(ak, "l3_proto")) { if (jp_u64(&p, &v) || v > 255ULL) return -EINVAL; ax.key.l3_proto = (__u8)v; }
							else if (!strcmp(ak, "l4_proto")) { if (jp_u64(&p, &v) || v > 255ULL) return -EINVAL; ax.key.l4_proto = (__u8)v; }
							else if (!strcmp(ak, "port")) { if (jp_u64(&p, &v) || v > 65535ULL) return -EINVAL; ax.key.port = (__u16)v; }
							else if (!strcmp(ak, "data")) {
								if (jp_str(&p, ds, sizeof(ds)) || parse_hex_str(ds, hbuf, &hlen) || hlen != 16) return -EINVAL;
								memcpy(ax.key.data, hbuf, 16);
							}
							else if (!strcmp(ak, "mask0")) { if (jp_u64_wire(&p, &v)) return -EINVAL; ax.val.mask0 = v; }
							else if (!strcmp(ak, "mask1")) { if (jp_u64_wire(&p, &v)) return -EINVAL; ax.val.mask1 = v; }
							else if (!strcmp(ak, "ttl_rem_ns")) { if (jp_u64_wire(&p, &v)) return -EINVAL; tm.has_ttl_rem = 1; tm.ttl_rem_ns = v; }
							else if (!strcmp(ak, "exp_ns")) { if (jp_u64_wire(&p, &v)) return -EINVAL; tm.has_legacy_exp = 1; tm.legacy_exp_ns = v; }
							else if (jp_skip(&p)) return -EINVAL;
							jp_ws(&p);
							if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
							if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
							return -EINVAL;
						}
					}
					if (!have_kind) { jp_err(&p, "aux entry missing kind"); return -EINVAL; }
					aux_ttl[nax] = tm;
					out->aux[nax++] = ax;
					jp_ws(&p);
					if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
					if (p.i < p.n && p.s[p.i] == ']') { p.i++; break; }
					return -EINVAL;
				}
			}
			nax_total = nax;
		} else {
			const char *legacy = getenv("LAPIS_ALLOW_LEGACY_CONFIG");
			if (!(legacy && !strcmp(legacy, "1"))) {
				jp_err(&p, "unknown top-level ACL policy JSON key");
				return -EINVAL;
			}
			if (jp_skip(&p)) {
				jp_err(&p, "malformed JSON value");
				return -EINVAL;
			}
		}
		jp_ws(&p);
		if (p.i < p.n && p.s[p.i] == ',') { p.i++; continue; }
		if (p.i < p.n && p.s[p.i] == '}') { p.i++; break; }
		jp_err(&p, "unexpected JSON token");
		return -EINVAL;
	}
	jp_ws(&p);
	if (p.i != p.n) {
		jp_err(&p, "trailing garbage after JSON object");
		return -EINVAL;
	}
	if (!have_version) {
		const char *legacy = getenv("LAPIS_ALLOW_LEGACY_CONFIG");
		if (!(legacy && !strcmp(legacy, "1"))) {
			jp_err(&p, "ACL policy JSON missing required version field");
			return -EINVAL;
		}
	}
	/* A17-1: Rebase ep_v4/ep_v6/aux TTLs into current CLOCK_BOOTTIME domain safely across reboots. */
	if (ne4_total || ne6_total || nax_total) {
		char cur_boot_id[64] = "";
		int have_cur_boot = (dec_read_boot_id(cur_boot_id) == 0);
		int same_boot = (have_file_boot_id && have_cur_boot && strcmp(file_boot_id, cur_boot_id) == 0);
		__u64 now_boot = dec_boot_ns();
		__u64 now_wall = dec_wall_ns();
		__u64 wall_elapsed = 0;
		if (have_saved_wall)
			wall_elapsed = now_wall >= saved_wall_ns ? now_wall - saved_wall_ns : UINT64_MAX;

		unsigned w4 = 0;
		for (unsigned i = 0; i < ne4_total; i++) {
			const struct ttl_meta *tm = &ep4_ttl[i];
			__u64 exp_ns = 0ULL;
			int live = 1;
			if (tm->has_ttl_rem) {
				if (tm->ttl_rem_ns > 0) {
					if (!now_boot || wall_elapsed >= tm->ttl_rem_ns) live = 0;
					else {
						__u64 rem = tm->ttl_rem_ns - wall_elapsed;
						exp_ns = (rem > UINT64_MAX - now_boot) ? UINT64_MAX : (now_boot + rem);
					}
				}
			} else if (tm->has_legacy_exp && tm->legacy_exp_ns > 0) {
				if (same_boot && now_boot && tm->legacy_exp_ns > now_boot)
					exp_ns = tm->legacy_exp_ns;
				else
					live = 0;
			}
			if (!live) continue;
			if (exp_ns && out->ep_v4[i].cidr.prefixlen != 32U) {
				jp_err(&p, "endpoint TTL requires /32 or /128");
				return -EINVAL;
			}
			out->ep_v4[i].val.exp_ns = exp_ns;
			if (w4 != i) out->ep_v4[w4] = out->ep_v4[i];
			w4++;
		}
		for (unsigned i = w4; i < ne4_total; i++) memset(&out->ep_v4[i], 0, sizeof(out->ep_v4[i]));

		unsigned w6 = 0;
		for (unsigned i = 0; i < ne6_total; i++) {
			const struct ttl_meta *tm = &ep6_ttl[i];
			__u64 exp_ns = 0ULL;
			int live = 1;
			if (tm->has_ttl_rem) {
				if (tm->ttl_rem_ns > 0) {
					if (!now_boot || wall_elapsed >= tm->ttl_rem_ns) live = 0;
					else {
						__u64 rem = tm->ttl_rem_ns - wall_elapsed;
						exp_ns = (rem > UINT64_MAX - now_boot) ? UINT64_MAX : (now_boot + rem);
					}
				}
			} else if (tm->has_legacy_exp && tm->legacy_exp_ns > 0) {
				if (same_boot && now_boot && tm->legacy_exp_ns > now_boot)
					exp_ns = tm->legacy_exp_ns;
				else
					live = 0;
			}
			if (!live) continue;
			if (exp_ns && out->ep_v6[i].cidr.prefixlen != 128U) {
				jp_err(&p, "endpoint TTL requires /32 or /128");
				return -EINVAL;
			}
			out->ep_v6[i].val.exp_ns = exp_ns;
			if (w6 != i) out->ep_v6[w6] = out->ep_v6[i];
			w6++;
		}
		for (unsigned i = w6; i < ne6_total; i++) memset(&out->ep_v6[i], 0, sizeof(out->ep_v6[i]));

		unsigned wax = 0;
		for (unsigned i = 0; i < nax_total; i++) {
			const struct ttl_meta *tm = &aux_ttl[i];
			__u64 exp_ns = 0ULL;
			int live = 1;
			if (tm->has_ttl_rem) {
				if (tm->ttl_rem_ns > 0) {
					if (!now_boot || wall_elapsed >= tm->ttl_rem_ns) live = 0;
					else {
						__u64 rem = tm->ttl_rem_ns - wall_elapsed;
						exp_ns = (rem > UINT64_MAX - now_boot) ? UINT64_MAX : (now_boot + rem);
					}
				}
			} else if (tm->has_legacy_exp && tm->legacy_exp_ns > 0) {
				if (same_boot && now_boot && tm->legacy_exp_ns > now_boot)
					exp_ns = tm->legacy_exp_ns;
				else
					live = 0;
			}
			if (!live) continue;
			out->aux[i].val.exp_ns = exp_ns;
			if (wax != i) out->aux[wax] = out->aux[i];
			wax++;
		}
		for (unsigned i = wax; i < nax_total; i++) memset(&out->aux[i], 0, sizeof(out->aux[i]));
	}

	for (unsigned i = 0; i < nfq; i++) {
		const struct lapis_acl_fqdn_def *fq = &out->fqdns[i];
		unsigned index = fq->pfx_set_idx;
		if (acl_validate_fqdn_alias(fq->hostname, fq->flags & LAPIS_FQDN_F_ALLOW_PRIVATE, NULL, NULL, 0)) {
			jp_err(&p, "FQDN violates address or hostname policy");
			return -EINVAL;
		}
		if (fq->is_v6 ? out->pfx6_sets[index].count : out->pfx_sets[index].count) {
			jp_err(&p, "FQDN prefix set already contains static CIDRs");
			return -EINVAL;
		}
		if (fq->is_v6) out->pfx6_sets[index].used = 1;
		else out->pfx_sets[index].used = 1;
	}

	/* Post-parse strict RFC 9899 ISID check (key-order independent). */
	if (!out->non_strict_rfc9899_isid) {
		for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++) {
			if (!out->acls[i].used) continue;
			for (unsigned ri = 0; ri < out->acls[i].rule_count; ri++) {
				const struct lapis_acl_rule_spec *r = &out->acls[i].rules[ri];
				if (r->has_ext && (r->ext.flags & LAPIS_EXT_F_ISID) && r->ext.isid_max > 65535U) {
					jp_err(&p, "E_ACL_ISID_RANGE: RFC 9899 isid-filter requires 0..65535");
					return -EINVAL;
				}
			}
		}
	}
	return 0;
}

/* LAPIS Canonical JSON (RFC 8785 JCS) + RFC 5952 IPv6 + SHA-256 (FIPS 180-4).
 * Zero external dependencies; used by `lapisctl --canonical`. */
#ifndef LAPIS_CLI_CANONICAL_H
#define LAPIS_CLI_CANONICAL_H

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LAPIS_CANONICAL_SCHEMA_VERSION "lapis.v5.1"

/* ---- FIPS 180-4 SHA-256 ---- */

struct lapis_sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t data[64];
	size_t datalen;
};

static const uint32_t lapis_sha256_k[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
	0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
	0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
	0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
	0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
	0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
	0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
	0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
	0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t lapis_rotr32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static void lapis_sha256_transform(struct lapis_sha256_ctx *ctx, const uint8_t blk[64])
{
	uint32_t m[64];
	for (unsigned i = 0; i < 16; i++) {
		m[i] = ((uint32_t)blk[i * 4] << 24) |
		       ((uint32_t)blk[i * 4 + 1] << 16) |
		       ((uint32_t)blk[i * 4 + 2] << 8) |
		       ((uint32_t)blk[i * 4 + 3]);
	}
	for (unsigned i = 16; i < 64; i++) {
		uint32_t s0 = lapis_rotr32(m[i - 15], 7) ^ lapis_rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
		uint32_t s1 = lapis_rotr32(m[i - 2], 17) ^ lapis_rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
		m[i] = m[i - 16] + s0 + m[i - 7] + s1;
	}
	uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
	uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
	for (unsigned i = 0; i < 64; i++) {
		uint32_t S1 = lapis_rotr32(e, 6) ^ lapis_rotr32(e, 11) ^ lapis_rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + S1 + ch + lapis_sha256_k[i] + m[i];
		uint32_t S0 = lapis_rotr32(a, 2) ^ lapis_rotr32(a, 13) ^ lapis_rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;
		h = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
	ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void lapis_sha256_hex(const void *data, size_t len, char out_hex[65])
{
	struct lapis_sha256_ctx ctx;
	ctx.state[0] = 0x6a09e667u; ctx.state[1] = 0xbb67ae85u;
	ctx.state[2] = 0x3c6ef372u; ctx.state[3] = 0xa54ff53au;
	ctx.state[4] = 0x510e527fu; ctx.state[5] = 0x9b05688cu;
	ctx.state[6] = 0x1f83d9abu; ctx.state[7] = 0x5be0cd19u;
	ctx.bitlen = 0;
	ctx.datalen = 0;

	const uint8_t *p = (const uint8_t *)data;
	for (size_t i = 0; i < len; i++) {
		ctx.data[ctx.datalen++] = p[i];
		if (ctx.datalen == 64) {
			lapis_sha256_transform(&ctx, ctx.data);
			ctx.bitlen += 512;
			ctx.datalen = 0;
		}
	}
	ctx.bitlen += (uint64_t)ctx.datalen * 8ULL;
	size_t i = ctx.datalen;
	ctx.data[i++] = 0x80;
	if (i > 56) {
		while (i < 64) ctx.data[i++] = 0;
		lapis_sha256_transform(&ctx, ctx.data);
		i = 0;
	}
	while (i < 56) ctx.data[i++] = 0;
	for (int b = 0; b < 8; b++)
		ctx.data[56 + b] = (uint8_t)(ctx.bitlen >> (56 - b * 8));
	lapis_sha256_transform(&ctx, ctx.data);

	static const char hex[] = "0123456789abcdef";
	for (int w = 0; w < 8; w++) {
		for (int b = 3; b >= 0; b--) {
			uint8_t byte = (uint8_t)(ctx.state[w] >> (b * 8));
			out_hex[(w * 4 + (3 - b)) * 2]     = hex[byte >> 4];
			out_hex[(w * 4 + (3 - b)) * 2 + 1] = hex[byte & 0x0f];
		}
	}
	out_hex[64] = '\0';
}

/* ---- RFC 5952 IPv6 + CIDR host-bit masking + lowercase MAC ---- */

static int lapis_parse_prefix_len(const char *s, int max_prefix, int *out_prefix)
{
	if (!s || !*s || !isdigit((unsigned char)s[0])) return 0;
	for (const char *q = s; *q; q++) {
		if (!isdigit((unsigned char)*q)) return 0;
	}
	errno = 0;
	char *end = NULL;
	long p = strtol(s, &end, 10);
	if (errno != 0 || !end || end == s || *end != '\0' || p < 0 || p > max_prefix)
		return 0;
	*out_prefix = (int)p;
	return 1;
}

static int lapis_canonicalize_addr_string(const char *s, size_t len, char *out, size_t out_sz)
{
	if (!s || !len || len >= 128 || !out || out_sz == 0) return 0;
	char tmp[128];
	memcpy(tmp, s, len);
	tmp[len] = '\0';

	/* Lowercase MAC (xx:xx:xx:xx:xx:xx) */
	if (len == 17 && tmp[2] == ':' && tmp[5] == ':' && tmp[8] == ':' && tmp[11] == ':' && tmp[14] == ':') {
		int ok = 1;
		for (size_t i = 0; i < 17; i++) {
			if (i % 3 == 2) continue;
			if (!isxdigit((unsigned char)tmp[i])) { ok = 0; break; }
		}
		if (ok) {
			for (size_t i = 0; i < 17; i++)
				tmp[i] = (char)tolower((unsigned char)tmp[i]);
			int n = snprintf(out, out_sz, "%s", tmp);
			return (n > 0 && (size_t)n < out_sz) ? 1 : 0;
		}
	}

	/* IPv6 or IPv6/CIDR (RFC 5952) */
	if (strchr(tmp, ':')) {
		char *slash = strchr(tmp, '/');
		int prefix = -1;
		if (slash) {
			*slash = '\0';
			if (!lapis_parse_prefix_len(slash + 1, 128, &prefix))
				return 0;
		}
		struct in6_addr a6;
		if (inet_pton(AF_INET6, tmp, &a6) == 1) {
			if (prefix >= 0 && prefix < 128) {
				int full = prefix / 8;
				int rem = prefix % 8;
				if (rem) {
					a6.s6_addr[full] &= (uint8_t)(0xffu << (8 - rem));
					full++;
				}
				for (int i = full; i < 16; i++)
					a6.s6_addr[i] = 0;
			}
			char canon[INET6_ADDRSTRLEN];
			if (inet_ntop(AF_INET6, &a6, canon, sizeof(canon))) {
				int n = (prefix >= 0)
					? snprintf(out, out_sz, "%s/%d", canon, prefix)
					: snprintf(out, out_sz, "%s", canon);
				return (n > 0 && (size_t)n < out_sz) ? 1 : 0;
			}
		}
	}

	/* IPv4/CIDR host-bit masking (requires non-empty numeric prefixlen 0..32) */
	char *slash = strchr(tmp, '/');
	if (slash && strchr(tmp, '.')) {
		*slash = '\0';
		int prefix = -1;
		if (lapis_parse_prefix_len(slash + 1, 32, &prefix)) {
			struct in_addr a4;
			if (inet_pton(AF_INET, tmp, &a4) == 1) {
				uint32_t host = ntohl(a4.s_addr);
				uint32_t mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
				a4.s_addr = htonl(host & mask);
				char canon[INET_ADDRSTRLEN];
				if (inet_ntop(AF_INET, &a4, canon, sizeof(canon))) {
					int n = snprintf(out, out_sz, "%s/%d", canon, prefix);
					return (n > 0 && (size_t)n < out_sz) ? 1 : 0;
				}
			}
		}
	}
	return 0;
}

/* ---- Minimal RFC 8785 JCS JSON AST & Serializer ---- */

enum jcs_type { JCS_NULL, JCS_BOOL, JCS_NUM, JCS_STR, JCS_ARR, JCS_OBJ };

struct jcs_node;
struct jcs_kv {
	char *key;
	struct jcs_node *val;
};

struct jcs_node {
	enum jcs_type type;
	int bval;
	char *sval;
	size_t slen;
	struct jcs_node **items;
	struct jcs_kv *kvs;
	size_t count;
};

static void jcs_free(struct jcs_node *n)
{
	if (!n) return;
	free(n->sval);
	if (n->type == JCS_ARR && n->items) {
		for (size_t i = 0; i < n->count; i++) jcs_free(n->items[i]);
		free(n->items);
	} else if (n->type == JCS_OBJ && n->kvs) {
		for (size_t i = 0; i < n->count; i++) {
			free(n->kvs[i].key);
			jcs_free(n->kvs[i].val);
		}
		free(n->kvs);
	}
	free(n);
}

static void jcs_skip_ws(const char **p)
{
	while (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r') (*p)++;
}

static int jcs_parse_hex4(const char **p, uint32_t *out)
{
	uint32_t cp = 0;
	for (int i = 0; i < 4; i++) {
		unsigned char h = (unsigned char)**p;
		if (!isxdigit(h)) return 0;
		(*p)++;
		cp = (cp << 4) | (uint32_t)(isdigit(h) ? (h - '0') : (tolower(h) - 'a' + 10));
	}
	*out = cp;
	return 1;
}

static int jcs_encode_utf8(char *buf, size_t *len, uint32_t cp)
{
	if (cp == 0 || cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu))
		return 0;
	if (cp < 0x80u) {
		buf[(*len)++] = (char)cp;
	} else if (cp < 0x800u) {
		buf[(*len)++] = (char)(0xC0u | (cp >> 6));
		buf[(*len)++] = (char)(0x80u | (cp & 0x3Fu));
	} else if (cp < 0x10000u) {
		buf[(*len)++] = (char)(0xE0u | (cp >> 12));
		buf[(*len)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
		buf[(*len)++] = (char)(0x80u | (cp & 0x3Fu));
	} else {
		buf[(*len)++] = (char)(0xF0u | (cp >> 18));
		buf[(*len)++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
		buf[(*len)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
		buf[(*len)++] = (char)(0x80u | (cp & 0x3Fu));
	}
	return 1;
}

/* Decode next UTF-16 code unit from a validated UTF-8 string (RFC 8785 §3.2.3). */
static int jcs_next_utf16_unit(const uint8_t **p, uint16_t *pending_low)
{
	if (*pending_low != 0) {
		int u = (int)*pending_low;
		*pending_low = 0;
		return u;
	}
	uint8_t c = **p;
	if (c == 0) return -1;
	uint32_t cp = 0;
	if (c < 0x80u) {
		cp = c;
		(*p) += 1;
	} else if ((c & 0xE0u) == 0xC0u) {
		cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)((*p)[1] & 0x3Fu);
		(*p) += 2;
	} else if ((c & 0xF0u) == 0xE0u) {
		cp = ((uint32_t)(c & 0x0Fu) << 12) |
		     ((uint32_t)((*p)[1] & 0x3Fu) << 6) |
		     (uint32_t)((*p)[2] & 0x3Fu);
		(*p) += 3;
	} else {
		cp = ((uint32_t)(c & 0x07u) << 18) |
		     ((uint32_t)((*p)[1] & 0x3Fu) << 12) |
		     ((uint32_t)((*p)[2] & 0x3Fu) << 6) |
		     (uint32_t)((*p)[3] & 0x3Fu);
		(*p) += 4;
	}
	if (cp <= 0xFFFFu)
		return (int)cp;
	cp -= 0x10000u;
	*pending_low = (uint16_t)(0xDC00u | (cp & 0x3FFu));
	return (int)(0xD800u | (cp >> 10));
}

static int jcs_cmp_utf16(const char *a, const char *b)
{
	const uint8_t *pa = (const uint8_t *)a;
	const uint8_t *pb = (const uint8_t *)b;
	uint16_t low_a = 0, low_b = 0;
	for (;;) {
		int ua = jcs_next_utf16_unit(&pa, &low_a);
		int ub = jcs_next_utf16_unit(&pb, &low_b);
		if (ua != ub) return (ua < ub) ? -1 : 1;
		if (ua < 0) return 0;
	}
}

static int jcs_kv_cmp(const void *a, const void *b)
{
	const struct jcs_kv *ka = (const struct jcs_kv *)a;
	const struct jcs_kv *kb = (const struct jcs_kv *)b;
	return jcs_cmp_utf16(ka->key, kb->key);
}

static char *jcs_parse_raw_string(const char **p, size_t *len_out)
{
	if (**p != '"') return NULL;
	(*p)++;
	size_t cap = 64, len = 0;
	char *buf = malloc(cap);
	if (!buf) return NULL;
	while (**p && **p != '"') {
		unsigned char c = (unsigned char)*(*p)++;
		if (len + 8 >= cap) {
			if (cap > (SIZE_MAX / 2) - 8) { free(buf); return NULL; }
			cap *= 2;
			char *nb = realloc(buf, cap);
			if (!nb) { free(buf); return NULL; }
			buf = nb;
		}
		if (c < 0x20u) {
			/* RFC 8259 §7: unescaped control characters are illegal */
			free(buf);
			return NULL;
		}
		if (c == '\\') {
			unsigned char e = (unsigned char)*(*p)++;
			if (!e) { free(buf); return NULL; }
			switch (e) {
			case '"':  buf[len++] = '"';  break;
			case '\\': buf[len++] = '\\'; break;
			case '/':  buf[len++] = '/';  break;
			case 'b':  buf[len++] = '\b'; break;
			case 'f':  buf[len++] = '\f'; break;
			case 'n':  buf[len++] = '\n'; break;
			case 'r':  buf[len++] = '\r'; break;
			case 't':  buf[len++] = '\t'; break;
			case 'u': {
				uint32_t cp = 0;
				if (!jcs_parse_hex4(p, &cp)) { free(buf); return NULL; }
				/* Reject \u0000 and lone low surrogates */
				if (cp == 0 || (cp >= 0xDC00u && cp <= 0xDFFFu)) {
					free(buf);
					return NULL;
				}
				/* High surrogate must be paired with low surrogate */
				if (cp >= 0xD800u && cp <= 0xDBFFu) {
					if ((*p)[0] != '\\' || (*p)[1] != 'u') {
						free(buf);
						return NULL;
					}
					(*p) += 2;
					uint32_t lo = 0;
					if (!jcs_parse_hex4(p, &lo) || lo < 0xDC00u || lo > 0xDFFFu) {
						free(buf);
						return NULL;
					}
					cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
				}
				if (!jcs_encode_utf8(buf, &len, cp)) {
					free(buf);
					return NULL;
				}
				break;
			}
			default: free(buf); return NULL;
			}
		} else if (c < 0x80u) {
			buf[len++] = (char)c;
		} else {
			/* Validate UTF-8 multibyte sequence; reject overlong & CESU-8 surrogates */
			uint32_t cp = 0;
			int extra = 0;
			if (c >= 0xC2u && c <= 0xDFu) {
				cp = c & 0x1Fu;
				extra = 1;
			} else if (c >= 0xE0u && c <= 0xEFu) {
				cp = c & 0x0Fu;
				extra = 2;
			} else if (c >= 0xF0u && c <= 0xF4u) {
				cp = c & 0x07u;
				extra = 3;
			} else {
				free(buf);
				return NULL;
			}
			unsigned char b1 = (unsigned char)(*p)[0];
			if ((b1 & 0xC0u) != 0x80u) { free(buf); return NULL; }
			if (c == 0xE0u && b1 < 0xA0u) { free(buf); return NULL; }       /* overlong */
			if (c == 0xEDu && b1 >= 0xA0u) { free(buf); return NULL; }      /* UTF-8 surrogate (CESU-8) */
			if (c == 0xF0u && b1 < 0x90u) { free(buf); return NULL; }       /* overlong */
			if (c == 0xF4u && b1 >= 0x90u) { free(buf); return NULL; }      /* > U+10FFFF */
			for (int i = 0; i < extra; i++) {
				unsigned char cont = (unsigned char)*(*p)++;
				if ((cont & 0xC0u) != 0x80u) { free(buf); return NULL; }
				cp = (cp << 6) | (cont & 0x3Fu);
			}
			if (!jcs_encode_utf8(buf, &len, cp)) {
				free(buf);
				return NULL;
			}
		}
	}
	if (**p != '"') { free(buf); return NULL; }
	(*p)++;
	buf[len] = '\0';
	if (len_out) *len_out = len;
	return buf;
}

static struct jcs_node *jcs_parse_value(const char **p, int depth);

static struct jcs_node *jcs_parse_value(const char **p, int depth)
{
	if (depth > 32) return NULL;
	jcs_skip_ws(p);
	char c = **p;
	if (!c) return NULL;

	if (c == '{') {
		(*p)++;
		struct jcs_node *n = calloc(1, sizeof(*n));
		if (!n) return NULL;
		n->type = JCS_OBJ;
		jcs_skip_ws(p);
		if (**p == '}') { (*p)++; return n; }
		size_t cap = 8;
		n->kvs = calloc(cap, sizeof(*n->kvs));
		if (!n->kvs) { free(n); return NULL; }
		for (;;) {
			jcs_skip_ws(p);
			char *k = jcs_parse_raw_string(p, NULL);
			if (!k) { jcs_free(n); return NULL; }
			jcs_skip_ws(p);
			if (**p != ':') { free(k); jcs_free(n); return NULL; }
			(*p)++;
			struct jcs_node *v = jcs_parse_value(p, depth + 1);
			if (!v) { free(k); jcs_free(n); return NULL; }
			if (n->count == cap) {
				if (cap > SIZE_MAX / (2 * sizeof(*n->kvs))) {
					free(k); jcs_free(v); jcs_free(n); return NULL;
				}
				cap *= 2;
				struct jcs_kv *nk = realloc(n->kvs, cap * sizeof(*nk));
				if (!nk) { free(k); jcs_free(v); jcs_free(n); return NULL; }
				n->kvs = nk;
			}
			n->kvs[n->count].key = k;
			n->kvs[n->count].val = v;
			n->count++;
			jcs_skip_ws(p);
			if (**p == ',') { (*p)++; continue; }
			if (**p == '}') { (*p)++; break; }
			jcs_free(n); return NULL;
		}
		if (n->count > 1) {
			qsort(n->kvs, n->count, sizeof(*n->kvs), jcs_kv_cmp);
			for (size_t i = 1; i < n->count; i++) {
				if (jcs_cmp_utf16(n->kvs[i - 1].key, n->kvs[i].key) == 0) {
					/* RFC 8785 / strict JCS: reject duplicate object keys */
					jcs_free(n);
					return NULL;
				}
			}
		}
		return n;
	}
	if (c == '[') {
		(*p)++;
		struct jcs_node *n = calloc(1, sizeof(*n));
		if (!n) return NULL;
		n->type = JCS_ARR;
		jcs_skip_ws(p);
		if (**p == ']') { (*p)++; return n; }
		size_t cap = 8;
		n->items = calloc(cap, sizeof(*n->items));
		if (!n->items) { free(n); return NULL; }
		for (;;) {
			struct jcs_node *v = jcs_parse_value(p, depth + 1);
			if (!v) { jcs_free(n); return NULL; }
			if (n->count == cap) {
				if (cap > SIZE_MAX / (2 * sizeof(*n->items))) {
					jcs_free(v); jcs_free(n); return NULL;
				}
				cap *= 2;
				struct jcs_node **ni = realloc(n->items, cap * sizeof(*ni));
				if (!ni) { jcs_free(v); jcs_free(n); return NULL; }
				n->items = ni;
			}
			n->items[n->count++] = v;
			jcs_skip_ws(p);
			if (**p == ',') { (*p)++; continue; }
			if (**p == ']') { (*p)++; break; }
			jcs_free(n); return NULL;
		}
		return n;
	}
	if (c == '"') {
		size_t slen = 0;
		char *s = jcs_parse_raw_string(p, &slen);
		if (!s) return NULL;
		struct jcs_node *n = calloc(1, sizeof(*n));
		if (!n) { free(s); return NULL; }
		n->type = JCS_STR;
		char canon[128];
		if (lapis_canonicalize_addr_string(s, slen, canon, sizeof(canon))) {
			char *dup = strdup(canon);
			if (!dup) { free(s); jcs_free(n); return NULL; }
			free(s);
			n->sval = dup;
			n->slen = strlen(dup);
		} else {
			n->sval = s;
			n->slen = slen;
		}
		return n;
	}
	if (!strncmp(*p, "true", 4)) {
		*p += 4;
		struct jcs_node *n = calloc(1, sizeof(*n));
		if (n) { n->type = JCS_BOOL; n->bval = 1; }
		return n;
	}
	if (!strncmp(*p, "false", 5)) {
		*p += 5;
		struct jcs_node *n = calloc(1, sizeof(*n));
		if (n) { n->type = JCS_BOOL; n->bval = 0; }
		return n;
	}
	if (!strncmp(*p, "null", 4)) {
		*p += 4;
		struct jcs_node *n = calloc(1, sizeof(*n));
		if (n) n->type = JCS_NULL;
		return n;
	}
	if (c == '-' || isdigit((unsigned char)c)) {
		const char *start = *p;
		if (**p == '-') (*p)++;
		if (**p == '0') {
			(*p)++;
			if (isdigit((unsigned char)**p)) return NULL; /* RFC 8259: no leading zeros */
		} else if (**p >= '1' && **p <= '9') {
			while (isdigit((unsigned char)**p)) (*p)++;
		} else {
			return NULL; /* lone '-' */
		}
		if (**p == '.') {
			(*p)++;
			if (!isdigit((unsigned char)**p)) return NULL;
			while (isdigit((unsigned char)**p)) (*p)++;
		}
		if (**p == 'e' || **p == 'E') {
			(*p)++;
			if (**p == '+' || **p == '-') (*p)++;
			if (!isdigit((unsigned char)**p)) return NULL;
			while (isdigit((unsigned char)**p)) (*p)++;
		}
		size_t nlen = (size_t)(*p - start);
		struct jcs_node *n = calloc(1, sizeof(*n));
		if (!n) return NULL;
		n->type = JCS_NUM;
		int has_frac_or_exp = 0;
		for (size_t i = 0; i < nlen; i++) {
			if (start[i] == '.' || start[i] == 'e' || start[i] == 'E') {
				has_frac_or_exp = 1;
				break;
			}
		}
		if (!has_frac_or_exp) {
			if (nlen == 2 && start[0] == '-' && start[1] == '0') {
				n->sval = strdup("0");
				n->slen = 1;
			} else {
				n->sval = strndup(start, nlen);
				n->slen = nlen;
			}
		} else if (nlen < 128) {
			char nbuf[128], fmtbuf[64];
			memcpy(nbuf, start, nlen);
			nbuf[nlen] = '\0';
			char *endp = NULL;
			errno = 0;
			double d = strtod(nbuf, &endp);
			if (errno == ERANGE && (d - d) != 0.0) {
				free(n);
				return NULL;
			}
			if (endp == nbuf + nlen && d == d && (d - d) == 0.0) {
				if (d == 0.0) {
					n->sval = strdup("0");
					n->slen = 1;
				} else {
					double ad = d < 0.0 ? -d : d;
					if (ad < 9007199254740992.0 && (double)(int64_t)d == d) {
						snprintf(fmtbuf, sizeof(fmtbuf), "%lld", (long long)(int64_t)d);
					} else {
						snprintf(fmtbuf, sizeof(fmtbuf), "%.15g", d);
						if (strtod(fmtbuf, NULL) != d)
							snprintf(fmtbuf, sizeof(fmtbuf), "%.17g", d);
						/* RFC 8785: strip leading zeros in exponent (e+05 -> e+5). */
						char *ep = strchr(fmtbuf, 'e');
						if (ep && (ep[1] == '+' || ep[1] == '-')) {
							char *ed = ep + 2;
							while (*ed == '0' && ed[1] != '\0') ed++;
							if (ed != ep + 2) memmove(ep + 2, ed, strlen(ed) + 1);
						}
					}
					n->sval = strdup(fmtbuf);
					n->slen = n->sval ? strlen(n->sval) : 0;
				}
			} else {
				n->sval = strndup(start, nlen);
				n->slen = nlen;
			}
		} else {
			n->sval = strndup(start, nlen);
			n->slen = nlen;
		}
		if (!n->sval) { jcs_free(n); return NULL; }
		return n;
	}
	return NULL;
}

static void jcs_write_escaped_str(FILE *f, const char *s, size_t len)
{
	fputc('"', f);
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		switch (c) {
		case '"':  fputs("\\\"", f); break;
		case '\\': fputs("\\\\", f); break;
		case '\b': fputs("\\b", f); break;
		case '\f': fputs("\\f", f); break;
		case '\n': fputs("\\n", f); break;
		case '\r': fputs("\\r", f); break;
		case '\t': fputs("\\t", f); break;
		default:
			if (c < 0x20) fprintf(f, "\\u%04x", (unsigned)c);
			else fputc((int)c, f);
			break;
		}
	}
	fputc('"', f);
}

static void jcs_serialize(FILE *f, struct jcs_node *n)
{
	if (!n) { fputs("null", f); return; }
	switch (n->type) {
	case JCS_NULL: fputs("null", f); break;
	case JCS_BOOL: fputs(n->bval ? "true" : "false", f); break;
	case JCS_NUM:  fputs(n->sval ? n->sval : "0", f); break;
	case JCS_STR:  jcs_write_escaped_str(f, n->sval ? n->sval : "", n->slen); break;
	case JCS_ARR:
		fputc('[', f);
		for (size_t i = 0; i < n->count; i++) {
			if (i) fputc(',', f);
			jcs_serialize(f, n->items[i]);
		}
		fputc(']', f);
		break;
	case JCS_OBJ:
		if (n->count > 1)
			qsort(n->kvs, n->count, sizeof(*n->kvs), jcs_kv_cmp);
		fputc('{', f);
		for (size_t i = 0; i < n->count; i++) {
			if (i) fputc(',', f);
			jcs_write_escaped_str(f, n->kvs[i].key, strlen(n->kvs[i].key));
			fputc(':', f);
			jcs_serialize(f, n->kvs[i].val);
		}
		fputc('}', f);
		break;
	}
}

static int lapis_emit_canonical_envelope(FILE *out, const char *json_payload)
{
	if (!out || !json_payload) return -1;
	const char *p = json_payload;
	struct jcs_node *root = jcs_parse_value(&p, 0);
	if (!root) return -1;
	jcs_skip_ws(&p);
	if (*p != '\0') {
		/* Reject trailing garbage after top-level JSON value */
		jcs_free(root);
		return -1;
	}
	char *jcs_buf = NULL;
	size_t jcs_len = 0;
	FILE *ms = open_memstream(&jcs_buf, &jcs_len);
	if (!ms) { jcs_free(root); return -1; }
	jcs_serialize(ms, root);
	int err = ferror(ms);
	if (fclose(ms) != 0 || err) {
		jcs_free(root);
		free(jcs_buf);
		return -1;
	}
	jcs_free(root);
	if (!jcs_buf) return -1;

	char sha[65];
	lapis_sha256_hex(jcs_buf, jcs_len, sha);
	/* Top-level keys in strict JCS lexicographical order: config_sha256, payload, schema_version */
	fprintf(out, "{\"config_sha256\":\"%s\",\"payload\":", sha);
	fwrite(jcs_buf, 1, jcs_len, out);
	fprintf(out, ",\"schema_version\":\"%s\"}\n", LAPIS_CANONICAL_SCHEMA_VERSION);
	free(jcs_buf);
	return 0;
}

#endif /* LAPIS_CLI_CANONICAL_H */

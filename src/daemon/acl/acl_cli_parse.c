/* SPDX-License-Identifier: BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — CLI Rule Parsers & Policy Mutators. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "acl_compiler_internal.h"

/* ---- CLI parsing helpers for SET acl rule add/delete & SET acl def-action ---- */

static int parse_u64_strict(const char *s, int base, __u64 max_v, __u64 *out)
{
	if (!s || !*s || *s == '-' || *s == '+' || *s == ' ' || *s == '\t')
		return -1;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, base);
	if (errno || end == s || *end || v > max_v)
		return -1;
	*out = (__u64)v;
	return 0;
}

static int is_ipv4_mapped_v6(const __u8 ip[16], __u8 plen)
{
	static const __u8 v4m_prefix[12] = {0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF};
	return plen >= 96 && memcmp(ip, v4m_prefix, 12) == 0;
}

static int parse_cidr6_str(const char *s, struct lapis_acl_cidr6 *out)
{
	char buf[96];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *slash = strchr(buf, '/');
	__u8 plen = 128;
	if (slash) {
		*slash++ = '\0';
		__u64 v = 0;
		if (parse_u64_strict(slash, 10, 128ULL, &v)) return -1;
		plen = (__u8)v;
	}
	struct in6_addr a;
	if (inet_pton(AF_INET6, buf, &a) != 1) return -1;
	if (is_ipv4_mapped_v6(a.s6_addr, plen)) return -1;
	out->prefixlen = plen;
	acl_int_mask_v6_bytes(a.s6_addr, plen, out->ip);
	return 0;
}

static int parse_cidr4_str(const char *s, struct lapis_acl_cidr4 *out)
{
	char buf[64];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *slash = strchr(buf, '/');
	__u8 plen = 32;
	if (slash) {
		*slash++ = '\0';
		__u64 v = 0;
		if (parse_u64_strict(slash, 10, 32ULL, &v)) return -1;
		plen = (__u8)v;
	}
	struct in_addr a;
	if (inet_pton(AF_INET, buf, &a) != 1) return -1;
	out->prefixlen = plen;
	out->ip = a.s_addr & acl_int_mask_from_plen(plen);
	return 0;
}

static int parse_port_range_str(const char *s, __u16 *lo, __u16 *hi)
{
	if (!s || !*s || *s == '-' || *s == '+' || *s == ' ' || *s == '\t') return -1;
	char *dash = strchr(s, '-');
	char *end = NULL;
	errno = 0;
	unsigned long long a = strtoull(s, &end, 10);
	if (errno || end == s || a > 65535ULL) return -1;
	if (!dash) {
		if (*end) return -1;
		*lo = *hi = (__u16)a;
		return 0;
	}
	if (end != dash) return -1;
	__u64 b = 0;
	if (parse_u64_strict(dash + 1, 10, 65535ULL, &b) || b < a) return -1;
	*lo = (__u16)a;
	*hi = (__u16)b;
	return 0;
}

static int parse_u32_range_str(const char *s, __u32 max_v, __u32 *lo, __u32 *hi)
{
	if (!s || !*s || *s == '-' || *s == '+' || *s == ' ' || *s == '\t') return -1;
	char *dash = strchr(s, '-');
	char *end = NULL;
	errno = 0;
	unsigned long long a = strtoull(s, &end, 0);
	if (errno || end == s || a > max_v) return -1;
	if (!dash) {
		if (*end) return -1;
		*lo = *hi = (__u32)a;
		return 0;
	}
	if (end != dash) return -1;
	__u64 b = 0;
	if (parse_u64_strict(dash + 1, 0, max_v, &b) || b < a) return -1;
	*lo = (__u32)a;
	*hi = (__u32)b;
	return 0;
}

static int parse_rate_burst_str(const char *s, __u64 *rate, __u64 *burst)
{
	if (!s || !*s || *s == '-' || *s == '+' || *s == ' ' || *s == '\t') return -1;
	char *comma = strchr(s, ',');
	char *end = NULL;
	errno = 0;
	unsigned long long r = strtoull(s, &end, 10);
	if (errno || end == s || r == 0) return -1;
	if (!comma) {
		if (*end) return -1;
		*rate = (__u64)r;
		*burst = 0;
		return 0;
	}
	if (end != comma) return -1;
	__u64 b = 0;
	if (parse_u64_strict(comma + 1, 10, UINT64_MAX, &b)) return -1;
	*rate = (__u64)r;
	*burst = b;
	return 0;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
	return -1;
}

static int parse_hex_bytes_str(const char *s, __u8 out[32], __u8 *len_out)
{
	size_t slen = strlen(s);
	if (slen == 0 || (slen & 1U) || slen > 64U) return -1;
	__u8 n = (__u8)(slen / 2U);
	for (__u8 i = 0; i < n; i++) {
		int hi = hex_nibble(s[i * 2]);
		int lo = hex_nibble(s[i * 2 + 1]);
		if (hi < 0 || lo < 0) return -1;
		out[i] = (__u8)((hi << 4) | lo);
	}
	*len_out = n;
	return 0;
}

/* Format: l2|l3|l4:OFF:HEX[:MASK_HEX][:match|not|any] */
static int parse_payload_cli_str(const char *s, struct lapis_acl_rule_spec *r)
{
	char buf[256];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *parts[5] = {};
	int np = 0;
	char *p = buf;
	while (np < 5) {
		parts[np++] = p;
		char *colon = strchr(p, ':');
		if (!colon) break;
		*colon = '\0';
		p = colon + 1;
	}
	if (np < 3 || strchr(parts[np - 1], ':')) return -1;
	if (!strcmp(parts[0], "l2") || !strcmp(parts[0], "layer2")) r->pay_anchor = 0;
	else if (!strcmp(parts[0], "l3") || !strcmp(parts[0], "layer3")) r->pay_anchor = 1;
	else if (!strcmp(parts[0], "l4") || !strcmp(parts[0], "layer4")) r->pay_anchor = 2;
	else return -1;

	__u64 off = 0;
	if (parse_u64_strict(parts[1], 10, LAPIS_ACL_PAY_OFF_MAX, &off)) return -1;
	r->pay_off = (__u16)off;

	__u8 plen = 0;
	memset(r->pay_pat, 0, sizeof(r->pay_pat));
	memset(r->pay_mask, 0, sizeof(r->pay_mask));
	if (parse_hex_bytes_str(parts[2], r->pay_pat, &plen)) return -1;
	r->pay_len = plen;
	memset(r->pay_mask, 0xFF, plen);

	__u8 pay_op = LAPIS_PAY_OP_MATCH;
	for (int i = 3; i < np; i++) {
		if (!strcmp(parts[i], "match")) { pay_op = LAPIS_PAY_OP_MATCH; }
		else if (!strcmp(parts[i], "not")) { pay_op = LAPIS_PAY_OP_NOT; }
		else if (!strcmp(parts[i], "any")) { pay_op = LAPIS_PAY_OP_ANY; }
		else {
			__u8 mlen = 0;
			if (parse_hex_bytes_str(parts[i], r->pay_mask, &mlen) || mlen != plen)
				return -1;
		}
	}
	r->op_flags = LAPIS_ACE_MAKE_OP(pay_op, LAPIS_ACE_FRAG_OP(r));
	return 0;
}

static int parse_acl_action_str(const char *s, __u8 *act)
{
	if (!strcmp(s, "permit-inspect") || !strcmp(s, "accept")) { *act = LAPIS_ACL_ACT_PERMIT_INSPECT; return 0; }
	if (!strcmp(s, "permit-bypass") || !strcmp(s, "bypass"))  { *act = LAPIS_ACL_ACT_PERMIT_BYPASS;  return 0; }
	if (!strcmp(s, "drop"))                                   { *act = LAPIS_ACL_ACT_DROP;           return 0; }
	if (!strcmp(s, "reject"))                                 { *act = LAPIS_ACL_ACT_REJECT;         return 0; }
	if (!strcmp(s, "redirect"))                               { *act = LAPIS_ACL_ACT_REDIRECT;       return 0; }
	return -1;
}

static int parse_acl_target_if(const char *s, const struct lapis_cfg *cfg, __u32 *ifindex)
{
	if (!strcmp(s, "global") || !strcmp(s, "0")) { *ifindex = 0; return 0; }
	if (!strcmp(s, "outside")) {
		if (!cfg || cfg->outside_if == 0) return -EINVAL;
		*ifindex = cfg->outside_if;
		return 0;
	}
	if (!strcmp(s, "inside")) {
		if (!cfg || cfg->inside_if == 0) return -EINVAL;
		*ifindex = cfg->inside_if;
		return 0;
	}
	__u64 v = 0;
	if (parse_u64_strict(s, 10, 0xFFFFFFFFULL, &v)) return -1;
	*ifindex = (__u32)v;
	return 0;
}

static int acl_cli_calc_exp_ns(__u64 ttl_s, __u64 *out_exp)
{
	if (!ttl_s) { *out_exp = 0ULL; return 0; }
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0)
		return -EIO;
	__u64 now = (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
	if (ttl_s > (UINT64_MAX - now) / 1000000000ULL)
		return -EOVERFLOW;
	*out_exp = now + ttl_s * 1000000000ULL;
	return 0;
}

static int parse_mac_str(const char *s, __u8 out[6])
{
	if (!s || strlen(s) != 17) return -1;
	for (int i = 0; i < 6; i++) {
		int hi = hex_nibble(s[i * 3]);
		int lo = hex_nibble(s[i * 3 + 1]);
		if (hi < 0 || lo < 0) return -1;
		if (i < 5 && s[i * 3 + 2] != ':') return -1;
		out[i] = (__u8)((hi << 4) | lo);
	}
	return 0;
}

static int parse_mac_mask_str(const char *s, __u8 mac[6], __u8 mask[6])
{
	char buf[64];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *slash = strchr(buf, '/');
	if (slash) {
		*slash++ = '\0';
		if (parse_mac_str(buf, mac) || parse_mac_str(slash, mask)) return -1;
	} else {
		if (parse_mac_str(buf, mac)) return -1;
		memset(mask, 0xFF, 6);
	}
	return 0;
}

static int parse_ip4_mask_str(const char *s, __u32 *val_be, __u32 *mask_be)
{
	char buf[64];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *slash = strchr(buf, '/');
	if (!slash) return -1;
	*slash++ = '\0';
	struct in_addr va, ma;
	if (inet_pton(AF_INET, buf, &va) != 1 || inet_pton(AF_INET, slash, &ma) != 1) return -1;
	*val_be = va.s_addr;
	*mask_be = ma.s_addr;
	return 0;
}

static int parse_ip6_mask_str(const char *s, __u8 val[16], __u8 mask[16])
{
	char buf[128];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *slash = strchr(buf, '/');
	if (!slash) return -1;
	*slash++ = '\0';
	struct in6_addr va, ma;
	if (inet_pton(AF_INET6, buf, &va) != 1 || inet_pton(AF_INET6, slash, &ma) != 1) return -1;
	memcpy(val, va.s6_addr, 16);
	memcpy(mask, ma.s6_addr, 16);
	return 0;
}

static int parse_u32_val_mask_str(const char *s, __u32 max_v, __u32 def_mask, __u32 *val, __u32 *mask)
{
	char buf[64];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	char *slash = strchr(buf, '/');
	__u64 v = 0, m = def_mask;
	if (slash) {
		*slash++ = '\0';
		if (parse_u64_strict(buf, 0, max_v, &v) ||
		    parse_u64_strict(slash, 0, max_v, &m))
			return -1;
	} else {
		if (parse_u64_strict(buf, 0, max_v, &v)) return -1;
	}
	*val = (__u32)v;
	*mask = (__u32)m;
	return 0;
}

static int parse_set_bitmask_csv(const char *s, __u64 *out)
{
	char buf[256];
	if (!s || !*s || snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	__u64 mask = 0;
	char *save = NULL;
	for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		__u64 v = 0;
		if (parse_u64_strict(tok, 10, 63ULL, &v)) return -1;
		mask |= (1ULL << v);
	}
	if (!mask) return -1;
	*out |= mask;
	return 0;
}

static struct lapis_acl_def *get_or_create_acl_by_id(struct lapis_acl_policy *p, __u32 acl_id)
{
	if (!acl_id) return NULL;
	int free_acl = -1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++) {
		if (p->acls[i].used && p->acls[i].acl_id == acl_id)
			return &p->acls[i];
		if (!p->acls[i].used && free_acl < 0)
			free_acl = (int)i;
	}
	if (free_acl < 0) return NULL;
	p->acls[free_acl].used = 1;
	p->acls[free_acl].acl_id = acl_id;
	p->acls[free_acl].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	p->acls[free_acl].frag_miss_act = LAPIS_ACL_ACT_DROP;
	return &p->acls[free_acl];
}

static struct lapis_acl_def *get_or_create_attach_acl(struct lapis_acl_policy *p,
                                                      __u8 dir, __u8 hook, __u8 stage, __u32 ifindex)
{
	for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++) {
		struct lapis_acl_attach_def *att = &p->attaches[a];
		if (att->used && att->dir == dir && att->hook == hook &&
		    att->stage == stage && att->ifindex == ifindex && att->acl_count > 0) {
			for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++)
				if (p->acls[i].used && p->acls[i].acl_id == att->acl_ids[0])
					return &p->acls[i];
		}
	}
	int free_att = -1, free_acl = -1;
	__u32 max_id = 0;
	for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++)
		if (!p->attaches[a].used && free_att < 0) free_att = (int)a;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++) {
		if (p->acls[i].used && p->acls[i].acl_id > max_id) max_id = p->acls[i].acl_id;
		if (!p->acls[i].used && free_acl < 0) free_acl = (int)i;
	}
	if (free_att < 0 || free_acl < 0) return NULL;
	__u32 nid = max_id + 1U;
	p->acls[free_acl].used = 1;
	p->acls[free_acl].acl_id = nid;
	p->acls[free_acl].def_act = stage == LAPIS_ACL_STAGE_PRE_DDOS
		? LAPIS_ACL_ACT_PERMIT_INSPECT : LAPIS_ACL_ACT_PERMIT_INSPECT;
	p->acls[free_acl].frag_miss_act = LAPIS_ACL_ACT_DROP;
	p->attaches[free_att] = (struct lapis_acl_attach_def){
		.used = 1, .dir = dir, .hook = hook, .stage = stage,
		.ifindex = ifindex, .acl_count = 1, .acl_ids = { nid },
	};
	return &p->acls[free_acl];
}

int acl_policy_add_rule_cli(struct lapis_acl_policy *p, char *args,
                                const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	__u8 dir = LAPIS_ACL_DIR_INGRESS, stage = LAPIS_ACL_STAGE_PRE_DDOS;
	__u32 ifindex = 0, explicit_acl_id = 0;
	int have_seq = 0, have_act = 0;
	struct lapis_acl_rule_spec r;
	memset(&r, 0, sizeof(r));

	int explicit_l3 = 0;
	char *save = NULL;
	for (char *tok = strtok_r(args, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		char *eq = strchr(tok, '=');
		if (!eq) {
			if (err && err_sz) snprintf(err, err_sz, "expected key=value token near '%s'", tok);
			return -EINVAL;
		}
		*eq++ = '\0';
		if (!strcmp(tok, "acl")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 0xFFFFFFFFULL, &v) || v == 0) return -EINVAL;
			explicit_acl_id = (__u32)v;
		} else if (!strcmp(tok, "seq")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 0xFFFFFFFEULL, &v) || v == 0) return -EINVAL;
			r.seq = (__u32)v;
			have_seq = 1;
		} else if (!strcmp(tok, "dir")) {
			if (!strcmp(eq, "ingress")) dir = LAPIS_ACL_DIR_INGRESS;
			else if (!strcmp(eq, "egress")) dir = LAPIS_ACL_DIR_EGRESS;
			else return -EINVAL;
		} else if (!strcmp(tok, "stage")) {
			if (!strcmp(eq, "pre")) stage = LAPIS_ACL_STAGE_PRE_DDOS;
			else if (!strcmp(eq, "post")) stage = LAPIS_ACL_STAGE_POST_DDOS;
			else return -EINVAL;
		} else if (!strcmp(tok, "if")) {
			if (parse_acl_target_if(eq, cfg, &ifindex)) {
				if (err && err_sz) snprintf(err, err_sz, "invalid or unconfigured target interface '%s'", eq);
				return -EINVAL;
			}
		} else if (!strcmp(tok, "act")) {
			if (parse_acl_action_str(eq, &r.action)) return -EINVAL;
			have_act = 1;
		} else if (!strcmp(tok, "src")) {
			if (strchr(eq, ':')) {
				if (r.has_dst_cidr || (explicit_l3 && r.l3_proto != LAPIS_L3_IPV6))
					return -EINVAL;
				if (parse_cidr6_str(eq, &r.src_cidr6)) return -EINVAL;
				r.has_src_cidr6 = 1;
				r.match_flags |= LAPIS_ACE_F_L3_PROTO;
				r.l3_proto = LAPIS_L3_IPV6;
				explicit_l3 = 1;
			} else {
				if (r.has_dst_cidr6 || (explicit_l3 && r.l3_proto != LAPIS_L3_IPV4))
					return -EINVAL;
				if (parse_cidr4_str(eq, &r.src_cidr)) return -EINVAL;
				r.has_src_cidr = 1;
				r.match_flags |= LAPIS_ACE_F_L3_PROTO;
				r.l3_proto = LAPIS_L3_IPV4;
				explicit_l3 = 1;
			}
		} else if (!strcmp(tok, "dst")) {
			if (strchr(eq, ':')) {
				if (r.has_src_cidr || (explicit_l3 && r.l3_proto != LAPIS_L3_IPV6))
					return -EINVAL;
				if (parse_cidr6_str(eq, &r.dst_cidr6)) return -EINVAL;
				r.has_dst_cidr6 = 1;
				r.match_flags |= LAPIS_ACE_F_L3_PROTO;
				r.l3_proto = LAPIS_L3_IPV6;
				explicit_l3 = 1;
			} else {
				if (r.has_src_cidr6 || (explicit_l3 && r.l3_proto != LAPIS_L3_IPV4))
					return -EINVAL;
				if (parse_cidr4_str(eq, &r.dst_cidr)) return -EINVAL;
				r.has_dst_cidr = 1;
				r.match_flags |= LAPIS_ACE_F_L3_PROTO;
				r.l3_proto = LAPIS_L3_IPV4;
				explicit_l3 = 1;
			}
		} else if (!strcmp(tok, "l3")) {
			__u8 want = 0;
			if (!strcmp(eq, "ipv4")) want = LAPIS_L3_IPV4;
			else if (!strcmp(eq, "ipv6")) want = LAPIS_L3_IPV6;
			else if (!strcmp(eq, "arp")) want = LAPIS_L3_ARP;
			else return -EINVAL;
			if (explicit_l3 && r.l3_proto != want) return -EINVAL;
			r.match_flags |= LAPIS_ACE_F_L3_PROTO;
			r.l3_proto = want;
			explicit_l3 = 1;
		} else if (!strcmp(tok, "v6ext")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 0, 0xFFFFULL, &v)) return -EINVAL;
			if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV6) return -EINVAL;
			r.ipv6_ext_req = (__u16)v;
			r.match_flags |= LAPIS_ACE_F_L3_PROTO;
			r.l3_proto = LAPIS_L3_IPV6;
			explicit_l3 = 1;
		} else if (!strcmp(tok, "proto")) {
			r.match_flags |= LAPIS_ACE_F_L4_PROTO;
			if (!strcmp(eq, "tcp")) {
				r.l4_proto = 6;
			} else if (!strcmp(eq, "udp")) {
				r.l4_proto = 17;
			} else if (!strcmp(eq, "icmp")) {
				if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV4) return -EINVAL;
				r.l4_proto = 1;
				r.match_flags |= LAPIS_ACE_F_L3_PROTO;
				r.l3_proto = LAPIS_L3_IPV4;
				explicit_l3 = 1;
			} else if (!strcmp(eq, "icmpv6")) {
				if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV6) return -EINVAL;
				r.l4_proto = 58;
				r.match_flags |= LAPIS_ACE_F_L3_PROTO;
				r.l3_proto = LAPIS_L3_IPV6;
				explicit_l3 = 1;
			} else {
				__u64 v = 0;
				if (parse_u64_strict(eq, 10, 255ULL, &v)) return -EINVAL;
				r.l4_proto = (__u8)v;
			}
		} else if (!strcmp(tok, "sport")) {
			if (parse_port_range_str(eq, &r.sport_min, &r.sport_max)) return -EINVAL;
			r.match_flags |= LAPIS_ACE_F_SPORT_RNG;
		} else if (!strcmp(tok, "dport")) {
			if (parse_port_range_str(eq, &r.dport_min, &r.dport_max)) return -EINVAL;
			r.match_flags |= LAPIS_ACE_F_DPORT_RNG;
		} else if (!strcmp(tok, "eth")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 0, 0xFFFFULL, &v)) return -EINVAL;
			r.ethertype = (__u16)v;
			r.match_flags |= LAPIS_ACE_F_ETHERTYPE;
		} else if (!strcmp(tok, "vlan")) {
			if (parse_port_range_str(eq, &r.vlan_min, &r.vlan_max) || r.vlan_max > 4095) return -EINVAL;
			r.match_flags |= LAPIS_ACE_F_VLAN;
		} else if (!strcmp(tok, "dscp")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 63ULL, &v)) return -EINVAL;
			r.dscp_val = (__u8)v;
			r.dscp_mask = 0x3F;
		} else if (!strcmp(tok, "icmp-type")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 255ULL, &v)) return -EINVAL;
			r.icmp_type = (__u8)v;
			r.match_flags |= LAPIS_ACE_F_ICMP_TYPE;
		} else if (!strcmp(tok, "icmp-code")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 255ULL, &v)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_ICMP_CODE;
			r.ext.icmp_code = (__u8)v;
		} else if (!strcmp(tok, "pkt-len")) {
			__u16 lo = 0, hi = 0;
			if (parse_port_range_str(eq, &lo, &hi)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_PKT_LEN;
			r.ext.pkt_len_min = lo;
			r.ext.pkt_len_max = hi;
		} else if (!strcmp(tok, "mpls")) {
			__u32 lo = 0, hi = 0;
			if (parse_u32_range_str(eq, 0xFFFFFU, &lo, &hi)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_MPLS_LABEL;
			r.ext.mpls_label_min = lo;
			r.ext.mpls_label_max = hi;
		} else if (!strcmp(tok, "isid")) {
			__u32 lo = 0, hi = 0;
			__u32 max_v = p->non_strict_rfc9899_isid ? 0xFFFFFFU : 65535U;
			if (parse_u32_range_str(eq, max_v, &lo, &hi)) {
				if (err && err_sz && !p->non_strict_rfc9899_isid)
					snprintf(err, err_sz, "E_ACL_ISID_RANGE: RFC 9899 isid-filter requires 0..65535");
				return -EINVAL;
			}
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_ISID;
			r.ext.isid_min = lo;
			r.ext.isid_max = hi;
		} else if (!strcmp(tok, "vlan-neq")) {
			if (parse_port_range_str(eq, &r.vlan_min, &r.vlan_max) || r.vlan_max > 4095) return -EINVAL;
			r.match_flags |= LAPIS_ACE_F_VLAN;
			r.vlan_neq = 1;
		} else if (!strcmp(tok, "isid-neq")) {
			__u32 lo = 0, hi = 0;
			__u32 max_v = p->non_strict_rfc9899_isid ? 0xFFFFFFU : 65535U;
			if (parse_u32_range_str(eq, max_v, &lo, &hi)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_ISID;
			r.ext.isid_min = lo;
			r.ext.isid_max = hi;
			r.isid_neq = 1;
		} else if (!strcmp(tok, "tcp-flags")) {
			/* Format: VAL[/MASK][:any|not|match|exact]; rejects >0xFF with E_ACL_UNSUPPORTED_TCP_BIT */
			char tbuf[64];
			if (snprintf(tbuf, sizeof(tbuf), "%s", eq) >= (int)sizeof(tbuf)) return -EINVAL;
			__u8 op = LAPIS_TCP_OP_MATCH;
			char *colon = strchr(tbuf, ':');
			if (colon) {
				*colon++ = '\0';
				if (!strcmp(colon, "any")) op = LAPIS_TCP_OP_ANY;
				else if (!strcmp(colon, "not")) op = LAPIS_TCP_OP_NOT;
				else if (!strcmp(colon, "match")) op = LAPIS_TCP_OP_MATCH;
				else if (!strcmp(colon, "exact")) op = LAPIS_TCP_OP_EXACT;
				else return -EINVAL;
			}
			char *slash = strchr(tbuf, '/');
			__u64 v = 0, msk = 0xFFULL;
			if (slash) {
				*slash++ = '\0';
				if (parse_u64_strict(tbuf, 0, UINT64_MAX, &v) ||
				    parse_u64_strict(slash, 0, UINT64_MAX, &msk))
					return -EINVAL;
			} else {
				if (parse_u64_strict(tbuf, 0, UINT64_MAX, &v))
					return -EINVAL;
				msk = v;
			}
			if (v > 0xFFULL || msk > 0xFFULL) {
				if (err && err_sz)
					snprintf(err, err_sz, "E_ACL_UNSUPPORTED_TCP_BIT: TCP byte-12 reserved/AE bits unsupported");
				return -EINVAL;
			}
			r.tcp_flags_op = op;
			r.tcp_flags_val = (__u8)v;
			r.tcp_flags_mask = (__u8)msk;
		} else if (!strcmp(tok, "vlan-pcp")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 7ULL, &v)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_VLAN_PCP;
			r.ext.vlan_pcp = (__u8)v;
		} else if (!strcmp(tok, "vlan-ftype")) {
			__u8 ft = 0;
			if (!strcmp(eq, "untagged")) ft = 1;
			else if (!strcmp(eq, "single")) ft = 2;
			else if (!strcmp(eq, "qinq")) ft = 3;
			else return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_VLAN_FTYPE;
			r.ext.vlan_frame_type = ft;
		} else if (!strcmp(tok, "inner-vlan")) {
			__u16 lo = 0, hi = 0;
			if (parse_port_range_str(eq, &lo, &hi) || hi > 4095) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_INNER_VLAN;
			r.ext.inner_vlan_min = lo;
			r.ext.inner_vlan_max = hi;
		} else if (!strcmp(tok, "tcp-win")) {
			__u16 lo = 0, hi = 0;
			if (parse_port_range_str(eq, &lo, &hi)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_TCP_WIN;
			r.ext.tcp_win_min = lo;
			r.ext.tcp_win_max = hi;
		} else if (!strcmp(tok, "tcp-doff")) {
			__u16 lo = 0, hi = 0;
			if (parse_port_range_str(eq, &lo, &hi) || hi > 15) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_TCP_DOFF;
			r.ext.tcp_doff_min = (__u8)lo;
			r.ext.tcp_doff_max = (__u8)hi;
		} else if (!strcmp(tok, "ecn")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 3ULL, &v)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_ECN;
			r.ext.ecn = (__u8)v;
		} else if (!strcmp(tok, "log")) {
			if (!strcmp(eq, "ringbuf") || !strcmp(eq, "1")) r.log_mode = 1;
			else if (!strcmp(eq, "none") || !strcmp(eq, "0")) r.log_mode = 0;
			else return -EINVAL;
		} else if (!strcmp(tok, "log-id")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 0, 0xFFFFFFFFULL, &v)) return -EINVAL;
			r.log_id = (__u32)v;
			r.log_mode = 1;
		} else if (!strcmp(tok, "rate-bps")) {
			if (parse_rate_burst_str(eq, &r.rl_rate, &r.rl_burst)) return -EINVAL;
			r.rl_mode = 1;
		} else if (!strcmp(tok, "rate-pps")) {
			if (parse_rate_burst_str(eq, &r.rl_rate, &r.rl_burst)) return -EINVAL;
			r.rl_mode = 2;
		} else if (!strcmp(tok, "frag-op")) {
			__u8 fop = 0;
			if (!strcmp(eq, "mask")) fop = LAPIS_FRAG_OP_MASK;
			else if (!strcmp(eq, "match")) fop = LAPIS_FRAG_OP_MATCH;
			else if (!strcmp(eq, "not")) fop = LAPIS_FRAG_OP_NOT;
			else if (!strcmp(eq, "any")) fop = LAPIS_FRAG_OP_ANY;
			else return -EINVAL;
			r.op_flags = LAPIS_ACE_MAKE_OP(LAPIS_ACE_PAY_OP(&r), fop);
		} else if (!strcmp(tok, "frag")) {
			char *slash = strchr(eq, '/');
			if (slash) {
				*slash++ = '\0';
				__u64 m = 0, v = 0;
				if (parse_u64_strict(eq, 0, 255ULL, &m) ||
				    parse_u64_strict(slash, 0, 255ULL, &v))
					return -EINVAL;
				r.frag_mask = (__u8)m;
				r.frag_req = (__u8)v;
			} else if (!strcmp(eq, "ff")) {
				r.frag_mask = LAPIS_FRAG_FF; r.frag_req = LAPIS_FRAG_FF;
			} else if (!strcmp(eq, "isf")) {
				r.frag_mask = LAPIS_FRAG_ISF; r.frag_req = LAPIS_FRAG_ISF;
			} else if (!strcmp(eq, "df")) {
				r.frag_mask = LAPIS_FRAG_DF; r.frag_req = LAPIS_FRAG_DF;
			} else if (!strcmp(eq, "lf")) {
				r.frag_mask = LAPIS_FRAG_LF; r.frag_req = LAPIS_FRAG_LF;
			} else {
				__u64 v = 0;
				if (parse_u64_strict(eq, 0, 255ULL, &v)) return -EINVAL;
				r.frag_mask = (__u8)v;
				r.frag_req = (__u8)v;
			}
		} else if (!strcmp(tok, "payload")) {
			if (parse_payload_cli_str(eq, &r)) return -EINVAL;
		} else if (!strcmp(tok, "ct")) {
			char cbuf[64];
			if (snprintf(cbuf, sizeof(cbuf), "%s", eq) >= (int)sizeof(cbuf)) return -EINVAL;
			char *csave = NULL;
			__u8 cmask = 0;
			for (char *ctok = strtok_r(cbuf, ",", &csave); ctok; ctok = strtok_r(NULL, ",", &csave)) {
				if (!strcmp(ctok, "new")) cmask |= LAPIS_CT_NEW;
				else if (!strcmp(ctok, "established") || !strcmp(ctok, "est")) cmask |= LAPIS_CT_ESTABLISHED;
				else if (!strcmp(ctok, "related") || !strcmp(ctok, "rel")) cmask |= LAPIS_CT_RELATED;
				else if (!strcmp(ctok, "invalid") || !strcmp(ctok, "inv")) cmask |= LAPIS_CT_INVALID;
				else return -EINVAL;
			}
			if (!cmask) return -EINVAL;
			r.ct_req = cmask;
		} else if (!strcmp(tok, "sched")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 0, UINT64_MAX, &v)) return -EINVAL;
			r.sched_mask = v;
		} else if (!strcmp(tok, "remark-dscp")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 63ULL, &v)) return -EINVAL;
			r.has_remark_dscp = 1;
			r.remark_dscp = (__u8)v;
		} else if (!strcmp(tok, "redirect-if")) {
			char rbuf[64];
			if (snprintf(rbuf, sizeof(rbuf), "%s", eq) >= (int)sizeof(rbuf)) return -EINVAL;
			__u32 rflag = 0;
			char *comma = strchr(rbuf, ',');
			if (comma) {
				*comma++ = '\0';
				if (!strcmp(comma, "ingress")) rflag = LAPIS_ACL_REDIRECT_INGRESS_F;
				else if (!strcmp(comma, "egress")) rflag = 0;
				else return -EINVAL;
			}
			__u32 rif = 0;
			if (parse_acl_target_if(rbuf, cfg, &rif) || rif == 0 || (rif & LAPIS_ACL_REDIRECT_INGRESS_F))
				return -EINVAL;
			r.redirect_id = rif | rflag;
		} else if (!strcmp(tok, "src-ugrp") || !strcmp(tok, "dst-ugrp") ||
		           !strcmp(tok, "src-dgrp") || !strcmp(tok, "dst-dgrp") ||
		           !strcmp(tok, "app-grp")  || !strcmp(tok, "smac-set") ||
		           !strcmp(tok, "dmac-set")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 63ULL, &v)) return -EINVAL;
			__u64 bit = 1ULL << v;
			if (!strcmp(tok, "src-ugrp"))      r.src_user_grp_req |= bit;
			else if (!strcmp(tok, "dst-ugrp")) r.dst_user_grp_req |= bit;
			else if (!strcmp(tok, "src-dgrp")) r.src_dev_grp_req |= bit;
			else if (!strcmp(tok, "dst-dgrp")) r.dst_dev_grp_req |= bit;
			else if (!strcmp(tok, "app-grp"))  r.app_grp_req |= bit;
			else if (!strcmp(tok, "smac-set")) r.smac_set_req |= bit;
			else                               r.dmac_set_req |= bit;
		} else if (!strcmp(tok, "src-pfx-set")) {
			if (parse_set_bitmask_csv(eq, &r.src_pfx_set_req)) return -EINVAL;
		} else if (!strcmp(tok, "dst-pfx-set")) {
			if (parse_set_bitmask_csv(eq, &r.dst_pfx_set_req)) return -EINVAL;
		} else if (!strcmp(tok, "sport-set")) {
			if (parse_set_bitmask_csv(eq, &r.sport_set_req)) return -EINVAL;
		} else if (!strcmp(tok, "dport-set")) {
			if (parse_set_bitmask_csv(eq, &r.dport_set_req)) return -EINVAL;
		} else if (!strcmp(tok, "proto-set")) {
			if (parse_set_bitmask_csv(eq, &r.proto_set_req)) return -EINVAL;
		} else if (!strcmp(tok, "icmp-set")) {
			if (parse_set_bitmask_csv(eq, &r.icmp_set_req)) return -EINVAL;
		} else if (!strcmp(tok, "smac")) {
			if (parse_mac_mask_str(eq, r.ext.smac, r.ext.smac_mask)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_SMAC;
		} else if (!strcmp(tok, "dmac")) {
			if (parse_mac_mask_str(eq, r.ext.dmac, r.ext.dmac_mask)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_DMAC;
		} else if (!strcmp(tok, "src4-mask")) {
			if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV4) return -EINVAL;
			if (parse_ip4_mask_str(eq, &r.ext.src4_val, &r.ext.src4_mask)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_SRC4_MASK;
			r.match_flags |= LAPIS_ACE_F_L3_PROTO;
			r.l3_proto = LAPIS_L3_IPV4;
			explicit_l3 = 1;
		} else if (!strcmp(tok, "dst4-mask")) {
			if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV4) return -EINVAL;
			if (parse_ip4_mask_str(eq, &r.ext.dst4_val, &r.ext.dst4_mask)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_DST4_MASK;
			r.match_flags |= LAPIS_ACE_F_L3_PROTO;
			r.l3_proto = LAPIS_L3_IPV4;
			explicit_l3 = 1;
		} else if (!strcmp(tok, "src6-mask")) {
			if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV6) return -EINVAL;
			if (parse_ip6_mask_str(eq, r.ext.src6_val, r.ext.src6_mask)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_SRC6_MASK;
			r.match_flags |= LAPIS_ACE_F_L3_PROTO;
			r.l3_proto = LAPIS_L3_IPV6;
			explicit_l3 = 1;
		} else if (!strcmp(tok, "dst6-mask")) {
			if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV6) return -EINVAL;
			if (parse_ip6_mask_str(eq, r.ext.dst6_val, r.ext.dst6_mask)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_DST6_MASK;
			r.match_flags |= LAPIS_ACE_F_L3_PROTO;
			r.l3_proto = LAPIS_L3_IPV6;
			explicit_l3 = 1;
		} else if (!strcmp(tok, "ipv6-flow")) {
			if (explicit_l3 && r.l3_proto != LAPIS_L3_IPV6) return -EINVAL;
			if (parse_u32_val_mask_str(eq, 0xFFFFFU, 0xFFFFFU, &r.ext.ipv6_flow_val, &r.ext.ipv6_flow_mask))
				return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_V6_FLOW;
			r.match_flags |= LAPIS_ACE_F_L3_PROTO;
			r.l3_proto = LAPIS_L3_IPV6;
			explicit_l3 = 1;
		} else if (!strcmp(tok, "icmp-rest")) {
			if (parse_u32_val_mask_str(eq, 0xFFFFFFFFU, 0xFFFFFFFFU, &r.ext.icmp_rest_val, &r.ext.icmp_rest_mask))
				return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_ICMP_REST;
		} else if (!strcmp(tok, "mpls-tc")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 7ULL, &v)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_MPLS_TC;
			r.ext.mpls_tc = (__u8)v;
		} else if (!strcmp(tok, "mpls-bos")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 1ULL, &v)) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_MPLS_BOS;
			r.ext.mpls_bos = (__u8)v;
		} else if (!strcmp(tok, "mpls-ttl")) {
			__u16 lo = 0, hi = 0;
			if (parse_port_range_str(eq, &lo, &hi) || hi > 255) return -EINVAL;
			r.has_ext = 1;
			r.ext.flags |= LAPIS_EXT_F_MPLS_TTL;
			r.ext.mpls_ttl_min = (__u8)lo;
			r.ext.mpls_ttl_max = (__u8)hi;
		} else if (!strcmp(tok, "log-rate") || !strcmp(tok, "log-sample")) {
			/* F-01: per-rule log rate/sample are not wired into the ABI 15 dataplane. */
			if (err && err_sz) snprintf(err, err_sz, "%s: unsupported in ABI 15 dataplane", tok);
			return -ENOTSUP;
		} else {
			if (err && err_sz) snprintf(err, err_sz, "unknown ACL rule key '%s'", tok);
			return -EINVAL;
		}
	}

	if (!have_seq || !have_act) {
		if (err && err_sz) snprintf(err, err_sz, "ACL rule requires seq=N and act=permit-inspect|permit-bypass|drop");
		return -EINVAL;
	}
	if (acl_validate_rule_cross_field(p, &r, err, err_sz))
		return -EINVAL;
	if (r.action == LAPIS_ACL_ACT_REDIRECT) {
		__u32 tgt = r.redirect_id & ~LAPIS_ACL_REDIRECT_INGRESS_F;
		if (!tgt) {
			if (err && err_sz) snprintf(err, err_sz, "redirect rule requires redirect-if=IFINDEX");
			return -EINVAL;
		}
		if (dir == LAPIS_ACL_DIR_EGRESS && !(r.redirect_id & LAPIS_ACL_REDIRECT_INGRESS_F) &&
		    ((ifindex != 0 && tgt == ifindex) ||
		     (ifindex == 0 && cfg && (tgt == cfg->outside_if || (cfg->inside_if && tgt == cfg->inside_if))))) {
			if (err && err_sz)
				snprintf(err, err_sz, "E_ACL_REDIRECT_LOOP: TC egress redirect to same interface without ingress flag");
			return -EINVAL;
		}
	}
	if (dir == LAPIS_ACL_DIR_EGRESS)
		stage = LAPIS_ACL_STAGE_POST_DDOS;
	__u8 hook = dir == LAPIS_ACL_DIR_EGRESS ? LAPIS_ACL_HOOK_TC : LAPIS_ACL_HOOK_XDP;
	r.ddos_stage = stage;

	/* Dry-run anti-lockout check on heap copy (avoid >1 MiB stack allocation). */
	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;
	struct lapis_acl_def *def = explicit_acl_id
		? get_or_create_acl_by_id(copy, explicit_acl_id)
		: get_or_create_attach_acl(copy, dir, hook, stage, ifindex);
	if (!def) {
		free(copy);
		if (err && err_sz) snprintf(err, err_sz, "ACL table full");
		return -ENOSPC;
	}
	int replaced = 0;
	for (unsigned i = 0; i < def->rule_count; i++) {
		if (def->rules[i].seq == r.seq) {
			def->rules[i] = r;
			replaced = 1;
			break;
		}
	}
	if (!replaced) {
		if (def->rule_count >= LAPIS_ACL_MAX_RULES_DEF) {
			free(copy);
			if (err && err_sz) snprintf(err, err_sz, "ACL rule capacity full");
			return -ENOSPC;
		}
		def->rules[def->rule_count++] = r;
	}
	if (cfg) {
		int rc = acl_validate_antilockout(cfg, copy, err, err_sz);
		if (rc) { free(copy); return rc; }
	}
	*p = *copy;
	free(copy);
	return 0;
}

int acl_policy_del_rule_cli(struct lapis_acl_policy *p, char *args,
                                const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	__u8 dir = LAPIS_ACL_DIR_INGRESS, stage = LAPIS_ACL_STAGE_PRE_DDOS;
	__u32 ifindex = 0, seq = 0, explicit_acl_id = 0;
	int have_seq = 0;
	char *save = NULL;
	for (char *tok = strtok_r(args, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		char *eq = strchr(tok, '=');
		if (!eq) return -EINVAL;
		*eq++ = '\0';
		if (!strcmp(tok, "acl")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 0xFFFFFFFFULL, &v) || v == 0) return -EINVAL;
			explicit_acl_id = (__u32)v;
		} else if (!strcmp(tok, "seq")) {
			__u64 v = 0;
			if (parse_u64_strict(eq, 10, 0xFFFFFFFEULL, &v) || v == 0) return -EINVAL;
			seq = (__u32)v;
			have_seq = 1;
		} else if (!strcmp(tok, "dir")) {
			if (!strcmp(eq, "ingress")) dir = LAPIS_ACL_DIR_INGRESS;
			else if (!strcmp(eq, "egress")) dir = LAPIS_ACL_DIR_EGRESS;
			else return -EINVAL;
		} else if (!strcmp(tok, "stage")) {
			if (!strcmp(eq, "pre")) stage = LAPIS_ACL_STAGE_PRE_DDOS;
			else if (!strcmp(eq, "post")) stage = LAPIS_ACL_STAGE_POST_DDOS;
			else return -EINVAL;
		} else if (!strcmp(tok, "if")) {
			if (parse_acl_target_if(eq, cfg, &ifindex)) return -EINVAL;
		} else return -EINVAL;
	}
	if (!have_seq) {
		if (err && err_sz) snprintf(err, err_sz, "delete requires seq=N");
		return -EINVAL;
	}
	if (dir == LAPIS_ACL_DIR_EGRESS) stage = LAPIS_ACL_STAGE_POST_DDOS;
	__u8 hook = dir == LAPIS_ACL_DIR_EGRESS ? LAPIS_ACL_HOOK_TC : LAPIS_ACL_HOOK_XDP;
	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;
	int found = 0;
	if (explicit_acl_id) {
		for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS && !found; i++) {
			if (!copy->acls[i].used || copy->acls[i].acl_id != explicit_acl_id) continue;
			struct lapis_acl_def *def = &copy->acls[i];
			for (unsigned ri = 0; ri < def->rule_count; ri++) {
				if (def->rules[ri].seq == seq) {
					def->rule_count--;
					memmove(&def->rules[ri], &def->rules[ri + 1],
					        (def->rule_count - ri) * sizeof(def->rules[0]));
					memset(&def->rules[def->rule_count], 0, sizeof(def->rules[0]));
					found = 1;
					break;
				}
			}
		}
	} else {
		for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH && !found; a++) {
			struct lapis_acl_attach_def *att = &copy->attaches[a];
			if (!att->used || att->dir != dir || att->hook != hook ||
			    att->stage != stage || att->ifindex != ifindex || !att->acl_count)
				continue;
			for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS && !found; i++) {
				if (!copy->acls[i].used || copy->acls[i].acl_id != att->acl_ids[0]) continue;
				struct lapis_acl_def *def = &copy->acls[i];
				for (unsigned ri = 0; ri < def->rule_count; ri++) {
					if (def->rules[ri].seq == seq) {
						def->rule_count--;
						memmove(&def->rules[ri], &def->rules[ri + 1],
						        (def->rule_count - ri) * sizeof(def->rules[0]));
						memset(&def->rules[def->rule_count], 0, sizeof(def->rules[0]));
						found = 1;
						break;
					}
				}
			}
		}
	}
	if (!found) {
		free(copy);
		if (err && err_sz) snprintf(err, err_sz, "ACL rule not found");
		return -ENOENT;
	}
	if (cfg) {
		int rc = acl_validate_antilockout(cfg, copy, err, err_sz);
		if (rc) { free(copy); return rc; }
	}
	*p = *copy;
	free(copy);
	return 0;
}

int acl_policy_set_def_cli(struct lapis_acl_policy *p, char *args,
                               const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	char d_s[16], st_s[16], if_s[32], act_s[32], extra;
	if (sscanf(args, "%15s %15s %31s %31s %c", d_s, st_s, if_s, act_s, &extra) != 4) {
		if (err && err_sz) snprintf(err, err_sz, "usage: SET acl def-action <ingress|egress> <pre|post> <if|global> <permit-inspect|drop>");
		return -EINVAL;
	}
	__u8 dir, stage, act;
	__u32 ifindex;
	if (!strcmp(d_s, "ingress")) dir = LAPIS_ACL_DIR_INGRESS;
	else if (!strcmp(d_s, "egress")) dir = LAPIS_ACL_DIR_EGRESS;
	else return -EINVAL;
	if (!strcmp(st_s, "pre")) stage = LAPIS_ACL_STAGE_PRE_DDOS;
	else if (!strcmp(st_s, "post")) stage = LAPIS_ACL_STAGE_POST_DDOS;
	else return -EINVAL;
	if (dir == LAPIS_ACL_DIR_EGRESS) stage = LAPIS_ACL_STAGE_POST_DDOS;
	if (parse_acl_target_if(if_s, cfg, &ifindex)) {
		if (err && err_sz) snprintf(err, err_sz, "invalid or unconfigured target interface '%s'", if_s);
		return -EINVAL;
	}
	if (parse_acl_action_str(act_s, &act) || act == LAPIS_ACL_ACT_REDIRECT)
		return -EINVAL;
	if (stage == LAPIS_ACL_STAGE_PRE_DDOS && act == LAPIS_ACL_ACT_PERMIT_BYPASS) {
		if (err && err_sz) snprintf(err, err_sz, "default-action permit-bypass is not allowed on pre stage");
		return -EINVAL;
	}
	__u8 hook = dir == LAPIS_ACL_DIR_EGRESS ? LAPIS_ACL_HOOK_TC : LAPIS_ACL_HOOK_XDP;

	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;
	struct lapis_acl_def *def = get_or_create_attach_acl(copy, dir, hook, stage, ifindex);
	if (!def) { free(copy); return -ENOSPC; }
	def->def_act = act;
	if (cfg) {
		int rc = acl_validate_antilockout(cfg, copy, err, err_sz);
		if (rc) { free(copy); return rc; }
	}
	*p = *copy;
	free(copy);
	return 0;
}

static int parse_header_action_cli(struct lapis_acl_policy *p, char *args,
                                   const struct lapis_cfg *cfg, int is_parse_err,
                                   char *err, size_t err_sz)
{
	if (is_parse_err) {
		/* F-01: the ABI 15 dataplane has no parse-error action slot; fail closed. */
		if (err && err_sz) snprintf(err, err_sz, "parse-err-action: unsupported in ABI 15 dataplane");
		return -ENOTSUP;
	}
	char d_s[16], st_s[16], if_s[32], act_s[32], extra;
	if (sscanf(args, "%15s %15s %31s %31s %c", d_s, st_s, if_s, act_s, &extra) != 4) {
		if (err && err_sz)
			snprintf(err, err_sz, "usage: SET acl %s <ingress|egress> <pre|post> <if|global> <drop|permit-inspect>",
			         is_parse_err ? "parse-err-action" : "frag-miss-action");
		return -EINVAL;
	}
	__u8 dir, stage, act;
	__u32 ifindex;
	if (!strcmp(d_s, "ingress")) dir = LAPIS_ACL_DIR_INGRESS;
	else if (!strcmp(d_s, "egress")) dir = LAPIS_ACL_DIR_EGRESS;
	else return -EINVAL;
	if (!strcmp(st_s, "pre")) stage = LAPIS_ACL_STAGE_PRE_DDOS;
	else if (!strcmp(st_s, "post")) stage = LAPIS_ACL_STAGE_POST_DDOS;
	else return -EINVAL;
	if (dir == LAPIS_ACL_DIR_EGRESS) stage = LAPIS_ACL_STAGE_POST_DDOS;
	if (parse_acl_target_if(if_s, cfg, &ifindex)) {
		if (err && err_sz) snprintf(err, err_sz, "invalid or unconfigured target interface '%s'", if_s);
		return -EINVAL;
	}
	if (parse_acl_action_str(act_s, &act) ||
	    (act != LAPIS_ACL_ACT_DROP && act != LAPIS_ACL_ACT_PERMIT_INSPECT)) {
		if (err && err_sz) snprintf(err, err_sz, "action must be drop or permit-inspect");
		return -EINVAL;
	}
	__u8 hook = dir == LAPIS_ACL_DIR_EGRESS ? LAPIS_ACL_HOOK_TC : LAPIS_ACL_HOOK_XDP;
	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;
	struct lapis_acl_def *def = get_or_create_attach_acl(copy, dir, hook, stage, ifindex);
	if (!def) { free(copy); return -ENOSPC; }
	if (is_parse_err) def->parse_err_act = act;
	else              def->frag_miss_act = act;
	*p = *copy;
	free(copy);
	return 0;
}

int acl_policy_frag_miss_cli(struct lapis_acl_policy *p, char *args,
                             const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	return parse_header_action_cli(p, args, cfg, 0, err, err_sz);
}

int acl_policy_parse_err_cli(struct lapis_acl_policy *p, char *args,
                             const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	return parse_header_action_cli(p, args, cfg, 1, err, err_sz);
}

/* ---- Referential Integrity Helpers (--cascade) ---- */

enum ref_kind {
	REF_PFX4 = 1,
	REF_PFX6,
	REF_PORT,
	REF_PROTO,
	REF_SCHED,
	REF_AUX_MAC,
	REF_AUX_ICMP,
	REF_AUX_EP_APP,
};

static int rule_uses_bit(const struct lapis_acl_rule_spec *r, enum ref_kind rk, __u64 bit)
{
	switch (rk) {
	case REF_PFX4:
	case REF_PFX6:       return !!((r->src_pfx_set_req | r->dst_pfx_set_req) & bit);
	case REF_PORT:       return !!((r->sport_set_req | r->dport_set_req) & bit);
	case REF_PROTO:      return !!(r->proto_set_req & bit);
	case REF_SCHED:      return !!(r->sched_mask & bit);
	case REF_AUX_MAC:    return !!((r->smac_set_req | r->dmac_set_req) & bit);
	case REF_AUX_ICMP:   return !!(r->icmp_set_req & bit);
	case REF_AUX_EP_APP: return !!(r->app_grp_req & bit);
	}
	return 0;
}

static void strip_or_drop_ref_bit(struct lapis_acl_rule_spec *r, enum ref_kind rk, __u64 bit, int *drop_rule)
{
	*drop_rule = 0;
	switch (rk) {
	case REF_PFX4:
	case REF_PFX6:
		if (r->src_pfx_set_req & bit) {
			r->src_pfx_set_req &= ~bit;
			if (!r->src_pfx_set_req) *drop_rule = 1;
		}
		if (r->dst_pfx_set_req & bit) {
			r->dst_pfx_set_req &= ~bit;
			if (!r->dst_pfx_set_req) *drop_rule = 1;
		}
		break;
	case REF_PORT:
		if (r->sport_set_req & bit) {
			r->sport_set_req &= ~bit;
			if (!r->sport_set_req) *drop_rule = 1;
		}
		if (r->dport_set_req & bit) {
			r->dport_set_req &= ~bit;
			if (!r->dport_set_req) *drop_rule = 1;
		}
		break;
	case REF_PROTO:
		if (r->proto_set_req & bit) {
			r->proto_set_req &= ~bit;
			if (!r->proto_set_req) *drop_rule = 1;
		}
		break;
	case REF_SCHED:
		if (r->sched_mask & bit) {
			r->sched_mask &= ~bit;
			if (!r->sched_mask) *drop_rule = 1;
		}
		break;
	case REF_AUX_MAC:
		if (r->smac_set_req & bit) {
			r->smac_set_req &= ~bit;
			if (!r->smac_set_req) *drop_rule = 1;
		}
		if (r->dmac_set_req & bit) {
			r->dmac_set_req &= ~bit;
			if (!r->dmac_set_req) *drop_rule = 1;
		}
		break;
	case REF_AUX_ICMP:
		if (r->icmp_set_req & bit) {
			r->icmp_set_req &= ~bit;
			if (!r->icmp_set_req) *drop_rule = 1;
		}
		break;
	case REF_AUX_EP_APP:
		if (r->app_grp_req & bit) {
			r->app_grp_req &= ~bit;
			if (!r->app_grp_req) *drop_rule = 1;
		}
		break;
	}
}

static int check_or_cascade_ref(struct lapis_acl_policy *pol, enum ref_kind rk, unsigned idx,
                                int cascade, char *err, size_t err_sz)
{
	__u64 bit = 1ULL << idx;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++) {
		struct lapis_acl_def *def = &pol->acls[i];
		if (!def->used) continue;
		for (unsigned ri = 0; ri < def->rule_count; ) {
			struct lapis_acl_rule_spec *r = &def->rules[ri];
			if (rule_uses_bit(r, rk, bit)) {
				/* F-10: a rule only survives a one-family clear when it is not bound to the
				 * cleared family (explicit other-family rule) or is family-wildcard and the
				 * other family's set at this slot is still populated. */
				if (rk == REF_PFX4 && (r->l3_proto == LAPIS_L3_IPV6 ||
				    (r->l3_proto == 0 && pol->pfx6_sets[idx].used))) { ri++; continue; }
				if (rk == REF_PFX6 && (r->l3_proto == LAPIS_L3_IPV4 ||
				    (r->l3_proto == 0 && pol->pfx_sets[idx].used))) { ri++; continue; }
				if (!cascade) {
					if (err && err_sz)
						snprintf(err, err_sz, "E_REF_IN_USE: slot %u is referenced by ACL %u seq %u (use --cascade)",
						         idx, def->acl_id, r->seq);
					return -EBUSY;
				}
				int drop_rule = 0;
				strip_or_drop_ref_bit(r, rk, bit, &drop_rule);
				if (drop_rule) {
					def->rule_count--;
					memmove(&def->rules[ri], &def->rules[ri + 1],
					        (def->rule_count - ri) * sizeof(def->rules[0]));
					memset(&def->rules[def->rule_count], 0, sizeof(def->rules[0]));
					continue;
				}
			}
			ri++;
		}
	}
	if (rk == REF_PFX4 || rk == REF_PFX6) {
		__u8 want_v6 = (rk == REF_PFX6) ? 1 : 0;
		for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
			if (pol->fqdns[i].used && pol->fqdns[i].pfx_set_idx == idx &&
			    pol->fqdns[i].is_v6 == want_v6) {
				if (!cascade) {
					if (err && err_sz)
						snprintf(err, err_sz, "E_REF_IN_USE: prefix-set %u is bound to FQDN '%s' (use --cascade)",
						         idx, pol->fqdns[i].hostname);
					return -EBUSY;
				}
				memset(&pol->fqdns[i], 0, sizeof(pol->fqdns[i]));
			}
		}
	}
	return 0;
}

static int parse_proto_val(const char *s, __u8 *out)
{
	if (!strcmp(s, "tcp"))    { *out = 6;  return 0; }
	if (!strcmp(s, "udp"))    { *out = 17; return 0; }
	if (!strcmp(s, "icmp"))   { *out = 1;  return 0; }
	if (!strcmp(s, "icmpv6")) { *out = 58; return 0; }
	__u64 v = 0;
	if (parse_u64_strict(s, 10, 255ULL, &v)) return -1;
	*out = (__u8)v;
	return 0;
}

/* ---- Defined Sets: SET acl set pfx4|pfx6|port|proto add|del|clear <0-63> [vals...] [--cascade] ---- */
int acl_policy_set_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	char *save = NULL;
	char *type_s = strtok_r(args, " \t", &save);
	char *op_s   = strtok_r(NULL, " \t", &save);
	char *idx_s  = strtok_r(NULL, " \t", &save);
	if (!type_s || !op_s || !idx_s) {
		if (err && err_sz)
			snprintf(err, err_sz, "usage: SET acl set pfx4|pfx6|port|proto add|del|clear <0-63> [val...] [--cascade]");
		return -EINVAL;
	}
	__u64 idx_u64 = 0;
	if (parse_u64_strict(idx_s, 10, LAPIS_ACL_MAX_SETS - 1U, &idx_u64)) {
		if (err && err_sz) snprintf(err, err_sz, "set index must be 0..63");
		return -EINVAL;
	}
	unsigned idx = (unsigned)idx_u64;
	int is_add = !strcmp(op_s, "add");
	int is_del = !strcmp(op_s, "del");
	int is_clr = !strcmp(op_s, "clear");
	if (!is_add && !is_del && !is_clr) {
		if (err && err_sz) snprintf(err, err_sz, "set op must be add|del|clear");
		return -EINVAL;
	}

	int cascade = 0;
	char *vals[64];
	int nvals = 0;
	for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		if (!strcmp(tok, "--cascade")) { cascade = 1; continue; }
		char *csave = NULL;
		for (char *item = strtok_r(tok, ",", &csave); item; item = strtok_r(NULL, ",", &csave)) {
			if (nvals >= 64) return -EINVAL;
			vals[nvals++] = item;
		}
	}
	if ((is_add || is_del) && nvals == 0) {
		if (err && err_sz) snprintf(err, err_sz, "set add/del requires at least one value");
		return -EINVAL;
	}
	if (is_clr && nvals != 0) {
		if (err && err_sz) snprintf(err, err_sz, "set clear accepts only optional --cascade");
		return -EINVAL;
	}

	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;

	if (!strcmp(type_s, "pfx4")) {
		struct lapis_acl_pfx_set_def *ps = &copy->pfx_sets[idx];
		if (is_clr) {
			memset(ps, 0, sizeof(*ps));
			int rc = check_or_cascade_ref(copy, REF_PFX4, idx, cascade, err, err_sz);
			if (rc) { free(copy); return rc; }
		} else if (is_add) {
			for (unsigned fi = 0; fi < LAPIS_ACL_MAX_FQDNS; fi++) {
				if (copy->fqdns[fi].used && !copy->fqdns[fi].is_v6 &&
				    copy->fqdns[fi].pfx_set_idx == idx) {
					if (err && err_sz)
						snprintf(err, err_sz, "pfx4 set %llu is owned by FQDN '%s'",
						         (unsigned long long)idx, copy->fqdns[fi].hostname);
					free(copy);
					return -EEXIST;
				}
			}
			ps->used = 1;
			for (int v = 0; v < nvals; v++) {
				struct lapis_acl_cidr4 c = {};
				if (parse_cidr4_str(vals[v], &c)) {
					free(copy);
					if (err && err_sz) snprintf(err, err_sz, "invalid IPv4 CIDR '%s'", vals[v]);
					return -EINVAL;
				}
				int dup = 0;
				for (unsigned i = 0; i < ps->count && i < 32; i++)
					if (ps->cidrs[i].ip == c.ip && ps->cidrs[i].prefixlen == c.prefixlen) { dup = 1; break; }
				if (dup) continue;
				if (ps->count >= 32) {
					free(copy);
					if (err && err_sz) snprintf(err, err_sz, "prefix-set capacity exceeded (max 32)");
					return -ENOSPC;
				}
				ps->cidrs[ps->count++] = c;
			}
		} else {
			if (!ps->used) { free(copy); return -ENOENT; }
			for (int v = 0; v < nvals; v++) {
				struct lapis_acl_cidr4 c = {};
				if (parse_cidr4_str(vals[v], &c)) { free(copy); return -EINVAL; }
				int found = 0;
				for (unsigned i = 0; i < ps->count; i++) {
					if (ps->cidrs[i].ip == c.ip && ps->cidrs[i].prefixlen == c.prefixlen) {
						ps->count--;
						if (i < ps->count)
							memmove(&ps->cidrs[i], &ps->cidrs[i + 1], (ps->count - i) * sizeof(ps->cidrs[0]));
						memset(&ps->cidrs[ps->count], 0, sizeof(ps->cidrs[0]));
						found = 1;
						break;
					}
				}
				if (!found) { free(copy); return -ENOENT; }
			}
			/* Keep used=1 so count=0 acts as REF_EMPTY_SET (false), never REF_UNSET (wildcard). */
		}
	} else if (!strcmp(type_s, "pfx6")) {
		struct lapis_acl_pfx6_set_def *ps = &copy->pfx6_sets[idx];
		if (is_clr) {
			memset(ps, 0, sizeof(*ps));
			int rc = check_or_cascade_ref(copy, REF_PFX6, idx, cascade, err, err_sz);
			if (rc) { free(copy); return rc; }
		} else if (is_add) {
			for (unsigned fi = 0; fi < LAPIS_ACL_MAX_FQDNS; fi++) {
				if (copy->fqdns[fi].used && copy->fqdns[fi].is_v6 &&
				    copy->fqdns[fi].pfx_set_idx == idx) {
					if (err && err_sz)
						snprintf(err, err_sz, "pfx6 set %llu is owned by FQDN '%s'",
						         (unsigned long long)idx, copy->fqdns[fi].hostname);
					free(copy);
					return -EEXIST;
				}
			}
			ps->used = 1;
			for (int v = 0; v < nvals; v++) {
				struct lapis_acl_cidr6 c = {};
				if (parse_cidr6_str(vals[v], &c)) {
					free(copy);
					if (err && err_sz) snprintf(err, err_sz, "invalid or forbidden IPv6 CIDR '%s'", vals[v]);
					return -EINVAL;
				}
				int dup = 0;
				for (unsigned i = 0; i < ps->count && i < 32; i++)
					if (ps->cidrs[i].prefixlen == c.prefixlen && memcmp(ps->cidrs[i].ip, c.ip, 16) == 0) { dup = 1; break; }
				if (dup) continue;
				if (ps->count >= 32) {
					free(copy);
					if (err && err_sz) snprintf(err, err_sz, "IPv6 prefix-set capacity exceeded (max 32)");
					return -ENOSPC;
				}
				ps->cidrs[ps->count++] = c;
			}
		} else {
			if (!ps->used) { free(copy); return -ENOENT; }
			for (int v = 0; v < nvals; v++) {
				struct lapis_acl_cidr6 c = {};
				if (parse_cidr6_str(vals[v], &c)) { free(copy); return -EINVAL; }
				int found = 0;
				for (unsigned i = 0; i < ps->count; i++) {
					if (ps->cidrs[i].prefixlen == c.prefixlen && memcmp(ps->cidrs[i].ip, c.ip, 16) == 0) {
						ps->count--;
						if (i < ps->count)
							memmove(&ps->cidrs[i], &ps->cidrs[i + 1], (ps->count - i) * sizeof(ps->cidrs[0]));
						memset(&ps->cidrs[ps->count], 0, sizeof(ps->cidrs[0]));
						found = 1;
						break;
					}
				}
				if (!found) { free(copy); return -ENOENT; }
			}
		}
	} else if (!strcmp(type_s, "port")) {
		struct lapis_acl_port_set_def *ps = &copy->port_sets[idx];
		if (is_clr) {
			memset(ps, 0, sizeof(*ps));
			int rc = check_or_cascade_ref(copy, REF_PORT, idx, cascade, err, err_sz);
			if (rc) { free(copy); return rc; }
		} else if (is_add) {
			ps->used = 1;
			for (int v = 0; v < nvals; v++) {
				__u16 lo = 0, hi = 0;
				if (parse_port_range_str(vals[v], &lo, &hi)) { free(copy); return -EINVAL; }
				int dup = 0;
				for (unsigned i = 0; i < ps->count && i < LAPIS_ACL_MAX_RANGES; i++)
					if (ps->ranges[i].first == lo && ps->ranges[i].last == hi) { dup = 1; break; }
				if (dup) continue;
				if (ps->count >= LAPIS_ACL_MAX_RANGES) {
					free(copy);
					if (err && err_sz) snprintf(err, err_sz, "port-set capacity exceeded (max 32)");
					return -ENOSPC;
				}
				ps->ranges[ps->count++] = (struct lapis_acl_port_range){ .first = lo, .last = hi };
			}
		} else {
			if (!ps->used) { free(copy); return -ENOENT; }
			for (int v = 0; v < nvals; v++) {
				__u16 lo = 0, hi = 0;
				if (parse_port_range_str(vals[v], &lo, &hi)) { free(copy); return -EINVAL; }
				int found = 0;
				for (unsigned i = 0; i < ps->count; i++) {
					if (ps->ranges[i].first == lo && ps->ranges[i].last == hi) {
						ps->count--;
						if (i < ps->count)
							memmove(&ps->ranges[i], &ps->ranges[i + 1], (ps->count - i) * sizeof(ps->ranges[0]));
						memset(&ps->ranges[ps->count], 0, sizeof(ps->ranges[0]));
						found = 1;
						break;
					}
				}
				if (!found) { free(copy); return -ENOENT; }
			}
		}
	} else if (!strcmp(type_s, "proto")) {
		struct lapis_acl_proto_set_def *ps = &copy->proto_sets[idx];
		if (is_clr) {
			memset(ps, 0, sizeof(*ps));
			int rc = check_or_cascade_ref(copy, REF_PROTO, idx, cascade, err, err_sz);
			if (rc) { free(copy); return rc; }
		} else if (is_add) {
			ps->used = 1;
			for (int v = 0; v < nvals; v++) {
				__u8 pr = 0;
				if (parse_proto_val(vals[v], &pr)) { free(copy); return -EINVAL; }
				int dup = 0;
				for (unsigned i = 0; i < ps->count && i < 32; i++)
					if (ps->protos[i] == pr) { dup = 1; break; }
				if (dup) continue;
				if (ps->count >= 32) {
					free(copy);
					if (err && err_sz) snprintf(err, err_sz, "proto-set capacity exceeded (max 32)");
					return -ENOSPC;
				}
				ps->protos[ps->count++] = pr;
			}
		} else {
			if (!ps->used) { free(copy); return -ENOENT; }
			for (int v = 0; v < nvals; v++) {
				__u8 pr = 0;
				if (parse_proto_val(vals[v], &pr)) { free(copy); return -EINVAL; }
				int found = 0;
				for (unsigned i = 0; i < ps->count; i++) {
					if (ps->protos[i] == pr) {
						ps->count--;
						if (i < ps->count)
							memmove(&ps->protos[i], &ps->protos[i + 1], (ps->count - i));
						ps->protos[ps->count] = 0;
						found = 1;
						break;
					}
				}
				if (!found) { free(copy); return -ENOENT; }
			}
		}
	} else {
		free(copy);
		if (err && err_sz) snprintf(err, err_sz, "unknown set type '%s'", type_s);
		return -EINVAL;
	}

	if (acl_validate_policy_rules(copy, err, err_sz)) { free(copy); return -EINVAL; }
	if (cfg && acl_validate_antilockout(cfg, copy, err, err_sz)) { free(copy); return -EACCES; }
	*p = *copy;
	free(copy);
	return 0;
}

/* ---- Aux Sets: SET acl aux mac-set|icmp-tc|ep-app add|del <0-63> ... [--cascade] ---- */
int acl_policy_aux_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	char *save = NULL;
	char *type_s = strtok_r(args, " \t", &save);
	char *op_s   = strtok_r(NULL, " \t", &save);
	char *bit_s  = strtok_r(NULL, " \t", &save);
	if (!type_s || !op_s || !bit_s) {
		if (err && err_sz)
			snprintf(err, err_sz, "usage: SET acl aux mac-set|icmp-tc|ep-app add|del <0-63> ... [--cascade]");
		return -EINVAL;
	}
	int is_add = !strcmp(op_s, "add");
	int is_del = !strcmp(op_s, "del");
	if (!is_add && !is_del) return -EINVAL;
	__u64 bit_idx = 0;
	if (parse_u64_strict(bit_s, 10, 63ULL, &bit_idx)) return -EINVAL;
	__u64 bit_mask = 1ULL << bit_idx;

	struct lapis_acl_aux_key key;
	memset(&key, 0, sizeof(key));
	__u32 ttl_s = 0;
	int cascade = 0;
	enum ref_kind rk;

	if (!strcmp(type_s, "mac-set")) {
		rk = REF_AUX_MAC;
		key.kind = LAPIS_AUX_MAC_SET;
		int have_mac = 0;
		for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
			if (!strcmp(tok, "--cascade")) { cascade = 1; continue; }
			if (!strncmp(tok, "ttl=", 4)) {
				__u64 v = 0;
				if (parse_u64_strict(tok + 4, 10, 86400ULL, &v)) return -EINVAL;
				ttl_s = (__u32)v;
				continue;
			}
			const char *mstr = !strncmp(tok, "mac=", 4) ? tok + 4 : tok;
			if (have_mac || parse_mac_str(mstr, key.data)) return -EINVAL;
			have_mac = 1;
		}
		if (!have_mac) return -EINVAL;
	} else if (!strcmp(type_s, "icmp-tc")) {
		rk = REF_AUX_ICMP;
		key.kind = LAPIS_AUX_ICMP_TC;
		key.l3_proto = LAPIS_L3_IPV4;
		int have_type = 0, have_code = 0;
		for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
			if (!strcmp(tok, "--cascade")) { cascade = 1; continue; }
			if (!strncmp(tok, "family=", 7)) {
				if (!strcmp(tok + 7, "v4") || !strcmp(tok + 7, "ipv4")) key.l3_proto = LAPIS_L3_IPV4;
				else if (!strcmp(tok + 7, "v6") || !strcmp(tok + 7, "ipv6")) key.l3_proto = LAPIS_L3_IPV6;
				else return -EINVAL;
			} else if (!strncmp(tok, "type=", 5)) {
				__u64 v = 0;
				if (parse_u64_strict(tok + 5, 10, 255ULL, &v)) return -EINVAL;
				key.l4_proto = (__u8)v;
				have_type = 1;
			} else if (!strncmp(tok, "code=", 5)) {
				__u64 v = 0;
				if (parse_u64_strict(tok + 5, 10, 255ULL, &v)) return -EINVAL;
				key.port = (__u16)v;
				have_code = 1;
			} else if (!strncmp(tok, "ttl=", 4)) {
				__u64 v = 0;
				if (parse_u64_strict(tok + 4, 10, 86400ULL, &v)) return -EINVAL;
				ttl_s = (__u32)v;
			} else return -EINVAL;
		}
		if (!have_type || !have_code) return -EINVAL;
	} else if (!strcmp(type_s, "ep-app")) {
		rk = REF_AUX_EP_APP;
		key.kind = LAPIS_AUX_EP_APP;
		int have_proto = 0, have_port = 0;
		for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
			if (!strcmp(tok, "--cascade")) { cascade = 1; continue; }
			if (!strncmp(tok, "proto=", 6)) {
				if (!strcmp(tok + 6, "tcp")) key.l4_proto = 6;
				else if (!strcmp(tok + 6, "udp")) key.l4_proto = 17;
				else return -EINVAL;
				have_proto = 1;
			} else if (!strncmp(tok, "port=", 5)) {
				__u64 v = 0;
				if (parse_u64_strict(tok + 5, 10, 65535ULL, &v) || v == 0) return -EINVAL;
				key.port = (__u16)v;
				have_port = 1;
			} else if (!strncmp(tok, "ip=", 3)) {
				struct in_addr a4;
				struct in6_addr a6;
				if (inet_pton(AF_INET, tok + 3, &a4) == 1) {
					key.l3_proto = LAPIS_L3_IPV4;
					memcpy(key.data, &a4.s_addr, 4);
				} else if (inet_pton(AF_INET6, tok + 3, &a6) == 1) {
					if (is_ipv4_mapped_v6(a6.s6_addr, 128)) {
						if (err && err_sz) snprintf(err, err_sz, "IPv4-mapped IPv6 ::ffff:0:0/96 is forbidden");
						return -EINVAL;
					}
					key.l3_proto = LAPIS_L3_IPV6;
					memcpy(key.data, a6.s6_addr, 16);
				} else return -EINVAL;
			} else if (!strncmp(tok, "ttl=", 4)) {
				__u64 v = 0;
				if (parse_u64_strict(tok + 4, 10, 86400ULL, &v)) return -EINVAL;
				ttl_s = (__u32)v;
			} else return -EINVAL;
		}
		if (!have_proto || !have_port) return -EINVAL;
	} else {
		if (err && err_sz) snprintf(err, err_sz, "unknown aux type '%s'", type_s);
		return -EINVAL;
	}

	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;

	int match_idx = -1, free_idx = -1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		if (!copy->aux[i].used) {
			if (free_idx < 0) free_idx = (int)i;
			continue;
		}
		if (memcmp(&copy->aux[i].key, &key, sizeof(key)) == 0) {
			match_idx = (int)i;
			break;
		}
	}

	if (is_add) {
		int target = match_idx >= 0 ? match_idx : free_idx;
		if (target < 0) {
			free(copy);
			if (err && err_sz) snprintf(err, err_sz, "aux table full");
			return -ENOSPC;
		}
		copy->aux[target].used = 1;
		copy->aux[target].key = key;
		copy->aux[target].val.mask0 |= bit_mask;
		__u64 exp_ns = 0ULL;
		if (acl_cli_calc_exp_ns((__u64)ttl_s, &exp_ns)) {
			free(copy);
			if (err && err_sz) snprintf(err, err_sz, "failed to compute monotonic expiry");
			return -EIO;
		}
		copy->aux[target].val.exp_ns = exp_ns;
	} else {
		if (match_idx < 0 || !(copy->aux[match_idx].val.mask0 & bit_mask)) {
			free(copy);
			return -ENOENT;
		}
		copy->aux[match_idx].val.mask0 &= ~bit_mask;
		if (copy->aux[match_idx].val.mask0 == 0)
			memset(&copy->aux[match_idx], 0, sizeof(copy->aux[match_idx]));
		int still_provided = 0;
		for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
			if (copy->aux[i].used && copy->aux[i].key.kind == key.kind &&
			    (copy->aux[i].val.mask0 & bit_mask)) {
				still_provided = 1;
				break;
			}
		}
		if (!still_provided) {
			int rc = check_or_cascade_ref(copy, rk, (unsigned)bit_idx, cascade, err, err_sz);
			if (rc) { free(copy); return rc; }
		}
	}
	if (cfg && acl_validate_antilockout(cfg, copy, err, err_sz)) { free(copy); return -EACCES; }
	*p = *copy;
	free(copy);
	return 0;
}

static int ipv4_is_always_forbidden(__u32 ip_be, const struct lapis_cfg *cfg)
{
	__u32 h = ntohl(ip_be);
	if ((h & 0xFF000000U) == 0x00000000U) return 1; /* 0.0.0.0/8 */
	if ((h & 0xFF000000U) == 0x7F000000U) return 1; /* 127.0.0.0/8 */
	if ((h & 0xF0000000U) == 0xE0000000U) return 1; /* 224.0.0.0/4 multicast + 240/4 reserved */
	if (cfg) {
		if ((cfg->mgmt.src && ip_be == cfg->mgmt.src) ||
		    (cfg->mgmt.dst && ip_be == cfg->mgmt.dst) ||
		    (cfg->gateway_ip && ip_be == cfg->gateway_ip) ||
		    (cfg->protected_ip && ip_be == cfg->protected_ip))
			return 1;
	}
	const struct lapis_acl_confirm_guard *probe = acl_get_confirm_probe_guard();
	if (probe && probe->enabled) {
		if (probe->dst_ip && ip_be == probe->dst_ip)
			return 1;
		if (probe->has_allowlist) {
			for (unsigned i = 0; i < probe->allow_count && i < LAPIS_ACL_CONFIRM_ALLOW_MAX; i++) {
				if (probe->allow_mask[i] &&
				    (ip_be & probe->allow_mask[i]) == (probe->allow_net[i] & probe->allow_mask[i]))
					return 1;
			}
		}
	}
	return 0;
}

static int ipv4_is_rfc6890_private(__u32 ip_be)
{
	__u32 h = ntohl(ip_be);
	if ((h & 0xFF000000U) == 0x0A000000U) return 1; /* 10.0.0.0/8 */
	if ((h & 0xFFC00000U) == 0x64400000U) return 1; /* 100.64.0.0/10 */
	if ((h & 0xFFFF0000U) == 0xA9FE0000U) return 1; /* 169.254.0.0/16 */
	if ((h & 0xFFF00000U) == 0xAC100000U) return 1; /* 172.16.0.0/12 */
	if ((h & 0xFFFFFF00U) == 0xC0000000U) return 1; /* 192.0.0.0/24 */
	if ((h & 0xFFFF0000U) == 0xC0A80000U) return 1; /* 192.168.0.0/16 */
	return 0;
}

static int ipv6_is_always_forbidden(const __u8 ip[16])
{
	static const __u8 zero16[16] = {0};
	static const __u8 loop16[16] = {0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1};
	if (memcmp(ip, zero16, 16) == 0) return 1; /* ::/128 */
	if (memcmp(ip, loop16, 16) == 0) return 1; /* ::1/128 */
	if (ip[0] == 0xFFU) return 1;              /* ff00::/8 multicast */
	if (is_ipv4_mapped_v6(ip, 128)) return 1;  /* ::ffff:0:0/96 */
	return 0;
}

static int ipv6_is_rfc6890_private(const __u8 ip[16])
{
	if ((ip[0] & 0xFEU) == 0xFCU) return 1;                   /* fc00::/7 ULA */
	if (ip[0] == 0xFEU && (ip[1] & 0xC0U) == 0x80U) return 1; /* fe80::/10 link-local */
	return 0;
}

static int valid_fqdn_hostname(const char *h)
{
	size_t n = h ? strlen(h) : 0;
	if (n == 0 || n >= 128) return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)h[i];
		if (!isalnum(c) && c != '.' && c != '-' && c != '_')
			return 0;
	}
	return 1;
}

static int fqdn_is_local_alias(const char *h)
{
	if (!strcasecmp(h, "localhost")) return 1;
	size_t n = strlen(h);
	if (n >= 10 && !strcasecmp(h + n - 10, ".localhost")) return 1;
	if (n >= 6 && !strcasecmp(h + n - 6, ".local")) return 1;
	return 0;
}

/* ---- FQDN Aliases: SET acl fqdn add|del <host> ... ---- */
int acl_policy_fqdn_cli(struct lapis_acl_policy *p, char *args,
                        const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	char *save = NULL;
	char *op_s   = strtok_r(args, " \t", &save);
	char *host_s = strtok_r(NULL, " \t", &save);
	if (!op_s || !host_s || !valid_fqdn_hostname(host_s)) {
		if (err && err_sz)
			snprintf(err, err_sz, "usage: SET acl fqdn add <host> pfx-set=<0-63> [family=v4|v6] [ttl=S] [--allow-private] | del <host> [--cascade]");
		return -EINVAL;
	}
	int is_add = !strcmp(op_s, "add");
	int is_del = !strcmp(op_s, "del");
	if (!is_add && !is_del) return -EINVAL;

	if (is_del) {
		int cascade = 0;
		for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
			if (!strcmp(tok, "--cascade")) cascade = 1;
			else return -EINVAL;
		}
		struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
		if (!copy) return -ENOMEM;
		*copy = *p;
		int found = -1;
		for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
			if (copy->fqdns[i].used && !strcmp(copy->fqdns[i].hostname, host_s)) {
				found = (int)i;
				break;
			}
		}
		if (found < 0) { free(copy); return -ENOENT; }
		unsigned idx = copy->fqdns[found].pfx_set_idx;
		enum ref_kind rk = copy->fqdns[found].is_v6 ? REF_PFX6 : REF_PFX4;
		memset(&copy->fqdns[found], 0, sizeof(copy->fqdns[found]));
		int rc = check_or_cascade_ref(copy, rk, idx, cascade, err, err_sz);
		if (rc) { free(copy); return rc; }
		if (cascade) {
			if (rk == REF_PFX6) memset(&copy->pfx6_sets[idx], 0, sizeof(copy->pfx6_sets[idx]));
			else                memset(&copy->pfx_sets[idx], 0, sizeof(copy->pfx_sets[idx]));
		}
		if (cfg && acl_validate_antilockout(cfg, copy, err, err_sz)) { free(copy); return -EACCES; }
		*p = *copy;
		free(copy);
		return 0;
	}

	int have_set = 0, allow_priv = 0;
	__u8 pfx_idx = 0, is_v6 = 0;
	__u32 ttl_s = 60;
	for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		if (!strcmp(tok, "--allow-private")) { allow_priv = 1; continue; }
		if (!strncmp(tok, "pfx-set=", 8)) {
			__u64 v = 0;
			if (parse_u64_strict(tok + 8, 10, LAPIS_ACL_MAX_SETS - 1U, &v)) return -EINVAL;
			pfx_idx = (__u8)v;
			have_set = 1;
		} else if (!strncmp(tok, "family=", 7)) {
			if (!strcmp(tok + 7, "v4") || !strcmp(tok + 7, "ipv4")) is_v6 = 0;
			else if (!strcmp(tok + 7, "v6") || !strcmp(tok + 7, "ipv6")) is_v6 = 1;
			else return -EINVAL;
		} else if (!strncmp(tok, "ttl=", 4)) {
			__u64 v = 0;
			if (parse_u64_strict(tok + 4, 10, 0xFFFFFFFFULL, &v)) return -EINVAL;
			if (v < 30ULL) v = 30ULL;
			if (v > 86400ULL) v = 86400ULL;
			ttl_s = (__u32)v;
		} else {
			return -EINVAL;
		}
	}
	if (!have_set) {
		if (err && err_sz) snprintf(err, err_sz, "fqdn add requires pfx-set=<0-63>");
		return -EINVAL;
	}
	{
		struct in_addr a4;
		struct in6_addr a6;
		if ((inet_pton(AF_INET, host_s, &a4) == 1 && ipv4_is_always_forbidden(a4.s_addr, cfg)) ||
		    (inet_pton(AF_INET6, host_s, &a6) == 1 && ipv6_is_always_forbidden(a6.s6_addr))) {
			if (err && err_sz)
				snprintf(err, err_sz, "RFC 6890 forbidden/mgmt address: '%s' cannot be overridden", host_s);
			return -EACCES;
		}
		if (!allow_priv &&
		    (fqdn_is_local_alias(host_s) ||
		     (inet_pton(AF_INET, host_s, &a4) == 1 && ipv4_is_rfc6890_private(a4.s_addr)) ||
		     (inet_pton(AF_INET6, host_s, &a6) == 1 && ipv6_is_rfc6890_private(a6.s6_addr)))) {
			if (err && err_sz)
				snprintf(err, err_sz, "RFC 6890 bogon/mgmt guardrail: '%s' rejected (pass --allow-private to override)", host_s);
			return -EACCES;
		}
	}

	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;
	int match = -1, free_slot = -1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
		if (!copy->fqdns[i].used) {
			if (free_slot < 0) free_slot = (int)i;
		} else if (!strcmp(copy->fqdns[i].hostname, host_s) &&
		           copy->fqdns[i].is_v6 == is_v6) {
			match = (int)i;
			break;
		}
	}
	int slot = match >= 0 ? match : free_slot;
	if (slot < 0) {
		free(copy);
		if (err && err_sz) snprintf(err, err_sz, "FQDN alias table full (max %u)", LAPIS_ACL_MAX_FQDNS);
		return -ENOSPC;
	}
	/* A14-4 / A06-10: Prevent pfx_set_idx collisions across distinct FQDNs or static CIDRs. */
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
		if ((int)i == slot || !copy->fqdns[i].used) continue;
		if (copy->fqdns[i].is_v6 == is_v6 && copy->fqdns[i].pfx_set_idx == pfx_idx) {
			if (err && err_sz)
				snprintf(err, err_sz, "pfx-set %u (%s) already owned by FQDN '%s'",
				         (unsigned)pfx_idx, is_v6 ? "v6" : "v4", copy->fqdns[i].hostname);
			free(copy);
			return -EEXIST;
		}
	}
	int same_binding = (match >= 0 && copy->fqdns[match].pfx_set_idx == pfx_idx);
	if (!same_binding) {
		int has_static = is_v6
			? (copy->pfx6_sets[pfx_idx].used && copy->pfx6_sets[pfx_idx].count > 0)
			: (copy->pfx_sets[pfx_idx].used && copy->pfx_sets[pfx_idx].count > 0);
		if (has_static) {
			free(copy);
			if (err && err_sz)
				snprintf(err, err_sz, "pfx-set %u (%s) already contains static CIDRs",
				         (unsigned)pfx_idx, is_v6 ? "v6" : "v4");
			return -EEXIST;
		}
	}
	copy->fqdns[slot].used = 1;
	copy->fqdns[slot].pfx_set_idx = pfx_idx;
	copy->fqdns[slot].is_v6 = is_v6;
	copy->fqdns[slot].flags = allow_priv ? LAPIS_FQDN_F_ALLOW_PRIVATE : 0;
	copy->fqdns[slot].ttl_s = ttl_s;
	snprintf(copy->fqdns[slot].hostname, sizeof(copy->fqdns[slot].hostname), "%s", host_s);
	if (is_v6) copy->pfx6_sets[pfx_idx].used = 1;
	else       copy->pfx_sets[pfx_idx].used = 1;
	*p = *copy;
	free(copy);
	return 0;
}

static int parse_hhmm_str(const char *s, int allow_24, __u8 *hh, __u8 *mm)
{
	if (!s || strlen(s) != 5 || s[2] != ':') return -1;
	if (!isdigit((unsigned char)s[0]) || !isdigit((unsigned char)s[1]) ||
	    !isdigit((unsigned char)s[3]) || !isdigit((unsigned char)s[4]))
		return -1;
	unsigned h = (unsigned)((s[0] - '0') * 10 + (s[1] - '0'));
	unsigned m = (unsigned)((s[3] - '0') * 10 + (s[4] - '0'));
	if (h == 24 && m == 0 && allow_24) { *hh = 24; *mm = 0; return 0; }
	if (h > 23 || m > 59) return -1;
	*hh = (__u8)h;
	*mm = (__u8)m;
	return 0;
}

static int parse_days_mask(const char *s, __u8 *out)
{
	if (!s || !*s) return -1;
	if (!strcmp(s, "all"))      { *out = 0x7F; return 0; }
	if (!strcmp(s, "weekdays")) { *out = 0x3E; return 0; }
	if (!strcmp(s, "weekend"))  { *out = 0x41; return 0; }
	__u64 v = 0;
	if (!parse_u64_strict(s, 0, 0x7FULL, &v)) {
		if (v == 0) return -1;
		*out = (__u8)v;
		return 0;
	}
	char buf[64];
	if (snprintf(buf, sizeof(buf), "%s", s) >= (int)sizeof(buf)) return -1;
	__u8 m = 0;
	char *save = NULL;
	for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
		if (!strcasecmp(tok, "sun"))      m |= (1U << 0);
		else if (!strcasecmp(tok, "mon")) m |= (1U << 1);
		else if (!strcasecmp(tok, "tue")) m |= (1U << 2);
		else if (!strcasecmp(tok, "wed")) m |= (1U << 3);
		else if (!strcasecmp(tok, "thu")) m |= (1U << 4);
		else if (!strcasecmp(tok, "fri")) m |= (1U << 5);
		else if (!strcasecmp(tok, "sat")) m |= (1U << 6);
		else return -1;
	}
	if (!m) return -1;
	*out = m;
	return 0;
}

/* ---- Schedules: SET acl schedule set|del <0-63> ... ---- */
int acl_policy_schedule_cli(struct lapis_acl_policy *p, char *args,
                            const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	char *save = NULL;
	char *op_s  = strtok_r(args, " \t", &save);
	char *idx_s = strtok_r(NULL, " \t", &save);
	if (!op_s || !idx_s) {
		if (err && err_sz)
			snprintf(err, err_sz, "usage: SET acl schedule set <0-63> days=<mask> start=<HH:MM> end=<HH:MM> [tz=UTC] [overnight=next-day] [name=S] | del <0-63> [--cascade]");
		return -EINVAL;
	}
	__u64 idx_u64 = 0;
	if (parse_u64_strict(idx_s, 10, LAPIS_ACL_MAX_SCHEDULES - 1U, &idx_u64)) return -EINVAL;
	unsigned idx = (unsigned)idx_u64;

	if (!strcmp(op_s, "del")) {
		int cascade = 0;
		for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
			if (!strcmp(tok, "--cascade")) cascade = 1;
			else return -EINVAL;
		}
		if (!p->schedules[idx].used) return -ENOENT;
		struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
		if (!copy) return -ENOMEM;
		*copy = *p;
		memset(&copy->schedules[idx], 0, sizeof(copy->schedules[idx]));
		int rc = check_or_cascade_ref(copy, REF_SCHED, idx, cascade, err, err_sz);
		if (rc) { free(copy); return rc; }
		if (cfg && acl_validate_antilockout(cfg, copy, err, err_sz)) { free(copy); return -EACCES; }
		*p = *copy;
		free(copy);
		return 0;
	}
	if (strcmp(op_s, "set")) return -EINVAL;

	struct lapis_acl_sched_def sc;
	memset(&sc, 0, sizeof(sc));
	sc.used = 1;
	int have_days = 0, have_start = 0, have_end = 0, overnight_ok = 0;
	for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		if (!strncmp(tok, "days=", 5)) {
			if (parse_days_mask(tok + 5, &sc.days_mask) || !sc.days_mask) {
				if (err && err_sz) snprintf(err, err_sz, "invalid schedule days mask (days=0 forbidden)");
				return -EINVAL;
			}
			have_days = 1;
		} else if (!strncmp(tok, "start=", 6)) {
			if (parse_hhmm_str(tok + 6, 0, &sc.start_hour, &sc.start_min)) return -EINVAL;
			have_start = 1;
		} else if (!strncmp(tok, "end=", 4)) {
			if (parse_hhmm_str(tok + 4, 1, &sc.end_hour, &sc.end_min)) return -EINVAL;
			have_end = 1;
		} else if (!strncmp(tok, "tz=", 3)) {
			if (strcmp(tok + 3, "UTC")) {
				if (err && err_sz) snprintf(err, err_sz, "schedule tz must be UTC");
				return -EINVAL;
			}
		} else if (!strncmp(tok, "overnight=", 10)) {
			if (!strcmp(tok + 10, "next-day")) overnight_ok = 1;
			else return -EINVAL;
		} else if (!strncmp(tok, "name=", 5)) {
			if (!tok[5] || strlen(tok + 5) >= sizeof(sc.name)) return -EINVAL;
			snprintf(sc.name, sizeof(sc.name), "%s", tok + 5);
		} else {
			return -EINVAL;
		}
	}
	if (!have_days || !have_start || !have_end) {
		if (err && err_sz) snprintf(err, err_sz, "schedule requires days=, start=, end=");
		return -EINVAL;
	}
	unsigned sm = (unsigned)sc.start_hour * 60U + sc.start_min;
	unsigned em = (unsigned)sc.end_hour * 60U + sc.end_min;
	if (sm > em && !overnight_ok) {
		if (err && err_sz) snprintf(err, err_sz, "schedule start > end requires overnight=next-day");
		return -EINVAL;
	}
	if (!sc.name[0])
		snprintf(sc.name, sizeof(sc.name), "sched-%u", idx);
	p->schedules[idx] = sc;
	return 0;
}

/* ---- Multi-ACL Attach: SET acl attach set|del ... ---- */
int acl_policy_attach_cli(struct lapis_acl_policy *p, char *args,
                          const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	char *save = NULL;
	char *op_s = strtok_r(args, " \t", &save);
	if (!op_s || (strcmp(op_s, "set") && strcmp(op_s, "del"))) {
		if (err && err_sz)
			snprintf(err, err_sz, "usage: SET acl attach set|del dir=<ingress|egress> hook=<xdp|tc> stage=<pre|post> if=<if|global> [acls=<id,...>] [global-first=0|1] [def-act=...]");
		return -EINVAL;
	}
	int is_del = !strcmp(op_s, "del");

	__u8 dir = LAPIS_ACL_DIR_INGRESS, hook = LAPIS_ACL_HOOK_XDP, stage = LAPIS_ACL_STAGE_PRE_DDOS;
	__u8 global_first = 0, def_act = 0;
	__u32 ifindex = 0, acl_ids[LAPIS_ACL_MAX_CHAIN_ACLS] = {0}, acl_count = 0;
	int have_dir = 0, have_hook = 0, have_stage = 0, have_if = 0, have_acls = 0;

	for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		if (!strncmp(tok, "dir=", 4)) {
			if (!strcmp(tok + 4, "ingress")) dir = LAPIS_ACL_DIR_INGRESS;
			else if (!strcmp(tok + 4, "egress")) dir = LAPIS_ACL_DIR_EGRESS;
			else return -EINVAL;
			have_dir = 1;
		} else if (!strncmp(tok, "hook=", 5)) {
			if (!strcmp(tok + 5, "xdp")) hook = LAPIS_ACL_HOOK_XDP;
			else if (!strcmp(tok + 5, "tc")) hook = LAPIS_ACL_HOOK_TC;
			else return -EINVAL;
			have_hook = 1;
		} else if (!strncmp(tok, "stage=", 6)) {
			if (!strcmp(tok + 6, "pre")) stage = LAPIS_ACL_STAGE_PRE_DDOS;
			else if (!strcmp(tok + 6, "post")) stage = LAPIS_ACL_STAGE_POST_DDOS;
			else return -EINVAL;
			have_stage = 1;
		} else if (!strncmp(tok, "if=", 3)) {
			if (parse_acl_target_if(tok + 3, cfg, &ifindex)) {
				if (err && err_sz) snprintf(err, err_sz, "invalid or unconfigured target interface '%s'", tok + 3);
				return -EINVAL;
			}
			have_if = 1;
		} else if (!strncmp(tok, "global-first=", 13)) {
			__u64 v = 0;
			if (parse_u64_strict(tok + 13, 10, 1ULL, &v)) return -EINVAL;
			global_first = (__u8)v;
		} else if (!strncmp(tok, "def-act=", 8)) {
			if (!strcmp(tok + 8, "none")) def_act = 0;
			else if (parse_acl_action_str(tok + 8, &def_act) || def_act == LAPIS_ACL_ACT_REDIRECT) return -EINVAL;
		} else if (!strncmp(tok, "acls=", 5)) {
			char abuf[128];
			if (snprintf(abuf, sizeof(abuf), "%s", tok + 5) >= (int)sizeof(abuf)) return -EINVAL;
			char *asave = NULL;
			for (char *aid = strtok_r(abuf, ",", &asave); aid; aid = strtok_r(NULL, ",", &asave)) {
				__u64 v = 0;
				if (parse_u64_strict(aid, 10, 0xFFFFFFFFULL, &v) || v == 0) return -EINVAL;
				if (acl_count >= LAPIS_ACL_MAX_CHAIN_ACLS) return -ENOSPC;
				acl_ids[acl_count++] = (__u32)v;
			}
			have_acls = acl_count > 0;
		} else {
			return -EINVAL;
		}
	}

	if (!have_dir || !have_if) return -EINVAL;
	if (!have_hook) hook = (dir == LAPIS_ACL_DIR_EGRESS) ? LAPIS_ACL_HOOK_TC : LAPIS_ACL_HOOK_XDP;
	if (!have_stage) stage = (dir == LAPIS_ACL_DIR_EGRESS) ? LAPIS_ACL_STAGE_POST_DDOS : LAPIS_ACL_STAGE_PRE_DDOS;
	if ((dir == LAPIS_ACL_DIR_INGRESS && hook != LAPIS_ACL_HOOK_XDP) ||
	    (dir == LAPIS_ACL_DIR_EGRESS && (hook != LAPIS_ACL_HOOK_TC || stage != LAPIS_ACL_STAGE_POST_DDOS))) {
		if (err && err_sz) snprintf(err, err_sz, "invalid attach layer: ingress requires xdp, egress requires tc post");
		return -EINVAL;
	}
	if (!is_del && stage == LAPIS_ACL_STAGE_PRE_DDOS && def_act == LAPIS_ACL_ACT_PERMIT_BYPASS) {
		if (err && err_sz) snprintf(err, err_sz, "default-action permit-bypass is not allowed on pre stage");
		return -EINVAL;
	}
	if (!is_del && !have_acls) {
		if (err && err_sz) snprintf(err, err_sz, "attach set requires acls=<id,...>");
		return -EINVAL;
	}

	struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
	if (!copy) return -ENOMEM;
	*copy = *p;

	int match = -1, free_slot = -1;
	for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++) {
		struct lapis_acl_attach_def *att = &copy->attaches[a];
		if (!att->used) {
			if (free_slot < 0) free_slot = (int)a;
			continue;
		}
		if (att->dir == dir && att->hook == hook && att->stage == stage && att->ifindex == ifindex) {
			match = (int)a;
			break;
		}
	}

	if (is_del) {
		if (match < 0) { free(copy); return -ENOENT; }
		memset(&copy->attaches[match], 0, sizeof(copy->attaches[match]));
	} else {
		int slot = match >= 0 ? match : free_slot;
		if (slot < 0) { free(copy); return -ENOSPC; }
		for (unsigned ci = 0; ci < acl_count; ci++) {
			if (!get_or_create_acl_by_id(copy, acl_ids[ci])) {
				free(copy);
				if (err && err_sz) snprintf(err, err_sz, "ACL table full");
				return -ENOSPC;
			}
		}
		struct lapis_acl_attach_def *att = &copy->attaches[slot];
		memset(att, 0, sizeof(*att));
		att->used = 1;
		att->dir = dir;
		att->hook = hook;
		att->stage = stage;
		att->global_first = global_first;
		att->def_act = def_act;
		att->ifindex = ifindex;
		att->acl_count = acl_count;
		memcpy(att->acl_ids, acl_ids, acl_count * sizeof(__u32));
	}
	if (cfg && acl_validate_antilockout(cfg, copy, err, err_sz)) { free(copy); return -EACCES; }
	*p = *copy;
	free(copy);
	return 0;
}

/* ---- Endpoint Groups: SET acl ep4|ep6 add|del <cidr> [ugrp=M] [dgrp=M] [ttl=S] ---- */
static int parse_ep_cli(struct lapis_acl_policy *p, char *args, int is_v6,
                        const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	(void)cfg;
	char *save = NULL;
	char *op_s   = strtok_r(args, " \t", &save);
	char *cidr_s = strtok_r(NULL, " \t", &save);
	if (!op_s || !cidr_s || (strcmp(op_s, "add") && strcmp(op_s, "del"))) {
		if (err && err_sz)
			snprintf(err, err_sz, "usage: SET acl %s add|del <cidr> [ugrp=M dgrp=M ttl=S]", is_v6 ? "ep6" : "ep4");
		return -EINVAL;
	}
	int is_del = !strcmp(op_s, "del");
	struct lapis_acl_cidr4 c4 = {};
	struct lapis_acl_cidr6 c6 = {};
	if (is_v6) {
		if (parse_cidr6_str(cidr_s, &c6)) {
			if (err && err_sz) snprintf(err, err_sz, "invalid or forbidden IPv6 CIDR '%s'", cidr_s);
			return -EINVAL;
		}
	} else {
		if (parse_cidr4_str(cidr_s, &c4)) {
			if (err && err_sz) snprintf(err, err_sz, "invalid IPv4 CIDR '%s'", cidr_s);
			return -EINVAL;
		}
	}

	__u64 ugrp = 0, dgrp = 0, ttl_s = 0;
	for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
		if (is_del) return -EINVAL;
		if (!strncmp(tok, "ugrp=", 5)) {
			if (parse_u64_strict(tok + 5, 0, UINT64_MAX, &ugrp)) return -EINVAL;
		} else if (!strncmp(tok, "dgrp=", 5)) {
			if (parse_u64_strict(tok + 5, 0, UINT64_MAX, &dgrp)) return -EINVAL;
		} else if (!strncmp(tok, "ttl=", 4)) {
			if (parse_u64_strict(tok + 4, 10, 86400ULL, &ttl_s)) return -EINVAL;
		} else return -EINVAL;
	}

	__u64 exp_ns = 0ULL;
	if (acl_cli_calc_exp_ns(ttl_s, &exp_ns)) {
		if (err && err_sz) snprintf(err, err_sz, "failed to compute monotonic expiry");
		return -EIO;
	}
	if (!is_v6) {
		int match = -1, free_s = -1;
		for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
			if (!p->ep_v4[i].used) { if (free_s < 0) free_s = (int)i; continue; }
			if (p->ep_v4[i].cidr.prefixlen == c4.prefixlen && p->ep_v4[i].cidr.ip == c4.ip) {
				match = (int)i;
				break;
			}
		}
		if (is_del) {
			if (match < 0) return -ENOENT;
			memset(&p->ep_v4[match], 0, sizeof(p->ep_v4[match]));
			return 0;
		}
		int slot = match >= 0 ? match : free_s;
		if (slot < 0) return -ENOSPC;
		p->ep_v4[slot].used = 1;
		p->ep_v4[slot].cidr = c4;
		p->ep_v4[slot].val = (struct lapis_acl_ep_val){ .user_grp_mask = ugrp, .dev_grp_mask = dgrp, .exp_ns = exp_ns };
		return 0;
	} else {
		int match = -1, free_s = -1;
		for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
			if (!p->ep_v6[i].used) { if (free_s < 0) free_s = (int)i; continue; }
			if (p->ep_v6[i].cidr.prefixlen == c6.prefixlen && memcmp(p->ep_v6[i].cidr.ip, c6.ip, 16) == 0) {
				match = (int)i;
				break;
			}
		}
		if (is_del) {
			if (match < 0) return -ENOENT;
			memset(&p->ep_v6[match], 0, sizeof(p->ep_v6[match]));
			return 0;
		}
		int slot = match >= 0 ? match : free_s;
		if (slot < 0) return -ENOSPC;
		p->ep_v6[slot].used = 1;
		p->ep_v6[slot].cidr = c6;
		p->ep_v6[slot].val = (struct lapis_acl_ep_val){ .user_grp_mask = ugrp, .dev_grp_mask = dgrp, .exp_ns = exp_ns };
		return 0;
	}
}

int acl_policy_ep4_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	return parse_ep_cli(p, args, 0, cfg, err, err_sz);
}

int acl_policy_ep6_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz)
{
	return parse_ep_cli(p, args, 1, cfg, err, err_sz);
}

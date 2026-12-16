/* SPDX-License-Identifier: BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Policy JSON Serializer. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "acl_policy_json.h"

struct jbuf {
	char *p;
	size_t cap;
	size_t len;
	int overflow;
};

static void jb_fmt(struct jbuf *b, const char *fmt, ...)
{
	if (b->overflow || b->len >= b->cap) { b->overflow = 1; return; }
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= b->cap - b->len) { b->overflow = 1; return; }
	b->len += (size_t)n;
}

static void jb_str_escaped(struct jbuf *b, const char *s)
{
	jb_fmt(b, "\"");
	for (const unsigned char *p = (const unsigned char *)s; p && *p && !b->overflow; p++) {
		unsigned char c = *p;
		if (c == '"' || c == '\\') jb_fmt(b, "\\%c", (char)c);
		else if (c == '\b') jb_fmt(b, "\\b");
		else if (c == '\f') jb_fmt(b, "\\f");
		else if (c == '\n') jb_fmt(b, "\\n");
		else if (c == '\r') jb_fmt(b, "\\r");
		else if (c == '\t') jb_fmt(b, "\\t");
		else if (c < 0x20U || c == 0x7FU) jb_fmt(b, "\\u%04x", (unsigned)c);
		else jb_fmt(b, "%c", (char)c);
	}
	jb_fmt(b, "\"");
}

static __u64 enc_boot_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0)
		return 0ULL;
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static __u64 enc_wall_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0)
		return 0ULL;
	return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static int read_kernel_boot_id(char out[64])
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

static const char *act_to_str(__u8 a)
{
	switch (a) {
	case LAPIS_ACL_ACT_PERMIT_INSPECT: return "permit-inspect";
	case LAPIS_ACL_ACT_PERMIT_BYPASS:  return "permit-bypass";
	case LAPIS_ACL_ACT_DROP:           return "drop";
	case LAPIS_ACL_ACT_REJECT:         return "reject";
	case LAPIS_ACL_ACT_REDIRECT:       return "redirect";
	default:                           return "none";
	}
}

static void format_hex(const __u8 *src, unsigned n, char *out)
{
	static const char H[] = "0123456789abcdef";
	for (unsigned i = 0; i < n; i++) {
		out[i * 2] = H[src[i] >> 4];
		out[i * 2 + 1] = H[src[i] & 0x0F];
	}
	out[n * 2] = '\0';
}

int acl_policy_to_json_at(const struct lapis_acl_policy *pol, char *out, size_t out_sz,
                          __u64 now_boot, __u64 now_wall)
{
	if (!pol || !out || out_sz < 64) return -EINVAL;
	struct jbuf b = { .p = out, .cap = out_sz };
	char boot_id[64];
	int have_boot_id = (read_kernel_boot_id(boot_id) == 0);

	jb_fmt(&b, "{\"version\":%u,\"strict_rfc9899_isid\":%s",
	       LAPIS_SCHEMA_VERSION, pol->non_strict_rfc9899_isid ? "false" : "true");
	if (have_boot_id) {
		jb_fmt(&b, ",\"boot_id\":");
		jb_str_escaped(&b, boot_id);
	}
	if (now_wall)
		jb_fmt(&b, ",\"saved_wall_ns\":%llu", (unsigned long long)now_wall);
	jb_fmt(&b, ",");

	/* acls */
	jb_fmt(&b, "\"acls\":[");
	int first_acl = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++) {
		const struct lapis_acl_def *d = &pol->acls[i];
		if (!d->used) continue;
		/* A06-12: Reject out-of-bounds rule_count before indexing d->rules[]. */
		if (d->rule_count > LAPIS_ACL_MAX_RULES_DEF)
			return -EINVAL;
		jb_fmt(&b, "%s{\"acl_id\":%u,\"def_act\":\"%s\",\"frag_miss_act\":\"%s\"",
		       first_acl ? "" : ",", d->acl_id, act_to_str(d->def_act), act_to_str(d->frag_miss_act));
		if (d->parse_err_act)
			jb_fmt(&b, ",\"parse_err_act\":\"%s\"", act_to_str(d->parse_err_act));
		jb_fmt(&b, ",\"rules\":[");
		first_acl = 0;
		for (unsigned ri = 0; ri < d->rule_count; ri++) {
			const struct lapis_acl_rule_spec *r = &d->rules[ri];
			if (r->pay_len > LAPIS_ACL_PAY_LEN_MAX)
				return -EINVAL;
			jb_fmt(&b, "%s{\"seq\":%u,\"action\":\"%s\",\"stage\":%u,\"match_flags\":%u",
			       ri ? "," : "", r->seq, act_to_str(r->action), (unsigned)r->ddos_stage,
			       (unsigned)r->match_flags);
			if (r->l3_proto) jb_fmt(&b, ",\"l3_proto\":%u", (unsigned)r->l3_proto);
			if (r->l4_proto) jb_fmt(&b, ",\"l4_proto\":%u", (unsigned)r->l4_proto);
			if (r->ethertype) jb_fmt(&b, ",\"ethertype\":%u", (unsigned)r->ethertype);
			if (r->match_flags & LAPIS_ACE_F_VLAN)
				jb_fmt(&b, ",\"vlan_min\":%u,\"vlan_max\":%u,\"vlan_neq\":%u",
				       (unsigned)r->vlan_min, (unsigned)r->vlan_max, (unsigned)r->vlan_neq);
			if (r->match_flags & LAPIS_ACE_F_SPORT_RNG)
				jb_fmt(&b, ",\"sport_min\":%u,\"sport_max\":%u", (unsigned)r->sport_min, (unsigned)r->sport_max);
			if (r->match_flags & LAPIS_ACE_F_DPORT_RNG)
				jb_fmt(&b, ",\"dport_min\":%u,\"dport_max\":%u", (unsigned)r->dport_min, (unsigned)r->dport_max);
			if (r->match_flags & LAPIS_ACE_F_ICMP_TYPE)
				jb_fmt(&b, ",\"icmp_type\":%u", (unsigned)r->icmp_type);
			if (r->dscp_mask)
				jb_fmt(&b, ",\"dscp_val\":%u,\"dscp_mask\":%u", (unsigned)r->dscp_val, (unsigned)r->dscp_mask);
			if (r->ttl_op)
				jb_fmt(&b, ",\"ttl_op\":%u,\"ttl_val\":%u", (unsigned)r->ttl_op, (unsigned)r->ttl_val);
			if (r->tcp_flags_op)
				jb_fmt(&b, ",\"tcp_flags_op\":%u,\"tcp_flags_val\":%u,\"tcp_flags_mask\":%u",
				       (unsigned)r->tcp_flags_op, (unsigned)r->tcp_flags_val, (unsigned)r->tcp_flags_mask);
			if (r->frag_mask || r->op_flags)
				jb_fmt(&b, ",\"frag_req\":%u,\"frag_mask\":%u,\"op_flags\":%u",
				       (unsigned)r->frag_req, (unsigned)r->frag_mask, (unsigned)r->op_flags);
			if (r->ipv6_ext_req)
				jb_fmt(&b, ",\"ipv6_ext_req\":%u", (unsigned)r->ipv6_ext_req);
			if (r->has_src_cidr) {
				char ip[INET_ADDRSTRLEN];
				inet_ntop(AF_INET, &r->src_cidr.ip, ip, sizeof(ip));
				jb_fmt(&b, ",\"src\":\"%s/%u\"", ip, (unsigned)r->src_cidr.prefixlen);
			}
			if (r->has_dst_cidr) {
				char ip[INET_ADDRSTRLEN];
				inet_ntop(AF_INET, &r->dst_cidr.ip, ip, sizeof(ip));
				jb_fmt(&b, ",\"dst\":\"%s/%u\"", ip, (unsigned)r->dst_cidr.prefixlen);
			}
			if (r->has_src_cidr6) {
				char ip[INET6_ADDRSTRLEN];
				inet_ntop(AF_INET6, r->src_cidr6.ip, ip, sizeof(ip));
				jb_fmt(&b, ",\"src6\":\"%s/%u\"", ip, (unsigned)r->src_cidr6.prefixlen);
			}
			if (r->has_dst_cidr6) {
				char ip[INET6_ADDRSTRLEN];
				inet_ntop(AF_INET6, r->dst_cidr6.ip, ip, sizeof(ip));
				jb_fmt(&b, ",\"dst6\":\"%s/%u\"", ip, (unsigned)r->dst_cidr6.prefixlen);
			}
			if (r->src_pfx_set_req) jb_fmt(&b, ",\"src_pfx_set\":%llu", (unsigned long long)r->src_pfx_set_req);
			if (r->dst_pfx_set_req) jb_fmt(&b, ",\"dst_pfx_set\":%llu", (unsigned long long)r->dst_pfx_set_req);
			if (r->sport_set_req)   jb_fmt(&b, ",\"sport_set\":%llu", (unsigned long long)r->sport_set_req);
			if (r->dport_set_req)   jb_fmt(&b, ",\"dport_set\":%llu", (unsigned long long)r->dport_set_req);
			if (r->proto_set_req)   jb_fmt(&b, ",\"proto_set\":%llu", (unsigned long long)r->proto_set_req);
			if (r->icmp_set_req)    jb_fmt(&b, ",\"icmp_set\":%llu", (unsigned long long)r->icmp_set_req);
			if (r->sched_mask)      jb_fmt(&b, ",\"sched_mask\":%llu", (unsigned long long)r->sched_mask);
			if (r->smac_set_req)    jb_fmt(&b, ",\"smac_set\":%llu", (unsigned long long)r->smac_set_req);
			if (r->dmac_set_req)    jb_fmt(&b, ",\"dmac_set\":%llu", (unsigned long long)r->dmac_set_req);
			if (r->src_user_grp_req) jb_fmt(&b, ",\"src_ugrp\":%llu", (unsigned long long)r->src_user_grp_req);
			if (r->dst_user_grp_req) jb_fmt(&b, ",\"dst_ugrp\":%llu", (unsigned long long)r->dst_user_grp_req);
			if (r->src_dev_grp_req) jb_fmt(&b, ",\"src_dgrp\":%llu", (unsigned long long)r->src_dev_grp_req);
			if (r->dst_dev_grp_req) jb_fmt(&b, ",\"dst_dgrp\":%llu", (unsigned long long)r->dst_dev_grp_req);
			if (r->app_grp_req)     jb_fmt(&b, ",\"app_grp\":%llu", (unsigned long long)r->app_grp_req);
			if (r->ct_req)          jb_fmt(&b, ",\"ct_req\":%u", (unsigned)r->ct_req);
			if (r->rl_mode)
				jb_fmt(&b, ",\"rl_mode\":%u,\"rl_rate\":%llu,\"rl_burst\":%llu",
				       (unsigned)r->rl_mode, (unsigned long long)r->rl_rate, (unsigned long long)r->rl_burst);
			if (r->log_mode) {
				jb_fmt(&b, ",\"log_mode\":%u,\"log_id\":%u", (unsigned)r->log_mode, r->log_id);
				if (r->log_rate_pps) jb_fmt(&b, ",\"log_rate_pps\":%u", r->log_rate_pps);
				if (r->log_sample_n) jb_fmt(&b, ",\"log_sample_n\":%u", r->log_sample_n);
			}
			if (r->has_remark_dscp)
				jb_fmt(&b, ",\"remark_dscp\":%u", (unsigned)r->remark_dscp);
			if (r->redirect_id)
				jb_fmt(&b, ",\"redirect_id\":%u", r->redirect_id);
			if (r->pay_len) {
				char ph[65], mh[65];
				format_hex(r->pay_pat, r->pay_len, ph);
				format_hex(r->pay_mask, r->pay_len, mh);
				jb_fmt(&b, ",\"pay_anchor\":%u,\"pay_off\":%u,\"pay_pat\":\"%s\",\"pay_mask\":\"%s\"",
				       (unsigned)r->pay_anchor, (unsigned)r->pay_off, ph, mh);
			}
			if (r->has_ext && r->ext.flags) {
				const struct lapis_ace_ext *ex = &r->ext;
				char s6v[33], s6m[33], d6v[33], d6m[33], smv[13], smm[13], dmv[13], dmm[13];
				format_hex(ex->src6_val, 16, s6v); format_hex(ex->src6_mask, 16, s6m);
				format_hex(ex->dst6_val, 16, d6v); format_hex(ex->dst6_mask, 16, d6m);
				format_hex(ex->smac, 6, smv); format_hex(ex->smac_mask, 6, smm);
				format_hex(ex->dmac, 6, dmv); format_hex(ex->dmac_mask, 6, dmm);
				jb_fmt(&b, ",\"ext\":{\"flags\":%u,\"mpls_min\":%u,\"mpls_max\":%u,"
				       "\"mpls_tc\":%u,\"mpls_bos\":%u,\"mpls_ttl_min\":%u,\"mpls_ttl_max\":%u,"
				       "\"isid_min\":%u,\"isid_max\":%u,\"isid_neq\":%u,"
				       "\"ipv6_flow_val\":%u,\"ipv6_flow_mask\":%u,"
				       "\"icmp_type\":%u,\"icmp_code\":%u,\"icmp_rest_val\":%u,\"icmp_rest_mask\":%u,"
				       "\"src4_val\":%u,\"src4_mask\":%u,\"dst4_val\":%u,\"dst4_mask\":%u,"
				       "\"pkt_len_min\":%u,\"pkt_len_max\":%u,"
				       "\"inner_vlan_min\":%u,\"inner_vlan_max\":%u,\"vlan_pcp\":%u,\"vlan_ftype\":%u,"
				       "\"ecn\":%u,\"tcp_win_min\":%u,\"tcp_win_max\":%u,\"tcp_doff_min\":%u,\"tcp_doff_max\":%u,"
				       "\"ethertype\":%u,\"l3_proto\":%u",
				       ex->flags, ex->mpls_label_min, ex->mpls_label_max,
				       (unsigned)ex->mpls_tc, (unsigned)ex->mpls_bos,
				       (unsigned)ex->mpls_ttl_min, (unsigned)ex->mpls_ttl_max,
				       ex->isid_min, ex->isid_max, (unsigned)r->isid_neq,
				       ex->ipv6_flow_val, ex->ipv6_flow_mask,
				       (unsigned)ex->icmp_type, (unsigned)ex->icmp_code,
				       ex->icmp_rest_val, ex->icmp_rest_mask,
				       ex->src4_val, ex->src4_mask, ex->dst4_val, ex->dst4_mask,
				       (unsigned)ex->pkt_len_min, (unsigned)ex->pkt_len_max,
				       (unsigned)ex->inner_vlan_min, (unsigned)ex->inner_vlan_max,
				       (unsigned)ex->vlan_pcp, (unsigned)ex->vlan_frame_type,
				       (unsigned)ex->ecn, (unsigned)ex->tcp_win_min, (unsigned)ex->tcp_win_max,
				       (unsigned)ex->tcp_doff_min, (unsigned)ex->tcp_doff_max,
				       (unsigned)ex->ethertype, (unsigned)ex->l3_proto);
				if (ex->flags & LAPIS_EXT_F_SRC6_MASK)
					jb_fmt(&b, ",\"src6_val\":\"%s\",\"src6_mask\":\"%s\"", s6v, s6m);
				if (ex->flags & LAPIS_EXT_F_DST6_MASK)
					jb_fmt(&b, ",\"dst6_val\":\"%s\",\"dst6_mask\":\"%s\"", d6v, d6m);
				if (ex->flags & LAPIS_EXT_F_SMAC)
					jb_fmt(&b, ",\"smac\":\"%s\",\"smac_mask\":\"%s\"", smv, smm);
				if (ex->flags & LAPIS_EXT_F_DMAC)
					jb_fmt(&b, ",\"dmac\":\"%s\",\"dmac_mask\":\"%s\"", dmv, dmm);
				jb_fmt(&b, "}");
			}
			jb_fmt(&b, "}");
		}
		jb_fmt(&b, "]}");
	}
	jb_fmt(&b, "],\"attaches\":[");
	int first_att = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ATTACH; i++) {
		const struct lapis_acl_attach_def *a = &pol->attaches[i];
		if (!a->used) continue;
		jb_fmt(&b, "%s{\"dir\":%u,\"hook\":%u,\"stage\":%u,\"ifindex\":%u,\"global_first\":%u,\"def_act\":\"%s\",\"acl_ids\":[",
		       first_att ? "" : ",", (unsigned)a->dir, (unsigned)a->hook, (unsigned)a->stage,
		       a->ifindex, (unsigned)a->global_first, act_to_str(a->def_act));
		first_att = 0;
		for (unsigned c = 0; c < a->acl_count && c < LAPIS_ACL_MAX_CHAIN_ACLS; c++)
			jb_fmt(&b, "%s%u", c ? "," : "", a->acl_ids[c]);
		jb_fmt(&b, "]}");
	}
	jb_fmt(&b, "],\"schedules\":[");
	int first_sc = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SCHEDULES; i++) {
		const struct lapis_acl_sched_def *s = &pol->schedules[i];
		if (!s->used) continue;
		jb_fmt(&b, "%s{\"bit\":%u,\"days_mask\":%u,\"start_hour\":%u,\"start_min\":%u,\"end_hour\":%u,\"end_min\":%u,\"name\":",
		       first_sc ? "" : ",", i, (unsigned)s->days_mask, (unsigned)s->start_hour,
		       (unsigned)s->start_min, (unsigned)s->end_hour, (unsigned)s->end_min);
		jb_str_escaped(&b, s->name);
		jb_fmt(&b, "}");
		first_sc = 0;
	}
	jb_fmt(&b, "],\"fqdns\":[");
	int first_fq = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
		const struct lapis_acl_fqdn_def *fq = &pol->fqdns[i];
		if (!fq->used) continue;
		jb_fmt(&b, "%s{\"pfx_set\":%u,\"is_v6\":%u,\"ttl_s\":%u",
		       first_fq ? "" : ",", (unsigned)fq->pfx_set_idx, (unsigned)fq->is_v6, fq->ttl_s);
		if (fq->flags & LAPIS_FQDN_F_ALLOW_PRIVATE)
			jb_fmt(&b, ",\"flags\":%u", (unsigned)(fq->flags & LAPIS_FQDN_F_ALLOW_PRIVATE));
		jb_fmt(&b, ",\"hostname\":");
		jb_str_escaped(&b, fq->hostname);
		jb_fmt(&b, "}");
		first_fq = 0;
	}
	jb_fmt(&b, "],\"pfx_sets\":[");
	int first_ps = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_pfx_set_def *ps = &pol->pfx_sets[i];
		if (!ps->used) continue;
		int fqdn_owned = 0;
		for (unsigned f = 0; f < LAPIS_ACL_MAX_FQDNS; f++)
			fqdn_owned |= pol->fqdns[f].used && pol->fqdns[f].is_v6 == 0 &&
			              pol->fqdns[f].pfx_set_idx == i;
		if (fqdn_owned) continue; /* Resolver results are runtime state. */
		jb_fmt(&b, "%s{\"idx\":%u,\"cidrs\":[", first_ps ? "" : ",", i);
		first_ps = 0;
		for (unsigned j = 0; j < ps->count && j < 32; j++) {
			char ip[INET_ADDRSTRLEN];
			inet_ntop(AF_INET, &ps->cidrs[j].ip, ip, sizeof(ip));
			jb_fmt(&b, "%s\"%s/%u\"", j ? "," : "", ip, (unsigned)ps->cidrs[j].prefixlen);
		}
		jb_fmt(&b, "]}");
	}
	jb_fmt(&b, "],\"pfx6_sets\":[");
	int first_p6 = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_pfx6_set_def *ps = &pol->pfx6_sets[i];
		if (!ps->used) continue;
		int fqdn_owned = 0;
		for (unsigned f = 0; f < LAPIS_ACL_MAX_FQDNS; f++)
			fqdn_owned |= pol->fqdns[f].used && pol->fqdns[f].is_v6 == 1 &&
			              pol->fqdns[f].pfx_set_idx == i;
		if (fqdn_owned) continue; /* Resolver results are runtime state. */
		jb_fmt(&b, "%s{\"idx\":%u,\"cidrs\":[", first_p6 ? "" : ",", i);
		first_p6 = 0;
		for (unsigned j = 0; j < ps->count && j < 32; j++) {
			char ip[INET6_ADDRSTRLEN];
			inet_ntop(AF_INET6, ps->cidrs[j].ip, ip, sizeof(ip));
			jb_fmt(&b, "%s\"%s/%u\"", j ? "," : "", ip, (unsigned)ps->cidrs[j].prefixlen);
		}
		jb_fmt(&b, "]}");
	}
	jb_fmt(&b, "],\"port_sets\":[");
	int first_pt = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_port_set_def *ps = &pol->port_sets[i];
		if (!ps->used) continue;
		jb_fmt(&b, "%s{\"idx\":%u,\"ranges\":[", first_pt ? "" : ",", i);
		first_pt = 0;
		for (unsigned j = 0; j < ps->count && j < LAPIS_ACL_MAX_RANGES; j++)
			jb_fmt(&b, "%s[%u,%u]", j ? "," : "", (unsigned)ps->ranges[j].first, (unsigned)ps->ranges[j].last);
		jb_fmt(&b, "]}");
	}
	jb_fmt(&b, "],\"proto_sets\":[");
	int first_pr = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_proto_set_def *ps = &pol->proto_sets[i];
		if (!ps->used) continue;
		jb_fmt(&b, "%s{\"idx\":%u,\"protos\":[", first_pr ? "" : ",", i);
		first_pr = 0;
		for (unsigned j = 0; j < ps->count && j < 32; j++)
			jb_fmt(&b, "%s%u", j ? "," : "", (unsigned)ps->protos[j]);
		jb_fmt(&b, "]}");
	}
	/* A17-1: Serialize remaining TTL (ttl_rem_ns) instead of raw CLOCK_BOOTTIME exp_ns. */
	jb_fmt(&b, "],\"ep_v4\":[");
	int first_e4 = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_ep4_def *ep = &pol->ep_v4[i];
		if (!ep->used) continue;
		__u64 ttl_rem_ns = 0ULL;
		if (ep->val.exp_ns) {
			if (!now_boot || ep->val.exp_ns <= now_boot) continue;
			ttl_rem_ns = ep->val.exp_ns - now_boot;
		}
		char ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &ep->cidr.ip, ip, sizeof(ip));
		jb_fmt(&b, "%s{\"cidr\":\"%s/%u\",\"ugrp\":%llu,\"dgrp\":%llu,\"ttl_rem_ns\":%llu}",
		       first_e4 ? "" : ",", ip, (unsigned)ep->cidr.prefixlen,
		       (unsigned long long)ep->val.user_grp_mask,
		       (unsigned long long)ep->val.dev_grp_mask,
		       (unsigned long long)ttl_rem_ns);
		first_e4 = 0;
	}
	jb_fmt(&b, "],\"ep_v6\":[");
	int first_e6 = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_ep6_def *ep = &pol->ep_v6[i];
		if (!ep->used) continue;
		__u64 ttl_rem_ns = 0ULL;
		if (ep->val.exp_ns) {
			if (!now_boot || ep->val.exp_ns <= now_boot) continue;
			ttl_rem_ns = ep->val.exp_ns - now_boot;
		}
		char ip[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, ep->cidr.ip, ip, sizeof(ip));
		jb_fmt(&b, "%s{\"cidr\":\"%s/%u\",\"ugrp\":%llu,\"dgrp\":%llu,\"ttl_rem_ns\":%llu}",
		       first_e6 ? "" : ",", ip, (unsigned)ep->cidr.prefixlen,
		       (unsigned long long)ep->val.user_grp_mask,
		       (unsigned long long)ep->val.dev_grp_mask,
		       (unsigned long long)ttl_rem_ns);
		first_e6 = 0;
	}
	jb_fmt(&b, "],\"aux\":[");
	int first_ax = 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_aux_def *ax = &pol->aux[i];
		if (!ax->used) continue;
		__u64 ttl_rem_ns = 0ULL;
		if (ax->val.exp_ns) {
			if (!now_boot || ax->val.exp_ns <= now_boot) continue;
			ttl_rem_ns = ax->val.exp_ns - now_boot;
		}
		char dh[33];
		format_hex(ax->key.data, 16, dh);
		jb_fmt(&b, "%s{\"kind\":%u,\"l3_proto\":%u,\"l4_proto\":%u,\"port\":%u,\"data\":\"%s\","
		       "\"mask0\":%llu,\"mask1\":%llu,\"ttl_rem_ns\":%llu}",
		       first_ax ? "" : ",", (unsigned)ax->key.kind, (unsigned)ax->key.l3_proto,
		       (unsigned)ax->key.l4_proto, (unsigned)ax->key.port, dh,
		       (unsigned long long)ax->val.mask0, (unsigned long long)ax->val.mask1,
		       (unsigned long long)ttl_rem_ns);
		first_ax = 0;
	}
	jb_fmt(&b, "]}\n");
	return b.overflow ? -ENOSPC : (int)b.len;
}

int acl_policy_to_json(const struct lapis_acl_policy *pol, char *out, size_t out_sz)
{
	return acl_policy_to_json_at(pol, out, out_sz, enc_boot_ns(), enc_wall_ns());
}

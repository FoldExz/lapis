/* LAPIS Programmable eBPF ACL — Sub-Gate 1A Policy Compiler (IPv4).
 *
 * Implements:
 *  - RFC 8519 ordered-by user (min seq), multi-ACL list acl-set flattening + device-global (RFC 9899 App. A.3)
 *  - RFC 9899 defined-sets: IPv4 prefix-sets (with LPM prefix-inclusion bitmap propagation),
 *    port-sets, protocol-sets, ICMPv4 type-sets
 *  - TSS exact-tuple allocation (<= 16 tuples/ACL) + deterministic collision spill to acl_complex_rules (<= 32/ACL)
 *  - Mandatory anti-lockout validation (mgmt, gateway_ip, protected_ip)
 *  - Backward-compatible adapter for legacy cfg->acl[LAPIS_ACL_MAX] (SET block add/delete)
 */
#ifndef LAPIS_USER_ACL_COMPILER_H
#define LAPIS_USER_ACL_COMPILER_H

#include <stddef.h>
#include "lapis/acl.h"

#define LAPIS_ACL_MAX_SETS        64U
#define LAPIS_ACL_MAX_PREFIXES    256U
#define LAPIS_ACL_MAX_RANGES      32U
#define LAPIS_ACL_MAX_ACLS        16U
#define LAPIS_ACL_MAX_RULES_DEF   128U
#define LAPIS_ACL_MAX_ATTACH      32U
#define LAPIS_ACL_MAX_CHAIN_ACLS  8U

struct lapis_acl_cidr4 {
	__u32 ip;         /* network byte order (masked) */
	__u8  prefixlen;  /* 0..32 */
	__u8  pad[3];
};

struct lapis_acl_cidr6 {
	__u8  ip[16];     /* network byte order (masked) */
	__u8  prefixlen;  /* 0..128 */
	__u8  pad[3];
};

struct lapis_acl_port_range {
	__u16 first;
	__u16 last;
};

struct lapis_acl_pfx_set_def {
	__u8  used;
	__u8  count;
	struct lapis_acl_cidr4 cidrs[32];
};

struct lapis_acl_pfx6_set_def {
	__u8  used;
	__u8  count;
	struct lapis_acl_cidr6 cidrs[32];
};

struct lapis_acl_port_set_def {
	__u8  used;
	__u8  count;
	struct lapis_acl_port_range ranges[LAPIS_ACL_MAX_RANGES];
};

struct lapis_acl_proto_set_def {
	__u8  used;
	__u8  count;
	__u8  protos[32];
};

struct lapis_acl_rule_spec {
	__u32 seq;
	__u8  action;        /* enum lapis_acl_action */
	__u8  ddos_stage;    /* enum lapis_acl_stage */
	__u8  l3_proto;      /* 0 = any, 4 = IPv4, 0x86 = ARP */
	__u8  l4_proto;      /* 0 = any, 6 = TCP, 17 = UDP, 1 = ICMP */
	__u8  match_flags;   /* LAPIS_ACE_F_* */
	__u8  icmp_type;
	__u8  dscp_val;
	__u8  dscp_mask;
	__u8  ttl_op;
	__u8  ttl_val;
	__u8  tcp_flags_op;
	__u8  tcp_flags_val;
	__u8  tcp_flags_mask;
	__u8  frag_req;
	__u8  frag_mask;
	__u8  has_src_cidr;
	__u8  has_dst_cidr;
	__u8  has_src_cidr6;
	__u8  has_dst_cidr6;
	__u16 ethertype;
	__u16 ipv6_ext_req;
	__u16 vlan_min;
	__u16 vlan_max;
	__u16 sport_min;
	__u16 sport_max;
	__u16 dport_min;
	__u16 dport_max;
	struct lapis_acl_cidr4 src_cidr;
	struct lapis_acl_cidr4 dst_cidr;
	struct lapis_acl_cidr6 src_cidr6;
	struct lapis_acl_cidr6 dst_cidr6;
	__u64 src_pfx_set_req;
	__u64 dst_pfx_set_req;
	__u64 sport_set_req;
	__u64 dport_set_req;
	__u64 proto_set_req;
	__u64 icmp_set_req;
	/* Sub-Gate 2.2: RFC 10065 UCL endpoint groups, MAC sets, Native CT, schedule bitmask */
	__u64 sched_mask;
	__u64 smac_set_req;
	__u64 dmac_set_req;
	__u64 src_user_grp_req;
	__u64 dst_user_grp_req;
	__u64 src_dev_grp_req;
	__u64 dst_dev_grp_req;
	__u64 app_grp_req;
	__u8  ct_req;
	/* Sub-Gate 2.1: payload-match, fragment operator, rate-limit, logging, extended match */
	__u8  op_flags;      /* low 4b: pay_op, high 4b: frag_op */
	__u8  pay_anchor;    /* 0=l2, 1=l3, 2=l4 */
	__u8  pay_len;       /* 0=off, 1..32 */
	__u8  rl_mode;       /* 0=off, 1=bps (RFC 9899), 2=pps (LAPIS ext) */
	__u8  log_mode;      /* 0=none, 1=ringbuf */
	__u8  has_ext;       /* 1 if ext is active */
	__u8  has_remark_dscp; /* 1 if remark_dscp (0..63) is set */
	__u8  remark_dscp;   /* 0..63 */
	__u8  vlan_neq;      /* 1 = expand vlan-filter neq into [0..min-1] U [max+1..4095] */
	__u8  isid_neq;      /* 1 = expand isid-filter neq into [0..min-1] U [max+1..max_isid] */
	__u16 pay_off;       /* skip bytes from anchor (0..4096) */
	__u32 log_id;
	__u32 redirect_id;   /* XDP: devmap key/ifindex; TC: ifindex | LAPIS_ACL_REDIRECT_INGRESS_F */
	__u32 log_rate_pps;  /* CLI/policy metadata: per-rule log rate limit (pps) */
	__u32 log_sample_n;  /* CLI/policy metadata: 1:N sampling ratio */
	__u64 rl_rate;       /* bytes/sec (rl_mode=1) or pkts/sec (rl_mode=2) */
	__u64 rl_burst;      /* burst bytes/pkts (0 = 1s default) */
	__u8  pay_pat[32];
	__u8  pay_mask[32];
	struct lapis_ace_ext ext;
};

struct lapis_acl_def {
	__u32 acl_id;
	__u8  used;
	__u8  def_act;       /* enum lapis_acl_action */
	__u8  frag_miss_act;
	__u8  parse_err_act; /* parser depth/malformed packet action (default drop) */
	__u32 rule_count;
	struct lapis_acl_rule_spec rules[LAPIS_ACL_MAX_RULES_DEF];
};

struct lapis_acl_attach_def {
	__u8  used;
	__u8  dir;               /* enum lapis_acl_dir */
	__u8  hook;              /* enum lapis_acl_hook */
	__u8  stage;             /* enum lapis_acl_stage */
	__u8  global_first;      /* 0 = interface-first (default), 1 = global-first */
	__u8  def_act;           /* override default action (0 = inherit last ACL) */
	__u32 ifindex;           /* 0 = device-global (RFC 9899 App. A.3) */
	__u32 acl_count;
	__u32 acl_ids[LAPIS_ACL_MAX_CHAIN_ACLS];
};

struct lapis_acl_ep4_def {
	__u8 used;
	struct lapis_acl_cidr4 cidr;
	struct lapis_acl_ep_val val;
};

struct lapis_acl_ep6_def {
	__u8 used;
	struct lapis_acl_cidr6 cidr;
	struct lapis_acl_ep_val val;
};

struct lapis_acl_aux_def {
	__u8 used;
	struct lapis_acl_aux_key key;
	struct lapis_acl_aux_val val;
};

/* RFC 10065 ietf-schedule definition (max 64 -> u64 active_sched_mask). */
#define LAPIS_ACL_MAX_SCHEDULES 64U
struct lapis_acl_sched_def {
	__u8  used;
	__u8  days_mask;     /* bit 0=Sun .. bit 6=Sat (0x7F = every day) */
	__u8  start_hour;    /* 0..23 UTC */
	__u8  start_min;     /* 0..59 */
	__u8  end_hour;      /* 0..23 UTC */
	__u8  end_min;       /* 0..59 */
	__u8  pad[2];
	char  name[32];
};

/* RFC 9899 aliases FQDN target bound to a prefix-set slot (TTL + fail-stale). */
#define LAPIS_ACL_MAX_FQDNS 32U
#define LAPIS_FQDN_F_ALLOW_PRIVATE (1U << 0)
#define LAPIS_FQDN_F_TRUNCATED     (1U << 1)
#define LAPIS_FQDN_F_STALE         (1U << 2)
struct lapis_acl_fqdn_def {
	__u8  used;
	__u8  pfx_set_idx;   /* 0..63 */
	__u8  is_v6;         /* 0 = A (IPv4), 1 = AAAA (IPv6) */
	__u8  flags;         /* LAPIS_FQDN_F_* */
	__u32 ttl_s;         /* refresh interval seconds (default 60) */
	char  hostname[128];
};

struct lapis_acl_policy {
	__u8  non_strict_rfc9899_isid; /* 0 (default): strict RFC 9899 isid 0..65535; 1: 24-bit 802.1ah */
	__u8  pad_pol[7];
	struct lapis_acl_pfx_set_def   pfx_sets[LAPIS_ACL_MAX_SETS];
	struct lapis_acl_pfx6_set_def  pfx6_sets[LAPIS_ACL_MAX_SETS];
	struct lapis_acl_port_set_def  port_sets[LAPIS_ACL_MAX_SETS];
	struct lapis_acl_proto_set_def proto_sets[LAPIS_ACL_MAX_SETS];
	struct lapis_acl_def           acls[LAPIS_ACL_MAX_ACLS];
	struct lapis_acl_attach_def    attaches[LAPIS_ACL_MAX_ATTACH];
	struct lapis_acl_ep4_def       ep_v4[LAPIS_ACL_MAX_SETS];
	struct lapis_acl_ep6_def       ep_v6[LAPIS_ACL_MAX_SETS];
	struct lapis_acl_aux_def       aux[LAPIS_ACL_MAX_SETS];
	struct lapis_acl_sched_def     schedules[LAPIS_ACL_MAX_SCHEDULES];
	struct lapis_acl_fqdn_def      fqdns[LAPIS_ACL_MAX_FQDNS];
};

struct lapis_acl_lpm_v4_ent {
	struct lapis_acl_lpm_v4_key key;
	__u64 mask;
};

struct lapis_acl_lpm_v6_ent {
	struct lapis_acl_lpm_v6_key key;
	__u64 mask;
};

struct lapis_acl_tss_ent {
	struct lapis_acl_tss_key key;
	struct lapis_ace ace;
};

struct lapis_acl_bind_ent {
	struct lapis_acl_bind_key key;
	struct lapis_acl_bind val;
};

struct lapis_acl_rule_origin {
	__u32 orig_acl_id;
	__u32 orig_seq;
	__u8  dir;
	__u8  stage;
	__u8  action;
	__u8  pad;
	__u32 ifindex;
};

struct lapis_acl_ep4_ent {
	struct lapis_acl_lpm_v4_key key;
	struct lapis_acl_ep_val val;
};

struct lapis_acl_ep6_ent {
	struct lapis_acl_lpm_v6_key key;
	struct lapis_acl_ep_val val;
};

struct lapis_acl_aux_ent {
	struct lapis_acl_aux_key key;
	struct lapis_acl_aux_val val;
};

struct lapis_acl_compiled {
	__u32 bind_count;
	struct lapis_acl_bind_ent binds[LAPIS_ACL_MAX_BINDS];

	__u32 lpm_v4_count;
	struct lapis_acl_lpm_v4_ent *lpm_v4;
	__u32 lpm_v4_cap;

	__u32 lpm_v6_count;
	struct lapis_acl_lpm_v6_ent *lpm_v6;
	__u32 lpm_v6_cap;

	__u32 ep_v4_count;
	struct lapis_acl_ep4_ent *ep_v4;
	__u32 ep_v4_cap;

	__u32 ep_v6_count;
	struct lapis_acl_ep6_ent *ep_v6;
	__u32 ep_v6_cap;

	__u32 aux_count;
	struct lapis_acl_aux_ent *aux;
	__u32 aux_cap;

	__u32 tuple_count;
	struct lapis_acl_tuple_def tuples[LAPIS_ACL_MAX_TUPLES];

	__u32 tss_count;
	struct lapis_acl_tss_ent *tss;
	__u32 tss_cap;

	__u32 complex_count;
	struct lapis_ace complex_rules[LAPIS_ACL_MAX_COMPLEX];

	__u32 rule_count;
	struct lapis_acl_rule_origin origins[LAPIS_ACL_MAX_RULES];

	__u32 ext_count;
	struct lapis_ace_ext *ext_rules;      /* LAPIS_ACL_MAX_EXT entries */
	struct lapis_acl_meters *meter_init;  /* LAPIS_ACL_MAX_RULES entries */

	__u32 redirect_count;
	__u32 redirect_targets[LAPIS_ACL_MAX_REDIRECT];

	__u64 *bmp_bank; /* LAPIS_ACL_BMP_BANK_STRIDE entries */
};

void acl_policy_init(struct lapis_acl_policy *p);
void acl_compiled_free(struct lapis_acl_compiled *c);

/* Optional confirm_probe endpoint & allowlist guard for anti-lockout & ops blocks (A20-1 / A20-2). */
#define LAPIS_ACL_CONFIRM_ALLOW_MAX 16U
struct lapis_acl_confirm_guard {
	__u8  enabled;
	__u8  has_allowlist;
	__u16 port;          /* host byte order; zero means an ephemeral/unknown port */
	__u32 dst_ip;        /* network byte order */
	__u32 allow_count;
	__u32 allow_net[LAPIS_ACL_CONFIRM_ALLOW_MAX];  /* network byte order */
	__u32 allow_mask[LAPIS_ACL_CONFIRM_ALLOW_MAX]; /* network byte order */
};
void acl_set_confirm_probe_guard(const struct lapis_acl_confirm_guard *guard);
const struct lapis_acl_confirm_guard *acl_get_confirm_probe_guard(void);

/* Validate anti-lockout against cfg->mgmt, confirm_probe, cfg->gateway_ip, cfg->protected_ip. */
int acl_validate_antilockout(const struct lapis_cfg *cfg,
                                 const struct lapis_acl_policy *policy,
                                 char *err, size_t err_sz);

/* Validate RFC 9899 cross-field invariants on a single rule or whole policy. */
int acl_validate_rule_cross_field(const struct lapis_acl_policy *pol,
                                  const struct lapis_acl_rule_spec *r,
                                  char *err, size_t err_sz);
int acl_validate_policy_rules(const struct lapis_acl_policy *pol,
                              char *err, size_t err_sz);

/* Analyze policy for shadowing (intra/inter-ACL), REF_EMPTY_SET, frag-vs-DNS, and capacity. */
int acl_analyze_to_json(const struct lapis_cfg *cfg,
                        const struct lapis_acl_policy *pol,
                        int has_dns_svc,
                        char *out, size_t out_sz);

/* Compile policy (+ legacy cfg->acl adapter) into 2-slot ready kernel tables. */
int acl_compile(const struct lapis_cfg *cfg,
                    const struct lapis_acl_policy *policy,
                    struct lapis_acl_compiled *out,
                    char *err, size_t err_sz);

/* Merge a dynamic IPv4 endpoint session (e.g. RADIUS CoA) into compiled ep_v4 table. */
int acl_compiled_merge_ep4(struct lapis_acl_compiled *out,
                               const struct lapis_acl_lpm_v4_key *key,
                               const struct lapis_acl_ep_val *val);
void acl_compiled_propagate_ep_v4(struct lapis_acl_compiled *out);

/* CLI helpers for SET acl ... */
int acl_policy_add_rule_cli(struct lapis_acl_policy *p, char *args,
                                const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_del_rule_cli(struct lapis_acl_policy *p, char *args,
                                const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_set_def_cli(struct lapis_acl_policy *p, char *args,
                               const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_set_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_aux_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_fqdn_hostname_valid(const char *host);
int acl_validate_fqdn_alias(const char *host, int allow_private,
                            const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_fqdn_cli(struct lapis_acl_policy *p, char *args,
                        const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_schedule_cli(struct lapis_acl_policy *p, char *args,
                            const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_attach_cli(struct lapis_acl_policy *p, char *args,
                          const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_frag_miss_cli(struct lapis_acl_policy *p, char *args,
                             const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_parse_err_cli(struct lapis_acl_policy *p, char *args,
                             const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_ep4_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz);
int acl_policy_ep6_cli(struct lapis_acl_policy *p, char *args,
                       const struct lapis_cfg *cfg, char *err, size_t err_sz);

#endif /* LAPIS_USER_ACL_COMPILER_H */

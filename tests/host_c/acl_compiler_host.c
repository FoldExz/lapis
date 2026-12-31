/* Host C unit tests for Sub-Gate 1A IPv4 ACL Policy Compiler.
 * Covers:
 *  - RFC 8519 ordered-by user (min seq) & multi-ACL list acl-set flattening
 *  - RFC 9899 App. A.3 device-global (interface-first vs global-first)
 *  - LPM prefix-inclusion bitmap propagation (/8 -> /16 -> /24 -> /32)
 *  - Port-sets & protocol-sets into split-slot bmp_bank
 *  - TSS tuple placement (<= 16/ACL) & deterministic collision spill to acl_complex_rules (<= 32/ACL)
 *  - Legacy cfg->acl[32] adapter (BLOCK_TCP_UDP + multi-range ports)
 *  - Mandatory anti-lockout (mgmt, gateway_ip, protected_ip, default-action DROP guard)
 */
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "acl_compiler.h"
#include "acl_policy_json.h"

static __u32 ip4(const char *s)
{
	struct in_addr a;
	assert(inet_pton(AF_INET, s, &a) == 1);
	return a.s_addr;
}

static __u64 lookup_lpm(const struct lapis_acl_compiled *c, __u32 ip_be)
{
	__u64 best_mask = 0;
	int best_plen = -1;
	for (__u32 i = 0; i < c->lpm_v4_count; i++) {
		__u32 plen = c->lpm_v4[i].key.prefixlen;
		__u32 m = plen == 0 ? 0U : (plen >= 32 ? ~0U : htonl(~0U << (32U - plen)));
		if ((ip_be & m) == (c->lpm_v4[i].key.ip4 & m) && (int)plen > best_plen) {
			best_plen = (int)plen;
			best_mask = c->lpm_v4[i].mask;
		}
	}
	return best_mask;
}

static void test_lpm_prefix_inheritance(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol;
	acl_policy_init(&pol);

	/* Set 0: 10.0.0.0/8, Set 1: 10.20.0.0/16, Set 2: 10.20.30.0/24, Set 3: 10.20.30.40/32 */
	pol.pfx_sets[0] = (struct lapis_acl_pfx_set_def){ .used = 1, .count = 1, .cidrs = {{ ip4("10.0.0.0"), 8 }} };
	pol.pfx_sets[1] = (struct lapis_acl_pfx_set_def){ .used = 1, .count = 1, .cidrs = {{ ip4("10.20.0.0"), 16 }} };
	pol.pfx_sets[2] = (struct lapis_acl_pfx_set_def){ .used = 1, .count = 1, .cidrs = {{ ip4("10.20.30.0"), 24 }} };
	pol.pfx_sets[3] = (struct lapis_acl_pfx_set_def){ .used = 1, .count = 1, .cidrs = {{ ip4("10.20.30.40"), 32 }} };

	struct lapis_acl_compiled comp;
	char err[128] = "";
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.lpm_v4_count == 4);

	/* Most-specific /32 MUST inherit bits 0|1|2|3; /24 MUST inherit 0|1|2; /16 MUST inherit 0|1. */
	assert(lookup_lpm(&comp, ip4("10.20.30.40")) == 0x0FULL);
	assert(lookup_lpm(&comp, ip4("10.20.30.99")) == 0x07ULL);
	assert(lookup_lpm(&comp, ip4("10.20.99.1"))  == 0x03ULL);
	assert(lookup_lpm(&comp, ip4("10.99.1.1"))   == 0x01ULL);
	assert(lookup_lpm(&comp, ip4("192.0.2.1"))   == 0x00ULL);
	acl_compiled_free(&comp);
}

static void test_multi_acl_flattening_and_global_order(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol;
	acl_policy_init(&pol);

	/* ACL 10 (interface): seq 10 PERMIT_BYPASS tcp, seq 20 DROP udp */
	pol.acls[0].used = 1; pol.acls[0].acl_id = 10; pol.acls[0].rule_count = 2;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_PERMIT_BYPASS,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6,
	};
	pol.acls[0].rules[1] = (struct lapis_acl_rule_spec){
		.seq = 20, .action = LAPIS_ACL_ACT_DROP,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
	};
	/* ACL 20 (device-global): seq 5 DROP tcp */
	pol.acls[1].used = 1; pol.acls[1].acl_id = 20; pol.acls[1].rule_count = 1;
	pol.acls[1].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 5, .action = LAPIS_ACL_ACT_DROP,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6,
	};

	/* Interface-first (default): ifindex=5 chain gets ACL 10 BEFORE global ACL 20. */
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 5, .global_first = 0,
		.acl_count = 1, .acl_ids = { 10 },
	};
	pol.attaches[1] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0,
		.acl_count = 1, .acl_ids = { 20 },
	};

	struct lapis_acl_compiled comp;
	char err[128] = "";
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.bind_count == 2);
	/* First rule in flattened ifindex=5 chain comes from ACL 10 (PERMIT_BYPASS),
	 * and colliding TCP rule from ACL 20 spills deterministically to complex_rules with higher seq. */
	assert(comp.origins[0].orig_acl_id == 10 && comp.origins[0].action == LAPIS_ACL_ACT_PERMIT_BYPASS);
	assert(comp.origins[1].orig_acl_id == 10 && comp.origins[1].action == LAPIS_ACL_ACT_DROP);
	assert(comp.origins[2].orig_acl_id == 20 && comp.origins[2].action == LAPIS_ACL_ACT_DROP);
	assert(comp.complex_count == 1); /* colliding TCP tuple spilled cleanly instead of overwriting TSS */
	assert(comp.complex_rules[0].seq == 3);
	acl_compiled_free(&comp);

	/* Global-first flips precedence: ACL 20 becomes seq 1 on ifindex=5. */
	pol.attaches[0].global_first = 1;
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.origins[0].orig_acl_id == 20 && comp.origins[0].action == LAPIS_ACL_ACT_DROP);
	assert(comp.origins[1].orig_acl_id == 10 && comp.origins[1].action == LAPIS_ACL_ACT_PERMIT_BYPASS);
	acl_compiled_free(&comp);
}

static void test_port_proto_sets_and_legacy_adapter(void)
{
	struct lapis_cfg cfg = {};
	cfg.outside_if = 3;
	cfg.acl_count = 1;
	cfg.acl[0] = (struct acl_rule){
		.dst = ip4("192.168.30.9"), .dst_mask = ~0U,
		.proto = BLOCK_TCP_UDP,
		.nports = 2, .ports = {{443, 443}, {8000, 8100}},
	};

	struct lapis_acl_policy pol;
	acl_policy_init(&pol);
	pol.port_sets[1] = (struct lapis_acl_port_set_def){
		.used = 1, .count = 2, .ranges = {{80, 80}, {443, 443}},
	};
	pol.proto_sets[2] = (struct lapis_acl_proto_set_def){
		.used = 1, .count = 2, .protos = {6, 17},
	};

	struct lapis_acl_compiled comp;
	char err[128] = "";
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.bind_count == 1);
	assert(comp.binds[0].key.ifindex == 3);
	assert(comp.binds[0].key.stage == LAPIS_ACL_STAGE_PRE_DDOS);
	/* Explicit port_set 1 & proto_set 2 populated */
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PORT_OFF + 80] & (1ULL << 1)) != 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PORT_OFF + 443] & (1ULL << 1)) != 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 6] & (1ULL << 2)) != 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 17] & (1ULL << 2)) != 0);
	/* Legacy adapter allocated dynamic high port bit 63 for {443, 8000..8100} and proto bit 63 for TCP+UDP */
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PORT_OFF + 8050] & (1ULL << 63)) != 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PORT_OFF + 8101] & (1ULL << 63)) == 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 6] & (1ULL << 63)) != 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 17] & (1ULL << 63)) != 0);
	acl_compiled_free(&comp);
}

static void test_antilockout_guards(void)
{
	struct lapis_cfg cfg = {};
	cfg.gateway_ip = ip4("192.168.10.1");
	cfg.protected_ip = ip4("192.168.20.3");
	cfg.mgmt.src = ip4("10.0.0.5");
	cfg.mgmt.dst = ip4("192.168.20.3");
	cfg.mgmt.port = 22;
	cfg.mgmt.limit.T_ns = 1000000ULL;

	struct lapis_acl_policy pol;
	char err[128] = "";

	/* 1. DROP targeting gateway MUST be rejected. */
	acl_policy_init(&pol);
	char cmd1[] = "seq=10 dir=ingress stage=pre if=global act=drop src=192.168.10.1/32";
	assert(acl_policy_add_rule_cli(&pol, cmd1, &cfg, err, sizeof(err)) == -EACCES);

	/* 2. DROP targeting protected_ip as ingress src MUST be rejected. */
	acl_policy_init(&pol);
	char cmd2[] = "seq=10 dir=ingress stage=pre if=global act=drop src=192.168.20.3/32";
	assert(acl_policy_add_rule_cli(&pol, cmd2, &cfg, err, sizeof(err)) == -EACCES);

	/* 3. DROP shadowing mgmt TCP/22 without earlier PERMIT MUST be rejected. */
	acl_policy_init(&pol);
	char cmd3[] = "seq=10 dir=ingress stage=pre if=global act=drop proto=tcp dport=22";
	assert(acl_policy_add_rule_cli(&pol, cmd3, &cfg, err, sizeof(err)) == -EACCES);

	/* 4. Explicit PERMIT mgmt at seq=5 allows DROP tcp/22 at seq=10 and def-action DROP at stage=post. */
	acl_policy_init(&pol);
	char cmd4a[] = "seq=5 dir=ingress stage=post if=global act=permit-bypass src=10.0.0.5/32 dst=192.168.20.3/32 proto=tcp dport=22";
	char cmd4b[] = "seq=10 dir=ingress stage=post if=global act=drop proto=tcp dport=22";
	char cmd4c[] = "ingress post global drop";
	assert(acl_policy_add_rule_cli(&pol, cmd4a, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, cmd4b, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_set_def_cli(&pol, cmd4c, &cfg, err, sizeof(err)) == 0);

	/* 5. def-action DROP without mgmt PERMIT MUST be rejected. */
	acl_policy_init(&pol);
	char cmd5[] = "ingress post global drop";
	assert(acl_policy_set_def_cli(&pol, cmd5, &cfg, err, sizeof(err)) == -EACCES);
}

static void ip6(const char *s, __u8 out[16])
{
	assert(inet_pton(AF_INET6, s, out) == 1);
}

static __u64 lookup_lpm6(const struct lapis_acl_compiled *c, const __u8 addr[16])
{
	__u64 best_mask = 0;
	int best_plen = -1;
	for (__u32 i = 0; i < c->lpm_v6_count; i++) {
		__u32 plen = c->lpm_v6[i].key.prefixlen;
		int match = 1;
		for (__u32 b = 0; b < 16; b++) {
			__u8 mask = 0;
			if (plen >= (b + 1U) * 8U) mask = 0xFFU;
			else if (plen > b * 8U) mask = (__u8)(0xFFU << (8U - (plen - b * 8U)));
			if ((addr[b] & mask) != (c->lpm_v6[i].key.ip6[b] & mask)) {
				match = 0;
				break;
			}
		}
		if (match && (int)plen > best_plen) {
			best_plen = (int)plen;
			best_mask = c->lpm_v6[i].mask;
		}
	}
	return best_mask;
}

static void test_ipv6_lpm_inheritance_and_mixed_acl(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol;
	acl_policy_init(&pol);

	/* Nested IPv6 prefixes: /32 -> /48 -> /64 -> /128 */
	pol.pfx6_sets[0].used = 1; pol.pfx6_sets[0].count = 1;
	ip6("2001:db8::", pol.pfx6_sets[0].cidrs[0].ip); pol.pfx6_sets[0].cidrs[0].prefixlen = 32;
	pol.pfx6_sets[1].used = 1; pol.pfx6_sets[1].count = 1;
	ip6("2001:db8:1::", pol.pfx6_sets[1].cidrs[0].ip); pol.pfx6_sets[1].cidrs[0].prefixlen = 48;
	pol.pfx6_sets[2].used = 1; pol.pfx6_sets[2].count = 1;
	ip6("2001:db8:1:2::", pol.pfx6_sets[2].cidrs[0].ip); pol.pfx6_sets[2].cidrs[0].prefixlen = 64;
	pol.pfx6_sets[3].used = 1; pol.pfx6_sets[3].count = 1;
	ip6("2001:db8:1:2::9", pol.pfx6_sets[3].cidrs[0].ip); pol.pfx6_sets[3].cidrs[0].prefixlen = 128;

	struct lapis_acl_compiled comp;
	char err[128] = "";
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.lpm_v6_count == 4);

	__u8 a[16];
	ip6("2001:db8:1:2::9", a);  assert(lookup_lpm6(&comp, a) == 0x0FULL);
	ip6("2001:db8:1:2::55", a); assert(lookup_lpm6(&comp, a) == 0x07ULL);
	ip6("2001:db8:1:9::1", a);  assert(lookup_lpm6(&comp, a) == 0x03ULL);
	ip6("2001:db8:9::1", a);    assert(lookup_lpm6(&comp, a) == 0x01ULL);
	ip6("2001:db9::1", a);      assert(lookup_lpm6(&comp, a) == 0x00ULL);
	acl_compiled_free(&comp);

	/* mixed-eth-ipv4-ipv6 via CLI parser + v6ext bitmask + token-order independence + reject mixed v4/v6 */
	acl_policy_init(&pol);
	char r1[] = "seq=10 dir=ingress stage=pre if=global act=drop src=2001:db8::/32 dst=2001:db8:1::1/128 proto=icmpv6";
	char r2[] = "seq=20 dir=ingress stage=pre if=global act=permit-bypass src=192.0.2.0/24 proto=tcp dport=443";
	char r3[] = "seq=30 dir=ingress stage=pre if=global act=drop proto=tcp l3=ipv6 v6ext=0x21";
	char r4[] = "seq=35 dir=ingress stage=pre if=global act=drop proto=udp src=2001:db8:2::/48";
	char rbad1[] = "seq=40 dir=ingress stage=pre if=global act=drop src=10.0.0.1/32 dst=2001:db8::1/128";
	char rbad2[] = "seq=41 dir=ingress stage=pre if=global act=drop src=2001:db8::/32 proto=icmp";
	assert(acl_policy_add_rule_cli(&pol, r1, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, r2, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, r3, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, r4, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, rbad1, &cfg, err, sizeof(err)) == -EINVAL);
	assert(acl_policy_add_rule_cli(&pol, rbad2, &cfg, err, sizeof(err)) == -EINVAL);

	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.bind_count == 1);
	assert(comp.lpm_v4_count == 1);
	assert(comp.lpm_v6_count == 3);
	assert(comp.rule_count == 4);
	/* Verify ipv6_ext_req=0x21 was preserved in compiled ACE (complex_rules due to ipv6_ext_req) */
	int found_ext = 0;
	for (__u32 i = 0; i < comp.complex_count; i++) {
		if (comp.complex_rules[i].ipv6_ext_req == 0x21 && comp.complex_rules[i].l3_proto == LAPIS_L3_IPV6)
			found_ext = 1;
	}
	assert(found_ext == 1);
	acl_compiled_free(&comp);
}

static void test_subgate_2_1_compiler_and_cli(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol;
	struct lapis_acl_compiled comp;
	char err[160] = "";

	acl_policy_init(&pol);
	/* RFC 9899: rate-limit MUST be rejected on DROP rules! */
	char bad_rl[] = "seq=10 dir=ingress stage=pre if=global act=drop proto=tcp rate-bps=100000";
	assert(acl_policy_add_rule_cli(&pol, bad_rl, &cfg, err, sizeof(err)) == -EINVAL);

	/* Valid Sub-Gate 2.1 rules: rate-bps, rate-pps, payload (match/not/any), ext fields, log */
	char r1[] = "seq=10 dir=ingress stage=pre if=global act=permit-bypass proto=udp dport=5353 rate-bps=1000000,50000 log-id=0x1122";
	char r2[] = "seq=20 dir=ingress stage=pre if=global act=drop proto=tcp payload=l4:8:deadbeef:ffff00ff:not pkt-len=64-1500 tcp-win=1024-65535 tcp-doff=5-15";
	char r3[] = "seq=30 dir=ingress stage=pre if=global act=drop mpls=100-200 isid=10-20 vlan-pcp=5 vlan-ftype=qinq inner-vlan=100-200 ecn=3";
	char r4[] = "seq=40 dir=ingress stage=pre if=global act=permit-inspect proto=icmp icmp-type=3 icmp-code=4 rate-pps=500,50 frag=ff frag-op=any log=ringbuf";
	assert(acl_policy_add_rule_cli(&pol, r1, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, r2, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, r3, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, r4, &cfg, err, sizeof(err)) == 0);

	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.rule_count == 4);
	assert(comp.ext_count == 3);
	/* Verify Q12 bps meter_init on rule 0 */
	assert(comp.meter_init[0].rl_T_ns == (((__u64)L_NS << LAPIS_ACL_RL_BPS_SHIFT) / 1000000ULL));
	assert(comp.meter_init[0].rl_tau_ns == (50000ULL * L_NS) / 1000000ULL);
	/* Verify pps meter_init on rule 3 (ITU-T I.371: burst=50 => tau=(50-1)*T) */
	assert(comp.meter_init[3].rl_T_ns == L_NS / 500ULL);
	assert(comp.meter_init[3].rl_tau_ns == 49ULL * (L_NS / 500ULL));
	/* Verify ext_rules content */
	assert((comp.ext_rules[0].flags & (LAPIS_EXT_F_PKT_LEN | LAPIS_EXT_F_TCP_WIN | LAPIS_EXT_F_TCP_DOFF)) ==
	       (LAPIS_EXT_F_PKT_LEN | LAPIS_EXT_F_TCP_WIN | LAPIS_EXT_F_TCP_DOFF));
	assert((comp.ext_rules[1].flags & (LAPIS_EXT_F_MPLS_LABEL | LAPIS_EXT_F_ISID | LAPIS_EXT_F_VLAN_PCP |
	       LAPIS_EXT_F_VLAN_FTYPE | LAPIS_EXT_F_INNER_VLAN | LAPIS_EXT_F_ECN)) != 0);
	assert(comp.ext_rules[1].mpls_label_min == 100 && comp.ext_rules[1].mpls_label_max == 200);
	assert(comp.ext_rules[2].flags == LAPIS_EXT_F_ICMP_CODE && comp.ext_rules[2].icmp_code == 4);
	acl_compiled_free(&comp);
}

static void test_subgate_2_2_ucl_tss_and_ep_inheritance(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol;
	struct lapis_acl_compiled comp;
	char err[160] = "";

	/* Verify >32 (40) RFC 10065 UCL rules stay in O(1) 72B TSS without spilling to acl_complex_rules! */
	acl_policy_init(&pol);
	pol.ep_v4[0] = (struct lapis_acl_ep4_def){
		.used = 1, .cidr = { ip4("10.0.0.0"), 8 },
		.val = { .user_grp_mask = 1ULL << 0, .dev_grp_mask = 1ULL << 1, .exp_ns = 0 },
	};
	pol.ep_v4[1] = (struct lapis_acl_ep4_def){
		.used = 1, .cidr = { ip4("10.1.2.3"), 32 },
		.val = { .user_grp_mask = 1ULL << 2, .dev_grp_mask = 0, .exp_ns = 0 },
	};
	pol.aux[0] = (struct lapis_acl_aux_def){
		.used = 1,
		.key = { .kind = LAPIS_AUX_EP_APP, .l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .port = 443 },
		.val = { .mask0 = 1ULL << 5, .exp_ns = 0 },
	};

	/* 8 src-ugrp x 2 app-grp = 16 tuples x 3 VLANs = 48 UCL rules -> ALL 48 stay in O(1) 72B TSS! */
	for (unsigned i = 0; i < 48; i++) {
		char cmd[192];
		snprintf(cmd, sizeof(cmd),
		         "seq=%u dir=ingress stage=pre if=global act=drop proto=tcp vlan=%u src-ugrp=%u app-grp=%u ct=new,established sched=0x%x",
		         10U + i, 100U + (i / 16U) * 100U, i % 8U, (i / 8U) % 2U, 1U << (i % 16U));
		assert(acl_policy_add_rule_cli(&pol, cmd, &cfg, err, sizeof(err)) == 0);
	}
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.rule_count == 48);
	assert(comp.tuple_count == 16);
	assert(comp.tss_count == 48);
	assert(comp.complex_count == 0); /* ALL 48 UCL rules placed in O(1) TSS! */
	assert(comp.ep_v4_count == 2);
	/* Verify /32 child inherited parent /8 user_grp_mask (bit 0) and dev_grp_mask (bit 1)! */
	assert(comp.ep_v4[1].val.user_grp_mask == ((1ULL << 0) | (1ULL << 2)));
	assert(comp.ep_v4[1].val.dev_grp_mask == (1ULL << 1));
	assert(comp.aux_count == 1);
	acl_compiled_free(&comp);
}

static void test_subgate_2_3_actions_and_redirect_loop(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol;
	struct lapis_acl_compiled comp;
	char err[160] = "";

	acl_policy_init(&pol);
	/* TC egress self-redirect without ingress flag MUST be rejected with E_ACL_REDIRECT_LOOP! */
	char bad_loop[] = "seq=10 dir=egress if=5 act=redirect redirect-if=5";
	assert(acl_policy_add_rule_cli(&pol, bad_loop, &cfg, err, sizeof(err)) == -EINVAL);
	assert(strstr(err, "E_ACL_REDIRECT_LOOP") != NULL);

	/* TC egress redirect to same ifindex WITH ,ingress flag is allowed */
	char ok_hairpin[] = "seq=10 dir=egress if=5 act=redirect redirect-if=5,ingress remark-dscp=46";
	assert(acl_policy_add_rule_cli(&pol, ok_hairpin, &cfg, err, sizeof(err)) == 0);

	/* XDP ingress REJECT + REDIRECT */
	char ok_rej[] = "seq=20 dir=ingress stage=pre if=global act=reject proto=tcp dport=23";
	char ok_red[] = "seq=30 dir=ingress stage=pre if=global act=redirect redirect-if=7 remark-dscp=34";
	assert(acl_policy_add_rule_cli(&pol, ok_rej, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, ok_red, &cfg, err, sizeof(err)) == 0);

	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.redirect_count == 1 && comp.redirect_targets[0] == 7);
	acl_compiled_free(&comp);
}

static void test_subgate_2_4_adr01_and_json_roundtrip(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol, parsed;
	struct lapis_acl_compiled comp;
	char err[192] = "";

	/* 1. 64-bit sort key (seq > 99999) + last-ACL def_act inheritance + dynamic proto_tcp_udp_bit */
	acl_policy_init(&pol);
	pol.proto_sets[63] = (struct lapis_acl_proto_set_def){ .used = 1, .count = 1, .protos = { 47 } };
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 250000U, .action = LAPIS_ACL_ACT_PERMIT_BYPASS,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO, .l3_proto = LAPIS_L3_IPV4, .l4_proto = 6,
	};
	pol.acls[1].used = 1; pol.acls[1].acl_id = 2; pol.acls[1].def_act = LAPIS_ACL_ACT_DROP;
	pol.acls[1].rule_count = 1;
	pol.acls[1].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 5U, .action = LAPIS_ACL_ACT_DROP,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO, .l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = 5, .acl_count = 2, .acl_ids = { 1, 2 },
	};
	cfg.outside_if = 5;
	cfg.acl_count = 1;
	cfg.acl[0] = (struct acl_rule){ .dst = ip4("192.0.2.1"), .dst_mask = ~0U, .proto = BLOCK_TCP_UDP };
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	/* ACL 1 (seq=250000) MUST still sort BEFORE ACL 2 (seq=5) thanks to 64-bit sort key! */
	assert(comp.origins[0].orig_acl_id == 1 && comp.origins[0].orig_seq == 250000U);
	assert(comp.origins[1].orig_acl_id == 2 && comp.origins[1].orig_seq == 5U);
	/* Last ACL in chain (ACL 2) def_act=DROP MUST be inherited! */
	assert(comp.binds[0].val.def_act == LAPIS_ACL_ACT_DROP);
	/* Dynamic proto_tcp_udp_bit MUST have allocated bit 62 (not collided with user bit 63)! */
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 47] & (1ULL << 63)) != 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 6] & (1ULL << 63)) == 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 6] & (1ULL << 62)) != 0);
	assert((comp.bmp_bank[LAPIS_ACL_BMP_PROTO_OFF + 17] & (1ULL << 62)) != 0);
	acl_compiled_free(&comp);

	/* 2. Flattened if_att + gl_att anti-lockout: global PERMIT at seq=5 rescues if_att DROP at seq=10 ONLY when global_first=1 */
	struct lapis_cfg mcfg = {};
	mcfg.mgmt.src = ip4("10.0.0.5"); mcfg.mgmt.dst = ip4("192.168.20.3");
	mcfg.mgmt.port = 22; mcfg.mgmt.limit.T_ns = 1000000ULL;
	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .dport_min = 22, .dport_max = 22,
	};
	pol.acls[1].used = 1; pol.acls[1].acl_id = 2; pol.acls[1].rule_count = 1;
	pol.acls[1].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 5, .action = LAPIS_ACL_ACT_PERMIT_BYPASS,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .dport_min = 22, .dport_max = 22,
		.has_src_cidr = 1, .src_cidr = { ip4("10.0.0.5"), 32 },
		.has_dst_cidr = 1, .dst_cidr = { ip4("192.168.20.3"), 32 },
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 5, .global_first = 0,
		.acl_count = 1, .acl_ids = { 1 },
	};
	pol.attaches[1] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0,
		.acl_count = 1, .acl_ids = { 2 },
	};
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == -EACCES);
	pol.attaches[0].global_first = 1; /* Global PERMIT now precedes if_att DROP */
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == 0);

	/* A20: confirm_probe guards must cover configured and ephemeral listener ports. */
	struct lapis_cfg probe_cfg = {};
	struct lapis_acl_confirm_guard probe_guard = {
		.enabled = 1, .has_allowlist = 1, .port = 9876,
		.dst_ip = ip4("192.0.2.10"), .allow_count = 1,
		.allow_net = { ip4("198.51.100.0") }, .allow_mask = { ip4("255.255.255.0") },
	};
	acl_set_confirm_probe_guard(&probe_guard);
	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1;
	pol.acls[0].def_act = LAPIS_ACL_ACT_DROP; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_PERMIT_INSPECT,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .dport_min = 9876, .dport_max = 9876,
		.has_src_cidr = 1, .src_cidr = { ip4("198.51.100.0"), 24 },
		.has_dst_cidr = 1, .dst_cidr = { ip4("192.0.2.10"), 32 },
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_validate_antilockout(&probe_cfg, &pol, err, sizeof(err)) == 0);
	probe_guard.port = 0;
	acl_set_confirm_probe_guard(&probe_guard);
	assert(acl_validate_antilockout(&probe_cfg, &pol, err, sizeof(err)) == -EACCES);
	pol.acls[0].rules[0].match_flags &= (unsigned char)~LAPIS_ACE_F_DPORT_RNG;
	pol.acls[0].rules[0].dport_min = 0;
	pol.acls[0].rules[0].dport_max = 0;
	assert(acl_validate_antilockout(&probe_cfg, &pol, err, sizeof(err)) == 0);
	acl_set_confirm_probe_guard(NULL);

	/* 3. Strict RFC 9899 ISID (>65535 rejected by default), E_ACL_UNSUPPORTED_TCP_BIT, vlan-neq expansion */
	acl_policy_init(&pol);
	char bad_isid[] = "seq=10 dir=ingress stage=pre if=global act=drop isid=70000";
	assert(acl_policy_add_rule_cli(&pol, bad_isid, NULL, err, sizeof(err)) == -EINVAL);
	assert(strstr(err, "E_ACL_ISID_RANGE") != NULL);
	pol.non_strict_rfc9899_isid = 1;
	char ok_isid24[] = "seq=10 dir=ingress stage=pre if=global act=drop isid=70000";
	assert(acl_policy_add_rule_cli(&pol, ok_isid24, NULL, err, sizeof(err)) == 0);

	char bad_tcp[] = "seq=11 dir=ingress stage=pre if=global act=drop proto=tcp tcp-flags=0x100";
	assert(acl_policy_add_rule_cli(&pol, bad_tcp, NULL, err, sizeof(err)) == -EINVAL);
	assert(strstr(err, "E_ACL_UNSUPPORTED_TCP_BIT") != NULL);

	char vneq[] = "seq=200000 dir=ingress stage=pre if=global act=drop vlan-neq=100";
	assert(acl_policy_add_rule_cli(&pol, vneq, NULL, err, sizeof(err)) == 0);
	assert(acl_compile(NULL, &pol, &comp, err, sizeof(err)) == 0);
	/* 1 ISID rule + 2 expanded vlan-neq rules ([0..99] and [101..4095]) = 3 compiled rules! */
	assert(comp.rule_count == 3);
	acl_compiled_free(&comp);

	/* 4. JSON serializer/parser round-trip & path security guards */
	pol.schedules[3] = (struct lapis_acl_sched_def){
		.used = 1, .days_mask = 0x3E, .start_hour = 9, .start_min = 0, .end_hour = 17, .end_min = 30, .name = "workhours"
	};
	char jbuf[16384];
	int jlen = acl_policy_to_json(&pol, jbuf, sizeof(jbuf));
	assert(jlen > 0);
	assert(acl_policy_from_json(jbuf, (size_t)jlen, &parsed, err, sizeof(err)) == 0);
	assert(parsed.non_strict_rfc9899_isid == 1);
	assert(parsed.acls[0].used && parsed.acls[0].rule_count == 2);
	assert(parsed.schedules[3].used && !strcmp(parsed.schedules[3].name, "workhours"));
	/* Path security: reject /tmp, .. traversal, and non-.json suffix */
	assert(acl_policy_validate_ctl_path("/tmp/evil.json", 0, err, sizeof(err)) == -EACCES);
	assert(acl_policy_validate_ctl_path("/run/lapis/../etc/passwd", 0, err, sizeof(err)) == -EACCES);
	assert(acl_policy_validate_ctl_path("/var/lib/lapis/config.conf", 0, err, sizeof(err)) == -EACCES);
	assert(acl_policy_validate_ctl_path("/run/lapis/acl_dump.json", 0, err, sizeof(err)) == 0);

	/* Audit R1-E: full JSON round-trip of defined-sets, ep_v4/v6, aux, and extended match fields */
	acl_policy_init(&pol);
	pol.pfx_sets[2].used = 1; pol.pfx_sets[2].count = 1;
	pol.pfx_sets[2].cidrs[0] = (struct lapis_acl_cidr4){ ip4("10.10.0.0"), 16, {0} };
	pol.pfx6_sets[3].used = 1; pol.pfx6_sets[3].count = 1;
	assert(inet_pton(AF_INET6, "2001:db8::", pol.pfx6_sets[3].cidrs[0].ip) == 1);
	pol.pfx6_sets[3].cidrs[0].prefixlen = 32;
	pol.port_sets[4].used = 1; pol.port_sets[4].count = 1;
	pol.port_sets[4].ranges[0] = (struct lapis_acl_port_range){ 8000, 8080 };
	pol.proto_sets[5].used = 1; pol.proto_sets[5].count = 2;
	pol.proto_sets[5].protos[0] = 6; pol.proto_sets[5].protos[1] = 17;
	pol.ep_v4[0].used = 1;
	pol.ep_v4[0].cidr = (struct lapis_acl_cidr4){ ip4("192.0.2.0"), 24, {0} };
	pol.ep_v4[0].val = (struct lapis_acl_ep_val){ .user_grp_mask = 0x5, .dev_grp_mask = 0x9, .exp_ns = 0 };
	pol.aux[0].used = 1;
	pol.aux[0].key.kind = LAPIS_AUX_MAC_SET;
	pol.aux[0].key.data[0] = 0x02; pol.aux[0].key.data[5] = 0xAA;
	pol.aux[0].val.mask0 = 0x3;
	pol.acls[0].used = 1; pol.acls[0].acl_id = 9; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP, .has_ext = 1,
		.ext = {
			.flags = LAPIS_EXT_F_SMAC | LAPIS_EXT_F_MPLS_TC | LAPIS_EXT_F_V6_FLOW,
			.mpls_tc = 5, .ipv6_flow_val = 0x12345, .ipv6_flow_mask = 0xFFFFF,
			.smac = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 },
			.smac_mask = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF },
		},
	};
	jlen = acl_policy_to_json(&pol, jbuf, sizeof(jbuf));
	assert(jlen > 0);
	assert(acl_policy_from_json(jbuf, (size_t)jlen, &parsed, err, sizeof(err)) == 0);
	assert(parsed.pfx_sets[2].used && parsed.pfx_sets[2].count == 1 && parsed.pfx_sets[2].cidrs[0].prefixlen == 16);
	assert(parsed.pfx6_sets[3].used && parsed.pfx6_sets[3].count == 1 && parsed.pfx6_sets[3].cidrs[0].prefixlen == 32);
	assert(parsed.port_sets[4].used && parsed.port_sets[4].ranges[0].first == 8000 && parsed.port_sets[4].ranges[0].last == 8080);
	assert(parsed.proto_sets[5].used && parsed.proto_sets[5].count == 2 && parsed.proto_sets[5].protos[1] == 17);
	assert(parsed.ep_v4[0].used && parsed.ep_v4[0].val.user_grp_mask == 0x5 && parsed.ep_v4[0].val.dev_grp_mask == 0x9);
	assert(parsed.aux[0].used && parsed.aux[0].key.kind == LAPIS_AUX_MAC_SET && parsed.aux[0].key.data[5] == 0xAA);
	assert(parsed.acls[0].rules[0].has_ext && parsed.acls[0].rules[0].ext.mpls_tc == 5 &&
	       parsed.acls[0].rules[0].ext.ipv6_flow_val == 0x12345 && parsed.acls[0].rules[0].ext.smac[5] == 0x55);

	/* Audit R1-L: vacuous vlan-neq (0..4095) must be rejected */
	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP, .match_flags = LAPIS_ACE_F_VLAN,
		.vlan_min = 0, .vlan_max = 4095, .vlan_neq = 1,
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_compile(NULL, &pol, &comp, err, sizeof(err)) == -EINVAL);
}

static void test_audit_r2_compiler_and_json(void)
{
	struct lapis_acl_policy pol, parsed;
	struct lapis_acl_compiled comp;
	struct lapis_cfg mcfg;
	char err[256] = "";
	memset(&mcfg, 0, sizeof(mcfg));
	mcfg.outside_if = 5;
	mcfg.inside_if = 6;
	mcfg.mgmt.src = ip4("10.99.0.10");
	mcfg.mgmt.dst = ip4("192.0.2.1");
	mcfg.mgmt.port = 22;
	mcfg.mgmt.limit.T_ns = 1;
	mcfg.gateway_ip = ip4("10.99.0.1");

	/* CP-P0-5: Anti-lockout bypasses MUST all be rejected! */
	/* (a) Disabled permit rule before drop-all */
	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].def_act = LAPIS_ACL_ACT_DROP; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_PERMIT_BYPASS, .match_flags = LAPIS_ACE_F_DISABLED,
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 5, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == -EACCES);

	/* (b) Permit rule restricted to IPv6 / VLAN / rate-limit does NOT save IPv4 mgmt! */
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ethertype = 0x86DD, .match_flags = LAPIS_ACE_F_ETHERTYPE,
	};
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == -EACCES);
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_PERMIT_BYPASS, .rl_mode = 2 /* pps */, .rl_rate = 10, .rl_burst = 10,
	};
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == -EACCES);

	/* (c) Duplicate seq tie: DROP at seq=10 + PERMIT at seq=10 must fail anti-lockout */
	pol.acls[0].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	pol.acls[0].rule_count = 2;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){ .seq = 10, .action = LAPIS_ACL_ACT_DROP };
	pol.acls[0].rules[1] = (struct lapis_acl_rule_spec){ .seq = 10, .action = LAPIS_ACL_ACT_PERMIT_BYPASS };
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == -EACCES);

	/* (d) Extended non-contiguous IPv4 mask blocking gateway_ip must fail anti-lockout */
	pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP, .has_ext = 1,
		.ext = { .flags = LAPIS_EXT_F_SRC4_MASK, .src4_val = ip4("10.99.0.1"), .src4_mask = ip4("255.255.255.255") },
	};
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == -EACCES);

	/* CP-P1-6: Global TC egress REDIRECT to outside_if/inside_if must fail loop check; combined vlan_neq+isid_neq -> 4 rules */
	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_REDIRECT, .redirect_id = 5,
		.l4_proto = 17, .dport_min = 9999, .dport_max = 9999,
		.match_flags = LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_EGRESS, .hook = LAPIS_ACL_HOOK_TC,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_compile(&mcfg, &pol, &comp, err, sizeof(err)) == -EINVAL);

	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP,
		.vlan_min = 100, .vlan_max = 100, .vlan_neq = 1,
		.match_flags = LAPIS_ACE_F_VLAN,
		.has_ext = 1, .isid_neq = 1,
		.ext = { .flags = LAPIS_EXT_F_ISID, .isid_min = 500, .isid_max = 500 },
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_compile(NULL, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.rule_count == 4); /* 2 VLAN intervals x 2 ISID intervals = 4 compiled rules */
	acl_compiled_free(&comp);

	/* Negative numbers in CLI rejected */
	acl_policy_init(&pol);
	char neg_rate[] = "seq=10 dir=ingress stage=pre if=global act=drop rate=-5pps burst=10";
	assert(acl_policy_add_rule_cli(&pol, neg_rate, NULL, err, sizeof(err)) == -EINVAL);
	char neg_seq[] = "acl=1 seq=-10";
	assert(acl_policy_del_rule_cli(&pol, neg_seq, NULL, err, sizeof(err)) == -EINVAL);

	/* CP-P0-6: JSON parser edge cases (alphabetical match_flags, trailing garbage, key-order isid, payload-match) */
	const char *j_alpha = "{\"version\":1,\"acls\":[{\"acl_id\":1,\"rules\":[{\"action\":\"drop\",\"dport_max\":80,\"dport_min\":80,\"match_flags\":0,\"seq\":10}]}]}";
	assert(acl_policy_from_json(j_alpha, strlen(j_alpha), &parsed, err, sizeof(err)) == 0);
	assert(parsed.acls[0].rules[0].match_flags & LAPIS_ACE_F_DPORT_RNG);

	const char *j_trail = "{\"version\":1} trailing_junk";
	assert(acl_policy_from_json(j_trail, strlen(j_trail), &parsed, err, sizeof(err)) == -EINVAL);

	char j_isid_order[256], j_isid_strict[256];
	snprintf(j_isid_order, sizeof(j_isid_order),
	         "{\"version\":1,\"acls\":[{\"acl_id\":1,\"rules\":[{\"seq\":10,\"action\":\"drop\",\"ext\":{\"flags\":%u,\"isid_min\":70000,\"isid_max\":70000}}]}],\"strict_rfc9899_isid\":false}",
	         (unsigned)LAPIS_EXT_F_ISID);
	assert(acl_policy_from_json(j_isid_order, strlen(j_isid_order), &parsed, err, sizeof(err)) == 0);
	assert(parsed.non_strict_rfc9899_isid == 1 && parsed.acls[0].rules[0].ext.isid_max == 70000);

	snprintf(j_isid_strict, sizeof(j_isid_strict),
	         "{\"version\":1,\"acls\":[{\"acl_id\":1,\"rules\":[{\"seq\":10,\"action\":\"drop\",\"ext\":{\"flags\":%u,\"isid_min\":70000,\"isid_max\":70000}}]}]}",
	         (unsigned)LAPIS_EXT_F_ISID);
	assert(acl_policy_from_json(j_isid_strict, strlen(j_isid_strict), &parsed, err, sizeof(err)) == -EINVAL);

	const char *j_payload = "{\"version\":1,\"acls\":[{\"acl_id\":1,\"rules\":[{\"seq\":10,\"action\":\"drop\",\"payload-match\":{\"offset\":\"layer4\",\"length\":4,\"pattern\":\"deadbeef\",\"operator\":\"match\"}}]}]}";
	assert(acl_policy_from_json(j_payload, strlen(j_payload), &parsed, err, sizeof(err)) == 0);
	assert(parsed.acls[0].rules[0].pay_len == 4 && parsed.acls[0].rules[0].pay_pat[0] == 0xde);

	/* Audit R3 regressions: missing action, mismatched pay_mask len, bad ct_req, strict + sign rejection */
	const char *j_no_act = "{\"version\":1,\"acls\":[{\"acl_id\":1,\"rules\":[{\"seq\":10}]}]}";
	assert(acl_policy_from_json(j_no_act, strlen(j_no_act), &parsed, err, sizeof(err)) == -EINVAL);
	const char *j_bad_pmask = "{\"version\":1,\"acls\":[{\"acl_id\":1,\"rules\":[{\"seq\":10,\"action\":\"drop\",\"pay_pat\":\"deadbeef\",\"pay_mask\":\"ff\"}]}]}";
	assert(acl_policy_from_json(j_bad_pmask, strlen(j_bad_pmask), &parsed, err, sizeof(err)) == -EINVAL);
	const char *j_bad_ct = "{\"version\":1,\"acls\":[{\"acl_id\":1,\"rules\":[{\"seq\":10,\"action\":\"drop\",\"ct_req\":255}]}]}";
	assert(acl_policy_from_json(j_bad_ct, strlen(j_bad_ct), &parsed, err, sizeof(err)) == -EINVAL);
	acl_policy_init(&pol);
	char plus_seq[] = "seq=+10 dir=ingress stage=pre if=global act=drop";
	assert(acl_policy_add_rule_cli(&pol, plus_seq, NULL, err, sizeof(err)) == -EINVAL);
	char neg_sport[] = "seq=10 dir=ingress stage=pre if=global act=drop proto=tcp sport=10--20";
	assert(acl_policy_add_rule_cli(&pol, neg_sport, NULL, err, sizeof(err)) == -EINVAL);

	/* Audit R4 regressions: del_rule_cli anti-lockout, strict unsigned CLI/CIDR/def-action/JSON bounds */
	struct lapis_cfg mcfg4;
	memset(&mcfg4, 0, sizeof(mcfg4));
	mcfg4.mgmt.src = inet_addr("10.0.0.10");
	mcfg4.mgmt.dst = inet_addr("10.0.0.1");
	mcfg4.mgmt.port = 22;
	mcfg4.mgmt.limit.T_ns = 1000000ULL;
	acl_policy_init(&pol);
	char mgmt_ok[] = "seq=10 dir=ingress stage=pre if=global act=permit-inspect src=10.0.0.10/32 dst=10.0.0.1/32 proto=tcp dport=22";
	assert(acl_policy_add_rule_cli(&pol, mgmt_ok, &mcfg4, err, sizeof(err)) == 0);
	char def_drop[] = "ingress pre global drop";
	assert(acl_policy_set_def_cli(&pol, def_drop, &mcfg4, err, sizeof(err)) == 0);
	char del_mgmt[] = "seq=10 dir=ingress stage=pre if=global";
	assert(acl_policy_del_rule_cli(&pol, del_mgmt, &mcfg4, err, sizeof(err)) == -EACCES);

	char def_redir[] = "ingress pre global redirect";
	assert(acl_policy_set_def_cli(&pol, def_redir, NULL, err, sizeof(err)) == -EINVAL);
	char plus_dscp[] = "seq=10 dir=ingress stage=pre if=global act=drop dscp=+5";
	assert(acl_policy_add_rule_cli(&pol, plus_dscp, NULL, err, sizeof(err)) == -EINVAL);
	char neg_ugrp[] = "seq=10 dir=ingress stage=pre if=global act=drop src-ugrp=-1";
	assert(acl_policy_add_rule_cli(&pol, neg_ugrp, NULL, err, sizeof(err)) == -EINVAL);
	char plus_cidr[] = "seq=10 dir=ingress stage=pre if=global act=drop src=10.0.0.0/+24";
	assert(acl_policy_add_rule_cli(&pol, plus_cidr, NULL, err, sizeof(err)) == -EINVAL);

	const char *j_bad_id = "{\"version\":1,\"acls\":[{\"acl_id\":4294967296,\"rules\":[{\"seq\":10,\"action\":\"drop\"}]}]}";
	assert(acl_policy_from_json(j_bad_id, strlen(j_bad_id), &parsed, err, sizeof(err)) == -EINVAL);
	const char *j_bad_def_redir = "{\"version\":1,\"acls\":[{\"acl_id\":1,\"def_act\":\"redirect\",\"rules\":[{\"seq\":10,\"action\":\"drop\"}]}]}";
	assert(acl_policy_from_json(j_bad_def_redir, strlen(j_bad_def_redir), &parsed, err, sizeof(err)) == -EINVAL);
	const char *j_bad_cidr = "{\"version\":1,\"pfx_sets\":[{\"idx\":0,\"cidrs\":[\"10.0.0.0/+8\"]}]}";
	assert(acl_policy_from_json(j_bad_cidr, strlen(j_bad_cidr), &parsed, err, sizeof(err)) == -EINVAL);
}

static void test_fase1a_cli_validate_and_analyze(void)
{
	struct lapis_cfg cfg = {};
	cfg.outside_if = 11;
	cfg.inside_if = 12;
	struct lapis_acl_policy pol;
	char err[256] = "";

	/* 1. Cat-2 bugfix: honor def_act on ingress pre (drop honored, permit-bypass rejected on pre). */
	acl_policy_init(&pol);
	char r_pre[] = "seq=10 dir=ingress stage=pre if=global act=drop proto=tcp dport=4444";
	assert(acl_policy_add_rule_cli(&pol, r_pre, &cfg, err, sizeof(err)) == 0);
	assert(pol.acls[0].def_act == LAPIS_ACL_ACT_PERMIT_INSPECT);
	char r_egress[] = "seq=10 dir=egress stage=post if=global act=drop proto=tcp dport=4444";
	assert(acl_policy_add_rule_cli(&pol, r_egress, &cfg, err, sizeof(err)) == 0);
	assert(pol.acls[1].def_act == LAPIS_ACL_ACT_PERMIT_INSPECT);
	char d_pre_drop[] = "ingress pre global drop";
	assert(acl_policy_set_def_cli(&pol, d_pre_drop, &cfg, err, sizeof(err)) == 0);
	char d_pre_bypass[] = "ingress pre global permit-bypass";
	assert(acl_policy_set_def_cli(&pol, d_pre_bypass, &cfg, err, sizeof(err)) == -EINVAL);
	struct lapis_acl_compiled *comp = calloc(1, sizeof(*comp));
	assert(comp != NULL);
	assert(acl_compile(&cfg, &pol, comp, err, sizeof(err)) == 0);
	int found_pre = 0;
	for (__u32 i = 0; i < comp->bind_count; i++) {
		if (comp->binds[i].key.dir == LAPIS_ACL_DIR_INGRESS &&
		    comp->binds[i].key.stage == LAPIS_ACL_STAGE_PRE_DDOS &&
		    comp->binds[i].key.ifindex == 0) {
			assert(comp->binds[i].val.def_act == LAPIS_ACL_ACT_DROP);
			found_pre = 1;
		}
	}
	assert(found_pre);
	acl_compiled_free(comp);

	/* 2. Cat-2 bugfix: proto=tcp|udp without src/dst/l3 applies to v4+v6 (l3_proto==0), and if=outside fails if outside_if==0. */
	acl_policy_init(&pol);
	char r_wild[] = "seq=10 dir=ingress stage=post if=global act=drop proto=tcp dport=2222";
	assert(acl_policy_add_rule_cli(&pol, r_wild, &cfg, err, sizeof(err)) == 0);
	assert(pol.acls[0].def_act == LAPIS_ACL_ACT_PERMIT_INSPECT);
	assert(pol.acls[0].rules[0].l3_proto == 0);
	struct lapis_cfg zero_if = {};
	char r_out[] = "seq=10 dir=ingress stage=pre if=outside act=drop proto=udp dport=5555";
	assert(acl_policy_add_rule_cli(&pol, r_out, &zero_if, err, sizeof(err)) == -EINVAL);

	/* 3. ::ffff:0:0/96 rejected on pfx6, ep6, and rule v6 CIDR. */
	acl_policy_init(&pol);
	char s_v4map[] = "pfx6 add 0 ::ffff:192.0.2.1/128";
	assert(acl_policy_set_cli(&pol, s_v4map, &cfg, err, sizeof(err)) == -EINVAL);
	char e_v4map[] = "add ::ffff:192.0.2.1/128 ugrp=1";
	assert(acl_policy_ep6_cli(&pol, e_v4map, &cfg, err, sizeof(err)) == -EINVAL);
	char r_v4map[] = "seq=10 dir=ingress stage=pre if=global act=drop src=::ffff:192.0.2.1/128";
	assert(acl_policy_add_rule_cli(&pol, r_v4map, &cfg, err, sizeof(err)) == -EINVAL);

	/* 4. Incremental set add/del/clear (max 32, REF_EMPTY_SET preserved on del, --cascade on clear). */
	acl_policy_init(&pol);
	for (unsigned i = 0; i < 32U; i++) {
		char add_p[64];
		snprintf(add_p, sizeof(add_p), "pfx4 add 0 10.0.%u.0/24", i);
		assert(acl_policy_set_cli(&pol, add_p, &cfg, err, sizeof(err)) == 0);
	}
	char add_p33[] = "pfx4 add 0 10.0.99.0/24";
	assert(acl_policy_set_cli(&pol, add_p33, &cfg, err, sizeof(err)) == -ENOSPC);
	char r_ref[] = "seq=10 dir=ingress stage=post if=global act=drop src-pfx-set=0";
	assert(acl_policy_add_rule_cli(&pol, r_ref, &cfg, err, sizeof(err)) == 0);
	for (unsigned i = 0; i < 32U; i++) {
		char del_p[64];
		snprintf(del_p, sizeof(del_p), "pfx4 del 0 10.0.%u.0/24", i);
		assert(acl_policy_set_cli(&pol, del_p, &cfg, err, sizeof(err)) == 0);
	}
	assert(pol.pfx_sets[0].used == 1 && pol.pfx_sets[0].count == 0);
	char clr_fail[] = "pfx4 clear 0";
	assert(acl_policy_set_cli(&pol, clr_fail, &cfg, err, sizeof(err)) == -EBUSY);
	char clr_casc[] = "pfx4 clear 0 --cascade";
	assert(acl_policy_set_cli(&pol, clr_casc, &cfg, err, sizeof(err)) == 0);
	assert(pol.pfx_sets[0].used == 0 && pol.acls[0].rule_count == 0);

	/* F-10: clearing pfx4 when pfx6 also occupies slot 0 must still detect IPv4 rule ref */
	char add_p4_f10[] = "pfx4 add 0 10.1.0.0/24";
	char add_p6_f10[] = "pfx6 add 0 2001:db8:1::/48";
	char r_v4_ref[] = "seq=11 dir=ingress stage=post if=global act=drop l3=ipv4 src-pfx-set=0";
	char clr_p4_f10[] = "pfx4 clear 0";
	char clr_p6_f10[] = "pfx6 clear 0";
	assert(acl_policy_set_cli(&pol, add_p4_f10, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_set_cli(&pol, add_p6_f10, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_add_rule_cli(&pol, r_v4_ref, &cfg, err, sizeof(err)) == 0);
	assert(acl_policy_set_cli(&pol, clr_p4_f10, &cfg, err, sizeof(err)) == -EBUSY);
	assert(acl_policy_set_cli(&pol, clr_p6_f10, &cfg, err, sizeof(err)) == 0);

	/* 5. New match keys + JSON roundtrip + RFC 9899 cross-field validation. */
	acl_policy_init(&pol);
	char set_aux_mac[] = "mac-set add 1 00:11:22:33:44:55";
	assert(acl_policy_aux_cli(&pol, set_aux_mac, &cfg, err, sizeof(err)) == 0);
	char set_icmp[] = "icmp-tc add 2 family=v4 type=8 code=0";
	assert(acl_policy_aux_cli(&pol, set_icmp, &cfg, err, sizeof(err)) == 0);
	char set_ps[] = "port add 3 8080-8081";
	assert(acl_policy_set_cli(&pol, set_ps, &cfg, err, sizeof(err)) == 0);
	char fma[] = "ingress post global drop";
	assert(acl_policy_frag_miss_cli(&pol, fma, &cfg, err, sizeof(err)) == 0);
	/* F-01: fail-closed for unsupported no-ops */
	char pea[] = "ingress post global drop";
	assert(acl_policy_parse_err_cli(&pol, pea, &cfg, err, sizeof(err)) == -ENOTSUP);
	char r_lograte[] = "acl=1 seq=14 dir=ingress stage=post if=global act=drop log=ringbuf log-rate=50";
	assert(acl_policy_add_rule_cli(&pol, r_lograte, &cfg, err, sizeof(err)) == -ENOTSUP);
	char r_logsample[] = "acl=1 seq=14 dir=ingress stage=post if=global act=drop log=ringbuf log-sample=10";
	assert(acl_policy_add_rule_cli(&pol, r_logsample, &cfg, err, sizeof(err)) == -ENOTSUP);
	char r_ext[] = "acl=1 seq=15 dir=ingress stage=post if=global act=drop proto=tcp "
	               "smac=00:11:22:33:44:55/ff:ff:ff:ff:ff:ff dmac=aa:bb:cc:dd:ee:ff "
	               "src4-mask=192.0.2.1/255.255.0.255 dst4-mask=198.51.100.2/255.255.255.255 "
	               "dport-set=3 mpls-tc=2 mpls-bos=1 mpls-ttl=64 log=ringbuf log-id=77";
	assert(acl_policy_add_rule_cli(&pol, r_ext, &cfg, err, sizeof(err)) == 0);
	int r_ext_idx = (pol.acls[0].acl_id == 1) ? 0 : 1;
	assert(pol.acls[r_ext_idx].rules[0].log_id == 77);
	assert(pol.acls[r_ext_idx].rules[0].dport_set_req == (1ULL << 3));

	char jbuf[32768];
	int jn = acl_policy_to_json(&pol, jbuf, sizeof(jbuf));
	assert(jn > 0);
	struct lapis_acl_policy parsed;
	assert(acl_policy_from_json(jbuf, (size_t)jn, &parsed, err, sizeof(err)) == 0);
	assert(parsed.acls[r_ext_idx].frag_miss_act == LAPIS_ACL_ACT_DROP);
	assert(parsed.acls[r_ext_idx].rules[0].log_id == 77);

	/* Cross-field rejections */
	char x_tcp_udp[] = "seq=20 dir=ingress stage=pre if=global act=drop proto=udp tcp-flags=syn";
	assert(acl_policy_add_rule_cli(&pol, x_tcp_udp, &cfg, err, sizeof(err)) == -EINVAL);
	char x_icmp_tcp[] = "seq=21 dir=ingress stage=pre if=global act=drop proto=tcp icmp-type=8";
	assert(acl_policy_add_rule_cli(&pol, x_icmp_tcp, &cfg, err, sizeof(err)) == -EINVAL);
	char x_v4_et6[] = "seq=22 dir=ingress stage=pre if=global act=drop et=ipv6 src=192.0.2.1/32";
	assert(acl_policy_add_rule_cli(&pol, x_v4_et6, &cfg, err, sizeof(err)) == -EINVAL);
	char x_port_noproto[] = "seq=23 dir=ingress stage=pre if=global act=drop dport=80";
	assert(acl_policy_add_rule_cli(&pol, x_port_noproto, &cfg, err, sizeof(err)) == -EINVAL);
	char r_v6m[] = "seq=24 dir=ingress stage=post if=global act=drop l3=ipv6 "
	               "src6-mask=2001:db8::1/ffff:ffff::ffff dst6-mask=2001:db8::2/ffff:ffff::ffff "
	               "ipv6-flow=0x1234/0xffff";
	assert(acl_policy_add_rule_cli(&pol, r_v6m, &cfg, err, sizeof(err)) == 0);

	/* 6. FQDN bogon guardrail + TTL clamp, Schedule 24:00/overnight, Attach layer check. */
	char fq_bogon[] = "add 127.0.0.1 pfx-set=1 ttl=5";
	assert(acl_policy_fqdn_cli(&pol, fq_bogon, &cfg, err, sizeof(err)) == -EACCES);
	char fq_priv[] = "add 192.168.1.10 pfx-set=1 ttl=5 --allow-private";
	assert(acl_policy_fqdn_cli(&pol, fq_priv, &cfg, err, sizeof(err)) == 0);
	assert(pol.fqdns[0].ttl_s == 30 && (pol.fqdns[0].flags & LAPIS_FQDN_F_ALLOW_PRIVATE));
	char sc_24[] = "set 1 days=0x7f start=00:00 end=24:00 tz=UTC name=allday";
	assert(acl_policy_schedule_cli(&pol, sc_24, &cfg, err, sizeof(err)) == 0);
	assert(pol.schedules[1].end_hour == 24 && pol.schedules[1].end_min == 0);
	char sc_ov_err[] = "set 2 days=0x7f start=22:00 end=02:00";
	assert(acl_policy_schedule_cli(&pol, sc_ov_err, &cfg, err, sizeof(err)) == -EINVAL);
	char sc_ov_ok[] = "set 2 days=0x7f start=22:00 end=02:00 overnight=next-day";
	assert(acl_policy_schedule_cli(&pol, sc_ov_ok, &cfg, err, sizeof(err)) == 0);
	char at_bad[] = "set dir=egress hook=xdp stage=pre if=global acls=1";
	assert(acl_policy_attach_cli(&pol, at_bad, &cfg, err, sizeof(err)) == -EINVAL);
	char at_ok[] = "set dir=ingress hook=xdp stage=pre if=global acls=1,99";
	assert(acl_policy_attach_cli(&pol, at_ok, &cfg, err, sizeof(err)) == 0);
	/* Simulate dangling attach reference (e.g. imported JSON) for analyzer missing_acl check. */
	for (unsigned a = 0; a < LAPIS_ACL_MAX_ATTACH; a++) {
		if (pol.attaches[a].used && pol.attaches[a].stage == LAPIS_ACL_STAGE_PRE_DDOS) {
			pol.attaches[a].acl_ids[pol.attaches[a].acl_count++] = 88;
			break;
		}
	}

	/* 7. Analyzer: shadowing, missing ACL, empty set ref, frag/DNS conflict. */
	char pset_empty[] = "pfx4 add 4 198.51.100.0/24";
	assert(acl_policy_set_cli(&pol, pset_empty, &cfg, err, sizeof(err)) == 0);
	char pset_del[] = "pfx4 del 4 198.51.100.0/24";
	assert(acl_policy_set_cli(&pol, pset_del, &cfg, err, sizeof(err)) == 0);
	char r_shad0[] = "acl=1 seq=4 dir=ingress stage=pre if=global act=drop proto=udp dport=53";
	assert(acl_policy_add_rule_cli(&pol, r_shad0, &cfg, err, sizeof(err)) == 0);
	char r_shad1[] = "acl=1 seq=5 dir=ingress stage=pre if=global act=drop frag=isf";
	assert(acl_policy_add_rule_cli(&pol, r_shad1, &cfg, err, sizeof(err)) == 0);
	char r_shad2[] = "acl=1 seq=6 dir=ingress stage=pre if=global act=permit-inspect src-pfx-set=4 proto=udp dport=53";
	assert(acl_policy_add_rule_cli(&pol, r_shad2, &cfg, err, sizeof(err)) == 0);
	char abuf[16384];
	assert(acl_analyze_to_json(&cfg, &pol, 1, abuf, sizeof(abuf)) > 0);
	assert(strstr(abuf, "intra_acl_shadowing") != NULL);
	assert(strstr(abuf, "missing_acl") != NULL);
	assert(strstr(abuf, "ref_empty_set") != NULL);
	assert(strstr(abuf, "frag_dns_conflict") != NULL);

	free(comp);
}

static void test_audit_r3_05_regressions(void)
{
	struct lapis_cfg cfg = {};
	struct lapis_acl_policy pol, parsed;
	struct lapis_acl_compiled comp;
	char err[256] = "";
	char abuf[16384];

	/* 1. frag=lf rules MUST be placed in acl_complex_rules (never TSS) so BPF acl_frag_lf_cb sees them. */
	acl_policy_init(&pol);
	char r_lf[] = "seq=10 dir=ingress stage=pre if=global act=drop proto=udp frag=lf";
	assert(acl_policy_add_rule_cli(&pol, r_lf, &cfg, err, sizeof(err)) == 0);
	assert(acl_compile(&cfg, &pol, &comp, err, sizeof(err)) == 0);
	assert(comp.complex_count == 1 && comp.tss_count == 0);
	acl_compiled_free(&comp);

	/* 2. IPv6 prefix containment in rule_subsumes masks parent host bits. */
	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].rule_count = 2;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP, .has_src_cidr6 = 1,
	};
	ip6("2001:db8::1", pol.acls[0].rules[0].src_cidr6.ip);
	pol.acls[0].rules[0].src_cidr6.prefixlen = 32;
	pol.acls[0].rules[1] = (struct lapis_acl_rule_spec){
		.seq = 20, .action = LAPIS_ACL_ACT_PERMIT_INSPECT, .has_src_cidr6 = 1,
	};
	ip6("2001:db8:1::9", pol.acls[0].rules[1].src_cidr6.ip);
	pol.acls[0].rules[1].src_cidr6.prefixlen = 48;
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_analyze_to_json(&cfg, &pol, 1, abuf, sizeof(abuf)) > 0);
	assert(strstr(abuf, "intra_acl_shadowing") != NULL);

	/* 3. rule_subsumes OR-semantics: inline CIDR alone does NOT subsume (inline CIDR | pfx_set). */
	acl_policy_init(&pol);
	pol.pfx_sets[0] = (struct lapis_acl_pfx_set_def){ .used = 1, .count = 1, .cidrs = {{ ip4("198.51.100.0"), 24 }} };
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].rule_count = 2;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP,
		.has_src_cidr = 1, .src_cidr = { ip4("10.0.0.0"), 8 },
	};
	pol.acls[0].rules[1] = (struct lapis_acl_rule_spec){
		.seq = 20, .action = LAPIS_ACL_ACT_PERMIT_INSPECT,
		.has_src_cidr = 1, .src_cidr = { ip4("10.1.0.0"), 16 },
		.src_pfx_set_req = (1ULL << 0),
	};
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_analyze_to_json(&cfg, &pol, 1, abuf, sizeof(abuf)) > 0);
	assert(strstr(abuf, "intra_acl_shadowing") == NULL);

	/* 4. Anti-lockout: IPv6-only DROP without L3_PROTO flag and unrelated src4-mask must NOT false-positive. */
	struct lapis_cfg mcfg = {};
	mcfg.mgmt.src = ip4("10.99.0.10");
	mcfg.mgmt.dst = ip4("192.0.2.1");
	mcfg.mgmt.port = 22;
	mcfg.mgmt.limit.T_ns = 1000000ULL;
	struct lapis_acl_confirm_guard pg = {
		.enabled = 1, .has_allowlist = 1, .port = 9876,
		.dst_ip = ip4("192.0.2.10"), .allow_count = 1,
		.allow_net = { ip4("198.51.100.0") }, .allow_mask = { ip4("255.255.255.0") },
	};
	acl_set_confirm_probe_guard(&pg);

	acl_policy_init(&pol);
	pol.acls[0].used = 1; pol.acls[0].acl_id = 1; pol.acls[0].rule_count = 1;
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP, .has_src_cidr6 = 1,
	};
	ip6("2001:db8::", pol.acls[0].rules[0].src_cidr6.ip);
	pol.acls[0].rules[0].src_cidr6.prefixlen = 32;
	pol.attaches[0] = (struct lapis_acl_attach_def){
		.used = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0, .acl_count = 1, .acl_ids = { 1 },
	};
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == 0);

	/* Unrelated src4-mask DROP must not falsely lock out mgmt or confirm_probe */
	pol.acls[0].rules[0] = (struct lapis_acl_rule_spec){
		.seq = 10, .action = LAPIS_ACL_ACT_DROP, .has_ext = 1,
		.ext = { .flags = LAPIS_EXT_F_SRC4_MASK, .src4_val = ip4("203.0.113.5"), .src4_mask = ip4("255.255.255.255") },
	};
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == 0);

	/* Matching src4-mask DROP on mgmt.src MUST still be rejected */
	pol.acls[0].rules[0].ext.src4_val = ip4("10.99.0.10");
	assert(acl_validate_antilockout(&mcfg, &pol, err, sizeof(err)) == -EACCES);

	/* 5. FQDN CLI rejects confirm_probe dst_ip and allowlist IPs */
	acl_policy_init(&pol);
	char fq_probe_dst[] = "add 192.0.2.10 pfx-set=1 ttl=60";
	assert(acl_policy_fqdn_cli(&pol, fq_probe_dst, &mcfg, err, sizeof(err)) == -EACCES);
	char fq_probe_allow[] = "add 198.51.100.5 pfx-set=1 ttl=60";
	assert(acl_policy_fqdn_cli(&pol, fq_probe_allow, &mcfg, err, sizeof(err)) == -EACCES);
	acl_set_confirm_probe_guard(NULL);

	/* 6. ep-app CLI rejects IPv4-mapped IPv6 */
	acl_policy_init(&pol);
	char ep_v4map[] = "ep-app add 0 proto=tcp port=443 ip=::ffff:192.0.2.1";
	assert(acl_policy_aux_cli(&pol, ep_v4map, &cfg, err, sizeof(err)) == -EINVAL);

	/* 7. JSON parser rejects objects with >64 keys (no silent duplicate-key bypass) */
	char j_many[2048];
	size_t off = (size_t)snprintf(j_many, sizeof(j_many), "{\"version\":1");
	for (unsigned k = 0; k < 65; k++)
		off += (size_t)snprintf(j_many + off, sizeof(j_many) - off, ",\"k%u\":0", k);
	off += (size_t)snprintf(j_many + off, sizeof(j_many) - off, "}");
	assert(acl_policy_from_json(j_many, off, &parsed, err, sizeof(err)) == -EINVAL);
}

int main(void)
{
	test_lpm_prefix_inheritance();
	test_multi_acl_flattening_and_global_order();
	test_port_proto_sets_and_legacy_adapter();
	test_antilockout_guards();
	test_ipv6_lpm_inheritance_and_mixed_acl();
	test_subgate_2_1_compiler_and_cli();
	test_subgate_2_2_ucl_tss_and_ep_inheritance();
	test_subgate_2_3_actions_and_redirect_loop();
	test_subgate_2_4_adr01_and_json_roundtrip();
	test_audit_r2_compiler_and_json();
	test_fase1a_cli_validate_and_analyze();
	test_audit_r3_05_regressions();
	puts("ACL Sub-Gate 1A+1B+2.1+2.2+2.3+2.4 + Audit R2+R3 + Fase 1A compiler & JSON host tests passed.");
	return 0;
}

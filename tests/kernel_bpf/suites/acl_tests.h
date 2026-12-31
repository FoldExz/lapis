/* Kernel BPF_PROG_TEST_RUN verification suite for Sub-Gate 1A (IPv4 ACL).
 * Falsifies all 9 mandatory kernel invariants:
 *  1. NULL inner-map safety (ARRAY_OF_MAPS empty slot does not crash or false-drop)
 *  2. Cross-acl_id / ifindex / dir / stage isolation + device-global (ifindex=0) fallback
 *  3. RFC 8519 ordered-by user (min seq), PERMIT_INSPECT vs PERMIT_BYPASS vs DROP vs def_act
 *  4. Pre-Action Invariance (macro_obs_bank == 0 & pcb->drops == 0 on Pre-DDoS DROP/BYPASS)
 *  5. Zero Stale-State Leak across consecutive packets on pctx_scratch
 *  6. eth-acl-type (ARP/VLAN), IPv4 LPM nested prefixes, port/proto-sets, TCP flags op, RFC 1858/3128 tiny frag
 *  7. Egress ACL on TOPOLOGY_HOST & TOPOLOGY_INLINE (TCX_NEXT/TCX_DROP & TC_ACT_PIPE/TC_ACT_SHOT)
 *  8. F_PASSIVE passthrough & !F_ENFORCE observe semantics (counts acl_stats, returns PASS)
 *  9. 2-slot isolated acl_stats + atomic slot switch
 */
#ifndef LAPIS_KERN_ACL_TESTS_H
#define LAPIS_KERN_ACL_TESTS_H

#include "lapis/acl.h"

#ifndef TCX_DROP
#define TCX_DROP 2
#endif

static __u32 run_egress_with_if(struct env *e, const char *prog, const struct frame *f,
                                __u32 ifindex, __u64 now)
{
	struct __sk_buff ctx = { .ifindex = ifindex };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
	            .data_in = f->b, .data_size_in = f->n,
	            .ctx_in = &ctx, .ctx_size_in = sizeof(ctx), .repeat = 1);
	int fd = bpf_program__fd(bpf_object__find_program_by_name(e->o, prog));
	CHECK(fd >= 0, "find egress prog %s", prog);
	CHECK(!env_set_now(e, now), "set egress clock");
	CHECK(!bpf_prog_test_run_opts(fd, &opts), "run egress %s failed: %s", prog, strerror(errno));
	return opts.retval;
}

static struct lapis_acl_stats read_acl_stat(struct env *e, __u32 slot, __u32 rule_idx)
{
	int fd = mapfd(e->o, "acl_stats");
	struct lapis_acl_stats *vals = calloc(e->ncpu, sizeof(*vals));
	struct lapis_acl_stats sum = {};
	__u32 k = slot * LAPIS_ACL_MAX_RULES + rule_idx;
	CHECK(vals && !bpf_map_lookup_elem(fd, &k, vals), "lookup acl_stats[%u,%u]", slot, rule_idx);
	if (vals) {
		for (int c = 0; c < e->ncpu; c++) {
			sum.matched_packets += vals[c].matched_packets;
			sum.matched_bytes += vals[c].matched_bytes;
			sum.rl_drops += vals[c].rl_drops;
			if (vals[c].last_hit_ns > sum.last_hit_ns)
				sum.last_hit_ns = vals[c].last_hit_ns;
		}
		free(vals);
	}
	return sum;
}

static __u64 sum_macro_obs_pkts(struct env *e, __u32 bank, __u32 cls)
{
	int fd = mapfd(e->o, "macro_obs_bank");
	struct macro_obs_counts *vals = calloc(e->ncpu, sizeof(*vals));
	__u64 total = 0;
	__u32 k = bank * C_N + cls;
	if (vals && !bpf_map_lookup_elem(fd, &k, vals)) {
		for (int c = 0; c < e->ncpu; c++)
			total += vals[c].off_struct_ok + vals[c].off_opener + vals[c].off_unver_req;
	}
	free(vals);
	return total;
}

static int install_lpm_v4_slot(struct env *e, __u32 slot,
                               const struct lapis_acl_lpm_v4_key *keys,
                               const __u64 *masks, unsigned count)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
	int inner = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "t_acl_lpm4",
	                           sizeof(struct lapis_acl_lpm_v4_key), sizeof(__u64),
	                           LAPIS_ACL_MAX_LPM_V4, &opts);
	if (inner < 0) return -1;
	for (unsigned i = 0; i < count; i++) {
		if (bpf_map_update_elem(inner, &keys[i], &masks[i], BPF_ANY)) {
			close(inner);
			return -1;
		}
	}
	__u32 fd = (__u32)inner;
	int rc = bpf_map_update_elem(mapfd(e->o, "acl_lpm_v4_slots"), &slot, &fd, BPF_ANY);
	close(inner);
	return rc;
}

static int install_tss_slot(struct env *e, __u32 slot,
                            const struct lapis_acl_tss_key *keys,
                            const struct lapis_ace *aces, unsigned count)
{
	int inner = bpf_map_create(BPF_MAP_TYPE_HASH, "t_acl_tss",
	                           sizeof(struct lapis_acl_tss_key), sizeof(struct lapis_ace),
	                           LAPIS_ACL_MAX_RULES, NULL);
	if (inner < 0) return -1;
	for (unsigned i = 0; i < count; i++) {
		if (bpf_map_update_elem(inner, &keys[i], &aces[i], BPF_ANY)) {
			close(inner);
			return -1;
		}
	}
	__u32 fd = (__u32)inner;
	int rc = bpf_map_update_elem(mapfd(e->o, "acl_tss_slots"), &slot, &fd, BPF_ANY);
	close(inner);
	return rc;
}

static void t_acl_subgate_1a(void)
{
	/* ---- 1. NULL inner-map safety + Pre-Action Invariance + min(seq) + isolation ---- */
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f;
	int fd_bind = mapfd(e->o, "acl_bind_map");
	int fd_bmp  = mapfd(e->o, "acl_bmp_pool");
	int fd_tup  = mapfd(e->o, "acl_tuples");
	int fd_comp = mapfd(e->o, "acl_complex_rules");

	/* Bind active ACL on OUT_IF PRE_DDOS with ntuples=1 while acl_lpm_v4_slots/acl_tss_slots are NULL! */
	struct lapis_acl_bind_key bk = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv = {
		.acl_id = 1, .tuple_off = 0, .ntuples = 1, .complex_off = 0, .ncomplex = 0,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind PRE_DDOS with NULL inner maps");
	f_tcp(&f, S(10), PROT, 40000, 443, 2, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "NULL inner maps safely fall through as PERMIT_INSPECT");

	/* Populate LPM nested prefixes: 192.168.10.0/24 (bit 0) & 192.168.10.20/32 (bit 0 | bit 1 inherited). */
	struct lapis_acl_lpm_v4_key lkeys[2] = {
		{ .prefixlen = 24, .ip4 = ip4("192.168.10.0") },
		{ .prefixlen = 32, .ip4 = ip4("192.168.10.20") },
	};
	__u64 lmasks[2] = { 1ULL << 0, (1ULL << 0) | (1ULL << 1) };
	CHECK(!install_lpm_v4_slot(e, 0, lkeys, lmasks, 2), "install LPM v4 slot 0");

	/* Populate port-set bit 0 = {443, 8443}, proto-set bit 0 = {6, 17}. */
	__u64 b1 = 1ULL << 0;
	__u32 k443 = LAPIS_ACL_BMP_PORT_OFF + 443, k8443 = LAPIS_ACL_BMP_PORT_OFF + 8443;
	__u32 ktcp = LAPIS_ACL_BMP_PROTO_OFF + 6, kudp = LAPIS_ACL_BMP_PROTO_OFF + 17;
	CHECK(!bpf_map_update_elem(fd_bmp, &k443, &b1, BPF_ANY) &&
	      !bpf_map_update_elem(fd_bmp, &k8443, &b1, BPF_ANY) &&
	      !bpf_map_update_elem(fd_bmp, &ktcp, &b1, BPF_ANY) &&
	      !bpf_map_update_elem(fd_bmp, &kudp, &b1, BPF_ANY), "populate acl_bmp_pool slot 0");

	/* Rule 0 (seq=10, TSS): src bit 1 (192.168.10.20/32) + dport_set bit 0 -> PERMIT_BYPASS
	 * Rule 1 (seq=20, Complex): src bit 0 (192.168.10.0/24) + proto_set bit 0 -> DROP
	 * Tests: LPM inheritance + min(seq) across TSS (seq=10) vs Complex (seq=20). */
	struct lapis_acl_tuple_def td = {
		.acl_id = 1, .tuple_id = 0,
		.field_mask = LAPIS_TUPLE_F_L3_PROTO | LAPIS_TUPLE_F_SRC_PFX | LAPIS_TUPLE_F_DPORT_SET,
		.src_pfx_bit = 1ULL << 1, .dport_set_bit = 1ULL << 0,
	};
	CHECK(!bpf_map_update_elem(fd_tup, &(__u32){0}, &td, BPF_ANY), "write acl_tuples[0]");

	struct lapis_acl_tss_key tk = {
		.acl_id = 1, .tuple_id = 0, .l3_proto = LAPIS_L3_IPV4,
		.src_pfx_val = 1ULL << 1, .dport_set_val = 1ULL << 0,
	};
	struct lapis_ace ace0 = {
		.acl_id = 1, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.src_pfx_req = 1ULL << 1, .dport_set_req = 1ULL << 0,
		.action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .match_flags = LAPIS_ACE_F_L3_PROTO,
	};
	CHECK(!install_tss_slot(e, 0, &tk, &ace0, 1), "install TSS slot 0");

	struct lapis_ace ace1 = {
		.acl_id = 1, .rule_idx = 1, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		.src_pfx_req = 1ULL << 0, .proto_set_req = 1ULL << 0,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .match_flags = LAPIS_ACE_F_L3_PROTO,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){0}, &ace1, BPF_ANY), "write acl_complex_rules[0]");

	bv.ntuples = 1;
	bv.ncomplex = 1;
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "activate PRE_DDOS bind with TSS+Complex");

	/* Reset epoch counters on a fresh env? Reuse bank 1 baseline before test packets: */
	__u64 obs_tcp_before = sum_macro_obs_pkts(e, 1, C_TCP);
	struct pc_bank pb_before = pcb_sum(e, 1);

	/* Packet A: 192.168.10.20 -> :443 matches BOTH TSS (seq=10 PERMIT_BYPASS) and Complex (seq=20 DROP).
	 * min(seq)=10 MUST win -> XDP_PASS, AND Pre-Action Invariance: macro_obs_bank & pcb->drops unchanged! */
	f_tcp(&f, S(20), PROT, 41000, 443, 2, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 10) == XDP_PASS_, "min(seq=10) PERMIT_BYPASS beats seq=20 DROP");
	CHECK(sum_macro_obs_pkts(e, 1, C_TCP) == obs_tcp_before, "Pre-Action Invariance: PERMIT_BYPASS does not touch Tier 2A macro_obs_bank");
	CHECK(pcb_sum(e, 1).drops[C_TCP] == pb_before.drops[C_TCP], "Pre-Action Invariance: PERMIT_BYPASS does not touch pcb->drops");

	/* Packet B: 192.168.10.21 -> :443 matches only Complex (seq=20 DROP).
	 * MUST XDP_DROP AND Pre-Action Invariance: macro_obs_bank & pcb->drops unchanged! */
	f_tcp(&f, S(21), PROT, 41001, 443, 2, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 20) == XDP_DROP_, "192.168.10.21/32 matches parent /24 DROP");
	CHECK(sum_macro_obs_pkts(e, 1, C_TCP) == obs_tcp_before, "Pre-Action Invariance: Pre-DDoS DROP does not leak into macro_obs_bank");
	CHECK(pcb_sum(e, 1).drops[C_TCP] == pb_before.drops[C_TCP], "Pre-Action Invariance: Pre-DDoS DROP does not increment DDoS pcb->drops (F_DROP)");

	/* Verify cross-interface isolation: IN_IF has no binding, so Packet B on IN_IF MUST NOT drop. */
	CHECK(run(e, &f, IN_IF, T0 + 25) == XDP_PASS_, "cross-interface isolation: OUT_IF rule does not leak to IN_IF");

	/* Zero Stale-State Leak test: Packet C from non-bogon public 8.8.8.9 (not in 192.168.10.0/24)
	 * immediately after Packet B MUST PASS (and must not increment ACL DROP stats). */
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41002, 443, 2, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 30) == XDP_PASS_, "Zero Stale-State Leak: non-matching packet after DROP passes");

	/* Verify per-rule 2-slot acl_stats on slot 0 (rule 0: 1 pkt, rule 1: 1 pkt; slot 1: 0). */
	struct lapis_acl_stats s0r0 = read_acl_stat(e, 0, 0);
	struct lapis_acl_stats s0r1 = read_acl_stat(e, 0, 1);
	struct lapis_acl_stats s1r0 = read_acl_stat(e, 1, 0);
	CHECK(s0r0.matched_packets == 1 && s0r1.matched_packets == 1 && s1r0.matched_packets == 0,
	      "2-slot acl_stats exact & isolated: s0r0=%llu s0r1=%llu s1r0=%llu",
	      (unsigned long long)s0r0.matched_packets, (unsigned long long)s0r1.matched_packets,
	      (unsigned long long)s1r0.matched_packets);

	/* ---- 2. RFC 1858 / RFC 3128 tiny IPv4 TCP fragment (offset == 1) -> fail-closed DROP ---- */
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41003, 80, 2, 1, 0, MAC_N1);
	p16(f.b, 20, 0x0001); /* IPv4 frag_offset = 1 (8 bytes) -> tiny TCP fragment attack! */
	CHECK(run(e, &f, OUT_IF, T0 + 35) == XDP_DROP_, "RFC 1858 tiny TCP fragment (offset==1) fail-closed DROP");

	/* ---- 3. Observe mode (!F_ENFORCE) & F_PASSIVE semantics ---- */
	e->cfg.flags &= ~F_ENFORCE;
	env_cfg_write(e);
	/* Note: env_cfg_write flips slot! Install same bind on new active slot to test observe mode. */
	struct lapis_tx_ctrl tx_cur = {};
	CHECK(!lapis_tx_read(e->m_tx, &tx_cur), "read tx_ctrl after observe flip");
	__u32 cur_slot = lapis_active_slot(&tx_cur);
	CHECK(cur_slot == 1, "env_cfg_write flipped to slot 1");
	CHECK(!install_lpm_v4_slot(e, 1, lkeys, lmasks, 2), "install LPM v4 slot 1");
	__u32 ktcp1 = LAPIS_ACL_BMP_BANK_STRIDE + LAPIS_ACL_BMP_PROTO_OFF + 6;
	CHECK(!bpf_map_update_elem(fd_bmp, &ktcp1, &b1, BPF_ANY), "populate bmp slot 1");
	__u32 cidx1 = LAPIS_ACL_MAX_COMPLEX;
	CHECK(!bpf_map_update_elem(fd_comp, &cidx1, &ace1, BPF_ANY), "write complex slot 1");
	bk.slot = (__u8)cur_slot;
	bv.ntuples = 0; bv.ncomplex = 1;
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind slot 1");

	f_tcp(&f, S(21), PROT, 41004, 443, 2, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 40) == XDP_PASS_, "Observe mode (!F_ENFORCE) passes matching DROP rule");
	CHECK(read_acl_stat(e, 1, 1).matched_packets == 1, "Observe mode still records acl_stats hit on slot 1");
	CHECK(read_acl_stat(e, 0, 1).matched_packets == 1, "Slot 0 acl_stats untouched after slot 1 flip");

	e->cfg.flags |= F_PASSIVE;
	env_cfg_write(e); /* flips back to slot 0 */
	f_tcp(&f, S(21), PROT, 41005, 443, 2, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 45) == XDP_PASS_, "F_PASSIVE bypasses entire dataplane including ACL");
	CHECK(read_acl_stat(e, 0, 1).matched_packets == 1, "F_PASSIVE does not increment acl_stats");
	env_free(e);

	/* ---- 4. eth-acl-type (ARP/custom EtherType) + TCP flags op + Post-DDoS def_act=DROP ---- */
	e = env_new(OBJ, 0, 0);
	fd_bind = mapfd(e->o, "acl_bind_map");
	fd_comp = mapfd(e->o, "acl_complex_rules");

	/* Rule 0 (PRE_DDOS, eth-acl-type): DROP custom EtherType 0x88B5 (non-IPv4!) */
	struct lapis_ace ace_eth = {
		.acl_id = 2, .rule_idx = 10, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.ethertype = 0x88B5, .match_flags = LAPIS_ACE_F_ETHERTYPE,
	};
	/* Rule 1 (PRE_DDOS): DROP TCP with SYN+FIN via tcp_flags_op = MATCH (val=0x03) or SYN only (EXACT val=0x02 mask=0x12) */
	struct lapis_ace ace_syn = {
		.acl_id = 2, .rule_idx = 11, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
		.tcp_flags_op = LAPIS_TCP_OP_EXACT, .tcp_flags_val = 0x02, .tcp_flags_mask = 0x12,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){0}, &ace_eth, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){1}, &ace_syn, BPF_ANY), "write eth + tcp_flags rules");
	/* Device-global (ifindex=0) binding! */
	struct lapis_acl_bind_key bk_gl = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = 0,
	};
	struct lapis_acl_bind bv_gl = {
		.acl_id = 2, .complex_off = 0, .ncomplex = 2,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_gl, &bv_gl, BPF_ANY), "bind device-global PRE_DDOS");

	/* Custom EtherType 0x88B5 frame (would return r==0 in lapis_parse_xdp!) -> MUST DROP via eth-acl-type! */
	memset(&f, 0, sizeof(f));
	memcpy(f.b, MAC_N3, 6); memcpy(f.b + 6, MAC_N1, 6);
	p16(f.b, 12, 0x88B5); f.n = 60;
	CHECK(run(e, &f, OUT_IF, T0 + 50) == XDP_DROP_, "eth-acl-type drops non-IPv4 custom EtherType 0x88B5 via global bind");

	/* TCP SYN (0x02) matches EXACT(0x02, 0x12) -> DROP; TCP ACK (0x10) does not -> PASS */
	f_tcp(&f, S(30), PROT, 42000, 80, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 55) == XDP_DROP_, "TCP flags EXACT(SYN,!ACK) drops SYN");
	f_tcp(&f, S(30), PROT, 42000, 80, 0x10, 1, 1, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 60) == XDP_PASS_, "TCP flags EXACT(SYN,!ACK) passes ACK");

	/* Post-DDoS (stage=1) explicit default_action=DROP on OUT_IF: unmatched UDP passes DDoS then drops at stage=1! */
	struct lapis_acl_bind_key bk_post = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv_post = {
		.acl_id = 3, .complex_off = 2, .ncomplex = 0,
		.def_act = LAPIS_ACL_ACT_DROP, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_post, &bv_post, BPF_ANY), "bind POST_DDOS def_act=DROP");
	f_udp(&f, S(31), PROT, 42001, 5353, 16, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 65) == XDP_DROP_, "POST_DDOS stage=1 enforces explicit def_act=DROP");

	/* ---- 5. Egress ACL on TOPOLOGY_INLINE (non-HOST!) & both TCX / TC hooks ---- */
	unsigned lo_if = if_nametoindex("lo");
	CHECK(lo_if > 0, "resolve lo ifindex for TC egress test");
	e->cfg.topology = TOPOLOGY_INLINE;
	e->cfg.outside_if = OUT_IF;
	e->cfg.inside_if = IN_IF;
	env_cfg_write(e); /* flips to slot 1 */
	struct lapis_ace ace_eg = {
		.acl_id = 4, .rule_idx = 20, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
		.dport_min = 9999, .dport_max = 9999,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){LAPIS_ACL_MAX_COMPLEX + 0}, &ace_eg, BPF_ANY),
	      "write egress rule slot 1");
	struct lapis_acl_bind_key bk_eg = {
		.slot = 1, .dir = LAPIS_ACL_DIR_EGRESS, .hook = LAPIS_ACL_HOOK_TC,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = lo_if,
	};
	struct lapis_acl_bind bv_eg = {
		.acl_id = 4, .complex_off = 0, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_eg, &bv_eg, BPF_ANY), "bind egress ACL on TOPOLOGY_INLINE");

	/* Matching UDP:9999 on TOPOLOGY_INLINE -> TCX_DROP (2) on lapis_egress & TC_ACT_SHOT (2) on lapis_egress_tc! */
	f_udp(&f, PROT, S(40), 50000, 9999, 16, MAC_N3);
	CHECK(run_egress_with_if(e, "lapis_egress_tc", &f, lo_if, T0 + 70) == TC_ACT_SHOT,
	      "TOPOLOGY_INLINE lapis_egress_tc drops matching egress UDP:9999 with TC_ACT_SHOT");
	if (expected_egress(e) == (__u32)TCX_NEXT) {
		CHECK(run_egress_with_if(e, "lapis_egress", &f, lo_if, T0 + 71) == TCX_DROP,
		      "TOPOLOGY_INLINE lapis_egress drops matching egress UDP:9999 with TCX_DROP");
	}
	/* Non-matching UDP:8888 -> TC_ACT_PIPE / TCX_NEXT! */
	f_udp(&f, PROT, S(40), 50000, 8888, 16, MAC_N3);
	CHECK(run_egress_with_if(e, "lapis_egress_tc", &f, lo_if, T0 + 72) == TC_ACT_PIPE,
	      "TOPOLOGY_INLINE lapis_egress_tc passes non-matching egress UDP:8888 with TC_ACT_PIPE");
	if (expected_egress(e) == (__u32)TCX_NEXT) {
		CHECK(run_egress_with_if(e, "lapis_egress", &f, lo_if, T0 + 73) == (__u32)TCX_NEXT,
		      "TOPOLOGY_INLINE lapis_egress passes non-matching egress UDP:8888 with TCX_NEXT");
	}
	CHECK(read_acl_stat(e, 1, 20).matched_packets >= 1, "egress ACL records acl_stats on slot 1");
	env_free(e);
}

static void ip6_bytes(const char *s, __u8 out[16])
{
	CHECK(inet_pton(AF_INET6, s, out) == 1, "inet_pton(AF_INET6, %s)", s);
}

static int install_lpm_v6_slot(struct env *e, __u32 slot,
                               const struct lapis_acl_lpm_v6_key *keys,
                               const __u64 *masks, unsigned count)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
	int inner = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "t_acl_lpm6",
	                           sizeof(struct lapis_acl_lpm_v6_key), sizeof(__u64),
	                           LAPIS_ACL_MAX_LPM_V6, &opts);
	if (inner < 0) return -1;
	for (unsigned i = 0; i < count; i++) {
		if (bpf_map_update_elem(inner, &keys[i], &masks[i], BPF_ANY)) {
			close(inner);
			return -1;
		}
	}
	__u32 fd = (__u32)inner;
	int rc = bpf_map_update_elem(mapfd(e->o, "acl_lpm_v6_slots"), &slot, &fd, BPF_ANY);
	close(inner);
	return rc;
}

static void f_ipv6_raw(struct frame *f, const unsigned char smac[6], const char *src6, const char *dst6,
                       __u8 first_nh, const __u8 *payload, unsigned pay_len)
{
	memset(f, 0, sizeof(*f));
	memcpy(f->b, MAC_N3, 6);
	memcpy(f->b + 6, smac, 6);
	p16(f->b, 12, 0x86DD);
	/* IPv6 base header (40 bytes) */
	f->b[14] = 0x60; /* version 6, TC 0, flow 0 */
	p16(f->b, 18, (__u16)pay_len);
	f->b[20] = first_nh;
	f->b[21] = 64; /* hop limit */
	ip6_bytes(src6, f->b + 22);
	ip6_bytes(dst6, f->b + 38);
	if (pay_len && payload)
		memcpy(f->b + 54, payload, pay_len);
	f->n = 54 + pay_len;
	if (f->n < 60)
		f->n = 60;
}

static void t_acl_xdp_buffer_parity_run(int emit_json)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	struct lapis_acl_bind_key key = {
		.dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bind = {
		.acl_id = 1, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_PERMIT_BYPASS, .flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	struct lapis_ace rule = {
		.acl_id = 1, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE, .l4_proto = 6,
		.dport_min = 5201, .dport_max = 5201,
		.match_flags = LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	CHECK(!bpf_map_update_elem(mapfd(e->o, "acl_bind_map"), &key, &bind, BPF_ANY), "bind XDP buffer parity ACL");
	CHECK(!bpf_map_update_elem(mapfd(e->o, "acl_complex_rules"), &(__u32){0}, &rule, BPF_ANY), "install buffer parity rule");
	unsigned char input[4096], output[4096];
	unsigned int non_linear_frames = 0, comparable_frames = 0, verdict_mismatches = 0;
	for (int ipv6 = 0; ipv6 <= 1; ipv6++) {
		for (int match = 0; match <= 1; match++) {
			struct frame frame;
			unsigned port = match ? 5201 : 5202;
			if (ipv6) {
				unsigned char tcp[20] = { [12] = 0x50, [13] = 0x10 };
				p16(tcp, 0, 41234);
				p16(tcp, 2, port);
				f_ipv6_raw(&frame, MAC_N1, "2001:db8:1::10", "2001:db8:2::10", 6, tcp, sizeof(tcp));
			} else {
				f_tcp(&frame, S(10), PROT, 41234, port, 0x10, 1, 1, MAC_N1);
			}
			const __u32 verdict = match ? XDP_DROP_ : XDP_PASS_;
			int ok[2] = {0, 0};
			__u32 ret[2] = {0, 0};
			__u64 hit[2] = {0, 0};
			int paged_non_linear = 0;
			for (int paged = 0; paged <= 1; paged++) {
				const __u32 size = paged ? sizeof(input) : (__u32)frame.n;
				memset(input, 0, size);
				memcpy(input, frame.b, frame.n);
				p16(input, ipv6 ? 18 : 16, size - (ipv6 ? 54 : 14));
				struct xdp_md ctx = { .data_end = size }, returned = {};
				LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = input, .data_size_in = size,
				            .data_out = output, .data_size_out = sizeof(output),
				            .ctx_in = &ctx, .ctx_size_in = sizeof(ctx),
				            .ctx_out = &returned, .ctx_size_out = sizeof(returned), .repeat = 1);
				struct lapis_test_ctx tc = { .now_ns = T0, .ingress_ifindex = OUT_IF };
				CHECK(!bpf_map_update_elem(e->m_test_ctx, &(__u32){0}, &tc, BPF_ANY), "set parity ingress");
				__u64 before = read_acl_stat(e, 0, 0).matched_packets;
				int rc = bpf_prog_test_run_opts(e->pfd, &opts);
				__u64 after = read_acl_stat(e, 0, 0).matched_packets;
				int is_nl = (!rc && opts.data_size_out == size && returned.data_end > 0 && returned.data_end < size);
				CHECK(!rc && opts.data_size_out == size && returned.data_end > 0 &&
				      (paged ? returned.data_end < size : returned.data_end == size),
				      "IPv%d port %u expected %s XDP buffer (rc=%d head=%u size=%u)",
				      ipv6 ? 6 : 4, port, paged ? "paged" : "linear", rc, returned.data_end, size);
				CHECK(!rc && opts.retval == verdict, "IPv%d port %u XDP verdict = %u expected %u",
				      ipv6 ? 6 : 4, port, opts.retval, verdict);
				CHECK(after == before + (__u64)match,
				      "IPv%d port %u XDP rule counter agrees with the ACL predicate", ipv6 ? 6 : 4, port);
				ok[paged] = !rc;
				ret[paged] = opts.retval;
				hit[paged] = after - before;
				if (paged && is_nl)
					paged_non_linear = 1;
			}
			if (paged_non_linear)
				non_linear_frames++;
			if (ok[0] && ok[1]) {
				comparable_frames++;
				if (ret[0] != ret[1] || hit[0] != hit[1])
					verdict_mismatches++;
			}
		}
	}
	if (emit_json) {
		printf("{\"acl_path\":\"xdp.frags\",\"non_linear_frames\":%u,\"comparable_acl_frames\":%u,"
		       "\"acl_verdict_mismatches\":%u,\"families\":[\"ipv4\",\"ipv6\"]}\n",
		       non_linear_frames, comparable_frames, verdict_mismatches);
		fflush(stdout);
	}
	env_free(e);
}

static void t_acl_xdp_buffer_parity(void)
{
	t_acl_xdp_buffer_parity_run(0);
}

static void t_acl_subgate_1b_ipv6(void)
{
	/* ---- 1. NULL acl_lpm_v6_slots safety + mixed-eth-ipv4-ipv6 + IPv6 LPM inheritance + min(seq) ---- */
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f;
	int fd_bind = mapfd(e->o, "acl_bind_map");
	int fd_bmp  = mapfd(e->o, "acl_bmp_pool");
	int fd_tup  = mapfd(e->o, "acl_tuples");
	int fd_comp = mapfd(e->o, "acl_complex_rules");

	struct lapis_acl_bind_key bk = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv = {
		.acl_id = 11, .tuple_off = 0, .ntuples = 1, .complex_off = 0, .ncomplex = 0,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind PRE_DDOS with NULL acl_lpm_v6_slots");

	__u8 tcp20[20] = {};
	p16(tcp20, 0, 41234); p16(tcp20, 2, 443); tcp20[12] = 0x50; tcp20[13] = 0x02;
	f_ipv6_raw(&f, MAC_N1, "2001:db8:1:2::5", "2001:db8:ffff::1", 6, tcp20, sizeof(tcp20));
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "NULL acl_lpm_v6_slots inner map safely passes IPv6");

	/* Install LPM v4 (192.168.10.0/24 -> bit 0) AND LPM v6 (/32 -> bit 0, /64 -> 0|1, /128 -> 0|1|2). */
	struct lapis_acl_lpm_v4_key l4k = { .prefixlen = 24, .ip4 = ip4("192.168.10.0") };
	__u64 l4m = 1ULL << 0;
	CHECK(!install_lpm_v4_slot(e, 0, &l4k, &l4m, 1), "install LPM v4 slot 0 for mixed ACL");

	struct lapis_acl_lpm_v6_key l6k[3] = { { .prefixlen = 32 }, { .prefixlen = 64 }, { .prefixlen = 128 } };
	ip6_bytes("2001:db8::", l6k[0].ip6);
	ip6_bytes("2001:db8:1:2::", l6k[1].ip6);
	ip6_bytes("2001:db8:1:2::9", l6k[2].ip6);
	__u64 l6m[3] = { 1ULL << 0, (1ULL << 0) | (1ULL << 1), (1ULL << 0) | (1ULL << 1) | (1ULL << 2) };
	CHECK(!install_lpm_v6_slot(e, 0, l6k, l6m, 3), "install LPM v6 slot 0");

	/* ICMPv6 type-set bit 0 = {128 (Echo Request)} */
	__u64 b0 = 1ULL << 0;
	__u32 k_icmp6 = LAPIS_ACL_BMP_ICMP6_OFF + 128;
	CHECK(!bpf_map_update_elem(fd_bmp, &k_icmp6, &b0, BPF_ANY), "populate ICMPv6 type-set bitmap");

	/* Rule 0 (seq=10, TSS): IPv6 src_pfx bit 2 (::9/128) -> PERMIT_BYPASS */
	struct lapis_acl_tuple_def td = {
		.acl_id = 11, .tuple_id = 0,
		.field_mask = LAPIS_TUPLE_F_L3_PROTO | LAPIS_TUPLE_F_SRC_PFX,
		.src_pfx_bit = 1ULL << 2,
	};
	CHECK(!bpf_map_update_elem(fd_tup, &(__u32){0}, &td, BPF_ANY), "write IPv6 tuple_def");
	struct lapis_acl_tss_key tk = {
		.acl_id = 11, .tuple_id = 0, .l3_proto = LAPIS_L3_IPV6, .src_pfx_val = 1ULL << 2,
	};
	struct lapis_ace ace0 = {
		.acl_id = 11, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.src_pfx_req = 1ULL << 2,
		.action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV6, .match_flags = LAPIS_ACE_F_L3_PROTO,
	};
	CHECK(!install_tss_slot(e, 0, &tk, &ace0, 1), "install IPv6 TSS slot 0");

	/* Rule 1 (seq=20, Complex): IPv6 src_pfx bit 0 (/32) + ICMPv6 type-set bit 0 (128) -> DROP */
	struct lapis_ace ace1 = {
		.acl_id = 11, .rule_idx = 1, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		.src_pfx_req = 1ULL << 0, .icmp_set_req = 1ULL << 0,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV6, .l4_proto = 58,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
	};
	/* Rule 2 (seq=30, Complex, same ACL!): IPv4 src_pfx bit 0 + UDP -> DROP (mixed-eth-ipv4-ipv6) */
	struct lapis_ace ace2 = {
		.acl_id = 11, .rule_idx = 2, .seq = 30, .ext_idx = LAPIS_ACL_EXT_NONE,
		.src_pfx_req = 1ULL << 0,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
	};
	/* Rule 3 (seq=40, Complex): IPv6 ext headers (Hop-by-Hop + DestOpts) + TCP:443 -> DROP */
	struct lapis_ace ace3 = {
		.acl_id = 11, .rule_idx = 3, .seq = 40, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV6, .l4_proto = 6,
		.ipv6_ext_req = LAPIS_V6EXT_HOP_BY_HOP | LAPIS_V6EXT_DEST_OPTS,
		.dport_min = 443, .dport_max = 443,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){0}, &ace1, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){1}, &ace2, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){2}, &ace3, BPF_ANY), "write IPv6+mixed complex rules");
	bv.ntuples = 1; bv.ncomplex = 3;
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "activate mixed IPv4+IPv6 ACL");

	/* A. IPv6 2001:db8:1:2::9 ICMPv6 Echo Req (128) -> seq=10 PERMIT_BYPASS beats seq=20 DROP */
	__u8 icmp_req[8] = { 128, 0, 0, 0, 0, 1, 0, 1 };
	f_ipv6_raw(&f, MAC_N1, "2001:db8:1:2::9", "2001:db8:ffff::1", 58, icmp_req, sizeof(icmp_req));
	CHECK(run(e, &f, OUT_IF, T0 + 10) == XDP_PASS_, "IPv6 LPM /128 min(seq=10) PERMIT_BYPASS beats /32 DROP");

	/* B. IPv6 2001:db8:1:2::5 ICMPv6 Echo Req (128) -> matches /32 + ICMPv6 type-set -> XDP_DROP */
	f_ipv6_raw(&f, MAC_N1, "2001:db8:1:2::5", "2001:db8:ffff::1", 58, icmp_req, sizeof(icmp_req));
	CHECK(run(e, &f, OUT_IF, T0 + 20) == XDP_DROP_, "IPv6 LPM /32 + ICMPv6 type-set 128 drops");

	/* C. IPv6 2001:db8:1:2::5 ICMPv6 Echo Reply (129) -> type not in bitmap -> XDP_PASS */
	__u8 icmp_rep[8] = { 129, 0, 0, 0, 0, 1, 0, 1 };
	f_ipv6_raw(&f, MAC_N1, "2001:db8:1:2::5", "2001:db8:ffff::1", 58, icmp_rep, sizeof(icmp_rep));
	CHECK(run(e, &f, OUT_IF, T0 + 30) == XDP_PASS_, "IPv6 ICMPv6 type 129 does not match type-set 128");

	/* D. Same ACL drops IPv4 192.168.10.42 UDP (mixed-eth-ipv4-ipv6 verification) */
	f_udp(&f, S(42), PROT, 50000, 5353, 12, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 40) == XDP_DROP_, "mixed-eth-ipv4-ipv6 ACL drops IPv4 UDP in same chain");

	/* E. IPv6 Hop-by-Hop (0) + DestOpts (60) + TCP:443 -> matches ipv6_ext_req=0x21 -> XDP_DROP */
	__u8 ext2_tcp[16 + 20] = {};
	ext2_tcp[0] = 60; ext2_tcp[1] = 0; /* Hop-by-Hop (8 B), next = DestOpts (60) */
	ext2_tcp[8] = 6;  ext2_tcp[9] = 0; /* DestOpts (8 B), next = TCP (6) */
	memcpy(ext2_tcp + 16, tcp20, sizeof(tcp20));
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 0, ext2_tcp, sizeof(ext2_tcp));
	CHECK(run(e, &f, OUT_IF, T0 + 50) == XDP_DROP_, "IPv6 ext-hdr chain (HbH+DestOpts)+TCP:443 matches DROP");
	/* Same source with only Hop-by-Hop (no DestOpts) -> must PASS */
	__u8 ext1_tcp[8 + 20] = {};
	ext1_tcp[0] = 6; ext1_tcp[1] = 0;
	memcpy(ext1_tcp + 8, tcp20, sizeof(tcp20));
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 0, ext1_tcp, sizeof(ext1_tcp));
	CHECK(run(e, &f, OUT_IF, T0 + 55) == XDP_PASS_, "IPv6 single HbH ext-hdr does not match HbH|DestOpts");

	/* ---- 2. RFC 5095 RH0, >6 ext headers, RFC 8200 §4.5 Frag + RFC 7112 split-header ---- */
	/* RH0 (NH=43, routing_type=0) -> fail-closed XDP_DROP */
	__u8 rh0_tcp[8 + 20] = {};
	rh0_tcp[0] = 6; rh0_tcp[1] = 0; rh0_tcp[2] = 0; /* routing type 0 (deprecated RFC 5095) */
	memcpy(rh0_tcp + 8, tcp20, sizeof(tcp20));
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 43, rh0_tcp, sizeof(rh0_tcp));
	CHECK(run(e, &f, OUT_IF, T0 + 60) == XDP_DROP_, "RFC 5095 IPv6 Routing Header Type 0 fail-closed DROP");

	/* 7 extension headers (HbH + 6 DestOpts) -> exceeds LAPIS_ACL_V6_EXT_MAX (6) -> fail-closed XDP_DROP */
	__u8 ext7_tcp[7 * 8 + 20] = {};
	for (int i = 0; i < 6; i++) { ext7_tcp[i * 8] = 60; ext7_tcp[i * 8 + 1] = 0; }
	ext7_tcp[6 * 8] = 6; ext7_tcp[6 * 8 + 1] = 0;
	memcpy(ext7_tcp + 7 * 8, tcp20, sizeof(tcp20));
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 0, ext7_tcp, sizeof(ext7_tcp));
	CHECK(run(e, &f, OUT_IF, T0 + 65) == XDP_DROP_, "IPv6 >6 extension headers fail-closed DROP");

	/* RFC 8200 §4.5 valid first-fragment UDP (NH=44, off=0, MF=1, full 8B UDP + 8B payload) -> PASS */
	__u8 frag_udp[8 + 16] = {};
	frag_udp[0] = 17; /* next = UDP */
	p16(frag_udp, 2, 0x0001); /* frag_off=0, MF=1 */
	p16(frag_udp, 8, 50000); p16(frag_udp, 10, 53); p16(frag_udp, 12, 16);
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 44, frag_udp, sizeof(frag_udp));
	CHECK(run(e, &f, OUT_IF, T0 + 70) == XDP_PASS_, "RFC 8200 valid IPv6 first-frag UDP passes without split");

	/* RFC 7112 split-header first-fragment TCP (NH=44, off=0, MF=1, only 12 B < 20 B TCP hdr) -> fail-closed XDP_DROP */
	__u8 frag_split_tcp[8 + 12] = {};
	frag_split_tcp[0] = 6; /* next = TCP */
	p16(frag_split_tcp, 2, 0x0001); /* frag_off=0, MF=1 */
	memcpy(frag_split_tcp + 8, tcp20, 12);
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 44, frag_split_tcp, sizeof(frag_split_tcp));
	CHECK(run(e, &f, OUT_IF, T0 + 75) == XDP_DROP_, "RFC 7112 IPv6 split-header first-frag TCP fail-closed DROP");

	/* RFC 7112 also requires the complete variable-length TCP header in fragment one. */
	__u8 frag_tcp_options[8 + 24] = {};
	frag_tcp_options[0] = 6;
	p16(frag_tcp_options, 2, 0x0001);
	memcpy(frag_tcp_options + 8, tcp20, sizeof(tcp20));
	frag_tcp_options[8 + 12] = 8U << 4; /* 32-byte TCP header, only 24 bytes in this fragment */
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 44,
	           frag_tcp_options, sizeof(frag_tcp_options));
	CHECK(run(e, &f, OUT_IF, T0 + 76) == XDP_DROP_,
	      "RFC 7112 IPv6 first fragment missing TCP options fails closed");

	/* ---- 3. IPv6 Egress ACL on TOPOLOGY_INLINE (bpf_dynptr_from_skb + bpf_dynptr_slice) ---- */
	unsigned lo_if = if_nametoindex("lo");
	CHECK(lo_if > 0, "resolve lo ifindex for IPv6 egress test");
	e->cfg.topology = TOPOLOGY_INLINE;
	e->cfg.outside_if = OUT_IF;
	e->cfg.inside_if = IN_IF;
	env_cfg_write(e); /* flips active slot to 1 */
	CHECK(!install_lpm_v6_slot(e, 1, l6k, l6m, 3), "install LPM v6 slot 1 for egress");
	struct lapis_ace ace_eg6 = {
		.acl_id = 12, .rule_idx = 30, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.dst_pfx_req = 1ULL << 0,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV6, .l4_proto = 17,
		.dport_min = 9999, .dport_max = 9999,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){LAPIS_ACL_MAX_COMPLEX + 0}, &ace_eg6, BPF_ANY),
	      "write IPv6 egress rule slot 1");
	struct lapis_acl_bind_key bk_eg6 = {
		.slot = 1, .dir = LAPIS_ACL_DIR_EGRESS, .hook = LAPIS_ACL_HOOK_TC,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = lo_if,
	};
	struct lapis_acl_bind bv_eg6 = {
		.acl_id = 12, .complex_off = 0, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_eg6, &bv_eg6, BPF_ANY), "bind IPv6 egress ACL on TOPOLOGY_INLINE");

	__u8 udp_drop[16] = {};
	p16(udp_drop, 0, 50000); p16(udp_drop, 2, 9999); p16(udp_drop, 4, 16);
	f_ipv6_raw(&f, MAC_N3, "2001:db9::10", "2001:db8:5::1", 17, udp_drop, sizeof(udp_drop));
	CHECK(run_egress_with_if(e, "lapis_egress_tc", &f, lo_if, T0 + 80) == TC_ACT_SHOT,
	      "TOPOLOGY_INLINE IPv6 lapis_egress_tc drops matching UDP:9999");
	if (expected_egress(e) == (__u32)TCX_NEXT) {
		CHECK(run_egress_with_if(e, "lapis_egress", &f, lo_if, T0 + 81) == TCX_DROP,
		      "TOPOLOGY_INLINE IPv6 lapis_egress drops matching UDP:9999");
	}
	p16(udp_drop, 2, 8888);
	f_ipv6_raw(&f, MAC_N3, "2001:db9::10", "2001:db8:5::1", 17, udp_drop, sizeof(udp_drop));
	CHECK(run_egress_with_if(e, "lapis_egress_tc", &f, lo_if, T0 + 82) == TC_ACT_PIPE,
	      "TOPOLOGY_INLINE IPv6 lapis_egress_tc passes non-matching UDP:8888");
	if (expected_egress(e) == (__u32)TCX_NEXT) {
		CHECK(run_egress_with_if(e, "lapis_egress", &f, lo_if, T0 + 83) == (__u32)TCX_NEXT,
		      "TOPOLOGY_INLINE IPv6 lapis_egress passes non-matching UDP:8888");
	}
	CHECK(read_acl_stat(e, 1, 30).matched_packets >= 1, "IPv6 egress ACL records acl_stats on slot 1");
	env_free(e);
}

struct acl_log_cap {
	int count;
	struct lapis_acl_log_event last;
};

static int acl_log_rb_cb(void *ctx, void *data, size_t len)
{
	struct acl_log_cap *cap = ctx;
	if (len >= sizeof(struct lapis_ev_hdr)) {
		const struct lapis_ev_hdr *h = data;
		if (h->version == LAPIS_SCHEMA_VERSION && h->type == EV_ACL_LOG && len >= sizeof(struct lapis_acl_log_event)) {
			cap->count++;
			memcpy(&cap->last, data, sizeof(cap->last));
		}
	}
	return 0;
}

static void t_acl_subgate_2_1(void)
{
	/* ---- 1. acl_ext_match: MPLS, PBB I-SID, QinQ/PCP/ftype, non-CIDR mask, ICMP code, TCP win/doff, pkt_len ---- */
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f;
	int fd_bind = mapfd(e->o, "acl_bind_map");
	int fd_comp = mapfd(e->o, "acl_complex_rules");
	int fd_ext  = mapfd(e->o, "acl_ext_match");
	int fd_mt   = mapfd(e->o, "acl_meters");
	int fd_ev   = mapfd(e->o, "events");

	/* Rule 0 (ext 0): MPLS label 1000..1010 -> DROP */
	struct lapis_ace_ext ext0 = {
		.flags = LAPIS_EXT_F_MPLS_LABEL,
		.mpls_label_min = 1000, .mpls_label_max = 1010,
	};
	struct lapis_ace ace_mpls = {
		.acl_id = 21, .rule_idx = 0, .seq = 10, .ext_idx = 0,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
	};
	/* Rule 1 (ext 1): PBB I-SID 0x12345 -> DROP */
	struct lapis_ace_ext ext1 = {
		.flags = LAPIS_EXT_F_ISID,
		.isid_min = 0x12345, .isid_max = 0x12345,
	};
	struct lapis_ace ace_pbb = {
		.acl_id = 21, .rule_idx = 1, .seq = 20, .ext_idx = 1,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
	};
	/* Rule 2 (ext 2): QinQ inner VLAN 200 + PCP 5 + ftype=3 (qinq) -> DROP */
	struct lapis_ace_ext ext2 = {
		.flags = LAPIS_EXT_F_INNER_VLAN | LAPIS_EXT_F_VLAN_PCP | LAPIS_EXT_F_VLAN_FTYPE,
		.inner_vlan_min = 200, .inner_vlan_max = 200,
		.vlan_pcp = 5, .vlan_frame_type = 3,
	};
	struct lapis_ace ace_qinq = {
		.acl_id = 21, .rule_idx = 2, .seq = 30, .ext_idx = 2,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
	};
	/* Rule 3 (ext 3): non-CIDR IPv4 src mask (255.0.0.255 matching 8.x.y.77) + TCP win 4096..8192 + doff 5..5 -> DROP */
	struct lapis_ace_ext ext3 = {
		.flags = LAPIS_EXT_F_SRC4_MASK | LAPIS_EXT_F_TCP_WIN | LAPIS_EXT_F_TCP_DOFF,
		.src4_val = ip4("8.0.0.77"), .src4_mask = ip4("255.0.0.255"),
		.tcp_win_min = 4096, .tcp_win_max = 8192,
		.tcp_doff_min = 5, .tcp_doff_max = 5,
	};
	struct lapis_ace ace_nc = {
		.acl_id = 21, .rule_idx = 3, .seq = 40, .ext_idx = 3,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
	};
	/* Rule 4 (ext 4): ICMPv4 code 3 + pkt_len 60..120 -> DROP */
	struct lapis_ace_ext ext4 = {
		.flags = LAPIS_EXT_F_ICMP_CODE | LAPIS_EXT_F_PKT_LEN,
		.icmp_code = 3, .pkt_len_min = 60, .pkt_len_max = 120,
	};
	struct lapis_ace ace_icmp = {
		.acl_id = 21, .rule_idx = 4, .seq = 50, .ext_idx = 4,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 1,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
	};
	CHECK(!bpf_map_update_elem(fd_ext, &(__u32){0}, &ext0, BPF_ANY) &&
	      !bpf_map_update_elem(fd_ext, &(__u32){1}, &ext1, BPF_ANY) &&
	      !bpf_map_update_elem(fd_ext, &(__u32){2}, &ext2, BPF_ANY) &&
	      !bpf_map_update_elem(fd_ext, &(__u32){3}, &ext3, BPF_ANY) &&
	      !bpf_map_update_elem(fd_ext, &(__u32){4}, &ext4, BPF_ANY), "write acl_ext_match[0..4]");
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){0}, &ace_mpls, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){1}, &ace_pbb, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){2}, &ace_qinq, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){3}, &ace_nc, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){4}, &ace_icmp, BPF_ANY), "write ext complex rules");

	struct lapis_acl_bind_key bk = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv = {
		.acl_id = 21, .complex_off = 0, .ncomplex = 5,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind Sub-Gate 2.1 ext ACL");

	/* MPLS frame (label=1005, BoS=1, TTL=64) wrapping valid IPv4 header -> DROP; label=2000 -> PASS */
	memset(&f, 0, sizeof(f));
	memcpy(f.b, MAC_N3, 6); memcpy(f.b + 6, MAC_N1, 6);
	p16(f.b, 12, 0x8847);
	__u32 lse_hit = htonl((1005U << 12) | (1U << 8) | 64U);
	memcpy(f.b + 14, &lse_hit, 4);
	f.b[18] = 0x45; p16(f.b, 20, 40); f.b[26] = 64; f.b[27] = 17;
	p16(f.b, 38, 1000); p16(f.b, 40, 9000); p16(f.b, 42, 20);
	f.n = 60;
	CHECK(run(e, &f, OUT_IF, T0 + 10) == XDP_DROP_, "acl_ext_match MPLS label 1005 drops");
	__u32 lse_miss = htonl((2000U << 12) | (1U << 8) | 64U);
	memcpy(f.b + 14, &lse_miss, 4);
	CHECK(run(e, &f, OUT_IF, T0 + 11) == XDP_PASS_, "acl_ext_match MPLS label 2000 passes");

	/* PBB 802.1ah frame (0x88E7, I-SID=0x12345, C-MACs, 0x0800 IPv4) -> DROP; I-SID=0x54321 -> PASS */
	memset(&f, 0, sizeof(f));
	memcpy(f.b, MAC_N3, 6); memcpy(f.b + 6, MAC_N1, 6);
	p16(f.b, 12, 0x88E7);
	__u32 itag_hit = htonl(0x00012345U);
	memcpy(f.b + 14, &itag_hit, 4);
	memcpy(f.b + 18, MAC_N3, 6); memcpy(f.b + 24, MAC_N1, 6);
	p16(f.b, 30, 0x0800);
	f.b[32] = 0x45; p16(f.b, 34, 28); f.b[40] = 64; f.b[41] = 17;
	p16(f.b, 52, 1000); p16(f.b, 54, 9000); p16(f.b, 56, 8);
	f.n = 60;
	CHECK(run(e, &f, OUT_IF, T0 + 12) == XDP_DROP_, "acl_ext_match PBB I-SID 0x12345 drops");
	__u32 itag_miss = htonl(0x00054321U);
	memcpy(f.b + 14, &itag_miss, 4);
	CHECK(run(e, &f, OUT_IF, T0 + 13) == XDP_PASS_, "acl_ext_match PBB I-SID 0x54321 passes");

	/* QinQ (0x88A8 outer VID=100 PCP=5 + 0x8100 inner VID=200 + 0x0800 IPv4/TCP) -> DROP; inner VID=201 -> PASS */
	memset(&f, 0, sizeof(f));
	memcpy(f.b, MAC_N3, 6); memcpy(f.b + 6, MAC_N1, 6);
	p16(f.b, 12, 0x88A8); p16(f.b, 14, (5U << 13) | 100U);
	p16(f.b, 16, 0x8100); p16(f.b, 18, 200U);
	p16(f.b, 20, 0x0800);
	f.b[22] = 0x45; p16(f.b, 24, 40); f.b[30] = 64; f.b[31] = 6;
	__u32 qsrc = ip4("8.8.8.9"), qdst = PROT;
	memcpy(f.b + 34, &qsrc, 4); memcpy(f.b + 38, &qdst, 4);
	p16(f.b, 42, 40000); p16(f.b, 44, 80); f.b[54] = 0x50; f.b[55] = 0x10;
	f.n = 62;
	CHECK(run(e, &f, OUT_IF, T0 + 14) == XDP_DROP_ && read_acl_stat(e, 0, 2).matched_packets == 1,
	      "acl_ext_match QinQ inner VID=200 PCP=5 drops");
	p16(f.b, 18, 201U);
	CHECK(run(e, &f, OUT_IF, T0 + 15) == XDP_PASS_ && read_acl_stat(e, 0, 2).matched_packets == 1,
	      "acl_ext_match QinQ inner VID=201 passes");

	/* Non-CIDR IPv4 mask (8.51.100.77 non-bogon) + TCP win/doff */
	f_tcp(&f, ip4("8.51.100.77"), PROT, 43000, 80, 0x10, 1, 1, MAC_N1);
	p16(f.b, 14 + 20 + 14, 6000); /* TCP window = 6000 in [4096..8192] */
	CHECK(run(e, &f, OUT_IF, T0 + 16) == XDP_DROP_ && read_acl_stat(e, 0, 3).matched_packets == 1,
	      "acl_ext_match non-CIDR v4 + TCP win/doff drops");
	p16(f.b, 14 + 20 + 14, 1024); /* TCP window = 1024 outside [4096..8192] */
	CHECK(run(e, &f, OUT_IF, T0 + 17) == XDP_PASS_ && read_acl_stat(e, 0, 3).matched_packets == 1,
	      "acl_ext_match TCP win outside range passes");

	/* ICMPv4 code 3 + pkt_len in [60..120] */
	f_icmp(&f, ip4("8.8.8.9"), PROT, 3, 3, 1, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 18) == XDP_DROP_ && read_acl_stat(e, 0, 4).matched_packets == 1,
	      "acl_ext_match ICMP code=3 + pkt_len drops");

	/* Valid L3_ARP with active ACL under F_ENFORCE MUST NOT be fail-closed dropped! */
	f_arp(&f, 1, MAC_N1, MAC_N1, ip4("192.168.10.2"), PROT);
	CHECK(run(e, &f, OUT_IF, T0 + 19) == XDP_PASS_, "Valid L3_ARP passes with active ACL under F_ENFORCE");

	/* Truncated malformed IPv4 frame (14B eth + 10B < 20B IPv4 hdr) MUST fail-closed DROP! */
	memset(&f, 0, sizeof(f));
	memcpy(f.b, MAC_N3, 6); memcpy(f.b + 6, MAC_N1, 6);
	p16(f.b, 12, 0x0800); f.b[14] = 0x45; f.n = 24;
	CHECK(run(e, &f, OUT_IF, T0 + 20) == XDP_DROP_, "Truncated malformed IPv4 frame fail-closed DROP under ACL");
	env_free(e);

	/* ---- 2. acl_frag_cache: TINY guard BEFORE cache, stage isolation, 32-bit IPv6 Frag ID, gen_id, rl_mode ---- */
	e = env_new(OBJ, 0, 0);
	fd_bind = mapfd(e->o, "acl_bind_map");
	fd_comp = mapfd(e->o, "acl_complex_rules");
	fd_mt   = mapfd(e->o, "acl_meters");

	/* PRE_DDOS Rule 0: UDP dport=5353 -> PERMIT_BYPASS with pps rate-limit (burst=2: tau=(2-1)*T, T=1s) */
	struct lapis_ace ace_frag_rl = {
		.acl_id = 22, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.rl_mode = 2,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
		.dport_min = 5353, .dport_max = 5353,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	struct lapis_acl_meters mt_rl = { .rl_tat_ns = 0, .rl_T_ns = L_NS, .rl_tau_ns = L_NS };
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){0}, &ace_frag_rl, BPF_ANY) &&
	      !bpf_map_update_elem(fd_mt, &(__u32){0}, &mt_rl, BPF_ANY), "write frag RL rule + meter");

	/* Also bind POST_DDOS stage=1 def_act=DROP to verify stage=0 vs stage=1 frag cache isolation */
	bk = (struct lapis_acl_bind_key){
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	bv = (struct lapis_acl_bind){
		.acl_id = 22, .complex_off = 0, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	struct lapis_acl_bind_key bk_s1 = bk; bk_s1.stage = LAPIS_ACL_STAGE_POST_DDOS;
	struct lapis_acl_bind bv_s1 = {
		.acl_id = 23, .complex_off = 1, .ncomplex = 0,
		.def_act = LAPIS_ACL_ACT_DROP, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY) &&
	      !bpf_map_update_elem(fd_bind, &bk_s1, &bv_s1, BPF_ANY), "bind stage 0 + stage 1");

	/* First fragment (ip_id=0x4242, off=0, MF=1) to UDP:5353 -> PERMIT_BYPASS (admitted, cached in stage=0) */
	f_udp(&f, ip4("8.8.8.9"), PROT, 44000, 5353, 24, MAC_N1);
	p16(f.b, 18, 0x4242); /* IPv4 ID */
	p16(f.b, 20, 0x2000); /* MF=1, off=0 */
	CHECK(run(e, &f, OUT_IF, T0 + 100) == XDP_PASS_, "frag cache: first frag matches PERMIT_BYPASS + caches");

	/* Valid 2nd fragment (same ip_id=0x4242, off=4, MF=0) -> hits cache + RL (burst=2: tat-now=1s <= tau=1s -> PASS) */
	p16(f.b, 20, 0x0004); /* MF=0, off=4 (32B) */
	CHECK(run(e, &f, OUT_IF, T0 + 100) == XDP_PASS_, "frag cache: 2nd frag hits cached PERMIT_BYPASS within RL burst");

	/* 3rd fragment at same timestamp -> hits frag cache, exceeds RL -> XDP_DROP & rl_drops++! */
	CHECK(run(e, &f, OUT_IF, T0 + 100) == XDP_DROP_, "frag cache: 3rd frag exceeds GCRA RL -> DROP");
	CHECK(read_acl_stat(e, 0, 0).rl_drops >= 1, "frag cache hit increments rl_drops on RL exceed");

	/* CRITICAL GUARD: Tiny/overlapping TCP fragment (off=1 -> TINY) AFTER TCP ff cached PERMIT_BYPASS!
	 * Guard MUST run BEFORE frag_cache lookup -> XDP_DROP! */
	struct lapis_ace ace_tcp_frag = {
		.acl_id = 22, .rule_idx = 2, .seq = 15, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6,
		.dport_min = 443, .dport_max = 443,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){1}, &ace_tcp_frag, BPF_ANY), "write tcp frag bypass rule");
	bv.ncomplex = 2;
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "update stage 0 ncomplex=2 for tcp frag");
	f_tcp(&f, ip4("8.8.8.9"), PROT, 44000, 443, 0x02, 1, 0, MAC_N1);
	p16(f.b, 16, 44); f.n = 58; /* RFC 791 (M2): non-final frag payload must be 8B-aligned (24B) */
	p16(f.b, 18, 0x4343);
	p16(f.b, 20, 0x2000); /* TCP ff (MF=1, off=0) -> cached PERMIT_BYPASS! */
	CHECK(run(e, &f, OUT_IF, T0 + 3ULL * L_NS) == XDP_PASS_, "TCP ff cached PERMIT_BYPASS");
	p16(f.b, 20, 0x2001); /* TCP MF=1, off=1 -> LAPIS_FRAG_TINY! */
	CHECK(run(e, &f, OUT_IF, T0 + 3ULL * L_NS + 10) == XDP_DROP_, "TINY TCP frag blocked BEFORE frag_cache lookup even after ff cached PERMIT_BYPASS");

	/* Stage isolation: ff to UDP:8888 (unmatched in stage=0 -> default PERMIT_INSPECT cached in stage=0, then DROP in stage=1 def_act=DROP).
	 * 2nd frag MUST NOT pass stage=1 using stage=0's cached PERMIT_INSPECT! */
	f_udp(&f, ip4("8.8.8.9"), PROT, 44001, 8888, 24, MAC_N1);
	p16(f.b, 18, 0x5151);
	p16(f.b, 20, 0x2000); /* ff */
	CHECK(run(e, &f, OUT_IF, T0 + 4ULL * L_NS) == XDP_DROP_, "stage isolation: ff passes stage=0 default, drops at stage=1");
	p16(f.b, 20, 0x0004); /* 2nd frag */
	CHECK(run(e, &f, OUT_IF, T0 + 4ULL * L_NS + 10) == XDP_DROP_, "stage isolation: 2nd frag hits stage=0 PERMIT_INSPECT then drops at stage=1");

	/* 32-bit IPv6 Frag ID isolation: 0x12345678 vs 0x99995678 (same low 16 bits!) */
	struct lapis_ace ace_v6f = {
		.acl_id = 22, .rule_idx = 1, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV6, .l4_proto = 17,
		.dport_min = 5353, .dport_max = 5353,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){2}, &ace_v6f, BPF_ANY), "write v6 frag rule");
	bv.ncomplex = 3;
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "update stage 0 ncomplex=3");
	__u8 v6f1[8 + 16] = {};
	v6f1[0] = 17; p16(v6f1, 2, 0x0001); /* off=0, MF=1 */
	__u32 id_a = htonl(0x12345678U), id_b = htonl(0x99995678U);
	memcpy(v6f1 + 4, &id_a, 4);
	p16(v6f1, 8, 50000); p16(v6f1, 10, 5353); p16(v6f1, 12, 16);
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 44, v6f1, sizeof(v6f1));
	CHECK(run(e, &f, OUT_IF, T0 + 5ULL * L_NS) == XDP_PASS_, "IPv6 32-bit Frag ID 0x12345678 ff cached");
	/* 2nd frag with SAME 32-bit ID 0x12345678 -> hits cache -> PASS */
	p16(v6f1, 2, 0x0010); /* off=2 (16B), MF=0 */
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 44, v6f1, sizeof(v6f1));
	CHECK(run(e, &f, OUT_IF, T0 + 5ULL * L_NS + 10) == XDP_PASS_, "IPv6 32-bit Frag ID 0x12345678 2nd frag hits cache");
	/* 2nd frag with DIFFERENT high 16 bits 0x99995678 -> MUST MISS cache -> frag_miss_act DROP! */
	memcpy(v6f1 + 4, &id_b, 4);
	f_ipv6_raw(&f, MAC_N1, "2001:db9::1", "2001:db8:ffff::1", 44, v6f1, sizeof(v6f1));
	CHECK(run(e, &f, OUT_IF, T0 + 5ULL * L_NS + 20) == XDP_DROP_, "IPv6 32-bit Frag ID 0x99995678 does NOT collide with 0x12345678");
	env_free(e);

	/* ---- 3. payload-match (L4 anchor, match/not/any, near-tail, ISF&&!FF guard) + bps RL + EV_ACL_LOG + Observe ---- */
	e = env_new(OBJ, 0, 0);
	fd_bind = mapfd(e->o, "acl_bind_map");
	fd_comp = mapfd(e->o, "acl_complex_rules");
	fd_mt   = mapfd(e->o, "acl_meters");
	fd_ev   = mapfd(e->o, "events");

	struct acl_log_cap cap = {};
	struct ring_buffer *rb = ring_buffer__new(fd_ev, acl_log_rb_cb, &cap, NULL);
	CHECK(rb != NULL, "create ring_buffer for EV_ACL_LOG");

	/* Rule 0: L4 offset+8 matches "DEAD" (0xDE,0xAD,0xBE,0xEF) -> DROP + log_mode=1 log_id=0xCAFE */
	struct lapis_ace ace_pay_m = {
		.acl_id = 24, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.log_mode = 1, .log_id = 0xCAFE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
		.pay_anchor = 2, .pay_off = 8, .pay_len = 4,
		.op_flags = LAPIS_ACE_MAKE_OP(LAPIS_PAY_OP_MATCH, LAPIS_FRAG_OP_MASK),
		.pay_pat  = { 0xDE, 0xAD, 0xBE, 0xEF },
		.pay_mask = { 0xFF, 0xFF, 0xFF, 0xFF },
	};
	/* Rule 1: L4 offset+8 NOT "SAFE" on dport=7777 -> DROP (tests NOT + non-initial frag guard!) */
	struct lapis_ace ace_pay_not = {
		.acl_id = 24, .rule_idx = 1, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
		.dport_min = 7777, .dport_max = 7777,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
		.pay_anchor = 2, .pay_off = 8, .pay_len = 4,
		.op_flags = LAPIS_ACE_MAKE_OP(LAPIS_PAY_OP_NOT, LAPIS_FRAG_OP_MASK),
		.pay_pat  = { 'S', 'A', 'F', 'E' },
		.pay_mask = { 0xFF, 0xFF, 0xFF, 0xFF },
	};
	/* Rule 2: bps Q12 rate-limit on UDP dport=8888 (100 B/s, burst=100 B) */
	struct lapis_ace ace_bps = {
		.acl_id = 24, .rule_idx = 2, .seq = 30, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.rl_mode = 1, .log_mode = 1, .log_id = 0xBEEF,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
		.dport_min = 8888, .dport_max = 8888,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	struct lapis_acl_meters mt_bps = {
		.rl_tat_ns = 0,
		.rl_T_ns = ((__u64)L_NS << LAPIS_ACL_RL_BPS_SHIFT) / 100ULL,
		.rl_tau_ns = L_NS, /* 100 B burst */
	};
	/* Rule 3 (seq=25): PERMIT_BYPASS fallback for UDP:7777 so non-matching NOT packets aren't dropped by UDP DefDrop */
	struct lapis_ace ace_7777_ok = {
		.acl_id = 24, .rule_idx = 3, .seq = 25, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 17,
		.dport_min = 7777, .dport_max = 7777,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){0}, &ace_pay_m, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){1}, &ace_pay_not, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){2}, &ace_bps, BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){3}, &ace_7777_ok, BPF_ANY) &&
	      !bpf_map_update_elem(fd_mt, &(__u32){2}, &mt_bps, BPF_ANY), "write payload + bps RL rules");

	bk = (struct lapis_acl_bind_key){
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	bv = (struct lapis_acl_bind){
		.acl_id = 24, .complex_off = 0, .ncomplex = 4,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind payload+RL+log ACL");

	/* Near-tail payload test: UDP with only 8B payload (total 14+20+8+8 = 50B -> start+32 > 50, uses bpf_dynptr_read!) */
	f_udp(&f, ip4("8.8.8.9"), PROT, 45000, 9000, 8, MAC_N1);
	f.b[14 + 20 + 8 + 0] = 0xDE; f.b[14 + 20 + 8 + 1] = 0xAD;
	f.b[14 + 20 + 8 + 2] = 0xBE; f.b[14 + 20 + 8 + 3] = 0xEF;
	CHECK(run(e, &f, OUT_IF, T0 + 1000) == XDP_DROP_, "payload-match near-tail bpf_dynptr_read matches DEADBEEF -> DROP");
	if (rb) ring_buffer__consume(rb);
	CHECK(cap.count >= 1 && cap.last.version == LAPIS_SCHEMA_VERSION && cap.last.type == EV_ACL_LOG &&
	      cap.last.log_id == 0xCAFE && cap.last.enforced == 1 && cap.last.action == LAPIS_ACL_ACT_DROP,
	      "EV_ACL_LOG 96B emitted on Enforce DROP (count=%d log_id=%x enforced=%u)",
	      cap.count, cap.last.log_id, (unsigned)cap.last.enforced);

	/* Payload NOT test: "SAFE" passes, "XXXX" drops, short packet (<4B payload) MUST NOT match even for NOT! */
	f_udp(&f, ip4("8.8.8.9"), PROT, 45001, 7777, 8, MAC_N1);
	memcpy(f.b + 14 + 20 + 8, "SAFE", 4);
	CHECK(run(e, &f, OUT_IF, T0 + 1100) == XDP_PASS_, "payload-match NOT passes when pattern matches SAFE");
	memcpy(f.b + 14 + 20 + 8, "XXXX", 4);
	CHECK(run(e, &f, OUT_IF, T0 + 1200) == XDP_DROP_, "payload-match NOT drops when pattern differs");
	f_udp(&f, ip4("8.8.8.9"), PROT, 45001, 7777, 2, MAC_N1); /* only 2B payload < 4B pay_len */
	CHECK(run(e, &f, OUT_IF, T0 + 1300) == XDP_PASS_, "payload-match NOT returns FALSE on short packet (no inversion)");

	/* Q12 bps rate-limit test: 100B/s burst=100B; 80B pkt #1 PASS (80B<=100B), #2 DROP (160B>100B, check-after-add). */
	f_udp(&f, ip4("8.8.8.9"), PROT, 45002, 8888, 38, MAC_N1); /* 14+20+8+38 = 80B wire */
	CHECK(run(e, &f, OUT_IF, T0 + 2000) == XDP_PASS_, "Q12 bps RL pkt #1 admitted (80B <= 100B burst)");
	CHECK(run(e, &f, OUT_IF, T0 + 2000) == XDP_DROP_, "Q12 bps RL pkt #2 strictly dropped (160B > 100B, no +1 MTU overshoot)");
	CHECK(read_acl_stat(e, 0, 2).rl_drops >= 1,
	      "Q12 bps RL drops burst excess and increments rl_drops");

	/* Observe mode Pre-Action Invariance: PERMIT_BYPASS MUST NOT bypass DDoS/ML, and EV_ACL_LOG has enforced=0 */
	e->cfg.flags &= ~F_ENFORCE;
	env_cfg_write(e); /* flips to slot 1 */
	struct lapis_ace ace_obs = ace_bps;
	ace_obs.rl_mode = 0; ace_obs.log_id = 0x0B5E;
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){LAPIS_ACL_MAX_COMPLEX + 0}, &ace_obs, BPF_ANY), "write obs rule slot 1");
	bk.slot = 1; bv.ncomplex = 1;
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind obs slot 1");
	__u64 obs_udp_before = sum_macro_obs_pkts(e, 1, C_UDP);
	cap.count = 0;
	f_udp(&f, ip4("8.8.8.9"), PROT, 45003, 8888, 20, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 3ULL * L_NS) == XDP_PASS_, "Observe mode PERMIT_BYPASS returns PASS");
	CHECK(sum_macro_obs_pkts(e, 1, C_UDP) > obs_udp_before,
	      "Observe mode Pre-Action Invariance: PERMIT_BYPASS does NOT bypass macro_obs_bank/DDoS");
	if (rb) ring_buffer__consume(rb);
	CHECK(cap.count >= 1 && cap.last.log_id == 0x0B5E && cap.last.enforced == 0,
	      "Observe mode emits EV_ACL_LOG with enforced=0");

	if (rb) ring_buffer__free(rb);
	env_free(e);
}

static int install_ep_v4_slot(struct env *e, __u32 slot,
                              const struct lapis_acl_lpm_v4_key *keys,
                              const struct lapis_acl_ep_val *vals, unsigned count)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = BPF_F_NO_PREALLOC);
	int inner = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "t_acl_ep4",
	                           sizeof(struct lapis_acl_lpm_v4_key), sizeof(struct lapis_acl_ep_val),
	                           LAPIS_ACL_MAX_EP_V4, &opts);
	if (inner < 0) return -1;
	for (unsigned i = 0; i < count; i++) {
		if (bpf_map_update_elem(inner, &keys[i], &vals[i], BPF_ANY)) {
			close(inner);
			return -1;
		}
	}
	__u32 fd = (__u32)inner;
	int rc = bpf_map_update_elem(mapfd(e->o, "acl_ep_v4_slots"), &slot, &fd, BPF_ANY);
	close(inner);
	return rc;
}

static void t_acl_subgate_2_2(void)
{
	/* ---- 1. UCL Endpoint Group (O(1) 72B TSS + TTL), AuxHash (MAC/EP_APP/ICMP_TC), Native CT, Schedule ---- */
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f;
	int fd_bind = mapfd(e->o, "acl_bind_map");
	int fd_bmp  = mapfd(e->o, "acl_bmp_pool");
	int fd_tup  = mapfd(e->o, "acl_tuples");
	int fd_comp = mapfd(e->o, "acl_complex_rules");
	int fd_aux  = mapfd(e->o, "acl_aux_hash");
	int fd_flow = mapfd(e->o, "tcp_flow");
	int fd_echo = mapfd(e->o, "icmp_echo");

	/* Install EP v4: 8.8.8.9/32 -> user_grp bit 2 with TTL = T0 + 1000 */
	struct lapis_acl_lpm_v4_key epk = { .prefixlen = 32, .ip4 = ip4("8.8.8.9") };
	struct lapis_acl_ep_val epv = { .user_grp_mask = 1ULL << 2, .dev_grp_mask = 0, .exp_ns = T0 + 1000 };
	CHECK(!install_ep_v4_slot(e, 0, &epk, &epv, 1), "install acl_ep_v4_slots[0]");

	/* TSS Rule 0 (72B UCL tuple!): src_user_grp bit 2 -> DROP */
	struct lapis_acl_tuple_def td = {
		.acl_id = 30, .tuple_id = 0,
		.field_mask = LAPIS_TUPLE_F_L3_PROTO | LAPIS_TUPLE_F_SRC_UGRP,
		.src_user_grp_bit = 1ULL << 2,
	};
	struct lapis_acl_tss_key tk = {
		.acl_id = 30, .tuple_id = 0, .l3_proto = LAPIS_L3_IPV4,
		.src_user_grp_val = 1ULL << 2,
	};
	struct lapis_ace ace_ugrp = {
		.acl_id = 30, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.src_user_grp_req = 1ULL << 2,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .match_flags = LAPIS_ACE_F_L3_PROTO,
	};
	CHECK(!bpf_map_update_elem(fd_tup, &(__u32){0}, &td, BPF_ANY) &&
	      !install_tss_slot(e, 0, &tk, &ace_ugrp, 1), "install 72B UCL TSS rule");

	/* AuxHash entries:
	 *  - MAC_SET: MAC_N2 -> bit 3
	 *  - EP_APP: (IPv4, UDP, port=443, PROT) -> bit 5
	 *  - ICMP_TC: (IPv4, type=3, code=4) -> bit 7
	 */
	struct lapis_acl_aux_key ak = {};
	struct lapis_acl_aux_val av = {};
	ak.slot = 0; ak.kind = LAPIS_AUX_MAC_SET; memcpy(ak.data, MAC_N2, 6);
	av.mask0 = 1ULL << 3;
	CHECK(!bpf_map_update_elem(fd_aux, &ak, &av, BPF_ANY), "insert AUX MAC_SET");

	memset(&ak, 0, sizeof(ak)); memset(&av, 0, sizeof(av));
	ak.slot = 0; ak.kind = LAPIS_AUX_EP_APP; ak.l3_proto = LAPIS_L3_IPV4; ak.l4_proto = 17; ak.port = 443;
	__u32 prot_ip = PROT; memcpy(ak.data, &prot_ip, 4);
	av.mask0 = 1ULL << 5;
	CHECK(!bpf_map_update_elem(fd_aux, &ak, &av, BPF_ANY), "insert AUX EP_APP");

	memset(&ak, 0, sizeof(ak)); memset(&av, 0, sizeof(av));
	ak.slot = 0; ak.kind = LAPIS_AUX_ICMP_TC; ak.l3_proto = LAPIS_L3_IPV4; ak.l4_proto = 3; ak.port = 4;
	av.mask0 = 1ULL << 7;
	CHECK(!bpf_map_update_elem(fd_aux, &ak, &av, BPF_ANY), "insert AUX ICMP_TC");

	/* Complex rules:
	 *  Rule 1 (seq=20): smac_set bit 3 -> DROP
	 *  Rule 2 (seq=30): app_grp bit 5 -> DROP
	 *  Rule 3 (seq=40): icmp_set bit 7 -> DROP
	 *  Rule 4 (seq=50): ct=ESTABLISHED -> PERMIT_BYPASS
	 *  Rule 5 (seq=60): ct=INVALID -> DROP
	 *  Rule 6 (seq=70): sched_mask bit 4 + dport=8080 -> DROP
	 */
	struct lapis_ace c_rules[7] = {
		{ .acl_id = 30, .rule_idx = 1, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .smac_set_req = 1ULL << 3, .action = LAPIS_ACL_ACT_DROP,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE },
		{ .acl_id = 30, .rule_idx = 2, .seq = 30, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .app_grp_req = 1ULL << 5, .action = LAPIS_ACL_ACT_DROP,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE },
		{ .acl_id = 30, .rule_idx = 3, .seq = 40, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .icmp_set_req = 1ULL << 7, .action = LAPIS_ACL_ACT_DROP,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE },
		{ .acl_id = 30, .rule_idx = 8, .seq = 45, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_PERMIT_BYPASS,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV4, .l4_proto = 1, .icmp_type = 3,
		  .match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_ICMP_TYPE },
		{ .acl_id = 30, .rule_idx = 4, .seq = 50, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .ct_req = LAPIS_CT_ESTABLISHED, .action = LAPIS_ACL_ACT_PERMIT_BYPASS,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE },
		{ .acl_id = 30, .rule_idx = 5, .seq = 60, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .ct_req = LAPIS_CT_INVALID, .action = LAPIS_ACL_ACT_DROP,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE },
		{ .acl_id = 30, .rule_idx = 6, .seq = 70, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .sched_mask = 1ULL << 4, .action = LAPIS_ACL_ACT_DROP,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .dport_min = 8080, .dport_max = 8080,
		  .match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG },
	};
	for (__u32 i = 0; i < 7; i++)
		CHECK(!bpf_map_update_elem(fd_comp, &i, &c_rules[i], BPF_ANY), "write subgate 2.2 rule %u", i);

	struct lapis_acl_bind_key bk = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv = {
		.acl_id = 30, .tuple_off = 0, .ntuples = 1, .complex_off = 0, .ncomplex = 7,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind subgate 2.2 ACL");

	/* A. Endpoint Group TSS hit before TTL expiry, miss after TTL expiry */
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41000, 80, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 500) == XDP_DROP_ && read_acl_stat(e, 0, 0).matched_packets == 1,
	      "EP v4 UCL TSS drops while RADIUS TTL valid");
	CHECK(run(e, &f, OUT_IF, T0 + 1500) == XDP_PASS_ && read_acl_stat(e, 0, 0).matched_packets == 1,
	      "EP v4 UCL TSS ignores expired TTL (CLOCK_MONOTONIC)");

	/* B. AuxHash MAC_SET */
	f_tcp(&f, ip4("8.8.4.4"), PROT, 41001, 80, 0x02, 1, 0, MAC_N2);
	CHECK(run(e, &f, OUT_IF, T0 + 2000) == XDP_DROP_ && read_acl_stat(e, 0, 1).matched_packets == 1,
	      "AuxHash MAC_SET drops matching SMAC");

	/* C. AuxHash EP_APP ingress */
	f_udp(&f, ip4("8.8.4.4"), PROT, 41002, 443, 16, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2100) == XDP_DROP_ && read_acl_stat(e, 0, 2).matched_packets == 1,
	      "AuxHash EP_APP drops matching ingress (dst,dport)");

	/* D. AuxHash ICMP_TC */
	f_icmp(&f, ip4("8.8.4.4"), PROT, 3, 4, 1, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2200) == XDP_DROP_ && read_acl_stat(e, 0, 3).matched_packets == 1,
	      "AuxHash ICMP_TC drops matching (type=3,code=4)");
	f_icmp(&f, ip4("8.8.4.4"), PROT, 3, 1, 1, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2210) == XDP_PASS_ && read_acl_stat(e, 0, 3).matched_packets == 1,
	      "AuxHash ICMP_TC passes non-matching (type=3,code=1)");

	/* E. Native CT: unsolicited TCP ACK -> INVALID -> DROP; active tcp_flow -> ESTABLISHED -> PERMIT_BYPASS */
	f_tcp(&f, ip4("8.8.4.4"), PROT, 42000, 443, 0x10, 10, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2300) == XDP_DROP_ && read_acl_stat(e, 0, 5).matched_packets == 1,
	      "Native CT classifies unsolicited TCP ACK as INVALID -> DROP");
	struct hs_key hk = { .cip = ip4("8.8.4.4"), .sip = PROT, .cport = 42000, .sport = 443 };
	struct flow_ent fe = { .exp_ns = (T0 + 10ULL * L_NS) | FLOW_PASSIVE_BIT };
	CHECK(!bpf_map_update_elem(fd_flow, &hk, &fe, BPF_ANY), "insert native tcp_flow");
	CHECK(run(e, &f, OUT_IF, T0 + 2400) == XDP_PASS_ && read_acl_stat(e, 0, 4).matched_packets == 1,
	      "Native CT classifies active tcp_flow as ESTABLISHED -> PERMIT_BYPASS");

	/* Native CT ICMP Echo Reply: no icmp_echo -> INVALID -> DROP; active icmp_echo -> ESTABLISHED -> PERMIT_BYPASS */
	f_icmp(&f, ip4("8.8.4.4"), PROT, 0, 0, 0x1234, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2500) == XDP_DROP_ && read_acl_stat(e, 0, 5).matched_packets == 2,
	      "Native CT classifies unsolicited ICMP Echo Reply as INVALID -> DROP");
	struct echo_key ek = { .remote = ip4("8.8.4.4"), .local = PROT, .id = 0x1234, .seq = 1 };
	struct exp_ent ee = { .exp_ns = T0 + 10ULL * L_NS };
	CHECK(!bpf_map_update_elem(fd_echo, &ek, &ee, BPF_ANY), "insert native icmp_echo");
	CHECK(run(e, &f, OUT_IF, T0 + 2600) == XDP_PASS_ && read_acl_stat(e, 0, 4).matched_packets == 2,
	      "Native CT classifies matched ICMP Echo Reply as ESTABLISHED -> PERMIT_BYPASS");

	/* F. Schedule Bitmask: active_sched=0 -> PASS; active_sched=(1ULL<<4) -> DROP */
	f_tcp(&f, ip4("8.8.4.4"), PROT, 43000, 8080, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2700) == XDP_PASS_ && read_acl_stat(e, 0, 6).matched_packets == 0,
	      "Schedule bitmask inactive (0) skips scheduled rule");
	__u32 skey = LAPIS_ACL_BMP_SCHED_OFF;
	__u64 smask = 1ULL << 4;
	CHECK(!bpf_map_update_elem(fd_bmp, &skey, &smask, BPF_ANY), "activate schedule bit 4");
	CHECK(run(e, &f, OUT_IF, T0 + 2800) == XDP_DROP_ && read_acl_stat(e, 0, 6).matched_packets == 1,
	      "Schedule bitmask active (bit 4) enforces scheduled rule");

	/* G. Egress direction-aware EP_APP: server reply (src=PROT, sport=443) hits EP_APP bit 5 -> TC_ACT_SHOT! */
	unsigned lo_if = if_nametoindex("lo");
	CHECK(lo_if > 0, "resolve lo ifindex for EP_APP egress test");
	struct lapis_ace ace_eg_app = {
		.acl_id = 31, .rule_idx = 7, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.app_grp_req = 1ULL << 5,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){7}, &ace_eg_app, BPF_ANY), "write egress EP_APP rule");
	struct lapis_acl_bind_key bk_eg = {
		.slot = 0, .dir = LAPIS_ACL_DIR_EGRESS, .hook = LAPIS_ACL_HOOK_TC,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = lo_if,
	};
	struct lapis_acl_bind bv_eg = {
		.acl_id = 31, .complex_off = 7, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_eg, &bv_eg, BPF_ANY), "bind egress EP_APP ACL");
	f_udp(&f, PROT, ip4("8.8.4.4"), 443, 51000, 16, MAC_N3);
	CHECK(run_egress_with_if(e, "lapis_egress_tc", &f, lo_if, T0 + 2900) == TC_ACT_SHOT,
	      "Egress direction-aware EP_APP matches server reply (src=PROT,sport=443) -> TC_ACT_SHOT");
	env_free(e);
}

static __u32 run_xdp_out(struct env *e, const struct frame *f, __u32 ifindex, __u64 now,
                         unsigned char *out, __u32 *out_len)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts,
	            .data_in = f->b, .data_size_in = f->n,
	            .data_out = out, .data_size_out = *out_len, .repeat = 1);
	struct lapis_test_ctx tctx = { .now_ns = now, .ingress_ifindex = ifindex };
	__u32 z = 0;
	CHECK(!bpf_map_update_elem(e->m_test_ctx, &z, &tctx, BPF_ANY), "set test_ctx for xdp_out");
	CHECK(!bpf_prog_test_run_opts(e->pfd, &opts), "run xdp_out failed: %s", strerror(errno));
	*out_len = opts.data_size_out;
	return opts.retval;
}

static __u32 run_egress_out(struct env *e, const char *prog, const struct frame *f,
                            __u32 ifindex, __u64 now, unsigned char *out, __u32 *out_len)
{
	struct __sk_buff ctx = { .ifindex = ifindex };
	LIBBPF_OPTS(bpf_test_run_opts, opts,
	            .data_in = f->b, .data_size_in = f->n,
	            .data_out = out, .data_size_out = *out_len,
	            .ctx_in = &ctx, .ctx_size_in = sizeof(ctx), .repeat = 1);
	int fd = bpf_program__fd(bpf_object__find_program_by_name(e->o, prog));
	CHECK(fd >= 0, "find egress prog %s", prog);
	CHECK(!env_set_now(e, now), "set egress clock");
	CHECK(!bpf_prog_test_run_opts(fd, &opts), "run egress_out %s failed: %s", prog, strerror(errno));
	*out_len = opts.data_size_out;
	return opts.retval;
}

static __u16 test_ones_sum(const unsigned char *buf, __u32 len, __u32 init)
{
	__u32 s = init;
	for (__u32 i = 0; i < len; i += 2) {
		__u32 hi = (__u32)buf[i] << 8;
		__u32 lo = (i + 1U < len) ? (__u32)buf[i + 1U] : 0U;
		s += hi | lo;
	}
	while (s >> 16) s = (s & 0xFFFFU) + (s >> 16);
	return (__u16)s;
}

static void t_acl_subgate_2_3(void)
{
	/* ---- 1. REJECT XDP_TX (TCP RST + VLAN preserve + ICMPv4 + ICMPv6 + fallbacks + RL) ---- */
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f;
	unsigned char out[1600];
	__u32 out_len;
	int fd_bind = mapfd(e->o, "acl_bind_map");
	int fd_comp = mapfd(e->o, "acl_complex_rules");
	int fd_dev  = mapfd(e->o, "acl_devmap");
	unsigned lo_if = if_nametoindex("lo");
	CHECK(lo_if > 0, "resolve lo ifindex for Sub-Gate 2.3");
	struct lapis_local_scope scope = {.ifindex = OUT_IF};
	int scope_map = mapfd(e->o, "local_scope_map");
	int scope_snapshot = lapis_scope_create();
	const __u8 local6[16] = {0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
	CHECK(scope_snapshot >= 0, "create REJECT source-address scope");
	CHECK(!lapis_scope_add(scope_snapshot, SCOPE_IPV4, &(__u32){PROT}),
	      "record local IPv4 REJECT source");
	CHECK(!lapis_scope_add(scope_snapshot, SCOPE_IPV6, local6),
	      "record local IPv6 REJECT source");
	CHECK(!lapis_scope_publish(scope_map, scope_snapshot, &scope),
	      "publish REJECT source-address scope");
	close(scope_snapshot);

	/* Rule 0: dport=9001 -> REJECT (tests TCP RST & ICMPv4/v6 Unreachable)
	 * Rule 1: dport=9002 -> PERMIT_BYPASS + remark_dscp=46 (EF)
	 * Rule 2: dport=9003 -> REDIRECT to lo_if (in acl_devmap)
	 * Rule 3: dport=9004 -> REDIRECT to 999999 (NOT in acl_devmap -> fail-closed XDP_DROP)
	 * Rule 4: MPLS-present -> REJECT (must fallback XDP_DROP!)
	 */
	struct lapis_ace_ext ext_mpls = { .flags = LAPIS_EXT_F_MPLS_LABEL, .mpls_label_min = 0, .mpls_label_max = 0xFFFFF };
	CHECK(!bpf_map_update_elem(mapfd(e->o, "acl_ext_match"), &(__u32){0}, &ext_mpls, BPF_ANY), "write mpls ext");
	struct lapis_ace rules[6] = {
		{ .acl_id = 40, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_REJECT, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .dport_min = 9001, .dport_max = 9001, .match_flags = LAPIS_ACE_F_DPORT_RNG },
		{ .acl_id = 40, .rule_idx = 1, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = 46,
		  .dport_min = 9002, .dport_max = 9002, .match_flags = LAPIS_ACE_F_DPORT_RNG },
		{ .acl_id = 40, .rule_idx = 2, .seq = 30, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_REDIRECT, .redirect_id = lo_if,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .dport_min = 9003, .dport_max = 9003, .match_flags = LAPIS_ACE_F_DPORT_RNG },
		{ .acl_id = 40, .rule_idx = 3, .seq = 40, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_REDIRECT, .redirect_id = 999999U,
		  .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .dport_min = 9004, .dport_max = 9004, .match_flags = LAPIS_ACE_F_DPORT_RNG },
		{ .acl_id = 40, .rule_idx = 4, .seq = 5, .ext_idx = 0,
		  .action = LAPIS_ACL_ACT_REJECT, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE },
		{ .acl_id = 40, .rule_idx = 5, .seq = 50, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_REJECT, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV6, .l4_proto = 59,
		  .match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO },
	};
	for (__u32 i = 0; i < 6; i++)
		CHECK(!bpf_map_update_elem(fd_comp, &i, &rules[i], BPF_ANY), "write subgate 2.3 rule %u", i);
	CHECK(!bpf_map_update_elem(fd_dev, &lo_if, &lo_if, BPF_ANY), "populate acl_devmap[lo_if]");

	struct lapis_acl_bind_key bk = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv = {
		.acl_id = 40, .complex_off = 0, .ncomplex = 6,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind subgate 2.3 ACL");

	/* A. IPv4 TCP SYN -> RFC 9293 TCP RST|ACK via XDP_TX */
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41234, 9001, 0x02, 1000, 0, MAC_N1);
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 100, out, &out_len) == XDP_TX, "REJECT IPv4 TCP SYN returns XDP_TX");
	CHECK(out_len >= 60, "REJECT TCP RST frame padded >= 60B (got %u)", out_len);
	CHECK(memcmp(out, MAC_N1, 6) == 0 && memcmp(out + 6, MAC_N2, 6) == 0, "REJECT swapped Ethernet MACs");
	CHECK(test_ones_sum(out + 14, 20, 0) == 0xFFFFU, "REJECT IPv4 header checksum valid");
	CHECK(out[14 + 20 + 13] == 0x14U, "REJECT TCP flags == RST|ACK (0x14), got 0x%02x", out[14 + 20 + 13]);
	__u32 got_ack = ((__u32)out[42] << 24) | ((__u32)out[43] << 16) | ((__u32)out[44] << 8) | out[45];
	CHECK(got_ack == 1001U, "REJECT TCP ack == orig_seq + 1 (1001, got %u)", got_ack);
	__u32 tcp_psum = test_ones_sum(out + 26, 8, 6U + 20U);
	CHECK(test_ones_sum(out + 34, 20, tcp_psum) == 0xFFFFU, "REJECT IPv4 TCP checksum valid");

	/* B. IPv4 TCP SYN with VLAN tag -> preserves VLAN tag at bytes [12..15] */
	memset(&f, 0, sizeof(f));
	memcpy(f.b, MAC_N3, 6); memcpy(f.b + 6, MAC_N1, 6);
	p16(f.b, 12, 0x8100); p16(f.b, 14, 100U); p16(f.b, 16, 0x0800);
	f.b[18] = 0x45; p16(f.b, 20, 40); f.b[26] = 64; f.b[27] = 6;
	__u32 vsrc = ip4("8.8.8.9"), vdst = PROT;
	memcpy(f.b + 30, &vsrc, 4); memcpy(f.b + 34, &vdst, 4);
	p16(f.b, 38, 41235); p16(f.b, 40, 9001); f.b[50] = 0x50; f.b[51] = 0x02;
	f.n = 60;
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 200, out, &out_len) == XDP_TX, "REJECT VLAN TCP SYN returns XDP_TX");
	CHECK(out[12] == 0x81 && out[13] == 0x00 && out[14] == 0x00 && out[15] == 100,
	      "REJECT preserves 802.1Q VLAN tag (VID=100)");

	/* C. RFC 9293: TCP RST input MUST fallback to XDP_DROP (never RST a RST) */
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41236, 9001, 0x04, 1000, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 300) == XDP_DROP_, "REJECT falls back to XDP_DROP on incoming TCP RST");

	/* D. IPv4 UDP -> RFC 792/1812 ICMPv4 Dest Unreachable (Type 3, Code 13) via XDP_TX */
	f_udp(&f, ip4("8.8.8.9"), PROT, 41237, 9001, 20, MAC_N1);
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 400, out, &out_len) == XDP_TX, "REJECT IPv4 UDP returns XDP_TX ICMPv4");
	CHECK(out[14 + 9] == 1 && out[34] == 3 && out[35] == 13, "REJECT ICMPv4 proto=1 type=3 code=13");
	CHECK(!memcmp(out + 14 + 12, f.b + 14 + 16, 4),
	      "REJECT ICMPv4 source is the locally addressed destination");
	CHECK(test_ones_sum(out + 14, 20, 0) == 0xFFFFU && test_ones_sum(out + 34, 8 + 28, 0) == 0xFFFFU,
	      "REJECT ICMPv4 IP & ICMP checksums valid");

	/* E. IPv6 UDP -> RFC 4443 ICMPv6 Dest Unreachable (Type 1, Code 1) via XDP_TX */
	__u8 u6[24] = {}; p16(u6, 0, 50000); p16(u6, 2, 9001); p16(u6, 4, sizeof(u6));
	f_ipv6_raw(&f, MAC_N1, "2001:db9::99", "2001:db8:ffff::1", 17, u6, sizeof(u6));
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 500, out, &out_len) == XDP_TX, "REJECT IPv6 UDP returns XDP_TX ICMPv6");
	CHECK(out[14 + 6] == 58 && out[54] == 1 && out[55] == 1, "REJECT ICMPv6 nh=58 type=1 code=1");
	CHECK(!memcmp(out + 14 + 8, f.b + 14 + 24, 16),
	      "REJECT ICMPv6 source is the locally addressed destination");
	__u32 ic6_len = ((__u32)out[18] << 8) | out[19];
	__u32 ic6_psum = test_ones_sum(out + 22, 32, 58U + ic6_len);
	CHECK(test_ones_sum(out + 54, ic6_len, ic6_psum) == 0xFFFFU, "REJECT ICMPv6 checksum valid");
	CHECK(ic6_len == 8U + 40U + sizeof(u6) &&
	      !memcmp(out + 62, f.b + 14, 40U + sizeof(u6)),
	      "REJECT quotes the entire available IPv6 packet when below the minimum MTU");

	__u8 long_u6[1400] = {};
	p16(long_u6, 0, 50000); p16(long_u6, 2, 9001); p16(long_u6, 4, sizeof(long_u6));
	f_ipv6_raw(&f, MAC_N1, "2001:db9::99", "2001:db8:ffff::1", 17, long_u6, sizeof(long_u6));
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 501, out, &out_len) == XDP_TX,
	      "REJECT oversized IPv6 UDP emits bounded ICMPv6 error");
	ic6_len = ((__u32)out[18] << 8) | out[19];
	ic6_psum = test_ones_sum(out + 22, 32, 58U + ic6_len);
	CHECK(ic6_len == 1240U && out_len == 14U + 40U + 1240U,
	      "REJECT quote reaches but does not exceed the 1280-byte IPv6 minimum MTU");
	CHECK(!memcmp(out + 62, f.b + 14, LAPIS_ACL_REJECT_QUOTE_MAX),
	      "REJECT ICMPv6 includes 1232 bytes of the invoking packet");
	CHECK(test_ones_sum(out + 54, ic6_len, ic6_psum) == 0xFFFFU,
	      "bounded ICMPv6 quote checksum remains valid");

	/* A zero-payload IPv6 packet may be padded at L2, but padding is not quote data. */
	f_ipv6_raw(&f, MAC_N1, "2001:db9::99", "2001:db8:ffff::1", 59, NULL, 0);
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 502, out, &out_len) == XDP_TX,
	      "REJECT valid zero-payload IPv6 packet");
	CHECK(out_len == 14U + 40U + 8U + 40U && out[18] == 0 && out[19] == 48 &&
	      !memcmp(out + 62, f.b + 14, 40U),
	      "REJECT does not quote Ethernet padding beyond IPv6 payload length");

	CHECK(!bpf_map_delete_elem(scope_map, &(__u32){0}),
	      "remove local address scope before testing transit fallback");
	f_udp(&f, ip4("8.8.8.9"), PROT, 41237, 9001, 20, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 503) == XDP_DROP_,
	      "IPv4 ICMP REJECT falls back to DROP without a local source address");
	f_ipv6_raw(&f, MAC_N1, "2001:db9::99", "2001:db8:ffff::1", 17, u6, sizeof(u6));
	CHECK(run(e, &f, OUT_IF, T0 + 504) == XDP_DROP_,
	      "IPv6 ICMP REJECT falls back to DROP without a local source address");
	scope_snapshot = lapis_scope_create();
	CHECK(scope_snapshot >= 0, "recreate local address scope after transit fallback");
	CHECK(!lapis_scope_add(scope_snapshot, SCOPE_IPV4, &(__u32){PROT}) &&
	      !lapis_scope_add(scope_snapshot, SCOPE_IPV6, local6) &&
	      !lapis_scope_publish(scope_map, scope_snapshot, &scope),
	      "restore local address scope for remaining ACL checks");
	close(scope_snapshot);

	/* F. MPLS & Broadcast fallbacks -> XDP_DROP */
	memset(&f, 0, sizeof(f));
	memcpy(f.b, MAC_N3, 6); memcpy(f.b + 6, MAC_N1, 6);
	p16(f.b, 12, 0x8847); __u32 lse = htonl((500U << 12) | (1U << 8) | 64U);
	memcpy(f.b + 14, &lse, 4); f.b[18] = 0x45; p16(f.b, 20, 40); f.b[27] = 17; f.n = 60;
	CHECK(run(e, &f, OUT_IF, T0 + 600) == XDP_DROP_, "REJECT falls back to XDP_DROP on MPLS-encapsulated frame");

	f_udp(&f, ip4("8.8.8.9"), PROT, 41238, 9001, 20, MAC_N1);
	memset(f.b, 0xFF, 6); /* L2 broadcast */
	CHECK(run(e, &f, OUT_IF, T0 + 700) == XDP_DROP_, "REJECT falls back to XDP_DROP on L2 broadcast");

	/* G. Per-src REJECT anti-flood limiter (>10 burst at same ts -> XDP_DROP) */
	f_udp(&f, ip4("8.8.8.77"), PROT, 41239, 9001, 20, MAC_N1);
	int rej_tx = 0, rej_drop = 0;
	for (int k = 0; k < 20; k++) {
		__u32 rv = run(e, &f, OUT_IF, T0 + 1000);
		if (rv == XDP_TX) rej_tx++;
		else if (rv == XDP_DROP_) rej_drop++;
	}
	CHECK(rej_tx > 0 && rej_drop > 0, "REJECT per-src anti-flood rate-limiter drops excess (tx=%d drop=%d)", rej_tx, rej_drop);

	/* H. DSCP remark (IPv4 RFC 1624 incremental checksum + IPv6 TC, preserving ECN) */
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41240, 9002, 0x10, 1, 1, MAC_N1);
	/* Set initial TOS = 0x03 (DSCP=0, ECN=3) and recompute IPv4 csum */
	f.b[15] = 0x03; f.b[24] = 0; f.b[25] = 0;
	__u16 orig_cs = ~test_ones_sum(f.b + 14, 20, 0);
	p16(f.b, 24, orig_cs);
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 2000, out, &out_len) == XDP_PASS_, "remark_dscp IPv4 returns XDP_PASS");
	CHECK(out[15] == ((46U << 2) | 3U), "remark_dscp IPv4 set DSCP=46 preserving ECN=3 (got 0x%02x)", out[15]);
	CHECK(test_ones_sum(out + 14, 20, 0) == 0xFFFFU, "remark_dscp IPv4 RFC 1624 incremental checksum valid");

	/* IPv6 DSCP remark preserving ECN=2 and Flow Label=0x12345 */
	p16(u6, 2, 9002);
	f_ipv6_raw(&f, MAC_N1, "2001:db9::99", "2001:db8:ffff::1", 17, u6, sizeof(u6));
	f.b[14] = 0x60; f.b[15] = 0x21; f.b[16] = 0x23; f.b[17] = 0x45; /* TC=0x02 (ECN=2), Flow=0x12345 */
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 2100, out, &out_len) == XDP_PASS_, "remark_dscp IPv6 returns XDP_PASS");
	__u8 got_tc6 = (__u8)(((out[14] & 0x0FU) << 4) | (out[15] >> 4));
	__u32 got_fl6 = (((__u32)(out[15] & 0x0FU)) << 16) | ((__u32)out[16] << 8) | out[17];
	CHECK(got_tc6 == ((46U << 2) | 2U) && got_fl6 == 0x12345U,
	      "remark_dscp IPv6 set DSCP=46 preserving ECN=2 & FlowLabel (tc=0x%02x fl=0x%x)", got_tc6, got_fl6);

	/* I. XDP REDIRECT (acl_devmap hit -> XDP_REDIRECT; miss -> fail-closed XDP_DROP) */
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41241, 9003, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2200) == XDP_REDIRECT, "XDP REDIRECT returns XDP_REDIRECT on valid acl_devmap");
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41242, 9004, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2300) == XDP_DROP_, "XDP REDIRECT fails closed to XDP_DROP on missing devmap key");

	/* J. TC Egress remark_dscp + REDIRECT (TC_ACT_REDIRECT == 7) */
	struct lapis_ace eg_r[2] = {
		{ .acl_id = 41, .rule_idx = 10, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_PERMIT_INSPECT, .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS,
		  .remark_dscp = 34, .dport_min = 9010, .dport_max = 9010, .match_flags = LAPIS_ACE_F_DPORT_RNG },
		{ .acl_id = 41, .rule_idx = 11, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_REDIRECT, .redirect_id = lo_if | LAPIS_ACL_REDIRECT_INGRESS_F,
		  .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS, .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .dport_min = 9011, .dport_max = 9011, .match_flags = LAPIS_ACE_F_DPORT_RNG },
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){5}, &eg_r[0], BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){6}, &eg_r[1], BPF_ANY), "write egress 2.3 rules");
	struct lapis_acl_bind_key bk_eg = {
		.slot = 0, .dir = LAPIS_ACL_DIR_EGRESS, .hook = LAPIS_ACL_HOOK_TC,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = lo_if,
	};
	struct lapis_acl_bind bv_eg = {
		.acl_id = 41, .complex_off = 5, .ncomplex = 2,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_eg, &bv_eg, BPF_ANY), "bind egress 2.3 ACL");

	f_udp(&f, PROT, ip4("8.8.8.9"), 50000, 9010, 16, MAC_N3);
	f.b[15] = 0x01; f.b[24] = 0; f.b[25] = 0;
	p16(f.b, 24, ~test_ones_sum(f.b + 14, 20, 0));
	out_len = sizeof(out);
	CHECK(run_egress_out(e, "lapis_egress_tc", &f, lo_if, T0 + 2400, out, &out_len) == TC_ACT_PIPE,
	      "TC egress remark_dscp returns TC_ACT_PIPE");
	CHECK(out[15] == ((34U << 2) | 1U) && test_ones_sum(out + 14, 20, 0) == 0xFFFFU,
	      "TC egress remark_dscp set DSCP=34 preserving ECN=1 with valid RFC 1624 csum");

	f_udp(&f, PROT, ip4("8.8.8.9"), 50001, 9011, 16, MAC_N3);
	CHECK(run_egress_with_if(e, "lapis_egress_tc", &f, lo_if, T0 + 2500) == 7U /* TC_ACT_REDIRECT */,
	      "TC egress REDIRECT returns TC_ACT_REDIRECT (7)");

	/* K. Observe mode guard (!F_ENFORCE): NO DSCP mutation, NO XDP_TX, NO REDIRECT! */
	e->cfg.flags &= ~F_ENFORCE;
	env_cfg_write(e); /* flips to slot 1 */
	for (__u32 i = 0; i < 3; i++) {
		__u32 ci = LAPIS_ACL_MAX_COMPLEX + i;
		CHECK(!bpf_map_update_elem(fd_comp, &ci, &rules[i], BPF_ANY), "write obs 2.3 rule %u", i);
	}
	bk.slot = 1; bv.ncomplex = 3;
	CHECK(!bpf_map_update_elem(fd_bind, &bk, &bv, BPF_ANY), "bind obs 2.3 slot 1");
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41250, 9002, 0x10, 1, 1, MAC_N1);
	f.b[15] = 0x00;
	out_len = sizeof(out);
	CHECK(run_xdp_out(e, &f, OUT_IF, T0 + 3000, out, &out_len) == XDP_PASS_ && out[15] == 0x00,
	      "Observe mode does NOT mutate DSCP on remark_dscp rule");
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41251, 9001, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 3100) == XDP_PASS_, "Observe mode does NOT XDP_TX on REJECT rule");
	f_tcp(&f, ip4("8.8.8.9"), PROT, 41252, 9003, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 3200) == XDP_PASS_, "Observe mode does NOT XDP_REDIRECT on REDIRECT rule");

	env_free(e);
}

static void t_acl_audit_r1_regressions(void)
{
	struct env *e = env_new(OBJ, 0, 0);

	int fd_bind = mapfd(e->o, "acl_bind_map");
	int fd_comp = mapfd(e->o, "acl_complex_rules");
	int fd_v6tx = mapfd(e->o, "ipv6_tx");
	int fd_hs   = mapfd(e->o, "tcp_hs");
	int fd_flow = mapfd(e->o, "tcp_flow");
	CHECK(fd_bind >= 0 && fd_comp >= 0 && fd_v6tx >= 0 && fd_hs >= 0 && fd_flow >= 0,
	      "audit_r1 maps present");

	/* R1-A: IPv6 spoofed bare TCP ACK MUST NOT match CT_ESTABLISHED without ipv6_tx evidence. */
	struct lapis_ace v6_rules[2] = {
		{ .acl_id = 51, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV6, .l4_proto = 6, .ct_req = LAPIS_CT_ESTABLISHED,
		  .match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO },
		{ .acl_id = 51, .rule_idx = 1, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV6, .l4_proto = 6, .ct_req = LAPIS_CT_INVALID,
		  .match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO },
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){0}, &v6_rules[0], BPF_ANY) &&
	      !bpf_map_update_elem(fd_comp, &(__u32){1}, &v6_rules[1], BPF_ANY), "write R1-A v6 rules");
	struct lapis_acl_bind_key bk_pre = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv_pre = {
		.acl_id = 51, .complex_off = 0, .ncomplex = 2,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_pre, &bv_pre, BPF_ANY), "bind R1-A pre ACL");

	struct frame f;
	unsigned char tcp6[20] = { 0 };
	p16(tcp6, 0, 51234); p16(tcp6, 2, 443); tcp6[12] = 0x50; tcp6[13] = 0x10; /* bare ACK */
	f_ipv6_raw(&f, MAC_N1, "2001:db9::77", "2001:db8:ffff::1", 6, tcp6, sizeof(tcp6));
	CHECK(run(e, &f, OUT_IF, T0 + 100) == XDP_DROP_,
	      "R1-A: IPv6 spoofed bare TCP ACK without ipv6_tx is CT_INVALID (DROPPED)");

	/* Seed valid ipv6_tx entry (reverse direction: local -> remote) -> now CT_ESTABLISHED! */
	struct v6_evidence_key vk = {};
	CHECK(inet_pton(AF_INET6, "2001:db8:ffff::1", vk.src) == 1 &&
	      inet_pton(AF_INET6, "2001:db9::77", vk.dst) == 1, "parse R1-A v6 addrs");
	vk.proto = 6;
	vk.gso = 2; /* V6_L4_STATE_GSO */
	p16(vk.l4, 0, 443); p16(vk.l4, 2, 51234);
	struct exp_ent ve = { .exp_ns = ((T0 + 60ULL * L_NS) & ~0x3fffffffULL) };
	CHECK(!bpf_map_update_elem(fd_v6tx, &vk, &ve, BPF_ANY), "seed ipv6_tx flow");
	CHECK(run(e, &f, OUT_IF, T0 + 200) == XDP_PASS_,
	      "R1-A: IPv6 TCP ACK with active ipv6_tx is CT_ESTABLISHED (PERMIT_BYPASS)");

	/* R1-B: PRE_DDOS sets LAPIS_META_F_PRELOOKED; Anti-DDoS promotes handshake into tcp_flow;
	 * POST_DDOS MUST refresh ct_state and observe CT_ESTABLISHED instead of stale CT_NEW! */
	struct lapis_ace post_r = {
		.acl_id = 52, .rule_idx = 2, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_PERMIT_INSPECT, .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .ct_req = LAPIS_CT_ESTABLISHED,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){2}, &post_r, BPF_ANY), "write R1-B post rule");
	struct lapis_acl_bind_key bk_post = {
		.slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv_post = {
		.acl_id = 52, .complex_off = 2, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_DROP, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_post, &bv_post, BPF_ANY), "bind R1-B post ACL (def=DROP)");

	/* Seed passive server SYN-ACK handshake in tcp_hs so incoming 3rd-leg ACK promotes into tcp_flow! */
	__u32 cli = ip4("8.8.8.55");
	struct hs_key hk = { .cip = cli, .sip = PROT, .cport = 42000, .sport = 8080 };
	struct hs_ent he = { .exp_ns = T0 + 30ULL * L_NS, .seq = 5000, .client_next = 1001 };
	CHECK(!bpf_map_update_elem(fd_hs, &hk, &he, BPF_ANY), "seed tcp_hs for R1-B");

	f_tcp(&f, cli, PROT, 42000, 8080, 0x10 /* ACK */, 1001, 5001, MAC_N1);
	/* At PRE_DDOS: tcp_flow absent, tcp_hs present -> CT_NEW (PRE_DDOS no-match -> PERMIT_INSPECT).
	 * Anti-DDoS g_tcp() promotes hk into tcp_flow!
	 * At POST_DDOS: refreshed ct_state MUST see CT_ESTABLISHED -> PERMIT (NOT def=DROP)! */
	CHECK(run(e, &f, OUT_IF, T0 + 300) == XDP_PASS_,
	      "R1-B: POST_DDOS refreshes ct_state after Anti-DDoS promotes tcp_hs -> tcp_flow");

	env_free(e);
}

static void t_acl_audit_r2_regressions(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	int fd_bind = mapfd(e->o, "acl_bind_map");
	int fd_comp = mapfd(e->o, "acl_complex_rules");
	int fd_flow = mapfd(e->o, "tcp_flow");
	int fd_usvr = mapfd(e->o, "udp_server");
	int fd_ep4  = mapfd(e->o, "acl_ep_v4_slots");
	int fd_aux  = mapfd(e->o, "acl_aux_hash");
	CHECK(fd_bind >= 0 && fd_comp >= 0 && fd_flow >= 0 && fd_usvr >= 0 && fd_ep4 >= 0 && fd_aux >= 0,
	      "audit_r2 maps present");

	/* R2-DP-P0-1: IPv6 POST_DDOS DROP MUST run even when F_IPV6_GUARD_L4 passes the packet! */
	e->cfg.flags |= F_IPV6_GUARD_L4;
	env_cfg_write(e); /* flips to slot 1 */
	struct lapis_ace r_v6_post = {
		.acl_id = 60, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV6, .l4_proto = 6,
		.match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){LAPIS_ACL_MAX_COMPLEX + 0}, &r_v6_post, BPF_ANY),
	      "write R2-P0-1 v6 post rule");
	struct lapis_acl_bind_key bk_v6_post = {
		.slot = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv_v6_post = {
		.acl_id = 60, .complex_off = 0, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_v6_post, &bv_v6_post, BPF_ANY), "bind R2-P0-1 post ACL");
	struct frame f;
	unsigned char tcp6[20] = { 0 };
	p16(tcp6, 0, 50001); p16(tcp6, 2, 443); tcp6[12] = 0x50; tcp6[13] = 0x02; /* SYN */
	f_ipv6_raw(&f, MAC_N1, "2001:db9::88", "2001:db8:ffff::1", 6, tcp6, sizeof(tcp6));
	CHECK(run(e, &f, OUT_IF, T0 + 100) == XDP_DROP_,
	      "R2-P0-1: IPv6 POST_DDOS DROP enforced under F_IPV6_GUARD_L4");

	/* R2-DP-P0-2: Inline inside_if IPv4 evil-bit (0x8000) MUST still hit POST_DDOS DROP! */
	struct lapis_ace r_in_post = {
		.acl_id = 61, .rule_idx = 1, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		.action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_POST_DDOS,
		.remark_dscp = LAPIS_ACL_DSCP_NONE,
		.l3_proto = LAPIS_L3_IPV4, .match_flags = LAPIS_ACE_F_L3_PROTO,
	};
	CHECK(!bpf_map_update_elem(fd_comp, &(__u32){LAPIS_ACL_MAX_COMPLEX + 1}, &r_in_post, BPF_ANY),
	      "write R2-P0-2 inside post rule");
	struct lapis_acl_bind_key bk_in_post = {
		.slot = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_POST_DDOS, .ifindex = IN_IF,
	};
	struct lapis_acl_bind bv_in_post = {
		.acl_id = 61, .complex_off = 1, .ncomplex = 1,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_in_post, &bv_in_post, BPF_ANY), "bind R2-P0-2 inside post ACL");
	f_tcp(&f, PROT, ip4("8.8.8.8"), 443, 51000, 0x10, 1, 1, MAC_N3);
	f.b[14 + 6] |= 0x80; /* IPv4 RF evil bit: causes lapis_parse_xdp < 0 on inside_if */
	CHECK(run(e, &f, IN_IF, T0 + 150) == XDP_DROP_,
	      "R2-P0-2: inside_if IPv4 evil-bit packet hits POST_DDOS DROP");

	/* R2-DP-P1-5/6/7/8 + P2-9 on slot 1 PRE_DDOS OUT_IF:
	 *  rule 2: ARP guard — match TTL < 10 -> DROP (must NOT match ARP!)
	 *  rule 3: CT_INVALID -> DROP (bogus SYN+FIN on active tcp_flow, unsolicited ICMP error)
	 *  rule 4: CT_ESTABLISHED -> PERMIT_BYPASS (expired udp_server with HS_ACTIVE_BIT must NOT match!)
	 *  rule 5: REJECT on port 9998 (multicast smac / 127.0.0.1 / LAND must fall back to XDP_DROP!)
	 *  rule 6: EP_APP bit 7 -> DROP (must OR specific + wildcard EP_APP aux entries!)
	 *  rule 7: ICMPv6 Redirect (type 137) -> REJECT (must fallback XDP_DROP per RFC 4443 §2.4(e.2)!) */
	struct lapis_ace pre_rules[6] = {
		{ .acl_id = 62, .rule_idx = 2, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .ttl_op = LAPIS_TTL_OP_LT, .ttl_val = 10 },
		{ .acl_id = 62, .rule_idx = 3, .seq = 20, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV4, .ct_req = LAPIS_CT_INVALID,
		  .match_flags = LAPIS_ACE_F_L3_PROTO },
		{ .acl_id = 62, .rule_idx = 4, .seq = 30, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_PERMIT_BYPASS, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV4, .ct_req = LAPIS_CT_ESTABLISHED,
		  .match_flags = LAPIS_ACE_F_L3_PROTO },
		{ .acl_id = 62, .rule_idx = 5, .seq = 40, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_REJECT, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .dport_min = 9998, .dport_max = 9998,
		  .match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_DPORT_RNG },
		{ .acl_id = 62, .rule_idx = 6, .seq = 50, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV4, .app_grp_req = (1ULL << 7),
		  .match_flags = LAPIS_ACE_F_L3_PROTO },
		{ .acl_id = 62, .rule_idx = 7, .seq = 60, .ext_idx = LAPIS_ACL_EXT_NONE,
		  .action = LAPIS_ACL_ACT_REJECT, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
		  .remark_dscp = LAPIS_ACL_DSCP_NONE,
		  .l3_proto = LAPIS_L3_IPV6, .l4_proto = 58, .icmp_type = 137,
		  .match_flags = LAPIS_ACE_F_L3_PROTO | LAPIS_ACE_F_L4_PROTO | LAPIS_ACE_F_ICMP_TYPE },
	};
	for (__u32 i = 0; i < 6; i++) {
		__u32 ci = LAPIS_ACL_MAX_COMPLEX + 2 + i;
		CHECK(!bpf_map_update_elem(fd_comp, &ci, &pre_rules[i], BPF_ANY), "write R2 pre rule %u", i);
	}
	struct lapis_acl_bind_key bk_pre = {
		.slot = 1, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
		.stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
	};
	struct lapis_acl_bind bv_pre = {
		.acl_id = 62, .complex_off = 2, .ncomplex = 6,
		.def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
		.flags = LAPIS_ACL_BIND_F_ACTIVE,
	};
	CHECK(!bpf_map_update_elem(fd_bind, &bk_pre, &bv_pre, BPF_ANY), "bind R2 pre ACL");

	/* R2-DP-P1-6: ARP packet must NOT match TTL < 10 rule! */
	f_arp(&f, 1, MAC_N1, MAC_N1, ip4("8.8.8.2"), PROT);
	CHECK(run(e, &f, OUT_IF, T0 + 200) == XDP_PASS_ && read_acl_stat(e, 1, 2).matched_packets == 0,
	      "R2-P1-6: ARP packet does NOT false-match TTL < 10 rule");

	/* R2-DP-P1-5a: Bogus TCP SYN+FIN on an active tcp_flow MUST be CT_INVALID (dropped by rule 3, NOT passed by rule 4)! */
	__u32 cli = ip4("8.8.8.77");
	struct hs_key hk = { .cip = cli, .sip = PROT, .cport = 43210, .sport = 443 };
	struct flow_ent fe = { .exp_ns = (T0 + 60ULL * L_NS) | FLOW_PASSIVE_BIT };
	CHECK(!bpf_map_update_elem(fd_flow, &hk, &fe, BPF_ANY), "seed R2 active tcp_flow");
	f_tcp(&f, cli, PROT, 43210, 443, 0x03 /* SYN+FIN */, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 250) == XDP_DROP_ && read_acl_stat(e, 1, 3).matched_packets == 1,
	      "R2-P1-5: TCP SYN+FIN on active tcp_flow is CT_INVALID (DROPPED)");

	/* R2-DP-P1-5b: Expired udp_server with HS_ACTIVE_BIT set MUST NOT classify as CT_ESTABLISHED! */
	struct u5_key uk = { .remote = cli, .local = PROT, .rport = 54000, .lport = 5353, .proto = 17 };
	struct exp_ent ue = { .exp_ns = (T0 + 100ULL) | HS_ACTIVE_BIT };
	CHECK(!bpf_map_update_elem(fd_usvr, &uk, &ue, BPF_ANY), "seed expired udp_server with HS_ACTIVE_BIT");
	f_udp(&f, cli, PROT, 54000, 5353, 8, MAC_N1);
	CHECK(read_acl_stat(e, 1, 4).matched_packets == 0, "rule 4 stats 0 before expired udp_server");
	(void)run(e, &f, OUT_IF, T0 + 500);
	CHECK(read_acl_stat(e, 1, 4).matched_packets == 0,
	      "R2-P1-5: expired udp_server with HS_ACTIVE_BIT is NOT CT_ESTABLISHED");

	/* R2-DP-P1-8: REJECT reflection guards — multicast smac & LAND (src==dst) MUST fall back to XDP_DROP! */
	unsigned char mcast_mac[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };
	f_tcp(&f, cli, PROT, 44000, 9998, 0x02, 1, 0, mcast_mac);
	CHECK(run(e, &f, OUT_IF, T0 + 600) == XDP_DROP_,
	      "R2-P1-8: REJECT on multicast smac falls back to XDP_DROP (no XDP_TX)");
	f_tcp(&f, PROT, PROT, 44001, 9998, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 610) == XDP_DROP_,
	      "R2-P1-8: REJECT on LAND src==dst falls back to XDP_DROP (no XDP_TX)");

	/* R2-DP-P1-7: Non-frag truncated TCP header (<20B) returns fail-closed XDP_DROP! */
	f_tcp(&f, cli, PROT, 44002, 443, 0x02, 1, 0, MAC_N1);
	f.n = 14 + 20 + 12; /* only 12 bytes of TCP */
	p16(f.b, 14 + 2, 20 + 12);
	f.b[14 + 10] = 0; f.b[14 + 11] = 0;
	p16(f.b, 14 + 10, ~test_ones_sum(f.b + 14, 20, 0));
	CHECK(run(e, &f, OUT_IF, T0 + 620) == XDP_DROP_,
	      "R2-P1-7: truncated non-frag TCP fails closed with XDP_DROP");

	/* R2-DP-P2-9: Multi-group EP_APP ORs specific (proto,port) AND wildcard (proto,0) masks! */
	int ep4_in = bpf_map_create(BPF_MAP_TYPE_LPM_TRIE, "r2_ep4",
	                            sizeof(struct lapis_acl_lpm_v4_key), sizeof(struct lapis_acl_ep_val),
	                            64, &(struct bpf_map_create_opts){ .sz = sizeof(struct bpf_map_create_opts), .map_flags = BPF_F_NO_PREALLOC });
	CHECK(ep4_in >= 0, "create R2 ep4 inner map");
	struct lapis_acl_lpm_v4_key epk = { .prefixlen = 32, .ip4 = ip4("8.8.8.99") };
	struct lapis_acl_ep_val epv = { .user_grp_mask = 0x1, .dev_grp_mask = 0x1 };
	CHECK(!bpf_map_update_elem(ep4_in, &epk, &epv, BPF_ANY), "insert R2 ep4");
	__u32 ep4_fd_u = (__u32)ep4_in;
	CHECK(!bpf_map_update_elem(fd_ep4, &(__u32){1}, &ep4_fd_u, BPF_ANY), "install R2 ep4 slot 1");
	close(ep4_in);
	__u32 prot_ip = PROT;
	struct lapis_acl_aux_key ak_spec = { .slot = 1, .kind = LAPIS_AUX_EP_APP, .l3_proto = LAPIS_L3_IPV4, .l4_proto = 6, .port = 8443 };
	memcpy(ak_spec.data, &prot_ip, 4);
	struct lapis_acl_aux_val av_spec = { .mask0 = (1ULL << 2) }; /* bit 2 only, NOT bit 7 */
	struct lapis_acl_aux_key ak_wild = { .slot = 1, .kind = LAPIS_AUX_EP_APP, .l4_proto = 6, .port = 8443 };
	struct lapis_acl_aux_val av_wild = { .mask0 = (1ULL << 7) }; /* bit 7 on wildcard IP! */
	CHECK(!bpf_map_update_elem(fd_aux, &ak_spec, &av_spec, BPF_ANY) &&
	      !bpf_map_update_elem(fd_aux, &ak_wild, &av_wild, BPF_ANY), "insert R2 specific + wildcard EP_APP");
	f_tcp(&f, ip4("8.8.8.99"), PROT, 45000, 8443, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 700) == XDP_DROP_ && read_acl_stat(e, 1, 6).matched_packets == 1,
	      "R2-P2-9: EP_APP ORs specific + wildcard masks (bit 7 triggers DROP)");

	/* R3-DP-P1-2: Non-fragmented TCP claiming doff=15 (60B) inside a 20B TCP payload MUST fail closed (XDP_DROP)! */
	f_tcp(&f, ip4("8.8.8.78"), PROT, 45001, 443, 0x02, 1, 0, MAC_N1);
	f.b[14 + 20 + 12] = 0xF0; /* doff=15 (60B), total ip_pl is only 20B */
	CHECK(run(e, &f, OUT_IF, T0 + 710) == XDP_DROP_,
	      "R3-DP-P1-2: non-frag TCP doff*4 > ip_pl fails closed with XDP_DROP");

	/* RFC 4443 §2.4(e.2): REJECT on ICMPv6 Redirect (type 137) MUST fall back to XDP_DROP (no XDP_TX). */
	__u8 redir6[40] = {};
	redir6[0] = 137; /* ICMPv6 Redirect */
	f_ipv6_raw(&f, MAC_N1, "2001:db9::99", "2001:db8:ffff::1", 58, redir6, sizeof(redir6));
	CHECK(run(e, &f, OUT_IF, T0 + 720) == XDP_DROP_ && read_acl_stat(e, 1, 7).matched_packets == 1,
	      "RFC 4443 §2.4(e.2): REJECT on ICMPv6 Redirect (137) falls back to XDP_DROP");

	env_free(e);
}

#endif /* LAPIS_KERN_ACL_TESTS_H */

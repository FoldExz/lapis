/* LAPIS 0.1.0 Real-Kernel Verification Tests (BPF_PROG_TEST_RUN on Linux 6.8).
 * Verifies:
 *   1. W2-02: Cross-class verified_host priority during M_ATTACK (ICMP/UDP/DNS) + per-host cap
 *   2. W2-05: Split udp_pending vs udp_server LRU prevents spoofed eviction of active UDP sessions
 *   3. W2-06: Full-subnet & gratuitous ARP capture on outside_if (no pass_unmetered bypass)
 *   4. W2-07: Dedicated LV_IPV4_FRAG budget in NORMAL/SUSPECT + macro_obs_bank fragment counting
 *   5. W2-08/W2-10/W2-11: macro_eval_mask runs active engine only + blind_egress + override_triggered + clean EV_WINDOW
 *   6. End-to-End Two-Tier In-Kernel ML (v5-PerSrc-LODA):
 *      - Spoofed zero-allocation in micro_src_obs_bank (Wang et al. 2022)
 *      - Live in-kernel warmup (128 benign obs via XDP -> PH_MICRO)
 *      - Compromised verified bot: PASS -> PROBATION (W_DROP_ML_PROBATION) -> BLOCK (W_DROP_ML_BLOCK)
 *      - Benign power-user: stays XDP_PASS throughout
 *      - SVC_ONE_WAY protection & rebaseline_seq safe reset
 */
#ifndef LAPIS_KERNEL_DATAPATH_TESTS_H
#define LAPIS_KERNEL_DATAPATH_TESTS_H

#define MICRO_TEST_PROOF_TCP   1U
#define MICRO_TEST_PROOF_DNS   2U
#define MICRO_TEST_PROOF_ECHO  3U
#define MICRO_TEST_PROOF_UDP   4U
#define MICRO_TEST_PROOF_STRONG_MASK (1U << MICRO_TEST_PROOF_TCP)

/* Complete a real passive TCP handshake (SYN-ACK reverse -> ACK forward) so ip earns verified_host. */
static void twotier_complete_tcp_hs(struct env *e, __u32 cip, __u16 cport, __u16 sport, __u64 now)
{
	struct frame f;
	f_tcp(&f, PROT, cip, sport, cport, 0x12, 7000, 5001, MAC_N3);
	CHECK(run(e, &f, IN_IF, now) == XDP_PASS_, "v5 helper: reverse SYN-ACK observed");
	f_tcp(&f, cip, PROT, cport, sport, 0x10, 5001, 7001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, now + 100ULL) == XDP_PASS_, "v5 helper: client ACK completes handshake");
}

static void twotier_drive_full_window(struct env *e, __u64 end_ns)
{
	drive_phase(e, PH_ROTATE, end_ns);
	drive_phase(e, PH_SUM, end_ns + e->cfg.settle_ns);
	for (unsigned k = 0; k < C_N; k++)
		drive_phase(e, PH_HLL0 + k, end_ns + e->cfg.settle_ns + 500ULL + k * 100ULL);
	drive_phase(e, PH_HH, end_ns + e->cfg.settle_ns + 2000ULL);
	drive_phase(e, PH_DECIDE, end_ns + e->cfg.settle_ns + 3000ULL);
	drive_phase(e, PH_MICRO, end_ns + e->cfg.settle_ns + 4000ULL);
	drive_phase(e, PH_BLOCK, end_ns + e->cfg.settle_ns + 5000ULL);
	drive_phase(e, PH_REBAL, end_ns + e->cfg.settle_ns + 6000ULL);
}

/* --------------------------------------------------------------------------
 * Test 1: W2-02 Cross-Class Verified Host Priority (ICMP / UDP / DNS in M_ATTACK)
 * -------------------------------------------------------------------------- */
static void t_twotier_w2_02_verified_host(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	/* Tight L3 pools so spoofed floods immediately exhaust LV_L3 in M_ATTACK. */
	gcra_set(&e->cfg.l3[C_ICMP], 4, 4); e->cfg.l3_rate[C_ICMP] = 4;
	gcra_set(&e->cfg.l3[C_UDP],  4, 4); e->cfg.l3_rate[C_UDP]  = 4;
	gcra_set(&e->cfg.l3[C_DNS],  4, 4); e->cfg.l3_rate[C_DNS]  = 4;
	gcra_set(&e->cfg.dns_unm,    2, 2);
	gcra_set(&e->cfg.l1v[C_ICMP], 10, 10); /* finite per-host verified cap */
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);

	/* 1. Benign host A proves return-path via TCP handshake -> earns verified_host[A]. */
	__u32 host_a = S(42);
	twotier_complete_tcp_hs(e, host_a, 41000, 443, T0 + 1000ULL);
	struct verified_host_ent vh = {};
	CHECK(!bpf_map_lookup_elem(e->m_ver_host, &host_a, &vh) && vh.exp_ns > T0 &&
	      (vh.proof_mask & MICRO_TEST_PROOF_STRONG_MASK),
	      "W2-02: completed TCP handshake populates verified_host[A] with PROOF_TCP");

	/* 1b. AUD-S24B-HOSTVER: In M_NORMAL onset (before M_ATTACK), spoofed UDP/ICMP flood
	 *     exhausts LV_L3, yet verified_host[A] still uses l1v with 0 W_DROP_L3. */
	struct frame f;
	for (unsigned i = 0; i < 30; i++) {
		__u32 spf = htonl(ntohl(ip4("198.18.0.100")) + i);
		f_icmp(&f, spf, PROT, 8, 0, (__u16)(i + 1), MAC_N1);
		run(e, &f, OUT_IF, T0 + 1100ULL + i);
		f_udp(&f, spf, PROT, 52000 + i, 9000, 64, MAC_N1);
		run(e, &f, OUT_IF, T0 + 1200ULL + i);
	}
	unsigned long long l3_icmp_norm = why(e, C_ICMP, W_DROP_L3);
	unsigned long long l3_udp_norm  = why(e, C_UDP,  W_DROP_L3);
	CHECK(l3_icmp_norm > 0 && l3_udp_norm > 0,
	      "AUD-S24B-HOSTVER: spoofed onset flood exhausts LV_L3 in M_NORMAL");
	f_icmp(&f, host_a, PROT, 8, 0, 199, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 1300ULL) == XDP_PASS_,
	      "AUD-S24B-HOSTVER: verified_host ICMP passes during M_NORMAL onset");
	f_udp(&f, host_a, PROT, 41999, 9000, 64, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 1301ULL) == XDP_PASS_,
	      "AUD-S24B-HOSTVER: verified_host UDP passes during M_NORMAL onset");
	CHECK(why(e, C_ICMP, W_DROP_L3) == l3_icmp_norm &&
	      why(e, C_UDP,  W_DROP_L3) == l3_udp_norm,
	      "AUD-S24B-HOSTVER: verified_host suffers 0 W_DROP_L3 in M_NORMAL onset");

	/* 2. Put C_ICMP, C_UDP, C_DNS into M_ATTACK and rebalance slices. */
	struct mode_s atk = {.mode = M_ATTACK, .since_epoch = 1};
	__u32 mk_icmp = e->slot * C_N + C_ICMP;
	__u32 mk_udp  = e->slot * C_N + C_UDP;
	__u32 mk_dns  = e->slot * C_N + C_DNS;
	CHECK(!bpf_map_update_elem(e->m_mode, &mk_icmp, &atk, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_mode, &mk_udp,  &atk, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_mode, &mk_dns,  &atk, BPF_ANY),
	      "W2-02: force C_ICMP, C_UDP, C_DNS into M_ATTACK");
	drive_phase(e, PH_REBAL, T0 + 2000ULL);

	/* 3. Exhaust LV_L3 (and LV_DNSU) with spoofed floods from unverified IPs. */
	unsigned char qname[64];
	int qlen = wire_name(qname, "benign.example");
	for (unsigned i = 0; i < 30; i++) {
		__u32 spf = htonl(ntohl(ip4("198.18.0.1")) + i);
		f_icmp(&f, spf, PROT, 8, 0, (__u16)(i + 1), MAC_N1);
		run(e, &f, OUT_IF, T0 + 3000ULL + i);
		f_udp(&f, spf, PROT, 50000 + i, 9000, 64, MAC_N1);
		run(e, &f, OUT_IF, T0 + 4000ULL + i);
		f_dns(&f, spf, PROT, 53, 51000 + i, (__u16)(100 + i), 1, qname, qlen, MAC_N1);
		run(e, &f, OUT_IF, T0 + 5000ULL + i);
	}
	CHECK(why(e, C_ICMP, W_DROP_L3) > 0 && why(e, C_UDP, W_DROP_L3) > 0 &&
	      why(e, C_DNS, W_DROP_DNS_UNM) > 0,
	      "W2-02: spoofed floods exhaust global L3/DNSU pools in M_ATTACK");

	/* 4. Host A sends benign ICMP echo & UDP to registered port -> 0 W_DROP_L3;
	 *    unmatched C_DNS (sport=53 response without dns_q) MUST NOT bypass LV_DNSU (C1-P0-3). */
	unsigned long long l3_icmp_before = why(e, C_ICMP, W_DROP_L3);
	unsigned long long l3_udp_before  = why(e, C_UDP,  W_DROP_L3);
	unsigned long long dns_unm_before = why(e, C_DNS,  W_DROP_DNS_UNM);
	for (unsigned i = 0; i < 5; i++) {
		f_icmp(&f, host_a, PROT, 8, 0, (__u16)(200 + i), MAC_N1);
		CHECK(run(e, &f, OUT_IF, T0 + 6000ULL + i) == XDP_PASS_,
		      "W2-02: verified_host ICMP passes during M_ATTACK (%u)", i);
		f_udp(&f, host_a, PROT, 42000 + i, 9000, 64, MAC_N1);
		CHECK(run(e, &f, OUT_IF, T0 + 7000ULL + i) == XDP_PASS_,
		      "W2-02: verified_host UDP passes during M_ATTACK (%u)", i);
		f_dns(&f, host_a, PROT, 53, 43000 + i, (__u16)(300 + i), 1, qname, qlen, MAC_N1);
		CHECK(run(e, &f, OUT_IF, T0 + 8000ULL + i) == XDP_DROP_,
		      "C1-P0-3: verified_host unmatched C_DNS does not bypass exhausted LV_DNSU (%u)", i);
	}
	CHECK(why(e, C_ICMP, W_DROP_L3) == l3_icmp_before &&
	      why(e, C_UDP,  W_DROP_L3) == l3_udp_before &&
	      why(e, C_DNS,  W_DROP_DNS_UNM) == dns_unm_before + 5,
	      "W2-02/C1-P0-3: verified_host suffers 0 W_DROP_L3 on ICMP/UDP while unmatched C_DNS drops");

	/* 5. Compromised verified_host still obeys per-host l1v cap (W_DROP_L1). */
	unsigned dropped_l1 = 0;
	for (unsigned i = 0; i < 20; i++) {
		f_icmp(&f, host_a, PROT, 8, 0, (__u16)(500 + i), MAC_N1);
		if (run(e, &f, OUT_IF, T0 + 9000ULL + i) == XDP_DROP_) dropped_l1++;
	}
	CHECK(dropped_l1 > 0 && why(e, C_ICMP, W_DROP_L1) > 0,
	      "W2-02: compromised verified_host is capped by per-host ver_bud (l1v)");
	env_free(e);
}

/* --------------------------------------------------------------------------
 * Test 2: W2-05 Split udp_pending vs udp_server Active LRU Isolation
 * -------------------------------------------------------------------------- */
static void t_twotier_w2_05_udp_pending_isolation(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	/* Raise L3/L2/L1u so spoofed packets actually reach S5 pk_admit and hammer udp_pending. */
	gcra_set(&e->cfg.l1u[C_UDP], 0, 0);
	gcra_set(&e->cfg.l2[C_UDP],  0, 0);
	gcra_set(&e->cfg.l3[C_UDP],  0, 0);
	gcra_set(&e->cfg.l4[C_UDP],  0, 0);
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);

	/* 1. Promote benign UDP session B to active udp_server (HS_ACTIVE_BIT). */
	__u32 benign = S(55);
	struct frame req, rep;
	f_udp(&req, benign, PROT, 44444, 9000, 60, MAC_N1);
	f_udp(&rep, PROT, benign, 9000, 44444, 60, MAC_N3);
	CHECK(run(e, &req, OUT_IF, T0 + 10) == XDP_PASS_ &&
	      run(e, &rep, IN_IF,  T0 + 20) == XDP_PASS_ &&
	      run(e, &req, OUT_IF, T0 + 30) == XDP_PASS_ &&
	      run(e, &rep, IN_IF,  T0 + 40) == XDP_PASS_,
	      "W2-05: promote benign UDP client via 4-packet exchange");

	struct u5_key bkey = {.remote = benign, .local = PROT, .rport = 44444, .lport = 9000, .proto = 17};
	struct exp_ent active_ent = {}, pend_ent = {};
	CHECK(!bpf_map_lookup_elem(e->m_udp_srv, &bkey, &active_ent) &&
	      (active_ent.exp_ns & HS_ACTIVE_BIT) &&
	      bpf_map_lookup_elem(e->m_udp_pend, &bkey, &pend_ent) == -ENOENT,
	      "W2-05: promoted session lives in udp_server (HS_ACTIVE_BIT) and removed from udp_pending");

	/* 2. Flood 500 spoofed UDP 5-tuples to server port 9000. */
	for (unsigned i = 0; i < 500; i++) {
		__u32 spf = htonl(ntohl(ip4("198.18.0.1")) + (i & 255));
		f_udp(&req, spf, PROT, (__u16)(20000 + i), 9000, 60, MAC_N1);
		run(e, &req, OUT_IF, T0 + 1000ULL + i);
	}
	int srv_cnt = count_map(e->m_udp_srv, sizeof(struct u5_key));
	int pend_cnt = count_map(e->m_udp_pend, sizeof(struct u5_key));
	CHECK(srv_cnt == 1 && pend_cnt >= 200,
	      "W2-05: spoofed UDP flood populates udp_pending (%d) while udp_server stays strictly 1 (%d)",
	      pend_cnt, srv_cnt);

	/* 3. Benign session B is untouched and passes as W_PASS_VERIFIED. */
	f_udp(&req, benign, PROT, 44444, 9000, 60, MAC_N1);
	unsigned long long ver_before = why(e, C_UDP, W_PASS_VERIFIED);
	CHECK(run(e, &req, OUT_IF, T0 + 5000ULL) == XDP_PASS_ &&
	      why(e, C_UDP, W_PASS_VERIFIED) == ver_before + 1,
	      "W2-05: active benign UDP session remains verified after spoofed flood");
	env_free(e);
}

/* --------------------------------------------------------------------------
 * Test 3: W2-06 Full-Subnet & Gratuitous ARP Scope (No pass_unmetered Bypass)
 * -------------------------------------------------------------------------- */
static void t_twotier_w2_06_arp_full_subnet(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	env_epoch(e, 1, T0);
	struct frame f;

	/* 1. Non-gateway ARP inside outside_net (192.168.10.77 != 192.168.10.2) enters C_ARP pipeline. */
	f_arp(&f, 1, MAC_N1, MAC_N1, S(100), ip4("192.168.10.77"));
	CHECK(run(e, &f, OUT_IF, T0 + 10) == XDP_PASS_ &&
	      why(e, C_N, W_OUT_OF_SCOPE) == 0 && why(e, C_ARP, W_PASS_BUDGET) == 1,
	      "W2-06: non-gateway outside_net ARP enters C_ARP pipeline (0 W_OUT_OF_SCOPE)");

	/* 2. DAI spoof check (MAC != SHA) catches forged non-gateway ARP instead of passing unmetered. */
	f_arp(&f, 1, MAC_N1, MAC_X, S(100), ip4("192.168.10.77"));
	CHECK(run(e, &f, OUT_IF, T0 + 20) == XDP_DROP_ && why(e, C_ARP, W_DROP_SPOOF) == 1,
	      "W2-06: forged non-gateway ARP dropped by DAI S1 check");

	/* 3. Gratuitous ARP (spa == tpa) also enters C_ARP pipeline. */
	f_arp(&f, 2, MAC_N1, MAC_N1, S(101), S(101));
	CHECK(run(e, &f, OUT_IF, T0 + 30) == XDP_PASS_ &&
	      why(e, C_N, W_OUT_OF_SCOPE) == 0 && pcb_sum(e, 1).off_pkts[C_ARP] == 3,
	      "W2-06: gratuitous ARP enters C_ARP pipeline and offered counters");
	env_free(e);
}

/* --------------------------------------------------------------------------
 * Test 4: W2-07 Dedicated IPv4 Fragment Budget (LV_IPV4_FRAG) in NORMAL & SUSPECT
 * -------------------------------------------------------------------------- */
static void t_twotier_w2_07_ipv4_frag_budget(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	gcra_set(&e->cfg.ipv4_frag, 5, 5); /* strict 5 pps / burst 5 */
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);

	/* 1. NORMAL mode: send 12 non-first IPv4 fragments (offset = 2 -> 16 bytes). */
	struct frame f;
	int pass_norm = 0, drop_norm = 0;
	for (int i = 0; i < 12; i++) {
		f_udp(&f, S(100), PROT, 40000 + i, 9000, 32, MAC_N1);
		p16(f.b, 20, 2); /* non-first fragment (off=2, MF=0) */
		int rc = run(e, &f, OUT_IF, T0 + 1000ULL + i);
		if (rc == XDP_PASS_) pass_norm++;
		else if (rc == XDP_DROP_) drop_norm++;
	}
	CHECK(pass_norm == 5 && drop_norm == 7 && why(e, C_UDP, W_DROP_FRAG) == 7,
	      "W2-07: NORMAL mode meters non-first IPv4 fragments via LV_IPV4_FRAG (pass=%d drop=%d)",
	      pass_norm, drop_norm);

	/* 2. SUSPECT mode: advance 2s to refill, verify LV_IPV4_FRAG still caps non-first fragments. */
	struct mode_s sus = {.mode = M_SUSPECT, .since_epoch = 1};
	__u32 mk_udp = e->slot * C_N + C_UDP;
	CHECK(!bpf_map_update_elem(e->m_mode, &mk_udp, &sus, BPF_ANY), "W2-07: set C_UDP M_SUSPECT");
	int pass_sus = 0, drop_sus = 0;
	for (int i = 0; i < 10; i++) {
		f_udp(&f, S(101), PROT, 41000 + i, 9000, 32, MAC_N1);
		p16(f.b, 20, 3); /* non-first fragment */
		int rc = run(e, &f, OUT_IF, T0 + 2ULL * L_NS + i);
		if (rc == XDP_PASS_) pass_sus++;
		else if (rc == XDP_DROP_) drop_sus++;
	}
	CHECK(pass_sus == 5 && drop_sus == 5 && why(e, C_UDP, W_DROP_FRAG) == 12,
	      "W2-07: SUSPECT mode meters non-first IPv4 fragments via LV_IPV4_FRAG (pass=%d drop=%d)",
	      pass_sus, drop_sus);

	/* 3. Verify macro_obs_bank explicitly counted all 22 fragments. */
	struct macro_obs_counts *obs = calloc(e->ncpu, sizeof(*obs));
	__u32 okey = 1U * C_N + C_UDP;
	__u64 tot_frags = 0;
	if (!bpf_map_lookup_elem(e->m_macro_obs_bank, &okey, obs))
		for (int c = 0; c < e->ncpu; c++) tot_frags += obs[c].ipv4_frags;
	free(obs);
	CHECK(tot_frags == 22, "W2-07: macro_obs_bank recorded all 22 IPv4 fragments (got %llu)",
	      (unsigned long long)tot_frags);
	env_free(e);
}

/* --------------------------------------------------------------------------
 * Test 5: W2-08 macro_eval_mask + W2-10 blind_egress + Override Telemetry
 * -------------------------------------------------------------------------- */
struct micro_win_ev_cap {
	unsigned seen_mask;
	unsigned override_udp;
	unsigned macro_eng_ok;
	unsigned ml_ready_seen;
};

static int micro_cap_win_cb(void *ctx, void *data, size_t size)
{
	struct micro_win_ev_cap *cap = ctx;
	const struct lapis_event *ev = data;
	if (size != sizeof(*ev) || ev->type != EV_WINDOW) return 0;
	if (ev->cls < C_N) cap->seen_mask |= (1U << ev->cls);
	if (ev->macro_engine == MACRO_ENG_R_PLUS && ev->version == LAPIS_SCHEMA_VERSION) cap->macro_eng_ok++;
	if (ev->cls == C_UDP && ev->override_triggered) cap->override_udp = 1;
	if (ev->ml_ready) cap->ml_ready_seen = 1;
	return 0;
}

static void t_twotier_w2_08_macro_eval_mask(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	/* Default macro_eval_mask = (1 << MACRO_ENG_R_PLUS), blind_egress = 1. */
	e->cfg.blind_egress = 1;
	e->cfg.l3_rate[C_UDP] = 10;
	e->cfg.floor_pps[C_UDP] = 10;
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);

	/* Warm rotation (window 1 completes sc->started=1) then window 2 triggers Hard Capacity Override on C_UDP. */
	struct frame f;
	for (int i = 0; i < 6; i++) {
		f_tcp(&f, S(10), PROT, 40000 + i, 443, 0x02, 100 + i, 0, MAC_N1);
		run(e, &f, OUT_IF, T0 + 1000ULL + i * 100ULL);
	}
	twotier_drive_full_window(e, T0 + L_NS);

	__u64 t1 = T0 + L_NS + e->cfg.settle_ns + 10000ULL;
	/* Send 60 unverified UDP packets (> 4x l3_rate=10 -> z10[3] >= 13107 -> Hard Capacity Override!). */
	for (int i = 0; i < 60; i++) {
		f_udp(&f, S(10 + (i & 7)), PROT, 42000 + i, 9000, 64, MAC_N1);
		run(e, &f, OUT_IF, t1 + 1000ULL + i * 100ULL);
	}
	struct micro_win_ev_cap cap = {};
	struct ring_buffer *rb = ring_buffer__new(e->m_events, micro_cap_win_cb, &cap, NULL);
	CHECK(rb != NULL, "W2-08: open ringbuf for EV_WINDOW check");
	if (rb) {
		/* Drain window 1 events first */
		ring_buffer__consume(rb);
		memset(&cap, 0, sizeof(cap));
		twotier_drive_full_window(e, t1 + L_NS);
		ring_buffer__consume(rb);
		ring_buffer__free(rb);
	}

	/* Verify ONLY MACRO_ENG_R_PLUS (0) was evaluated (eval_count == 2); engines 1..5 have eval_count == 0! */
	int only_r_plus = 1;
	for (__u32 eng = 0; eng < MACRO_ENG_N; eng++) {
		__u32 idx = eng * C_N + C_UDP;
		struct macro_cls_state st = {};
		if (bpf_map_lookup_elem(e->m_macro_state, &idx, &st)) { only_r_plus = 0; break; }
		if (eng == MACRO_ENG_R_PLUS && st.eval_count != 2) only_r_plus = 0;
		if (eng != MACRO_ENG_R_PLUS && st.eval_count != 0) only_r_plus = 0;
	}
	CHECK(only_r_plus, "W2-08: macro_eval_mask executes ONLY LAPIS-R+ (engines 1..5 eval_count == 0)");
	CHECK(cap.seen_mask == ((1U << C_N) - 1U) && cap.macro_eng_ok == C_N && cap.override_udp == 1,
	      "W2-08/W2-11: EV_WINDOW emits explicit macro_engine=R+ and override_triggered=1 on saturation");

	/* Verify blind_egress propagated into macro_scratch.obs.blind_egress (W2-10). */
	__u32 zero = 0;
	struct macro_scratch_buf sc = {};
	CHECK(!bpf_map_lookup_elem(mapfd(e->o, "macro_scratch"), &zero, &sc) && sc.obs.blind_egress == 1,
	      "W2-10: explicit cfg.blind_egress=1 propagates to Tier 2A observation");
	env_free(e);
}

/* --------------------------------------------------------------------------
 * Test 6: End-to-End Two-Tier In-Kernel ML (v5-PerSrc-LODA) + Spoofed 0-Alloc
 * -------------------------------------------------------------------------- */
struct micro_src_ev_cap {
	unsigned prob_events;
	unsigned blk_events;
	unsigned demote_prob_events;
	unsigned pass_events;
	unsigned shadow_pub_seen;
	__u32 last_bot_score;
	__u32 last_bot_cusum;
	__u64 last_bot_pkts;
	__u32 last_bot_pub;
	__u32 last_demote_pub;
	__u32 last_pass_pub;
	__u32 target_bot_ip;
	unsigned benign_events;
	__u32 target_benign_ip;
};

static int micro_cap_src_cb(void *ctx, void *data, size_t size)
{
	struct micro_src_ev_cap *cap = ctx;
	const struct lapis_event *ev = data;
	if (size != sizeof(*ev) || ev->type != EV_MICRO_SRC) return 0;
	if ((__u32)ev->ip == cap->target_bot_ip) {
		if (ev->src_action == MICRO_ACT_PROBATION) {
			cap->prob_events++;
			if (ev->prev_src_action == MICRO_ACT_BLOCK) {
				cap->demote_prob_events++;
				cap->last_demote_pub = ev->aux0;
			}
		}
		if (ev->src_action == MICRO_ACT_BLOCK) cap->blk_events++;
		if (ev->src_action == MICRO_ACT_PASS) {
			cap->pass_events++;
			cap->last_pass_pub = ev->aux0;
		}
		if (ev->aux0 == MICRO_PUB_SHADOW) cap->shadow_pub_seen++;
		cap->last_bot_score = ev->loda_score;
		cap->last_bot_cusum = ev->src_cusum;
		cap->last_bot_pkts = ev->off_pkts;
		cap->last_bot_pub = ev->aux0;
	}
	if ((__u32)ev->ip == cap->target_benign_ip && ev->src_action != MICRO_ACT_PASS)
		cap->benign_events++;
	return 0;
}

static void t_twotier_e2e_loda(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	/* Keep macro pools spacious so we isolate Tier 2B micro behavior cleanly. */
	for (int k = 0; k < C_N; k++) {
		gcra_set(&e->cfg.l1v[k], 50000, 50000);
		gcra_set(&e->cfg.l4[k],  50000, 50000);
		e->cfg.l4_rate[k] = 50000;
	}
	gcra_set(&e->cfg.probation_rl, 5, 5); /* clear probation cap: 5 burst */
	e->cfg.detection_mode = DETECT_MODE_TWOTIER;
	e->cfg.micro_ver_host_ttl_s = 600;
	e->cfg.ttl_ver_s = 600;
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);

	/* ---- Part A: Spoofed Zero-Allocation (Wang et al. 2022) ---- */
	struct frame f;
	for (unsigned i = 0; i < 200; i++) {
		__u32 spf = htonl(ntohl(ip4("198.18.0.1")) + i);
		f_udp(&f, spf, PROT, (__u16)(30000 + i), 9000, 64, MAC_N1);
		run(e, &f, OUT_IF, T0 + 1000ULL + i * 10ULL);
		f_tcp(&f, spf, PROT, (__u16)(31000 + i), 443, 0x02, 100 + i, 0, MAC_N1);
		run(e, &f, OUT_IF, T0 + 4000ULL + i * 10ULL);
		f_icmp(&f, spf, PROT, 8, 0, (__u16)(1 + i), MAC_N1);
		run(e, &f, OUT_IF, T0 + 7000ULL + i * 10ULL);
	}
	__u32 b1 = 1;
	struct micro_cand_ring ring = {};
	bpf_map_lookup_elem(e->m_micro_cand, &b1, &ring);
	int obs0_cnt = count_map(e->m_micro_obs0, sizeof(__u32));
	int obs1_cnt = count_map(e->m_micro_obs1, sizeof(__u32));
	CHECK(obs0_cnt == 0 && obs1_cnt == 0 && ring.count == 0,
	      "v5 E2E: 600 spoofed packets allocate 0 entries in v5_src_obs_bank (obs0=%d obs1=%d cand=%u)",
	      obs0_cnt, obs1_cnt, ring.count);

	/* ---- Part B: Live In-Kernel Warmup (128 benign obs via real XDP -> PH_MICRO) ---- */
	/* Establish 32 benign TCP flows + 1 benign power-user + 1 compromised bot (all verified). */
	__u32 base_ip = ntohl(ip4("198.18.0.10"));
	__u32 power_user = htonl(base_ip + 40);
	__u32 bot_ip     = htonl(base_ip + 90);
	__u64 now = T0 + 50000ULL;
	for (unsigned h = 0; h < 32; h++)
		twotier_complete_tcp_hs(e, htonl(base_ip + h), (__u16)(40000 + h), 443, now + h * 1000ULL);
	twotier_complete_tcp_hs(e, power_user, 45000, 443, now + 40000ULL);
	twotier_complete_tcp_hs(e, bot_ip,     46000, 443, now + 41000ULL);

	/* Rotate cleanly into epoch 2 before warmup. */
	__u64 ep_start = T0 + L_NS;
	twotier_drive_full_window(e, ep_start);
	ep_start += e->cfg.settle_ns + 10000ULL;

	/* 4 warmup epochs x 32 benign hosts = 128 diverse benign observations -> ml_ready == 1! */
	static const __u16 benign_lens[8] = {64, 148, 310, 720, 1180, 92, 1380, 420};
	static const __u64 benign_iats[8] = {15000000ULL, 82000000ULL, 27000000ULL, 110000000ULL,
	                                     43000000ULL, 95000000ULL, 19000000ULL, 68000000ULL};
	for (unsigned w = 0; w < 4; w++) {
		for (unsigned h = 0; h < 32; h++) {
			__u32 ip = htonl(base_ip + h);
			__u64 ts = ep_start + 5000000ULL + ((__u64)h * 3000000ULL);
			for (unsigned p = 0; p < 8; p++) {
				__u16 plen = benign_lens[(p + h + w) & 7];
				f_tcp(&f, ip, PROT, (__u16)(40000 + h), 443, 0x10, 5001 + p * 10, 7001, MAC_N1);
				if (plen > f.n) {
					f.n = plen;
					p16(f.b, 16, (__u16)(plen - 14));
				}
				run(e, &f, OUT_IF, ts);
				/* Bidirectional reply via DIR_REV increments reply_pkts! */
				f_tcp(&f, PROT, ip, 443, (__u16)(40000 + h), 0x10, 7001, 5001 + p * 10, MAC_N3);
				run(e, &f, IN_IF, ts + 200000ULL);
				ts += benign_iats[(p + h + w) & 7];
			}
		}
		twotier_drive_full_window(e, ep_start + L_NS);
		ep_start += L_NS + e->cfg.settle_ns + 10000ULL;
	}

	__u32 zero = 0;
	struct micro_pop_state pop = {};
	struct tstate ts_cur = {};
	CHECK(!bpf_map_lookup_elem(e->m_micro_pop, &zero, &pop) &&
	      !bpf_map_lookup_elem(mapfd(e->o, "tstate"), &zero, &ts_cur) &&
	      pop.loda.total_ref >= MICRO_WARMUP_MIN && pop.loda.has_base == 1 && ts_cur.ml_ready == 1,
	      "v5 E2E: live in-kernel XDP->PH_MICRO warmup complete (total_ref=%u ml_ready=%u)",
	      pop.loda.total_ref, ts_cur.ml_ready);

	/* ---- Part C: Compromised Verified Bot vs Benign Power-User ---- */
	struct micro_src_ev_cap cap = {.target_bot_ip = bot_ip, .target_benign_ip = power_user};
	struct ring_buffer *rb = ring_buffer__new(e->m_events, micro_cap_src_cb, &cap, NULL);
	CHECK(rb != NULL, "v5 E2E: open ringbuf for EV_V5_SRC");
	if (rb) ring_buffer__consume(rb); /* drain warmup events */

	int saw_prob_drop = 0, saw_blk_drop = 0, power_drops = 0;
	for (unsigned w = 0; w < 6; w++) {
		/* Benign power-user: 12 varied-size, jittered-IAT, bidirectional packets/epoch */
		__u64 pts = ep_start + 10000000ULL;
		for (unsigned p = 0; p < 12; p++) {
			__u16 plen = benign_lens[(p + w) & 7];
			f_tcp(&f, power_user, PROT, 45000, 443, 0x10, 5001 + p * 10, 7001, MAC_N1);
			if (plen > f.n) {
				f.n = plen;
				p16(f.b, 16, (__u16)(plen - 14));
			}
			if (run(e, &f, OUT_IF, pts) != XDP_PASS_) power_drops++;
			f_tcp(&f, PROT, power_user, 443, 45000, 0x10, 7001, 5001 + p * 10, MAC_N3);
			run(e, &f, IN_IF, pts + 200000ULL);
			pts += benign_iats[(p + w) & 7];
		}

		/* Compromised verified bot: 16 constant-size (60B), strictly periodic (1ms),
		 * single-subwindow, port-churning, unreciprocated packets via verified_host! */
		__u64 bts = ep_start + 1000000ULL;
		for (unsigned p = 0; p < 16; p++) {
			f_udp(&f, bot_ip, PROT, (__u16)(46000 + p), (__u16)(9000 + (p % 3)), 18, MAC_N1);
			int rc = run(e, &f, OUT_IF, bts);
			if (rc == XDP_DROP_) {
				if (why(e, C_UDP, W_DROP_ML_PROBATION) > 0) saw_prob_drop = 1;
				if (why(e, C_UDP, W_DROP_ML_BLOCK) > 0) saw_blk_drop = 1;
			}
			bts += 1000000ULL; /* exact 1 ms periodic IAT, all inside sub-window 0 */
		}

		/* Drive window + micro tick (also exercise t_micro_tick directly on epoch w==0) */
		drive_phase(e, PH_ROTATE, ep_start + L_NS);
		drive_phase(e, PH_SUM, ep_start + L_NS + e->cfg.settle_ns);
		for (unsigned k = 0; k < C_N; k++)
			drive_phase(e, PH_HLL0 + k, ep_start + L_NS + e->cfg.settle_ns + 500ULL + k * 100ULL);
		drive_phase(e, PH_HH, ep_start + L_NS + e->cfg.settle_ns + 2000ULL);
		drive_phase(e, PH_DECIDE, ep_start + L_NS + e->cfg.settle_ns + 3000ULL);
		if (w == 0) {
			__u64 tnow = ep_start + L_NS + e->cfg.settle_ns + 4000ULL;
			env_set_now(e, tnow);
			struct frame dummy = {.n = 64};
			CHECK(run_prog(e, "t_micro_tick", &dummy) == XDP_PASS_, "v5 E2E: t_micro_tick executes cleanly");
		} else {
			drive_phase(e, PH_MICRO, ep_start + L_NS + e->cfg.settle_ns + 4000ULL);
		}
		drive_phase(e, PH_BLOCK, ep_start + L_NS + e->cfg.settle_ns + 5000ULL);
		drive_phase(e, PH_REBAL, ep_start + L_NS + e->cfg.settle_ns + 6000ULL);
		if (rb) ring_buffer__consume(rb);
		ep_start += L_NS + e->cfg.settle_ns + 10000ULL;
	}
	struct micro_src_state bot_st = {}, pwr_st = {};
	struct micro_src_policy_ent bot_pol = {};
	bpf_map_lookup_elem(e->m_micro_st, &bot_ip, &bot_st);
	bpf_map_lookup_elem(e->m_micro_st, &power_user, &pwr_st);
	bpf_map_lookup_elem(e->m_micro_pol, &bot_ip, &bot_pol);

	CHECK(cap.prob_events >= 1 && cap.blk_events >= 1 &&
	      cap.last_bot_pkts > 0 && cap.last_bot_pub == MICRO_PUB_ENFORCED &&
	      bot_st.action == MICRO_ACT_BLOCK && bot_pol.action == MICRO_ACT_BLOCK,
	      "v5 E2E: compromised bot escalates PASS->PROBATION->BLOCK (prob_ev=%u blk_ev=%u pkts=%llu pub=%u score=%u cusum=%u)",
	      cap.prob_events, cap.blk_events, (unsigned long long)cap.last_bot_pkts, cap.last_bot_pub,
	      cap.last_bot_score, cap.last_bot_cusum);
	CHECK(saw_prob_drop && saw_blk_drop && why(e, C_UDP, W_DROP_ML_PROBATION) > 0 &&
	      why(e, C_UDP, W_DROP_ML_BLOCK) > 0,
	      "v5 E2E: XDP enforces PROBATION_RL (W_DROP_ML_PROBATION=%llu) then BLOCK (W_DROP_ML_BLOCK=%llu)",
	      why(e, C_UDP, W_DROP_ML_PROBATION), why(e, C_UDP, W_DROP_ML_BLOCK));
	CHECK(power_drops == 0 && pwr_st.action == MICRO_ACT_PASS && cap.benign_events == 0,
	      "v5 E2E: benign power-user stays XDP_PASS with 0 drops and 0 FP escalations");

	/* ---- Part C2 (B04): BLOCK expiry transition publishes PROBATION without re-block loop,
	 * and de-escalation to PASS emits MICRO_PUB_ENFORCED (never MICRO_PUB_SHADOW in TWOTIER). ---- */
	CHECK(bot_pol.exp_ns > ep_start, "B04: active BLOCK policy has future exp_ns");
	ep_start = bot_pol.exp_ns + 100000ULL;
	twotier_drive_full_window(e, ep_start);
	ep_start += e->cfg.settle_ns + 10000ULL;
	if (rb) ring_buffer__consume(rb);

	/* Transition epoch right after BLOCK TTL expiry: even if an asymmetric burst hits this
	 * transition epoch, Opsi A skips micro_persrc_step() for 1 epoch and publishes PROBATION. */
	__u64 bts_exp = ep_start + 1000000ULL;
	for (unsigned p = 0; p < 16; p++) {
		f_udp(&f, bot_ip, PROT, (__u16)(47000 + p), (__u16)(9000 + (p % 3)), 18, MAC_N1);
		run(e, &f, OUT_IF, bts_exp);
		bts_exp += 1000000ULL;
	}
	twotier_drive_full_window(e, ep_start + L_NS);
	if (rb) ring_buffer__consume(rb);
	ep_start += L_NS + e->cfg.settle_ns + 10000ULL;

	bpf_map_lookup_elem(e->m_micro_st, &bot_ip, &bot_st);
	bpf_map_lookup_elem(e->m_micro_pol, &bot_ip, &bot_pol);
	CHECK(bot_st.action == MICRO_ACT_PROBATION && bot_st.calm == 0 &&
	      bot_st.cusum <= (MICRO_CUSUM_PROB >> 1) &&
	      bot_pol.action == MICRO_ACT_PROBATION && bot_pol.pad == 1 && bot_pol.exp_ns > ep_start,
	      "B04: BLOCK expiry demotes to PROBATION and publishes immediately without re-block loop (st=%u pol=%u pad=%u cusum=%u)",
	      bot_st.action, bot_pol.action, bot_pol.pad, bot_st.cusum);
	CHECK(cap.demote_prob_events == 1 && cap.last_demote_pub == MICRO_PUB_ENFORCED,
	      "B04: BLOCK->PROBATION transition emits EV_V5_SRC with V5_PUB_ENFORCED (ev=%u pub=%u)",
	      cap.demote_prob_events, cap.last_demote_pub);

	/* Verify non-flow traffic passes under PROBATION (not blocked by W_DROP_ML_BLOCK). */
	f_udp(&f, bot_ip, PROT, 47999, 9000, 64, MAC_N1);
	CHECK(run(e, &f, OUT_IF, ep_start + 500000ULL) == XDP_PASS_,
	      "B04: non-flow packet passes XDP immediately under PROBATION after BLOCK expiry");

	/* Benign recovery over MICRO_CALM_WINS epochs matching the learned benign traffic profile. */
	int rec_drops = 0;
	for (unsigned w = 0; w < MICRO_CALM_WINS + 1U; w++) {
		__u64 pts = ep_start + 10000000ULL;
		for (unsigned p = 0; p < 8; p++) {
			__u16 plen = benign_lens[(p + w) & 7];
			f_tcp(&f, bot_ip, PROT, 46000, 443, 0x10, 6001 + w * 100 + p * 10, 8001, MAC_N1);
			if (plen > f.n) {
				f.n = plen;
				p16(f.b, 16, (__u16)(plen - 14));
			}
			if (run(e, &f, OUT_IF, pts) != XDP_PASS_) rec_drops++;
			f_tcp(&f, PROT, bot_ip, 443, 46000, 0x10, 8001, 6001 + w * 100 + p * 10, MAC_N3);
			run(e, &f, IN_IF, pts + 200000ULL);
			pts += benign_iats[(p + w) & 7];
		}
		twotier_drive_full_window(e, ep_start + L_NS);
		if (rb) ring_buffer__consume(rb);
		ep_start += L_NS + e->cfg.settle_ns + 10000ULL;
	}
	if (rb) ring_buffer__free(rb);

	bpf_map_lookup_elem(e->m_micro_st, &bot_ip, &bot_st);
	bpf_map_lookup_elem(e->m_micro_pol, &bot_ip, &bot_pol);
	CHECK(rec_drops == 0 && bot_st.action == MICRO_ACT_PASS &&
	      bot_pol.action == MICRO_ACT_PASS && bot_pol.pad == 0 && bot_pol.exp_ns == 0,
	      "B04: benign traffic passes during PROBATION and recovers cleanly to PASS (drops=%d st=%u pol=%u pad=%u score=%u cusum=%u calm=%u)",
	      rec_drops, bot_st.action, bot_pol.action, bot_pol.pad, bot_st.last_score, bot_st.cusum, bot_st.calm);
	CHECK(cap.pass_events >= 1 && cap.last_pass_pub == MICRO_PUB_ENFORCED && cap.shadow_pub_seen == 0,
	      "B04: TWOTIER de-escalation to PASS emits V5_PUB_ENFORCED with 0 V5_PUB_SHADOW (pass_ev=%u pub=%u shadow=%u)",
	      cap.pass_events, cap.last_pass_pub, cap.shadow_pub_seen);

	/* ---- Part D: Safe rebaseline_seq reset ---- */
	e->cfg.rebaseline_seq = 1;
	env_cfg_write(e);
	env_slices(e);
	drive_phase(e, PH_MICRO, ep_start + 1000ULL);
	CHECK(!bpf_map_lookup_elem(e->m_micro_pop, &zero, &pop) &&
	      !bpf_map_lookup_elem(mapfd(e->o, "tstate"), &zero, &ts_cur) &&
	      pop.loda.total_ref == 0 && ts_cur.ml_ready == 0,
	      "v5 E2E: cfg.rebaseline_seq safely resets micro_pop_state (total_ref=0, ml_ready=0)");

	env_free(e);
}

/* --------------------------------------------------------------------------
 * Test 7: R1 Cross-Class Proof Isolation (PROOF_STRONG_MASK) & No Weak Writes
 * -------------------------------------------------------------------------- */
static void t_twotier_r1_proof_isolation(void)
{
	/* Part (a): UDP_SECOND promotion sets udp_server without verified_host;
	 * matched DNS and ICMP replies do not insert into verified_host. */
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	env_epoch(e, 1, T0);

	__u32 udp_peer = S(210);
	struct frame req, rep;
	f_udp(&req, udp_peer, PROT, 44100, 9000, 60, MAC_N1);
	f_udp(&rep, PROT, udp_peer, 9000, 44100, 60, MAC_N3);
	CHECK(run(e, &req, OUT_IF, T0 + 10) == XDP_PASS_ &&
	      run(e, &rep, IN_IF,  T0 + 20) == XDP_PASS_ &&
	      run(e, &req, OUT_IF, T0 + 30) == XDP_PASS_ &&
	      run(e, &rep, IN_IF,  T0 + 40) == XDP_PASS_,
	      "R1(a): UDP_SECOND promotion 4-packet exchange succeeds");

	struct u5_key ukey = {.remote = udp_peer, .local = PROT, .rport = 44100, .lport = 9000, .proto = 17};
	struct exp_ent srv_ent = {};
	struct verified_host_ent vh = {};
	CHECK(!bpf_map_lookup_elem(e->m_udp_srv, &ukey, &srv_ent) && (srv_ent.exp_ns & HS_ACTIVE_BIT) &&
	      bpf_map_lookup_elem(e->m_ver_host, &udp_peer, &vh) == -ENOENT,
	      "R1(a): UDP_SECOND populates udp_server without inserting into verified_host");

	__u32 dns_peer = S(211);
	unsigned char qname[64];
	int qlen = wire_name(qname, "r1check.example");
	f_dns(&req, PROT, dns_peer, 45100, 53, 0x4242, 0, qname, qlen, MAC_N3);
	f_dns(&rep, dns_peer, PROT, 53, 45100, 0x4242, 1, qname, qlen, MAC_N1);
	CHECK(run(e, &req, IN_IF,  T0 + 100) == XDP_PASS_ &&
	      run(e, &rep, OUT_IF, T0 + 110) == XDP_PASS_ &&
	      why(e, C_DNS, W_PASS_DNS_MATCH) == 1 &&
	      bpf_map_lookup_elem(e->m_ver_host, &dns_peer, &vh) == -ENOENT,
	      "R1(a): matched DNS reply passes without inserting into verified_host");

	__u32 icmp_peer = S(212);
	f_icmp(&req, PROT, icmp_peer, 8, 0, 99, MAC_N3);
	f_icmp(&rep, icmp_peer, PROT, 0, 0, 99, MAC_N1);
	CHECK(run(e, &req, IN_IF,  T0 + 200) == XDP_PASS_ &&
	      run(e, &rep, OUT_IF, T0 + 210) == XDP_PASS_ &&
	      why(e, C_ICMP, W_PASS_VERIFIED) == 1 &&
	      bpf_map_lookup_elem(e->m_ver_host, &icmp_peer, &vh) == -ENOENT,
	      "R1(a): matched ICMP echo reply passes without inserting into verified_host");
	env_free(e);

	/* Part (b) & (c): Manually populated PROOF_UDP / PROOF_ECHO / PROOF_DNS cannot bypass
	 * LV_L3 / LV_DNSU during M_ATTACK and allocate 0 entries in micro_src_obs_{0,1},
	 * whereas PROOF_TCP still grants host_ver priority across ICMP/UDP/DNS. */
	e = env_new(OBJ, F_ENFORCE, 0);
	e->cfg.detection_mode = DETECT_MODE_TWOTIER;
	gcra_set(&e->cfg.l3[C_ICMP], 4, 4); e->cfg.l3_rate[C_ICMP] = 4;
	gcra_set(&e->cfg.l3[C_UDP],  4, 4); e->cfg.l3_rate[C_UDP]  = 4;
	gcra_set(&e->cfg.l3[C_DNS],  4, 4); e->cfg.l3_rate[C_DNS]  = 4;
	gcra_set(&e->cfg.dns_unm,    2, 2);
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);

	struct mode_s atk = {.mode = M_ATTACK, .since_epoch = 1};
	__u32 mk_icmp = e->slot * C_N + C_ICMP;
	__u32 mk_udp  = e->slot * C_N + C_UDP;
	__u32 mk_dns  = e->slot * C_N + C_DNS;
	CHECK(!bpf_map_update_elem(e->m_mode, &mk_icmp, &atk, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_mode, &mk_udp,  &atk, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_mode, &mk_dns,  &atk, BPF_ANY),
	      "R1(b): force C_ICMP, C_UDP, C_DNS into M_ATTACK");
	drive_phase(e, PH_REBAL, T0 + 1000ULL);

	/* Exhaust LV_L3[C_ICMP], LV_L3[C_UDP], LV_DNSU with unverified spoofed traffic. */
	struct frame f;
	for (unsigned i = 0; i < 30; i++) {
		__u32 spf = htonl(ntohl(ip4("198.18.0.1")) + i);
		f_icmp(&f, spf, PROT, 8, 0, (__u16)(i + 1), MAC_N1);
		run(e, &f, OUT_IF, T0 + 2000ULL + i);
		f_udp(&f, spf, PROT, 50000 + i, 9000, 64, MAC_N1);
		run(e, &f, OUT_IF, T0 + 3000ULL + i);
		f_dns(&f, spf, PROT, 53, 51000 + i, (__u16)(100 + i), 1, qname, qlen, MAC_N1);
		run(e, &f, OUT_IF, T0 + 4000ULL + i);
	}
	CHECK(why(e, C_ICMP, W_DROP_L3) > 0 && why(e, C_UDP, W_DROP_L3) > 0 &&
	      why(e, C_DNS, W_DROP_DNS_UNM) > 0,
	      "R1(b): spoofed floods exhaust LV_L3 and LV_DNSU");

	/* Insert weak proof entries in verified_host for distinct /24 IPs so L1/L2 stay fresh. */
	__u32 weak_udp  = S(220);
	__u32 weak_echo = S(221);
	__u32 weak_dns  = S(222);
	__u32 weak_all  = S(223);
	__u64 exp_ns = T0 + 60ULL * L_NS;
	struct verified_host_ent v_udp  = {.exp_ns = exp_ns, .proof_mask = (1U << MICRO_TEST_PROOF_UDP)};
	struct verified_host_ent v_echo = {.exp_ns = exp_ns, .proof_mask = (1U << MICRO_TEST_PROOF_ECHO)};
	struct verified_host_ent v_dns  = {.exp_ns = exp_ns, .proof_mask = (1U << MICRO_TEST_PROOF_DNS)};
	struct verified_host_ent v_all  = {.exp_ns = exp_ns, .proof_mask = (1U << MICRO_TEST_PROOF_UDP) |
	                                                                   (1U << MICRO_TEST_PROOF_ECHO) |
	                                                                   (1U << MICRO_TEST_PROOF_DNS)};
	CHECK(!bpf_map_update_elem(e->m_ver_host, &weak_udp,  &v_udp,  BPF_ANY) &&
	      !bpf_map_update_elem(e->m_ver_host, &weak_echo, &v_echo, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_ver_host, &weak_dns,  &v_dns,  BPF_ANY) &&
	      !bpf_map_update_elem(e->m_ver_host, &weak_all,  &v_all,  BPF_ANY),
	      "R1(b): populate weak verified_host entries (UDP/ECHO/DNS)");

	unsigned long long icmp_l3_0 = why(e, C_ICMP, W_DROP_L3);
	unsigned long long udp_l3_0  = why(e, C_UDP,  W_DROP_L3);
	unsigned long long dns_unm_0 = why(e, C_DNS,  W_DROP_DNS_UNM);

	__u32 weak_ips[4] = {weak_udp, weak_echo, weak_dns, weak_all};
	for (unsigned i = 0; i < 4; i++) {
		f_icmp(&f, weak_ips[i], PROT, 8, 0, (__u16)(600 + i), MAC_N1);
		CHECK(run(e, &f, OUT_IF, T0 + 5000ULL + i) == XDP_DROP_,
		      "R1(b): weak proof IP[%u] ICMP echo blocked by exhausted LV_L3", i);
		f_udp(&f, weak_ips[i], PROT, 52000 + i, 9000, 64, MAC_N1);
		CHECK(run(e, &f, OUT_IF, T0 + 6000ULL + i) == XDP_DROP_,
		      "R1(b): weak proof IP[%u] UDP blocked by exhausted LV_L3", i);
		f_dns(&f, weak_ips[i], PROT, 53, 53000 + i, (__u16)(700 + i), 1, qname, qlen, MAC_N1);
		CHECK(run(e, &f, OUT_IF, T0 + 7000ULL + i) == XDP_DROP_,
		      "R1(b): weak proof IP[%u] DNS blocked by exhausted LV_DNSU", i);
	}
	CHECK(why(e, C_ICMP, W_DROP_L3) == icmp_l3_0 + 4 &&
	      why(e, C_UDP,  W_DROP_L3) == udp_l3_0 + 4 &&
	      why(e, C_DNS,  W_DROP_DNS_UNM) == dns_unm_0 + 4,
	      "R1(b): all 4 weak proof hosts drop in unverified LV_L3/LV_DNSU");
	CHECK(count_map(e->m_micro_obs0, sizeof(__u32)) == 0 &&
	      count_map(e->m_micro_obs1, sizeof(__u32)) == 0,
	      "R1(b): weak proof hosts allocate 0 entries in v5_src_obs_{0,1}");

	/* Part (c): PROOF_TCP host DOES get x->host_ver = 1 and passes ICMP/UDP/DNS during M_ATTACK. */
	__u32 strong_tcp = S(230);
	struct verified_host_ent v_tcp = {.exp_ns = exp_ns, .proof_mask = MICRO_TEST_PROOF_STRONG_MASK};
	CHECK(!bpf_map_update_elem(e->m_ver_host, &strong_tcp, &v_tcp, BPF_ANY),
	      "R1(c): populate PROOF_TCP verified_host entry");
	f_icmp(&f, strong_tcp, PROT, 8, 0, 801, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 8000ULL) == XDP_PASS_,
	      "R1(c): PROOF_TCP host ICMP passes during M_ATTACK");
	f_udp(&f, strong_tcp, PROT, 54000, 9000, 64, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 8001ULL) == XDP_PASS_,
	      "R1(c): PROOF_TCP host UDP passes during M_ATTACK");
	f_dns(&f, strong_tcp, PROT, 53, 55000, 802, 1, qname, qlen, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 8002ULL) == XDP_DROP_,
	      "R1(c)/C1-P0-3: PROOF_TCP unmatched C_DNS does not bypass LV_DNSU");
	env_free(e);
}

#endif /* LAPIS_KERNEL_DATAPATH_TESTS_H */

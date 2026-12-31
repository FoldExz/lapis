struct macro_parity_rec {
	__u8  reset_state;
	__u8  engine;
	__u8  exp_mode;
	__u8  exp_calm;
	__u8  exp_abstained;
	__u8  pad[3];
	struct macro_obs obs;
	__u32 exp_cusum;
	__u32 exp_r_score;
	__u32 exp_a_score;
	__u32 exp_fused;
	__u32 exp_z10[10];
	struct macro_norm_state exp_norm;
	__u16 exp_seen_cur;
	__u16 exp_total_ref;
	__u32 pad2;
	__u64 exp_ref_hash;
	__u64 exp_cur_hash;
};

static __u64 macro_fnv1a64(const void *buf, size_t len)
{
	const __u8 *p = buf;
	__u64 h = 14695981039346656037ULL;
	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static __u32 macro_drive_window(struct env *e, __u64 end_ns)
{
	drive_phase(e, PH_ROTATE, end_ns);
	drive_phase(e, PH_SUM, end_ns + e->cfg.settle_ns);
	drive_phase(e, PH_HLL0 + C_TCP, end_ns + e->cfg.settle_ns + 1000ULL);
	drive_phase(e, PH_HH, end_ns + e->cfg.settle_ns + 2000ULL);
	return drive_phase(e, PH_DECIDE, end_ns + e->cfg.settle_ns + 3000ULL);
}

static void t_macro_preaction_invariance(void)
{
	struct frame pkt;
	__u32 idx_r = C_TCP, idx_h = MACRO_ENG_HST * C_N + C_TCP, idx_l = MACRO_ENG_LODA * C_N + C_TCP, zero = 0;

	/* 1. manual_blocks + blocked (pk_s2 W_DROP_BLOCKED) must not perturb macro_state */
	{
		struct env *e0 = env_new(OBJ, F_ENFORCE, 0);
		struct env *e1 = env_new(OBJ, F_ENFORCE, 0);
		e0->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL; env_cfg_write(e0); env_slices(e0);
		e1->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL; env_cfg_write(e1); env_slices(e1);
		struct lapis_ops_block_key mk10 = {.kind = LAPIS_OPS_KIND_MANUAL};
		__u32 ip10 = S(10);
		memcpy(mk10.addr, &ip10, 4);
		struct lapis_ops_block_val mb = {.expires[C_TCP - C_ICMP] = T0 + 100ULL * L_NS};
		CHECK(!bpf_map_update_elem(mapfd(e1->o, "ops_blocks"), &mk10, &mb, BPF_ANY),
		      "seed ops_blocks manual for pre-action test");
		struct skey bk = {.id = S(11), .cls = C_TCP};
		struct blocked_ent be = {.exp_ns = T0 + 100ULL * L_NS, .created_gen_id = e1->gen};
		CHECK(e1->policy.blocks >= 0 && !bpf_map_update_elem(e1->policy.blocks, &bk, &be, BPF_ANY),
		      "seed blocked for pre-action test");

		env_epoch(e0, 1, T0);
		env_epoch(e1, 1, T0);
		__u64 t1 = T0 + L_NS + e0->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			int n10 = w == 0 ? 10 : 20, n11 = w == 0 ? 10 : 12, n12 = 4;
			for (int i = 0; i < n10; i++) {
				f_tcp(&pkt, S(10), PROT, 40000 + i, 443, 0x02, 100 + i, 0, MAC_N1);
				CHECK(run(e0, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "unblocked S(10) passes");
				CHECK(run(e1, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "manual_blocked S(10) drops");
			}
			for (int i = 0; i < n11; i++) {
				f_tcp(&pkt, S(11), PROT, 41000 + i, 443, 0x02, 200 + i, 0, MAC_N1);
				CHECK(run(e0, &pkt, OUT_IF, base + 30000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "unblocked S(11) passes");
				CHECK(run(e1, &pkt, OUT_IF, base + 30000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "blocked S(11) drops");
			}
			for (int i = 0; i < n12; i++) {
				f_tcp(&pkt, S(12), PROT, 42000 + i, 443, 0x02, 300 + i, 0, MAC_N1);
				run(e0, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL);
				run(e1, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL);
			}
			macro_drive_window(e0, base + L_NS);
			macro_drive_window(e1, base + L_NS);
		}
		struct macro_cls_state r0 = {}, r1 = {}, h0 = {}, h1 = {}, l0 = {}, l1 = {};
		int all6_eq = 1;
		for (__u32 eng = 0; eng < MACRO_ENG_N; eng++) {
			__u32 idx = eng * C_N + C_TCP;
			struct macro_cls_state a0 = {}, a1 = {};
			if (bpf_map_lookup_elem(e0->m_macro_state, &idx, &a0) ||
			    bpf_map_lookup_elem(e1->m_macro_state, &idx, &a1) ||
			    a0.abstained != 0 || memcmp(&a0, &a1, sizeof(a0)) != 0)
				all6_eq = 0;
		}
		CHECK(why(e0, C_TCP, W_DROP_BLOCKED) == 0 && why(e1, C_TCP, W_DROP_BLOCKED) == 52 &&
		      !bpf_map_lookup_elem(e0->m_macro_state, &idx_r, &r0) &&
		      !bpf_map_lookup_elem(e1->m_macro_state, &idx_r, &r1) &&
		      !bpf_map_lookup_elem(e0->m_macro_state, &idx_h, &h0) &&
		      !bpf_map_lookup_elem(e1->m_macro_state, &idx_h, &h1) &&
		      !bpf_map_lookup_elem(e0->m_macro_state, &idx_l, &l0) &&
		      !bpf_map_lookup_elem(e1->m_macro_state, &idx_l, &l1) &&
		      r0.abstained == 0 && r1.abstained == 0 && r0.diag.raw10[7] == 16384 &&
		      !memcmp(&r0, &r1, sizeof(r0)) && !memcmp(&h0, &h1, sizeof(h0)) &&
		      !memcmp(&l0, &l1, sizeof(l0)) && all6_eq,
		      "pre-action invariance: manual_blocks+blocked W_DROP_BLOCKED leaves all 6 v5 macro engines identical");
		env_free(e0);
		env_free(e1);
	}

	/* 2. pk_s1 malformed drop (NULL TCP flags, W_DROP_FLAGS) */
	{
		struct env *e0 = env_new(OBJ, 0, F_ENFORCE);
		struct env *e1 = env_new(OBJ, F_ENFORCE, 0);
		e0->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL; env_cfg_write(e0); env_slices(e0);
		e1->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL; env_cfg_write(e1); env_slices(e1);
		env_epoch(e0, 1, T0);
		env_epoch(e1, 1, T0);
		__u64 t1 = T0 + L_NS + e0->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			for (int i = 0; i < 20; i++) {
				f_tcp(&pkt, S(10), PROT, 43000 + i, 443, 0x00, 100 + i, 0, MAC_N1);
				CHECK(run(e0, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "observe NULL-flags passes");
				CHECK(run(e1, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enforce NULL-flags drops");
			}
			macro_drive_window(e0, base + L_NS);
			macro_drive_window(e1, base + L_NS);
		}
		struct macro_cls_state r0 = {}, r1 = {}, h0 = {}, h1 = {};
		CHECK(why(e1, C_TCP, W_DROP_FLAGS) == 40 &&
		      !bpf_map_lookup_elem(e0->m_macro_state, &idx_r, &r0) &&
		      !bpf_map_lookup_elem(e1->m_macro_state, &idx_r, &r1) &&
		      !bpf_map_lookup_elem(e0->m_macro_state, &idx_h, &h0) &&
		      !bpf_map_lookup_elem(e1->m_macro_state, &idx_h, &h1) &&
		      r0.abstained == 0 && r0.diag.raw10[0] == 16384 && r0.diag.raw10[7] == 16384 &&
		      !memcmp(&r0, &r1, sizeof(r0)) && !memcmp(&h0, &h1, sizeof(h0)),
		      "pre-action invariance: pk_s1 NULL-flags W_DROP_FLAGS preserves raw10[0]=16384 & raw10[7]=16384");
		env_free(e0);
		env_free(e1);
	}

	/* 3. S4 ver_syn_abuse (W_DROP_L1) pollutes legacy ts->c[C_TCP].top8 but NOT macro_state */
	{
		struct env *e0 = env_new(OBJ, F_ENFORCE, 0);
		struct env *e1 = env_new(OBJ, F_ENFORCE, 0);
		e0->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL;
		gcra_set(&e0->cfg.l1u[C_TCP], 0, 0);
		gcra_set(&e0->cfg.l1v[C_TCP], 0, 0);
		env_cfg_write(e0);
		env_slices(e0);
		e1->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL;
		gcra_set(&e1->cfg.l1u[C_TCP], 10, 10);
		env_cfg_write(e1);
		env_slices(e1);

		struct skey vk = lapis_tcp_grant_key(S(100), PROT, 80);
		struct verified_ent ve = {.exp_ns = T0 + 100ULL * L_NS};
		CHECK(!bpf_map_update_elem(e0->m_verified, &vk, &ve, BPF_ANY) &&
		      !bpf_map_update_elem(e1->m_verified, &vk, &ve, BPF_ANY),
		      "seed verified grant for ver_syn_abuse test");

		env_epoch(e0, 1, T0);
		env_epoch(e1, 1, T0);
		__u64 t1 = T0 + L_NS + e0->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			for (int i = 0; i < 40; i++) {
				f_tcp(&pkt, S(100), PROT, 50000 + i, 80, 0x02, 100 + i, 0, MAC_N1);
				run(e0, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
				run(e1, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
			}
			macro_drive_window(e0, base + L_NS);
			macro_drive_window(e1, base + L_NS);
		}
		struct tstate ts1 = {};
		struct macro_cls_state r0 = {}, r1 = {}, h0 = {}, h1 = {};
		CHECK(why(e0, C_TCP, W_DROP_L1) == 0 && why(e1, C_TCP, W_DROP_L1) == 60 &&
		      !bpf_map_lookup_elem(mapfd(e1->o, "tstate"), &zero, &ts1) && ts1.c[C_TCP].top8 == 30 &&
		      !bpf_map_lookup_elem(e0->m_macro_state, &idx_r, &r0) &&
		      !bpf_map_lookup_elem(e1->m_macro_state, &idx_r, &r1) &&
		      !bpf_map_lookup_elem(e0->m_macro_state, &idx_h, &h0) &&
		      !bpf_map_lookup_elem(e1->m_macro_state, &idx_h, &h1) &&
		      r0.abstained == 0 && r1.abstained == 0 &&
		      r0.diag.raw10[7] == 0 && r1.diag.raw10[7] == 0 &&
		      !memcmp(&r0, &r1, sizeof(r0)) && !memcmp(&h0, &h1, sizeof(h0)),
		      "pre-action invariance: ver_syn_abuse W_DROP_L1 leaves macro_state uncorrupted (legacy top8=%u)", ts1.c[C_TCP].top8);
		env_free(e0);
		env_free(e1);
	}

	/* 4. Observe-only (!(flags & F_ENFORCE)) vs F_ENFORCE + chal_grants decoupled */
	{
		struct env *e_obs = env_new(OBJ, F_CHALLENGE, F_ENFORCE);
		struct env *e_enf = env_new(OBJ, F_ENFORCE | F_CHALLENGE, 0);
		e_obs->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL; env_cfg_write(e_obs); env_slices(e_obs);
		e_enf->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL; env_cfg_write(e_enf); env_slices(e_enf);
		struct lapis_ops_block_key mk10 = {.kind = LAPIS_OPS_KIND_MANUAL};
		__u32 ip10 = S(10);
		memcpy(mk10.addr, &ip10, 4);
		struct lapis_ops_block_val mb = {.expires[C_TCP - C_ICMP] = T0 + 100ULL * L_NS};
		struct skey bk = {.id = S(11), .cls = C_TCP};
		struct blocked_ent be = {.exp_ns = T0 + 100ULL * L_NS};
		struct skey ck = lapis_tcp_grant_key(S(14), PROT, 443);
		struct verified_ent ce = {.exp_ns = T0 + 100ULL * L_NS};

		struct env *envs[2] = {e_obs, e_enf};
		for (int ei = 0; ei < 2; ei++) {
			struct env *ev = envs[ei];
			be.created_gen_id = ev->gen;
			CHECK(!bpf_map_update_elem(mapfd(ev->o, "ops_blocks"), &mk10, &mb, BPF_ANY), "seed ops_blocks manual");
			CHECK(ev->policy.blocks >= 0 && !bpf_map_update_elem(ev->policy.blocks, &bk, &be, BPF_ANY), "seed blocked");
			CHECK(!bpf_map_update_elem(mapfd(ev->o, "chal_grants"), &ck, &ce, BPF_ANY), "seed chal_grants");
			env_epoch(ev, 1, T0);
		}

		__u64 t1 = T0 + L_NS + e_obs->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			for (int i = 0; i < 15; i++) {
				f_tcp(&pkt, S(10), PROT, 40000 + i, 443, 0x02, 10 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes manual_block");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enf drops manual_block");
			}
			for (int i = 0; i < 15; i++) {
				f_tcp(&pkt, S(11), PROT, 41000 + i, 443, 0x02, 20 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 20000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes blocked");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 20000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enf drops blocked");
			}
			for (int i = 0; i < 130; i++) {
				f_tcp(&pkt, S(12), PROT, 42000 + i, 443, 0x02, 30 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 40000ULL + (__u64)i * 100ULL) == XDP_PASS_, "obs passes L1 excess");
				run(e_enf, &pkt, OUT_IF, base + 40000ULL + (__u64)i * 100ULL);
			}
			for (int i = 0; i < 5; i++) {
				f_tcp(&pkt, S(13), PROT, 43000 + i, 443, 0x00, 40 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes malformed");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enf drops malformed");
			}
			for (int i = 0; i < 10; i++) {
				f_tcp(&pkt, S(14), PROT, 44000 + i, 443, 0x02, 50 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 70000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes chal_grants src");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 70000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "enf passes chal_grants src");
			}
			macro_drive_window(e_obs, base + L_NS);
			macro_drive_window(e_enf, base + L_NS);
		}
		struct macro_cls_state r_obs = {}, r_enf = {}, h_obs = {}, h_enf = {};
		int all6_eq = 1;
		for (__u32 eng = 0; eng < MACRO_ENG_N; eng++) {
			__u32 idx = eng * C_N + C_TCP;
			struct macro_cls_state a0 = {}, a1 = {};
			if (bpf_map_lookup_elem(e_obs->m_macro_state, &idx, &a0) ||
			    bpf_map_lookup_elem(e_enf->m_macro_state, &idx, &a1) ||
			    a0.abstained != 0 || memcmp(&a0, &a1, sizeof(a0)) != 0)
				all6_eq = 0;
		}
		CHECK(why(e_enf, C_TCP, W_DROP_L1) > 0 &&
		      !bpf_map_lookup_elem(e_obs->m_macro_state, &idx_r, &r_obs) &&
		      !bpf_map_lookup_elem(e_enf->m_macro_state, &idx_r, &r_enf) &&
		      !bpf_map_lookup_elem(e_obs->m_macro_state, &idx_h, &h_obs) &&
		      !bpf_map_lookup_elem(e_enf->m_macro_state, &idx_h, &h_enf) &&
		      r_obs.abstained == 0 && r_enf.abstained == 0 &&
		      !memcmp(&r_obs, &r_enf, sizeof(r_obs)) &&
		      !memcmp(&h_obs, &h_enf, sizeof(h_obs)) && all6_eq,
		      "pre-action invariance: observe-only vs F_ENFORCE (+chal_grants) yields byte-identical macro_state (all 6 engines)");
		env_free(e_obs);
		env_free(e_enf);
	}
}

static void t_macro_enforce_selector(void)
{
	/* Verify explicit macro_active_eng drives mode_map + rebaseline_seq resets state. */
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	int macro_fd = e->m_macro_state;
	int mode_fd = mapfd(e->o, "mode_map");
	CHECK(macro_fd >= 0 && mode_fd >= 0, "macro_state and mode_map present");

	/* Lower TCP l3_rate/floor_pps so a small malformed/flood burst triggers M_ATTACK cleanly. */
	e->cfg.macro_active_eng = MACRO_ENG_LODA;
	e->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL;
	e->cfg.l3_rate[C_TCP] = 20;
	e->cfg.floor_pps[C_TCP] = 10;
	env_cfg_write(e);
	env_slices(e);

	env_epoch(e, 1, T0);
	struct frame pkt;
	__u64 base = T0;
	for (int w = 0; w < 3; w++) {
		for (int i = 0; i < 120; i++) {
			f_tcp(&pkt, S(20 + (i & 7)), PROT, 40000 + i, 443, 0x00, 100 + i, 0, MAC_N1);
			run(e, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
		}
		macro_drive_window(e, base + L_NS);
		drive_phase(e, PH_REBAL, base + L_NS + e->cfg.settle_ns + 4000ULL);
		base += L_NS + e->cfg.settle_ns + 5000ULL;
	}
	__u32 mkey = e->slot * C_N + C_TCP;
	__u32 idx_loda = MACRO_ENG_LODA * C_N + C_TCP;
	struct mode_s ms = {};
	struct macro_cls_state st_loda = {};
	CHECK(!bpf_map_lookup_elem(mode_fd, &mkey, &ms) &&
	      !bpf_map_lookup_elem(macro_fd, &idx_loda, &st_loda) &&
	      st_loda.mode == M_ATTACK && ms.mode == M_ATTACK,
	      "macro_active_eng (LODA) publishes M_ATTACK to mode_map");

	/* Trigger explicit operator rebaseline_seq reset and verify state resets cleanly. */
	e->cfg.rebaseline_seq = 1;
	env_cfg_write(e);
	env_slices(e);
	for (int i = 0; i < 6; i++) {
		f_tcp(&pkt, S(30), PROT, 45000 + i, 443, 0x02, 100 + i, 0, MAC_N1);
		run(e, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
	}
	macro_drive_window(e, base + L_NS);
	CHECK(!bpf_map_lookup_elem(macro_fd, &idx_loda, &st_loda) &&
	      st_loda.norm.ready_wins <= 1 && st_loda.loda.total_ref <= 1,
	      "cfg.rebaseline_seq cleanly resets online normalizer and LODA state");
	env_free(e);
}

static void t_macro_unit(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	int fd = mapfd(e->o, "test_macro_io");
	int macro_fd = e->m_macro_state;
	CHECK(fd >= 0 && macro_fd >= 0, "v4 test and macro_state maps present");
	__u32 zero = 0;
	struct frame f = {.n = 64};

	/* 1. Abstain gates: valid=0, x_missing>0, off_pkts<4 */
	struct macro_test_io io = {.engine = MACRO_ENG_HST, .reset_state = 1};
	io.obs = (struct macro_obs){.cls = C_TCP, .dt_ns = L_NS, .off_pkts = 100, .off_struct_ok = 100,
	                         .l3_rate = 1000, .floor_pps = 100, .valid = 0, .szh = {100}};
	struct macro_cls_state host_st = {};
	__u8 hm = macro_mode_step(&host_st, &io.obs, MACRO_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == hm && io.state.abstained == 1 &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4 abstains cleanly on valid=0");

	io.obs.valid = 1;
	io.obs.x_missing = 1;
	hm = macro_mode_step(&host_st, &io.obs, MACRO_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == hm && io.state.abstained == 1 &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4 abstains cleanly on x_missing>0");

	io.obs.x_missing = 0;
	io.obs.off_pkts = 3;
	hm = macro_mode_step(&host_st, &io.obs, MACRO_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == hm && io.state.abstained == 1 &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4 abstains cleanly on off_pkts < 4");

	/* 1b. Valid idle window decays CUSUM & recovers mode, whereas x_missing>0 freezes state;
	 *     C_ARP benign 15-pps neighbor-refresh burst stays capped at M_SUSPECT (0% ARP ATTACK FPR). */
	io.engine = MACRO_ENG_LODA;
	io.reset_state = 1;
	memset(&host_st, 0, sizeof(host_st));
	io.obs = (struct macro_obs){
		.cls = C_ARP, .dt_ns = L_NS, .off_pkts = 15ULL, .off_struct_ok = 15ULL,
		.off_ver_pre = 5ULL, .off_opener = 3ULL, .off_unver_req = 7ULL, .arp_unsol_reply = 7ULL,
		.l3_rate = 20ULL, .floor_pps = 15ULL, .valid = 1, .szh = {15}, .sub_unv = {10},
	};
	for (int s = 0; s < 5; s++) {
		hm = macro_mode_step(&host_st, &io.obs, MACRO_ENG_LODA);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      io.mode_out == hm && io.mode_out <= M_SUSPECT &&
		      !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "C_ARP 15-pps neighbor-refresh burst never escalates to M_ATTACK");
		io.reset_state = 0;
	}
	__u32 pre_idle_cusum = io.state.cusum;
	io.obs.off_pkts = 0;
	io.obs.szh[0] = 0;
	io.obs.sub_unv[0] = 0;
	for (int s = 0; s < 6; s++) {
		hm = macro_mode_step(&host_st, &io.obs, MACRO_ENG_LODA);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      io.mode_out == hm && !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "valid idle window step matches host C");
	}
	CHECK(pre_idle_cusum > 0 && io.state.cusum < pre_idle_cusum && io.state.mode == M_NORMAL,
	      "valid idle windows decay CUSUM and recover C_ARP from M_SUSPECT to M_NORMAL");

	/* 2. u64 overflow guard + Hard Capacity Saturation Override (all 6 engines) */
	for (__u8 eng = 0; eng < MACRO_ENG_N; eng++) {
		io.engine = eng;
		io.reset_state = 1;
		memset(&host_st, 0, sizeof(host_st));
		io.obs = (struct macro_obs){
			.cls = C_UDP, .dt_ns = L_NS, .off_pkts = 50000ULL, .off_struct_ok = 50000ULL,
			.off_ver_pre = 0ULL, .off_opener = 50000ULL, .l3_rate = 1000ULL, .floor_pps = 500ULL,
			.valid = 1, .szh = {50000}, .sub_unv = {50000},
		};
		hm = macro_mode_step(&host_st, &io.obs, eng);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      io.mode_out == M_ATTACK && hm == M_ATTACK &&
		      !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "v4 hard capacity saturation override matches host C (engine=%u)", eng);
	}

	io.engine = MACRO_ENG_HST;
	io.reset_state = 1;
	memset(&host_st, 0, sizeof(host_st));
	io.obs = (struct macro_obs){
		.cls = C_TCP, .dt_ns = L_NS, .off_pkts = 620178945462304768ULL,
		.off_struct_ok = 620178945462304768ULL, .off_ver_pre = 0ULL,
		.l3_rate = 1000ULL, .floor_pps = 500ULL, .valid = 1,
		.szh = {100}, .sub_unv = {100},
	};
	hm = macro_mode_step(&host_st, &io.obs, MACRO_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == M_ATTACK && hm == M_ATTACK &&
	      io.state.diag.r_pps == 620178945462304768ULL &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4_scale_pps avoids u64 wraparound on 620178945462304768ULL");

	/* 2b. R2: C_TCP X_HS_FAIL cohort floor (T >= 16 && N >= 16) in Host C & Kernel BPF */
	static const struct {
		__u64 off_pkts;
		__u64 off_ver_pre;
		__u64 rev_synack_tx;
		__u64 hs_ack_matched;
		__u32 exp_raw2;
		const char *desc;
	} hs_cases[] = {
		{16ULL, 10ULL, 16ULL, 6ULL, 0U,     "R2: C_TCP warmup burst N=6, T=16, ack=6 -> raw10[2]==0"},
		{16ULL,  1ULL, 16ULL, 0ULL, 0U,     "R2: C_TCP boundary N=15, T=16, ack=0 -> raw10[2]==0"},
		{16ULL,  0ULL, 15ULL, 0ULL, 0U,     "R2: C_TCP boundary N=16, T=15, ack=0 -> raw10[2]==0"},
		{16ULL,  0ULL, 16ULL, 0ULL, 16384U, "R2: C_TCP SYN flood N=16, T=16, ack=0 -> raw10[2]==16384"},
	};
	for (unsigned ci = 0; ci < sizeof(hs_cases) / sizeof(hs_cases[0]); ci++) {
		io.engine = MACRO_ENG_R_PLUS;
		io.reset_state = 1;
		memset(&host_st, 0, sizeof(host_st));
		io.obs = (struct macro_obs){
			.cls = C_TCP, .dt_ns = L_NS,
			.off_pkts = hs_cases[ci].off_pkts,
			.off_struct_ok = hs_cases[ci].off_pkts,
			.off_ver_pre = hs_cases[ci].off_ver_pre,
			.rev_synack_tx = hs_cases[ci].rev_synack_tx,
			.hs_ack_matched = hs_cases[ci].hs_ack_matched,
			.l3_rate = 1000ULL, .floor_pps = 500ULL, .valid = 1,
			.szh = {(__u32)hs_cases[ci].off_pkts},
			.sub_unv = {(__u32)(hs_cases[ci].off_pkts - hs_cases[ci].off_ver_pre)},
		};
		__u32 raw10[10] = {}, pool_tot = 0;
		__u16 sz_q14[8] = {};
		__u64 r_pps = 0;
		macro_extract_shared10(&io.obs, raw10, sz_q14, &r_pps, &pool_tot);
		hm = macro_mode_step(&host_st, &io.obs, MACRO_ENG_R_PLUS);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_macro_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      raw10[2] == hs_cases[ci].exp_raw2 &&
		      io.state.diag.raw10[2] == hs_cases[ci].exp_raw2 &&
		      io.mode_out == hm &&
		      !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "%s", hs_cases[ci].desc);
	}

	/* 3. Live dataplane pre-action observer + 6-engine ph_decide integration */
	e->cfg.macro_eval_mask = MACRO_EVAL_MASK_ALL;
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);
	struct frame pkt;
	for (int i = 0; i < 10; i++) {
		f_tcp(&pkt, S(10), PROT, 40000 + i, 443, 0x02, 100, 0, MAC_N1);
		run(e, &pkt, OUT_IF, T0 + 1000ULL + (__u64)i * 1000ULL);
	}
	drive_phase(e, PH_ROTATE, T0 + L_NS);
	drive_phase(e, PH_SUM, T0 + L_NS + e->cfg.settle_ns);
	drive_phase(e, PH_HLL0 + C_TCP, T0 + L_NS + e->cfg.settle_ns + 1000ULL);
	drive_phase(e, PH_HH, T0 + L_NS + e->cfg.settle_ns + 2000ULL);
	drive_phase(e, PH_DECIDE, T0 + L_NS + e->cfg.settle_ns + 3000ULL);

	/* Second complete window: window_complete == 1 and x_missing == 0 */
	__u64 t1 = T0 + L_NS + e->cfg.settle_ns + 4000ULL;
	for (int i = 0; i < 12; i++) {
		f_tcp(&pkt, S(11), PROT, 41000 + i, 443, 0x02, 200, 0, MAC_N1);
		run(e, &pkt, OUT_IF, t1 + 1000ULL + (__u64)i * 1000ULL);
	}
	drive_phase(e, PH_ROTATE, t1 + L_NS);
	drive_phase(e, PH_SUM, t1 + L_NS + e->cfg.settle_ns);
	drive_phase(e, PH_HLL0 + C_TCP, t1 + L_NS + e->cfg.settle_ns + 1000ULL);
	drive_phase(e, PH_HH, t1 + L_NS + e->cfg.settle_ns + 2000ULL);
	__u32 dec_ns = drive_phase(e, PH_DECIDE, t1 + L_NS + e->cfg.settle_ns + 3000ULL);
	struct macro_cls_state st_r = {}, st_h = {}, st_l = {};
	__u32 idx_r = C_TCP, idx_h = MACRO_ENG_HST * C_N + C_TCP, idx_l = MACRO_ENG_LODA * C_N + C_TCP;
	int all6_init = 1;
	for (__u32 eng = 0; eng < MACRO_ENG_N; eng++) {
		__u32 idx = eng * C_N + C_TCP;
		struct macro_cls_state tmp = {};
		if (bpf_map_lookup_elem(macro_fd, &idx, &tmp) || tmp.abstained != 0 || tmp.norm.initialized != 1)
			all6_init = 0;
	}
	CHECK(!bpf_map_lookup_elem(macro_fd, &idx_r, &st_r) &&
	      !bpf_map_lookup_elem(macro_fd, &idx_h, &st_h) &&
	      !bpf_map_lookup_elem(macro_fd, &idx_l, &st_l) &&
	      all6_init &&
	      st_h.hst.seen_cur == 1 && st_l.loda.seen_cur == 1 && st_r.eval_count >= 1,
	      "live dataplane populates all 6 macro_state engines cleanly (PH_DECIDE=%u ns)", dec_ns);
	env_free(e);
	t_macro_preaction_invariance();
	t_macro_enforce_selector();
}

static void t_macro_parity(const char *vectors_bin)
{
	FILE *fp = fopen(vectors_bin, "rb");
	if (!fp) { perror(vectors_bin); exit(2); }
	struct env *e = env_new(OBJ, 0, 0);
	int fd = mapfd(e->o, "test_macro_io");
	if (fd < 0) { fprintf(stderr, "missing test_macro_io\n"); exit(2); }
	__u32 zero = 0;
	struct frame f = {.n = 64};
	struct macro_parity_rec rec;
	struct macro_cls_state host_st = {};
	struct macro_test_io io = {};
	unsigned long long total = 0, mism = 0, ns_sum = 0;
	unsigned long long eng_steps[MACRO_ENG_N] = {}, eng_ns[MACRO_ENG_N] = {};

	while (fread(&rec, sizeof(rec), 1, fp) == 1) {
		if (rec.reset_state) {
			memset(&host_st, 0, sizeof(host_st));
			memset(&io.state, 0, sizeof(io.state));
		}
		__u8 hm = macro_mode_step(&host_st, &rec.obs, rec.engine);
		io.obs = rec.obs;
		io.engine = rec.engine;
		io.reset_state = rec.reset_state;

		__u32 dur = 0;
		if (bpf_map_update_elem(fd, &zero, &io, BPF_ANY) ||
		    run_prog_timed(e, "t_macro_step", &f, &dur) != XDP_PASS_ ||
		    bpf_map_lookup_elem(fd, &zero, &io)) {
			fprintf(stderr, "BPF t_macro_step failed at step %llu\n", total);
			exit(2);
		}
		ns_sum += dur;
		if (rec.engine < MACRO_ENG_N) {
			eng_steps[rec.engine]++;
			eng_ns[rec.engine] += dur;
		}

		__u64 got_ref = macro_fnv1a64(io.state.hst.ref_mass, sizeof(io.state.hst.ref_mass));
		__u64 got_cur = macro_fnv1a64(io.state.hst.cur_mass, sizeof(io.state.hst.cur_mass));
		int bad = 0;
		if (memcmp(&host_st, &io.state, sizeof(host_st)) != 0 || hm != io.mode_out) bad |= 1;
		if (io.mode_out != rec.exp_mode || io.state.mode != rec.exp_mode ||
		    io.state.calm != rec.exp_calm || io.state.abstained != rec.exp_abstained) bad |= 2;
		if (io.state.cusum != rec.exp_cusum || io.state.diag.r_score != rec.exp_r_score ||
		    io.state.diag.a_score != rec.exp_a_score || io.state.diag.fused != rec.exp_fused) bad |= 4;
		if (memcmp(io.state.diag.z10, rec.exp_z10, sizeof(rec.exp_z10)) != 0 ||
		    memcmp(&io.state.norm, &rec.exp_norm, sizeof(rec.exp_norm)) != 0) bad |= 8;
		if (io.state.hst.seen_cur != rec.exp_seen_cur ||
		    io.state.hst.total_ref != rec.exp_total_ref ||
		    got_ref != rec.exp_ref_hash || got_cur != rec.exp_cur_hash) bad |= 16;

		if (bad) {
			mism++;
			if (mism <= 10) {
				fprintf(stderr,
					"v4 mismatch step=%llu mask=0x%x engine=%u mode(bpf=%u host=%u py=%u) "
					"r(%u/%u) a(%u/%u) f(%u/%u) cus(%u/%u)\n",
					total, bad, rec.engine, io.mode_out, hm, rec.exp_mode,
					io.state.diag.r_score, rec.exp_r_score,
					io.state.diag.a_score, rec.exp_a_score,
					io.state.diag.fused, rec.exp_fused,
					io.state.cusum, rec.exp_cusum);
			}
		}
		total++;
	}
	CHECK(feof(fp) && total > 0 && mism == 0,
	      "v4 Python/Host-C/Kernel-BPF parity (6 engines): %llu steps, %llu mismatches", total, mism);
	printf("{\"v4_parity_steps\": %llu, \"mismatches\": %llu, \"bpf_ns_per_step\": %llu, "
	       "\"per_engine_ns\": {\"r_plus\": %llu, \"dt\": %llu, \"rf\": %llu, \"mlp\": %llu, \"hst\": %llu, \"loda\": %llu}}\n",
	       total, mism, total ? ns_sum / total : 0ULL,
	       eng_steps[0] ? eng_ns[0] / eng_steps[0] : 0ULL,
	       eng_steps[1] ? eng_ns[1] / eng_steps[1] : 0ULL,
	       eng_steps[2] ? eng_ns[2] / eng_steps[2] : 0ULL,
	       eng_steps[3] ? eng_ns[3] / eng_steps[3] : 0ULL,
	       eng_steps[4] ? eng_ns[4] / eng_steps[4] : 0ULL,
	       eng_steps[5] ? eng_ns[5] / eng_steps[5] : 0ULL);
	fflush(stdout);
	fclose(fp);
	env_free(e);
}


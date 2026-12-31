static void t_timer_rearm(void)
{
	/* A real bpf_timer owns kernel state beyond the bytes in timer_ctl. */
	struct env *e = env_new_isolated(OBJ, 0, 0);
	struct frame f = {.n = 64};
	f.b[14] = ADMIN_TIMER_START;
	CHECK(run_prog(e, "lapis_admin", &f) == XDP_PASS_, "first timer start succeeds");
	f.b[14] = ADMIN_TIMER_STOP;
	CHECK(run_prog(e, "lapis_admin", &f) == XDP_PASS_, "timer stop succeeds");
	f.b[14] = ADMIN_TIMER_START;
	CHECK(run_prog(e, "lapis_admin", &f) == XDP_PASS_, "timer restarts after stop");
	f.b[14] = ADMIN_TIMER_STOP;
	CHECK(run_prog(e, "lapis_admin", &f) == XDP_PASS_, "stop rearmed timer before closing object");
	env_free(e);
}

static void t_generation(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	__u32 zero = 0, slot = 1;
	struct lapis_gen_bundle b = {};
	CHECK(!lapis_bundle_read(e->m_bundle, 0, &b), "read active bundle");
	b.gen_id = 2;
	b.schema_hash ^= 1;
	struct lapis_admin_tx req = {.tx_id = 2, .gen_id = 2, .slot = slot, .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_bundle_stage(e->m_bundle, slot, &b), "test stage wrong schema");
	struct skey healthy_key = {.id = S(101), .cls = C_TCP};
	struct blocked_ent healthy_block = {.exp_ns = T0 + 10 * L_NS, .created_gen_id = 1};
	CHECK(e->policy.blocks >= 0 && !bpf_map_update_elem(e->policy.blocks, &healthy_key, &healthy_block, BPF_ANY),
	      "seed a healthy block in flat blocked map before staging the trial");
	CHECK(!lapis_stage_policy(&e->policy, 0, slot), "stage isolated policy maps");
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req) == -EINVAL, "reject same-size schema mismatch");
	b.schema_hash = LAPIS_SCHEMA_HASH;
	b.cfg.flags &= ~(F_ENFORCE | F_CHALLENGE);
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, 0, slot, &b), "stage gen 2");
	CHECK(!lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm gen 2");
	struct mode_s candidate_mode = {.mode = M_ATTACK}, healthy_mode;
	__u32 candidate_mode_key = slot * C_N + C_TCP, healthy_mode_key = C_TCP;
	CHECK(!bpf_map_update_elem(e->m_mode, &candidate_mode_key, &candidate_mode, BPF_ANY),
	      "candidate can change its own defense mode");
	struct lapis_admin_tx busy = {.tx_id = 3, .gen_id = 2, .slot = slot, .deadline_boot_ns = T0 + 2 * L_NS};
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &busy) == -EBUSY,
	      "pending generation excludes a second ARM");
	CHECK(!lapis_bundle_read(e->m_bundle, slot, &b) && b.gen_id == 2,
	      "rejected publication preserves the active slot");

	drive_phase(e, PH_SUM, T0);
	struct tstate ts;
	int tsfd = mapfd(e->o, "tstate");
	CHECK(!bpf_map_lookup_elem(tsfd, &zero, &ts) && !ts.valid && ts.generation_changed,
	      "transition window invalidated during SUM");
	drive_phase(e, PH_REBAL, T0 + 1);
	CHECK(!bpf_map_lookup_elem(tsfd, &zero, &ts) && ts.last_rebal_gen_id == 2,
	      "REBAL published new generation");

	struct skey key = {.id = S(100), .cls = C_TCP};
	struct blocked_ent block = {.exp_ns = T0 + 10 * L_NS, .created_gen_id = 2};
	struct blocked_ent copied;
	CHECK(!bpf_map_lookup_elem(e->policy.blocks, &healthy_key, &copied) &&
	      copied.created_gen_id == 1, "flat blocked map retains healthy block with zero copy (W4-04)");
	CHECK(!bpf_map_update_elem(e->policy.blocks, &key, &block, BPF_ANY), "create trial block");
	struct frame syn;
	f_tcp(&syn, key.id, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	CHECK(run(e, &syn, OUT_IF, req.deadline_boot_ns - 1000000ULL) == XDP_PASS_,
	      "trial observe policy applies 1 ms before expiry");
	CHECK(why(e, C_TCP, W_DROP_BLOCKED) == 1, "trial block was observed");
	CHECK(run(e, &syn, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "expired trial block ignored at deadline (rejected_gen)");
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_CONFIRM_TX, &req) == -ESTALE, "late confirm rejected");
	struct lapis_tx_ctrl tx;
	CHECK(!lapis_tx_read(e->m_tx, &tx) && tx.state == TX_EXPIRED &&
	      tx.fallback_slot == 0 && tx.fallback_gen_id == 1, "automatic rollback selects healthy generation");
	drive_phase(e, PH_REBAL, req.deadline_boot_ns);
	CHECK(!bpf_map_lookup_elem(e->m_mode, &healthy_mode_key, &healthy_mode) &&
	      healthy_mode.mode == M_NORMAL, "rollback preserves the healthy defense mode");
	CHECK(!bpf_map_lookup_elem(tsfd, &zero, &ts) && ts.policy_slot == tx.fallback_slot &&
	      ts.last_rebal_gen_id == tx.fallback_gen_id, "rollback rebalances the healthy budget slot");
	f_tcp(&syn, healthy_key.id, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	CHECK(run(e, &syn, OUT_IF, req.deadline_boot_ns + 1) == XDP_DROP_, "healthy enforce block survives");

	slot = lapis_staging_slot(&tx);
	b.gen_id = 3;
	req = (struct lapis_admin_tx){.tx_id = 3, .gen_id = 3, .slot = slot, .deadline_boot_ns = T0 + 2 * L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, tx.fallback_slot, slot, &b) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm fresh transaction after expiration");
	/* A01: Atomic deadline-only extension via ADMIN_EXTEND_TX under tx->lock */
	__u64 old_dl = req.deadline_boot_ns;
	struct lapis_admin_tx ext_bad = {.tx_id = 3, .gen_id = old_dl + 1, .deadline_boot_ns = old_dl + L_NS};
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_EXTEND_TX, &ext_bad) == -ESTALE,
	      "A01: extend rejects stale prior deadline");
	struct lapis_admin_tx ext_past = {.tx_id = 3, .gen_id = old_dl, .deadline_boot_ns = T0};
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_EXTEND_TX, &ext_past) == -EINVAL,
	      "A01: extend rejects non-future deadline");
	struct lapis_admin_tx ext_ok = {.tx_id = 3, .gen_id = old_dl, .deadline_boot_ns = old_dl + L_NS};
	CHECK(!lapis_tx_command(e->admin_fd, ADMIN_EXTEND_TX, &ext_ok),
	      "A01: atomic deadline-only extend succeeds");
	CHECK(!lapis_tx_read(e->m_tx, &tx) && tx.state == TX_PENDING &&
	      tx.cur_slot == slot && tx.fallback_slot == 0 && tx.deadline_boot_ns == old_dl + L_NS,
	      "A01: extend updates deadline in-place preserving cur_slot and fallback_slot");
	__u64 early = ext_ok.deadline_boot_ns - 1000000ULL;
	CHECK(!env_set_now(e, early) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_CONFIRM_TX, &req), "confirm 1 ms before extended deadline");
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_EXTEND_TX, &ext_ok) == -ESTALE,
	      "A01: extend rejected after confirmation");
	CHECK(lapis_tx_command(e->admin_fd, (enum lapis_admin_cmd)99, &ext_ok) == -EOPNOTSUPP,
	      "B21: unknown admin opcode rejected with -EOPNOTSUPP");
	CHECK(!lapis_tx_read(e->m_tx, &tx) && tx.state == TX_CONFIRMED &&
	      tx.cur_slot == tx.fallback_slot && tx.fallback_gen_id == 3, "confirmed generation becomes fallback");
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_EXPIRE_TX, &req) == -ESTALE, "confirmed state is terminal");

	b.gen_id = 4;
	b.cfg.flags = F_PASSIVE;
	CHECK(!lapis_bundle_publish_confirmed(e->m_bundle, e->m_tx, e->admin_fd, &e->policy, &b),
	      "establish passive fallback for first attach");
	CHECK(!lapis_tx_read(e->m_tx, &tx), "read passive generation");
	b.gen_id = 5;
	b.cfg = e->cfg;
	cfg_prepare_slices(&b.cfg);
	req = (struct lapis_admin_tx){.tx_id = 5, .gen_id = 5, .first_attach = 1,
		.slot = lapis_staging_slot(&tx), .deadline_boot_ns = T0 + 3 * L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, tx.cur_slot, req.slot, &b) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm first attach with passive fallback");
	struct frame udp;
	f_udp(&udp, S(100), PROT, 40000, 9999, 20, MAC_N1);
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_, "first-attach trial enforces");
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "first-attach expiry selects passive fallback");
	CHECK(!lapis_tx_read(e->m_tx, &tx) && tx.state == TX_EXPIRED && tx.fallback_gen_id == 4,
	      "expired first attach preserves the passive generation");
	env_free(e);
}

static void t_bundle_integrity(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE | F_UDP_DEFDROP, 0);
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle original;
	CHECK(!lapis_tx_read(e->m_tx, &tx), "read integrity test transaction");
	CHECK(!lapis_bundle_read(e->m_bundle, tx.cur_slot, &original), "read integrity test bundle");
	struct frame frame;
	f_udp(&frame, S(100), PROT, 40000, 9999, 20, MAC_N1);
	CHECK(run(e, &frame, OUT_IF, T0) == XDP_DROP_, "valid enforce policy denies unregistered UDP");
	for (unsigned fault = 0; fault < 3; fault++) {
		struct lapis_gen_bundle corrupt = original;
		if (fault == 0) corrupt.gen_id++;
		else if (fault == 1) corrupt.schema_hash ^= 1;
		else if (fault == 2) corrupt.cfg.version++;
		CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &corrupt), "publish malformed test-only snapshot");
		CHECK(run(e, &frame, OUT_IF, T0 + fault + 1) == XDP_DROP_, "invalid bundle must not pass traffic, fault=%u", fault);
		CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &original), "restore valid bundle");
	}
	original.cfg.flags = F_PASSIVE;
	CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &original), "publish validated passive test snapshot");
	CHECK(run(e, &frame, OUT_IF, T0 + 10) == XDP_PASS_, "valid passive policy intentionally passes traffic");
	original.gen_id++;
	CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &original), "publish passive flag with mismatched generation");
	CHECK(run(e, &frame, OUT_IF, T0 + 11) == XDP_DROP_, "passive flag cannot authorize an invalid snapshot");
	env_free(e);
}

static void t_manual_block(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	__u32 ip = S(121);
	struct lapis_ops_block_key mkey = {.kind = LAPIS_OPS_KIND_MANUAL};
	memcpy(mkey.addr, &ip, 4);
	struct lapis_ops_block_val rule = {.expires[C_TCP - C_ICMP] = T0 + 2 * L_NS};
	int fd = mapfd(e->o, "ops_blocks");
	CHECK(!bpf_map_update_elem(fd, &mkey, &rule, BPF_ANY), "publish operator TTL in the read-only-for-BPF hash");
	struct lapis_gen_bundle b = {};
	CHECK(!lapis_bundle_read(e->m_bundle, e->slot, &b), "read confirmed bundle");
	b.gen_id++;
	struct lapis_admin_tx req = {.tx_id = b.gen_id, .gen_id = b.gen_id, .slot = 1,
	                             .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, e->slot, req.slot, &b) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm with a shared operator rule");
	struct frame f;
	f_udp(&f, ip, PROT, 40000, 9000, 16, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "TCP rule does not block UDP");
	f_tcp(&f, ip, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 1) == XDP_DROP_, "operator rule applies during the trial");
	f_done(&f, 14 + 20 + 24);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + 2) == XDP_DROP_, "manual TCP rule applies to the first fragment");
	f_done(&f, 14 + 20 + 8);
	p16(f.b, 20, 3);
	CHECK(run(e, &f, OUT_IF, req.deadline_boot_ns) == XDP_DROP_, "operator rule survives automatic rollback");
	CHECK(!bpf_map_lookup_elem(fd, &mkey, &rule) && rule.expires[C_TCP - C_ICMP] == T0 + 2 * L_NS,
	      "expiry is unchanged by packet traffic and the transaction");
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS) == XDP_PASS_, "rule expires at its exact deadline");
	rule = (struct lapis_ops_block_val){.expires[C_UDP - C_ICMP] = T0 + 4 * L_NS};
	CHECK(!bpf_map_update_elem(fd, &mkey, &rule, BPF_ANY), "replace operator TCP rule with a UDP rule");
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 1) == XDP_PASS_, "manual UDP rule does not block later TCP fragments");
	f_udp(&f, ip, PROT, 40000, 9000, 16, MAC_N1);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 2) == XDP_DROP_, "manual UDP rule still blocks ordinary UDP fragments");
	rule = (struct lapis_ops_block_val){.expires[C_ICMP - C_ICMP] = T0 + 4 * L_NS,
	                                    .expires[C_DNS - C_ICMP] = T0 + 4 * L_NS};
	CHECK(!bpf_map_update_elem(fd, &mkey, &rule, BPF_ANY), "publish manual ICMP and DNS rules");
	int l4 = f_ip(&f, f_eth(&f, MAC_N2, MAC_N1, 0x0800), ip, PROT, 1, 1);
	f_done(&f, l4 + 8);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 3) == XDP_DROP_, "manual ICMP rule applies to later ICMP fragments");
	f_udp(&f, ip, PROT, 53, 9000, 16, MAC_N1);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 4) == XDP_DROP_, "manual DNS rule checks the first fragment's source port");
	p16(f.b, 20, 3);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 5) == XDP_DROP_, "manual DNS rule blocks later UDP fragments (A02-2)");
	env_free(e);
}

static void t_gateway_change(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	__u32 gateway = S(121);
	struct lapis_ops_block_key mkey = {.kind = LAPIS_OPS_KIND_MANUAL};
	memcpy(mkey.addr, &gateway, 4);
	struct lapis_ops_block_val rule = {.expires[C_TCP - C_ICMP] = T0 + 3 * L_NS};
	struct lapis_ops_block_key ikey = {.kind = LAPIS_OPS_KIND_INGRESS, .proto = 6, .dport = 443};
	memcpy(ikey.addr, &gateway, 4);
	__u32 prot = PROT;
	memcpy(ikey.addr + 4, &prot, 4);
	__u64 expires = T0 + 3 * L_NS;
	struct lapis_ops_block_val ival = {.expires = {expires}};
	int ofd = mapfd(e->o, "ops_blocks");
	CHECK(!bpf_map_update_elem(ofd, &mkey, &rule, BPF_ANY) &&
	      !bpf_map_update_elem(ofd, &ikey, &ival, BPF_ANY),
	      "seed existing blocks for the proposed gateway");
	struct skey key = {.id = gateway, .cls = C_TCP};
	struct blocked_ent ban = {.exp_ns = expires, .created_gen_id = e->gen};
	CHECK(e->policy.blocks >= 0 && !bpf_map_update_elem(e->policy.blocks, &key, &ban, BPF_ANY), "seed an automatic block too");
	struct lapis_gen_bundle trial = {};
	CHECK(!lapis_bundle_read(e->m_bundle, e->slot, &trial), "read confirmed configuration");
	trial.cfg.gateway_ip = gateway;
	trial.gen_id++;
	struct lapis_admin_tx req = {.tx_id = trial.gen_id, .gen_id = trial.gen_id, .slot = 1,
	                             .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, e->slot, req.slot, &trial) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "publish the new gateway in the trial");
	struct frame f;
	f_tcp(&f, gateway, PROT, 40000, 443, 2, 42, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "trial gateway is exempt from stale block entries");
	CHECK(run(e, &f, OUT_IF, req.deadline_boot_ns) == XDP_DROP_, "rollback restores the previous gateway exemption");
	env_free(e);
}

static void t_policy_debt(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct lapis_gen_bundle trial = {};
	CHECK(!lapis_bundle_read(e->m_bundle, 0, &trial), "read the initial policy");
	trial.gen_id = 2;
	const __u32 slot = 1;
	const __u32 src = S(125);
	__u64 arp_mac_id = 0;
	for (unsigned i = 0; i < 6; i++) arp_mac_id = (arp_mac_id << 8) | MAC_N1[i];
	const __u32 prefix = src & htonl(0xffffff00U);
	/* A17-5 / AUD-23: Mirror 128-bit keyed idx_src_cfg() SipHash-2-2 bucket addressing. */
	__u64 ver_k0 = e->cfg.secret[0][0] ^ ((__u64)e->cfg.seed << 32 | e->cfg.seed);
	__u64 udp_k1 = e->cfg.secret[0][1] ^ ((__u64)(C_UDP + 1) << 56);
	__u32 source_key = (((C_UDP - 1U) & 3U) << 14) | ((__u32)(lapis_keyed_hash64(ver_k0, udp_k1, src ^ ((__u64)(C_UDP + 1) << 56)) >> 48) & 0x3FFFU);
	__u32 prefix_key = (((C_UDP - 1U) & 3U) << 12) | ((__u32)(lapis_keyed_hash64(ver_k0, udp_k1, prefix ^ ((__u64)(C_UDP + 1) << 56)) >> 50) & 0x0FFFU);
	__u64 arp_k1 = e->cfg.secret[0][1] ^ ((__u64)(C_ARP + 1) << 56);
	__u64 tcp_k1 = e->cfg.secret[0][1] ^ ((__u64)(C_TCP + 1) << 56);
	__u64 arp_pair_key = lapis_arp_pair_key(arp_mac_id, src, e->cfg.seed);
	__u32 arp_budget = (__u32)(lapis_keyed_hash64(ver_k0, arp_k1, arp_mac_id ^ ((__u64)(C_ARP + 1) << 56)) >> LAPIS_VER_BUD_SHIFT);
	__u32 verified_key = (__u32)(lapis_keyed_hash64(ver_k0, tcp_k1, src ^ ((__u64)(C_TCP + 1) << 56)) >> LAPIS_VER_BUD_SHIFT);
	struct {
		__u32 off, key, size;
	} arrays[] = {
		{METER_OFF_UNV, source_key, LAPIS_UNV_BUD},
		{METER_OFF_PFX, prefix_key, LAPIS_PFX_BUD},
		{METER_OFF_VER, verified_key, LAPIS_VER_BUD},
		{METER_OFF_VER, arp_budget, LAPIS_VER_BUD},
	};
	const __u64 seed_tat = T0, trial_tat = T0 + 5 * L_NS;
	const __u64 proof_expiry = T0 + 10 * L_NS;
	struct skey grant_key = lapis_tcp_grant_key(src, PROT, 80);
	struct verified_ent proof = {.exp_ns = proof_expiry};
	struct arp_ent arp = {.grant = proof_expiry, .known_until = proof_expiry};
	struct arp_ent arp_pair = {.grant = (__u64)src, .known_until = proof_expiry};
	struct hs_key flow_key = {.cip = src, .sip = PROT, .cport = 40002, .sport = 443};
	struct flow_ent flow = {.exp_ns = proof_expiry | FLOW_PASSIVE_BIT};
	CHECK(!bpf_map_update_elem(e->m_verified, &grant_key, &proof, BPF_ANY),
	      "seed a verified grant");
	CHECK(!bpf_map_update_elem(e->m_arp, &arp_mac_id, &arp, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_arp, &arp_pair_key, &arp_pair, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_flow, &flow_key, &flow, BPF_ANY),
	      "seed ARP proof and a separate established flow");
	lapis_meter seed_meter = {}, trial_meter = {}, actual_meter = {};
	*lapis_meter_tat(&seed_meter) = seed_tat;
	*lapis_meter_tat(&trial_meter) = trial_tat;
	for (unsigned i = 0; i < sizeof(arrays) / sizeof(arrays[0]); i++) {
		__u32 k0 = arrays[i].off + arrays[i].key;
		CHECK(!bpf_map_update_elem(e->policy.meter_pool, &k0, &seed_meter, BPF_ANY), "seed budget array %u", i);
	}
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, 0, slot, &trial),
	      "stage candidate with inherited debt");
	for (unsigned i = 0; i < sizeof(arrays) / sizeof(arrays[0]); i++) {
		__u32 key = arrays[i].off + arrays[i].key + slot * arrays[i].size;
		CHECK(!bpf_map_lookup_elem(e->policy.meter_pool, &key, &actual_meter) &&
		      *lapis_meter_tat(&actual_meter) == seed_tat, "candidate inherits budget array %u", i);
		CHECK(!bpf_map_update_elem(e->policy.meter_pool, &key, &trial_meter, BPF_ANY), "charge candidate array %u", i);
	}
	struct lapis_admin_tx req = {.tx_id = 2, .gen_id = 2, .slot = slot, .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm candidate policy");
	struct frame udp, tcp, established, request;
	f_udp(&udp, src, PROT, 40000, 9000, 20, MAC_N1);
	f_tcp(&tcp, src, PROT, 40001, 80, 2, 10, 0, MAC_N1);
	f_tcp(&established, src, PROT, flow_key.cport, flow_key.sport, 0x10, 11, 16, MAC_N1);
	f_arp(&request, 1, MAC_N1, MAC_N1, src, e->cfg.gateway_ip);
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns - 2) == XDP_DROP_ &&
	      why(e, C_UDP, W_DROP_L1) == 1, "candidate packet pays candidate source debt");
	__u32 trial_source_key = METER_OFF_UNV + source_key + slot * LAPIS_UNV_BUD;
	CHECK(!bpf_map_update_elem(e->policy.meter_pool, &trial_source_key, &seed_meter, BPF_ANY) &&
	      run(e, &udp, OUT_IF, req.deadline_boot_ns - 2) == XDP_DROP_ &&
	      why(e, C_UDP, W_DROP_L2) == 1, "candidate packet pays candidate prefix debt");
	CHECK(run(e, &tcp, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_ &&
	      why(e, C_TCP, W_DROP_L1) == 1, "candidate packet pays candidate proof debt");
	CHECK(run(e, &established, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_ &&
	      why(e, C_TCP, W_DROP_L1) == 2, "candidate flow pays candidate hashed verified debt");
	CHECK(run(e, &request, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_ &&
	      why(e, C_ARP, W_DROP_L1) == 1, "candidate ARP pays candidate proof debt");
	for (unsigned i = 0; i < sizeof(arrays) / sizeof(arrays[0]); i++) {
		__u32 k0 = arrays[i].off + arrays[i].key;
		CHECK(!bpf_map_lookup_elem(e->policy.meter_pool, &k0, &actual_meter) &&
		      *lapis_meter_tat(&actual_meter) == seed_tat, "healthy budget %u is intact", i);
	}
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns) == XDP_PASS_ &&
	      run(e, &tcp, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "fallback admits traffic under its own balances");
	CHECK(run(e, &established, OUT_IF, req.deadline_boot_ns) == XDP_PASS_ &&
	      run(e, &request, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "fallback resumes established flow and ARP budgets");
	env_free(e);
}


/* Kernel microbenchmark for LAPIS ABI 15 using BPF_PROG_TEST_RUN on the production XDP object
 * and t_phase on the test object for per-model PH_DECIDE latency. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "lapis/types.h"
#include "lapis/userspace/config.h"
#include "lapis/userspace/bundle.h"
#include "acl_compiler.h"
#include "acl_map_writer.h"
#include "frames.h"

static int prn(enum libbpf_print_level l, const char *f, va_list a)
{
	if (l == LIBBPF_DEBUG) return 0;
	return vfprintf(stderr, f, a);
}

static int mfd(struct bpf_object *o, const char *n)
{
	struct bpf_map *m = bpf_object__find_map_by_name(o, n);
	return m ? bpf_map__fd(m) : -1;
}

static __u64 now_mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * L_NS + (__u64)ts.tv_nsec;
}

static __u64 publish_cfg(struct bpf_object *obj, const struct lapis_cfg *cfg,
                         unsigned ncpu, __u32 *slot)
{
	int bundles = mfd(obj, "cfg_bundles"), control = mfd(obj, "tx_ctrl");
	int admin = bpf_program__fd(bpf_object__find_program_by_name(obj, "lapis_admin"));
	struct lapis_tx_ctrl tx;
	if (lapis_tx_read(control, &tx)) { perror("tx state"); exit(2); }
	struct lapis_gen_bundle b = {
		.gen_id = tx.active_gen_id + 1, .schema_hash = LAPIS_SCHEMA_HASH,
		.cfg = *cfg,
	};
	cfg_prepare_slices(&b.cfg);
	__u32 target = tx.state ? lapis_staging_slot(&tx) : 0;
	struct lapis_policy_maps policy = {
		.blocks = mfd(obj, "blocked"), .meter_pool = mfd(obj, "meter_pool"),
		.mode = mfd(obj, "mode_map"), .budgets = mfd(obj, "glob_bud"), .ncpu = ncpu,
	};
	if (lapis_bundle_publish_confirmed(bundles, control, admin, &policy, &b)) {
		perror("bundle publication");
		exit(2);
	}
	*slot = target;
	return b.gen_id;
}

static void sum_verdicts(int m_verd, int ncpu, __u64 out[5])
{
	memset(out, 0, sizeof(__u64) * 5);
	if (ncpu <= 0) return;
	__u64 *buf = calloc((size_t)ncpu, sizeof(__u64));
	if (!buf) { perror("calloc"); exit(2); }
	for (__u32 a = 0; a < 5; a++) {
		if (!bpf_map_lookup_elem(m_verd, &a, buf))
			for (int i = 0; i < ncpu; i++) out[a] += buf[i];
	}
	free(buf);
}

static __u64 run_xdp_case(const char *name, int pfd, int m_verd, int ncpu, const struct frame *f, __u32 reps)
{
	unsigned char out[2048];
	/* Warmup 1000 runs so instruction cache and branch predictor stabilize. */
	LIBBPF_OPTS(bpf_test_run_opts, w, .data_in = f->b, .data_size_in = (unsigned)f->n,
		    .data_out = out, .data_size_out = sizeof(out), .repeat = 1000);
	if (bpf_prog_test_run_opts(pfd, &w)) { perror("warmup"); exit(2); }

	__u64 b[5], e[5];
	sum_verdicts(m_verd, ncpu, b);
	LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = f->b, .data_size_in = (unsigned)f->n,
		    .data_out = out, .data_size_out = sizeof(out), .repeat = reps);
	if (bpf_prog_test_run_opts(pfd, &t)) { perror("bench"); exit(2); }
	sum_verdicts(m_verd, ncpu, e);

	__u64 dp = e[XDP_PASS] - b[XDP_PASS];
	__u64 dd = e[XDP_DROP] - b[XDP_DROP];
	__u64 dt = e[XDP_TX] - b[XDP_TX];
	double ns_per_pkt = (double)t.duration;
	double mpps_1c = ns_per_pkt > 0 ? 1000.0 / ns_per_pkt : 0.0;
	/* Note: BPF_PROG_TEST_RUN measures single-CPU BPF execution equivalence, not multi-core NIC scaling. */
	printf("{\"case\":\"%s\",\"reps\":%u,\"duration_ns\":%u,\"equiv_mpps_1core\":%.3f,"
	       "\"pass\":%llu,\"drop\":%llu,\"tx\":%llu}\n",
	       name, reps, t.duration, mpps_1c,
	       (unsigned long long)dp, (unsigned long long)dd, (unsigned long long)dt);
	return dp;
}

static void bench_packet_paths(const char *prod_obj, __u32 reps)
{
	struct bpf_object *o = bpf_object__open_file(prod_obj, NULL);
	if (libbpf_get_error(o) || bpf_object__load(o)) { fprintf(stderr, "load prod failed\n"); exit(2); }
	int pfd = bpf_program__fd(bpf_object__find_program_by_name(o, "lapis_in"));
	int m_ep = mfd(o, "epoch");
	int m_mode = mfd(o, "mode_map");
	int m_flow = mfd(o, "tcp_flow"), m_verd = mfd(o, "verdict_stats");
	int ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "unsupported possible CPU count: %d\n", ncpu); exit(2); }

	/* bpf_prog_test_run defaults ingress_ifindex to loopback (ifindex 1) when ctx_in is NULL. */
	unsigned lo_if = if_nametoindex("lo");
	unsigned eth_if = if_nametoindex("ens18");
	if (!lo_if) lo_if = 1;
	if (!eth_if || eth_if == lo_if) eth_if = lo_if + 1;

	struct lapis_cfg c;
	cfg_defaults(&c, lo_if, eth_if, (unsigned)ncpu);
	c.flags = F_ENFORCE | F_UDP_DEFDROP | F_CHALLENGE | F_DROP_UNSUP;
	struct svc_key sk = {.ip = c.protected_ip, .port = 9000, .proto = 17};
	cfg_add_service(&c, &sk, SVC_SERVER);
	__u32 z = 0;
	struct epoch_s ep = { .epoch = 1, .ws_ns = now_mono_ns() };
	bpf_map_update_elem(m_ep, &z, &ep, BPF_ANY);
	__u32 slot = 0;

	__u32 sip_ver = ip4("192.168.10.100");
	__u32 sip_blk = ip4("192.168.10.11");
	__u32 sip_atk = ip4("192.168.10.12");
	__u32 sip_udp = ip4("192.168.10.13");
	__u32 sip_dns = ip4("192.168.10.14");
	__u32 dip = ip4("192.168.20.3");
	const unsigned char smac[6] = { 0xbc, 0x24, 0x11, 0x81, 0x19, 0x8b };
	__u64 far_exp = now_mono_ns() + 3600ULL * L_NS;

	struct hs_key fk = {.cip = sip_ver, .sip = dip, .cport = 41000, .sport = 8080};
	struct flow_ent flow = {.exp_ns = far_exp | FLOW_PASSIVE_BIT};
	if (bpf_map_update_elem(m_flow, &fk, &flow, BPF_ANY)) { perror("seed verified TCP flow"); exit(2); }
	struct lapis_cfg pass_cfg = c;
	/* Keep both meters in the measured path, with enough credit for the
	 * warmup and the full run on one CPU. Account for slice rounding. */
	__u64 source_burst = (__u64)reps + 1000;
	__u64 aggregate_burst = (source_burst + 1) * SHARE_ONE / (SHARE_ONE / (unsigned)ncpu) + 1;
	if (aggregate_burst > UINT32_MAX) { fprintf(stderr, "verified TCP sample too large\n"); exit(2); }
	gcra_set(&pass_cfg.l1v[C_TCP], gcra_rate(&c.l1v[C_TCP]), (unsigned)source_burst);
	gcra_set(&pass_cfg.l4[C_TCP], gcra_rate(&c.l4[C_TCP]), (unsigned)aggregate_burst);
	publish_cfg(o, &pass_cfg, ncpu, &slot);
	struct frame ftcp_ver;
	f_tcp(&ftcp_ver, sip_ver, dip, 41000, 8080, 0x18, 1, 1, smac); f_pad(&ftcp_ver);
	if (run_xdp_case("verified_tcp_pass", pfd, m_verd, ncpu, &ftcp_ver, reps) != reps) {
		fprintf(stderr, "verified_tcp_pass: expected every measured packet to pass\n");
		exit(2);
	}
	publish_cfg(o, &c, ncpu, &slot);

	struct skey bk = { .id = sip_blk, .cls = C_TCP, .pad = 0 };
	struct blocked_ent bv = { .exp_ns = far_exp, .strikes = 1, .ttl_s = 3600, .last_ns = now_mono_ns() };
	int m_blk = mfd(o, "blocked");
	if (m_blk < 0) { perror("open block table"); exit(2); }
	bpf_map_update_elem(m_blk, &bk, &bv, BPF_ANY);

	__u32 cls_tcp = slot * C_N + C_TCP, cls_udp = slot * C_N + C_UDP, cls_dns = slot * C_N + C_DNS;
	struct mode_s ma = { .mode = M_ATTACK, .since_epoch = 1, .stable = 1, .baseline_pps = 100 };
	bpf_map_update_elem(m_mode, &cls_tcp, &ma, BPF_ANY);
	bpf_map_update_elem(m_mode, &cls_udp, &ma, BPF_ANY);
	bpf_map_update_elem(m_mode, &cls_dns, &ma, BPF_ANY);

	struct frame ftcp_blk, ftcp_chal, fudp_unv, fdns_unm;
	f_tcp(&ftcp_blk, sip_blk, dip, 41001, 8080, 0x02, 2, 0, smac); f_pad(&ftcp_blk);
	f_tcp(&ftcp_chal, sip_atk, dip, 41002, 8080, 0x02, 3, 0, smac); f_pad(&ftcp_chal);
	f_udp(&fudp_unv, sip_udp, dip, 41003, 9000, 32, smac); f_pad(&fudp_unv);
	unsigned char qn[32];
	int qlen = wire_name(qn, "bench.lab.test");
	f_dns(&fdns_unm, sip_dns, dip, 53, 41004, 0x1234, 1, qn, qlen, smac);

	/* Case 2: fast-path blocked heavy-hitter SYN -> XDP_DROP */
	run_xdp_case("blocked_syn_drop", pfd, m_verd, ncpu, &ftcp_blk, reps);
	/* Case 3: unverified TCP SYN -> SipHash challenge XDP_TX (raise chal cap so every rep exercises XDP_TX) */
	c.chal.T_ns = 0; c.chal.tau_ns = 0;
	publish_cfg(o, &c, ncpu, &slot);
	run_xdp_case("syn_challenge_tx", pfd, m_verd, ncpu, &ftcp_chal, reps);
	/* Case 4: unverified TCP SYN with challenge exhausted/disabled -> GCRA L1/L3/L4 + HLL + SS -> XDP_DROP */
	c.flags &= ~F_CHALLENGE;
	publish_cfg(o, &c, ncpu, &slot);
	run_xdp_case("unverified_syn_gcra_drop", pfd, m_verd, ncpu, &ftcp_chal, reps);
	/* Case 5: unverified UDP flood -> guard + GCRA + HLL + SS -> XDP_DROP */
	run_xdp_case("unverified_udp_gcra_drop", pfd, m_verd, ncpu, &fudp_unv, reps);
	/* Case 6: unsolicited DNS response -> 148B question lookup + GCRA -> XDP_DROP */
	run_xdp_case("unmatched_dns_drop", pfd, m_verd, ncpu, &fdns_unm, reps);

	bpf_object__close(o);
}

static void bench_timer_models(const char *test_obj, __u32 reps)
{
	struct bpf_object *o = bpf_object__open_file(test_obj, NULL);
	if (libbpf_get_error(o) || bpf_object__load(o)) { fprintf(stderr, "load test failed\n"); exit(2); }
	int tfd = bpf_program__fd(bpf_object__find_program_by_name(o, "t_phase"));
	int m_tctx = mfd(o, "test_ctx"), m_ts = mfd(o, "tstate");
	int m_ep = mfd(o, "epoch");
	int ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "invalid possible cpu count: %d\n", ncpu); exit(2); }

	__u32 z = 0;
	struct lapis_test_ctx tc = { .now_ns = 1000000000ULL, .ingress_ifindex = 0 };
	bpf_map_update_elem(m_tctx, &z, &tc, BPF_ANY);
	struct epoch_s ep = { .epoch = 1, .ws_ns = 0 };
	bpf_map_update_elem(m_ep, &z, &ep, BPF_ANY);

	struct lapis_cfg c;
	cfg_defaults(&c, 1, 2, (unsigned)ncpu);

	const char *mnames[] = { "rule", "dt", "rf", "mlp", "hst", "loda" };
	unsigned char in[64] = { 0 }, out[64];
	in[14] = PH_DECIDE;
	for (int sel = 0; sel < V4_ENG_N; sel++) {
		c.macro_active_eng = (__u8)sel;
		c.macro_eval_mask = (__u8)(1u << sel);
		c.v5_mode = V5_MODE_MACRO_ONLY;
		__u32 slot;
		__u64 gen = publish_cfg(o, &c, ncpu, &slot);
		struct tstate state = {.window_gen_id = gen, .policy_slot = slot, .valid = 1, .dt_ns = L_NS};
		for (int k = 0; k < C_N; k++) {
			state.c[k].off_pkts = 1000ULL;
			state.c[k].off_bytes = 64000ULL;
			state.c[k].off_ver = 950ULL;
		}
		if (bpf_map_update_elem(m_ts, &z, &state, BPF_ANY)) { perror("timer state"); exit(2); }
		/* Seed v5_scratch (window_complete=1) and v5_macro_state (ready_wins>=3) so PH_DECIDE executes full ML inference, not abstain. */
		int m_scr = mfd(o, "v5_scratch");
		int m_mst = mfd(o, "v5_macro_state");
		struct v4_scratch_buf scr = {};
		scr.started = 1;
		scr.window_complete = 1;
		scr.window_ns = L_NS;
		scr.ncpu = (__u32)ncpu;
		scr.obs.valid = 1;
		scr.obs.off_pkts = 1000ULL;
		scr.obs.off_bytes = 64000ULL;
		scr.obs.dt_ns = L_NS;
		for (int k = 0; k < C_N; k++) {
			scr.floor_pps[k] = 100U;
			scr.l3_rate[k] = 10000U;
		}
		(void)bpf_map_update_elem(m_scr, &z, &scr, BPF_ANY);
		for (__u32 k = 0; k < C_N; k++) {
			struct v4_cls_state st = {};
			st.norm.ready_wins = 10;
			(void)bpf_map_update_elem(m_mst, &k, &st, BPF_ANY);
		}

		LIBBPF_OPTS(bpf_test_run_opts, w, .data_in = in, .data_size_in = sizeof(in),
			    .data_out = out, .data_size_out = sizeof(out), .repeat = 200);
		if (bpf_prog_test_run_opts(tfd, &w)) { perror("model warmup"); exit(2); }
		struct v4_cls_state check_st = {};
		__u32 ck = C_TCP;
		if (bpf_map_lookup_elem(m_mst, &ck, &check_st) == 0 && (check_st.diag.abstained || check_st.eval_count == 0)) {
			fprintf(stderr, "ERROR: PH_DECIDE benchmark abstained for model %s (abstained=%u eval=%u)\n",
			        mnames[sel], check_st.diag.abstained, check_st.eval_count);
			exit(3);
		}

		LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = in, .data_size_in = sizeof(in),
			    .data_out = out, .data_size_out = sizeof(out), .repeat = reps);
		if (bpf_prog_test_run_opts(tfd, &t)) { perror("model bench"); exit(2); }
		printf("{\"model\":\"%s\",\"phase\":\"PH_DECIDE\",\"reps\":%u,\"duration_ns\":%u}\n",
		       mnames[sel], reps, t.duration);
	}
	bpf_object__close(o);
}

static void acl_stage_and_publish(struct bpf_object *o, struct lapis_acl_map_fds *fds,
				  const struct lapis_cfg *cfg, int ncpu,
				  const struct lapis_acl_policy *pol)
{
	struct lapis_acl_compiled *comp = calloc(1, sizeof(*comp));
	if (!comp) { perror("calloc"); exit(2); }
	char err[256] = "";
	int rc = acl_compile(cfg, pol, comp, err, sizeof(err));
	if (rc != 0) {
		fprintf(stderr, "acl_compile failed (%d): %s\n", rc, err);
		exit(2);
	}
	struct lapis_tx_ctrl tx;
	if (lapis_tx_read(mfd(o, "tx_ctrl"), &tx)) { perror("tx_read"); exit(2); }
	__u32 target = tx.state ? lapis_staging_slot(&tx) : 0;
	if (acl_writer_stage_slot(fds, target, comp, (unsigned)ncpu) != 0) {
		fprintf(stderr, "acl_writer_stage_slot failed\n");
		exit(2);
	}
	__u32 slot = 0;
	publish_cfg(o, cfg, (unsigned)ncpu, &slot);
	acl_compiled_free(comp);
	free(comp);
}

/* RFC 9411 ACL microbenchmark: measures dataplane cost across rule counts & features. */
static void bench_acl_paths(const char *prod_obj, __u32 reps)
{
	struct bpf_object *o = bpf_object__open_file(prod_obj, NULL);
	if (libbpf_get_error(o) || bpf_object__load(o)) { fprintf(stderr, "load prod failed\n"); exit(2); }
	int pfd = bpf_program__fd(bpf_object__find_program_by_name(o, "lapis_in"));
	int m_ep = mfd(o, "epoch"), m_verd = mfd(o, "verdict_stats");
	int ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "unsupported CPU count: %d\n", ncpu); exit(2); }

	unsigned lo_if = if_nametoindex("lo");
	if (!lo_if) lo_if = 1;
	struct lapis_cfg c;
	cfg_defaults(&c, lo_if, lo_if + 1, (unsigned)ncpu);
	c.flags = F_ENFORCE;
	__u32 z = 0;
	struct epoch_s ep = { .epoch = 1, .ws_ns = now_mono_ns() };
	bpf_map_update_elem(m_ep, &z, &ep, BPF_ANY);

	struct lapis_acl_map_fds fds;
	acl_map_fds_reset(&fds);
	if (acl_map_fds_init_from_obj(&fds, o) != 0) { fprintf(stderr, "acl_map_fds_init failed\n"); exit(2); }

	static const unsigned char mac_src[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	__u32 sip = ip4("198.51.100.10"), dip = ip4("192.0.2.1");
	struct frame tcp_f = { 0 };
	f_tcp(&tcp_f, sip, dip, 44444, 443, 0x18, 100, 1, mac_src);
	static const char pay[] = "GET /health HTTP/1.1\r\n";
	memcpy(tcp_f.b + tcp_f.n, pay, sizeof(pay) - 1);
	tcp_f.n += sizeof(pay) - 1;
	struct iphdr *ih = (struct iphdr *)(tcp_f.b + sizeof(struct ethhdr));
	ih->tot_len = htons((__u16)(tcp_f.n - sizeof(struct ethhdr)));
	ih->check = 0;
	{
		const __u16 *w = (const __u16 *)ih;
		__u32 sum = 0;
		for (size_t i = 0; i < sizeof(*ih) / 2; i++) sum += w[i];
		while (sum >> 16) sum = (sum & 0xffffU) + (sum >> 16);
		ih->check = (__u16)(~sum);
	}

	/* 1. Baseline: 0 ACL rules */
	__u32 slot = 0;
	publish_cfg(o, &c, (unsigned)ncpu, &slot);
	run_xdp_case("acl_0_rules_baseline", pfd, m_verd, ncpu, &tcp_f, reps);

	struct lapis_acl_policy *pol = calloc(1, sizeof(*pol));
	if (!pol) { perror("calloc"); exit(2); }

	/* 2. 10 rules, 1-tuple TSS O(1) hit (seq=100 matches TCP + pfx_set 0) */
	acl_policy_init(pol);
	pol->pfx_sets[0].used = 1;
	pol->pfx_sets[0].count = 1;
	pol->pfx_sets[0].cidrs[0].ip = ip4("198.51.100.0");
	pol->pfx_sets[0].cidrs[0].prefixlen = 24;
	pol->acls[0].used = 1;
	pol->acls[0].acl_id = 1;
	pol->acls[0].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	pol->attaches[0].used = 1;
	pol->attaches[0].ifindex = 0;
	pol->attaches[0].dir = LAPIS_ACL_DIR_INGRESS;
	pol->attaches[0].stage = LAPIS_ACL_STAGE_PRE_DDOS;
	pol->attaches[0].acl_count = 1;
	pol->attaches[0].acl_ids[0] = 1;
	for (__u32 i = 0; i < 10; i++) {
		struct lapis_acl_rule_spec *r = &pol->acls[0].rules[i];
		r->seq = (i + 1) * 10;
		r->action = LAPIS_ACL_ACT_PERMIT_BYPASS;
		r->l3_proto = 4;
		r->l4_proto = 6;
		r->src_pfx_set_req = 1ULL << 0;
		r->vlan_min = r->vlan_max = (i == 9) ? 0 : (__u16)(100 + i);
		r->match_flags = LAPIS_ACE_F_VLAN;
	}
	pol->acls[0].rule_count = 10;
	acl_stage_and_publish(o, &fds, &c, ncpu, pol);
	run_xdp_case("acl_10_rules_tss_hit", pfd, m_verd, ncpu, &tcp_f, reps);

	/* 3. 100 rules across 16 TSS tuples (worst-case 16th tuple lookup, 0 complex) */
	acl_policy_init(pol);
	for (__u32 b = 0; b < 16; b++) {
		pol->pfx_sets[b].used = 1;
		pol->pfx_sets[b].count = 1;
		pol->pfx_sets[b].cidrs[0].ip = (b == 15) ? ip4("198.51.100.0") : htonl(0x0a000000U | (b << 16));
		pol->pfx_sets[b].cidrs[0].prefixlen = 24;
	}
	pol->acls[0].used = 1;
	pol->acls[0].acl_id = 1;
	pol->acls[0].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	pol->attaches[0].used = 1;
	pol->attaches[0].ifindex = 0;
	pol->attaches[0].dir = LAPIS_ACL_DIR_INGRESS;
	pol->attaches[0].stage = LAPIS_ACL_STAGE_PRE_DDOS;
	pol->attaches[0].acl_count = 1;
	pol->attaches[0].acl_ids[0] = 1;
	for (__u32 i = 0; i < 100; i++) {
		struct lapis_acl_rule_spec *r = &pol->acls[0].rules[i];
		__u32 b = (i == 99) ? 15U : (i % 15U);
		r->seq = (i + 1) * 10;
		r->action = LAPIS_ACL_ACT_PERMIT_BYPASS;
		r->l3_proto = 4;
		r->l4_proto = 6;
		r->src_pfx_set_req = 1ULL << b;
		r->vlan_min = r->vlan_max = (i == 99) ? 0 : (__u16)(1 + i);
		r->match_flags = LAPIS_ACE_F_VLAN;
	}
	pol->acls[0].rule_count = 100;
	acl_stage_and_publish(o, &fds, &c, ncpu, pol);
	run_xdp_case("acl_100_rules_tss_16tuple", pfd, m_verd, ncpu, &tcp_f, reps);

	/* 4. 1000 rules chained across 8 ACLs (125 rules each), 100% TSS hash (0 complex) */
	acl_policy_init(pol);
	pol->pfx_sets[0].used = 1;
	pol->pfx_sets[0].count = 1;
	pol->pfx_sets[0].cidrs[0].ip = ip4("198.51.100.0");
	pol->pfx_sets[0].cidrs[0].prefixlen = 24;
	pol->port_sets[0].used = 1;
	pol->port_sets[0].count = 1;
	pol->port_sets[0].ranges[0].first = 443;
	pol->port_sets[0].ranges[0].last = 443;
	pol->attaches[0].used = 1;
	pol->attaches[0].ifindex = 0;
	pol->attaches[0].dir = LAPIS_ACL_DIR_INGRESS;
	pol->attaches[0].stage = LAPIS_ACL_STAGE_PRE_DDOS;
	pol->attaches[0].acl_count = 8;
	for (__u32 a = 0; a < 8; a++) {
		pol->acls[a].used = 1;
		pol->acls[a].acl_id = a + 1;
		pol->acls[a].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
		pol->attaches[0].acl_ids[a] = a + 1;
		for (__u32 i = 0; i < 125; i++) {
			__u32 idx = a * 125 + i;
			struct lapis_acl_rule_spec *r = &pol->acls[a].rules[i];
			r->seq = (i + 1) * 10;
			r->action = LAPIS_ACL_ACT_PERMIT_BYPASS;
			r->l3_proto = 4;
			r->l4_proto = 6;
			r->src_pfx_set_req = 1ULL << 0;
			r->dport_set_req = 1ULL << 0;
			r->vlan_min = r->vlan_max = (idx == 999) ? 0 : (__u16)(1 + idx);
			r->match_flags = LAPIS_ACE_F_VLAN;
		}
		pol->acls[a].rule_count = 125;
	}
	acl_stage_and_publish(o, &fds, &c, ncpu, pol);
	run_xdp_case("acl_1000_rules_tss_1tuple", pfd, m_verd, ncpu, &tcp_f, reps);

	/* 5. ExtMatch + 32B payload-match */
	acl_policy_init(pol);
	pol->acls[0].used = 1;
	pol->acls[0].acl_id = 1;
	pol->acls[0].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	pol->attaches[0].used = 1;
	pol->attaches[0].ifindex = 0;
	pol->attaches[0].dir = LAPIS_ACL_DIR_INGRESS;
	pol->attaches[0].stage = LAPIS_ACL_STAGE_PRE_DDOS;
	pol->attaches[0].acl_count = 1;
	pol->attaches[0].acl_ids[0] = 1;
	pol->acls[0].rule_count = 1;
	{
		struct lapis_acl_rule_spec *r = &pol->acls[0].rules[0];
		r->seq = 10;
		r->action = LAPIS_ACL_ACT_PERMIT_BYPASS;
		r->l3_proto = 4;
		r->l4_proto = 6;
		r->dport_min = r->dport_max = 443;
		r->pay_anchor = 2; /* L4 */
		r->op_flags = LAPIS_PAY_OP_MATCH;
		r->pay_len = 4;
		memcpy(r->pay_pat, "GET ", 4);
		memset(r->pay_mask, 0xff, 4);
	}
	acl_stage_and_publish(o, &fds, &c, ncpu, pol);
	run_xdp_case("acl_payload_match_hit", pfd, m_verd, ncpu, &tcp_f, reps);

	/* 6. GCRA Rate-limit meter hit (high rate so packets pass through GCRA update) */
	acl_policy_init(pol);
	pol->acls[0].used = 1;
	pol->acls[0].acl_id = 1;
	pol->acls[0].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	pol->attaches[0].used = 1;
	pol->attaches[0].ifindex = 0;
	pol->attaches[0].dir = LAPIS_ACL_DIR_INGRESS;
	pol->attaches[0].stage = LAPIS_ACL_STAGE_PRE_DDOS;
	pol->attaches[0].acl_count = 1;
	pol->attaches[0].acl_ids[0] = 1;
	pol->acls[0].rule_count = 1;
	{
		struct lapis_acl_rule_spec *r = &pol->acls[0].rules[0];
		r->seq = 10;
		r->action = LAPIS_ACL_ACT_PERMIT_BYPASS;
		r->l3_proto = 4;
		r->l4_proto = 6;
		r->dport_min = r->dport_max = 443;
		r->rl_mode = 2; /* pps */
		r->rl_rate = 100000000ULL;
		r->rl_burst = 1000000ULL;
	}
	acl_stage_and_publish(o, &fds, &c, ncpu, pol);
	run_xdp_case("acl_ratelimit_gcra_hit", pfd, m_verd, ncpu, &tcp_f, reps);

	/* 7. RFC 9293 TCP RST REJECT via XDP_TX */
	acl_policy_init(pol);
	pol->acls[0].used = 1;
	pol->acls[0].acl_id = 1;
	pol->acls[0].def_act = LAPIS_ACL_ACT_PERMIT_INSPECT;
	pol->attaches[0].used = 1;
	pol->attaches[0].ifindex = 0;
	pol->attaches[0].dir = LAPIS_ACL_DIR_INGRESS;
	pol->attaches[0].stage = LAPIS_ACL_STAGE_PRE_DDOS;
	pol->attaches[0].acl_count = 1;
	pol->attaches[0].acl_ids[0] = 1;
	pol->acls[0].rule_count = 1;
	{
		struct lapis_acl_rule_spec *r = &pol->acls[0].rules[0];
		r->seq = 10;
		r->action = LAPIS_ACL_ACT_REJECT;
		r->l3_proto = 4;
		r->l4_proto = 6;
		r->dport_min = r->dport_max = 443;
	}
	acl_stage_and_publish(o, &fds, &c, ncpu, pol);
	run_xdp_case("acl_reject_xdp_tx", pfd, m_verd, ncpu, &tcp_f, reps);

	free(pol);
	acl_map_fds_close(&fds);
	bpf_object__close(o);
}

int main(int argc, char **argv)
{
	int acl_only = 0;
	int argi = 1;
	if (argc > 1 && strcmp(argv[1], "--acl-bench") == 0) {
		acl_only = 1;
		argi = 2;
	}
	const char *prod = argc > argi ? argv[argi] : "build/lapis.bpf.o";
	const char *test = argc > argi + 1 ? argv[argi + 1] : "build/lapis.test.bpf.o";
	__u32 pkt_reps = argc > argi + 2 ? (__u32)strtoul(argv[argi + 2], NULL, 10) : 200000U;
	__u32 mod_reps = argc > argi + 3 ? (__u32)strtoul(argv[argi + 3], NULL, 10) : 10000U;

	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(0, &set);
	sched_setaffinity(0, sizeof(set), &set);

	struct rlimit lim = { RLIM_INFINITY, RLIM_INFINITY };
	setrlimit(RLIMIT_MEMLOCK, &lim);
	libbpf_set_print(prn);

	if (acl_only) {
		bench_acl_paths(prod, pkt_reps);
		return 0;
	}
	bench_packet_paths(prod, pkt_reps);
	bench_timer_models(test, mod_reps);
	return 0;
}

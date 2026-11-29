/* Kernel microbenchmark for LAPIS ABI 10 using BPF_PROG_TEST_RUN on the production XDP object
 * and t_phase on the test object for per-model PH_DECIDE latency. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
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
#include "lapis.h"
#include "lapis_cfg.h"
#include "lapis_bundle.h"
#include "lapis_ml_defaults.h"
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
	int outer = mfd(obj, "bundle_outer"), control = mfd(obj, "tx_ctrl");
	int admin = bpf_program__fd(bpf_object__find_program_by_name(obj, "lapis_admin"));
	struct lapis_tx_ctrl tx;
	if (lapis_tx_read(control, &tx)) { perror("tx state"); exit(2); }
	struct lapis_gen_bundle b = {
		.gen_id = tx.active_gen_id + 1, .schema_hash = LAPIS_SCHEMA_HASH,
		.cfg = *cfg, .ml = lapis_default_ml,
	};
	cfg_prepare_slices(&b.cfg);
	__u32 target = tx.state ? lapis_staging_slot(&tx) : 0;
	struct lapis_policy_maps policy = {
		.blocks = mfd(obj, "blocked"), .proof = LAPIS_COMPAT_PROOF_MAP ? mfd(obj, "proof_bud") : -1,
		.unverified = mfd(obj, "unv_bud"), .verified = mfd(obj, "ver_bud"), .prefix = mfd(obj, "pfx_bud"),
		.mode = mfd(obj, "mode_map"), .budgets = mfd(obj, "glob_bud"), .ncpu = ncpu,
		.tcp_cps = mfd(obj, "tcp_cps_tat"),
	};
	if (lapis_bundle_publish_confirmed(outer, control, admin, &policy, &b)) {
		perror("bundle publication");
		exit(2);
	}
	*slot = target;
	return b.gen_id;
}

static void sum_verdicts(int m_verd, int ncpu, __u64 out[5])
{
	memset(out, 0, sizeof(__u64) * 5);
	__u64 *buf = calloc((size_t)ncpu, sizeof(__u64));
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
	int m_flow = mfd(o, "tcp_flow"), m_verd = mfd(o, "verdict_cnt");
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
	int m_blk = lapis_slot_open(mfd(o, "blocked"), slot);
	if (m_blk < 0) { perror("open block table"); exit(2); }
	bpf_map_update_elem(m_blk, &bk, &bv, BPF_ANY);
	close(m_blk);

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
	int m_now = mfd(o, "test_now"), m_ts = mfd(o, "tstate");
	int m_ep = mfd(o, "epoch");
	int ncpu = libbpf_num_possible_cpus();

	__u32 z = 0;
	__u64 now = 1000000000ULL;
	bpf_map_update_elem(m_now, &z, &now, BPF_ANY);
	struct epoch_s ep = { .epoch = 1, .ws_ns = 0 };
	bpf_map_update_elem(m_ep, &z, &ep, BPF_ANY);

	struct lapis_cfg c;
	cfg_defaults(&c, 1, 2, (unsigned)ncpu);

	const char *mnames[] = { "lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp",
#if LAPIS_ENABLE_PROPOSAL
	                         "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp",
#endif
	};
	unsigned char in[64] = { 0 }, out[64];
	in[14] = PH_DECIDE;
	for (int sel = 0; sel <= LAPIS_MODEL_MAX; sel++) {
		for (int k = 0; k < C_N; k++) c.model_sel[k] = (__u8)sel;
		__u32 slot;
		__u64 gen = publish_cfg(o, &c, ncpu, &slot);
		struct tstate state = {.window_gen_id = gen, .policy_slot = slot, .valid = 1, .dt_ns = L_NS};
		if (bpf_map_update_elem(m_ts, &z, &state, BPF_ANY)) { perror("timer state"); exit(2); }

		LIBBPF_OPTS(bpf_test_run_opts, w, .data_in = in, .data_size_in = sizeof(in),
			    .data_out = out, .data_size_out = sizeof(out), .repeat = 200);
		if (bpf_prog_test_run_opts(tfd, &w)) { perror("model warmup"); exit(2); }

		LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = in, .data_size_in = sizeof(in),
			    .data_out = out, .data_size_out = sizeof(out), .repeat = reps);
		if (bpf_prog_test_run_opts(tfd, &t)) { perror("model bench"); exit(2); }
		printf("{\"model\":\"%s\",\"phase\":\"PH_DECIDE\",\"reps\":%u,\"duration_ns\":%u}\n",
		       mnames[sel], reps, t.duration);
	}
	bpf_object__close(o);
}

int main(int argc, char **argv)
{
	const char *prod = argc > 1 ? argv[1] : "build/lapis.bpf.o";
	const char *test = argc > 2 ? argv[2] : "build/lapis.test.bpf.o";
	__u32 pkt_reps = argc > 3 ? (__u32)strtoul(argv[3], NULL, 10) : 200000U;
	__u32 mod_reps = argc > 4 ? (__u32)strtoul(argv[4], NULL, 10) : 10000U;

	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(0, &set);
	sched_setaffinity(0, sizeof(set), &set);

	struct rlimit lim = { RLIM_INFINITY, RLIM_INFINITY };
	setrlimit(RLIMIT_MEMLOCK, &lim);
	libbpf_set_print(prn);

	bench_packet_paths(prod, pkt_reps);
	bench_timer_models(test, mod_reps);
	return 0;
}

/* Kernel microbenchmark for LAPIS ABI 8 using BPF_PROG_TEST_RUN on the production XDP object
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

static void init_slices(int m_glob, int ncpu, const struct lapis_cfg *c)
{
	struct slice *v = calloc((size_t)ncpu, sizeof(*v));
	for (__u32 k = 0; k < C_N; k++) {
		for (__u32 lv = 0; lv < LV_N; lv++) {
			const struct gcra_p *g = cfg_slice_param(c, k, lv);
			if (!g) continue;
			for (int i = 0; i < ncpu; i++)
				slice_calc(&v[i], g, SHARE_ONE / (unsigned)ncpu, SHARE_ONE);
			__u32 idx = k * LV_N + lv;
			bpf_map_update_elem(m_glob, &idx, v, BPF_ANY);
		}
	}
	free(v);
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

static void run_xdp_case(const char *name, int pfd, int m_verd, int ncpu, const struct frame *f, __u32 reps)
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
	printf("{\"case\":\"%s\",\"reps\":%u,\"duration_ns\":%u,\"mpps_1core\":%.3f,\"mpps_2core\":%.3f,"
	       "\"pass\":%llu,\"drop\":%llu,\"tx\":%llu}\n",
	       name, reps, t.duration, mpps_1c, mpps_1c * 2.0,
	       (unsigned long long)dp, (unsigned long long)dd, (unsigned long long)dt);
}

static void bench_packet_paths(const char *prod_obj, __u32 reps)
{
	struct bpf_object *o = bpf_object__open_file(prod_obj, NULL);
	if (libbpf_get_error(o) || bpf_object__load(o)) { fprintf(stderr, "load prod failed\n"); exit(2); }
	int pfd = bpf_program__fd(bpf_object__find_program_by_name(o, "lapis_in"));
	int m_cfg = mfd(o, "cfg"), m_idx = mfd(o, "cfg_idx"), m_ep = mfd(o, "epoch");
	int m_glob = mfd(o, "glob_bud"), m_svc = mfd(o, "svc_policy"), m_mode = mfd(o, "mode_map");
	int m_ver = mfd(o, "verified"), m_blk = mfd(o, "blocked"), m_verd = mfd(o, "verdict_cnt");
	int ncpu = libbpf_num_possible_cpus();

	/* bpf_prog_test_run defaults ingress_ifindex to loopback (ifindex 1) when ctx_in is NULL. */
	unsigned lo_if = if_nametoindex("lo");
	unsigned eth_if = if_nametoindex("ens18");
	if (!lo_if) lo_if = 1;
	if (!eth_if || eth_if == lo_if) eth_if = lo_if + 1;

	struct lapis_cfg c;
	cfg_defaults(&c, lo_if, eth_if, (unsigned)ncpu);
	c.flags = F_ENFORCE | F_UDP_DEFDROP | F_CHALLENGE | F_DROP_UNSUP;
	for (__u32 i = 0; i < 2; i++) bpf_map_update_elem(m_cfg, &i, &c, BPF_ANY);
	__u32 z = 0, zi = 0;
	bpf_map_update_elem(m_idx, &z, &zi, BPF_ANY);
	struct epoch_s ep = { .epoch = 1, .ws_ns = now_mono_ns() };
	bpf_map_update_elem(m_ep, &z, &ep, BPF_ANY);
	init_slices(m_glob, ncpu, &c);

	struct svc_key sk = { .ip = c.protected_ip, .port = 9000, .proto = 17 };
	struct svc_ent sv = { .role = SVC_SERVER };
	bpf_map_update_elem(m_svc, &sk, &sv, BPF_ANY);
	sk.port = 8080; sk.proto = 6;
	bpf_map_update_elem(m_svc, &sk, &sv, BPF_ANY);

	__u32 sip_ver = ip4("192.168.10.100");
	__u32 sip_blk = ip4("192.168.10.11");
	__u32 sip_atk = ip4("192.168.10.12");
	__u32 sip_udp = ip4("192.168.10.13");
	__u32 sip_dns = ip4("192.168.10.14");
	__u32 dip = ip4("192.168.20.3");
	const unsigned char smac[6] = { 0xbc, 0x24, 0x11, 0x81, 0x19, 0x8b };
	__u64 far_exp = now_mono_ns() + 3600ULL * L_NS;

	struct skey vk = { .id = sip_ver, .cls = C_TCP, .pad = 8080 };
	struct verified_ent vv = { .exp_ns = far_exp };
	memcpy(vv.mac, smac, 6);
	bpf_map_update_elem(m_ver, &vk, &vv, BPF_ANY);

	struct skey bk = { .id = sip_blk, .cls = C_TCP, .pad = 0 };
	struct blocked_ent bv = { .exp_ns = far_exp, .strikes = 1, .ttl_s = 3600, .last_ns = now_mono_ns() };
	bpf_map_update_elem(m_blk, &bk, &bv, BPF_ANY);

	__u32 cls_tcp = C_TCP, cls_udp = C_UDP, cls_dns = C_DNS;
	struct mode_s ma = { .mode = M_ATTACK, .since_epoch = 1, .stable = 1, .baseline_pps = 100 };
	bpf_map_update_elem(m_mode, &cls_tcp, &ma, BPF_ANY);
	bpf_map_update_elem(m_mode, &cls_udp, &ma, BPF_ANY);
	bpf_map_update_elem(m_mode, &cls_dns, &ma, BPF_ANY);

	struct frame ftcp_ver, ftcp_blk, ftcp_chal, fudp_unv, fdns_unm;
	f_tcp(&ftcp_ver, sip_ver, dip, 41000, 8080, 0x02, 1, 0, smac); f_pad(&ftcp_ver);
	f_tcp(&ftcp_blk, sip_blk, dip, 41001, 8080, 0x02, 2, 0, smac); f_pad(&ftcp_blk);
	f_tcp(&ftcp_chal, sip_atk, dip, 41002, 8080, 0x02, 3, 0, smac); f_pad(&ftcp_chal);
	f_udp(&fudp_unv, sip_udp, dip, 41003, 9000, 32, smac); f_pad(&fudp_unv);
	unsigned char qn[32];
	int qlen = wire_name(qn, "bench.lab.test");
	f_dns(&fdns_unm, sip_dns, dip, 53, 41004, 0x1234, 1, qn, qlen, smac);

	/* Case 1: fast-path verified TCP SYN -> XDP_PASS */
	run_xdp_case("verified_tcp_pass", pfd, m_verd, ncpu, &ftcp_ver, reps);
	/* Case 2: fast-path blocked heavy-hitter SYN -> XDP_DROP */
	run_xdp_case("blocked_syn_drop", pfd, m_verd, ncpu, &ftcp_blk, reps);
	/* Case 3: unverified TCP SYN -> SipHash challenge XDP_TX (raise chal cap so every rep exercises XDP_TX) */
	c.chal.T_ns = 0; c.chal.tau_ns = 0;
	for (__u32 i = 0; i < 2; i++) bpf_map_update_elem(m_cfg, &i, &c, BPF_ANY);
	init_slices(m_glob, ncpu, &c);
	run_xdp_case("syn_challenge_tx", pfd, m_verd, ncpu, &ftcp_chal, reps);
	/* Case 4: unverified TCP SYN with challenge exhausted/disabled -> GCRA L1/L3/L4 + HLL + SS -> XDP_DROP */
	c.flags &= ~F_CHALLENGE;
	for (__u32 i = 0; i < 2; i++) bpf_map_update_elem(m_cfg, &i, &c, BPF_ANY);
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
	int m_cfg = mfd(o, "cfg"), m_idx = mfd(o, "cfg_idx"), m_now = mfd(o, "test_now");
	int m_ep = mfd(o, "epoch"), m_glob = mfd(o, "glob_bud");
	int ncpu = libbpf_num_possible_cpus();

	__u32 z = 0, zi = 0;
	__u64 now = 1000000000ULL;
	bpf_map_update_elem(m_now, &z, &now, BPF_ANY);
	struct epoch_s ep = { .epoch = 1, .ws_ns = 0 };
	bpf_map_update_elem(m_ep, &z, &ep, BPF_ANY);

	struct lapis_cfg c;
	cfg_defaults(&c, 1, 2, (unsigned)ncpu);
	init_slices(m_glob, ncpu, &c);

	const char *mnames[7] = { "lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp", "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp" };
	unsigned char in[64] = { 0 }, out[64];
	in[14] = PH_DECIDE;
	for (int sel = 0; sel < 7; sel++) {
		for (int k = 0; k < C_N; k++) c.model_sel[k] = (__u8)sel;
		for (__u32 i = 0; i < 2; i++) bpf_map_update_elem(m_cfg, &i, &c, BPF_ANY);
		bpf_map_update_elem(m_idx, &z, &zi, BPF_ANY);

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

/* Kernel tests: the real verifier + BPF_PROG_TEST_RUN. Needs root.
 * Usage: kern_test [--shuffle [seed]] [bpf-object]
 */
#define KT_REUSE_OBJECTS
#include "kt.h"
#include "lapis/primitives.h"
#include "lapis/userspace/scope.h"
#include "lapis/ml/macro_detector.h"
#define T0 (100ULL * L_NS)
#define PROT ip4("192.168.20.3")
#define S(n) ip4("192.168.10." #n)
#define XDP_DROP_ 1
#define XDP_PASS_ 2
#include <linux/pkt_cls.h>
#include <net/if.h>
#include <stdint.h>
static const char *OBJ = "build/lapis.test.bpf.o";
static cpu_set_t initial_affinity;
static const unsigned char MAC_X[6] = { 2, 9, 9, 9, 9, 9 };

static int count_map(int fd, unsigned ksz)
{
	unsigned char *k = calloc(1, ksz), *n = calloc(1, ksz); int c = 0, have = 0;
	if (!k || !n) { free(k); free(n); return -1; }
	while (!bpf_map_get_next_key(fd, have ? k : NULL, n)) { memcpy(k, n, ksz); have = 1; c++; }
	free(k); free(n);
	return c;
}

static __u32 expected_egress(struct env *e)
{
	struct bpf_program *prog = bpf_object__find_program_by_name(e->o, "lapis_egress");
	return bpf_program__autoload(prog) ? (__u32)TCX_NEXT : TC_ACT_PIPE;
}

static __u32 run_egress(struct env *e, const char *prog, const struct frame *f, __u64 now)
{
	CHECK(!env_set_now(e, now), "set egress time");
	if (!strcmp(prog, "lapis_egress") && expected_egress(e) == TC_ACT_PIPE) prog = "lapis_egress_tc";
	return (__u32)run_prog(e, prog, f);
}

static __u32 run_gso_egress(struct env *e, const struct frame *f, __u64 now, __u32 segment_size)
{
	struct __sk_buff ctx = {.gso_size = segment_size, .gso_segs = 2};
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = f->b, .data_size_in = f->n,
		    .ctx_in = &ctx, .ctx_size_in = sizeof(ctx), .repeat = 1);
	const char *name = expected_egress(e) == TC_ACT_PIPE ? "lapis_egress_tc" : "lapis_egress";
	int fd = bpf_program__fd(bpf_object__find_program_by_name(e->o, name));
	CHECK(!env_set_now(e, now), "set GSO egress time");
	CHECK(!bpf_prog_test_run_opts(fd, &opts), "GSO egress test run failed: %s", strerror(errno));
	return opts.retval;
}

#include "suites/acl_tests.h"
#include "suites/dataplane_tests.h"
#include "suites/lifecycle_tests.h"
#include "suites/ml_parity_tests.h"
#include "kernel_datapath_tests.h"

typedef void (*test_case)(void);

static void shuffle_cases(test_case *cases, size_t count, uint32_t seed)
{
	uint64_t state = seed;
	for (uint32_t n = count; n > 1; n--) {
		uint32_t draw;
		/* Reject the short residue range so every index has the same weight. */
		uint32_t threshold = (UINT32_MAX - n + 1) % n;
		do {
			state = state * UINT64_C(6364136223846793005) + 1;
			draw = state >> 32;
		} while (draw < threshold);
		uint32_t j = draw % n;
		test_case tmp = cases[n - 1];
		cases[n - 1] = cases[j];
		cases[j] = tmp;
	}
}

static int finish_suite(void)
{
	env_close_pool();
	printf("%d checks passed, %d failed\n", g_pass, g_fail);
	printf("%u BPF object loads across %u fixture acquisitions\n", object_loads, env_acquisitions);
	return g_fail ? 1 : 0;
}

int main(int argc, char **argv)
{
	int shuffle = argc > 1 && !strcmp(argv[1], "--shuffle");
	uint32_t seed = 1;
	if (shuffle) {
		int arg = 2;
		if (arg < argc && argv[arg][0] && argv[arg][strspn(argv[arg], "0123456789")] == '\0') {
			errno = 0;
			unsigned long long value = strtoull(argv[arg++], NULL, 10);
			if (errno || value > UINT32_MAX) {
				fprintf(stderr, "shuffle seed must be an unsigned 32-bit integer\n");
				return 2;
			}
			seed = (uint32_t)value;
		}
		if (arg + 1 < argc || (arg < argc && argv[arg][0] == '-')) {
			fprintf(stderr, "usage: %s --shuffle [seed] [bpf-object]\n", argv[0]);
			return 2;
		}
		if (arg < argc)
			OBJ = argv[arg];
		printf("Kernel test shuffle seed: %u\n", seed);
	} else if (argc > 1) {
		OBJ = argv[1];
	}
	if (sched_getaffinity(0, sizeof(initial_affinity), &initial_affinity)) { perror("sched_getaffinity"); return 2; }
	cpu_set_t one; CPU_ZERO(&one); CPU_SET(0, &one);
	if (sched_setaffinity(0, sizeof(one), &one)) { perror("sched_setaffinity"); return 2; }
	puts("Running LAPIS 0.1.0 kernel checks");
	fflush(stdout);
	if (argc == 4 && !strcmp(argv[2], "--v4-parity")) {
		t_macro_parity(argv[3]);
		return finish_suite();
	}
	if (argc > 2 && !strcmp(argv[2], "--v5-only")) {
		t_twotier_w2_02_verified_host();
		t_twotier_w2_05_udp_pending_isolation();
		t_twotier_w2_06_arp_full_subnet();
		t_twotier_w2_07_ipv4_frag_budget();
		t_twotier_w2_08_macro_eval_mask();
		t_twotier_e2e_loda();
		t_twotier_r1_proof_isolation();
		return finish_suite();
	}
	if (argc > 2 && !strcmp(argv[2], "--bundle-integrity-only")) {
		t_generation();
		t_bundle_integrity();
		return finish_suite();
	}
	if (argc > 2 && !strcmp(argv[2], "--udp-fragments-only")) {
		t_udp_fragment_admission();
		return finish_suite();
	}
	if (argc > 2 && !strcmp(argv[2], "--xdp-buffer-parity-json")) {
		t_acl_xdp_buffer_parity_run(1);
		return finish_suite();
	}
	if (argc > 2 && !strcmp(argv[2], "--acl-only")) {
		t_acl_subgate_1a();
		t_acl_subgate_1b_ipv6();
		t_acl_xdp_buffer_parity();
		t_acl_subgate_2_1();
		t_acl_subgate_2_2();
		t_acl_subgate_2_3();
		t_acl_audit_r1_regressions();
		t_acl_audit_r2_regressions();
		return finish_suite();
	}
	test_case cases[] = {
		t_timer_rearm, t_generation, t_bundle_integrity, t_manual_block,
		t_gateway_change, t_policy_debt, t_admission, t_parser, t_s1, t_budget,
		t_tcp, t_dns, t_udp, t_udp_server_admission, t_icmp, t_arp, t_block,
		t_acl_ports, t_acl_subgate_1a, t_acl_subgate_1b_ipv6, t_acl_xdp_buffer_parity, t_acl_subgate_2_1,
		t_acl_subgate_2_2, t_acl_subgate_2_3, t_acl_audit_r1_regressions,
		t_acl_audit_r2_regressions, t_banks, t_space_saving_class_isolation,
		t_rebal_multi, t_challenge, t_challenge_prefix, t_contract, t_security_regress,
		t_window_sync, t_watchdog, t_flow, t_dns_query_matching_and_expiry,
		t_ipv6_xdp_dynptr,
		t_host_hooks, t_window_evidence, t_overload, t_management, t_tcp_cps,
		t_udp_fragment_admission, t_macro_unit, t_twotier_w2_02_verified_host,
		t_twotier_w2_05_udp_pending_isolation, t_twotier_w2_06_arp_full_subnet,
		t_twotier_w2_07_ipv4_frag_budget, t_twotier_w2_08_macro_eval_mask, t_twotier_e2e_loda,
		t_twotier_r1_proof_isolation,
	};
	size_t count = sizeof(cases) / sizeof(cases[0]);
	if (shuffle)
		shuffle_cases(cases, count, seed);
	for (size_t i = 0; i < count; i++)
		cases[i]();
	return finish_suite();
}

/* Attach LAPIS to two interfaces, start the periodic timer, run until SIGINT/SIGTERM, then stop and detach.
 * Observe mode by default; --enforce applies verdicts. Usage:
 *   sudo ./build/lapis_attach build/lapis.bpf.o OUTSIDE_IF INSIDE_IF [--enforce] [--require-native]
 * --require-native: fail (and leave nothing attached) unless both interfaces attach in native/driver mode. Use it for the
 * campaign; without it the tool falls back to generic XDP and only warns, which is fine for functional tests.
 * Config is the built-in default (include/lapis_cfg.h). Campaign tuning belongs to the run plan, not this tool. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "lapis/types.h"
#include "lapis/userspace/config.h"
#include "lapis/userspace/bundle.h"
#include "lapis/primitives.h"
#include "lapis/userspace/loader.h"

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

static struct bpf_map *need(struct bpf_object *o, const char *n)
{
	struct bpf_map *m = bpf_object__find_map_by_name(o, n);
	if (!m) fprintf(stderr, "map %s missing\n", n);
	return m;
}

static int run_admin(struct bpf_program *p, unsigned char cmd)
{
	unsigned char in[64] = { 0 }, out[64];
	in[14] = cmd;
	LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = in, .data_size_in = 64, .data_out = out,
	            .data_size_out = sizeof(out), .repeat = 1);
	return bpf_prog_test_run_opts(bpf_program__fd(p), &t) || t.retval != XDP_PASS;
}

/* Detach whatever is attached. Every error exit after the first attach goes through here, so a failed start never
 * leaves a half-configured XDP program on an interface. */
static void detach_all(const unsigned ifs[2], const unsigned att[2], int fd)
{
	LIBBPF_OPTS(bpf_xdp_attach_opts, opts, .old_prog_fd = fd);
	for (int j = 0; j < 2; j++) if (att[j] && bpf_xdp_detach((int)ifs[j], att[j], &opts))
		fprintf(stderr, "detach failed on ifindex %u (program ownership may have changed)\n", ifs[j]);
}

int main(int argc, char **argv)
{
	if (argc < 4) { fprintf(stderr, "usage: %s OBJ OUTSIDE_IF INSIDE_IF [--enforce] [--require-native] [--v5-mode macro-only|two-tier|shadow] [--window-ms MS]\n", argv[0]); return 2; }
	int enforce = 0, require_native = 0; __u8 detection_mode = DETECT_MODE_TWOTIER; __u64 window_ms = 0;
	for (int i = 4; i < argc; i++) {
		if (!strcmp(argv[i], "--enforce")) enforce = 1;
		else if (!strcmp(argv[i], "--require-native")) require_native = 1;
		else if ((!strcmp(argv[i], "--v5-mode") || !strcmp(argv[i], "--detection-mode")) && i + 1 < argc) {
			const char *m = argv[++i];
			if (!strcmp(m, "macro-only")) detection_mode = DETECT_MODE_MACRO_ONLY;
			else if (!strcmp(m, "two-tier")) detection_mode = DETECT_MODE_TWOTIER;
			else if (!strcmp(m, "shadow")) detection_mode = DETECT_MODE_SHADOW;
			else { fprintf(stderr, "invalid --v5-mode (expected macro-only|two-tier|shadow)\n"); return 2; }
		}
		else if (!strcmp(argv[i], "--window-ms") && i + 1 < argc) {
			const char *s = argv[++i];
			char *end = NULL; errno = 0;
			unsigned long long w = (s[0] >= '0' && s[0] <= '9') ? strtoull(s, &end, 10) : 0;
			if (errno || !end || end == s || *end || w < 100 || w > 60000) { fprintf(stderr, "invalid --window-ms (expected 100..60000)\n"); return 2; }
			window_ms = (__u64)w;
		}
		else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
	}
	unsigned ifo = if_nametoindex(argv[2]), ifi = if_nametoindex(argv[3]);
	if (!ifo || !ifi || ifo == ifi) { fprintf(stderr, "unknown or identical interfaces\n"); return 2; }
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	struct bpf_object *o = bpf_object__open_file(argv[1], NULL);
	if (!o || libbpf_get_error(o)) { fprintf(stderr, "open failed\n"); return 2; }
	struct bpf_map *m_meta = bpf_object__find_map_by_name(o, "runtime_meta");
	if (!lapis_object_profile_matches(o) || !m_meta ||
	    bpf_map__key_size(m_meta) != sizeof(__u32) ||
	    bpf_map__value_size(m_meta) != sizeof(struct lapis_runtime_meta) ||
	    bpf_map__max_entries(m_meta) != 1) {
		fprintf(stderr, "incompatible BPF object; expected LAPIS %s (profile %s, schema 0x%llx)\n",
		        LAPIS_VERSION_STR, LAPIS_BUILD_PROFILE, (unsigned long long)LAPIS_SCHEMA_HASH);
		bpf_object__close(o);
		return 2;
	}
	if (lapis_configure_tcx(o, 1) || bpf_object__load(o)) { fprintf(stderr, "load failed\n"); bpf_object__close(o); return 2; }
	struct bpf_program *in_p = bpf_object__find_program_by_name(o, "lapis_in");
	struct bpf_program *adm = bpf_object__find_program_by_name(o, "lapis_admin");
	if (!in_p || !adm) { fprintf(stderr, "entry points missing\n"); bpf_object__close(o); return 2; }

	int ncpu = lapis_nr_cpu_ids();
	if (ncpu < 1 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "unsupported CPU count %d\n", ncpu); bpf_object__close(o); return 2; }

	struct bpf_map *m_blk = need(o, "blocked");
	struct bpf_map *m_mpool = need(o, "meter_pool");
	struct bpf_map *m_mode = need(o, "mode_map");
	struct bpf_map *m_bud = need(o, "glob_bud");
	struct bpf_map *m_bundles = need(o, "cfg_bundles");
	struct bpf_map *m_tx = need(o, "tx_ctrl");
	struct bpf_map *m_ts_map = need(o, "tstate");
	if (!m_blk || !m_mpool || !m_mode || !m_bud || !m_bundles || !m_tx || !m_ts_map) {
		bpf_object__close(o);
		return 2;
	}

	struct lapis_cfg c; cfg_defaults(&c, ifo, ifi, (unsigned)ncpu);
	if (!enforce) c.flags &= ~F_ENFORCE;
	if (window_ms) { c.window_ns = window_ms * 1000000ULL; c.recip_sub = (16ULL << 32) / c.window_ns; }
	c.detection_mode = detection_mode;
	c.macro_active_eng = MACRO_ENG_R_PLUS;
	c.macro_eval_mask = (1U << MACRO_ENG_R_PLUS);
	char cfg_err[160];
	if (cfg_check(&c, cfg_err, sizeof(cfg_err))) { fprintf(stderr, "invalid config: %s\n", cfg_err); bpf_object__close(o); return 2; }
	if (cfg_seed_secret(&c)) { perror("getrandom challenge key"); bpf_object__close(o); return 2; }
	__u32 z = 0;
	__u16 udp_ports[16];
	int n_udp = cfg_default_udp_ports(udp_ports, 16);
	for (int i = 0; i < n_udp; i++) {
		struct svc_key sk = { .ip = c.protected_ip, .port = udp_ports[i], .proto = 17 };
		if (cfg_add_service(&c, &sk, SVC_SERVER)) { bpf_object__close(o); return 2; }
	}
	cfg_prepare_slices(&c);
	struct lapis_gen_bundle bundle = {
		.gen_id = 1, .schema_hash = LAPIS_SCHEMA_HASH, .cfg = c,
	};
	struct lapis_policy_maps policy = {
		.blocks = bpf_map__fd(m_blk),
		.meter_pool = bpf_map__fd(m_mpool),
		.mode = bpf_map__fd(m_mode), .budgets = bpf_map__fd(m_bud),
		.ncpu = (unsigned)ncpu,
	};
	if (lapis_bundle_bootstrap(bpf_map__fd(m_bundles), bpf_map__fd(m_tx), &policy, &bundle)) {
		perror("bundle publication");
		bpf_object__close(o);
		return 2;
	}

	struct tstate *ts = calloc(1, sizeof(*ts));
	if (!ts) {
		perror("calloc tstate");
		bpf_object__close(o);
		return 2;
	}
	int m_ts = bpf_map__fd(m_ts_map);

	signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
	unsigned flags[2] = { XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE };
	int fd = bpf_program__fd(in_p);
	unsigned ifs[2] = { ifo, ifi }, attached[2] = { 0, 0 };
	if (run_admin(adm, 1)) {
		fprintf(stderr, "timer start failed\n");
		free(ts);
		bpf_object__close(o);
		return 2;
	}
	for (int j = 0; j < 2; j++) {
		int ok = 0;
		LIBBPF_OPTS(bpf_xdp_query_opts, cur);
		if (bpf_xdp_query((int)ifs[j], 0, &cur) || cur.attach_mode != XDP_ATTACHED_NONE) {
			fprintf(stderr, "xdp already attached or unreadable on ifindex %u\n", ifs[j]);
		} else {
			int rc = bpf_xdp_attach((int)ifs[j], fd, flags[0] | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL);
			if (!rc) { ok = 1; attached[j] = flags[0]; }
			else if (!require_native && (rc == -EOPNOTSUPP || rc == -EINVAL || rc == -EMSGSIZE)) {
				rc = bpf_xdp_attach((int)ifs[j], fd, flags[1] | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL);
				if (!rc) { ok = 1; attached[j] = flags[1]; }
			}
		}
		if (!ok) {
			fprintf(stderr, "xdp attach failed on ifindex %u (%s)\n", ifs[j], require_native ? "native mode required; check MTU/frags support" : "driver and generic mode");
			(void)run_admin(adm, 2);
			detach_all(ifs, attached, fd);
			free(ts);
			bpf_object__close(o);
			return 2;
		}
	}

	printf("LAPIS attached: out=%s (%s) in=%s (%s) verdicts=%s cpus=%d\n", argv[2],
	       attached[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic", argv[3],
	       attached[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic", enforce ? "ENFORCE" : "OBSERVE", ncpu);
	if (attached[0] != XDP_FLAGS_DRV_MODE || attached[1] != XDP_FLAGS_DRV_MODE)
		printf("WARNING: generic XDP is not representative of the design (native XDP). Check MTU (virtio_net needs <=1500 without frags).\n");
	fflush(stdout);

	while (!stop) {
		sleep(5);
		if (!bpf_map_lookup_elem(m_ts, &z, ts)) printf("windows=%u\n", ts->windows);
		fflush(stdout);
	}

	(void)run_admin(adm, 2);
	detach_all(ifs, attached, fd);
	printf("LAPIS stopped and detached\n");
	free(ts);
	bpf_object__close(o);
	return 0;
}

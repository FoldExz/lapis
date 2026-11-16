/* Attach LAPIS to two interfaces, start the periodic timer, run until SIGINT/SIGTERM, then stop and detach.
 * Observe mode by default; --enforce applies verdicts. Usage:
 *   sudo ./build/lapis_attach build/lapis.bpf.o OUTSIDE_IF INSIDE_IF [--enforce] [--require-native]
 * --require-native: fail (and leave nothing attached) unless both interfaces attach in native/driver mode. Use it for the
 * campaign; without it the tool falls back to generic XDP and only warns, which is fine for functional tests.
 * Config is the built-in default (include/lapis_cfg.h). Campaign tuning belongs to the run plan, not this tool. */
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
#include "lapis.h"
#include "lapis_cfg.h"
#include "lapis_prim.h"

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

static struct bpf_map *need(struct bpf_object *o, const char *n)
{
	struct bpf_map *m = bpf_object__find_map_by_name(o, n);
	if (!m) { fprintf(stderr, "map %s missing\n", n); exit(2); }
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

static int parse_model_sel(const char *s)
{
	if (!strcmp(s, "r") || !strcmp(s, "R") || !strcmp(s, "0")) return 0;
	if (!strcmp(s, "dt") || !strcmp(s, "DT") || !strcmp(s, "1")) return 1;
	if (!strcmp(s, "rf") || !strcmp(s, "RF") || !strcmp(s, "2")) return 2;
	if (!strcmp(s, "mlp") || !strcmp(s, "MLP") || !strcmp(s, "3")) return 3;
	if (!strcmp(s, "prop-dt") || !strcmp(s, "4")) return 4;
	if (!strcmp(s, "prop-rf") || !strcmp(s, "5")) return 5;
	if (!strcmp(s, "prop-mlp") || !strcmp(s, "6")) return 6;
	return -1;
}

int main(int argc, char **argv)
{
	if (argc < 4) { fprintf(stderr, "usage: %s OBJ OUTSIDE_IF INSIDE_IF [--enforce] [--require-native] [--model r|dt|rf|mlp|prop-dt|prop-rf|prop-mlp] [--window-ms MS]\n", argv[0]); return 2; }
	int enforce = 0, require_native = 0, model_sel = 0; __u64 window_ms = 0;
	for (int i = 4; i < argc; i++) {
		if (!strcmp(argv[i], "--enforce")) enforce = 1;
		else if (!strcmp(argv[i], "--require-native")) require_native = 1;
		else if (!strcmp(argv[i], "--model") && i + 1 < argc) {
			model_sel = parse_model_sel(argv[++i]);
			if (model_sel < 0) { fprintf(stderr, "invalid --model (expected r|dt|rf|mlp|prop-dt|prop-rf|prop-mlp)\n"); return 2; }
		}
		else if (!strcmp(argv[i], "--window-ms") && i + 1 < argc) {
			char *end; errno = 0; unsigned long long w = strtoull(argv[++i], &end, 10);
			if (errno || *end || w < 100 || w > 60000) { fprintf(stderr, "invalid --window-ms (expected 100..60000)\n"); return 2; }
			window_ms = (__u64)w;
		}
		else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
	}
	unsigned ifo = if_nametoindex(argv[2]), ifi = if_nametoindex(argv[3]);
	if (!ifo || !ifi || ifo == ifi) { fprintf(stderr, "unknown or identical interfaces\n"); return 2; }
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	struct bpf_object *o = bpf_object__open_file(argv[1], NULL);
	if (libbpf_get_error(o) || bpf_object__load(o)) { fprintf(stderr, "load failed\n"); return 2; }
	struct bpf_program *in_p = bpf_object__find_program_by_name(o, "lapis_in");
	struct bpf_program *adm = bpf_object__find_program_by_name(o, "lapis_admin");
	if (!in_p || !adm) { fprintf(stderr, "entry points missing\n"); return 2; }

	int ncpu = libbpf_num_possible_cpus();
	if (ncpu < 1 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "unsupported CPU count %d\n", ncpu); return 2; }

	struct lapis_cfg c; cfg_defaults(&c, ifo, ifi, (unsigned)ncpu);
	if (!enforce) c.flags &= ~F_ENFORCE;
	if (window_ms) { c.window_ns = window_ms * 1000000ULL; c.recip_sub = (16ULL << 32) / c.window_ns; }
	for (int k = 0; k < C_N; k++) c.model_sel[k] = (__u8)model_sel;
 char cfg_err[160];
 if (cfg_check(&c, cfg_err, sizeof(cfg_err))) { fprintf(stderr, "invalid config: %s\n", cfg_err); return 2; }
 if (cfg_seed_secret(&c)) { perror("getrandom challenge key"); return 2; }
	int m_cfg = bpf_map__fd(need(o, "cfg")), m_idx = bpf_map__fd(need(o, "cfg_idx"));
	for (__u32 i = 0; i < 2; i++) if (bpf_map_update_elem(m_cfg, &i, &c, BPF_ANY)) { perror("cfg update"); return 2; }
	__u32 z = 0, zero_idx = 0;
	if (bpf_map_update_elem(m_idx, &z, &zero_idx, BPF_ANY)) { perror("cfg index"); return 2; }
	int m_svc = bpf_map__fd(need(o, "svc_policy"));
	__u16 udp_ports[16];
	int n_udp = cfg_default_udp_ports(udp_ports, 16);
	for (int i = 0; i < n_udp; i++) {
		struct svc_key sk = { .ip = c.protected_ip, .port = udp_ports[i], .proto = 17 };
		struct svc_ent sv = { .role = SVC_SERVER };
		if (bpf_map_update_elem(m_svc, &sk, &sv, BPF_ANY)) { perror("svc_policy update"); return 2; }
	}

	/* equal starting shares; the timer rebalances them from the first window on */
	int m_glob = bpf_map__fd(need(o, "glob_bud"));
	struct slice *buf = calloc(ncpu, sizeof(*buf));
	if (!buf) { perror("calloc"); return 2; }
	for (__u32 k = 0; k < C_N; k++)
		for (__u32 lv = 0; lv < LV_N; lv++) {
			const struct gcra_p *g = cfg_slice_param(&c, k, lv);
			if (!g) continue;
			for (int i = 0; i < ncpu; i++) slice_calc(&buf[i], g, SHARE_ONE / (unsigned)ncpu, SHARE_ONE);
			__u32 idx = k * LV_N + lv;
			if (bpf_map_update_elem(m_glob, &idx, buf, BPF_ANY)) { perror("budget init"); free(buf); return 2; }
		}
	free(buf);

	signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
	unsigned flags[2] = { XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE };
	int fd = bpf_program__fd(in_p);
	unsigned ifs[2] = { ifo, ifi }, attached[2] = { 0, 0 };
	if (run_admin(adm, 1)) { fprintf(stderr, "timer start failed\n"); return 2; }
	for (int j = 0; j < 2; j++) {
		int ok = 0;
		for (int m = 0; m < (require_native ? 1 : 2) && !ok; m++)   /* --require-native: no generic fallback */
			if (!bpf_xdp_attach((int)ifs[j], fd, flags[m] | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL)) { ok = 1; attached[j] = flags[m]; }
		if (!ok) {
			fprintf(stderr, "xdp attach failed on ifindex %u (%s)\n", ifs[j], require_native ? "native mode required; check MTU/frags support" : "driver and generic mode");
			detach_all(ifs, attached, fd);
			return 2;
		}
	}

	printf("LAPIS attached: out=%s (%s) in=%s (%s) verdicts=%s cpus=%d\n", argv[2],
	       attached[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic", argv[3],
	       attached[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic", enforce ? "ENFORCE" : "OBSERVE", ncpu);
	if (attached[0] != XDP_FLAGS_DRV_MODE || attached[1] != XDP_FLAGS_DRV_MODE)
		printf("WARNING: generic XDP is not representative of the design (native XDP). Check MTU (virtio_net needs <=1500 without frags).\n");
	fflush(stdout);

	signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
	struct tstate *ts = calloc(1, sizeof(*ts));
	int m_ts = bpf_map__fd(need(o, "tstate"));
	while (!stop) {
		sleep(5);
		if (!bpf_map_lookup_elem(m_ts, &z, ts)) printf("windows=%u\n", ts->windows);
		fflush(stdout);
	}

	run_admin(adm, 2);
	detach_all(ifs, attached, fd);
	printf("LAPIS stopped and detached\n");
	free(ts);
	bpf_object__close(o);
	return 0;
}

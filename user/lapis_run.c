/* LAPIS daemon: attach to two interfaces, start the periodic timer, consume the event ring buffer as JSON lines,
 * report health, and stop cleanly on SIGINT/SIGTERM (timer stopped, XDP detached).
 * Usage: sudo ./build/lapis_run build/lapis.bpf.o OUTSIDE_IF INSIDE_IF LOG.jsonl [--enforce] [--require-native] [--seconds N]
 * Observe mode unless --enforce. The model program is separate and reads this log / the same maps; it is not loaded here. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <math.h>
#include <unistd.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "lapis.h"
#include "lapis_cfg.h"
#include "lapis_prim.h"

static volatile sig_atomic_t stop_req;
static void on_sig(int s) { (void)s; stop_req = 1; }
static double mono(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static const char *EVNAME[] = { "", "window", "mode", "block", "summary", "a" };
static FILE *log_file;
static unsigned long long n_window_events, n_invalid, n_blocks, n_modes;
static double last_window_at;
static int verdict_fd = -1, why_fd = -1, g_ncpu;
static unsigned long long verdict_errors, prev_act[5];

/* Sum a PERCPU_ARRAY value over all possible CPUs. */
static int sum_percpu_u64(int fd, __u32 key, __u64 *out)
{
	__u64 *v = calloc((size_t)g_ncpu, sizeof(*v));
	if (!v) return -1;
	int rc = bpf_map_lookup_elem(fd, &key, v);
	if (!rc) { __u64 s = 0; for (int i = 0; i < g_ncpu; i++) s += v[i]; *out = s; }
	free(v);
	return rc;
}

/* One record per window: the verdicts LAPIS actually returned (verdict_cnt, independent of every guard and window counter)
 * plus the challenge counters from why_cnt. Values are cumulative since attach; d_* is the change since the previous record.
 * The read happens when the window event is consumed, so it is not aligned to start_ns/end_ns: difference the cumulative
 * counters over a run for exact totals. Report would_drop (window E), each XDP action (including REDIRECT), and challenge_tx separately. */
static void emit_verdict(unsigned long long epoch)
{
	if (verdict_fd < 0 || why_fd < 0) return;
	__u64 cur[5];
	for (__u32 a = 0; a < 5; a++) if (sum_percpu_u64(verdict_fd, a, &cur[a])) { verdict_errors++; return; }
	struct why_s *w = calloc((size_t)g_ncpu, sizeof(*w));
	if (!w) { verdict_errors++; return; }
	__u32 z = 0; __u64 ch_tx = 0, ch_ok = 0;
	if (bpf_map_lookup_elem(why_fd, &z, w)) verdict_errors++;
	else for (int i = 0; i < g_ncpu; i++) { ch_tx += w[i].c[C_TCP * W_N + W_CHALLENGE_TX]; ch_ok += w[i].c[C_TCP * W_N + W_CHALLENGE_OK]; }
	free(w);
	fprintf(log_file, "{\"t\":%.3f,\"ev\":\"verdict\",\"epoch\":%llu,\"rx\":%llu,\"pass\":%llu,\"drop\":%llu,\"tx\":%llu,\"aborted\":%llu,\"redirect\":%llu,"
	        "\"d_pass\":%llu,\"d_drop\":%llu,\"d_tx\":%llu,\"d_redirect\":%llu,\"challenge_tx\":%llu,\"challenge_ok\":%llu}\n",
	        mono(), epoch, cur[0] + cur[1] + cur[2] + cur[3] + cur[4], cur[2], cur[1], cur[3], cur[0], cur[4],
	        cur[2] - prev_act[2], cur[1] - prev_act[1], cur[3] - prev_act[3], cur[4] - prev_act[4], ch_tx, ch_ok);
	for (int a = 0; a < 5; a++) prev_act[a] = cur[a];
}

static int on_event(void *ctx, void *data, size_t len)
{
	(void)ctx;
	const struct lapis_event *e = data;
	if (len < sizeof(*e) || e->abi != LAPIS_ABI) return 0;
	if (e->type == EV_WINDOW && e->cls == 0) emit_verdict(e->epoch);   /* once per window, ahead of the per-class records */
	if (e->type == EV_WINDOW) { n_window_events++; last_window_at = mono(); if (!e->valid) n_invalid++; }
	if (e->type == EV_BLOCK) n_blocks++;
	if (e->type == EV_MODE) n_modes++;
	unsigned t = e->type < 6 ? e->type : 0;
	fprintf(log_file, "{\"abi\":%u,\"t\":%.3f,\"ev\":\"%s\",\"cls\":%u,\"valid\":%u,\"mode\":%u,\"prev_mode\":%u,\"enforce\":%u,"
	              "\"epoch\":%llu,\"start_ns\":%llu,\"end_ns\":%llu,\"off_pkts\":%llu,\"would_drop\":%llu",
	        e->abi, mono(), EVNAME[t], e->cls, e->valid, e->mode, e->prev_mode, e->enforce,
	        (unsigned long long)e->epoch, (unsigned long long)e->start_ns, (unsigned long long)e->end_ns,
	        (unsigned long long)e->off_pkts, (unsigned long long)e->drops);
	if (e->type == EV_BLOCK) {
  if (e->cls == C_ARP) {
   fprintf(log_file, ",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"", (unsigned)(e->ip>>40)&255,
    (unsigned)(e->ip>>32)&255, (unsigned)(e->ip>>24)&255, (unsigned)(e->ip>>16)&255,
    (unsigned)(e->ip>>8)&255, (unsigned)e->ip&255);
  } else {
   struct in_addr a = { .s_addr = (__u32)e->ip }; char ip[INET_ADDRSTRLEN];
   if (inet_ntop(AF_INET,&a,ip,sizeof(ip))) fprintf(log_file, ",\"ip\":\"%s\"",ip);
  }
 }
	if (e->type == EV_WINDOW) {
		fprintf(log_file, ",\"raw\":[");
		for (int i = 0; i < NFEAT; i++) fprintf(log_file, "%s%llu", i ? "," : "", (unsigned long long)e->raw[i]);
		fprintf(log_file, "],\"enc\":[");
  for (int i=0;i<16;i++) fprintf(log_file,"%s%u",i?",":"",e->enc[i]);
  fprintf(log_file, "],\"off_unver\":%llu,\"model_sel\":%u,\"cb_ns\":%llu,\"cand_over\":%u",
    (unsigned long long)e->off_unver,e->model_sel,(unsigned long long)e->cb_ns,e->aux1);
	}
	fprintf(log_file, "}\n");
	fflush(log_file);
	return 0;
}

static void health(struct bpf_map *tsmap, int enforce, int degraded_only, double window_s)
{
	__u32 z = 0; struct tstate ts; memset(&ts, 0, sizeof(ts));
	int map_error = bpf_map_lookup_elem(bpf_map__fd(tsmap), &z, &ts);
	unsigned long long update_errors = 0;
	struct why_s *wc = calloc((size_t)g_ncpu, sizeof(*wc));
	if (!wc || bpf_map_lookup_elem(why_fd, &z, wc)) map_error = 1;
	else for (int cpu = 0; cpu < g_ncpu; cpu++)
		for (int cls = 0; cls <= C_N; cls++) update_errors += wc[cpu].c[cls * W_N + W_FAILOPEN_FULL];
	free(wc);
	double age = last_window_at ? mono() - last_window_at : -1;
	const char *state = "OK";
	if (map_error) state = "DEGRADED: state lookup failed";
 else if (verdict_errors) state = "DEGRADED: verdict lookup failed";
 else if (ts.ev_drops) state = "DEGRADED: ring buffer events lost";
 else if (update_errors) state = "DEGRADED: state map updates failed";
 else if (last_window_at == 0 || age > 3 * window_s) state = "DEGRADED: no window closed recently";
	else if (n_invalid) state = "DEGRADED: invalid windows seen";
	if (degraded_only && !strcmp(state, "OK")) return;
	fprintf(log_file, "{\"t\":%.3f,\"ev\":\"health\",\"state\":\"%s\",\"enforce\":%d,\"window_events\":%llu,\"invalid\":%llu,"
	              "\"blocks\":%llu,\"mode_changes\":%llu,\"last_window_age_s\":%.2f,\"ts_windows\":%u,\"invalid_run\":%u,\"event_drops\":%llu,\"state_update_failures\":%llu}\n",
	        mono(), state, enforce, n_window_events, n_invalid, n_blocks, n_modes, age, ts.windows, ts.invalid_run,
	        (unsigned long long)ts.ev_drops, update_errors);
	fflush(log_file);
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
	if (argc < 5) { fprintf(stderr, "usage: %s OBJ OUT_IF IN_IF LOG [--enforce] [--require-native] [--seconds N] [--model r|dt|rf|mlp|prop-dt|prop-rf|prop-mlp] [--window-ms MS]\n", argv[0]); return 2; }
	int enforce = 0, require_native = 0, model_sel = 0; double seconds = 0; __u64 window_ms = 0;
	for (int i = 5; i < argc; i++) {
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
		else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) {
   char *end; errno=0; seconds=strtod(argv[++i],&end);
   if(errno || *end || !isfinite(seconds) || seconds<=0) { fprintf(stderr,"invalid --seconds\n"); return 2; }
  } else { fprintf(stderr,"unknown/incomplete option: %s\n",argv[i]); return 2; }
	}
	unsigned ifo = if_nametoindex(argv[2]), ifi = if_nametoindex(argv[3]);
	if (!ifo || !ifi || ifo == ifi) { fprintf(stderr, "unknown or identical interfaces\n"); return 2; }
	/* One fresh file per attachment: never mix runs or overwrite old evidence. */
	log_file = fopen(argv[4], "wx");
	if (!log_file) { perror("log"); return 2; }

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	struct bpf_object *o = bpf_object__open_file(argv[1], NULL);
	if (libbpf_get_error(o) || bpf_object__load(o)) { fprintf(stderr, "load failed\n"); return 2; }
	struct bpf_program *in_p = bpf_object__find_program_by_name(o, "lapis_in");
	struct bpf_program *adm = bpf_object__find_program_by_name(o, "lapis_admin");
	struct bpf_map *m_cfg = bpf_object__find_map_by_name(o, "cfg");
	struct bpf_map *m_idx = bpf_object__find_map_by_name(o, "cfg_idx");
	struct bpf_map *m_glob = bpf_object__find_map_by_name(o, "glob_bud");
	struct bpf_map *m_ts = bpf_object__find_map_by_name(o, "tstate");
	struct bpf_map *m_ev = bpf_object__find_map_by_name(o, "events");
	struct bpf_map *m_svc = bpf_object__find_map_by_name(o, "svc_policy");
	if (!in_p || !adm || !m_cfg || !m_idx || !m_glob || !m_ts || !m_ev || !m_svc) { fprintf(stderr, "missing LAPIS entry points or maps\n"); return 2; }

	int ncpu = libbpf_num_possible_cpus();
	if (ncpu < 1 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "unsupported CPU count %d\n", ncpu); return 2; }
	g_ncpu = ncpu;
	struct bpf_map *m_verd = bpf_object__find_map_by_name(o, "verdict_cnt"), *m_why = bpf_object__find_map_by_name(o, "why_cnt");
	if (!m_verd || !m_why) { fprintf(stderr, "missing verdict_cnt or why_cnt map (rebuild the object)\n"); return 2; }
	verdict_fd = bpf_map__fd(m_verd); why_fd = bpf_map__fd(m_why);
	struct lapis_cfg c; cfg_defaults(&c, ifo, ifi, (unsigned)ncpu);
	if (!enforce) c.flags &= ~F_ENFORCE;
	if (window_ms) { c.window_ns = window_ms * 1000000ULL; c.recip_sub = (16ULL << 32) / c.window_ns; }
	for (int k = 0; k < C_N; k++) c.model_sel[k] = (__u8)model_sel;
 char cfg_err[160];
 if (cfg_check(&c, cfg_err, sizeof(cfg_err))) { fprintf(stderr, "invalid config: %s\n", cfg_err); return 2; }
 if (cfg_seed_secret(&c)) { perror("getrandom challenge key"); return 2; }
	__u32 z = 0, zero_idx = 0;
	for (__u32 i = 0; i < 2; i++) if (bpf_map_update_elem(bpf_map__fd(m_cfg), &i, &c, BPF_ANY)) { perror("cfg update"); return 2; }
	if (bpf_map_update_elem(bpf_map__fd(m_idx), &z, &zero_idx, BPF_ANY)) { perror("cfg index"); return 2; }
	__u16 udp_ports[16];
	int n_udp = cfg_default_udp_ports(udp_ports, 16);
	for (int i = 0; i < n_udp; i++) {
		struct svc_key sk = { .ip = c.protected_ip, .port = udp_ports[i], .proto = 17 };
		struct svc_ent sv = { .role = SVC_SERVER };
		if (bpf_map_update_elem(bpf_map__fd(m_svc), &sk, &sv, BPF_ANY)) { perror("svc_policy update"); return 2; }
	}

	struct slice *buf = calloc(ncpu, sizeof(*buf));
	if (!buf) { perror("calloc"); return 2; }
	for (__u32 k = 0; k < C_N; k++)
		for (__u32 lv = 0; lv < LV_N; lv++) {
			const struct gcra_p *g = cfg_slice_param(&c, k, lv);
			if (!g) continue;
			for (int i = 0; i < ncpu; i++) slice_calc(&buf[i], g, SHARE_ONE / (unsigned)ncpu, SHARE_ONE);
			__u32 idx = k * LV_N + lv;
			if (bpf_map_update_elem(bpf_map__fd(m_glob), &idx, buf, BPF_ANY)) { perror("budget init"); free(buf); return 2; }
		}
	free(buf);

	signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
	unsigned flags[2] = { XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE }, ifs[2] = { ifo, ifi }, attached[2] = { 0, 0 };
	int fd = bpf_program__fd(in_p);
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


	fprintf(log_file, "{\"abi\":%u,\"t\":%.3f,\"ev\":\"start\",\"out\":\"%s\",\"in\":\"%s\",\"enforce\":%d,\"cpus\":%d,"
	              "\"counter_scope\":\"attachment_all_ingress\",\"xdp\":[\"%s\",\"%s\"]}\n", LAPIS_ABI, mono(), argv[2], argv[3], enforce, ncpu,
	        attached[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic", attached[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic");
	fflush(log_file);

	signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(m_ev), on_event, NULL, NULL);
	if (!rb) { fprintf(stderr, "ring buffer failed\n"); run_admin(adm, 2); detach_all(ifs, attached, fd); return 2; }
	int runtime_error=0;
 double t0 = mono(), last_health = t0;
	while (!stop_req) {
		int poll_rc=ring_buffer__poll(rb, 200);
  if (poll_rc<0 && poll_rc!=-EINTR) { runtime_error=1; break; }
  if (ferror(log_file)) { runtime_error=1; break; }
		if (seconds > 0 && mono() - t0 >= seconds) break;
		if (mono() - last_health >= 5.0) { health(m_ts, enforce, 0, c.window_ns / 1e9); last_health = mono(); }
	}
	/* Stop the producer before consuming its final queued events. The open
  * window remains explicitly excluded; it is not a complete training sample. */
 if (run_admin(adm, 2)) runtime_error=1;
 detach_all(ifs, attached, fd);
 for (;;) {
  int rc=ring_buffer__poll(rb, 0);
  if (rc == -EINTR) continue;
  if (rc < 0) runtime_error=1;
  if (rc <= 0) break;
 }
 emit_verdict(0); /* final cumulative sample; epoch 0 means shutdown */
 health(m_ts, enforce, 0, c.window_ns / 1e9);
 ring_buffer__free(rb);
	fprintf(log_file, "{\"t\":%.3f,\"ev\":\"stop\",\"window_events\":%llu,\"invalid\":%llu,\"blocks\":%llu,\"verdict_read_errors\":%llu,\"runtime_error\":%d,\"active_tail_excluded\":true}\n", mono(), n_window_events, n_invalid, n_blocks, verdict_errors, runtime_error);
	if (fclose(log_file)) runtime_error=1;
	bpf_object__close(o);
	return runtime_error ? 1 : 0;
}

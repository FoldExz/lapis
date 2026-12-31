/* Kernel-test support for LAPIS 0.1.0: frame builders, environment, counters. */
#ifndef KT_H
#define KT_H
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "lapis/types.h"
#include "lapis/userspace/config.h"
#include "lapis/userspace/bundle.h"
#include "lapis/parse/parse.h"
#include "lapis/userspace/loader.h"
#include "lapis/ml/micro_detector.h"

#define OUT_IF 11
#define IN_IF  12

static int g_fail, g_pass;
#define CHECK(cond, ...) do { if (cond) { g_pass++; } else { g_fail++; printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

#include "frames.h"

/* ------------------------------------------------------------------ environment */
struct env {
	struct bpf_object *o;
#ifdef KT_REUSE_OBJECTS
	struct env *next;
	int isolated;
#endif
	int pfd, admin_fd, m_bundle, m_tx, m_epoch, m_test_ctx, m_why, m_pcb, m_glob, m_btag, m_ss, m_hll;
	int m_verified, m_ver_host, m_svc, m_mode, m_arp, m_hs, m_flow, m_dnsq, m_assoc, m_echo, m_io, m_events;
	int m_udp_pend, m_udp_srv;
	int m_micro_pol, m_micro_obs0, m_micro_obs1, m_micro_cand, m_micro_pop, m_micro_st, m_macro_state, m_macro_obs_bank;
	struct lapis_policy_maps policy;
	int ncpu;
	__u32 slot;
	__u64 gen;
	struct lapis_cfg cfg;
};

static struct slice *alloc_slices(unsigned ncpu)
{
	void *values = NULL;
	size_t bytes = ncpu * sizeof(struct slice);
	if (posix_memalign(&values, _Alignof(struct slice), bytes)) return NULL;
	memset(values, 0, bytes);
	return values;
}

static int mapfd(struct bpf_object *o, const char *n)
{
	struct bpf_map *m = bpf_object__find_map_by_name(o, n);
	return m ? bpf_map__fd(m) : -1;
}

static int prn(enum libbpf_print_level l, const char *f, va_list a)
{
	if (l == LIBBPF_DEBUG) return 0;
	return vfprintf(stderr, f, a);
}

static void env_cfg_write(struct env *e)
{
	struct lapis_gen_bundle b = {
		.gen_id = ++e->gen, .schema_hash = LAPIS_SCHEMA_HASH, .cfg = e->cfg,
	};
	cfg_prepare_slices(&b.cfg);
	int rc = lapis_bundle_publish_confirmed(e->m_bundle, e->m_tx, e->admin_fd, &e->policy, &b);
	if (rc) { fprintf(stderr, "bundle publication: %s\n", strerror(-rc)); exit(2); }
	struct lapis_tx_ctrl tx;
	if (lapis_tx_read(e->m_tx, &tx)) {
		perror("fixture policy slot");
		exit(2);
	}
	e->slot = tx.cur_slot;
	int state_fd = mapfd(e->o, "tstate");
	__u32 zero = 0;
	struct tstate ts;
	if (!bpf_map_lookup_elem(state_fd, &zero, &ts)) {
		ts.window_gen_id = e->gen;
		ts.policy_slot = e->slot;
		bpf_map_update_elem(state_fd, &zero, &ts, BPF_ANY);
	}
}

static void env_slices(struct env *e)
{
	struct slice *v = alloc_slices(e->ncpu);
	for (int k = 0; k < C_N; k++) {
		for (int lv = 0; lv < LV_N; lv++) {
			const struct gcra_p *g = cfg_slice_param(&e->cfg, k, lv);
			if (!g) continue;
			for (int c = 0; c < e->ncpu; c++) {
				slice_calc(&v[c], g, 1, 1);
				v[c].gen_id = e->gen;
			}
			__u32 key = (e->slot * C_N + k) * LV_N + lv;
			bpf_map_update_elem(e->m_glob, &key, v, BPF_ANY);
		}
	}
	free(v);
}

static void env_epoch(struct env *e, unsigned ep, __u64 ws)
{
	struct epoch_s s = { .epoch = ep, .ws_ns = ws }; __u32 z = 0;
	bpf_map_update_elem(e->m_epoch, &z, &s, BPF_ANY);
}

#ifdef KT_REUSE_OBJECTS
/* Only kern_test uses this pool. Its programs run synchronously, except for
 * the timer lifecycle case, which owns an object for its entire lifetime. */
static struct env *idle_envs;
static unsigned env_acquisitions, object_loads;

static void reset_error(const struct bpf_map *m)
{
	fprintf(stderr, "reset %s: %s\n", bpf_map__name(m), strerror(errno));
	exit(2);
}

static void reset_array(const struct bpf_map *m, int ncpu)
{
	int fd = bpf_map__fd(m);
	__u32 entries = bpf_map__max_entries(m);
	size_t size = bpf_map__value_size(m);
	if (bpf_map__type(m) == BPF_MAP_TYPE_PERCPU_ARRAY)
		size = ((size + 7) & ~(size_t)7) * ncpu;
	if (bpf_map__map_flags(m) & BPF_F_MMAPABLE) {
		size_t bytes = ((size + 7) & ~(size_t)7) * entries;
		void *values = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		if (values == MAP_FAILED) reset_error(m);
		memset(values, 0, bytes);
		if (munmap(values, bytes)) reset_error(m);
		return;
	}

	enum { BATCH = 128 };
	__u32 keys[BATCH];
	__u32 batch = entries < BATCH ? entries : BATCH;
	void *zero = calloc(batch, size);
	if (!zero) reset_error(m);
	LIBBPF_OPTS(bpf_map_batch_opts, opts, .elem_flags = BPF_ANY);
	for (__u32 base = 0; base < entries; base += batch) {
		__u32 count = entries - base < batch ? entries - base : batch;
		for (__u32 i = 0; i < count; i++) keys[i] = base + i;
		if (count == 1) {
			if (bpf_map_update_elem(fd, keys, zero, BPF_ANY)) reset_error(m);
		} else if (bpf_map_update_batch(fd, keys, zero, &count, &opts)) {
			reset_error(m);
		}
	}
	free(zero);
}

static int discard_event(void *ctx, void *data, size_t len)
{
	(void)ctx; (void)data; (void)len;
	return 0;
}

static void reset_maps(struct env *e)
{
	struct bpf_map *m;
	bpf_object__for_each_map(m, e->o) {
		int fd = bpf_map__fd(m);
		if (fd < 0) continue;
		if (bpf_map__is_internal(m)) {
			/* The test object only has immutable global data. Fail if a
			 * new writable data section needs a reset strategy. */
			if (!(bpf_map__map_flags(m) & BPF_F_RDONLY_PROG)) {
				errno = ENOTSUP;
				reset_error(m);
			}
			continue;
		}
		switch (bpf_map__type(m)) {
		case BPF_MAP_TYPE_ARRAY:
		case BPF_MAP_TYPE_PERCPU_ARRAY:
			reset_array(m, e->ncpu);
			break;
		case BPF_MAP_TYPE_ARRAY_OF_MAPS:
		case BPF_MAP_TYPE_CPUMAP:
		case BPF_MAP_TYPE_XSKMAP:
			/* These arrays start with no installed entries. */
			for (__u32 key = 0; key < bpf_map__max_entries(m); key++)
				if (bpf_map_delete_elem(fd, &key) && errno != ENOENT)
					reset_error(m);
			break;
		case BPF_MAP_TYPE_HASH:
		case BPF_MAP_TYPE_LRU_HASH:
		case BPF_MAP_TYPE_LPM_TRIE:
		case BPF_MAP_TYPE_DEVMAP_HASH: {
			unsigned char key[bpf_map__key_size(m)];
			while (!bpf_map_get_next_key(fd, NULL, key))
				if (bpf_map_delete_elem(fd, key)) reset_error(m);
			if (errno != ENOENT) reset_error(m);
			break;
		}
		case BPF_MAP_TYPE_RINGBUF: {
			struct ring_buffer *rb = ring_buffer__new(fd, discard_event, NULL, NULL);
			if (!rb || ring_buffer__consume(rb) < 0) reset_error(m);
			ring_buffer__free(rb);
			break;
		}
		default:
			errno = ENOTSUP;
			reset_error(m);
		}
	}
}

static void env_close_pool(void)
{
	while (idle_envs) {
		struct env *e = idle_envs;
		idle_envs = e->next;
		bpf_object__close(e->o);
		free(e);
	}
}
#endif

static struct env *env_load(const char *obj)
{
	struct env *e = calloc(1, sizeof(*e));
	if (!e) { perror("allocate kernel fixture"); exit(2); }
	struct rlimit lim = { RLIM_INFINITY, RLIM_INFINITY }; setrlimit(RLIMIT_MEMLOCK, &lim);
	libbpf_set_print(prn);
	e->o = bpf_object__open_file(obj, NULL);
	if (!e->o || libbpf_get_error(e->o) || lapis_configure_tcx(e->o, 0) || bpf_object__load(e->o)) {
		fprintf(stderr, "object load failed\n"); exit(2);
	}
	e->pfd = bpf_program__fd(bpf_object__find_program_by_name(e->o, "lapis_in"));
	e->admin_fd = bpf_program__fd(bpf_object__find_program_by_name(e->o, "lapis_admin"));
	e->m_bundle = mapfd(e->o, "cfg_bundles"); e->m_tx = mapfd(e->o, "tx_ctrl"); e->m_epoch = mapfd(e->o, "epoch");
	e->m_test_ctx = mapfd(e->o, "test_ctx"); e->m_why = mapfd(e->o, "why_cnt");
	e->m_pcb = mapfd(e->o, "pcb"); e->m_glob = mapfd(e->o, "glob_bud"); e->m_btag = mapfd(e->o, "btag");
	e->m_ss = mapfd(e->o, "ss"); e->m_hll = mapfd(e->o, "hll");
	e->m_verified = mapfd(e->o, "verified"); e->m_ver_host = mapfd(e->o, "verified_host");
	e->m_svc = mapfd(e->o, "svc_policy");
	e->m_udp_pend = mapfd(e->o, "udp_pending"); e->m_udp_srv = mapfd(e->o, "udp_server");
	e->m_micro_pol = mapfd(e->o, "micro_src_policy");
	e->m_micro_obs0 = mapfd(e->o, "micro_src_obs_0"); e->m_micro_obs1 = mapfd(e->o, "micro_src_obs_1");
	e->m_micro_cand = mapfd(e->o, "micro_src_cand"); e->m_micro_pop = mapfd(e->o, "micro_pop_state");
	e->m_micro_st = mapfd(e->o, "micro_src_state"); e->m_macro_state = mapfd(e->o, "macro_state");
	e->m_macro_obs_bank = mapfd(e->o, "macro_obs_bank");
	e->policy = (struct lapis_policy_maps){
		.blocks = mapfd(e->o, "blocked"),
		.meter_pool = mapfd(e->o, "meter_pool"),
		.mode = mapfd(e->o, "mode_map"), .budgets = e->m_glob,
	};
	e->m_mode = mapfd(e->o, "mode_map"); e->m_arp = mapfd(e->o, "arp_mac");
	e->m_hs = mapfd(e->o, "tcp_hs"); e->m_flow = mapfd(e->o, "tcp_flow");
	e->m_dnsq = mapfd(e->o, "dns_q"); e->m_assoc = mapfd(e->o, "udp_assoc"); e->m_echo = mapfd(e->o, "icmp_echo");
	e->m_io = mapfd(e->o, "test_io"); e->m_events = mapfd(e->o, "events");
	e->ncpu = libbpf_num_possible_cpus();
	if (e->ncpu < 1) { fprintf(stderr, "cannot count possible CPUs\n"); exit(2); }
	e->policy.ncpu = (unsigned)e->ncpu;
	return e;
}

static void env_init(struct env *e, unsigned flags_or, unsigned flags_clear)
{
	e->gen = 0;
	cfg_defaults(&e->cfg, OUT_IF, IN_IF, 1);
	e->cfg.secret[0][0] = 0x0706050403020100ULL;
	e->cfg.secret[0][1] = 0x0f0e0d0c0b0a0908ULL;
	e->cfg.flags |= flags_or; e->cfg.flags &= ~flags_clear;
	for (unsigned port = 9000; port <= 9002; port++) {
		struct svc_key k = { .ip = e->cfg.protected_ip, .port = port, .proto = 17 };
		struct svc_ent v = { .role = SVC_SERVER };
		bpf_map_update_elem(e->m_svc, &k, &v, BPF_ANY);
		cfg_add_service(&e->cfg, &k, v.role);
	}
	env_cfg_write(e); env_slices(e); env_epoch(e, 1, 0);
}

static struct env *env_new(const char *obj, unsigned flags_or, unsigned flags_clear)
{
	struct env *e;
#ifdef KT_REUSE_OBJECTS
	env_acquisitions++;
	if (idle_envs) {
		e = idle_envs;
		idle_envs = e->next;
		reset_maps(e);
	} else {
		e = env_load(obj);
		object_loads++;
	}
#else
	e = env_load(obj);
#endif
	env_init(e, flags_or, flags_clear);
	return e;
}

#ifdef KT_REUSE_OBJECTS
static struct env *env_new_isolated(const char *obj, unsigned flags_or, unsigned flags_clear)
{
	struct env *e = env_load(obj);
	env_acquisitions++;
	object_loads++;
	e->isolated = 1;
	env_init(e, flags_or, flags_clear);
	return e;
}
#endif

static void env_free(struct env *e)
{
#ifdef KT_REUSE_OBJECTS
	if (!e->isolated) {
		e->next = idle_envs;
		idle_envs = e;
		return;
	}
#endif
	bpf_object__close(e->o);
	free(e);
}

static inline int env_set_now(struct env *e, __u64 now)
{
	__u32 z = 0;
	struct lapis_test_ctx tc = {};
	(void)bpf_map_lookup_elem(e->m_test_ctx, &z, &tc);
	tc.now_ns = now;
	return bpf_map_update_elem(e->m_test_ctx, &z, &tc, BPF_ANY);
}

static int run(struct env *e, const struct frame *f, int ifidx, __u64 now)
{
	__u32 z = 0;
	struct lapis_test_ctx tc = { .now_ns = now, .ingress_ifindex = (__u32)ifidx };
	bpf_map_update_elem(e->m_test_ctx, &z, &tc, BPF_ANY);
	unsigned char out[2048];
	LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = f->b, .data_size_in = f->n < 14 ? 14 : f->n,
	            .data_out = out, .data_size_out = sizeof(out), .repeat = 1);
	if (bpf_prog_test_run_opts(e->pfd, &t)) { perror("test_run"); exit(2); }
	return t.retval;
}

static int run_prog_timed(struct env *e, const char *prog, const struct frame *f, __u32 *duration)
{
#ifdef KT_REUSE_OBJECTS
	if (!e->isolated && !strcmp(prog, "lapis_admin") && f->n > 14 &&
	    (f->b[14] == ADMIN_TIMER_START || f->b[14] == ADMIN_TIMER_STOP)) {
		fprintf(stderr, "kernel timers require an isolated fixture\n");
		exit(2);
	}
#endif
	unsigned char out[2048];
	LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = f->b, .data_size_in = f->n < 14 ? 14 : f->n,
	            .data_out = out, .data_size_out = sizeof(out), .repeat = 1);
	int fd = bpf_program__fd(bpf_object__find_program_by_name(e->o, prog));
	if (bpf_prog_test_run_opts(fd, &t)) { perror("test_run"); exit(2); }
	if (duration) *duration = t.duration;
	return t.retval;
}

static int run_prog(struct env *e, const char *prog, const struct frame *f)
{
	return run_prog_timed(e, prog, f, NULL);
}

static unsigned long long why(struct env *e, int cls, int w)
{
	__u32 z = 0;
	struct why_s *v = calloc(e->ncpu, sizeof(*v));
	unsigned long long s = 0;
	if (!bpf_map_lookup_elem(e->m_why, &z, v))
		for (int c = 0; c < e->ncpu; c++) s += v[c].c[cls * W_N + w];
	free(v);
	return s;
}

static struct pc_bank pcb_sum(struct env *e, int bank)
{
	struct pc_bank *v = calloc(e->ncpu, sizeof(*v)), s;
	memset(&s, 0, sizeof(s));
	__u32 b = bank;
	if (!bpf_map_lookup_elem(e->m_pcb, &b, v))
		for (int c = 0; c < e->ncpu; c++) {
			s.off_total += v[c].off_total;
			s.hs_ack_matched += v[c].hs_ack_matched;
			for (int k = 0; k < C_N; k++) {
				s.off_pkts[k] += v[c].off_pkts[k]; s.off_bytes[k] += v[c].off_bytes[k];
				s.off_unver[k] += v[c].off_unver[k]; s.try_[k] += v[c].try_[k]; s.ok_[k] += v[c].ok_[k];
				s.off_ver[k] += v[c].off_ver[k]; s.pass_ver[k] += v[c].pass_ver[k];
				s.drops[k] += v[c].drops[k]; s.l4hit[k] += v[c].l4hit[k];
			}
		}
	free(v);
	return s;
}
#endif

/* Cross-CPU window accounting under real concurrency (host emulation).
 * N producer threads act as RX CPUs and run the production packet path (lapis_in). One timer thread runs the production
 * ph_rotate()/ph_sum() with the production settle delay. Question answered: how many offered packets are NOT counted in
 * any window (landed in a bank after its SUM, or in a bank that SUM skipped), and does ts->valid notice?
 * Ground truth is the producers' own send counters. Packet time is fixed during this accounting-only stress test to avoid racing the mock test clock.
 * NOT a kernel/scheduling validation: threads here are preempted by the
 * host OS, which stands in for a vCPU stall; true simultaneous multi-core skew needs >1 core. */
#define SECURITY_HOST_NO_MAIN
#include "security_host.c"
#include <time.h>
#include <stdatomic.h>
#include <unistd.h>

#define NTMAX LAPIS_MAXCPU
static unsigned NT = 4;
#define WIN_NS 20000000ULL                       /* 20 ms windows so a few seconds yield hundreds of rotations */
static atomic_int stop_flag;
static unsigned long long sent[NTMAX];
static __u64 mono(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (__u64)t.tv_sec * 1000000000ULL + t.tv_nsec; }
static void set_now(__u64 v) { __u32 z = 0; struct lapis_test_ctx *tc = bpf_map_lookup_elem(&test_ctx, &z); __atomic_store_n(&tc->now_ns, v, __ATOMIC_RELAXED); }

static void *producer(void *arg)
{
	unsigned id = (unsigned)(uintptr_t)arg;
	cpu = id;
	unsigned char *buf = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
	assert(buf != MAP_FAILED);
	struct frame f; f_udp(&f, SRC + id, PROT, 123, 45000, 10, MAC_N1);
	while (!atomic_load(&stop_flag)) {
		memcpy(buf, f.b, f.n);
		struct xdp_md x = { .data = (__u32)(uintptr_t)buf, .data_end = (__u32)(uintptr_t)(buf + f.n) };
		lapis_in(&x);
		sent[id]++;
	}
 munmap(buf, 4096);
	return NULL;
}

int main(int argc, char **argv)
{
	double secs = argc > 1 ? atof(argv[1]) : 5.0;
	unsigned long long settle_us = argc > 2 ? strtoull(argv[2], NULL, 10) : 2000;   /* production default: 2 ms */
	if (argc > 3) { NT = (unsigned)atoi(argv[3]); assert(NT >= 1 && NT <= NTMAX); }
	initmaps();
	struct lapis_cfg *c = reset();
	cfg_defaults(c, OUT_IF, IN_IF, NT);
	c->window_ns = WIN_NS; c->settle_ns = settle_us * 1000ULL;
	__u32 z = 0;
	struct lapis_test_ctx tc = { .now_ns = 0, .ingress_ifindex = OUT_IF };
	bpf_map_update_elem(&test_ctx, &z, &tc, 0);
	struct epoch_s *ep = bpf_map_lookup_elem(&epoch, &z);
	struct tstate *ts = bpf_map_lookup_elem(&tstate, &z);
	__u64 t = mono(); ep->epoch = 1; ep->ws_ns = t; set_now(t);
	wire = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);

	pthread_t th[NTMAX];
	for (unsigned i = 0; i < NT; i++) assert(!pthread_create(&th[i], NULL, producer, (void *)(uintptr_t)i));
	unsigned long long counted = 0, windows = 0, invalid = 0;
	__u64 next = t + WIN_NS, end = t + (__u64)(secs * 1e9);
	for (;;) {
		while (mono() < next) usleep(200);
		int last = mono() >= end;
		if (last) atomic_store(&stop_flag, 1);
		__u64 n1 = mono();
		assert(ph_rotate(ts, ncpu_of(c), n1) == 0);                                    /* production rotate */
		/* Producer totals are read only after pthread_join: no test-side data race. */
		__u64 until = mono() + c->settle_ns;                    /* production settle delay */
		while (mono() < until) usleep(100);
		__u64 n2 = mono();
  int rc;
  while ((rc = ph_sum(ts, c, n2)) == 1) { ts->ml_retry_pad[0] = 0; usleep(100); n2 = mono(); }
  assert(rc == 0);                                       /* production sum + conservation/timing check */
		counted += ts->off_total; windows++;
		invalid += !ts->valid;

		if (last) break;
		next += WIN_NS;
	}
	for (unsigned i = 0; i < NT; i++) pthread_join(th[i], NULL);
	/* flush: producers are stopped, so one more rotate+sum collects whatever the last epoch still holds */
	__u64 n3 = mono(); assert(ph_rotate(ts, ncpu_of(c), n3) == 0); assert(ph_sum(ts, c, n3 + c->settle_ns) == 0); counted += ts->off_total;
	unsigned long long total = 0; for (unsigned i = 0; i < NT; i++) total += sent[i];
	unsigned long long unpinned = 0;
	for (unsigned i = 0; i < NT; i++) {
		const struct why_s *why = bpf_map_lookup_percpu_elem(&why_cnt, &z, i);
		assert(why);
		unpinned += why->c[C_N * W_N + W_FAILOPEN_CAS];
	}
	long long lost = (long long)total - (long long)counted - (long long)unpinned;
	double failopen_pct = total ? 100.0 * (double)unpinned / (double)total : 0;

	printf("settle=%lluus producers=%u windows=%llu invalid_windows=%llu sent=%llu counted=%llu "
	       "unpinned_failopen=%llu (%.6f%%) exact_lost=%lld\n",
	       settle_us, NT, windows, invalid, total, counted, unpinned, failopen_pct, lost);
	return lost != 0 || failopen_pct >= 0.01;
}

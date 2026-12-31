/* End-to-end on a real veth pair: XDP generic mode on lapis0, the timer started through lapis_admin, and frames sent
 * out of lapis1 through a raw socket. A frame counts as delivered only if it reaches the stack on lapis0, so XDP drops
 * show up as missing frames. Two phases: observe (nothing may drop) and enforce (unsolicited UDP from outside must drop).
 * Needs root and iproute2. Usage: e2e build/lapis.bpf.o */
#include "kt.h"
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <time.h>
#include <sched.h>
#include <linux/if_link.h>

#define A_IF "lapis0"
#define B_IF "lapis1"
#define NPKT 3000
#define ATT_SRC "203.0.113.10"
#define ATT_DST "192.168.20.3"

static const char *OBJ_E2E;
static int saw_hll, saw_hh;
static int event_check(void *ctx, void *data, size_t len)
{
 (void)ctx;
 const struct lapis_event *e=data;
 if(len>=sizeof(*e) && e->type==EV_WINDOW && e->cls==C_UDP && e->off_pkts) {
  if(e->raw[F_UNIQ]) saw_hll=1;
  if(e->raw[F_TOP1]) saw_hh=1;
 }
 return 0;
}

static int raw_socket(int ifidx, int *fd_out)
{
	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	if (fd < 0) return -1;
	struct sockaddr_ll sll = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = ifidx };
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll))) { close(fd); return -1; }
	struct timeval tv = { 0, 1000 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	*fd_out = fd;
	return 0;
}

static void veth_up(void)
{
	if (system("ip link del " A_IF " 2>/dev/null; ip link add " A_IF " type veth peer name " B_IF " && "
	           "ip link set " A_IF " up && ip link set " B_IF " up")) { fprintf(stderr, "veth setup failed\n"); exit(2); }
}

static void veth_down(void) { if (system("ip link del " A_IF " 2>/dev/null")) {} }

/* Reads every frame the stack gets on lapis0 and marks the source port of the attacker-sourced probes. */
static void drain(int fd, unsigned char *seen, unsigned *delivered)
{
	unsigned char buf[2048];
	for (;;) {
		ssize_t n = recv(fd, buf, sizeof(buf), 0);
		if (n < 0) break;
  if (n < 42 || buf[12] != 0x08 || buf[13] != 0x00 || buf[23] != 17) continue;   /* IPv4 UDP only */
		if (memcmp(buf + 26, "\xcb\x00\x71\x0a", 4) != 0) continue;              /* src 203.0.113.10 */
		unsigned sp = (buf[34] << 8) | buf[35];
		unsigned dp = (buf[36] << 8) | buf[37];
		if (dp != 9 || sp < 20000 || sp >= 20000 + NPKT) continue;
		if (!seen[sp]) { seen[sp] = 1; (*delivered)++; }
	}
}

/* Sum of a PERCPU_ARRAY entry over all possible CPUs (user space gets one value per CPU). */
static __u64 percpu_sum_u64(int fd, __u32 key, int n)
{
	__u64 *v = calloc((size_t)n, sizeof(*v)), s = 0;
	if (!v) { perror("calloc"); exit(2); }
	if (bpf_map_lookup_elem(fd, &key, v)) { perror("percpu lookup"); exit(2); }
	for (int i = 0; i < n; i++) s += v[i];
	free(v);
	return s;
}
static __u64 why_sum(int fd, unsigned cls, unsigned why, int n)
{
	struct why_s *w = calloc((size_t)n, sizeof(*w)); __u32 z = 0; __u64 s = 0;
	if (!w) { perror("calloc"); exit(2); }
	if (bpf_map_lookup_elem(fd, &z, w)) { perror("why_cnt lookup"); exit(2); }
	for (int i = 0; i < n; i++) s += w[i].c[cls * W_N + why];
	free(w);
	return s;
}

static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static void phase(const char *title, int enforce, int pin_cpu)
{
	printf("[%s]\n", title);
	veth_up();
	struct env *e = env_new(OBJ_E2E, 0, 0);
	unsigned ifa = if_nametoindex(A_IF), ifb = if_nametoindex(B_IF);
	cfg_defaults(&e->cfg, ifa, ifb, e->ncpu);
 if (e->ncpu > LAPIS_MAXCPU) { fprintf(stderr,"too many possible CPUs\n"); exit(2); }
	int ncpu = e->ncpu; /* A per-CPU lookup writes all possible CPU values. */
 e->cfg.allow_net[1]=ip4("203.0.113.0"); e->cfg.allow_mask[1]=ip4("255.255.255.0");
 if(cfg_seed_secret(&e->cfg)) { perror("test key seed"); exit(2); }
 saw_hll=saw_hh=0;
 struct ring_buffer *rb=ring_buffer__new(mapfd(e->o,"events"),event_check,NULL,NULL);
 if(!rb) { fprintf(stderr,"ring buffer failed\n"); exit(2); }
	if (!enforce) e->cfg.flags &= ~F_ENFORCE;
	cfg_prepare_slices(&e->cfg);
	env_cfg_write(e);
	if (bpf_xdp_attach(ifa, e->pfd, XDP_FLAGS_SKB_MODE, NULL)) { perror("xdp attach"); exit(2); }

	struct frame ctl; memset(&ctl, 0, sizeof(ctl)); ctl.b[14] = 1; ctl.n = 64;   /* cmd 1: start timer */
	run_prog(e, "lapis_admin", &ctl);

	int cap = -1, tx = -1;
	if (raw_socket((int)ifa, &cap) || raw_socket((int)ifb, &tx)) { fprintf(stderr, "raw socket failed\n"); exit(2); }
	struct sockaddr_ll dst = { .sll_family = AF_PACKET, .sll_ifindex = (int)ifb, .sll_halen = 6 };
	double t_start = now_s();
	int sampled = 0;
	void *values = NULL;
	size_t bytes = (size_t)ncpu * sizeof(struct slice);
	int alloc_error = posix_memalign(&values, _Alignof(struct slice), bytes);
	if (alloc_error) { fprintf(stderr, "slice sample: %s\n", strerror(alloc_error)); exit(2); }
	memset(values, 0, bytes);
	struct slice *sl = values;
	cpu_set_t original_affinity;
	if (pin_cpu >= 0) {
		cpu_set_t one;
		CPU_ZERO(&one);
		CPU_SET(pin_cpu, &one);
		if (sched_getaffinity(0, sizeof(original_affinity), &original_affinity) ||
		    sched_setaffinity(0, sizeof(one), &one)) { perror("pin"); exit(2); }
	}
	static unsigned char seen[65536];
	unsigned delivered = 0, sent = 0;
	memset(seen, 0, sizeof(seen));
	for (unsigned i = 0; i < NPKT; i++) {
		struct frame f; memset(&f, 0, sizeof(f));
		f_udp(&f, ip4(ATT_SRC), ip4(ATT_DST), 20000 + (int)i, 9, 18, MAC_N1);
		if (sendto(tx, f.b, f.n, 0, (struct sockaddr *)&dst, sizeof(dst)) == f.n) sent++;
		drain(cap, seen, &delivered);
		ring_buffer__poll(rb, 0);
		if (!sampled && pin_cpu >= 0 && now_s() - t_start > 3.0) {
			__u32 idx = (e->slot * C_N + C_UDP) * LV_N + LV_L3;
			if (bpf_map_lookup_elem(e->m_glob, &idx, sl)) { perror("slice lookup"); exit(2); }
			sampled = 1;
		}
	}
	if (pin_cpu >= 0 && sched_setaffinity(0, sizeof(original_affinity), &original_affinity)) {
		perror("restore affinity");
		exit(2);
	}
	if (sleep(1)) {}
	drain(cap, seen, &delivered);

	struct frame stop; memset(&stop, 0, sizeof(stop)); stop.b[14] = 2; stop.n = 64;    /* cmd 2: stop timer */
	run_prog(e, "lapis_admin", &stop);
	__u32 z = 0; struct tstate ts; memset(&ts, 0, sizeof(ts));
	bpf_map_lookup_elem(mapfd(e->o, "tstate"), &z, &ts);

	double elapsed = now_s() - t_start;
	printf("  sent=%u delivered=%u windows=%u elapsed=%.2fs\n", sent, delivered, ts.windows, elapsed);
	/* A receiver that saw nothing proves nothing: require that every frame was sent, that LAPIS received them, and that
	 * the verdicts LAPIS returned (verdict_cnt, independent of every guard counter) and the reason counters agree. */
	{
		int n = e->ncpu, vfd = mapfd(e->o, "verdict_stats"), wfd = mapfd(e->o, "why_cnt");
		__u64 vd[5], rx = 0, guard = 0, drops_udp = 0;
		for (__u32 a = 0; a < 5; a++) { vd[a] = percpu_sum_u64(vfd, a, n); rx += vd[a]; }
		for (unsigned w = W_DROP_MALFORMED; w <= W_DROP_L4; w++) drops_udp += why_sum(wfd, C_UDP, w, n);
		guard = why_sum(wfd, C_UDP, W_DROP_GUARD, n);
		printf("  verdicts: rx=%llu pass=%llu drop=%llu tx=%llu aborted=%llu; udp drop reasons=%llu (guard=%llu)\n",
		       (unsigned long long)rx, (unsigned long long)vd[XDP_PASS], (unsigned long long)vd[XDP_DROP], (unsigned long long)vd[XDP_TX],
		       (unsigned long long)vd[XDP_ABORTED], (unsigned long long)drops_udp, (unsigned long long)guard);
		CHECK(sent == NPKT, "all %u frames were sent (sent %u)", NPKT, sent);
		CHECK(rx >= NPKT, "total ingress count covers submitted probes (verdicts %llu < %u)", (unsigned long long)rx, NPKT);
		CHECK(vd[XDP_ABORTED] == 0, "no XDP_ABORTED verdicts (%llu)", (unsigned long long)vd[XDP_ABORTED]);
		if (enforce) {
			CHECK(delivered == 0, "enforce: unsolicited outside UDP must be dropped (delivered %u)", delivered);
			CHECK(vd[XDP_DROP] >= NPKT, "enforce: LAPIS returned XDP_DROP for every frame (%llu of %u)", (unsigned long long)vd[XDP_DROP], NPKT);
			CHECK(drops_udp == NPKT, "enforce: every UDP frame has a drop reason (%llu of %u)", (unsigned long long)drops_udp, NPKT);
			CHECK(guard > 0, "enforce: the UDP guard under test fired (W_DROP_GUARD=%llu)", (unsigned long long)guard);
		} else {
			CHECK(delivered == sent && sent == NPKT, "observe: nothing may drop (delivered %u of %u)", delivered, sent);
			CHECK(vd[XDP_DROP] == 0, "observe: LAPIS returned no XDP_DROP (%llu)", (unsigned long long)vd[XDP_DROP]);
		}
	}
	CHECK(ts.windows >= 2, "timer ran through at least two windows (windows=%u)", ts.windows);
	double drift = (double)ts.windows - elapsed;
	if (pin_cpu >= 0) {
		CHECK(sampled, "per-CPU run: sample taken while traffic was still flowing");
		if (cfg_shared_budget(&e->cfg, C_UDP, LV_L3)) {
			int only_cpu_zero = sl[0].T_ns && sl[0].gen_id == e->gen;
			for (int cpu = 1; cpu < ncpu; cpu++)
				if (sl[cpu].T_ns || sl[cpu].gen_id) only_cpu_zero = 0;
			CHECK(only_cpu_zero, "shared L3 budget resides on CPU 0 of active slot %u", e->slot);
		} else {
			__u64 loaded = sl[pin_cpu].T_ns, idle = sl[pin_cpu == 0 ? 1 : 0].T_ns;
			CHECK(loaded && idle >= 2 * loaded,
			      "per-CPU run: CPU%d gets the bigger share (T_loaded=%llu T_idle=%llu)", pin_cpu, loaded, idle);
		}
	}
	ring_buffer__poll(rb, 0);
	CHECK(saw_hll && saw_hh,"production callbacks emit HLL and heavy-hitter evidence (hll=%d hh=%d)",saw_hll,saw_hh);
	ring_buffer__free(rb);
	free(sl);
	CHECK(drift >= -2.0 && drift <= 2.0, "window grid follows window_ns=1s: %u windows in %.2fs", ts.windows, elapsed);

	close(cap); close(tx);
	bpf_xdp_detach(ifa, XDP_FLAGS_SKB_MODE, NULL);
	env_free(e);
	veth_down();
}

int main(int argc, char **argv)
{
	OBJ_E2E = argc > 1 ? argv[1] : "build/lapis.bpf.o";
	if (geteuid() != 0) { fprintf(stderr, "needs root\n"); return 2; }
	int ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "unsupported possible CPU count: %d\n", ncpu); return 2; }
	phase("observe mode: benign-only pass-through", 0, -1);
	phase("enforce mode: unsolicited UDP drops", 1, -1);
	cpu_set_t allowed;
	if (sched_getaffinity(0, sizeof(allowed), &allowed)) { perror("get affinity"); return 2; }
	int pin_cpu = 0;
	while (pin_cpu < ncpu && !CPU_ISSET(pin_cpu, &allowed)) pin_cpu++;
	if (ncpu >= 2 && pin_cpu < ncpu) phase("per-CPU: all benign traffic sent from one CPU", 0, pin_cpu);
	else printf("[per-CPU] SKIP: needs 2+ possible CPUs and one accessible CPU\n");
	printf("\n%d checks passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}

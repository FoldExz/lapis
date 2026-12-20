/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Passive eBPF RTT histogram reader (RFC 2681 / RFC 6298) and optional
 * active synthetic service probe (RFC 2681 / RFC 6703, default OFF). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "daemon_state.h"
#include "latency_probe.h"

#define LAT_RING_CAP 120U
#define LAT_MAX_PROBED_SVCS 16U
#define LAT_SVC_SAMPLES_CAP 128U

static const double LAT_BUCKET_LO_MS[LAPIS_LAT_HIST_BUCKETS] = {
	0.0, 1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 1000.0
};
static const double LAT_BUCKET_HI_MS[LAPIS_LAT_HIST_BUCKETS] = {
	1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 1000.0, 2000.0
};

struct lat_slice {
	uint64_t wall_s;
	uint64_t b[LAPIS_LAT_HIST_BUCKETS];
};

enum probe_outcome {
	PROBE_DOWN = -1,
	PROBE_OK = 0,
	PROBE_NO_REPLY = 1
};

struct active_svc_stats {
	uint32_t ip;
	uint16_t port;
	uint8_t proto;
	uint8_t active;
	uint64_t requested;
	uint64_t succeeded;
	uint64_t no_reply;
	double ring_ms[LAT_SVC_SAMPLES_CAP];
	uint32_t ring_head;
	uint32_t ring_count;
};

static pthread_mutex_t lat_lock = PTHREAD_MUTEX_INITIALIZER;

/* Passive BPF histogram ring (120 x ~1s slices) */
static struct lat_slice passive_ring[LAT_RING_CAP];
static uint32_t passive_head;
static uint32_t passive_count;
static uint64_t passive_prev[LAPIS_LAT_HIST_BUCKETS];
static int passive_have_prev;

/* Active probe state (default OFF) */
static int probe_enabled;
static int probe_thread_running;
static int probe_stop_flag;
static int probe_wake_fd = -1;
static unsigned probe_interval_ms = 5000U;
static unsigned probe_timeout_ms = 1500U;
static pthread_t probe_thread;

/* Main-thread published snapshot of probeable running_services (protected by lat_lock). */
static struct svc_key probe_targets[LAT_MAX_PROBED_SVCS];
static uint32_t probe_target_count;

static struct lat_slice active_ring[LAT_RING_CAP];
static uint32_t active_head;
static uint32_t active_count;
static struct active_svc_stats active_svcs[LAT_MAX_PROBED_SVCS];
static uint32_t active_svc_count;

static void probe_wake_signal_fd(int fd)
{
	if (fd < 0) return;
	uint64_t one = 1;
	ssize_t rc;
	do {
		rc = write(fd, &one, sizeof(one));
	} while (rc < 0 && errno == EINTR);
	(void)rc;
}

static void probe_wake_drain_fd(int fd)
{
	if (fd < 0) return;
	uint64_t val = 0;
	ssize_t rc;
	do {
		rc = read(fd, &val, sizeof(val));
	} while (rc < 0 && errno == EINTR);
	(void)rc;
}

static int svc_in_list(const struct svc_key *list, uint32_t count,
                       uint32_t ip, uint16_t port, uint8_t proto)
{
	for (uint32_t i = 0; i < count; i++) {
		if (list[i].ip == ip && list[i].port == port && list[i].proto == proto)
			return 1;
	}
	return 0;
}

/* Main-thread only: safely snapshot running_services[] and prune removed active_svcs[] slots. */
static void latency_sync_targets_from_main(void)
{
	struct svc_key snap[LAT_MAX_PROBED_SVCS];
	uint32_t nsnap = 0;
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES && nsnap < LAT_MAX_PROBED_SVCS; i++) {
		if (!running_services[i].used) continue;
		if (running_services[i].ent.role & SVC_ONE_WAY) continue;
		if (!running_services[i].key.ip || !running_services[i].key.port) continue;
		snap[nsnap++] = running_services[i].key;
	}

	pthread_mutex_lock(&lat_lock);
	if (nsnap > 0)
		memcpy(probe_targets, snap, nsnap * sizeof(snap[0]));
	probe_target_count = nsnap;

	/* A08-4: prune active_svcs slots for services removed from configuration */
	uint32_t dst = 0;
	for (uint32_t i = 0; i < active_svc_count; i++) {
		if (svc_in_list(snap, nsnap, active_svcs[i].ip, active_svcs[i].port, active_svcs[i].proto)) {
			if (dst != i)
				active_svcs[dst] = active_svcs[i];
			dst++;
		}
	}
	active_svc_count = dst;
	pthread_mutex_unlock(&lat_lock);
}

static unsigned lat_ms_to_bucket(double ms)
{
	if (ms < 1.0) return 0;
	if (ms < 2.0) return 1;
	if (ms < 5.0) return 2;
	if (ms < 10.0) return 3;
	if (ms < 25.0) return 4;
	if (ms < 50.0) return 5;
	if (ms < 100.0) return 6;
	if (ms < 250.0) return 7;
	if (ms < 1000.0) return 8;
	return 9;
}

/* RFC 6703 / Prometheus linear bucket interpolation quantile from 10-bucket histogram */
static double hist_quantile_ms(const uint64_t counts[LAPIS_LAT_HIST_BUCKETS], double q)
{
	uint64_t total = 0;
	for (unsigned i = 0; i < LAPIS_LAT_HIST_BUCKETS; i++)
		total += counts[i];
	if (total == 0) return 0.0;
	double rank = q * (double)total;
	uint64_t cum = 0;
	for (unsigned i = 0; i < LAPIS_LAT_HIST_BUCKETS; i++) {
		uint64_t next = cum + counts[i];
		if ((double)next >= rank && counts[i] > 0) {
			double frac = (rank - (double)cum) / (double)counts[i];
			if (frac < 0.0) frac = 0.0;
			if (frac > 1.0) frac = 1.0;
			return LAT_BUCKET_LO_MS[i] + frac * (LAT_BUCKET_HI_MS[i] - LAT_BUCKET_LO_MS[i]);
		}
		cum = next;
	}
	return LAT_BUCKET_HI_MS[LAPIS_LAT_HIST_BUCKETS - 1];
}

static double hist_max_ms(const uint64_t counts[LAPIS_LAT_HIST_BUCKETS])
{
	for (int i = (int)LAPIS_LAT_HIST_BUCKETS - 1; i >= 0; i--) {
		if (counts[i] > 0)
			return LAT_BUCKET_HI_MS[i];
	}
	return 0.0;
}

static int cmp_double(const void *a, const void *b)
{
	double da = *(const double *)a;
	double db = *(const double *)b;
	return (da > db) - (da < db);
}

static double exact_quantile_ms(const double *vals, uint32_t n, double q)
{
	if (n == 0) return 0.0;
	double tmp[LAT_SVC_SAMPLES_CAP];
	uint32_t m = n > LAT_SVC_SAMPLES_CAP ? LAT_SVC_SAMPLES_CAP : n;
	memcpy(tmp, vals, m * sizeof(double));
	qsort(tmp, m, sizeof(double), cmp_double);
	double idx = q * (double)(m - 1U);
	uint32_t lo = (uint32_t)idx;
	uint32_t hi = (lo + 1U < m) ? (lo + 1U) : lo;
	double f = idx - (double)lo;
	return tmp[lo] + f * (tmp[hi] - tmp[lo]);
}

static uint64_t lat_mono_ns(void)
{
	return mono_ns();
}

static uint64_t lat_wall_s(void)
{
	time_t now = time(NULL);
	return now > 0 ? (uint64_t)now : 0ULL;
}

void latency_passive_tick(void)
{
	latency_sync_targets_from_main();
	if (lat_hist_fd < 0)
		return;
	int ncpu = g_ncpu > 0 ? g_ncpu : 1;
	uint64_t *percpu = calloc((size_t)ncpu, sizeof(uint64_t));
	if (!percpu)
		return;

	uint64_t cur[LAPIS_LAT_HIST_BUCKETS] = {0};
	int ok = 1;
	for (__u32 b = 0; b < LAPIS_LAT_HIST_BUCKETS; b++) {
		if (bpf_map_lookup_elem(lat_hist_fd, &b, percpu)) {
			ok = 0;
			break;
		}
		uint64_t sum = 0;
		for (int c = 0; c < ncpu; c++)
			sum += percpu[c];
		cur[b] = sum;
	}
	free(percpu);
	if (!ok)
		return;

	pthread_mutex_lock(&lat_lock);
	if (passive_have_prev) {
		struct lat_slice *sl = &passive_ring[passive_head];
		sl->wall_s = lat_wall_s();
		for (unsigned b = 0; b < LAPIS_LAT_HIST_BUCKETS; b++) {
			sl->b[b] = (cur[b] >= passive_prev[b]) ? (cur[b] - passive_prev[b]) : 0ULL;
		}
		passive_head = (passive_head + 1U) % LAT_RING_CAP;
		if (passive_count < LAT_RING_CAP)
			passive_count++;
	}
	for (unsigned b = 0; b < LAPIS_LAT_HIST_BUCKETS; b++)
		passive_prev[b] = cur[b];
	passive_have_prev = 1;
	pthread_mutex_unlock(&lat_lock);
}

/* Poll a probe socket with EINTR retry and immediate wake_fd interruption on stop.
 * Returns: 1 if fd became ready, 0 on timeout, -1 on error or stop signal. */
static int poll_with_wake(int fd, short events, int wake_fd, unsigned timeout_ms, short *revents_out)
{
	uint64_t deadline_ns = lat_mono_ns() + (uint64_t)timeout_ms * 1000000ULL;
	for (;;) {
		uint64_t now = lat_mono_ns();
		if (now >= deadline_ns) return 0;
		uint64_t rem_ns = deadline_ns - now;
		int rem_ms = (int)((rem_ns + 999999ULL) / 1000000ULL);
		if (rem_ms < 1) rem_ms = 1;

		struct pollfd pfds[2];
		nfds_t nfds = 1;
		pfds[0].fd = fd;
		pfds[0].events = events;
		pfds[0].revents = 0;
		if (wake_fd >= 0) {
			pfds[1].fd = wake_fd;
			pfds[1].events = POLLIN;
			pfds[1].revents = 0;
			nfds = 2;
		}

		int prc = poll(pfds, nfds, rem_ms);
		if (prc < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (prc == 0) return 0;
		if (wake_fd >= 0 && (pfds[1].revents & POLLIN)) {
			pthread_mutex_lock(&lat_lock);
			int sflag = probe_stop_flag;
			pthread_mutex_unlock(&lat_lock);
			if (sflag) return -1;
			probe_wake_drain_fd(wake_fd);
		} else if (wake_fd >= 0 && (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL))) {
			wake_fd = -1;
		}
		if (pfds[0].revents) {
			if (revents_out) *revents_out = pfds[0].revents;
			return 1;
		}
	}
}

/* Single non-blocking TCP connect() or UDP probe with strict timeout (RFC 2681) */
static int probe_single_service(uint32_t ip_be, uint16_t port_host, uint8_t proto,
                                unsigned timeout_ms, int wake_fd, double *rtt_ms_out)
{
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = ip_be;
	sa.sin_port = htons(port_host);

	if (proto == IPPROTO_TCP) {
		int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0) return -1;
		uint64_t t0 = lat_mono_ns();
		int rc;
		do {
			rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
		} while (rc < 0 && errno == EINTR);
		if (rc == 0) {
			*rtt_ms_out = (double)(lat_mono_ns() - t0) / 1e6;
			close(fd);
			return 0;
		}
		if (errno != EINPROGRESS) {
			close(fd);
			return -1;
		}
		short revents = 0;
		int prc = poll_with_wake(fd, POLLOUT, wake_fd, timeout_ms, &revents);
		if (prc <= 0) {
			close(fd);
			return -1;
		}
		int soerr = 0;
		socklen_t slen = sizeof(soerr);
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0 || soerr != 0) {
			close(fd);
			return -1;
		}
		*rtt_ms_out = (double)(lat_mono_ns() - t0) / 1e6;
		close(fd);
		return 0;
	}

	if (proto == IPPROTO_UDP) {
		int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd < 0) return -1;
		int crc;
		do {
			crc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
		} while (crc < 0 && errno == EINTR);
		if (crc < 0) {
			close(fd);
			return -1;
		}
		/* Minimal standard DNS query for port 53, or 8-byte probe payload otherwise */
		static const unsigned char dns_q[] = {
			0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x02, 0x00, 0x01
		};
		static const unsigned char udp_q[] = { 'L', 'A', 'P', 'I', 'S', 'P', 'R', 'B' };
		const void *payload = (port_host == 53U) ? (const void *)dns_q : (const void *)udp_q;
		size_t plen = (port_host == 53U) ? sizeof(dns_q) : sizeof(udp_q);

		uint64_t t0 = lat_mono_ns();
		ssize_t sn;
		do {
			sn = send(fd, payload, plen, MSG_NOSIGNAL);
		} while (sn < 0 && errno == EINTR);
		if (sn < 0) {
			close(fd);
			return -1;
		}
		short revents = 0;
		int prc = poll_with_wake(fd, POLLIN, wake_fd, timeout_ms, &revents);
		if (prc < 0) {
			close(fd);
			return PROBE_DOWN;
		}
		if (prc == 0) {
			/* RFC 8085 / RFC 1122 §4.1.3.3: distinguish explicit ICMP Port/Host/Net
			 * Unreachable (SO_ERROR != 0 -> DOWN) from silent timeout on non-DNS UDP
			 * services that ignore unrecognized probe datagrams (NO_REPLY / unverified). */
			int soerr = 0;
			socklen_t slen = sizeof(soerr);
			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr != 0) {
				close(fd);
				return PROBE_DOWN;
			}
			close(fd);
			return (port_host == 53U) ? PROBE_DOWN : PROBE_NO_REPLY;
		}
		if (revents & (POLLERR | POLLHUP | POLLNVAL)) {
			close(fd);
			return PROBE_DOWN;
		}
		if (!(revents & POLLIN)) {
			close(fd);
			return (port_host == 53U) ? PROBE_DOWN : PROBE_NO_REPLY;
		}
		unsigned char rbuf[128];
		ssize_t rn;
		do {
			rn = recv(fd, rbuf, sizeof(rbuf), 0);
		} while (rn < 0 && errno == EINTR);
		close(fd);
		if (rn <= 0) return PROBE_DOWN;
		*rtt_ms_out = (double)(lat_mono_ns() - t0) / 1e6;
		return PROBE_OK;
	}

	return -1;
}

static struct active_svc_stats *find_or_add_svc_locked(uint32_t ip, uint16_t port, uint8_t proto)
{
	for (uint32_t i = 0; i < active_svc_count; i++) {
		if (active_svcs[i].ip == ip && active_svcs[i].port == port && active_svcs[i].proto == proto) {
			active_svcs[i].active = 1;
			return &active_svcs[i];
		}
	}
	if (active_svc_count >= LAT_MAX_PROBED_SVCS)
		return NULL;
	struct active_svc_stats *st = &active_svcs[active_svc_count++];
	memset(st, 0, sizeof(*st));
	st->ip = ip;
	st->port = port;
	st->proto = proto;
	st->active = 1;
	return st;
}

static void *probe_worker_main(void *arg)
{
	(void)arg;
	for (;;) {
		uint64_t cycle_start_ns = lat_mono_ns();
		struct svc_key snap[LAT_MAX_PROBED_SVCS];
		uint32_t nsnap = 0;
		pthread_mutex_lock(&lat_lock);
		int stop = probe_stop_flag;
		unsigned iv_ms = probe_interval_ms;
		unsigned to_ms = probe_timeout_ms;
		int wake_fd = probe_wake_fd;
		nsnap = probe_target_count;
		if (nsnap > LAT_MAX_PROBED_SVCS) nsnap = LAT_MAX_PROBED_SVCS;
		if (nsnap > 0)
			memcpy(snap, probe_targets, nsnap * sizeof(snap[0]));
		pthread_mutex_unlock(&lat_lock);
		if (stop) break;
		/* Cap per-service timeout so one DOWN service never stalls the 1s heatmap cadence */
		unsigned eff_to_ms = to_ms;
		if (eff_to_ms > iv_ms / 2U && iv_ms >= 1000U)
			eff_to_ms = iv_ms / 2U;
		if (eff_to_ms < 200U) eff_to_ms = 200U;

		uint64_t slice_b[LAPIS_LAT_HIST_BUCKETS] = {0};
		int stopped_mid_cycle = 0;
		for (uint32_t i = 0; i < nsnap; i++) {
			pthread_mutex_lock(&lat_lock);
			int sflag = probe_stop_flag;
			pthread_mutex_unlock(&lat_lock);
			if (sflag) { stopped_mid_cycle = 1; break; }

			double rtt_ms = 0.0;
			int outcome = probe_single_service(snap[i].ip, snap[i].port, snap[i].proto, eff_to_ms, wake_fd, &rtt_ms);

			pthread_mutex_lock(&lat_lock);
			if (probe_stop_flag) {
				pthread_mutex_unlock(&lat_lock);
				stopped_mid_cycle = 1;
				break;
			}
			/* Only update stats if service is still in the active target snapshot */
			if (svc_in_list(probe_targets, probe_target_count, snap[i].ip, snap[i].port, snap[i].proto)) {
				struct active_svc_stats *st = find_or_add_svc_locked(snap[i].ip, snap[i].port, snap[i].proto);
				if (st) {
					st->requested++;
					if (outcome == PROBE_OK) {
						st->succeeded++;
						st->ring_ms[st->ring_head] = rtt_ms;
						st->ring_head = (st->ring_head + 1U) % LAT_SVC_SAMPLES_CAP;
						if (st->ring_count < LAT_SVC_SAMPLES_CAP)
							st->ring_count++;
						slice_b[lat_ms_to_bucket(rtt_ms)]++;
					} else if (outcome == PROBE_NO_REPLY) {
						st->no_reply++;
					}
				}
			}
			pthread_mutex_unlock(&lat_lock);
		}
		if (stopped_mid_cycle) break;

		if (nsnap > 0) {
			pthread_mutex_lock(&lat_lock);
			struct lat_slice *sl = &active_ring[active_head];
			sl->wall_s = lat_wall_s();
			memcpy(sl->b, slice_b, sizeof(slice_b));
			active_head = (active_head + 1U) % LAT_RING_CAP;
			if (active_count < LAT_RING_CAP)
				active_count++;
			pthread_mutex_unlock(&lat_lock);
		}

		/* Pace to exact interval_ms from cycle start; wake immediately on stop/reconfigure. */
		uint64_t next_cycle_ns = cycle_start_ns + (uint64_t)iv_ms * 1000000ULL;
		uint64_t now_ns = lat_mono_ns();
		if (next_cycle_ns <= now_ns)
			next_cycle_ns = now_ns + 50ULL * 1000000ULL;
		for (;;) {
			pthread_mutex_lock(&lat_lock);
			int sflag = probe_stop_flag;
			pthread_mutex_unlock(&lat_lock);
			if (sflag) return NULL;

			now_ns = lat_mono_ns();
			if (now_ns >= next_cycle_ns) break;
			uint64_t rem_ns = next_cycle_ns - now_ns;
			int rem_ms = (int)((rem_ns + 999999ULL) / 1000000ULL);
			if (rem_ms < 1) rem_ms = 1;

			if (wake_fd >= 0) {
				struct pollfd pfd = { .fd = wake_fd, .events = POLLIN, .revents = 0 };
				int prc = poll(&pfd, 1, rem_ms);
				if (prc < 0) {
					if (errno == EINTR) continue;
					break;
				}
				if (prc == 0) break;
				if (pfd.revents & POLLIN) {
					probe_wake_drain_fd(wake_fd);
					pthread_mutex_lock(&lat_lock);
					sflag = probe_stop_flag;
					pthread_mutex_unlock(&lat_lock);
					if (sflag) return NULL;
					break;
				}
				if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
					break;
			} else {
				int sleep_ms = rem_ms > 200 ? 200 : rem_ms;
				struct timespec ts = {
					.tv_sec = (time_t)(sleep_ms / 1000),
					.tv_nsec = (long)(sleep_ms % 1000) * 1000000L
				};
				if (nanosleep(&ts, NULL) < 0 && errno != EINTR) break;
			}
		}
	}
	return NULL;
}

static int probe_state_path(char *out, size_t out_sz)
{
	if (!config_path[0]) return -1;
	int n = snprintf(out, out_sz, "%s.probe", config_path);
	return (n <= 0 || (size_t)n >= out_sz) ? -1 : 0;
}

static int probe_save_persisted(int enabled, unsigned interval_ms, unsigned timeout_ms)
{
	char path[PATH_MAX];
	if (!config_path[0])
		return 0; /* Running store disabled */
	if (probe_state_path(path, sizeof(path)) != 0) {
		errno = ENAMETOOLONG;
		return -1;
	}
	if (ensure_parent_dir(path, 0750) != 0)
		return -1;

	char parent[PATH_MAX];
	const char *slash = strrchr(path, '/');
	const char *base = slash ? slash + 1 : path;
	if (!slash) strcpy(parent, ".");
	else if (slash == path) strcpy(parent, "/");
	else {
		size_t plen = (size_t)(slash - path);
		while (plen > 1 && path[plen - 1] == '/') plen--;
		if (plen >= sizeof(parent)) { errno = ENAMETOOLONG; return -1; }
		memcpy(parent, path, plen);
		parent[plen] = '\0';
	}
	int dirfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dirfd < 0) return -1;

	/* D08: Exclusive randomized temp file anchored at O_NOFOLLOW dirfd, checked write/fsync/rename/dir-fsync. */
	static const char alpha[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
	char tmp_base[NAME_MAX + 1] = "";
	int fd = -1;
	for (int attempt = 0; attempt < 64; attempt++) {
		unsigned char rnd[6];
		if (getentropy(rnd, sizeof(rnd)) != 0) {
			int saved = errno;
			close(dirfd);
			errno = saved;
			return -1;
		}
		char suffix[7];
		for (size_t i = 0; i < 6; i++) suffix[i] = alpha[rnd[i] % (sizeof(alpha) - 1)];
		suffix[6] = '\0';
		if (snprintf(tmp_base, sizeof(tmp_base), "%s.tmp.%s", base, suffix) >= (int)sizeof(tmp_base)) {
			close(dirfd);
			errno = ENAMETOOLONG;
			return -1;
		}
		fd = openat(dirfd, tmp_base, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd >= 0) break;
		if (errno != EEXIST) {
			int saved = errno;
			close(dirfd);
			errno = saved;
			return -1;
		}
	}
	if (fd < 0) { close(dirfd); errno = EEXIST; return -1; }

	char buf[160];
	int len = snprintf(buf, sizeof(buf),
	                   "version=1\nenabled=%d\ninterval_ms=%u\ntimeout_ms=%u\n",
	                   enabled ? 1 : 0, interval_ms, timeout_ms);
	if (len <= 0 || (size_t)len >= sizeof(buf)) {
		close(fd);
		(void)unlinkat(dirfd, tmp_base, 0);
		close(dirfd);
		errno = EINVAL;
		return -1;
	}

	size_t off = 0;
	while (off < (size_t)len) {
		ssize_t wn = write(fd, buf + off, (size_t)len - off);
		if (wn < 0 && errno == EINTR) continue;
		if (wn <= 0) {
			int saved = wn < 0 ? errno : EIO;
			close(fd);
			(void)unlinkat(dirfd, tmp_base, 0);
			close(dirfd);
			errno = saved;
			return -1;
		}
		off += (size_t)wn;
	}
	int sync_rc = fsync(fd);
	int saved = errno;
	int close_rc = close(fd);
	if (!sync_rc && close_rc) saved = errno;
	if (sync_rc || close_rc) {
		(void)unlinkat(dirfd, tmp_base, 0);
		close(dirfd);
		errno = saved ? saved : EIO;
		return -1;
	}
	if (renameat(dirfd, tmp_base, dirfd, base) != 0) {
		saved = errno;
		(void)unlinkat(dirfd, tmp_base, 0);
		close(dirfd);
		errno = saved;
		return -1;
	}
	if (fsync(dirfd) != 0) {
		saved = errno;
		close(dirfd);
		errno = saved;
		return -1;
	}
	close(dirfd);
	return 0;
}

static int latency_probe_apply(int enable, unsigned interval_ms, unsigned timeout_ms,
                               int persist, char *why, size_t why_sz)
{
	if (enable) {
		if (interval_ms == 0) interval_ms = 5000U;
		if (timeout_ms == 0) timeout_ms = 1500U;
		if (interval_ms < 1000U || interval_ms > 60000U) {
			snprintf(why, why_sz, "ERR probe interval must be 1000..60000 ms\n");
			return -1;
		}
		if (timeout_ms < 200U || timeout_ms > 5000U) {
			snprintf(why, why_sz, "ERR probe timeout must be 200..5000 ms\n");
			return -1;
		}
		latency_sync_targets_from_main();
		pthread_mutex_lock(&lat_lock);
		int prev_enabled = probe_enabled;
		unsigned prev_interval_ms = probe_interval_ms;
		unsigned prev_timeout_ms = probe_timeout_ms;
		probe_interval_ms = interval_ms;
		probe_timeout_ms = timeout_ms;
		probe_enabled = 1;
		int need_start = !probe_thread_running;
		if (need_start) {
			probe_stop_flag = 0;
			if (probe_wake_fd < 0)
				probe_wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			else
				probe_wake_drain_fd(probe_wake_fd);
		}
		int wake_fd = probe_wake_fd;
		pthread_mutex_unlock(&lat_lock);

		if (need_start) {
			if (pthread_create(&probe_thread, NULL, probe_worker_main, NULL) != 0) {
				pthread_mutex_lock(&lat_lock);
				probe_enabled = prev_enabled;
				probe_interval_ms = prev_interval_ms;
				probe_timeout_ms = prev_timeout_ms;
				if (probe_wake_fd >= 0) {
					close(probe_wake_fd);
					probe_wake_fd = -1;
				}
				pthread_mutex_unlock(&lat_lock);
				snprintf(why, why_sz, "ERR failed to start latency probe thread\n");
				return -1;
			}
			pthread_mutex_lock(&lat_lock);
			probe_thread_running = 1;
			pthread_mutex_unlock(&lat_lock);
		} else {
			probe_wake_signal_fd(wake_fd);
		}
		if (persist && probe_save_persisted(1, interval_ms, timeout_ms) != 0) {
			int saved_err = errno ? errno : EIO;
			/* B25: Roll back in-memory probe state (and newly started worker) on persist failure. */
			if (!prev_enabled) {
				latency_probe_stop();
				pthread_mutex_lock(&lat_lock);
				probe_interval_ms = prev_interval_ms;
				probe_timeout_ms = prev_timeout_ms;
				pthread_mutex_unlock(&lat_lock);
			} else {
				pthread_mutex_lock(&lat_lock);
				probe_enabled = prev_enabled;
				probe_interval_ms = prev_interval_ms;
				probe_timeout_ms = prev_timeout_ms;
				int wfd = probe_wake_fd;
				pthread_mutex_unlock(&lat_lock);
				probe_wake_signal_fd(wfd);
			}
			snprintf(why, why_sz, "ERR failed to persist active probe state (reverted): %s\n",
			         strerror(saved_err));
			return -1;
		}
		snprintf(why, why_sz, "OK active_probe=enabled interval_ms=%u timeout_ms=%u\n",
		         interval_ms, timeout_ms);
		return 0;
	}

	/* B25: Persist disabled state before mutating/stopping in-memory worker so persist
	 * failures never leave disk and memory out of sync. */
	if (persist) {
		pthread_mutex_lock(&lat_lock);
		unsigned iv = probe_interval_ms;
		unsigned to = probe_timeout_ms;
		pthread_mutex_unlock(&lat_lock);
		if (probe_save_persisted(0, iv, to) != 0) {
			int saved_err = errno ? errno : EIO;
			snprintf(why, why_sz, "ERR failed to persist disabled probe state (unchanged): %s\n",
			         strerror(saved_err));
			return -1;
		}
	}
	latency_probe_stop();
	snprintf(why, why_sz, "OK active_probe=disabled\n");
	return 0;
}

int latency_probe_configure(int enable, unsigned interval_ms, unsigned timeout_ms,
                            char *why, size_t why_sz)
{
	return latency_probe_apply(enable, interval_ms, timeout_ms, 1, why, why_sz);
}

void latency_probe_restore_persisted(void)
{
	char path[PATH_MAX];
	if (probe_state_path(path, sizeof(path)) != 0)
		return;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 4096) {
		close(fd);
		return;
	}

	char buf[256];
	ssize_t rn;
	do {
		rn = read(fd, buf, sizeof(buf) - 1U);
	} while (rn < 0 && errno == EINTR);
	close(fd);
	if (rn <= 0)
		return;
	buf[rn] = '\0';

	int en = 0;
	unsigned iv = 5000U;
	unsigned to = 1500U;
	char *saveptr = NULL;
	for (char *line = strtok_r(buf, "\r\n", &saveptr); line; line = strtok_r(NULL, "\r\n", &saveptr)) {
		if (!strncmp(line, "enabled=", 8)) {
			en = (line[8] == '1') ? 1 : 0;
		} else if (!strncmp(line, "interval_ms=", 12)) {
			char *end = NULL;
			unsigned long v = strtoul(line + 12, &end, 10);
			if (end && *end == '\0' && v >= 1000UL && v <= 60000UL)
				iv = (unsigned)v;
		} else if (!strncmp(line, "timeout_ms=", 11)) {
			char *end = NULL;
			unsigned long v = strtoul(line + 11, &end, 10);
			if (end && *end == '\0' && v >= 200UL && v <= 5000UL)
				to = (unsigned)v;
		}
	}

	pthread_mutex_lock(&lat_lock);
	probe_interval_ms = iv;
	probe_timeout_ms = to;
	pthread_mutex_unlock(&lat_lock);

	if (en) {
		char why[128] = {0};
		(void)latency_probe_apply(1, iv, to, 0, why, sizeof(why));
	}
}

void latency_probe_stop(void)
{
	int join_it = 0;
	int wake_fd = -1;
	pthread_mutex_lock(&lat_lock);
	probe_enabled = 0;
	if (probe_thread_running) {
		probe_stop_flag = 1;
		join_it = 1;
		wake_fd = probe_wake_fd;
	}
	pthread_mutex_unlock(&lat_lock);

	if (join_it) {
		probe_wake_signal_fd(wake_fd);
		pthread_join(probe_thread, NULL);
		pthread_mutex_lock(&lat_lock);
		probe_thread_running = 0;
		probe_stop_flag = 0;
		if (probe_wake_fd >= 0) {
			close(probe_wake_fd);
			probe_wake_fd = -1;
		}
		pthread_mutex_unlock(&lat_lock);
	}
}

void latency_probe_format_status(char *out, size_t out_sz)
{
	latency_sync_targets_from_main();
	pthread_mutex_lock(&lat_lock);
	int en = probe_enabled;
	unsigned iv = probe_interval_ms;
	unsigned to = probe_timeout_ms;
	uint32_t sc = active_svc_count;
	pthread_mutex_unlock(&lat_lock);
	snprintf(out, out_sz, "OK active_probe=%s interval_ms=%u timeout_ms=%u services=%u\n",
	         en ? "enabled" : "disabled", iv, to, sc);
}

void latency_format_summary(char *out, size_t out_sz)
{
	if (!out || out_sz < 64) return;
	latency_sync_targets_from_main();
	size_t used = 0;
	int trunc = 0;
	out[0] = '\0';

	pthread_mutex_lock(&lat_lock);
	/* Aggregate last 60 passive slices (~1 min rolling window) */
	uint64_t p_tot[LAPIS_LAT_HIST_BUCKETS] = {0};
	uint64_t p_samples = 0;
	uint32_t p_win = passive_count > 60U ? 60U : passive_count;
	uint32_t p_start = (passive_head + LAT_RING_CAP - p_win) % LAT_RING_CAP;
	for (uint32_t i = 0; i < p_win; i++) {
		const struct lat_slice *sl = &passive_ring[(p_start + i) % LAT_RING_CAP];
		for (unsigned b = 0; b < LAPIS_LAT_HIST_BUCKETS; b++) {
			p_tot[b] += sl->b[b];
			p_samples += sl->b[b];
		}
	}

	/* Aggregate active slices & success rates */
	uint64_t a_tot[LAPIS_LAT_HIST_BUCKETS] = {0};
	uint64_t a_samples = 0, a_req = 0, a_ok = 0;
	uint32_t a_win = active_count > 60U ? 60U : active_count;
	uint32_t a_start = (active_head + LAT_RING_CAP - a_win) % LAT_RING_CAP;
	for (uint32_t i = 0; i < a_win; i++) {
		const struct lat_slice *sl = &active_ring[(a_start + i) % LAT_RING_CAP];
		for (unsigned b = 0; b < LAPIS_LAT_HIST_BUCKETS; b++) {
			a_tot[b] += sl->b[b];
			a_samples += sl->b[b];
		}
	}
	for (uint32_t i = 0; i < active_svc_count; i++) {
		uint64_t verifiable = (active_svcs[i].requested >= active_svcs[i].no_reply)
		                          ? (active_svcs[i].requested - active_svcs[i].no_reply)
		                          : 0ULL;
		a_req += verifiable;
		a_ok += active_svcs[i].succeeded;
	}
	double a_sr = a_req > 0 ? (100.0 * (double)a_ok / (double)a_req) : 0.0;

	(void)lapis_appendf(out, out_sz, &used, &trunc,
	                    "OK passive_samples=%llu passive_p50_ms=%.2f passive_p95_ms=%.2f "
	                    "passive_p99_ms=%.2f passive_max_ms=%.2f "
	                    "active_enabled=%d active_interval_ms=%u active_timeout_ms=%u "
	                    "active_samples=%llu active_sr_pct=%.1f "
	                    "active_p50_ms=%.2f active_p95_ms=%.2f active_p99_ms=%.2f active_max_ms=%.2f\n",
	                    (unsigned long long)p_samples,
	                    hist_quantile_ms(p_tot, 0.50),
	                    hist_quantile_ms(p_tot, 0.95),
	                    hist_quantile_ms(p_tot, 0.99),
	                    hist_max_ms(p_tot),
	                    probe_enabled, probe_interval_ms, probe_timeout_ms,
	                    (unsigned long long)a_samples, a_sr,
	                    hist_quantile_ms(a_tot, 0.50),
	                    hist_quantile_ms(a_tot, 0.95),
	                    hist_quantile_ms(a_tot, 0.99),
	                    hist_max_ms(a_tot));

	for (uint32_t i = 0; i < active_svc_count && !trunc; i++) {
		const struct active_svc_stats *st = &active_svcs[i];
		if (!st->requested) continue;
		struct in_addr ia = { .s_addr = st->ip };
		char ipbuf[INET_ADDRSTRLEN] = "0.0.0.0";
		(void)inet_ntop(AF_INET, &ia, ipbuf, sizeof(ipbuf));
		uint64_t verifiable = (st->requested >= st->no_reply)
		                          ? (st->requested - st->no_reply)
		                          : 0ULL;
		double sr = 0.0;
		const char *status;
		if (verifiable == 0 && st->no_reply > 0) {
			status = "unverified";
			sr = 0.0;
		} else {
			sr = verifiable > 0 ? (100.0 * (double)st->succeeded / (double)verifiable) : 0.0;
			status = (sr >= 99.0) ? "up" : (sr >= 90.0 ? "degraded" : "down");
		}
		double p50 = exact_quantile_ms(st->ring_ms, st->ring_count, 0.50);
		double p95 = exact_quantile_ms(st->ring_ms, st->ring_count, 0.95);
		double p99 = exact_quantile_ms(st->ring_ms, st->ring_count, 0.99);
		double mx = exact_quantile_ms(st->ring_ms, st->ring_count, 1.00);
		(void)lapis_appendf(out, out_sz, &used, &trunc,
		                    "svc=%s:%u/%s status=%s sr_pct=%.1f p50_ms=%.2f p95_ms=%.2f "
		                    "p99_ms=%.2f max_ms=%.2f samples=%llu\n",
		                    ipbuf, (unsigned)st->port,
		                    st->proto == IPPROTO_TCP ? "tcp" : "udp",
		                    status, sr, p50, p95, p99, mx,
		                    (unsigned long long)st->succeeded);
	}
	pthread_mutex_unlock(&lat_lock);
}

void latency_format_history(const char *src, char *out, size_t out_sz)
{
	if (!out || out_sz < 32) return;
	int mode = 2; /* 0=passive, 1=active, 2=combined */
	if (src && !strcmp(src, "passive")) mode = 0;
	else if (src && !strcmp(src, "active")) mode = 1;

	size_t used = 0;
	int trunc = 0;
	out[0] = '\0';
	(void)lapis_appendf(out, out_sz, &used, &trunc, "OK source=%s\n",
	                    mode == 0 ? "passive" : (mode == 1 ? "active" : "combined"));

	pthread_mutex_lock(&lat_lock);
	if (mode == 0 || (mode == 2 && active_count == 0)) {
		uint32_t start = (passive_head + LAT_RING_CAP - passive_count) % LAT_RING_CAP;
		for (uint32_t i = 0; i < passive_count && !trunc; i++) {
			const struct lat_slice *sl = &passive_ring[(start + i) % LAT_RING_CAP];
			(void)lapis_appendf(out, out_sz, &used, &trunc,
			                    "t=%llu b=%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
			                    (unsigned long long)sl->wall_s,
			                    (unsigned long long)sl->b[0], (unsigned long long)sl->b[1],
			                    (unsigned long long)sl->b[2], (unsigned long long)sl->b[3],
			                    (unsigned long long)sl->b[4], (unsigned long long)sl->b[5],
			                    (unsigned long long)sl->b[6], (unsigned long long)sl->b[7],
			                    (unsigned long long)sl->b[8], (unsigned long long)sl->b[9]);
		}
	} else if (mode == 1 || (mode == 2 && passive_count == 0)) {
		uint32_t start = (active_head + LAT_RING_CAP - active_count) % LAT_RING_CAP;
		for (uint32_t i = 0; i < active_count && !trunc; i++) {
			const struct lat_slice *sl = &active_ring[(start + i) % LAT_RING_CAP];
			(void)lapis_appendf(out, out_sz, &used, &trunc,
			                    "t=%llu b=%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
			                    (unsigned long long)sl->wall_s,
			                    (unsigned long long)sl->b[0], (unsigned long long)sl->b[1],
			                    (unsigned long long)sl->b[2], (unsigned long long)sl->b[3],
			                    (unsigned long long)sl->b[4], (unsigned long long)sl->b[5],
			                    (unsigned long long)sl->b[6], (unsigned long long)sl->b[7],
			                    (unsigned long long)sl->b[8], (unsigned long long)sl->b[9]);
		}
	} else {
		/* Combined: chronological two-pointer merge preserving passive-only,
		 * active-only, and matching-timestamp slices (A08-13). */
		uint32_t pstart = (passive_head + LAT_RING_CAP - passive_count) % LAT_RING_CAP;
		uint32_t astart = (active_head + LAT_RING_CAP - active_count) % LAT_RING_CAP;
		uint32_t pi = 0, ai = 0;
		while ((pi < passive_count || ai < active_count) && !trunc) {
			uint64_t ts = 0;
			if (pi < passive_count && ai < active_count) {
				uint64_t pts = passive_ring[(pstart + pi) % LAT_RING_CAP].wall_s;
				uint64_t ats = active_ring[(astart + ai) % LAT_RING_CAP].wall_s;
				ts = pts <= ats ? pts : ats;
			} else if (pi < passive_count) {
				ts = passive_ring[(pstart + pi) % LAT_RING_CAP].wall_s;
			} else {
				ts = active_ring[(astart + ai) % LAT_RING_CAP].wall_s;
			}

			uint64_t comb[LAPIS_LAT_HIST_BUCKETS] = {0};
			while (pi < passive_count) {
				const struct lat_slice *psl = &passive_ring[(pstart + pi) % LAT_RING_CAP];
				if (psl->wall_s != ts) break;
				for (unsigned b = 0; b < LAPIS_LAT_HIST_BUCKETS; b++)
					comb[b] += psl->b[b];
				pi++;
			}
			while (ai < active_count) {
				const struct lat_slice *asl = &active_ring[(astart + ai) % LAT_RING_CAP];
				if (asl->wall_s != ts) break;
				for (unsigned b = 0; b < LAPIS_LAT_HIST_BUCKETS; b++)
					comb[b] += asl->b[b];
				ai++;
			}
			(void)lapis_appendf(out, out_sz, &used, &trunc,
			                    "t=%llu b=%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n",
			                    (unsigned long long)ts,
			                    (unsigned long long)comb[0], (unsigned long long)comb[1],
			                    (unsigned long long)comb[2], (unsigned long long)comb[3],
			                    (unsigned long long)comb[4], (unsigned long long)comb[5],
			                    (unsigned long long)comb[6], (unsigned long long)comb[7],
			                    (unsigned long long)comb[8], (unsigned long long)comb[9]);
		}
	}
	pthread_mutex_unlock(&lat_lock);
}

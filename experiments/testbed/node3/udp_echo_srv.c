/*
 * LAPIS Dual-Stack UDP Echo Target Daemon (C11 / POSIX / Linux epoll + recvmmsg/sendmmsg)
 *
 * Build (zero external dependencies):
 *   gcc -std=c11 -O2 -Wall -Wextra -Werror -o udp_echo_srv udp_echo_srv.c
 *
 * Usage:
 *   udp_echo_srv [--bind-v4 <ip>] [--bind-v6 <ipv6>] [--ports 9000,9001,9002]
 *                [--status-bind <ip:port|[ipv6]:port>] [--max-pkt 1472] [--batch 64]
 *
 * Strict binding invariant:
 *   Wildcard binds (0.0.0.0 and ::) are unconditionally rejected for both echo
 *   sockets and the optional HTTP status endpoint. IPv6 sockets enforce
 *   IPV6_V6ONLY=1 so IPv4 and IPv6 bindings remain strictly isolated.
 *
 * Packet truncation & partial-send semantics:
 *   - recvmmsg() is called with MSG_DONTWAIT | MSG_TRUNC so msg_len reflects the
 *     true datagram size even when it exceeds --max-pkt. Any datagram with
 *     (msg_flags & MSG_TRUNC) or (msg_len > max_pkt) increments `truncated` and
 *     is NOT echoed back.
 *   - sendmmsg() loops over partial batch completions and tracks per-message
 *     partial byte writes (`partial_sends`) and non-blocking transmit failures
 *     (`send_errors`) without blocking the epoll loop.
 *
 * JSON Status Schema (HTTP GET / or /status on --status-bind):
 *   {
 *     "service": "lapis_udp_echo_srv",
 *     "pid": <int>,
 *     "uptime_s": <float>,
 *     "bind_v4": "<ipv4|null>",
 *     "bind_v6": "<ipv6|null>",
 *     "max_pkt": <uint>,
 *     "totals": {
 *       "rx_packets": <u64>,
 *       "rx_bytes": <u64>,
 *       "tx_packets": <u64>,
 *       "tx_bytes": <u64>,
 *       "truncated": <u64>,
 *       "send_errors": <u64>,
 *       "partial_sends": <u64>
 *     },
 *     "ports": {
 *       "<port>": {
 *         "rx_packets": <u64>,
 *         "rx_bytes": <u64>,
 *         "tx_packets": <u64>,
 *         "tx_bytes": <u64>,
 *         "truncated": <u64>,
 *         "send_errors": <u64>,
 *         "partial_sends": <u64>
 *       }
 *     }
 *   }
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_PORTS           16
#define MAX_ECHO_SOCKS      (MAX_PORTS * 2)
#define MAX_EVENTS          64
#define MAX_DRAIN_BATCHES   32
#define MAX_WORKERS         64U
#define MAX_STATUS_CLIENTS  16
#define DEFAULT_MAX_PKT     1472U
#define MIN_MAX_PKT         64U
#define HARD_MAX_PKT        65507U
#define DEFAULT_BATCH       64U
#define HARD_MAX_BATCH      256U
#define STATUS_RESP_CAP     16384U
#define STATUS_IDLE_MS      2000

struct port_stats {
	uint16_t port;
	_Atomic uint64_t rx_packets;
	_Atomic uint64_t rx_bytes;
	_Atomic uint64_t tx_packets;
	_Atomic uint64_t tx_bytes;
	_Atomic uint64_t truncated;
	_Atomic uint64_t send_errors;
	_Atomic uint64_t partial_sends;
};

struct echo_sock {
	int fd;
	int family;
	size_t port_idx;
};

struct status_client {
	int fd;
	bool active;
	bool req_done;
	uint64_t deadline_ms;
	char req_buf[512];
	size_t req_len;
	char resp_buf[STATUS_RESP_CAP];
	size_t resp_len;
	size_t resp_off;
};

enum epoll_kind {
	EP_KIND_ECHO = 1,
	EP_KIND_STATUS_LISTEN = 2,
	EP_KIND_STATUS_CLIENT = 3,
};

struct epoll_tag {
	enum epoll_kind kind;
	size_t index;
};

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "signal handler requires lock-free atomic bool");
static _Atomic bool g_stop;
static _Atomic bool g_failed;

static void handle_signal(int signo)
{
	(void)signo;
	atomic_store_explicit(&g_stop, true, memory_order_relaxed);
}

static uint64_t mono_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void usage(const char *prog)
{
	fprintf(stderr,
	        "Usage: %s [options]\n"
	        "  --bind-v4 <ipv4>          Strict non-wildcard IPv4 VIP to bind\n"
	        "  --bind-v6 <ipv6>          Strict non-wildcard IPv6 VIP to bind\n"
	        "  --ports <p1,p2,...>       Comma-separated UDP ports (default: 9000,9001,9002)\n"
	        "  --status-bind <ip:port>   Optional strict OOB HTTP JSON status bind (e.g. 10.0.0.103:9100)\n"
	        "  --max-pkt <bytes>         Max accepted UDP payload size (%u..%u, default: %u)\n"
	        "  --batch <count>           recvmmsg/sendmmsg batch size (1..%u, default: %u)\n"
	        "  --workers <count>         UDP workers with per-worker sockets (1..%u, default: 1)\n"
	        "  --pin-cpus                Pin worker i to CPU (i %% nproc) to align with NIC RX queues\n"
	        "  -h, --help                Show this help\n",
	        prog, MIN_MAX_PKT, HARD_MAX_PKT, DEFAULT_MAX_PKT, HARD_MAX_BATCH, DEFAULT_BATCH, MAX_WORKERS);
}

static bool parse_u32_range(const char *s, uint32_t lo, uint32_t hi, uint32_t *out)
{
	if (!s || *s == '\0')
		return false;
	char *end = NULL;
	errno = 0;
	unsigned long v = strtoul(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0' || v < lo || v > hi)
		return false;
	*out = (uint32_t)v;
	return true;
}

static bool parse_ports(const char *arg, uint16_t *ports, size_t *count)
{
	if (!arg || *arg == '\0')
		return false;
	size_t n = 0;
	const char *p = arg;
	while (*p != '\0') {
		if (n >= MAX_PORTS) {
			fprintf(stderr, "error: too many ports (max %d)\n", MAX_PORTS);
			return false;
		}
		const char *comma = strchr(p, ',');
		size_t len = comma ? (size_t)(comma - p) : strlen(p);
		if (len == 0 || len >= 16)
			return false;
		char tok[16];
		memcpy(tok, p, len);
		tok[len] = '\0';
		uint32_t pv = 0;
		if (!parse_u32_range(tok, 1, 65535, &pv))
			return false;
		bool dup = false;
		for (size_t i = 0; i < n; i++) {
			if (ports[i] == (uint16_t)pv) {
				dup = true;
				break;
			}
		}
		if (!dup)
			ports[n++] = (uint16_t)pv;
		if (!comma)
			break;
		p = comma + 1;
	}
	if (n == 0)
		return false;
	*count = n;
	return true;
}

static bool parse_strict_v4(const char *ip, struct in_addr *out)
{
	if (inet_pton(AF_INET, ip, out) != 1)
		return false;
	if (out->s_addr == htonl(INADDR_ANY)) {
		fprintf(stderr, "error: wildcard IPv4 bind (%s) is forbidden\n", ip);
		return false;
	}
	return true;
}

static bool parse_strict_v6(const char *ip, struct in6_addr *out)
{
	if (inet_pton(AF_INET6, ip, out) != 1)
		return false;
	if (IN6_IS_ADDR_UNSPECIFIED(out)) {
		fprintf(stderr, "error: wildcard IPv6 bind (%s) is forbidden\n", ip);
		return false;
	}
	return true;
}

static bool parse_host_port(const char *spec, struct sockaddr_storage *ss, socklen_t *slen)
{
	if (!spec || *spec == '\0')
		return false;
	memset(ss, 0, sizeof(*ss));
	if (spec[0] == '[') {
		const char *rb = strchr(spec + 1, ']');
		if (!rb || rb[1] != ':')
			return false;
		size_t hlen = (size_t)(rb - (spec + 1));
		if (hlen == 0 || hlen >= INET6_ADDRSTRLEN)
			return false;
		char host[INET6_ADDRSTRLEN];
		memcpy(host, spec + 1, hlen);
		host[hlen] = '\0';
		uint32_t port = 0;
		if (!parse_u32_range(rb + 2, 1, 65535, &port))
			return false;
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons((uint16_t)port);
		if (!parse_strict_v6(host, &sin6->sin6_addr))
			return false;
		*slen = sizeof(*sin6);
		return true;
	}

	const char *colon = strrchr(spec, ':');
	if (!colon || colon == spec)
		return false;
	size_t hlen = (size_t)(colon - spec);
	if (hlen >= INET_ADDRSTRLEN)
		return false;
	char host[INET_ADDRSTRLEN];
	memcpy(host, spec, hlen);
	host[hlen] = '\0';
	uint32_t port = 0;
	if (!parse_u32_range(colon + 1, 1, 65535, &port))
		return false;
	struct sockaddr_in *sin = (struct sockaddr_in *)ss;
	sin->sin_family = AF_INET;
	sin->sin_port = htons((uint16_t)port);
	if (!parse_strict_v4(host, &sin->sin_addr))
		return false;
	*slen = sizeof(*sin);
	return true;
}

static void set_socket_buffer(int fd, int opt, const char *name, bool report)
{
	const int requested = 4 * 1024 * 1024;
	int actual = 0;
	socklen_t size = sizeof(actual);
	if (setsockopt(fd, SOL_SOCKET, opt, &requested, sizeof(requested)) != 0 ||
	    getsockopt(fd, SOL_SOCKET, opt, &actual, &size) != 0) {
		if (report) fprintf(stderr, "warning: %s: %s\n", name, strerror(errno));
	} else if (report && actual / 2 < requested) {
		fprintf(stderr, "warning: %s requested %d bytes, got %d bytes (excluding kernel bookkeeping)\n",
		        name, requested, actual / 2);
	}
}

static int open_udp_socket(int family, const void *addr_ptr, uint16_t port, bool reuse_port, bool report)
{
	int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		perror("socket(UDP)");
		return -1;
	}

	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (reuse_port && setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0) {
		perror("setsockopt(SO_REUSEPORT)");
		close(fd);
		return -1;
	}
	set_socket_buffer(fd, SO_RCVBUF, "SO_RCVBUF", report);
	set_socket_buffer(fd, SO_SNDBUF, "SO_SNDBUF", report);

	struct sockaddr_storage ss;
	socklen_t slen = 0;
	memset(&ss, 0, sizeof(ss));

	if (family == AF_INET) {
		struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
		sin->sin_family = AF_INET;
		sin->sin_port = htons(port);
		memcpy(&sin->sin_addr, addr_ptr, sizeof(struct in_addr));
		slen = sizeof(*sin);
	} else {
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
			perror("setsockopt(IPV6_V6ONLY)");
			close(fd);
			return -1;
		}
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons(port);
		memcpy(&sin6->sin6_addr, addr_ptr, sizeof(struct in6_addr));
		slen = sizeof(*sin6);
	}

	if (bind(fd, (const struct sockaddr *)&ss, slen) != 0) {
		fprintf(stderr, "error: bind UDP port %u failed: %s\n", port, strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

static int open_status_listener(const struct sockaddr_storage *ss, socklen_t slen)
{
	int fd = socket(ss->ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		perror("socket(status)");
		return -1;
	}
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (ss->ss_family == AF_INET6) {
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0) {
			perror("setsockopt(status IPV6_V6ONLY)");
			close(fd);
			return -1;
		}
	}
	if (bind(fd, (const struct sockaddr *)ss, slen) != 0) {
		perror("bind(status)");
		close(fd);
		return -1;
	}
	if (listen(fd, 32) != 0) {
		perror("listen(status)");
		close(fd);
		return -1;
	}
	return fd;
}

static size_t format_status_http(char *out, size_t cap,
                                 const char *bind_v4_str, const char *bind_v6_str,
                                 uint32_t max_pkt, uint64_t start_ms,
                                 const struct port_stats *stats, size_t n_ports)
{
	char body[STATUS_RESP_CAP - 512];
	size_t off = 0;

	uint64_t tot_rx_p = 0, tot_rx_b = 0, tot_tx_p = 0, tot_tx_b = 0;
	uint64_t tot_trunc = 0, tot_err = 0, tot_part = 0;

	struct {
		uint16_t port;
		uint64_t rx_p, rx_b, tx_p, tx_b, trunc, err, part;
	} snap[MAX_PORTS];

	for (size_t i = 0; i < n_ports; i++) {
		snap[i].port = stats[i].port;
		snap[i].rx_p = atomic_load_explicit(&stats[i].rx_packets, memory_order_relaxed);
		snap[i].rx_b = atomic_load_explicit(&stats[i].rx_bytes, memory_order_relaxed);
		snap[i].tx_p = atomic_load_explicit(&stats[i].tx_packets, memory_order_relaxed);
		snap[i].tx_b = atomic_load_explicit(&stats[i].tx_bytes, memory_order_relaxed);
		snap[i].trunc = atomic_load_explicit(&stats[i].truncated, memory_order_relaxed);
		snap[i].err = atomic_load_explicit(&stats[i].send_errors, memory_order_relaxed);
		snap[i].part = atomic_load_explicit(&stats[i].partial_sends, memory_order_relaxed);

		tot_rx_p += snap[i].rx_p;
		tot_rx_b += snap[i].rx_b;
		tot_tx_p += snap[i].tx_p;
		tot_tx_b += snap[i].tx_b;
		tot_trunc += snap[i].trunc;
		tot_err += snap[i].err;
		tot_part += snap[i].part;
	}

	uint64_t now = mono_ms();
	double uptime_s = (now >= start_ms) ? ((double)(now - start_ms) / 1000.0) : 0.0;

	int n = snprintf(body + off, sizeof(body) - off,
	                 "{"
	                 "\"service\":\"lapis_udp_echo_srv\","
	                 "\"pid\":%ld,"
	                 "\"uptime_s\":%.3f,"
	                 "\"bind_v4\":%s%s%s,"
	                 "\"bind_v6\":%s%s%s,"
	                 "\"max_pkt\":%u,"
	                 "\"totals\":{"
	                 "\"rx_packets\":%" PRIu64 ","
	                 "\"rx_bytes\":%" PRIu64 ","
	                 "\"tx_packets\":%" PRIu64 ","
	                 "\"tx_bytes\":%" PRIu64 ","
	                 "\"truncated\":%" PRIu64 ","
	                 "\"send_errors\":%" PRIu64 ","
	                 "\"partial_sends\":%" PRIu64
	                 "},"
	                 "\"ports\":{",
	                 (long)getpid(), uptime_s,
	                 bind_v4_str ? "\"" : "", bind_v4_str ? bind_v4_str : "null", bind_v4_str ? "\"" : "",
	                 bind_v6_str ? "\"" : "", bind_v6_str ? bind_v6_str : "null", bind_v6_str ? "\"" : "",
	                 max_pkt,
	                 tot_rx_p, tot_rx_b, tot_tx_p, tot_tx_b, tot_trunc, tot_err, tot_part);
	if (n < 0 || (size_t)n >= sizeof(body) - off)
		return 0;
	off += (size_t)n;

	for (size_t i = 0; i < n_ports; i++) {
		n = snprintf(body + off, sizeof(body) - off,
		             "%s\"%u\":{"
		             "\"rx_packets\":%" PRIu64 ","
		             "\"rx_bytes\":%" PRIu64 ","
		             "\"tx_packets\":%" PRIu64 ","
		             "\"tx_bytes\":%" PRIu64 ","
		             "\"truncated\":%" PRIu64 ","
		             "\"send_errors\":%" PRIu64 ","
		             "\"partial_sends\":%" PRIu64
		             "}",
		             (i > 0) ? "," : "", snap[i].port,
		             snap[i].rx_p, snap[i].rx_b, snap[i].tx_p, snap[i].tx_b,
		             snap[i].trunc, snap[i].err, snap[i].part);
		if (n < 0 || (size_t)n >= sizeof(body) - off)
			return 0;
		off += (size_t)n;
	}

	n = snprintf(body + off, sizeof(body) - off, "}}\n");
	if (n < 0 || (size_t)n >= sizeof(body) - off)
		return 0;
	off += (size_t)n;

	int hdr = snprintf(out, cap,
	                   "HTTP/1.1 200 OK\r\n"
	                   "Content-Type: application/json\r\n"
	                   "Cache-Control: no-store\r\n"
	                   "Content-Length: %zu\r\n"
	                   "Connection: close\r\n"
	                   "\r\n",
	                   off);
	if (hdr < 0 || (size_t)hdr + off >= cap)
		return 0;
	memcpy(out + hdr, body, off);
	return (size_t)hdr + off;
}

static void close_status_client(int epfd, struct status_client *c)
{
	if (!c->active)
		return;
	(void)epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
	close(c->fd);
	c->fd = -1;
	c->active = false;
	c->req_done = false;
	c->req_len = 0;
	c->resp_len = 0;
	c->resp_off = 0;
}

struct echo_buffers {
	uint32_t batch;
	uint32_t max_pkt;
	uint8_t *payloads;
	struct sockaddr_storage *addrs;
	struct iovec *rx_iov;
	struct iovec *tx_iov;
	struct mmsghdr *rx_msgs;
	struct mmsghdr *tx_msgs;
	uint32_t *tx_expected_len;
};

static bool alloc_echo_buffers(struct echo_buffers *b, uint32_t batch, uint32_t max_pkt)
{
	memset(b, 0, sizeof(*b));
	b->batch = batch;
	b->max_pkt = max_pkt;
	b->payloads = calloc(batch, max_pkt);
	b->addrs = calloc(batch, sizeof(*b->addrs));
	b->rx_iov = calloc(batch, sizeof(*b->rx_iov));
	b->tx_iov = calloc(batch, sizeof(*b->tx_iov));
	b->rx_msgs = calloc(batch, sizeof(*b->rx_msgs));
	b->tx_msgs = calloc(batch, sizeof(*b->tx_msgs));
	b->tx_expected_len = calloc(batch, sizeof(*b->tx_expected_len));
	return b->payloads && b->addrs && b->rx_iov && b->tx_iov &&
	       b->rx_msgs && b->tx_msgs && b->tx_expected_len;
}

static void free_echo_buffers(struct echo_buffers *b)
{
	free(b->payloads);
	free(b->addrs);
	free(b->rx_iov);
	free(b->tx_iov);
	free(b->rx_msgs);
	free(b->tx_msgs);
	free(b->tx_expected_len);
}

static void drain_echo_socket(const struct echo_sock *sock, struct port_stats *st,
                              struct echo_buffers *b)
{
	for (unsigned batch = 0; batch < MAX_DRAIN_BATCHES && !g_stop; batch++) {
		for (uint32_t i = 0; i < b->batch; i++) {
			memset(&b->rx_msgs[i], 0, sizeof(b->rx_msgs[i]));
			b->rx_iov[i].iov_base = b->payloads + ((size_t)i * b->max_pkt);
			b->rx_iov[i].iov_len = b->max_pkt;
			b->rx_msgs[i].msg_hdr.msg_name = &b->addrs[i];
			b->rx_msgs[i].msg_hdr.msg_namelen = sizeof(b->addrs[i]);
			b->rx_msgs[i].msg_hdr.msg_iov = &b->rx_iov[i];
			b->rx_msgs[i].msg_hdr.msg_iovlen = 1;
		}

		int r = recvmmsg(sock->fd, b->rx_msgs, b->batch, MSG_DONTWAIT | MSG_TRUNC, NULL);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			break;
		}
		if (r == 0)
			break;

		uint32_t tx_cnt = 0;
		uint64_t rx_pkts = 0;
		uint64_t rx_bytes = 0;
		uint64_t trunc_cnt = 0;

		for (int i = 0; i < r; i++) {
			unsigned int len = b->rx_msgs[i].msg_len;
			int flags = b->rx_msgs[i].msg_hdr.msg_flags;
			rx_pkts++;
			if ((flags & MSG_TRUNC) != 0 || len > b->max_pkt) {
				trunc_cnt++;
				rx_bytes += (len > b->max_pkt) ? b->max_pkt : len;
				continue;
			}
			rx_bytes += len;

			memset(&b->tx_msgs[tx_cnt], 0, sizeof(b->tx_msgs[tx_cnt]));
			b->tx_iov[tx_cnt].iov_base = b->payloads + ((size_t)i * b->max_pkt);
			b->tx_iov[tx_cnt].iov_len = len;
			b->tx_msgs[tx_cnt].msg_hdr.msg_name = b->rx_msgs[i].msg_hdr.msg_name;
			b->tx_msgs[tx_cnt].msg_hdr.msg_namelen = b->rx_msgs[i].msg_hdr.msg_namelen;
			b->tx_msgs[tx_cnt].msg_hdr.msg_iov = &b->tx_iov[tx_cnt];
			b->tx_msgs[tx_cnt].msg_hdr.msg_iovlen = 1;
			b->tx_expected_len[tx_cnt] = len;
			tx_cnt++;
		}

		atomic_fetch_add_explicit(&st->rx_packets, rx_pkts, memory_order_relaxed);
		atomic_fetch_add_explicit(&st->rx_bytes, rx_bytes, memory_order_relaxed);
		if (trunc_cnt > 0)
			atomic_fetch_add_explicit(&st->truncated, trunc_cnt, memory_order_relaxed);

		uint32_t sent = 0;
		uint64_t tx_pkts = 0;
		uint64_t tx_bytes = 0;
		uint64_t send_errs = 0;
		uint64_t partial_cnt = 0;

		while (sent < tx_cnt) {
			int s = sendmmsg(sock->fd, &b->tx_msgs[sent], tx_cnt - sent, MSG_DONTWAIT);
			if (s < 0) {
				if (errno == EINTR)
					continue;
				send_errs += (uint64_t)(tx_cnt - sent);
				break;
			}
			if (s == 0) {
				send_errs += (uint64_t)(tx_cnt - sent);
				break;
			}
			for (int k = 0; k < s; k++) {
				uint32_t idx = sent + (uint32_t)k;
				unsigned int wrote = b->tx_msgs[idx].msg_len;
				tx_pkts++;
				tx_bytes += wrote;
				if (wrote != b->tx_expected_len[idx])
					partial_cnt++;
			}
			sent += (uint32_t)s;
		}

		if (tx_pkts > 0)
			atomic_fetch_add_explicit(&st->tx_packets, tx_pkts, memory_order_relaxed);
		if (tx_bytes > 0)
			atomic_fetch_add_explicit(&st->tx_bytes, tx_bytes, memory_order_relaxed);
		if (send_errs > 0)
			atomic_fetch_add_explicit(&st->send_errors, send_errs, memory_order_relaxed);
		if (partial_cnt > 0)
			atomic_fetch_add_explicit(&st->partial_sends, partial_cnt, memory_order_relaxed);

		if ((uint32_t)r < b->batch)
			break;
	}
}

struct echo_worker {
	pthread_t thread;
	uint32_t worker_idx;
	bool pin_cpus;
	int epfd;
	size_t n_socks;
	struct echo_sock sockets[MAX_ECHO_SOCKS];
	struct epoll_tag tags[MAX_ECHO_SOCKS];
	struct echo_buffers buffers;
	struct port_stats *stats;
};

static void pin_current_thread_cpu(uint32_t worker_idx)
{
	long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	if (ncpu <= 0)
		return;
	int cpu = (int)(worker_idx % (uint32_t)ncpu);
	cpu_set_t mask;
	CPU_ZERO(&mask);
	CPU_SET(cpu, &mask);
	int err = pthread_setaffinity_np(pthread_self(), sizeof(mask), &mask);
	if (err != 0)
		fprintf(stderr, "warning: pthread_setaffinity_np(worker=%u, cpu=%d): %s\n",
		        worker_idx, cpu, strerror(err));
}

static bool add_echo_listener(struct echo_worker *worker, int family, const void *address,
                              uint16_t port, size_t index, bool reuse_port, bool report)
{
	const size_t sock_index = worker->n_socks;
	int fd = open_udp_socket(family, address, port, reuse_port, report && index == 0);
	if (fd < 0)
		return false;
	worker->sockets[sock_index] = (struct echo_sock){.fd = fd, .family = family, .port_idx = index};
	worker->tags[sock_index] = (struct epoll_tag){.kind = EP_KIND_ECHO, .index = sock_index};
	struct epoll_event event = {.events = EPOLLIN, .data.ptr = &worker->tags[sock_index]};
	if (epoll_ctl(worker->epfd, EPOLL_CTL_ADD, fd, &event) != 0) {
		perror("epoll_ctl(ADD UDP)");
		close(fd);
		return false;
	}
	worker->n_socks++;
	return true;
}

static void *run_echo_worker(void *opaque)
{
	struct echo_worker *worker = opaque;
	if (worker->pin_cpus)
		pin_current_thread_cpu(worker->worker_idx);
	struct epoll_event events[MAX_EVENTS];
	while (!g_stop) {
		int n = epoll_wait(worker->epfd, events, MAX_EVENTS, 250);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			perror("UDP worker epoll_wait");
			g_failed = true;
			g_stop = true;
			break;
		}
		for (int i = 0; i < n && !g_stop; i++) {
			const struct epoll_tag *tag = events[i].data.ptr;
			const struct echo_sock *sock = &worker->sockets[tag->index];
			drain_echo_socket(sock, &worker->stats[sock->port_idx], &worker->buffers);
		}
	}
	return NULL;
}

int main(int argc, char **argv)
{
	const char *bind_v4_str = NULL;
	const char *bind_v6_str = NULL;
	const char *ports_str = "9000,9001,9002";
	const char *status_bind_str = NULL;
	uint32_t max_pkt = DEFAULT_MAX_PKT;
	uint32_t batch = DEFAULT_BATCH;
	uint32_t n_workers = 1;
	bool pin_cpus = false;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--bind-v4") == 0 && i + 1 < argc) {
			bind_v4_str = argv[++i];
		} else if (strcmp(argv[i], "--bind-v6") == 0 && i + 1 < argc) {
			bind_v6_str = argv[++i];
		} else if (strcmp(argv[i], "--ports") == 0 && i + 1 < argc) {
			ports_str = argv[++i];
		} else if (strcmp(argv[i], "--status-bind") == 0 && i + 1 < argc) {
			status_bind_str = argv[++i];
		} else if (strcmp(argv[i], "--max-pkt") == 0 && i + 1 < argc) {
			if (!parse_u32_range(argv[++i], MIN_MAX_PKT, HARD_MAX_PKT, &max_pkt)) {
				fprintf(stderr, "error: invalid --max-pkt (range %u..%u)\n", MIN_MAX_PKT, HARD_MAX_PKT);
				return 2;
			}
		} else if (strcmp(argv[i], "--batch") == 0 && i + 1 < argc) {
			if (!parse_u32_range(argv[++i], 1, HARD_MAX_BATCH, &batch)) {
				fprintf(stderr, "error: invalid --batch (range 1..%u)\n", HARD_MAX_BATCH);
				return 2;
			}
		} else if (strcmp(argv[i], "--workers") == 0 && i + 1 < argc) {
			if (!parse_u32_range(argv[++i], 1, MAX_WORKERS, &n_workers)) {
				fprintf(stderr, "error: invalid --workers (range 1..%u)\n", MAX_WORKERS);
				return 2;
			}
		} else if (strcmp(argv[i], "--pin-cpus") == 0) {
			pin_cpus = true;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "error: unknown or incomplete argument: %s\n", argv[i]);
			usage(argv[0]);
			return 2;
		}
	}

	if (!bind_v4_str && !bind_v6_str) {
		fprintf(stderr, "error: at least one of --bind-v4 or --bind-v6 is required\n");
		return 2;
	}

	struct in_addr v4_addr;
	struct in6_addr v6_addr;
	if (bind_v4_str && !parse_strict_v4(bind_v4_str, &v4_addr)) {
		fprintf(stderr, "error: invalid --bind-v4: %s\n", bind_v4_str);
		return 2;
	}
	if (bind_v6_str && !parse_strict_v6(bind_v6_str, &v6_addr)) {
		fprintf(stderr, "error: invalid --bind-v6: %s\n", bind_v6_str);
		return 2;
	}

	uint16_t ports[MAX_PORTS];
	size_t n_ports = 0;
	if (!parse_ports(ports_str, ports, &n_ports)) {
		fprintf(stderr, "error: invalid --ports: %s\n", ports_str);
		return 2;
	}

	struct sockaddr_storage status_ss;
	socklen_t status_slen = 0;
	if (status_bind_str && !parse_host_port(status_bind_str, &status_ss, &status_slen)) {
		fprintf(stderr, "error: invalid --status-bind: %s\n", status_bind_str);
		return 2;
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handle_signal;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGINT, &sa, NULL);
	(void)sigaction(SIGTERM, &sa, NULL);
	(void)signal(SIGPIPE, SIG_IGN);

	struct port_stats stats[MAX_PORTS];
	memset(stats, 0, sizeof(stats));
	for (size_t i = 0; i < n_ports; i++) {
		stats[i].port = ports[i];
		atomic_init(&stats[i].rx_packets, 0);
		atomic_init(&stats[i].rx_bytes, 0);
		atomic_init(&stats[i].tx_packets, 0);
		atomic_init(&stats[i].tx_bytes, 0);
		atomic_init(&stats[i].truncated, 0);
		atomic_init(&stats[i].send_errors, 0);
		atomic_init(&stats[i].partial_sends, 0);
	}

	struct echo_worker *workers = calloc(n_workers, sizeof(*workers));
	if (!workers) { perror("allocate UDP workers"); return 1; }
	for (uint32_t i = 0; i < n_workers; i++) workers[i].epfd = -1;
	uint32_t started = 0;
	int epfd = -1;
	int status_listen_fd = -1;
	struct epoll_tag status_listen_tag = { .kind = EP_KIND_STATUS_LISTEN, .index = 0 };
	struct status_client clients[MAX_STATUS_CLIENTS];
	struct epoll_tag client_tags[MAX_STATUS_CLIENTS];
	memset(clients, 0, sizeof(clients));
	for (size_t i = 0; i < MAX_STATUS_CLIENTS; i++) {
		clients[i].fd = -1;
		client_tags[i].kind = EP_KIND_STATUS_CLIENT;
		client_tags[i].index = i;
	}

	int rc = 1;
	for (uint32_t i = 0; i < n_workers; i++) {
		struct echo_worker *worker = &workers[i];
		worker->worker_idx = i;
		worker->pin_cpus = pin_cpus;
		worker->stats = stats;
		worker->epfd = epoll_create1(EPOLL_CLOEXEC);
		if (worker->epfd < 0) { perror("epoll_create1"); goto cleanup; }
		if (!alloc_echo_buffers(&worker->buffers, batch, max_pkt)) {
			fprintf(stderr, "error: out of memory allocating echo buffers\n");
			goto cleanup;
		}
		for (size_t port = 0; port < n_ports; port++) {
			if (bind_v4_str && !add_echo_listener(worker, AF_INET, &v4_addr, ports[port], port,
			                                     n_workers > 1, i == 0))
				goto cleanup;
			if (bind_v6_str && !add_echo_listener(worker, AF_INET6, &v6_addr, ports[port], port,
			                                     n_workers > 1, i == 0))
				goto cleanup;
		}
	}
	epfd = workers[0].epfd;
	for (uint32_t i = 1; i < n_workers; i++) {
		int err = pthread_create(&workers[i].thread, NULL, run_echo_worker, &workers[i]);
		if (err) {
			fprintf(stderr, "pthread_create: %s\n", strerror(err));
			goto cleanup;
		}
		started++;
	}

	if (status_bind_str) {
		status_listen_fd = open_status_listener(&status_ss, status_slen);
		if (status_listen_fd < 0)
			goto cleanup;
		struct epoll_event ev = { .events = EPOLLIN, .data.ptr = &status_listen_tag };
		if (epoll_ctl(epfd, EPOLL_CTL_ADD, status_listen_fd, &ev) != 0) {
			perror("epoll_ctl(ADD status)");
			goto cleanup;
		}
	}

	if (pin_cpus)
		pin_current_thread_cpu(0);
	uint64_t start_ms = mono_ms();
	fprintf(stderr,
	        "udp_echo_srv ready pid=%ld v4=%s v6=%s ports=%s status=%s max_pkt=%u batch=%u workers=%u pin_cpus=%u\n",
	        (long)getpid(),
	        bind_v4_str ? bind_v4_str : "none",
	        bind_v6_str ? bind_v6_str : "none",
	        ports_str,
	        status_bind_str ? status_bind_str : "none",
	        max_pkt, batch, n_workers, pin_cpus ? 1U : 0U);
	fflush(stderr);

	struct epoll_event events[MAX_EVENTS];
	while (!g_stop) {
		int nev = epoll_wait(epfd, events, MAX_EVENTS, 250);
		if (nev < 0) {
			if (errno == EINTR)
				continue;
			perror("epoll_wait");
			goto cleanup;
		}
		uint64_t now = mono_ms();

		for (int i = 0; i < nev; i++) {
			struct epoll_tag *tag = (struct epoll_tag *)events[i].data.ptr;
			if (!tag)
				continue;

			if (tag->kind == EP_KIND_ECHO) {
				const struct echo_sock *es = &workers[0].sockets[tag->index];
				drain_echo_socket(es, &stats[es->port_idx], &workers[0].buffers);
			} else if (tag->kind == EP_KIND_STATUS_LISTEN) {
				for (;;) {
					int cfd = accept4(status_listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
					if (cfd < 0) {
						if (errno == EINTR)
							continue;
						break;
					}
					size_t slot = MAX_STATUS_CLIENTS;
					for (size_t k = 0; k < MAX_STATUS_CLIENTS; k++) {
						if (!clients[k].active) {
							slot = k;
							break;
						}
					}
					if (slot == MAX_STATUS_CLIENTS) {
						close(cfd);
						continue;
					}
					struct status_client *c = &clients[slot];
					c->fd = cfd;
					c->active = true;
					c->req_done = false;
					c->req_len = 0;
					c->resp_len = 0;
					c->resp_off = 0;
					c->deadline_ms = now + STATUS_IDLE_MS;
					struct epoll_event cev = {
						.events = EPOLLIN | EPOLLERR | EPOLLHUP,
						.data.ptr = &client_tags[slot],
					};
					if (epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &cev) != 0) {
						close(cfd);
						c->fd = -1;
						c->active = false;
					}
				}
			} else if (tag->kind == EP_KIND_STATUS_CLIENT) {
				struct status_client *c = &clients[tag->index];
				if (!c->active)
					continue;
				if ((events[i].events & (EPOLLERR | EPOLLHUP)) != 0) {
					close_status_client(epfd, c);
					continue;
				}
				if (!c->req_done && (events[i].events & EPOLLIN) != 0) {
					ssize_t nr = recv(c->fd, c->req_buf + c->req_len,
					                  sizeof(c->req_buf) - 1 - c->req_len, MSG_DONTWAIT);
					if (nr < 0) {
						if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
							close_status_client(epfd, c);
						continue;
					}
					if (nr == 0) {
						close_status_client(epfd, c);
						continue;
					}
					c->req_len += (size_t)nr;
					c->req_buf[c->req_len] = '\0';
					if (strstr(c->req_buf, "\r\n\r\n") != NULL ||
					    strstr(c->req_buf, "\n\n") != NULL ||
					    c->req_len >= sizeof(c->req_buf) - 1) {
						c->req_done = true;
						c->resp_len = format_status_http(
						    c->resp_buf, sizeof(c->resp_buf),
						    bind_v4_str, bind_v6_str, max_pkt, start_ms,
						    stats, n_ports);
						c->resp_off = 0;
						if (c->resp_len == 0) {
							close_status_client(epfd, c);
							continue;
						}
						struct epoll_event wev = {
							.events = EPOLLOUT | EPOLLERR | EPOLLHUP,
							.data.ptr = &client_tags[tag->index],
						};
						if (epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &wev) != 0) {
							close_status_client(epfd, c);
							continue;
						}
					}
				}
				if (c->req_done && (events[i].events & EPOLLOUT) != 0) {
					while (c->resp_off < c->resp_len) {
						ssize_t nw = send(c->fd, c->resp_buf + c->resp_off,
						                  c->resp_len - c->resp_off, MSG_DONTWAIT | MSG_NOSIGNAL);
						if (nw < 0) {
							if (errno == EINTR)
								continue;
							if (errno == EAGAIN || errno == EWOULDBLOCK)
								break;
							close_status_client(epfd, c);
							break;
						}
						if (nw == 0) {
							close_status_client(epfd, c);
							break;
						}
						c->resp_off += (size_t)nw;
					}
					if (c->active && c->resp_off >= c->resp_len)
						close_status_client(epfd, c);
				}
			}
		}

		for (size_t k = 0; k < MAX_STATUS_CLIENTS; k++) {
			if (clients[k].active && now >= clients[k].deadline_ms)
				close_status_client(epfd, &clients[k]);
		}
	}

	rc = g_failed ? 1 : 0;
cleanup:
	g_stop = true;
	for (uint32_t i = 1; i <= started; i++)
		pthread_join(workers[i].thread, NULL);
	for (size_t k = 0; k < MAX_STATUS_CLIENTS; k++)
		close_status_client(epfd, &clients[k]);
	if (status_listen_fd >= 0)
		close(status_listen_fd);
	for (uint32_t i = 0; i < n_workers; i++) {
		struct echo_worker *worker = &workers[i];
		for (size_t j = 0; j < worker->n_socks; j++)
			close(worker->sockets[j].fd);
		if (worker->epfd >= 0)
			close(worker->epfd);
		free_echo_buffers(&worker->buffers);
	}
	free(workers);
	return rc;
}

#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>
#include "daemon_state.h"
#include "confirm_probe.h"

enum { TOKEN_BYTES = 16, TOKEN_HEX = 2 * TOKEN_BYTES, PROBE_TIMEOUT_MS = 250, LAPIS_CONFIRM_ALLOW_MAX = 16 };
struct probe_peer {
	int fd;
	__u32 source;
	__u64 deadline;
	size_t used;
	char received[TOKEN_HEX + 1];
};
struct allow_cidr {
	__u32 net;
	__u32 mask;
};
static struct sockaddr_in endpoint;
static int enabled, listener = -1, verified;
static __u16 bound_port;
static struct allow_cidr allowed_list[LAPIS_CONFIRM_ALLOW_MAX];
static unsigned allowed_count;
static __u32 active_net, active_mask;
static int active_use_list;
static __u64 transaction, until;
static char address[INET_ADDRSTRLEN], token[TOKEN_HEX + 1];
static struct probe_peer peers[LAPIS_CONFIRM_PEERS];
static nfds_t peer_count;

static void secure_zero(void *ptr, size_t len)
{
	if (!ptr || !len) return;
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
	explicit_bzero(ptr, len);
#else
	volatile unsigned char *p = (volatile unsigned char *)ptr;
	while (len--) *p++ = 0;
	__asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

/* Constant-time byte comparison with volatile reads and compiler barrier (A17-6). */
static int ct_memeq(const void *a, const void *b, size_t len)
{
	const volatile unsigned char *pa = (const volatile unsigned char *)a;
	const volatile unsigned char *pb = (const volatile unsigned char *)b;
	volatile unsigned char diff = 0;
	for (size_t i = 0; i < len; i++)
		diff = (unsigned char)(diff | (unsigned char)(pa[i] ^ pb[i]));
	__asm__ __volatile__("" : "+r"(diff) : : "memory");
	return diff == 0;
}

static int is_loopback_v4(__u32 addr)
{
	return (ntohl(addr) >> 24) == 127;
}

int confirm_probe_configure(const char *spec)
{
	if (!spec) return 0;
	const char *colon = strchr(spec, ':');
	if (!colon || colon == spec || (size_t)(colon - spec) >= sizeof(address)) return -EINVAL;
	char addr[INET_ADDRSTRLEN];
	snprintf(addr, sizeof(addr), "%.*s", (int)(colon - spec), spec);
	unsigned port = parse_positive_decimal(colon + 1, 65535);
	__u32 ip;
	if (!parse_ip(addr, &ip) && ip && (port || !strcmp(colon + 1, "0"))) {
		__u8 first = ntohl(ip) >> 24;
		if (!first || first >= 224) return -EINVAL;
		confirm_probe_stop();
		memcpy(address, addr, sizeof(address));
		endpoint.sin_family = AF_INET;
		endpoint.sin_addr.s_addr = ip;
		endpoint.sin_port = htons(port);
		enabled = 1;
		return 0;
	}
	return -EINVAL;
}

static int parse_allow_cidr(const char *cidr, struct allow_cidr *out)
{
	const char *slash = strchr(cidr, '/');
	size_t len = slash ? (size_t)(slash - cidr) : strlen(cidr);
	char addr[INET_ADDRSTRLEN];
	if (!len || len >= sizeof(addr)) return -EINVAL;
	memcpy(addr, cidr, len);
	addr[len] = '\0';
	unsigned prefix = slash ? parse_positive_decimal(slash + 1, 32) : 32;
	__u32 ip;
	if (!prefix || parse_ip(addr, &ip) || !ip) return -EINVAL;
	__u32 mask = htonl(~0U << (32 - prefix));
	*out = (struct allow_cidr){.net = ip & mask, .mask = mask};
	return 0;
}

int confirm_probe_allow(const char *cidr)
{
	if (!cidr) return 0;
	if (!enabled) return -EINVAL;
	if (!cidr[0]) return -EINVAL;
	/* Stage parsed entries first so invalid input never mutates allowed_list partially (A07-9). */
	struct allow_cidr staged[LAPIS_CONFIRM_ALLOW_MAX];
	unsigned staged_count = 0;
	if (!strchr(cidr, ',')) {
		if (allowed_count >= LAPIS_CONFIRM_ALLOW_MAX) return -ENOSPC;
		int rc = parse_allow_cidr(cidr, &staged[0]);
		if (rc) return rc;
		allowed_list[allowed_count++] = staged[0];
		return 0;
	}
	size_t clen = strlen(cidr);
	if (cidr[0] == ',' || cidr[clen - 1] == ',' || strstr(cidr, ",,"))
		return -EINVAL;
	char copy[512];
	if (snprintf(copy, sizeof(copy), "%s", cidr) >= (int)sizeof(copy)) return -EINVAL;
	char *cursor = NULL;
	for (char *tok = strtok_r(copy, ",", &cursor); tok; tok = strtok_r(NULL, ",", &cursor)) {
		if (allowed_count + staged_count >= LAPIS_CONFIRM_ALLOW_MAX) return -ENOSPC;
		int rc = parse_allow_cidr(tok, &staged[staged_count]);
		if (rc) return rc;
		staged_count++;
	}
	if (!staged_count) return -EINVAL;
	for (unsigned i = 0; i < staged_count; i++)
		allowed_list[allowed_count++] = staged[i];
	return 0;
}

int confirm_probe_has_allowlist(void) { return allowed_count > 0; }

int confirm_probe_copy_allowlist(__u32 *net_out, __u32 *mask_out, unsigned capacity)
{
	if (allowed_count > capacity)
		return -ENOSPC;
	if (allowed_count && (!net_out || !mask_out))
		return -EINVAL;
	for (unsigned i = 0; i < allowed_count; i++) {
		net_out[i] = allowed_list[i].net;
		mask_out[i] = allowed_list[i].mask;
	}
	return (int)allowed_count;
}

int confirm_probe_enabled(void) { return enabled; }
int confirm_probe_is_loopback(void) { return enabled && is_loopback_v4(endpoint.sin_addr.s_addr); }

int confirm_probe_endpoint(__u32 *ip_out, __u16 *port_out)
{
	if (!enabled) return 0;
	if (ip_out) *ip_out = endpoint.sin_addr.s_addr;
	if (port_out) *port_out = bound_port ? bound_port : ntohs(endpoint.sin_port);
	return 1;
}

static void close_peer(nfds_t index)
{
	close(peers[index].fd);
	secure_zero(peers[index].received, sizeof(peers[index].received));
	peer_count--;
	if (index < peer_count)
		peers[index] = peers[peer_count];
	secure_zero(&peers[peer_count], sizeof(peers[peer_count]));
}

static void close_listener(void)
{
	if (listener >= 0) {
		close(listener);
		listener = -1;
	}
}

void confirm_probe_stop(void)
{
	while (peer_count) close_peer(peer_count - 1);
	close_listener();
	secure_zero(token, sizeof(token));
	bound_port = 0;
	transaction = until = 0;
	verified = 0;
}

int confirm_probe_start(__u64 tx_id, __u64 deadline, unsigned ifindex, __u32 mgmt_src)
{
	if (!enabled) return 0;
	confirm_probe_stop();
	if (!tx_id || deadline <= boot_ns()) return -EINVAL;
	if (ifindex && is_loopback_v4(endpoint.sin_addr.s_addr)) return -EINVAL;
	active_use_list = allowed_count > 0;
	active_mask = 0;
	active_net = 0;
	if (!active_use_list && mgmt_src) {
		active_net = mgmt_src;
		active_mask = ~0U;
	}
	if (!active_use_list && !active_mask && is_loopback_v4(endpoint.sin_addr.s_addr)) {
		active_net = htonl(127U << 24);
		active_mask = htonl(255U << 24);
	}
	if (!active_use_list && !active_mask) return -EACCES;
	unsigned char random[TOKEN_BYTES];
	size_t off = 0;
	while (off < sizeof(random)) {
		ssize_t n = getrandom(random + off, sizeof(random) - off, 0);
		if (n < 0) {
			if (errno == EINTR) continue;
			int rc = -errno;
			secure_zero(random, sizeof(random));
			return rc;
		}
		if (n == 0) {
			secure_zero(random, sizeof(random));
			return -EIO;
		}
		off += (size_t)n;
	}
	unsigned char nonzero = 0;
	for (unsigned i = 0; i < sizeof(random); i++) nonzero |= random[i];
	if (!nonzero) {
		secure_zero(random, sizeof(random));
		return -EIO;
	}
	for (unsigned i = 0; i < sizeof(random); i++) snprintf(token + 2 * i, 3, "%02x", random[i]);
	secure_zero(random, sizeof(random));
	int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (sock < 0) {
		int rc = -errno;
		secure_zero(token, sizeof(token));
		return rc;
	}
	const int one = 1;
	struct sockaddr_in bound = {};
	socklen_t blen = sizeof(bound);
	if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    (ifindex && setsockopt(sock, SOL_SOCKET, SO_BINDTOIFINDEX, &ifindex, sizeof(ifindex))) ||
	    bind(sock, (struct sockaddr *)&endpoint, sizeof(endpoint)) || listen(sock, 128) ||
	    getsockname(sock, (struct sockaddr *)&bound, &blen)) {
		int rc = -errno;
		close(sock);
		secure_zero(token, sizeof(token));
		return rc;
	}
	listener = sock;
	bound_port = ntohs(bound.sin_port);
	transaction = tx_id;
	until = deadline;
	return 0;
}

int confirm_probe_active(__u64 tx_id)
{
	return (listener >= 0 || verified) && tx_id && tx_id == transaction && boot_ns() < until;
}

int confirm_probe_can_extend(__u64 tx_id, __u64 new_deadline)
{
	if (!enabled) return 0;
	if (!tx_id || tx_id != transaction || new_deadline <= boot_ns()) return -EINVAL;
	if (!confirm_probe_active(tx_id)) return -ESTALE;
	return 0;
}

int confirm_probe_set_deadline(__u64 tx_id, __u64 new_deadline)
{
	if (!enabled) return 0;
	int rc = confirm_probe_can_extend(tx_id, new_deadline);
	if (rc) return rc;
	until = new_deadline;
	return 0;
}

int confirm_probe_verified(__u64 tx_id)
{
	return verified && confirm_probe_active(tx_id);
}

int confirm_probe_format(__u64 tx_id, char *out, size_t size)
{
	if (!out || !size) return -EINVAL;
	if (!confirm_probe_active(tx_id)) return -ENOENT;
	__u16 port = bound_port;
	if (listener >= 0) {
		struct sockaddr_in bound;
		socklen_t len = sizeof(bound);
		if (getsockname(listener, (struct sockaddr *)&bound, &len)) return -errno;
		port = ntohs(bound.sin_port);
	}
	int n = snprintf(out, size, "OK tx_id=%llu address=%s port=%u token=%s verified=%d\n",
	                 (unsigned long long)transaction, address, (unsigned)port, token, verified);
	if (n < 0 || (size_t)n >= size) return -ENOSPC;
	return 0;
}

nfds_t confirm_probe_poll_fds(struct pollfd fds[LAPIS_CONFIRM_POLL_MAX])
{
	if (listener < 0 || verified) return 0;
	for (nfds_t i = 0; i < peer_count; i++)
		fds[i] = (struct pollfd){.fd = peers[i].fd, .events = POLLIN};
	fds[peer_count] = (struct pollfd){.fd = listener, .events = POLLIN};
	return peer_count + 1;
}

int confirm_probe_timeout_ms(int timeout)
{
	if (timeout < 0) return -EINVAL;
	if (listener < 0 || verified) return timeout;
	__u64 earliest = until, now = boot_ns();
	for (nfds_t i = 0; i < peer_count; i++)
		if (peers[i].deadline < earliest) earliest = peers[i].deadline;
	if (earliest <= now) return 0;
	__u64 delta = earliest - now;
	__u64 wait_ms = (delta > UINT64_MAX - 999999ULL) ?
	                (UINT64_MAX / 1000000ULL) : (delta + 999999ULL) / 1000000ULL;
	if (wait_ms > (__u64)INT_MAX) wait_ms = (__u64)INT_MAX;
	return wait_ms < (__u64)timeout ? (int)wait_ms : timeout;
}

static int source_allowed(__u32 saddr)
{
	if (active_use_list) {
		for (unsigned i = 0; i < allowed_count; i++)
			if ((saddr & allowed_list[i].mask) == allowed_list[i].net)
				return 1;
		return 0;
	}
	return (saddr & active_mask) == active_net;
}

static void accept_peers(void)
{
	for (unsigned attempt = 0; attempt < 64; attempt++) {
		struct sockaddr_in source = {};
		socklen_t size = sizeof(source);
		int fd = accept4(listener, (struct sockaddr *)&source, &size, SOCK_CLOEXEC | SOCK_NONBLOCK);
		if (fd < 0) return;
		int denied = !source_allowed(source.sin_addr.s_addr);
		for (nfds_t i = 0; i < peer_count && !denied; i++)
			denied = peers[i].source == source.sin_addr.s_addr;
		if (denied || peer_count == LAPIS_CONFIRM_PEERS) {
			close(fd);
			continue;
		}
		peers[peer_count++] = (struct probe_peer){
			.fd = fd, .source = source.sin_addr.s_addr, .deadline = boot_ns() + PROBE_TIMEOUT_MS * 1000000ULL,
		};
	}
}

static void read_peer(nfds_t index)
{
	struct probe_peer *peer = &peers[index];
	ssize_t n = recv(peer->fd, peer->received + peer->used, sizeof(peer->received) - peer->used, MSG_DONTWAIT);
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
	if (n <= 0) { close_peer(index); return; }
	peer->used += (size_t)n;
	if (peer->used < sizeof(peer->received)) return;
	volatile unsigned char term_diff = (unsigned char)(peer->received[TOKEN_HEX] ^ '\n');
	__asm__ __volatile__("" : "+r"(term_diff) : : "memory");
	int match = ct_memeq(peer->received, token, TOKEN_HEX) & (term_diff == 0);
	__u64 now = boot_ns();
	if (match && now < until &&
	    send(peer->fd, "OK\n", 3, MSG_NOSIGNAL | MSG_DONTWAIT) == 3)
		verified = 1;
	close_peer(index);
}

void confirm_probe_poll(const struct pollfd *fds, nfds_t count)
{
	if (listener < 0 || verified) return;
	short listener_events = fds && count > peer_count ? fds[peer_count].revents : 0;
	if (listener_events & (POLLERR | POLLHUP | POLLNVAL)) {
		confirm_probe_stop();
		return;
	}
	int ready = listener_events & POLLIN;
	/* Read ready peer data before expiring deadlines so a brief loop delay does not discard valid tokens. */
	for (nfds_t i = peer_count; i && !verified;) {
		i--;
		if (fds && i < count && (fds[i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) read_peer(i);
	}
	__u64 now = boot_ns();
	if (!verified && now >= until) { confirm_probe_stop(); return; }
	for (nfds_t i = peer_count; i && !verified;) {
		i--;
		if (now >= peers[i].deadline) close_peer(i);
	}
	if (verified) {
		while (peer_count) close_peer(peer_count - 1);
		close_listener();
	} else if (ready) {
		accept_peers();
	}
}

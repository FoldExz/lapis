#define _GNU_SOURCE
#include <errno.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>
#include "daemon_state.h"
#include "confirm_probe.h"

enum { TOKEN_BYTES = 16, TOKEN_HEX = 2 * TOKEN_BYTES, PROBE_TIMEOUT_MS = 250 };
struct probe_peer {
	int fd;
	__u32 source;
	__u64 deadline;
	size_t used;
	char received[TOKEN_HEX + 1];
};
static struct sockaddr_in endpoint;
static int enabled, listener = -1, verified;
static __u32 allowed_net, allowed_mask, active_net, active_mask;
static __u64 transaction, until;
static char address[INET_ADDRSTRLEN], token[TOKEN_HEX + 1];
static struct probe_peer peers[LAPIS_CONFIRM_PEERS];
static nfds_t peer_count;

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
		memcpy(address, addr, sizeof(address));
		endpoint.sin_family = AF_INET;
		endpoint.sin_addr.s_addr = ip;
		endpoint.sin_port = htons(port);
		enabled = 1;
		return 0;
	}
	return -EINVAL;
}

int confirm_probe_allow(const char *cidr)
{
	if (!cidr) return 0;
	if (!enabled) return -EINVAL;
	const char *slash = strchr(cidr, '/');
	size_t len = slash ? (size_t)(slash - cidr) : strlen(cidr);
	char addr[INET_ADDRSTRLEN];
	if (!len || len >= sizeof(addr)) return -EINVAL;
	memcpy(addr, cidr, len);
	addr[len] = '\0';
	unsigned prefix = slash ? parse_positive_decimal(slash + 1, 32) : 32;
	__u32 ip;
	if (!prefix || parse_ip(addr, &ip) || !ip) return -EINVAL;
	allowed_mask = htonl(~0U << (32 - prefix));
	allowed_net = ip & allowed_mask;
	return 0;
}

int confirm_probe_enabled(void) { return enabled; }
int confirm_probe_is_loopback(void) { return enabled && is_loopback_v4(endpoint.sin_addr.s_addr); }

static void close_peer(nfds_t index)
{
	close(peers[index].fd);
	peers[index] = peers[--peer_count];
}

void confirm_probe_stop(void)
{
	while (peer_count) close_peer(peer_count - 1);
	if (listener >= 0) close(listener);
	listener = -1;
	transaction = until = 0;
	verified = 0;
}

int confirm_probe_start(__u64 tx_id, __u64 deadline, unsigned ifindex, __u32 mgmt_src)
{
	if (!enabled) return 0;
	confirm_probe_stop();
	if (ifindex && is_loopback_v4(endpoint.sin_addr.s_addr)) return -EINVAL;
	active_mask = allowed_mask;
	active_net = allowed_net;
	if (!active_mask && mgmt_src) {
		active_net = mgmt_src;
		active_mask = ~0U;
	}
	if (!active_mask && is_loopback_v4(endpoint.sin_addr.s_addr)) {
		active_net = htonl(127U << 24);
		active_mask = htonl(255U << 24);
	}
	if (!active_mask) return -EACCES;
	unsigned char random[TOKEN_BYTES];
	ssize_t n;
	do n = getrandom(random, sizeof(random), 0); while (n < 0 && errno == EINTR);
	if (n != sizeof(random)) return n < 0 ? -errno : -EIO;
	for (unsigned i = 0; i < sizeof(random); i++) snprintf(token + 2 * i, 3, "%02x", random[i]);
	int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (sock < 0) return -errno;
	const int one = 1;
	if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) ||
	    (ifindex && setsockopt(sock, SOL_SOCKET, SO_BINDTOIFINDEX, &ifindex, sizeof(ifindex))) ||
	    bind(sock, (struct sockaddr *)&endpoint, sizeof(endpoint)) || listen(sock, LAPIS_CONFIRM_PEERS)) {
		int rc = -errno;
		close(sock);
		return rc;
	}
	listener = sock;
	transaction = tx_id;
	until = deadline;
	return 0;
}

int confirm_probe_active(__u64 tx_id)
{
	return listener >= 0 && tx_id && tx_id == transaction && boot_ns() < until;
}

int confirm_probe_verified(__u64 tx_id)
{
	return verified && confirm_probe_active(tx_id);
}

int confirm_probe_format(__u64 tx_id, char *out, size_t size)
{
	if (!confirm_probe_active(tx_id)) return -ENOENT;
	struct sockaddr_in bound;
	socklen_t len = sizeof(bound);
	if (getsockname(listener, (struct sockaddr *)&bound, &len)) return -errno;
	snprintf(out, size, "OK tx_id=%llu address=%s port=%u token=%s verified=%d\n",
	         (unsigned long long)transaction, address, ntohs(bound.sin_port), token, verified);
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
	if (listener < 0 || verified) return timeout;
	__u64 earliest = until, now = boot_ns();
	for (nfds_t i = 0; i < peer_count; i++)
		if (peers[i].deadline < earliest) earliest = peers[i].deadline;
	if (earliest <= now) return 0;
	__u64 wait_ms = (earliest - now + 999999) / 1000000;
	return wait_ms < (__u64)timeout ? (int)wait_ms : timeout;
}

static void accept_peers(void)
{
	for (unsigned attempt = 0; attempt < LAPIS_CONFIRM_PEERS; attempt++) {
		struct sockaddr_in source = {};
		socklen_t size = sizeof(source);
		int fd = accept4(listener, (struct sockaddr *)&source, &size, SOCK_CLOEXEC | SOCK_NONBLOCK);
		if (fd < 0) return;
		int denied = (source.sin_addr.s_addr & active_mask) != active_net;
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
	if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
	if (n <= 0) { close_peer(index); return; }
	peer->used += n;
	if (peer->used < sizeof(peer->received)) return;
	unsigned diff = peer->received[TOKEN_HEX] ^ '\n';
	for (unsigned i = 0; i < TOKEN_HEX; i++) diff |= peer->received[i] ^ token[i];
	__u64 now = boot_ns();
	if (!diff && now < peer->deadline && now < until &&
	    send(peer->fd, "OK\n", 3, MSG_NOSIGNAL | MSG_DONTWAIT) == 3)
		verified = 1;
	close_peer(index);
}

void confirm_probe_poll(const struct pollfd *fds, nfds_t count)
{
	if (listener < 0 || verified) return;
	__u64 now = boot_ns();
	if (now >= until) { confirm_probe_stop(); return; }
	int ready = count > peer_count && (fds[peer_count].revents & POLLIN);
	/* Removing an entry moves only a peer whose events were already handled. */
	for (nfds_t i = peer_count; i && !verified;) {
		i--;
		if (now >= peers[i].deadline) close_peer(i);
		else if (i < count && (fds[i].revents & (POLLIN | POLLHUP | POLLERR))) read_peer(i);
	}
	if (verified) {
		while (peer_count) close_peer(peer_count - 1);
	} else if (ready) {
		accept_peers();
	}
}

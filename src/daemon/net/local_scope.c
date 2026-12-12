#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_addr.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <linux/rtnetlink.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "daemon_state.h"
#include "lapis/userspace/scope.h"
#include "local_scope.h"

static int subscriber = -1, scope_fd = -1;
static struct lapis_local_scope published;
static __u64 next_scan, event_scan, last_scan;
static int replaced, degraded, pending_delete;

enum { NL_RECV_INIT_CAP = 32768U, NL_RECV_MAX_CAP = 4U * 1024U * 1024U };

int namespace_has_sk_lookup(void)
{
	int fd = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
	if (fd < 0) return -errno;
	LIBBPF_OPTS(bpf_prog_query_opts, query);
	int rc = bpf_prog_query_opts(fd, BPF_SK_LOOKUP, &query);
	close(fd);
	return rc ? rc : !!query.prog_cnt;
}

int host_forwarding_disabled(void)
{
	FILE *file = fopen("/proc/sys/net/ipv4/ip_forward", "re");
	if (!file) return 0;
	int value;
	int disabled = fscanf(file, "%d", &value) == 1 && value == 0;
	fclose(file);
	return disabled;
}

struct scope_scan {
	struct lapis_local_scope scope;
	__u32 metric;
	int have_link, have_gateway, addresses;
};

static int route_socket(unsigned groups, int flags)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | flags, NETLINK_ROUTE);
	if (fd < 0) return -errno;
	struct sockaddr_nl addr = {.nl_family = AF_NETLINK, .nl_groups = groups};
	if (!bind(fd, (struct sockaddr *)&addr, sizeof(addr))) return fd;
	int rc = -errno;
	close(fd);
	return rc;
}

/* Receive a single Netlink datagram strictly from the kernel (nl_pid == 0, A04-1)
 * using MSG_PEEK | MSG_TRUNC dynamic sizing so large SR-IOV PF dumps never hit EMSGSIZE (A19-5). */
static ssize_t nl_recv_kernel(int fd, char **buf_out, size_t *cap_out)
{
	for (unsigned tries = 0; tries < 64; tries++) {
		struct sockaddr_nl src = {};
		socklen_t srclen = sizeof(src);
		char peek_byte = 0;
		ssize_t peek = recvfrom(fd, &peek_byte, 1, MSG_PEEK | MSG_TRUNC,
		                        (struct sockaddr *)&src, &srclen);
		if (peek < 0) return -errno;
		if (peek == 0) return 0;
		if (srclen < sizeof(src) || src.nl_family != AF_NETLINK || src.nl_pid != 0) {
			char discard = 0;
			(void)recv(fd, &discard, 1, 0);
			continue;
		}
		if ((size_t)peek > NL_RECV_MAX_CAP) {
			char discard = 0;
			(void)recv(fd, &discard, 1, 0);
			return -EMSGSIZE;
		}
		if ((size_t)peek > *cap_out || !*buf_out) {
			size_t want = (size_t)peek < NL_RECV_INIT_CAP ? NL_RECV_INIT_CAP : (size_t)peek;
			char *grown = realloc(*buf_out, want);
			if (!grown) {
				char discard = 0;
				(void)recv(fd, &discard, 1, 0);
				return -ENOMEM;
			}
			*buf_out = grown;
			*cap_out = want;
		}
		memset(&src, 0, sizeof(src));
		srclen = sizeof(src);
		ssize_t received = recvfrom(fd, *buf_out, *cap_out, MSG_TRUNC,
		                            (struct sockaddr *)&src, &srclen);
		if (received < 0) return -errno;
		if (srclen < sizeof(src) || src.nl_family != AF_NETLINK || src.nl_pid != 0)
			continue;
		if ((size_t)received > *cap_out) return -EMSGSIZE;
		return received;
	}
	return -EAGAIN;
}

static void scope_link(struct scope_scan *scan, const struct nlmsghdr *hdr)
{
	const struct ifinfomsg *link = NLMSG_DATA(hdr);
	if (link->ifi_index != (int)scan->scope.ifindex || link->ifi_type != ARPHRD_ETHER) return;
	scan->scope.link_flags = link->ifi_flags;
	int len = IFLA_PAYLOAD(hdr);
	for (const struct rtattr *a = IFLA_RTA(link); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == IFLA_IFNAME && RTA_PAYLOAD(a) && RTA_PAYLOAD(a) <= sizeof(scan->scope.ifname) &&
		    ((const char *)RTA_DATA(a))[RTA_PAYLOAD(a) - 1] == '\0')
			memcpy(scan->scope.ifname, RTA_DATA(a), RTA_PAYLOAD(a));
		if (a->rta_type == IFLA_ADDRESS && RTA_PAYLOAD(a) == sizeof(scan->scope.mac))
			memcpy(scan->scope.mac, RTA_DATA(a), sizeof(scan->scope.mac));
	}
	scan->have_link = scan->scope.ifname[0] != '\0';
}

static int scope_address(struct scope_scan *scan, const struct nlmsghdr *hdr)
{
	const struct ifaddrmsg *addr = NLMSG_DATA(hdr);
	if (addr->ifa_index != scan->scope.ifindex) return 0;
	unsigned size = addr->ifa_family == AF_INET ? 4 : addr->ifa_family == AF_INET6 ? 16 : 0;
	if (!size) return 0;
	const void *local = NULL, *peer = NULL;
	__u32 flags = addr->ifa_flags;
	int len = IFA_PAYLOAD(hdr);
	for (const struct rtattr *a = IFA_RTA(addr); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == IFA_FLAGS && RTA_PAYLOAD(a) == sizeof(flags))
			memcpy(&flags, RTA_DATA(a), sizeof(flags));
		if (RTA_PAYLOAD(a) != size) continue;
		if (a->rta_type == IFA_LOCAL) local = RTA_DATA(a);
		if (a->rta_type == IFA_ADDRESS) peer = RTA_DATA(a);
	}
	if (flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) return 0;
	if (!local) local = peer;
	if (!local) return 0;
	return lapis_scope_add(scan->addresses, size == 4 ? SCOPE_IPV4 : SCOPE_IPV6, local);
}

static void scope_route(struct scope_scan *scan, const struct nlmsghdr *hdr)
{
	const struct rtmsg *route = NLMSG_DATA(hdr);
	if (route->rtm_family != AF_INET || route->rtm_dst_len || route->rtm_type != RTN_UNICAST) return;
	__u32 ifindex = 0, gateway = 0, metric = 0, table = route->rtm_table;
	int len = RTM_PAYLOAD(hdr);
	for (const struct rtattr *a = RTM_RTA(route); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (RTA_PAYLOAD(a) != sizeof(__u32)) continue;
		if (a->rta_type == RTA_OIF) memcpy(&ifindex, RTA_DATA(a), sizeof(ifindex));
		if (a->rta_type == RTA_GATEWAY) memcpy(&gateway, RTA_DATA(a), sizeof(gateway));
		if (a->rta_type == RTA_PRIORITY) memcpy(&metric, RTA_DATA(a), sizeof(metric));
		if (a->rta_type == RTA_TABLE) memcpy(&table, RTA_DATA(a), sizeof(table));
	}
	if (table == RT_TABLE_MAIN && ifindex == scan->scope.ifindex && gateway &&
	    (!scan->have_gateway || metric < scan->metric)) {
		scan->have_gateway = 1;
		scan->metric = metric;
		scan->scope.gateway = gateway;
	}
}

static void scope_neighbor(struct scope_scan *scan, const struct nlmsghdr *hdr)
{
	const struct ndmsg *neigh = NLMSG_DATA(hdr);
	if (neigh->ndm_family != AF_INET || neigh->ndm_ifindex != (int)scan->scope.ifindex ||
	    (neigh->ndm_state & (NUD_FAILED | NUD_INCOMPLETE)) || !scan->scope.gateway) return;
	__u32 address = 0;
	const void *mac = NULL;
	int len = NLMSG_PAYLOAD(hdr, sizeof(*neigh));
	for (const struct rtattr *a = (const void *)((const char *)neigh + NLMSG_ALIGN(sizeof(*neigh)));
	     RTA_OK(a, len); a = RTA_NEXT(a, len)) {
		if (a->rta_type == NDA_DST && RTA_PAYLOAD(a) == sizeof(address))
			memcpy(&address, RTA_DATA(a), sizeof(address));
		if (a->rta_type == NDA_LLADDR && RTA_PAYLOAD(a) == sizeof(scan->scope.gateway_mac)) mac = RTA_DATA(a);
	}
	if (mac && address == scan->scope.gateway) memcpy(scan->scope.gateway_mac, mac, sizeof(scan->scope.gateway_mac));
}

static int read_dump(int fd, int type, unsigned bytes, struct scope_scan *scan)
{
	struct {
		struct nlmsghdr header;
		union { struct ifinfomsg link; struct ifaddrmsg addr; struct rtmsg route; struct ndmsg neigh; } body;
	} request = {.header = {.nlmsg_len = NLMSG_LENGTH(bytes), .nlmsg_type = type,
	                         .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1}};
	struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
	if (sendto(fd, &request, request.header.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) < 0) return -errno;
	char *buf = NULL;
	size_t cap = 0;
	int rc = 0;
	for (;;) {
		ssize_t received = nl_recv_kernel(fd, &buf, &cap);
		if (received < 0) { rc = (int)received; break; }
		if (!received) { rc = -EMSGSIZE; break; }
		unsigned len = (unsigned)received;
		for (const struct nlmsghdr *hdr = (const void *)buf;
		     NLMSG_OK(hdr, len) && NLMSG_ALIGN(hdr->nlmsg_len) <= len; hdr = NLMSG_NEXT(hdr, len)) {
			if (hdr->nlmsg_seq != 1) continue;
			if (hdr->nlmsg_flags & NLM_F_DUMP_INTR) { rc = -EINTR; goto out; }
			if (hdr->nlmsg_type == NLMSG_DONE) {
				int status = 0;
				if (NLMSG_PAYLOAD(hdr, 0) >= sizeof(status)) memcpy(&status, NLMSG_DATA(hdr), sizeof(status));
				rc = status;
				goto out;
			}
			if (hdr->nlmsg_type == NLMSG_ERROR) { rc = -EIO; goto out; }
			if (hdr->nlmsg_len < NLMSG_LENGTH(bytes)) { rc = -EPROTO; goto out; }
			switch (hdr->nlmsg_type) {
			case RTM_NEWLINK: if (type == RTM_GETLINK) scope_link(scan, hdr); break;
			case RTM_NEWADDR: if (type == RTM_GETADDR) { rc = scope_address(scan, hdr); if (rc) goto out; } break;
			case RTM_NEWROUTE: if (type == RTM_GETROUTE) scope_route(scan, hdr); break;
			case RTM_NEWNEIGH: if (type == RTM_GETNEIGH) scope_neighbor(scan, hdr); break;
			}
		}
		if (len) { rc = -EPROTO; break; }
	}
out:
	free(buf);
	return rc;
}

static int scope_dump(struct scope_scan *scan)
{
	static const struct { int type; unsigned size; } requests[] = {
		{RTM_GETLINK, sizeof(struct ifinfomsg)}, {RTM_GETADDR, sizeof(struct ifaddrmsg)},
		{RTM_GETROUTE, sizeof(struct rtmsg)}, {RTM_GETNEIGH, sizeof(struct ndmsg)},
	};
	unsigned count = scan->addresses < 0 ? 1 : sizeof(requests) / sizeof(*requests);
	for (unsigned i = 0; i < count; i++) {
		int fd = route_socket(0, 0);
		if (fd < 0) return fd;
		const struct timeval timeout = {.tv_usec = 200000};
		int rc = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ? -errno :
		         read_dump(fd, requests[i].type, requests[i].size, scan);
		close(fd);
		if (rc) return rc;
	}
	return scan->have_link ? 0 : -ENODEV;
}

static int scope_refresh_once(int initial)
{
	int fd = lapis_scope_create();
	if (fd < 0) return fd;
	struct scope_scan scan = {.scope = {.ifindex = published.ifindex, .netns_ino = published.netns_ino},
	                          .addresses = fd};
	int rc = scope_dump(&scan);
	if (!rc && initial && strcmp(scan.scope.ifname, published.ifname))
		rc = -ENODEV;
	if (!rc && !initial) {
		/* A19-5: tolerate live ifname/MAC changes (bonding failover, VRRP) without
		 * permanently killing the local_scope monitor; republish updated identity. */
		if (strcmp(scan.scope.ifname, published.ifname)) {
			fprintf(stderr, "Host scope interface renamed (ifindex %u): %s -> %s\n",
			        published.ifindex, published.ifname, scan.scope.ifname);
		}
		if (memcmp(scan.scope.mac, published.mac, sizeof(scan.scope.mac))) {
			fprintf(stderr, "Host scope MAC updated on %s (ifindex %u)\n",
			        scan.scope.ifname, published.ifindex);
		}
	}
	if (!rc) {
		if (host_forwarding_disabled() && namespace_has_sk_lookup() == 0)
			scan.scope.strict_until_boot_ns = boot_ns() + 8 * L_NS;
		rc = lapis_scope_publish(scope_fd, fd, &scan.scope);
		if (!rc) published = scan.scope;
	}
	close(fd);
	return rc;
}

static int scope_refresh(int initial)
{
	int rc = scope_refresh_once(initial);
	return rc == -EINTR ? scope_refresh_once(initial) : rc;
}

int local_scope_start(int map_fd, unsigned ifindex, const char *ifname)
{
	struct stat ns;
	if (stat("/proc/self/ns/net", &ns)) return -errno;
	int fd = route_socket(RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
	                      RTMGRP_IPV4_ROUTE | RTMGRP_NEIGH, SOCK_NONBLOCK);
	if (fd < 0) return fd;
	if (subscriber >= 0) close(subscriber);
	subscriber = fd;
	scope_fd = map_fd;
	replaced = degraded = pending_delete = 0;
	published = (struct lapis_local_scope){.ifindex = ifindex, .netns_ino = ns.st_ino};
	snprintf(published.ifname, sizeof(published.ifname), "%s", ifname);
	int rc = scope_refresh(1);
	if (rc) local_scope_stop();
	else { last_scan = boot_ns(); next_scan = last_scan + 5 * L_NS; }
	return rc;
}

int local_scope_identity(int map_fd, unsigned ifindex, const char *ifname)
{
	struct stat ns;
	if (stat("/proc/self/ns/net", &ns)) return -errno;
	struct lapis_local_scope old;
	__u32 id, zero = 0;
	if (bpf_map_lookup_elem(map_fd, &zero, &id)) return -ESTALE;
	int fd = bpf_map_get_fd_by_id(id);
	if (fd < 0) return fd;
	const struct lapis_scope_key metadata = {};
	int rc = bpf_map_lookup_elem(fd, &metadata, &old);
	close(fd);
	if (rc ||
	    old.netns_ino != ns.st_ino || old.ifindex != ifindex || strncmp(old.ifname, ifname, sizeof(old.ifname)))
		return -ESTALE;
	struct scope_scan scan = {.scope.ifindex = ifindex, .addresses = -1};
	rc = scope_dump(&scan);
	if (rc) return rc;
	return memcmp(scan.scope.mac, old.mac, sizeof(old.mac)) ? -ESTALE : 0;
}

void local_scope_stop(void)
{
	if (subscriber >= 0) close(subscriber);
	subscriber = scope_fd = -1;
	published = (struct lapis_local_scope){};
	next_scan = event_scan = last_scan = 0;
	replaced = degraded = pending_delete = 0;
}

int local_scope_poll_fd(void) { return (subscriber >= 0 && published.ifindex && !replaced) ? subscriber : -1; }

int local_scope_ready(unsigned ifindex)
{
	return !degraded && !pending_delete && published.ifindex == ifindex && (published.link_flags & IFF_UP);
}

int local_scope_event_matches(const struct nlmsghdr *hdr, const struct lapis_local_scope *scope)
{
	unsigned ifindex = scope->ifindex;
	switch (hdr->nlmsg_type) {
	case RTM_NEWLINK:
	case RTM_DELLINK: {
		if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) return 0;
		const struct ifinfomsg *link = NLMSG_DATA(hdr);
		return (unsigned)link->ifi_index == ifindex;
	}
	case RTM_NEWADDR:
	case RTM_DELADDR: {
		if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return 0;
		const struct ifaddrmsg *addr = NLMSG_DATA(hdr);
		return addr->ifa_index == ifindex;
	}
	case RTM_NEWNEIGH:
	case RTM_DELNEIGH: {
		if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct ndmsg))) return 0;
		const struct ndmsg *neigh = NLMSG_DATA(hdr);
		if (neigh->ndm_family != AF_INET || (unsigned)neigh->ndm_ifindex != ifindex || !scope->gateway)
			return 0;
		int len = NLMSG_PAYLOAD(hdr, sizeof(*neigh));
		for (const struct rtattr *a = (const void *)((const char *)neigh + NLMSG_ALIGN(sizeof(*neigh)));
		     RTA_OK(a, len); a = RTA_NEXT(a, len))
			if (a->rta_type == NDA_DST && RTA_PAYLOAD(a) == sizeof(scope->gateway))
				return !memcmp(RTA_DATA(a), &scope->gateway, sizeof(scope->gateway));
		return 0;
	}
	case RTM_NEWROUTE:
	case RTM_DELROUTE: {
		if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) return 0;
		const struct rtmsg *route = NLMSG_DATA(hdr);
		if (route->rtm_family != AF_INET || route->rtm_dst_len || route->rtm_type != RTN_UNICAST)
			return 0;
		int len = RTM_PAYLOAD(hdr);
		for (const struct rtattr *a = RTM_RTA(route); RTA_OK(a, len); a = RTA_NEXT(a, len))
			if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) == sizeof(ifindex))
				return !memcmp(RTA_DATA(a), &ifindex, sizeof(ifindex));
		return 0;
	}
	case NLMSG_OVERRUN:
		return 1;
	default:
		return 0;
	}
}

void local_scope_tick(int readable)
{
	__u64 now = boot_ns();
	/* A04-12: retry pending bpf_map_delete_elem and schedule full resync if deletion failed. */
	if (pending_delete && scope_fd >= 0) {
		if (now < next_scan) return;
		const __u32 zero = 0;
		int drc = bpf_map_delete_elem(scope_fd, &zero);
		if (!drc || drc == -ENOENT || errno == ENOENT) {
			pending_delete = 0;
			published = (struct lapis_local_scope){};
			if (subscriber >= 0) {
				close(subscriber);
				subscriber = -1;
			}
		} else {
			fprintf(stderr, "Host scope delete retry failed: %s\n", strerror(drc < 0 ? -drc : errno));
			next_scan = now + L_NS;
		}
		return;
	}
	if (subscriber < 0 || !published.ifindex) return;
	int dirty = 0;
	int dellink = 0;
	if (readable) {
		char *buf = NULL;
		size_t cap = 0;
		for (unsigned i = 0; i < 64; i++) {
			ssize_t received = nl_recv_kernel(subscriber, &buf, &cap);
			if (received <= 0) {
				if (received == -ENOBUFS || received == -EMSGSIZE || received == -ENOMEM) dirty = 1;
				break;
			}
			unsigned len = (unsigned)received;
			for (const struct nlmsghdr *hdr = (const void *)buf;
			     NLMSG_OK(hdr, len) && NLMSG_ALIGN(hdr->nlmsg_len) <= len; hdr = NLMSG_NEXT(hdr, len)) {
				if (!local_scope_event_matches(hdr, &published)) continue;
				dirty = 1;
				if (hdr->nlmsg_type == RTM_DELLINK) dellink = 1;
			}
		}
		free(buf);
	}
	if (dirty && !event_scan) {
		event_scan = now + L_NS / 5;
		if (event_scan < last_scan + L_NS) event_scan = last_scan + L_NS;
	}
	if (!replaced && !dellink && now < next_scan && (!event_scan || now < event_scan)) return;
	last_scan = now;
	event_scan = 0;
	int rc = replaced ? -ENODEV : scope_refresh(0);
	if (!rc) { degraded = 0; next_scan = now + 5 * L_NS; return; }
	if (!degraded) fprintf(stderr, "Host scope refresh failed: %s\n", strerror(-rc));
	degraded = 1;
	next_scan = now + L_NS;
	if (rc == -ENODEV) {
		const __u32 zero = 0;
		replaced = 1;
		int drc = bpf_map_delete_elem(scope_fd, &zero);
		if (!drc || drc == -ENOENT || errno == ENOENT) {
			pending_delete = 0;
			published = (struct lapis_local_scope){};
			if (subscriber >= 0) {
				close(subscriber);
				subscriber = -1;
			}
		} else {
			/* A04-12: keep retrying delete on subsequent ticks instead of leaking stale scope. */
			pending_delete = 1;
			fprintf(stderr, "Host scope delete failed (%s); scheduling retry\n", strerror(drc < 0 ? -drc : errno));
		}
	}
}

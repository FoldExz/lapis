/*
 * LAPIS 10GbE Multi-Backend Traffic & Attack Generator (lapis_txgen.c)
 *
 * Zero external library dependencies (standard C11, POSIX pthreads, Linux UAPI headers).
 *
 * Build:
 *   gcc -std=c11 -O3 -pthread -Wall -Wextra -Werror experiments/testbed/node1/lapis_txgen.c -o build/lapis_txgen
 *
 * Backends (--backend auto|afxdp|afpacket|pktgen):
 *   1. afxdp    : Linux AF_XDP UMEM + XDP_ZEROCOPY TX (ixgbe_xsk_wakeup on Intel X540-T 10GbE).
 *                 Supports ALL protocols (syn, udp, icmp, icmpv6, dns, mix, imix, IPv4/IPv6)
 *                 at line rate without detaching the NIC from the kernel.
 *   2. afpacket : Multi-threaded AF_PACKET + PACKET_QDISC_BYPASS + sendmmsg(batch=256)
 *                 with RFC 1624 incremental checksum updates and ENOBUFS micro-backoff.
 *                 Used automatically on VM virtio_net and as fallback when XDP_ZEROCOPY
 *                 is unavailable.
 *   3. pktgen   : Kernel /proc/net/pktgen wrapper (UDP IPv4 wire-max sanity ONLY;
 *                 explicitly rejects non-UDP profiles with exit code 2 per net/core/pktgen.c).
 *
 * Security invariants (fail-closed):
 *   - Requires --isolated-confirmed for any packet transmission.
 *   - Refuses default-route (IPv4 & IPv6) and LAPIS_MGMT_IFACE interfaces.
 *   - Restricts all destination IPs to RFC 2544 (198.18.0.0/15), RFC 5180/8219
 *     (2001:2::/48), RFC 6598 lab CGNAT (100.64.24.0/24), and lab transit
 *     (192.168.10.0/24, 192.168.20.0/24).
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_xdp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SOL_PACKET
#define SOL_PACKET 263
#endif
#ifndef PACKET_QDISC_BYPASS
#define PACKET_QDISC_BYPASS 20
#endif
#ifndef SOL_XDP
#define SOL_XDP 283
#endif
#ifndef XDP_ZEROCOPY
#define XDP_ZEROCOPY (1U << 2)
#endif
#ifndef XDP_COPY
#define XDP_COPY (1U << 1)
#endif
#ifndef XDP_USE_NEED_WAKEUP
#define XDP_USE_NEED_WAKEUP (1U << 3)
#endif
#ifndef XDP_RING_NEED_WAKEUP
#define XDP_RING_NEED_WAKEUP (1U << 0)
#endif

#define TXGEN_BATCH_SIZE     256U
#define TXGEN_POOL_FRAMES    1024U
#define TXGEN_MAX_THREADS    32U
#define TXGEN_MIN_L2         60U
#define TXGEN_MAX_L2         1514U
#define TXGEN_UMEM_FRAMES    2048U
#define TXGEN_UMEM_FRAME_SZ  2048U
#define TXGEN_RING_SZ        1024U

enum backend_kind {
	BACKEND_AUTO = 0,
	BACKEND_AFXDP,
	BACKEND_AFPACKET,
	BACKEND_PKTGEN,
};

enum profile_kind {
	PROF_SYN = 0,
	PROF_UDP,
	PROF_ICMP,
	PROF_ICMPV6,
	PROF_DNS,
	PROF_MIX,
	PROF_IMIX,
};

enum ip_mode_kind {
	IPMODE_DISJOINT = 0,
	IPMODE_SHARED24,
	IPMODE_BENIGN,
};

struct txgen_cfg {
	char iface[IFNAMSIZ];
	char mgmt_iface[IFNAMSIZ];
	uint8_t src_mac[6];
	uint8_t dst_mac[6];
	int family; /* AF_INET or AF_INET6 */
	struct in_addr dst_v4;
	struct in6_addr dst_v6;
	char dst_ip_str[INET6_ADDRSTRLEN];
	enum backend_kind backend;
	enum profile_kind profile;
	enum ip_mode_kind ip_mode;
	uint32_t frame_wire_len; /* 64..1518, or 0 for IMIX */
	uint16_t udp_dport;      /* 0 = default 9000..9002 rotation */
	uint64_t target_pps;     /* 0 = wire max */
	double seconds;
	uint32_t threads;
	uint64_t seed;
	bool isolated_confirmed;
	bool self_test;
	uint32_t dump_frames;
};

struct frame_buf {
	uint8_t data[TXGEN_UMEM_FRAME_SZ];
	uint16_t len;
	uint16_t l4_off;
	uint16_t csum_off;
	uint8_t proto; /* 6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6, 59=NoNext */
	bool is_v6;
};

static _Atomic bool g_stop = false;

static void handle_sig(int signo)
{
	(void)signo;
	atomic_store_explicit(&g_stop, true, memory_order_relaxed);
}

static uint64_t mono_ns(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_ns(uint64_t ns)
{
	if (ns == 0)
		return;
	struct timespec ts;
	ts.tv_sec = (time_t)(ns / 1000000000ULL);
	ts.tv_nsec = (long)(ns % 1000000000ULL);
	(void)nanosleep(&ts, NULL);
}

static uint64_t xorshift64(uint64_t *state)
{
	uint64_t x = *state;
	if (x == 0)
		x = 0x9E3779B97F4A7C15ULL;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*state = x;
	return x;
}

/* --- RFC 1071 Checksum & RFC 1624 Incremental Checksum --- */

static uint32_t csum_partial_be(const uint8_t *buf, size_t len, uint32_t sum)
{
	size_t i = 0;
	while (i + 1 < len) {
		uint16_t word = (uint16_t)(((uint16_t)buf[i] << 8) | (uint16_t)buf[i + 1]);
		sum += word;
		i += 2;
	}
	if (i < len)
		sum += (uint16_t)((uint16_t)buf[i] << 8);
	return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xFFFFU) + (sum >> 16);
	return (uint16_t)(~sum & 0xFFFFU);
}

static uint16_t rfc1071_csum(const uint8_t *buf, size_t len)
{
	return csum_fold(csum_partial_be(buf, len, 0));
}

/* RFC 1624 Equation 3: HC' = ~(~HC + ~m + m') in host byte order */
static uint16_t rfc1624_update_u16(uint16_t old_csum, uint16_t old_val, uint16_t new_val)
{
	uint32_t sum = (uint32_t)(~old_csum & 0xFFFFU);
	sum += (uint32_t)(~old_val & 0xFFFFU);
	sum += (uint32_t)new_val;
	while (sum >> 16)
		sum = (sum & 0xFFFFU) + (sum >> 16);
	return (uint16_t)(~sum & 0xFFFFU);
}

static uint16_t l4_csum_v4(uint32_t src_be, uint32_t dst_be, uint8_t proto,
                           const uint8_t *l4, size_t l4_len)
{
	uint8_t pseudo[12];
	memcpy(pseudo, &src_be, 4);
	memcpy(pseudo + 4, &dst_be, 4);
	pseudo[8] = 0;
	pseudo[9] = proto;
	pseudo[10] = (uint8_t)((l4_len >> 8) & 0xFFU);
	pseudo[11] = (uint8_t)(l4_len & 0xFFU);
	uint32_t s = csum_partial_be(pseudo, sizeof(pseudo), 0);
	s = csum_partial_be(l4, l4_len, s);
	uint16_t ck = csum_fold(s);
	if (proto == IPPROTO_UDP && ck == 0)
		ck = 0xFFFFU;
	return ck;
}

static uint16_t l4_csum_v6(const struct in6_addr *src, const struct in6_addr *dst,
                           uint8_t next_hdr, const uint8_t *l4, size_t l4_len)
{
	uint8_t pseudo[40];
	memcpy(pseudo, src->s6_addr, 16);
	memcpy(pseudo + 16, dst->s6_addr, 16);
	uint32_t len_be = htonl((uint32_t)l4_len);
	memcpy(pseudo + 32, &len_be, 4);
	pseudo[36] = 0;
	pseudo[37] = 0;
	pseudo[38] = 0;
	pseudo[39] = next_hdr;
	uint32_t s = csum_partial_be(pseudo, sizeof(pseudo), 0);
	s = csum_partial_be(l4, l4_len, s);
	uint16_t ck = csum_fold(s);
	/* RFC 8200 §8.1: UDP maps 0x0000 -> 0xFFFF; TCP/ICMPv6 keep exact sum. */
	if (next_hdr == IPPROTO_UDP && ck == 0)
		ck = 0xFFFFU;
	return ck;
}

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)((v >> 8) & 0xFFU);
	p[1] = (uint8_t)(v & 0xFFU);
}

static uint16_t get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xFFU);
	p[1] = (uint8_t)((v >> 16) & 0xFFU);
	p[2] = (uint8_t)((v >> 8) & 0xFFU);
	p[3] = (uint8_t)(v & 0xFFU);
}

/* --- Fail-Closed Lab Safety Gate --- */

static bool is_valid_iface_name(const char *name)
{
	if (!name || name[0] == '\0')
		return false;
	size_t n = strlen(name);
	if (n == 0 || n >= IFNAMSIZ)
		return false;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)name[i];
		if (!(isalnum(c) || c == '_' || c == '.' || c == '-'))
			return false;
	}
	return true;
}

static bool is_allowed_lab_dst_v4(struct in_addr addr)
{
	uint32_t ip = ntohl(addr.s_addr);
	/* 198.18.0.0/15 (RFC 2544) */
	if ((ip & 0xFFFE0000U) == 0xC6120000U)
		return true;
	/* 100.64.24.0/24 (RFC 6598 lab CGNAT) */
	if ((ip & 0xFFFFFF00U) == 0x64401800U)
		return true;
	/* 192.168.10.0/24 and 192.168.20.0/24 (lab transit) */
	if ((ip & 0xFFFFFF00U) == 0xC0A80A00U || (ip & 0xFFFFFF00U) == 0xC0A81400U)
		return true;
	return false;
}

static bool is_allowed_lab_dst_v6(const struct in6_addr *addr)
{
	/* Reject IPv4-mapped IPv6 addresses */
	static const uint8_t v4mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
	if (memcmp(addr->s6_addr, v4mapped, 12) == 0)
		return false;
	/* 2001:2::/48 (RFC 5180 / RFC 8219) */
	return addr->s6_addr[0] == 0x20 && addr->s6_addr[1] == 0x01 &&
	       addr->s6_addr[2] == 0x00 && addr->s6_addr[3] == 0x02 &&
	       addr->s6_addr[4] == 0x00 && addr->s6_addr[5] == 0x00;
}

static bool parse_u64_strict(const char *s, uint64_t *out)
{
	if (!s || s[0] == '\0' || s[0] == '-' || isspace((unsigned char)s[0]))
		return false;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0')
		return false;
	*out = (uint64_t)v;
	return true;
}

static bool parse_double_strict(const char *s, double *out)
{
	if (!s || s[0] == '\0' || isspace((unsigned char)s[0]))
		return false;
	char *end = NULL;
	errno = 0;
	double v = strtod(s, &end);
	if (errno != 0 || end == s || *end != '\0')
		return false;
	*out = v;
	return true;
}

static bool is_mgmt_v4_addr(struct in_addr addr)
{
	uint32_t ip = ntohl(addr.s_addr);
	/* 10.0.0.0/8 out-of-band management network (disjoint from all RFC 2544/6598/transit lab CIDRs) */
	if ((ip & 0xFF000000U) == 0x0A000000U)
		return true;
	const char *list = getenv("LAPIS_MGMT_ADDRS");
	if (list && list[0] != '\0') {
		char buf[256];
		snprintf(buf, sizeof(buf), "%s", list);
		char *saveptr = NULL;
		for (char *tok = strtok_r(buf, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
			struct in_addr m;
			if (inet_pton(AF_INET, tok, &m) == 1 && m.s_addr == addr.s_addr)
				return true;
		}
	}
	return false;
}

static bool is_mgmt_v6_addr(const struct in6_addr *addr)
{
	/* fd00:10::/64 out-of-band management prefix */
	return addr->s6_addr[0] == 0xFD && addr->s6_addr[1] == 0x00 &&
	       addr->s6_addr[2] == 0x00 && addr->s6_addr[3] == 0x10 &&
	       addr->s6_addr[4] == 0x00 && addr->s6_addr[5] == 0x00 &&
	       addr->s6_addr[6] == 0x00 && addr->s6_addr[7] == 0x00;
}

static bool assert_lab_iface_safe(const char *iface, const char *mgmt_iface_opt)
{
	if (!is_valid_iface_name(iface)) {
		fprintf(stderr, "error: invalid interface name '%s'\n", iface ? iface : "");
		return false;
	}
	if (mgmt_iface_opt && mgmt_iface_opt[0] != '\0' && strcmp(iface, mgmt_iface_opt) == 0) {
		fprintf(stderr, "error: refusing TX on --mgmt-iface '%s'\n", iface);
		return false;
	}
	const char *mgmt = getenv("LAPIS_MGMT_IFACE");
	if (mgmt && mgmt[0] != '\0' && strcmp(iface, mgmt) == 0) {
		fprintf(stderr, "error: refusing TX on management interface '%s'\n", iface);
		return false;
	}

	char path[128];
	snprintf(path, sizeof(path), "/sys/class/net/%s/address", iface);
	if (access(path, R_OK) != 0) {
		fprintf(stderr, "error: interface '%s' does not exist in sysfs\n", iface);
		return false;
	}

	/* Inspect interface flags & addresses via getifaddrs() so sudo env_reset cannot bypass OOB guard */
	struct ifaddrs *ifap = NULL;
	if (getifaddrs(&ifap) != 0) {
		perror("getifaddrs");
		return false;
	}
	bool saw_iface = false;
	for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (!ifa->ifa_name || strcmp(ifa->ifa_name, iface) != 0)
			continue;
		saw_iface = true;
		if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) {
			fprintf(stderr, "error: refusing TX on loopback interface '%s'\n", iface);
			freeifaddrs(ifap);
			return false;
		}
		if (!ifa->ifa_addr)
			continue;
		if (ifa->ifa_addr->sa_family == AF_INET) {
			const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
			if (is_mgmt_v4_addr(sin->sin_addr)) {
				char ipbuf[INET_ADDRSTRLEN];
				inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
				fprintf(stderr, "error: '%s' carries management IPv4 '%s'; refusing TX\n", iface, ipbuf);
				freeifaddrs(ifap);
				return false;
			}
		} else if (ifa->ifa_addr->sa_family == AF_INET6) {
			const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
			if (is_mgmt_v6_addr(&sin6->sin6_addr)) {
				char ipbuf[INET6_ADDRSTRLEN];
				inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf));
				fprintf(stderr, "error: '%s' carries management IPv6 '%s'; refusing TX\n", iface, ipbuf);
				freeifaddrs(ifap);
				return false;
			}
		}
	}
	freeifaddrs(ifap);
	if (!saw_iface) {
		fprintf(stderr, "error: interface '%s' not found via getifaddrs\n", iface);
		return false;
	}

	/* Check IPv4 default route */
	FILE *f4 = fopen("/proc/net/route", "r");
	if (!f4) {
		perror("fopen(/proc/net/route)");
		return false;
	}
	char line[256];
	if (fgets(line, sizeof(line), f4) != NULL) {
		while (fgets(line, sizeof(line), f4) != NULL) {
			char dev[64];
			unsigned long dest = 1, mask = 1;
			unsigned long dummy;
			if (sscanf(line, "%63s %lx %lx %lx %lx %lx %lx %lx",
			           dev, &dest, &dummy, &dummy, &dummy, &dummy, &dummy, &mask) == 8) {
				if (strcmp(dev, iface) == 0 && dest == 0 && mask == 0) {
					fprintf(stderr, "error: '%s' carries IPv4 default route; refusing TX\n", iface);
					fclose(f4);
					return false;
				}
			}
		}
	}
	fclose(f4);

	/* Check IPv6 default route (fail closed on unexpected open errors) */
	FILE *f6 = fopen("/proc/net/ipv6_route", "r");
	if (!f6) {
		if (errno != ENOENT) {
			perror("fopen(/proc/net/ipv6_route)");
			return false;
		}
	} else {
		while (fgets(line, sizeof(line), f6) != NULL) {
			char dst_hex[64], s1[64], s2[64], dev[64];
			unsigned int dst_plen = 128;
			unsigned int src_plen = 0, metric = 0, ref = 0, use = 0, flags = 0;
			if (sscanf(line, "%63s %x %63s %x %63s %x %x %x %x %63s",
			           dst_hex, &dst_plen, s1, &src_plen, s2, &metric, &ref, &use, &flags, dev) == 10) {
				if (strcmp(dev, iface) == 0 && dst_plen == 0 &&
				    strcmp(dst_hex, "00000000000000000000000000000000") == 0) {
					fprintf(stderr, "error: '%s' carries IPv6 default route; refusing TX\n", iface);
					fclose(f6);
					return false;
				}
			}
		}
		fclose(f6);
	}
	return true;
}

static bool parse_mac(const char *str, uint8_t out[6])
{
	unsigned int b[6];
	if (!str || sscanf(str, "%2x:%2x:%2x:%2x:%2x:%2x",
	                   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return false;
	if (strlen(str) != 17)
		return false;
	for (int i = 0; i < 6; i++)
		out[i] = (uint8_t)b[i];
	return true;
}

static bool read_iface_mac(const char *iface, uint8_t out[6])
{
	char path[128];
	snprintf(path, sizeof(path), "/sys/class/net/%s/address", iface);
	FILE *f = fopen(path, "r");
	if (!f)
		return false;
	char buf[32];
	bool ok = false;
	if (fgets(buf, sizeof(buf), f) != NULL) {
		size_t n = strcspn(buf, "\r\n");
		buf[n] = '\0';
		ok = parse_mac(buf, out);
	}
	fclose(f);
	return ok;
}

/* --- Packet Construction --- */

static uint32_t choose_src_v4_be(enum ip_mode_kind mode, uint32_t idx)
{
	uint8_t a, b, c, d;
	if (mode == IPMODE_BENIGN) {
		a = 198;
		b = 18;
		c = 10;
		d = (uint8_t)(10U + (idx % 64U));
	} else if (mode == IPMODE_SHARED24) {
		a = 100;
		b = 64;
		c = 24;
		d = (uint8_t)(100U + (idx % 155U));
	} else {
		/* Disjoint RFC 2544 botnet: 198.19.1..254.1..254 */
		a = 198;
		b = 19;
		c = (uint8_t)(1U + (idx % 254U));
		d = (uint8_t)(1U + ((idx / 254U) % 254U));
	}
	uint32_t host = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
	return htonl(host);
}

static void choose_src_v6(enum ip_mode_kind mode, uint32_t idx, struct in6_addr *out)
{
	memset(out, 0, sizeof(*out));
	/* 2001:0002:0000:<subnet>::<host> */
	out->s6_addr[0] = 0x20;
	out->s6_addr[1] = 0x01;
	out->s6_addr[2] = 0x00;
	out->s6_addr[3] = 0x02;
	if (mode == IPMODE_BENIGN) {
		out->s6_addr[7] = 0x10;
		uint16_t host = (uint16_t)(10U + (idx % 64U));
		put_be16(&out->s6_addr[14], host);
	} else if (mode == IPMODE_SHARED24) {
		out->s6_addr[7] = 0x64;
		uint16_t host = (uint16_t)(100U + (idx % 155U));
		put_be16(&out->s6_addr[14], host);
	} else {
		out->s6_addr[6] = 0xA0;
		out->s6_addr[7] = (uint8_t)(idx & 0x0FU);
		uint16_t host = (uint16_t)(1U + (idx % 65000U));
		put_be16(&out->s6_addr[14], host);
	}
}

static uint32_t pick_imix_wire_len(int family, uint32_t idx)
{
	/* RFC 6985 simple IMIX 7:4:1 (64/84, 594, 1518 wire bytes incl. 4B FCS) */
	uint32_t slot = idx % 12U;
	if (slot < 7U)
		return (family == AF_INET6) ? 84U : 64U;
	if (slot < 11U)
		return 594U;
	return 1518U;
}

/* Build an RFC 1035 DNS query for lab.lapis.internal (IN A / IN AAAA) with optional
 * RFC 6891 EDNS0 + RFC 7830 Padding option so no trailing zero garbage ever follows QNAME.
 * Returns exact DNS payload length written (always >= 36 bytes). */
static uint16_t build_dns_query_payload(uint8_t *dst, uint16_t target_len, uint16_t txid, bool is_v6)
{
	static const uint8_t qname[] = {
		3, 'l', 'a', 'b', 5, 'l', 'a', 'p', 'i', 's',
		8, 'i', 'n', 't', 'e', 'r', 'n', 'a', 'l', 0
	};
	const uint16_t base_len = (uint16_t)(12U + sizeof(qname) + 4U); /* 36B */
	/* EDNS0 OPT RR (11B) + RFC 7830 Padding Option header (4B) = 15B minimum overhead */
	bool add_opt = (target_len >= (uint16_t)(base_len + 15U));
	put_be16(dst + 0, txid);
	put_be16(dst + 2, 0x0100U); /* Standard query, RD=1 */
	put_be16(dst + 4, 1U);      /* QDCOUNT=1 */
	put_be16(dst + 6, 0U);      /* ANCOUNT=0 */
	put_be16(dst + 8, 0U);      /* NSCOUNT=0 */
	put_be16(dst + 10, add_opt ? 1U : 0U); /* ARCOUNT */
	memcpy(dst + 12, qname, sizeof(qname));
	size_t off = 12U + sizeof(qname);
	put_be16(dst + off, is_v6 ? 28U : 1U); /* QTYPE: AAAA (28) or A (1) */
	put_be16(dst + off + 2, 1U);           /* QCLASS: IN (1) */
	off += 4U;
	if (add_opt) {
		uint16_t pad_bytes = (uint16_t)(target_len - (base_len + 15U));
		uint16_t rdlen = (uint16_t)(4U + pad_bytes);
		dst[off++] = 0;                /* Root domain '.' */
		put_be16(dst + off, 41U);      /* TYPE = OPT (41) */
		off += 2U;
		put_be16(dst + off, 1232U);    /* UDP payload size */
		off += 2U;
		put_be32(dst + off, 0U);       /* Extended RCODE / flags */
		off += 4U;
		put_be16(dst + off, rdlen);    /* RDLENGTH */
		off += 2U;
		put_be16(dst + off, 12U);      /* RFC 7830 Padding Option Code = 12 */
		off += 2U;
		put_be16(dst + off, pad_bytes);/* OPTION-LENGTH */
		off += 2U;
		if (pad_bytes > 0) {
			memset(dst + off, 0, pad_bytes);
			off += pad_bytes;
		}
	}
	return (uint16_t)off;
}

static void build_one_frame(const struct txgen_cfg *cfg, uint32_t idx, uint32_t slot,
                            uint64_t *rng, struct frame_buf *fb)
{
	memset(fb, 0, sizeof(*fb));
	enum profile_kind prof = cfg->profile;
	uint32_t wire_len = cfg->frame_wire_len;

	if (prof == PROF_IMIX) {
		prof = PROF_UDP;
		wire_len = pick_imix_wire_len(cfg->family, slot);
	} else if (prof == PROF_MIX) {
		if (cfg->family == AF_INET6) {
			static const enum profile_kind v6_mix[4] = {PROF_SYN, PROF_UDP, PROF_ICMPV6, PROF_SYN};
			prof = v6_mix[slot & 3U];
		} else {
			static const enum profile_kind v4_mix[4] = {PROF_SYN, PROF_UDP, PROF_ICMP, PROF_SYN};
			prof = v4_mix[slot & 3U];
		}
	}
	if (wire_len == 0)
		wire_len = (cfg->family == AF_INET6) ? 84U : 64U;
	uint32_t l2_len = (wire_len > 4U) ? (wire_len - 4U) : TXGEN_MIN_L2;
	if (l2_len < TXGEN_MIN_L2)
		l2_len = TXGEN_MIN_L2;
	if (l2_len > TXGEN_MAX_L2)
		l2_len = TXGEN_MAX_L2;

	uint8_t *p = fb->data;
	memcpy(p, cfg->dst_mac, 6);
	memcpy(p + 6, cfg->src_mac, 6);

	if (cfg->family == AF_INET) {
		fb->is_v6 = false;
		put_be16(p + 12, ETH_P_IP);
		uint32_t src_be = choose_src_v4_be(cfg->ip_mode, idx);
		uint32_t dst_be = cfg->dst_v4.s_addr;
		uint16_t ident = (uint16_t)((idx + (uint32_t)xorshift64(rng)) & 0xFFFFU);
		uint8_t *ip = p + 14;
		uint8_t *l4 = p + 34;
		fb->l4_off = 34;

		if (prof == PROF_SYN) {
			/* IEEE 802.3 §3.2.8: L2 zero-padding is ONLY valid up to 60B; larger frames carry
			 * valid TCP payload/bytes reflected in ip->tot_len and TCP checksum. */
			uint16_t tcp_len = (l2_len > 60U) ? (uint16_t)(l2_len - 34U) : 20U;
			uint16_t ip_tot = (uint16_t)(20U + tcp_len);
			uint16_t sport = (uint16_t)(2000U + ((idx * 17U + (uint32_t)(*rng & 0xFFFFU)) % 60000U));
			uint32_t seq = (uint32_t)xorshift64(rng);
			ip[0] = 0x45;
			ip[1] = 0;
			put_be16(ip + 2, ip_tot);
			put_be16(ip + 4, ident);
			put_be16(ip + 6, 0);
			ip[8] = 64;
			ip[9] = IPPROTO_TCP;
			put_be16(ip + 10, 0);
			memcpy(ip + 12, &src_be, 4);
			memcpy(ip + 16, &dst_be, 4);
			put_be16(ip + 10, rfc1071_csum(ip, 20));

			put_be16(l4 + 0, sport);
			put_be16(l4 + 2, (cfg->profile == PROF_SYN && cfg->udp_dport) ? cfg->udp_dport : 8080U);
			put_be32(l4 + 4, seq);
			put_be32(l4 + 8, 0);
			l4[12] = 5U << 4;
			l4[13] = 0x02; /* SYN */
			put_be16(l4 + 14, 8192);
			put_be16(l4 + 16, 0);
			put_be16(l4 + 18, 0);
			if (tcp_len > 20U)
				memset(l4 + 20, 'S', tcp_len - 20U);
			put_be16(l4 + 16, l4_csum_v4(src_be, dst_be, IPPROTO_TCP, l4, tcp_len));
			fb->proto = IPPROTO_TCP;
			fb->csum_off = 34 + 16;
			fb->len = (uint16_t)(14U + ip_tot < TXGEN_MIN_L2 ? TXGEN_MIN_L2 : 14U + ip_tot);
			return;
		}
		if (prof == PROF_ICMP) {
			uint16_t icmp_len = (uint16_t)(l2_len - 34U);
			if (icmp_len < 8U)
				icmp_len = 8U;
			uint16_t ip_tot = (uint16_t)(20U + icmp_len);
			ip[0] = 0x45;
			put_be16(ip + 2, ip_tot);
			put_be16(ip + 4, ident);
			ip[8] = 64;
			ip[9] = IPPROTO_ICMP;
			memcpy(ip + 12, &src_be, 4);
			memcpy(ip + 16, &dst_be, 4);
			put_be16(ip + 10, rfc1071_csum(ip, 20));

			l4[0] = 8; /* Echo Request */
			l4[1] = 0;
			put_be16(l4 + 2, 0);
			put_be16(l4 + 4, (uint16_t)(0x4C50U ^ (idx & 0xFFU)));
			put_be16(l4 + 6, (uint16_t)(idx & 0xFFFFU));
			if (icmp_len > 8U)
				memset(l4 + 8, 'I', icmp_len - 8U);
			put_be16(l4 + 2, rfc1071_csum(l4, icmp_len));
			fb->proto = IPPROTO_ICMP;
			fb->csum_off = 34 + 2;
			fb->len = (uint16_t)(14U + ip_tot);
			if (fb->len < TXGEN_MIN_L2)
				fb->len = TXGEN_MIN_L2;
			return;
		}
		/* UDP or DNS query */
		uint16_t udp_len = (uint16_t)(l2_len - 34U);
		if (udp_len < 8U)
			udp_len = 8U;
		if (prof == PROF_DNS) {
			uint16_t target_dns = (udp_len > 8U) ? (uint16_t)(udp_len - 8U) : 36U;
			uint16_t dns_len = build_dns_query_payload(l4 + 8, target_dns, (uint16_t)(idx & 0xFFFFU), false);
			udp_len = (uint16_t)(8U + dns_len);
		}
		uint16_t ip_tot = (uint16_t)(20U + udp_len);
		ip[0] = 0x45;
		put_be16(ip + 2, ip_tot);
		put_be16(ip + 4, ident);
		ip[8] = 64;
		ip[9] = IPPROTO_UDP;
		memcpy(ip + 12, &src_be, 4);
		memcpy(ip + 16, &dst_be, 4);
		put_be16(ip + 10, rfc1071_csum(ip, 20));

		uint16_t sport = (uint16_t)(40000U + ((idx + (uint32_t)(*rng & 0x3FFFU)) % 20000U));
		uint16_t dport = (prof == PROF_DNS) ? 53U
		               : (cfg->udp_dport ? cfg->udp_dport : (uint16_t)(9000U + (slot % 3U)));
		put_be16(l4 + 0, sport);
		put_be16(l4 + 2, dport);
		put_be16(l4 + 4, udp_len);
		put_be16(l4 + 6, 0);
		if (prof != PROF_DNS && udp_len > 8U) {
			memset(l4 + 8, 'U', udp_len - 8U);
			if (udp_len >= 16U)
				put_be32(l4 + 8, idx);
		}
		put_be16(l4 + 6, l4_csum_v4(src_be, dst_be, IPPROTO_UDP, l4, udp_len));
		fb->proto = IPPROTO_UDP;
		fb->csum_off = 34 + 6;
		fb->len = (uint16_t)(14U + ip_tot);
		if (fb->len < TXGEN_MIN_L2)
			fb->len = TXGEN_MIN_L2;
		return;
	}

	/* IPv6 */
	fb->is_v6 = true;
	put_be16(p + 12, ETH_P_IPV6);
	struct in6_addr src6;
	choose_src_v6(cfg->ip_mode, idx, &src6);
	uint8_t *ip6 = p + 14;
	uint8_t *l4 = p + 54;
	fb->l4_off = 54;

	/* RFC 5180 64B wire (60B L2) IPv6 baseline: 14B Eth + 40B IPv6 + 6B payload (NextHdr=59) */
	if (l2_len == 60U && prof == PROF_UDP) {
		put_be32(ip6 + 0, (6U << 28) | (idx & 0xFFFFFU));
		put_be16(ip6 + 4, 6U);
		ip6[6] = 59; /* No Next Header */
		ip6[7] = 64;
		memcpy(ip6 + 8, src6.s6_addr, 16);
		memcpy(ip6 + 24, cfg->dst_v6.s6_addr, 16);
		put_be32(l4, idx);
		put_be16(l4 + 4, 0x5180U);
		fb->proto = 59;
		fb->csum_off = 0;
		fb->len = 60U;
		return;
	}

	if (prof == PROF_SYN) {
		uint16_t tcp_len = (l2_len > 54U + 20U) ? (uint16_t)(l2_len - 54U) : 20U;
		put_be32(ip6 + 0, (6U << 28) | (idx & 0xFFFFFU));
		put_be16(ip6 + 4, tcp_len);
		ip6[6] = IPPROTO_TCP;
		ip6[7] = 64;
		memcpy(ip6 + 8, src6.s6_addr, 16);
		memcpy(ip6 + 24, cfg->dst_v6.s6_addr, 16);

		uint16_t sport = (uint16_t)(2000U + ((idx * 17U + (uint32_t)(*rng & 0xFFFFU)) % 60000U));
		uint32_t seq = (uint32_t)xorshift64(rng);
		put_be16(l4 + 0, sport);
		put_be16(l4 + 2, (cfg->profile == PROF_SYN && cfg->udp_dport) ? cfg->udp_dport : 8080U);
		put_be32(l4 + 4, seq);
		put_be32(l4 + 8, 0);
		l4[12] = 5U << 4;
		l4[13] = 0x02;
		put_be16(l4 + 14, 8192);
		put_be16(l4 + 16, 0);
		put_be16(l4 + 18, 0);
		if (tcp_len > 20U)
			memset(l4 + 20, 'S', tcp_len - 20U);
		put_be16(l4 + 16, l4_csum_v6(&src6, &cfg->dst_v6, IPPROTO_TCP, l4, tcp_len));
		fb->proto = IPPROTO_TCP;
		fb->csum_off = 54 + 16;
		fb->len = (uint16_t)(54U + tcp_len);
		return;
	}
	if (prof == PROF_ICMP || prof == PROF_ICMPV6) {
		uint16_t icmp_len = (l2_len > 54U + 8U) ? (uint16_t)(l2_len - 54U) : 26U;
		put_be32(ip6 + 0, (6U << 28) | (idx & 0xFFFFFU));
		put_be16(ip6 + 4, icmp_len);
		ip6[6] = IPPROTO_ICMPV6;
		ip6[7] = 64;
		memcpy(ip6 + 8, src6.s6_addr, 16);
		memcpy(ip6 + 24, cfg->dst_v6.s6_addr, 16);

		l4[0] = 128; /* ICMPv6 Echo Request */
		l4[1] = 0;
		put_be16(l4 + 2, 0);
		put_be16(l4 + 4, (uint16_t)(0x4C56U ^ (idx & 0xFFU)));
		put_be16(l4 + 6, (uint16_t)(idx & 0xFFFFU));
		if (icmp_len > 8U)
			memset(l4 + 8, '6', icmp_len - 8U);
		put_be16(l4 + 2, l4_csum_v6(&src6, &cfg->dst_v6, IPPROTO_ICMPV6, l4, icmp_len));
		fb->proto = IPPROTO_ICMPV6;
		fb->csum_off = 54 + 2;
		fb->len = (uint16_t)(54U + icmp_len);
		return;
	}

	uint16_t udp_len = (l2_len > 54U + 26U) ? (uint16_t)(l2_len - 54U) : 26U;
	if (prof == PROF_DNS) {
		uint16_t target_dns = (udp_len > 8U) ? (uint16_t)(udp_len - 8U) : 36U;
		uint16_t dns_len = build_dns_query_payload(l4 + 8, target_dns, (uint16_t)(idx & 0xFFFFU), true);
		udp_len = (uint16_t)(8U + dns_len);
	}
	put_be32(ip6 + 0, (6U << 28) | (idx & 0xFFFFFU));
	put_be16(ip6 + 4, udp_len);
	ip6[6] = IPPROTO_UDP;
	ip6[7] = 64;
	memcpy(ip6 + 8, src6.s6_addr, 16);
	memcpy(ip6 + 24, cfg->dst_v6.s6_addr, 16);

	uint16_t sport = (uint16_t)(40000U + ((idx + (uint32_t)(*rng & 0x3FFFU)) % 20000U));
	uint16_t dport = (prof == PROF_DNS) ? 53U
	               : (cfg->udp_dport ? cfg->udp_dport : (uint16_t)(9000U + (slot % 3U)));
	put_be16(l4 + 0, sport);
	put_be16(l4 + 2, dport);
	put_be16(l4 + 4, udp_len);
	put_be16(l4 + 6, 0);
	if (prof != PROF_DNS) {
		memset(l4 + 8, 'V', udp_len - 8U);
		put_be32(l4 + 8, idx);
	}
	put_be16(l4 + 6, l4_csum_v6(&src6, &cfg->dst_v6, IPPROTO_UDP, l4, udp_len));
	fb->proto = IPPROTO_UDP;
	fb->csum_off = 54 + 6;
	fb->len = (uint16_t)(54U + udp_len);
}

/* Mutate L4 sport in-place with RFC 1624 incremental checksum (O(1) per packet) */
static void mutate_frame_rfc1624(struct frame_buf *fb, uint16_t new_sport)
{
	if ((fb->proto != IPPROTO_TCP && fb->proto != IPPROTO_UDP) || fb->csum_off == 0)
		return;
	uint8_t *l4 = fb->data + fb->l4_off;
	uint16_t old_sport = get_be16(l4);
	if (old_sport == new_sport)
		return;
	uint16_t old_ck = get_be16(fb->data + fb->csum_off);
	uint16_t new_ck = rfc1624_update_u16(old_ck, old_sport, new_sport);
	if (fb->proto == IPPROTO_UDP && new_ck == 0)
		new_ck = 0xFFFFU;
	put_be16(l4, new_sport);
	put_be16(fb->data + fb->csum_off, new_ck);
}

/* --- Byte-Level RFC Verification Self-Test --- */

static bool verify_frame_rfc(const struct frame_buf *fb)
{
	if (fb->len < TXGEN_MIN_L2 || fb->len > TXGEN_MAX_L2)
		return false;
	uint16_t eth_type = get_be16(fb->data + 12);
	if (eth_type == ETH_P_IP) {
		const uint8_t *ip = fb->data + 14;
		uint16_t ip_tot = get_be16(ip + 2);
		if (14U + ip_tot > fb->len || ip_tot < 20U)
			return false;
		/* IEEE 802.3 §3.2.8: forbid excess L2 trailer padding beyond 60B */
		uint16_t expected_len = (14U + ip_tot < TXGEN_MIN_L2) ? TXGEN_MIN_L2 : (uint16_t)(14U + ip_tot);
		if (fb->len != expected_len)
			return false;
		if (rfc1071_csum(ip, 20) != 0)
			return false;
		uint32_t src_be, dst_be;
		memcpy(&src_be, ip + 12, 4);
		memcpy(&dst_be, ip + 16, 4);
		const uint8_t *l4 = ip + 20;
		size_t l4_len = (size_t)(ip_tot - 20U);
		uint8_t proto = ip[9];
		if (proto == IPPROTO_ICMP)
			return rfc1071_csum(l4, l4_len) == 0;
		if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
			uint8_t pseudo[12];
			memcpy(pseudo, &src_be, 4);
			memcpy(pseudo + 4, &dst_be, 4);
			pseudo[8] = 0;
			pseudo[9] = proto;
			put_be16(pseudo + 10, (uint16_t)l4_len);
			uint32_t s = csum_partial_be(pseudo, 12, 0);
			s = csum_partial_be(l4, l4_len, s);
			return csum_fold(s) == 0;
		}
		return false;
	}
	if (eth_type == ETH_P_IPV6) {
		const uint8_t *ip6 = fb->data + 14;
		uint16_t plen = get_be16(ip6 + 4);
		if (54U + plen > fb->len)
			return false;
		uint16_t expected_len = (54U + plen < TXGEN_MIN_L2) ? TXGEN_MIN_L2 : (uint16_t)(54U + plen);
		if (fb->len != expected_len)
			return false;
		uint8_t nh = ip6[6];
		if (nh == 59)
			return fb->len == 60U;
		/* RFC 8200 §8.1: IPv6 UDP checksum field MUST NOT be 0x0000 */
		if (nh == IPPROTO_UDP && (plen < 8U || get_be16(ip6 + 46) == 0))
			return false;
		struct in6_addr src6, dst6;
		memcpy(src6.s6_addr, ip6 + 8, 16);
		memcpy(dst6.s6_addr, ip6 + 24, 16);
		uint8_t pseudo[40];
		memcpy(pseudo, src6.s6_addr, 16);
		memcpy(pseudo + 16, dst6.s6_addr, 16);
		put_be32(pseudo + 32, plen);
		pseudo[36] = 0;
		pseudo[37] = 0;
		pseudo[38] = 0;
		pseudo[39] = nh;
		uint32_t s = csum_partial_be(pseudo, 40, 0);
		s = csum_partial_be(ip6 + 40, plen, s);
		return csum_fold(s) == 0;
	}
	return false;
}

static int run_self_test(void)
{
	struct txgen_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	parse_mac("02:24:11:00:00:01", cfg.src_mac);
	parse_mac("bc:24:11:62:80:25", cfg.dst_mac);
	inet_pton(AF_INET, "198.18.20.10", &cfg.dst_v4);
	inet_pton(AF_INET6, "2001:2:0:20::10", &cfg.dst_v6);

	/* Verify fail-closed lab destination allowlist */
	struct in_addr bad4;
	inet_pton(AF_INET, "8.8.8.8", &bad4);
	if (is_allowed_lab_dst_v4(bad4)) {
		fprintf(stderr, "self-test FAIL: 8.8.8.8 must be rejected\n");
		return 1;
	}
	inet_pton(AF_INET, "10.0.0.103", &bad4);
	if (is_allowed_lab_dst_v4(bad4)) {
		fprintf(stderr, "self-test FAIL: 10.0.0.103 mgmt IP must be rejected\n");
		return 1;
	}
	struct in6_addr bad6;
	inet_pton(AF_INET6, "fd00:10::1", &bad6);
	if (is_allowed_lab_dst_v6(&bad6)) {
		fprintf(stderr, "self-test FAIL: fd00:10::1 mgmt IPv6 must be rejected\n");
		return 1;
	}
	if (!is_allowed_lab_dst_v4(cfg.dst_v4) || !is_allowed_lab_dst_v6(&cfg.dst_v6)) {
		fprintf(stderr, "self-test FAIL: official RFC 2544/5180 VIPs must be allowed\n");
		return 1;
	}

	uint64_t rng = 0xCAFEBABE12345678ULL;
	uint32_t checked = 0;
	const enum profile_kind profs[] = {PROF_SYN, PROF_UDP, PROF_ICMP, PROF_ICMPV6, PROF_DNS, PROF_MIX, PROF_IMIX};
	const int fams[] = {AF_INET, AF_INET6};
	const uint32_t sizes[] = {0, 64, 84, 128, 512, 1518};
	for (size_t fi = 0; fi < 2; fi++) {
		cfg.family = fams[fi];
		for (size_t pi = 0; pi < sizeof(profs) / sizeof(profs[0]); pi++) {
			cfg.profile = profs[pi];
			for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {
				cfg.frame_wire_len = (cfg.profile == PROF_IMIX) ? 0U : sizes[si];
				for (uint32_t idx = 0; idx < 16; idx++) {
					struct frame_buf fb;
					build_one_frame(&cfg, idx, idx, &rng, &fb);
					if (cfg.family == AF_INET6 && cfg.profile == PROF_UDP && sizes[si] == 0U && fb.proto != IPPROTO_UDP) {
						fprintf(stderr, "self-test FAIL: default IPv6 UDP emitted proto=%u instead of 17\n", fb.proto);
						return 1;
					}
					if (!verify_frame_rfc(&fb)) {
						fprintf(stderr, "self-test FAIL: initial frame fam=%d prof=%zu sz=%u idx=%u\n",
						        cfg.family, pi, sizes[si], idx);
						return 1;
					}
					if (cfg.profile == PROF_DNS) {
						const uint8_t *udp = fb.data + fb.l4_off;
						const uint8_t *dns = udp + 8;
						static const uint8_t want_qname[] = {
							3, 'l', 'a', 'b', 5, 'l', 'a', 'p', 'i', 's',
							8, 'i', 'n', 't', 'e', 'r', 'n', 'a', 'l', 0
						};
						if (get_be16(udp + 2) != 53U || get_be16(dns + 4) != 1U ||
						    memcmp(dns + 12, want_qname, sizeof(want_qname)) != 0) {
							fprintf(stderr, "self-test FAIL: invalid DNS query wire format fam=%d sz=%u\n",
							        cfg.family, sizes[si]);
							return 1;
						}
					}
					mutate_frame_rfc1624(&fb, (uint16_t)(30000U + idx * 131U));
					if (!verify_frame_rfc(&fb)) {
						fprintf(stderr, "self-test FAIL: RFC1624 mutated frame fam=%d prof=%zu sz=%u idx=%u\n",
						        cfg.family, pi, sizes[si], idx);
						return 1;
					}
					checked++;
				}
			}
		}
	}
	printf("{\"self_test\":\"ok\",\"checked_frames\":%u}\n", checked);
	return 0;
}

/* --- Backend 1: AF_XDP Zero-Copy TX (Linux <linux/if_xdp.h>) --- */

struct xsk_ring_prod {
	uint32_t cached_prod;
	uint32_t cached_cons;
	uint32_t mask;
	uint32_t size;
	_Atomic uint32_t *producer;
	_Atomic uint32_t *consumer;
	struct xdp_desc *ring;
	_Atomic uint32_t *flags;
};

struct xsk_ring_cons {
	uint32_t cached_prod;
	uint32_t cached_cons;
	uint32_t mask;
	uint32_t size;
	_Atomic uint32_t *producer;
	_Atomic uint32_t *consumer;
	uint64_t *ring;
};

struct xsk_ctx {
	int fd;
	void *umem_area;
	size_t umem_len;
	void *tx_map;
	size_t tx_map_len;
	void *comp_map;
	size_t comp_map_len;
	struct xsk_ring_prod tx;
	struct xsk_ring_cons comp;
	bool zero_copy;
};

static void xsk_close(struct xsk_ctx *x)
{
	if (!x)
		return;
	if (x->tx_map && x->tx_map != MAP_FAILED)
		munmap(x->tx_map, x->tx_map_len);
	if (x->comp_map && x->comp_map != MAP_FAILED)
		munmap(x->comp_map, x->comp_map_len);
	if (x->umem_area && x->umem_area != MAP_FAILED)
		munmap(x->umem_area, x->umem_len);
	if (x->fd >= 0)
		close(x->fd);
	x->fd = -1;
}

static bool xsk_open_tx(struct xsk_ctx *x, const char *iface, uint32_t queue_id, bool require_zc)
{
	memset(x, 0, sizeof(*x));
	x->fd = -1;
	unsigned int ifindex = if_nametoindex(iface);
	if (ifindex == 0)
		return false;

	x->fd = socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0);
	if (x->fd < 0)
		return false;

	x->umem_len = (size_t)TXGEN_UMEM_FRAMES * TXGEN_UMEM_FRAME_SZ;
	x->umem_area = mmap(NULL, x->umem_len, PROT_READ | PROT_WRITE,
	                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (x->umem_area == MAP_FAILED) {
		xsk_close(x);
		return false;
	}

	struct xdp_umem_reg mr;
	memset(&mr, 0, sizeof(mr));
	mr.addr = (uint64_t)(uintptr_t)x->umem_area;
	mr.len = x->umem_len;
	mr.chunk_size = TXGEN_UMEM_FRAME_SZ;
	mr.headroom = 0;
	if (setsockopt(x->fd, SOL_XDP, XDP_UMEM_REG, &mr, sizeof(mr)) != 0) {
		xsk_close(x);
		return false;
	}

	int comp_sz = (int)TXGEN_RING_SZ;
	int tx_sz = (int)TXGEN_RING_SZ;
	if (setsockopt(x->fd, SOL_XDP, XDP_UMEM_COMPLETION_RING, &comp_sz, sizeof(comp_sz)) != 0 ||
	    setsockopt(x->fd, SOL_XDP, XDP_TX_RING, &tx_sz, sizeof(tx_sz)) != 0) {
		xsk_close(x);
		return false;
	}

	struct xdp_mmap_offsets off;
	socklen_t off_len = sizeof(off);
	if (getsockopt(x->fd, SOL_XDP, XDP_MMAP_OFFSETS, &off, &off_len) != 0) {
		xsk_close(x);
		return false;
	}

	x->comp_map_len = (size_t)off.cr.desc + (size_t)TXGEN_RING_SZ * sizeof(uint64_t);
	x->comp_map = mmap(NULL, x->comp_map_len, PROT_READ | PROT_WRITE,
	                   MAP_SHARED | MAP_POPULATE, x->fd, XDP_UMEM_PGOFF_COMPLETION_RING);
	if (x->comp_map == MAP_FAILED) {
		xsk_close(x);
		return false;
	}
	x->comp.producer = (_Atomic uint32_t *)((uint8_t *)x->comp_map + off.cr.producer);
	x->comp.consumer = (_Atomic uint32_t *)((uint8_t *)x->comp_map + off.cr.consumer);
	x->comp.ring = (uint64_t *)((uint8_t *)x->comp_map + off.cr.desc);
	x->comp.size = TXGEN_RING_SZ;
	x->comp.mask = TXGEN_RING_SZ - 1U;

	x->tx_map_len = (size_t)off.tx.desc + (size_t)TXGEN_RING_SZ * sizeof(struct xdp_desc);
	x->tx_map = mmap(NULL, x->tx_map_len, PROT_READ | PROT_WRITE,
	                 MAP_SHARED | MAP_POPULATE, x->fd, XDP_PGOFF_TX_RING);
	if (x->tx_map == MAP_FAILED) {
		xsk_close(x);
		return false;
	}
	x->tx.producer = (_Atomic uint32_t *)((uint8_t *)x->tx_map + off.tx.producer);
	x->tx.consumer = (_Atomic uint32_t *)((uint8_t *)x->tx_map + off.tx.consumer);
	x->tx.ring = (struct xdp_desc *)((uint8_t *)x->tx_map + off.tx.desc);
	x->tx.flags = (_Atomic uint32_t *)((uint8_t *)x->tx_map + off.tx.flags);
	x->tx.size = TXGEN_RING_SZ;
	x->tx.mask = TXGEN_RING_SZ - 1U;
	x->tx.cached_cons = TXGEN_RING_SZ;

	struct sockaddr_xdp sxdp;
	memset(&sxdp, 0, sizeof(sxdp));
	sxdp.sxdp_family = AF_XDP;
	sxdp.sxdp_ifindex = ifindex;
	sxdp.sxdp_queue_id = queue_id;
	sxdp.sxdp_flags = XDP_ZEROCOPY | XDP_USE_NEED_WAKEUP;

	if (bind(x->fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) == 0) {
		x->zero_copy = true;
		return true;
	}
	if (require_zc) {
		xsk_close(x);
		return false;
	}
	/* Explicit --backend afxdp fallback to XDP_COPY if driver lacks ZC */
	sxdp.sxdp_flags = XDP_COPY | XDP_USE_NEED_WAKEUP;
	if (bind(x->fd, (struct sockaddr *)&sxdp, sizeof(sxdp)) == 0) {
		x->zero_copy = false;
		return true;
	}
	xsk_close(x);
	return false;
}

/* --- Worker Execution (AF_XDP and AF_PACKET) --- */

struct worker_arg {
	const struct txgen_cfg *cfg;
	uint32_t tid;
	uint32_t n_threads;
	bool use_afxdp;
	bool afxdp_require_zc;
	uint64_t t_end_ns;
	uint64_t tx_packets;
	uint64_t tx_bytes;
	uint64_t send_errors;
	uint64_t backpressure_events;
	bool init_ok;
	bool zero_copy_active;
};

static void pin_worker(uint32_t tid)
{
	long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	if (ncpu <= 0)
		return;
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET((int)(tid % (uint32_t)ncpu), &set);
	(void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

static void *run_afxdp_worker(void *opaque)
{
	struct worker_arg *w = opaque;
	pin_worker(w->tid);

	struct xsk_ctx xsk;
	if (!xsk_open_tx(&xsk, w->cfg->iface, w->tid, w->afxdp_require_zc)) {
		w->init_ok = false;
		return NULL;
	}
	w->init_ok = true;
	w->zero_copy_active = xsk.zero_copy;

	/* Populate UMEM frames with RFC-valid pre-baked packets */
	uint16_t frame_lens[TXGEN_UMEM_FRAMES];
	uint64_t rng = w->cfg->seed ^ ((uint64_t)(w->tid + 1U) * 0x9E3779B97F4A7C15ULL);
	struct frame_buf tmp;
	for (uint32_t i = 0; i < TXGEN_UMEM_FRAMES; i++) {
		build_one_frame(w->cfg, i * w->n_threads + w->tid, i + w->tid, &rng, &tmp);
		memcpy((uint8_t *)xsk.umem_area + (size_t)i * TXGEN_UMEM_FRAME_SZ, tmp.data, tmp.len);
		frame_lens[i] = tmp.len;
	}

	uint64_t thread_pps = 0;
	if (w->cfg->target_pps > 0) {
		thread_pps = (w->cfg->target_pps / w->n_threads) +
		             ((uint64_t)w->tid < (w->cfg->target_pps % w->n_threads) ? 1ULL : 0ULL);
		if (thread_pps == 0)
			thread_pps = 1;
	}
	uint32_t max_batch = 64U;
	if (thread_pps > 0 && thread_pps < 200ULL)
		max_batch = 1U;
	else if (thread_pps > 0 && thread_pps < 2000ULL)
		max_batch = 4U;
	else if (thread_pps > 0 && thread_pps < 20000ULL)
		max_batch = 16U;
	double interval_ns = (thread_pps > 0) ? ((double)max_batch * 1e9 / (double)thread_pps) : 0.0;
	double credit_ns = (interval_ns > 0.0) ? (interval_ns * 1.5 < 15e6 ? interval_ns * 1.5 : 15e6) : 0.0;
	double next_due = (double)mono_ns();
	uint32_t cursor = 0;
	uint64_t outstanding = 0;

	while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
		uint64_t now = mono_ns();
		if (now >= w->t_end_ns)
			break;
		if (interval_ns > 0.0) {
			uint64_t due = (uint64_t)next_due;
			if (due >= w->t_end_ns)
				break;
			if (due > now) {
				uint64_t rem = due - now;
				if (rem > 250000ULL)
					sleep_ns(rem - 100000ULL);
				while (mono_ns() < due) {
					if (atomic_load_explicit(&g_stop, memory_order_relaxed))
						break;
				}
			}
			if (mono_ns() >= w->t_end_ns)
				break;
		}

		/* Reclaim completed descriptors */
		uint32_t comp_prod = atomic_load_explicit(xsk.comp.producer, memory_order_acquire);
		uint32_t completed = comp_prod - xsk.comp.cached_cons;
		if (completed > 0) {
			xsk.comp.cached_cons += completed;
			atomic_store_explicit(xsk.comp.consumer, xsk.comp.cached_cons, memory_order_release);
			if (completed >= outstanding)
				outstanding = 0;
			else
				outstanding -= completed;
		}

		uint32_t free_slots = xsk.tx.cached_cons - xsk.tx.cached_prod;
		if (free_slots < max_batch) {
			xsk.tx.cached_cons = atomic_load_explicit(xsk.tx.consumer, memory_order_acquire) + xsk.tx.size;
			free_slots = xsk.tx.cached_cons - xsk.tx.cached_prod;
		}
		uint32_t umem_avail = (outstanding < TXGEN_UMEM_FRAMES) ? (uint32_t)(TXGEN_UMEM_FRAMES - outstanding) : 0U;
		uint32_t batch = free_slots < max_batch ? free_slots : max_batch;
		if (batch > umem_avail)
			batch = umem_avail;

		if (batch > 0) {
			uint32_t prod = xsk.tx.cached_prod;
			for (uint32_t k = 0; k < batch; k++) {
				uint32_t fidx = (cursor + k) % TXGEN_UMEM_FRAMES;
				struct xdp_desc *d = &xsk.tx.ring[(prod + k) & xsk.tx.mask];
				d->addr = (uint64_t)fidx * TXGEN_UMEM_FRAME_SZ;
				d->len = frame_lens[fidx];
				d->options = 0;
				w->tx_bytes += frame_lens[fidx];
			}
			xsk.tx.cached_prod = prod + batch;
			atomic_store_explicit(xsk.tx.producer, xsk.tx.cached_prod, memory_order_release);
			/* Linux Documentation/networking/af_xdp.rst ("Need Wakeup"): full store-load
			 * barrier (smp_mb) required between storing tx.producer and reading tx.flags
			 * to prevent lost wakeups against ixgbe_xsk_wakeup. */
			atomic_thread_fence(memory_order_seq_cst);
			cursor = (cursor + batch) % TXGEN_UMEM_FRAMES;
			outstanding += batch;
			w->tx_packets += batch;
			if (interval_ns > 0.0) {
				uint64_t post = mono_ns();
				double step_ns = (double)batch * 1e9 / (double)thread_pps;
				double floor_due = (double)post - credit_ns;
				next_due = (next_due + step_ns > floor_due) ? (next_due + step_ns) : floor_due;
			}
		} else {
			sleep_ns(100000ULL);
		}

		/* Kick kernel/driver (ixgbe_xsk_wakeup) when NEED_WAKEUP is signaled */
		if ((atomic_load_explicit(xsk.tx.flags, memory_order_acquire) & XDP_RING_NEED_WAKEUP) != 0 || batch == 0) {
			ssize_t r = sendto(xsk.fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
			if (r < 0 && errno != EAGAIN && errno != EBUSY && errno != ENOBUFS && errno != EINTR)
				w->send_errors++;
		}
	}

	xsk_close(&xsk);
	return NULL;
}

static void *run_afpacket_worker(void *opaque)
{
	struct worker_arg *w = opaque;
	pin_worker(w->tid);

	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
	if (fd < 0) {
		perror("socket(AF_PACKET)");
		w->init_ok = false;
		return NULL;
	}

	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = (int)if_nametoindex(w->cfg->iface);
	sll.sll_protocol = htons(ETH_P_ALL);
	if (sll.sll_ifindex == 0 || bind(fd, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
		perror("bind(AF_PACKET)");
		close(fd);
		w->init_ok = false;
		return NULL;
	}

	int one = 1;
	(void)setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one));
	int sndbuf = 16 << 20;
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

	struct frame_buf *pool = calloc(TXGEN_POOL_FRAMES, sizeof(*pool));
	struct iovec *iovs = calloc(TXGEN_POOL_FRAMES, sizeof(*iovs));
	struct mmsghdr *msgs = calloc(TXGEN_BATCH_SIZE, sizeof(*msgs));
	if (!pool || !iovs || !msgs) {
		free(pool);
		free(iovs);
		free(msgs);
		close(fd);
		w->init_ok = false;
		return NULL;
	}

	uint64_t rng = w->cfg->seed ^ ((uint64_t)(w->tid + 1U) * 0xD1B54A32D192ED03ULL);
	for (uint32_t i = 0; i < TXGEN_POOL_FRAMES; i++) {
		build_one_frame(w->cfg, i * w->n_threads + w->tid, i + w->tid, &rng, &pool[i]);
		iovs[i].iov_base = pool[i].data;
		iovs[i].iov_len = pool[i].len;
	}

	w->init_ok = true;
	uint64_t thread_pps = 0;
	if (w->cfg->target_pps > 0) {
		thread_pps = (w->cfg->target_pps / w->n_threads) +
		             ((uint64_t)w->tid < (w->cfg->target_pps % w->n_threads) ? 1ULL : 0ULL);
		if (thread_pps == 0)
			thread_pps = 1;
	}
	uint32_t batch_sz = (thread_pps == 0 || thread_pps > 500000ULL) ? TXGEN_BATCH_SIZE : 64U;
	if (thread_pps > 0 && thread_pps < 200ULL)
		batch_sz = 1U;
	else if (thread_pps > 0 && thread_pps < 2000ULL)
		batch_sz = 4U;

	double interval_ns = (thread_pps > 0) ? ((double)batch_sz * 1e9 / (double)thread_pps) : 0.0;
	/* Bounded 15 ms catch-up credit absorbs KVM jitter without large post-stall bursts. */
	double credit_ns = (interval_ns > 0.0) ? (interval_ns * 1.5 < 15e6 ? interval_ns * 1.5 : 15e6) : 0.0;
	double next_due = (double)mono_ns();
	uint32_t base = 0;
	uint32_t round_ctr = 0;

	while (!atomic_load_explicit(&g_stop, memory_order_relaxed)) {
		uint64_t now = mono_ns();
		if (now >= w->t_end_ns)
			break;
		if (interval_ns > 0.0) {
			uint64_t due = (uint64_t)next_due;
			if (due >= w->t_end_ns)
				break;
			if (due > now) {
				uint64_t rem = due - now;
				if (rem > 2000000ULL)
					sleep_ns(rem - 1000000ULL);
				while (mono_ns() < due) {
					if (atomic_load_explicit(&g_stop, memory_order_relaxed))
						break;
				}
			}
			if (mono_ns() >= w->t_end_ns)
				break;
		}

		for (uint32_t k = 0; k < batch_sz; k++) {
			uint32_t idx = (base + k) % TXGEN_POOL_FRAMES;
			/* Rotate source port with O(1) RFC 1624 incremental checksum */
			uint16_t sp = (uint16_t)(10000U + ((idx * 31U + round_ctr * 17U + (uint32_t)(w->cfg->seed & 0xFFFFU) + w->tid * 97U) % 50000U));
			mutate_frame_rfc1624(&pool[idx], sp);
			memset(&msgs[k], 0, sizeof(msgs[k]));
			msgs[k].msg_hdr.msg_iov = &iovs[idx];
			msgs[k].msg_hdr.msg_iovlen = 1;
		}

		int rc = sendmmsg(fd, msgs, batch_sz, MSG_DONTWAIT);
		uint64_t post = mono_ns();
		uint32_t sent_cnt = 0;
		if (rc > 0) {
			sent_cnt = (uint32_t)rc;
			w->tx_packets += sent_cnt;
			for (int k = 0; k < rc; k++)
				w->tx_bytes += pool[(base + (uint32_t)k) % TXGEN_POOL_FRAMES].len;
			if (sent_cnt < batch_sz) {
				/* Non-blocking MSG_DONTWAIT partial write is transient TX-ring backpressure, not packet drop. */
				w->backpressure_events += (uint64_t)(batch_sz - sent_cnt);
				sched_yield();
			}
		} else {
			if (errno == ENOBUFS || errno == EAGAIN || errno == EWOULDBLOCK) {
				w->backpressure_events += (uint64_t)batch_sz;
				sleep_ns(200000ULL); /* 200 us micro-backoff prevents 100% busy-spin */
			} else {
				w->send_errors += (uint64_t)batch_sz;
				sleep_ns(200000ULL); /* prevent 100% CPU busy-spin on persistent non-ENOBUFS errors */
			}
		}
		base = (base + (sent_cnt > 0 ? sent_cnt : batch_sz)) % TXGEN_POOL_FRAMES;
		round_ctr++;
		if (interval_ns > 0.0 && sent_cnt > 0) {
			double step_ns = (double)sent_cnt * 1e9 / (double)thread_pps;
			double floor_due = (double)post - credit_ns;
			next_due = (next_due + step_ns > floor_due) ? (next_due + step_ns) : floor_due;
		}
	}

	free(pool);
	free(iovs);
	free(msgs);
	close(fd);
	return NULL;
}

/* --- Backend 3: Linux kernel pktgen (UDP IPv4 Wire-Max Sanity Only) --- */

static bool write_proc_cmd(const char *path, const char *cmd)
{
	int fd = open(path, O_WRONLY);
	if (fd < 0)
		return false;
	size_t len = strlen(cmd);
	ssize_t n = write(fd, cmd, len);
	close(fd);
	return n == (ssize_t)len;
}

static int run_pktgen_backend(const struct txgen_cfg *cfg)
{
	/* Kernel net/core/pktgen.c ONLY generates UDP frames; reject all other profiles explicitly. */
	if (cfg->profile != PROF_UDP || cfg->family != AF_INET) {
		fprintf(stderr,
		        "error: --backend pktgen supports IPv4 UDP only (net/core/pktgen.c limitation); "
		        "use --backend afxdp or --backend afpacket for SYN/ICMP/IPv6/IMIX\n");
		return 2;
	}
	if (access("/proc/net/pktgen/pgctrl", W_OK) != 0) {
		fprintf(stderr, "error: /proc/net/pktgen/pgctrl unavailable (load pktgen module and run as root)\n");
		return 1;
	}

	char thread_path[128];
	char dev_path[128];
	snprintf(thread_path, sizeof(thread_path), "/proc/net/pktgen/kpktgend_0");
	snprintf(dev_path, sizeof(dev_path), "/proc/net/pktgen/%s", cfg->iface);

	uint32_t l2_len = (cfg->frame_wire_len > 4U) ? (cfg->frame_wire_len - 4U)
	                : ((cfg->family == AF_INET6) ? 80U : 60U);
	if (l2_len < TXGEN_MIN_L2)
		l2_len = TXGEN_MIN_L2;
	if (l2_len > TXGEN_MAX_L2)
		l2_len = TXGEN_MAX_L2;

	uint64_t count = (cfg->target_pps > 0) ? (uint64_t)((double)cfg->target_pps * cfg->seconds) : 0ULL;
	uint64_t delay_ns = (cfg->target_pps > 0) ? (1000000000ULL / cfg->target_pps) : 0ULL;

	char cmd[256];
	(void)write_proc_cmd(thread_path, "rem_device_all");
	snprintf(cmd, sizeof(cmd), "add_device %s", cfg->iface);
	if (!write_proc_cmd(thread_path, cmd)) {
		fprintf(stderr, "error: pktgen add_device %s failed\n", cfg->iface);
		return 1;
	}

	bool ok = true;
	ok &= write_proc_cmd(dev_path, "clone_skb 0");
	/* net/core/pktgen.c spins once per burst: use burst=1 when paced (delay_ns > 0) */
	ok &= write_proc_cmd(dev_path, delay_ns > 0 ? "burst 1" : "burst 64");
	snprintf(cmd, sizeof(cmd), "pkt_size %u", l2_len);
	ok &= write_proc_cmd(dev_path, cmd);
	snprintf(cmd, sizeof(cmd), "count %" PRIu64, count);
	ok &= write_proc_cmd(dev_path, cmd);
	snprintf(cmd, sizeof(cmd), "delay %" PRIu64, delay_ns);
	ok &= write_proc_cmd(dev_path, cmd);
	if (cfg->ip_mode == IPMODE_BENIGN) {
		ok &= write_proc_cmd(dev_path, "src_min 198.18.10.10");
		ok &= write_proc_cmd(dev_path, "src_max 198.18.10.73");
	} else if (cfg->ip_mode == IPMODE_SHARED24) {
		ok &= write_proc_cmd(dev_path, "src_min 100.64.24.100");
		ok &= write_proc_cmd(dev_path, "src_max 100.64.24.254");
	} else {
		ok &= write_proc_cmd(dev_path, "src_min 198.19.1.1");
		ok &= write_proc_cmd(dev_path, "src_max 198.19.254.254");
	}
	snprintf(cmd, sizeof(cmd), "dst %s", cfg->dst_ip_str);
	ok &= write_proc_cmd(dev_path, cmd);
	snprintf(cmd, sizeof(cmd), "dst_mac %02x:%02x:%02x:%02x:%02x:%02x",
	         cfg->dst_mac[0], cfg->dst_mac[1], cfg->dst_mac[2],
	         cfg->dst_mac[3], cfg->dst_mac[4], cfg->dst_mac[5]);
	ok &= write_proc_cmd(dev_path, cmd);
	ok &= write_proc_cmd(dev_path, "udp_src_min 40000");
	ok &= write_proc_cmd(dev_path, "udp_src_max 59999");
	if (cfg->udp_dport > 0) {
		snprintf(cmd, sizeof(cmd), "udp_dst_min %u", (unsigned)cfg->udp_dport);
		ok &= write_proc_cmd(dev_path, cmd);
		snprintf(cmd, sizeof(cmd), "udp_dst_max %u", (unsigned)cfg->udp_dport);
		ok &= write_proc_cmd(dev_path, cmd);
	} else {
		ok &= write_proc_cmd(dev_path, "udp_dst_min 9000");
		ok &= write_proc_cmd(dev_path, "udp_dst_max 9002");
	}

	if (!ok) {
		(void)write_proc_cmd(thread_path, "rem_device_all");
		fprintf(stderr, "error: failed to program pktgen device %s\n", cfg->iface);
		return 1;
	}

	uint64_t t0 = mono_ns();
	pid_t child = fork();
	if (child < 0) {
		perror("fork(pktgen)");
		(void)write_proc_cmd(thread_path, "rem_device_all");
		return 1;
	}
	if (child == 0) {
		_exit(write_proc_cmd("/proc/net/pktgen/pgctrl", "start") ? 0 : 1);
	}
	uint64_t end_ns = t0 + (uint64_t)(cfg->seconds * 1e9);
	while (!atomic_load_explicit(&g_stop, memory_order_relaxed) && mono_ns() < end_ns)
		sleep_ns(10000000ULL);
	(void)write_proc_cmd("/proc/net/pktgen/pgctrl", "stop");
	kill(child, SIGTERM);
	(void)waitpid(child, NULL, 0);

	double elapsed = (double)(mono_ns() - t0) / 1e9;
	if (elapsed < 1e-6)
		elapsed = 1e-6;

	/* Parse Linux net/core/pktgen.c status line: "     pkts-sofar: <pkts>  errors: <errs>" */
	uint64_t tx_pkts = 0;
	uint64_t tx_errs = 0;
	FILE *rf = fopen(dev_path, "r");
	if (rf) {
		char line[256];
		while (fgets(line, sizeof(line), rf) != NULL) {
			const char *pos = strstr(line, "pkts-sofar:");
			if (pos != NULL) {
				unsigned long long sofar = 0;
				if (sscanf(pos + 11, "%llu", &sofar) == 1)
					tx_pkts = (uint64_t)sofar;
			}
			const char *epos = strstr(line, "errors:");
			if (epos != NULL) {
				unsigned long long errs = 0;
				if (sscanf(epos + 7, "%llu", &errs) == 1)
					tx_errs = (uint64_t)errs;
			}
		}
		fclose(rf);
	}
	(void)write_proc_cmd(thread_path, "rem_device_all");

	printf("{\"backend\":\"pktgen\",\"iface\":\"%s\",\"profile\":\"udp\",\"family\":\"ipv4\","
	       "\"target_pps\":%" PRIu64 ",\"duration_s\":%.4f,\"tx_packets\":%" PRIu64 ","
	       "\"tx_bytes\":%" PRIu64 ",\"send_errors\":%" PRIu64 ",\"achieved_pps\":%.1f}\n",
	       cfg->iface, cfg->target_pps, elapsed, tx_pkts, tx_pkts * l2_len, tx_errs,
	       (double)tx_pkts / elapsed);
	return 0;
}

/* --- CLI Parsing & Orchestration --- */

static const char *profile_name(enum profile_kind p)
{
	switch (p) {
	case PROF_SYN: return "syn";
	case PROF_UDP: return "udp";
	case PROF_ICMP: return "icmp";
	case PROF_ICMPV6: return "icmpv6";
	case PROF_DNS: return "dns";
	case PROF_MIX: return "mix";
	case PROF_IMIX: return "imix";
	}
	return "unknown";
}

static void usage(const char *prog)
{
	fprintf(stderr,
	        "Usage: %s [options]\n"
	        "  --iface <ifname>          Isolated lab TX interface\n"
	        "  --mgmt-iface <ifname>     Explicit OOB management interface to refuse\n"
	        "  --dst-mac <aa:bb:..:ff>   Next-hop DUT MAC address\n"
	        "  --dst-ip <ipv4|ipv6>      Target lab VIP (RFC 2544/5180/6598/lab only)\n"
	        "  --family <ipv4|ipv6>      IP family (default: ipv4)\n"
	        "  --profile <p>             syn|udp|icmp|icmpv6|dns|mix|imix (default: syn)\n"
	        "  --frame-size <N|IMIX>     Wire frame length 64..1518 or IMIX (default: 64)\n"
	        "  --dport <1..65535>        Override UDP destination port (default: 9000..9002)\n"
	        "  --ip-mode <m>             disjoint|shared24|benign (default: disjoint)\n"
	        "  --backend <b>             auto|afxdp|afpacket|pktgen (default: auto)\n"
	        "  --pps <N>                 Target aggregate PPS (0 = wire max)\n"
	        "  --seconds <F>             Transmission duration seconds (default: 5.0)\n"
	        "  --threads <N>             Worker threads (0 = auto, max %u)\n"
	        "  --seed <N>                Deterministic PRNG seed\n"
	        "  --isolated-confirmed      Mandatory safety confirmation for live TX\n"
	        "  --self-test               Run offline RFC 1071/1624/8200 & CIDR self-tests\n"
	        "  --dump-frames <N>         Emit N hex-encoded frames to stdout (no TX)\n",
	        prog, TXGEN_MAX_THREADS);
}

int main(int argc, char **argv)
{
	struct txgen_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.family = AF_INET;
	cfg.backend = BACKEND_AUTO;
	cfg.profile = PROF_SYN;
	cfg.ip_mode = IPMODE_DISJOINT;
	cfg.frame_wire_len = 0U; /* 0 = family-aware default (64B IPv4, 84B IPv6) */
	cfg.target_pps = 50000ULL;
	cfg.seconds = 5.0;
	cfg.seed = 2026ULL;
	parse_mac("02:24:11:00:00:01", cfg.src_mac);
	parse_mac("bc:24:11:62:80:25", cfg.dst_mac);
	snprintf(cfg.dst_ip_str, sizeof(cfg.dst_ip_str), "198.18.20.10");

	bool dst_ip_explicit = false;
	bool profile_explicit = false;
	bool frame_size_imix = false;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--self-test") == 0) {
			cfg.self_test = true;
		} else if (strcmp(argv[i], "--isolated-confirmed") == 0) {
			cfg.isolated_confirmed = true;
		} else if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc) {
			snprintf(cfg.iface, sizeof(cfg.iface), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--mgmt-iface") == 0 && i + 1 < argc) {
			snprintf(cfg.mgmt_iface, sizeof(cfg.mgmt_iface), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--dst-mac") == 0 && i + 1 < argc) {
			if (!parse_mac(argv[++i], cfg.dst_mac)) {
				fprintf(stderr, "error: invalid --dst-mac\n");
				return 2;
			}
		} else if (strcmp(argv[i], "--dst-ip") == 0 && i + 1 < argc) {
			snprintf(cfg.dst_ip_str, sizeof(cfg.dst_ip_str), "%s", argv[++i]);
			dst_ip_explicit = true;
		} else if (strcmp(argv[i], "--family") == 0 && i + 1 < argc) {
			const char *f = argv[++i];
			if (strcmp(f, "ipv4") == 0)
				cfg.family = AF_INET;
			else if (strcmp(f, "ipv6") == 0)
				cfg.family = AF_INET6;
			else {
				fprintf(stderr, "error: invalid --family '%s'\n", f);
				return 2;
			}
		} else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) {
			const char *p = argv[++i];
			profile_explicit = true;
			if (strcmp(p, "syn") == 0) cfg.profile = PROF_SYN;
			else if (strcmp(p, "udp") == 0) cfg.profile = PROF_UDP;
			else if (strcmp(p, "icmp") == 0) cfg.profile = PROF_ICMP;
			else if (strcmp(p, "icmpv6") == 0) cfg.profile = PROF_ICMPV6;
			else if (strcmp(p, "dns") == 0) cfg.profile = PROF_DNS;
			else if (strcmp(p, "mix") == 0) cfg.profile = PROF_MIX;
			else if (strcmp(p, "imix") == 0) cfg.profile = PROF_IMIX;
			else {
				fprintf(stderr, "error: invalid --profile '%s'\n", p);
				return 2;
			}
		} else if (strcmp(argv[i], "--frame-size") == 0 && i + 1 < argc) {
			const char *s = argv[++i];
			if (strcasecmp(s, "IMIX") == 0) {
				frame_size_imix = true;
				cfg.frame_wire_len = 0;
			} else {
				uint64_t v = 0;
				if (!parse_u64_strict(s, &v) || v < 64 || v > 1518) {
					fprintf(stderr, "error: --frame-size must be 64..1518 or IMIX\n");
					return 2;
				}
				frame_size_imix = false;
				cfg.frame_wire_len = (uint32_t)v;
			}
		} else if (strcmp(argv[i], "--dport") == 0 && i + 1 < argc) {
			uint64_t v = 0;
			if (!parse_u64_strict(argv[++i], &v) || v < 1 || v > 65535) {
				fprintf(stderr, "error: --dport must be 1..65535\n");
				return 2;
			}
			cfg.udp_dport = (uint16_t)v;
		} else if (strcmp(argv[i], "--ip-mode") == 0 && i + 1 < argc) {
			const char *m = argv[++i];
			if (strcmp(m, "disjoint") == 0) cfg.ip_mode = IPMODE_DISJOINT;
			else if (strcmp(m, "shared24") == 0) cfg.ip_mode = IPMODE_SHARED24;
			else if (strcmp(m, "benign") == 0) cfg.ip_mode = IPMODE_BENIGN;
			else {
				fprintf(stderr, "error: invalid --ip-mode '%s'\n", m);
				return 2;
			}
		} else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
			const char *b = argv[++i];
			if (strcmp(b, "auto") == 0) cfg.backend = BACKEND_AUTO;
			else if (strcmp(b, "afxdp") == 0) cfg.backend = BACKEND_AFXDP;
			else if (strcmp(b, "afpacket") == 0) cfg.backend = BACKEND_AFPACKET;
			else if (strcmp(b, "pktgen") == 0) cfg.backend = BACKEND_PKTGEN;
			else {
				fprintf(stderr, "error: invalid --backend '%s'\n", b);
				return 2;
			}
		} else if (strcmp(argv[i], "--pps") == 0 && i + 1 < argc) {
			if (!parse_u64_strict(argv[++i], &cfg.target_pps)) {
				fprintf(stderr, "error: invalid --pps (expected non-negative integer)\n");
				return 2;
			}
		} else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
			if (!parse_double_strict(argv[++i], &cfg.seconds) ||
			    !(cfg.seconds > 0.0 && cfg.seconds <= 86400.0)) {
				fprintf(stderr, "error: --seconds must be in (0, 86400]\n");
				return 2;
			}
		} else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
			uint64_t t = 0;
			if (!parse_u64_strict(argv[++i], &t) || t > TXGEN_MAX_THREADS) {
				fprintf(stderr, "error: --threads must be 0..%u\n", TXGEN_MAX_THREADS);
				return 2;
			}
			cfg.threads = (uint32_t)t;
		} else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
			if (!parse_u64_strict(argv[++i], &cfg.seed)) {
				fprintf(stderr, "error: invalid --seed\n");
				return 2;
			}
		} else if (strcmp(argv[i], "--dump-frames") == 0 && i + 1 < argc) {
			uint64_t df = 0;
			if (!parse_u64_strict(argv[++i], &df) || df > UINT32_MAX) {
				fprintf(stderr, "error: invalid --dump-frames\n");
				return 2;
			}
			cfg.dump_frames = (uint32_t)df;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "error: unknown argument '%s'\n", argv[i]);
			usage(argv[0]);
			return 2;
		}
	}

	if (cfg.self_test)
		return run_self_test();

	if (frame_size_imix) {
		if (profile_explicit && cfg.profile != PROF_IMIX && cfg.profile != PROF_UDP) {
			fprintf(stderr, "error: --frame-size IMIX is only valid with --profile imix or udp\n");
			return 2;
		}
		cfg.profile = PROF_IMIX;
	}

	if (cfg.family == AF_INET && cfg.profile == PROF_ICMPV6) {
		fprintf(stderr, "error: --profile icmpv6 requires --family ipv6\n");
		return 2;
	}
	if (cfg.backend == BACKEND_PKTGEN && (cfg.profile != PROF_UDP || cfg.family != AF_INET)) {
		fprintf(stderr,
		        "error: --backend pktgen supports IPv4 UDP only (net/core/pktgen.c limitation); "
		        "use --backend afxdp or --backend afpacket for SYN/ICMP/IPv6/IMIX\n");
		return 2;
	}

	if (!dst_ip_explicit && cfg.family == AF_INET6)
		snprintf(cfg.dst_ip_str, sizeof(cfg.dst_ip_str), "2001:2:0:20::10");

	if (cfg.family == AF_INET) {
		if (inet_pton(AF_INET, cfg.dst_ip_str, &cfg.dst_v4) != 1 || !is_allowed_lab_dst_v4(cfg.dst_v4)) {
			fprintf(stderr, "error: destination IPv4 '%s' is outside allowed isolated lab CIDRs\n", cfg.dst_ip_str);
			return 2;
		}
	} else {
		if (inet_pton(AF_INET6, cfg.dst_ip_str, &cfg.dst_v6) != 1 || !is_allowed_lab_dst_v6(&cfg.dst_v6)) {
			fprintf(stderr, "error: destination IPv6 '%s' is outside allowed isolated lab CIDRs\n", cfg.dst_ip_str);
			return 2;
		}
	}

	if (cfg.dump_frames > 0) {
		uint64_t rng = cfg.seed;
		for (uint32_t i = 0; i < cfg.dump_frames; i++) {
			struct frame_buf fb;
			build_one_frame(&cfg, i, i, &rng, &fb);
			for (uint16_t b = 0; b < fb.len; b++)
				printf("%02x", fb.data[b]);
			putchar('\n');
		}
		return 0;
	}

	if (!cfg.isolated_confirmed) {
		fprintf(stderr, "error: refusing to transmit without --isolated-confirmed\n");
		return 2;
	}
	if (!assert_lab_iface_safe(cfg.iface, cfg.mgmt_iface))
		return 2;
	if (!read_iface_mac(cfg.iface, cfg.src_mac)) {
		fprintf(stderr, "error: cannot read MAC address for '%s'\n", cfg.iface);
		return 2;
	}

	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handle_sig;
	(void)sigaction(SIGINT, &sa, NULL);
	(void)sigaction(SIGTERM, &sa, NULL);

	if (cfg.backend == BACKEND_PKTGEN)
		return run_pktgen_backend(&cfg);

	long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	uint32_t n_threads = cfg.threads;
	if (n_threads == 0) {
		if (cfg.target_pps == 0 || cfg.target_pps >= 200000ULL)
			n_threads = (ncpu > 1) ? (uint32_t)(ncpu < 4 ? ncpu : 4) : 1U;
		else
			n_threads = 1U;
	}

	/* Auto mode probes AF_XDP XDP_ZEROCOPY first (ixgbe 10GbE); falls back seamlessly to AF_PACKET on virtio_net */
	bool use_afxdp = (cfg.backend == BACKEND_AFXDP);
	bool afxdp_req_zc = (cfg.backend == BACKEND_AUTO);
	if (cfg.backend == BACKEND_AUTO) {
		struct xsk_ctx probe;
		if (xsk_open_tx(&probe, cfg.iface, 0, true)) {
			xsk_close(&probe);
			use_afxdp = true;
		}
	}
	if (use_afxdp) {
		char qdir[128];
		snprintf(qdir, sizeof(qdir), "/sys/class/net/%s/queues", cfg.iface);
		DIR *d = opendir(qdir);
		if (d) {
			uint32_t tx_queues = 0;
			struct dirent *ent;
			while ((ent = readdir(d)) != NULL) {
				if (strncmp(ent->d_name, "tx-", 3) == 0)
					tx_queues++;
			}
			closedir(d);
			if (tx_queues > 0 && n_threads > tx_queues)
				n_threads = tx_queues;
		}
	}

	struct worker_arg args[TXGEN_MAX_THREADS];
	pthread_t tids[TXGEN_MAX_THREADS];
	memset(args, 0, sizeof(args));
	uint64_t t_start = mono_ns();
	uint64_t t_end = t_start + (uint64_t)(cfg.seconds * 1e9);

	for (uint32_t i = 0; i < n_threads; i++) {
		args[i].cfg = &cfg;
		args[i].tid = i;
		args[i].n_threads = n_threads;
		args[i].use_afxdp = use_afxdp;
		args[i].afxdp_require_zc = afxdp_req_zc;
		args[i].t_end_ns = t_end;
		int err = pthread_create(&tids[i], NULL, use_afxdp ? run_afxdp_worker : run_afpacket_worker, &args[i]);
		if (err != 0) {
			fprintf(stderr, "error: pthread_create(%u): %s\n", i, strerror(err));
			atomic_store_explicit(&g_stop, true, memory_order_relaxed);
			for (uint32_t j = 0; j < i; j++)
				pthread_join(tids[j], NULL);
			return 1;
		}
	}

	uint64_t tot_pkts = 0, tot_bytes = 0, tot_errs = 0, tot_bp = 0;
	bool any_fail = false;
	bool zc_active = false;
	for (uint32_t i = 0; i < n_threads; i++) {
		pthread_join(tids[i], NULL);
		if (!args[i].init_ok)
			any_fail = true;
		tot_pkts += args[i].tx_packets;
		tot_bytes += args[i].tx_bytes;
		tot_errs += args[i].send_errors;
		tot_bp += args[i].backpressure_events;
		zc_active |= args[i].zero_copy_active;
	}
	if (any_fail) {
		fprintf(stderr, "error: one or more TX workers failed to initialize on %s\n", cfg.iface);
		return 1;
	}

	double elapsed = (double)(mono_ns() - t_start) / 1e9;
	if (elapsed < 1e-6)
		elapsed = 1e-6;
	const char *bname = use_afxdp ? (zc_active ? "afxdp_zerocopy" : "afxdp_copy") : "afpacket";
	double achieved_pps = (double)tot_pkts / elapsed;
	double drift_pct = (cfg.target_pps > 0)
		? ((achieved_pps - (double)cfg.target_pps) * 100.0 / (double)cfg.target_pps)
		: 0.0;
	printf("{\"backend\":\"%s\",\"iface\":\"%s\",\"profile\":\"%s\",\"family\":\"%s\","
	       "\"threads\":%u,\"target_pps\":%" PRIu64 ",\"duration_s\":%.4f,"
	       "\"tx_packets\":%" PRIu64 ",\"tx_bytes\":%" PRIu64 ",\"send_errors\":%" PRIu64 ","
	       "\"backpressure_events\":%" PRIu64 ",\"achieved_pps\":%.1f,\"offered_pps_drift_pct\":%.3f}\n",
	       bname, cfg.iface, profile_name(cfg.profile),
	       cfg.family == AF_INET6 ? "ipv6" : "ipv4",
	       n_threads, cfg.target_pps, elapsed, tot_pkts, tot_bytes, tot_errs, tot_bp,
	       achieved_pps, drift_pct);
	return 0;
}

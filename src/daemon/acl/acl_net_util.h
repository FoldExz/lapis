/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_DAEMON_ACL_NET_UTIL_H
#define LAPIS_DAEMON_ACL_NET_UTIL_H

#include <linux/types.h>
#include <string.h>

/* Shared internal IPv4/IPv6 network validation helpers (AUD-06; zero ABI impact). */
static inline int lapis_cidrs_overlap(__u32 a_net, __u32 a_mask, __u32 b_net, __u32 b_mask)
{
	__u32 common = a_mask & b_mask;
	return (a_net & common) == (b_net & common);
}

static inline int lapis_is_ipv4_mapped_v6(const __u8 ip[16], __u8 plen)
{
	static const __u8 v4m_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
	return plen >= 96 && memcmp(ip, v4m_prefix, 12) == 0;
}

#endif /* LAPIS_DAEMON_ACL_NET_UTIL_H */

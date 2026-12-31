/* LAPIS Programmable eBPF ACL — Dynamic Sources Implementation (Sub-Gate 2.4). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "acl_dynamic.h"
#include "cfg_store.h"
#include "ctl_server.h"
#include "daemon_state.h"
#include "lapis/userspace/bundle.h"

static pthread_mutex_t fqdn_timer_lock = PTHREAD_MUTEX_INITIALIZER;
__u64 acl_dynamic_fqdn_epoch;
/* Snapshot of management/gateway/protected IPv4 (network order) taken on the main thread
 * before the resolver thread starts (F-18: DNS answers must not target these addresses). */
static __u32 fqdn_guard_ips[4];
static struct lapis_acl_confirm_guard fqdn_probe_guard;
static __u64 fqdn_next_refresh_ns[LAPIS_ACL_MAX_FQDNS];

static struct {
	int active;
	pthread_t thread;
	_Atomic int done;
	int changed;
	__u64 base_gen;
	__u64 now_ns;
	struct lapis_acl_policy *pol_copy;
} fqdn_worker;

static int cmp_cidr4_canon(const void *a, const void *b)
{
	const struct lapis_acl_cidr4 *ca = a, *cb = b;
	__u32 ha = ntohl(ca->ip), hb = ntohl(cb->ip);
	if (ha != hb) return ha < hb ? -1 : 1;
	if (ca->prefixlen != cb->prefixlen) return ca->prefixlen < cb->prefixlen ? -1 : 1;
	return 0;
}

static int cmp_cidr6_canon(const void *a, const void *b)
{
	const struct lapis_acl_cidr6 *ca = a, *cb = b;
	int c = memcmp(ca->ip, cb->ip, 16);
	if (c != 0) return c;
	if (ca->prefixlen != cb->prefixlen) return ca->prefixlen < cb->prefixlen ? -1 : 1;
	return 0;
}

static struct lapis_acl_lpm_v4_key ep4_norm_key(const struct lapis_acl_lpm_v4_key *in)
{
	struct lapis_acl_lpm_v4_key out = *in;
	if (out.prefixlen > 32) out.prefixlen = 32;
	__u32 mask = out.prefixlen == 0 ? 0U : (out.prefixlen >= 32 ? ~0U : htonl(~0U << (32U - out.prefixlen)));
	out.ip4 &= mask;
	return out;
}

static int ep4_prefix_covers(const struct lapis_acl_cidr4 *parent,
                             const struct lapis_acl_lpm_v4_key *child)
{
	if (parent->prefixlen > child->prefixlen) return 0;
	if (parent->prefixlen == 0) return 1;
	__u32 mask = parent->prefixlen >= 32 ? ~0U : htonl(~0U << (32U - parent->prefixlen));
	return (parent->ip & mask) == (child->ip4 & mask);
}

/* Compute effective static endpoint-group value for `key` at time `now`,
 * skipping expired static entries and preserving the earliest active TTL
 * so TTL-bearing static entries are never restored as permanent (exp_ns == 0). */
static void compute_static_ep4_effective(const struct lapis_acl_policy *policy,
                                         const struct lapis_acl_lpm_v4_key *key,
                                         __u64 now, int *has_exact_live,
                                         struct lapis_acl_ep_val *out)
{
	int exact = 0;
	struct lapis_acl_ep_val eff = {};
	__u64 min_ttl_exp = 0;

	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
		const struct lapis_acl_ep4_def *sp = &policy->ep_v4[i];
		if (!sp->used) continue;
		if (sp->val.exp_ns && now >= sp->val.exp_ns) continue;
		if (sp->cidr.prefixlen == key->prefixlen && sp->cidr.ip == key->ip4)
			exact = 1;
		if (ep4_prefix_covers(&sp->cidr, key)) {
			eff.user_grp_mask |= sp->val.user_grp_mask;
			eff.dev_grp_mask  |= sp->val.dev_grp_mask;
			if (sp->val.exp_ns && (!min_ttl_exp || sp->val.exp_ns < min_ttl_exp))
				min_ttl_exp = sp->val.exp_ns;
		}
	}
	eff.exp_ns = min_ttl_exp;
	if (has_exact_live) *has_exact_live = exact;
	if (out) *out = eff;
}

static void merge_ep_val_with_static(struct lapis_acl_ep_val *dst,
                                     const struct lapis_acl_ep_val *static_eff)
{
	dst->user_grp_mask |= static_eff->user_grp_mask;
	dst->dev_grp_mask  |= static_eff->dev_grp_mask;
	if (static_eff->exp_ns && (!dst->exp_ns || static_eff->exp_ns < dst->exp_ns))
		dst->exp_ns = static_eff->exp_ns;
}

void acl_dynamic_reset_fqdn_timers(void)
{
	pthread_mutex_lock(&fqdn_timer_lock);
	memset(fqdn_next_refresh_ns, 0, sizeof(fqdn_next_refresh_ns));
	pthread_mutex_unlock(&fqdn_timer_lock);
}

__u64 acl_eval_schedules_utc(const struct lapis_acl_policy *pol, time_t now_utc)
{
	if (!pol) return 0ULL;
	struct tm tm_utc;
	if (!gmtime_r(&now_utc, &tm_utc)) return 0ULL;
	unsigned wday = (unsigned)tm_utc.tm_wday % 7U;
	unsigned wday_bit = 1U << wday;
	unsigned prev_wday_bit = 1U << ((wday + 6U) % 7U);
	unsigned cur_min = (unsigned)tm_utc.tm_hour * 60U + (unsigned)tm_utc.tm_min;
	__u64 mask = 0ULL;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SCHEDULES; i++) {
		const struct lapis_acl_sched_def *s = &pol->schedules[i];
		if (!s->used) continue;
		unsigned start_m = (unsigned)s->start_hour * 60U + (unsigned)s->start_min;
		unsigned end_m   = (unsigned)s->end_hour * 60U + (unsigned)s->end_min;
		int active = 0;
		if (start_m == end_m)
			active = !!(s->days_mask & wday_bit); /* 24h window on matching days */
		else if (start_m < end_m)
			active = !!(s->days_mask & wday_bit) && (cur_min >= start_m && cur_min < end_m);
		else
			/* Overnight wrap: [start_m..24:00) on today's day, [00:00..end_m) from yesterday's day */
			active = (!!(s->days_mask & wday_bit) && cur_min >= start_m) ||
			         (!!(s->days_mask & prev_wday_bit) && cur_min < end_m);
		if (active)
			mask |= (1ULL << i);
	}
	return mask;
}

void acl_dynamic_eval_mask_only(const struct lapis_acl_policy *pol)
{
	if (!pol) return;
	__u64 mask = acl_eval_schedules_utc(pol, time(NULL));
	pthread_mutex_lock(&acl_sched_lock);
	acl_active_sched_mask = mask;
	pthread_mutex_unlock(&acl_sched_lock);
}

int acl_dynamic_sync_schedules(const struct lapis_acl_policy *pol, struct lapis_acl_map_fds *fds)
{
	static int initialized;
	if (!pol) return 0;
	__u64 mask = acl_eval_schedules_utc(pol, time(NULL));
	pthread_mutex_lock(&acl_sched_lock);
	int rc = 0;
	if (!initialized || acl_active_sched_mask != mask) {
		rc = acl_writer_set_sched_mask(fds, mask);
		initialized = rc == 0;
		if (!rc) acl_active_sched_mask = mask;
	}
	pthread_mutex_unlock(&acl_sched_lock);
	return rc;
}

/* Always-forbidden IPs: F-18 management/gateway/protected + bogon/loopback/multicast. */
static int fqdn_ip4_is_forbidden(__u32 ip_be)
{
	for (unsigned g = 0; g < sizeof(fqdn_guard_ips) / sizeof(fqdn_guard_ips[0]); g++)
		if (fqdn_guard_ips[g] && fqdn_guard_ips[g] == ip_be) return 1;
	if (fqdn_probe_guard.enabled) {
		if (fqdn_probe_guard.dst_ip && fqdn_probe_guard.dst_ip == ip_be) return 1;
		if (fqdn_probe_guard.has_allowlist) {
			for (unsigned i = 0; i < fqdn_probe_guard.allow_count && i < LAPIS_ACL_CONFIRM_ALLOW_MAX; i++) {
				if (fqdn_probe_guard.allow_mask[i] &&
				    (ip_be & fqdn_probe_guard.allow_mask[i]) == (fqdn_probe_guard.allow_net[i] & fqdn_probe_guard.allow_mask[i]))
					return 1;
			}
		}
	}
	__u32 h = ntohl(ip_be);
	if ((h & 0xFF000000U) == 0x00000000U) return 1; /* 0.0.0.0/8 */
	if ((h & 0xFF000000U) == 0x7F000000U) return 1; /* 127.0.0.0/8 */
	if ((h & 0xF0000000U) == 0xE0000000U) return 1; /* 224.0.0.0/4 + 240.0.0.0/4 */
	return 0;
}

static int fqdn_ip4_is_private(__u32 ip_be)
{
	__u32 h = ntohl(ip_be);
	if ((h & 0xFF000000U) == 0x0A000000U) return 1; /* 10.0.0.0/8 */
	if ((h & 0xFFC00000U) == 0x64400000U) return 1; /* 100.64.0.0/10 */
	if ((h & 0xFFFF0000U) == 0xA9FE0000U) return 1; /* 169.254.0.0/16 */
	if ((h & 0xFFF00000U) == 0xAC100000U) return 1; /* 172.16.0.0/12 */
	if ((h & 0xFFFFFF00U) == 0xC0000000U) return 1; /* 192.0.0.0/24 */
	if ((h & 0xFFFF0000U) == 0xC0A80000U) return 1; /* 192.168.0.0/16 */
	return 0;
}

/* Always-forbidden IPv6 addresses even with --allow-private (A06-4). */
static int fqdn_ip6_is_forbidden(const __u8 ip[16])
{
	static const __u8 zero16[16] = {0};
	static const __u8 loop16[16] = {0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1};
	static const __u8 v4m[12] = {0,0,0,0, 0,0,0,0, 0,0,0xFF,0xFF};
	if (memcmp(ip, zero16, 16) == 0 || memcmp(ip, loop16, 16) == 0) return 1;
	if (ip[0] == 0xFFU) return 1;            /* ff00::/8 multicast */
	if (memcmp(ip, v4m, 12) == 0) return 1;  /* ::ffff:0:0/96 IPv4-mapped */
	return 0;
}

static int fqdn_ip6_is_private(const __u8 ip[16])
{
	if ((ip[0] & 0xFEU) == 0xFCU) return 1;                   /* fc00::/7 ULA */
	if (ip[0] == 0xFEU && (ip[1] & 0xC0U) == 0x80U) return 1; /* fe80::/10 link-local */
	return 0;
}

static int fqdn_shares_pfx_set(const struct lapis_acl_policy *pol, unsigned idx)
{
	const struct lapis_acl_fqdn_def *fq = &pol->fqdns[idx];
	for (unsigned j = 0; j < LAPIS_ACL_MAX_FQDNS; j++) {
		if (j == idx || !pol->fqdns[j].used) continue;
		if (pol->fqdns[j].is_v6 == fq->is_v6 &&
		    pol->fqdns[j].pfx_set_idx == fq->pfx_set_idx)
			return 1;
	}
	return 0;
}

int acl_dynamic_refresh_fqdns(struct lapis_acl_policy *pol, __u64 now_ns)
{
	if (!pol) return 0;
	int changed = 0;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
		struct lapis_acl_fqdn_def *fq = &pol->fqdns[i];
		if (!fq->used || !fq->hostname[0] || fq->pfx_set_idx >= LAPIS_ACL_MAX_SETS)
			continue;
		pthread_mutex_lock(&fqdn_timer_lock);
		__u64 next_ns = fqdn_next_refresh_ns[i];
		pthread_mutex_unlock(&fqdn_timer_lock);
		if (next_ns && now_ns < next_ns)
			continue;

		struct addrinfo hints, *res = NULL;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = fq->is_v6 ? AF_INET6 : AF_INET;
		hints.ai_socktype = SOCK_STREAM;
		int gai = getaddrinfo(fq->hostname, NULL, &hints, &res);
		__u32 clamped_ttl = fq->ttl_s ? fq->ttl_s : 60U;
		if (clamped_ttl < 30U) clamped_ttl = 30U;
		if (clamped_ttl > 86400U) clamped_ttl = 86400U;
		__u64 ttl_ns = (__u64)clamped_ttl * L_NS;
		if (gai != 0 || !res) {
			/* Fail-stale: keep last resolved prefix-set on DNS failure, retry in 30s. */
			fq->flags |= LAPIS_FQDN_F_STALE;
			pthread_mutex_lock(&fqdn_timer_lock);
			fqdn_next_refresh_ns[i] = now_ns + 30ULL * L_NS;
			pthread_mutex_unlock(&fqdn_timer_lock);
			continue;
		}
		int allow_priv = !!(fq->flags & LAPIS_FQDN_F_ALLOW_PRIVATE);
		int shared_set = fqdn_shares_pfx_set(pol, i);
		if (!fq->is_v6) {
			struct lapis_acl_cidr4 all4[128];
			unsigned n_all = 0;
			if (shared_set && pol->pfx_sets[fq->pfx_set_idx].used) {
				const struct lapis_acl_pfx_set_def *cur = &pol->pfx_sets[fq->pfx_set_idx];
				for (unsigned k = 0; k < cur->count && k < 32 && n_all < 128; k++)
					all4[n_all++] = cur->cidrs[k];
			}
			unsigned n_resolved = 0;
			for (struct addrinfo *ai = res; ai && n_all < 128; ai = ai->ai_next) {
				if (ai->ai_family != AF_INET) continue;
				const struct sockaddr_in *sin = (const struct sockaddr_in *)ai->ai_addr;
				if (fqdn_ip4_is_forbidden(sin->sin_addr.s_addr)) continue;
				if (!allow_priv && fqdn_ip4_is_private(sin->sin_addr.s_addr)) continue;
				n_resolved++;
				int dup = 0;
				for (unsigned j = 0; j < n_all; j++)
					if (all4[j].ip == sin->sin_addr.s_addr && all4[j].prefixlen == 32) { dup = 1; break; }
				if (!dup) {
					all4[n_all++] = (struct lapis_acl_cidr4){ .ip = sin->sin_addr.s_addr, .prefixlen = 32 };
				}
			}
			if (n_resolved == 0) {
				fq->flags |= LAPIS_FQDN_F_STALE;
				freeaddrinfo(res);
				pthread_mutex_lock(&fqdn_timer_lock);
				fqdn_next_refresh_ns[i] = now_ns + 30ULL * L_NS;
				pthread_mutex_unlock(&fqdn_timer_lock);
				continue;
			}
			fq->flags &= (__u8)~LAPIS_FQDN_F_STALE;
			if (n_all > 1) qsort(all4, n_all, sizeof(all4[0]), cmp_cidr4_canon);
			if (n_all > 32) fq->flags |= LAPIS_FQDN_F_TRUNCATED;
			else            fq->flags &= (__u8)~LAPIS_FQDN_F_TRUNCATED;
			struct lapis_acl_pfx_set_def next = { .used = 1, .count = (__u8)(n_all > 32 ? 32 : n_all) };
			memcpy(next.cidrs, all4, next.count * sizeof(next.cidrs[0]));
			if (memcmp(&pol->pfx_sets[fq->pfx_set_idx], &next, sizeof(next)) != 0) {
				pol->pfx_sets[fq->pfx_set_idx] = next;
				changed++;
			}
		} else {
			struct lapis_acl_cidr6 all6[128];
			unsigned n_all = 0;
			if (shared_set && pol->pfx6_sets[fq->pfx_set_idx].used) {
				const struct lapis_acl_pfx6_set_def *cur = &pol->pfx6_sets[fq->pfx_set_idx];
				for (unsigned k = 0; k < cur->count && k < 32 && n_all < 128; k++)
					all6[n_all++] = cur->cidrs[k];
			}
			unsigned n_resolved = 0;
			for (struct addrinfo *ai = res; ai && n_all < 128; ai = ai->ai_next) {
				if (ai->ai_family != AF_INET6) continue;
				const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ai->ai_addr;
				if (fqdn_ip6_is_forbidden(sin6->sin6_addr.s6_addr)) continue;
				if (!allow_priv && fqdn_ip6_is_private(sin6->sin6_addr.s6_addr)) continue;
				n_resolved++;
				int dup = 0;
				for (unsigned j = 0; j < n_all; j++)
					if (all6[j].prefixlen == 128 && !memcmp(all6[j].ip, sin6->sin6_addr.s6_addr, 16)) { dup = 1; break; }
				if (!dup) {
					memcpy(all6[n_all].ip, sin6->sin6_addr.s6_addr, 16);
					all6[n_all].prefixlen = 128;
					n_all++;
				}
			}
			if (n_resolved == 0) {
				fq->flags |= LAPIS_FQDN_F_STALE;
				freeaddrinfo(res);
				pthread_mutex_lock(&fqdn_timer_lock);
				fqdn_next_refresh_ns[i] = now_ns + 30ULL * L_NS;
				pthread_mutex_unlock(&fqdn_timer_lock);
				continue;
			}
			fq->flags &= (__u8)~LAPIS_FQDN_F_STALE;
			if (n_all > 1) qsort(all6, n_all, sizeof(all6[0]), cmp_cidr6_canon);
			if (n_all > 32) fq->flags |= LAPIS_FQDN_F_TRUNCATED;
			else            fq->flags &= (__u8)~LAPIS_FQDN_F_TRUNCATED;
			struct lapis_acl_pfx6_set_def next = { .used = 1, .count = (__u8)(n_all > 32 ? 32 : n_all) };
			memcpy(next.cidrs, all6, next.count * sizeof(next.cidrs[0]));
			if (memcmp(&pol->pfx6_sets[fq->pfx_set_idx], &next, sizeof(next)) != 0) {
				pol->pfx6_sets[fq->pfx_set_idx] = next;
				changed++;
			}
		}
		freeaddrinfo(res);
		pthread_mutex_lock(&fqdn_timer_lock);
		fqdn_next_refresh_ns[i] = now_ns + ttl_ns;
		pthread_mutex_unlock(&fqdn_timer_lock);
	}
	return changed;
}

int acl_dynamic_ep4_upsert(struct lapis_acl_map_fds *fds, __u32 active_slot, int dual_slot,
                           const struct lapis_acl_lpm_v4_key *key,
                           __u64 user_grp_mask, __u64 dev_grp_mask, __u32 ttl_s)
{
	if (!key || active_slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	struct lapis_acl_lpm_v4_key norm = ep4_norm_key(key);
	if (ttl_s && norm.prefixlen != 32U) return -EINVAL;
	key = &norm;
	__u64 now = boot_ns();
	struct lapis_acl_ep_val val = {
		.user_grp_mask = user_grp_mask,
		.dev_grp_mask = dev_grp_mask,
		.exp_ns = ttl_s ? now + (__u64)ttl_s * L_NS : 0ULL,
	};
	pthread_mutex_lock(&acl_ep_lock);
	int found = -1;
	for (__u32 i = 0; i < acl_dyn_ep4_count && i < LAPIS_ACL_DYN_EP_MAX; i++) {
		if (acl_dyn_ep4[i].key.prefixlen == key->prefixlen &&
		    acl_dyn_ep4[i].key.ip4 == key->ip4) {
			found = (int)i;
			break;
		}
	}
	if (found < 0 && acl_dyn_ep4_count >= LAPIS_ACL_DYN_EP_MAX) {
		pthread_mutex_unlock(&acl_ep_lock);
		return -ENOSPC;
	}

	/* Inherit encompassing live static parent CIDR endpoint group masks & expiry. */
	int has_exact_static = 0;
	struct lapis_acl_ep_val static_eff = {};
	compute_static_ep4_effective(&running_acl_policy, key, now, &has_exact_static, &static_eff);

	struct lapis_acl_ep_val eff = val;
	if (has_exact_static && !static_eff.exp_ns) {
		/* CTRL-AUD-06: Match acl_compiled_merge_ep4() semantics — reject timed
		 * overlay on exact permanent static entry so live BPF never drifts from commit. */
		if (val.exp_ns) {
			pthread_mutex_unlock(&acl_ep_lock);
			return -EEXIST;
		}
		merge_ep_val_with_static(&eff, &static_eff);
	} else {
		merge_ep_val_with_static(&eff, &static_eff);
	}

	/* Snapshot prior effective BPF value so slot 1 can be rolled back if slot 2 fails. */
	int had_prev = 0;
	struct lapis_acl_ep_val prev_eff = {};
	if (found >= 0) {
		prev_eff = acl_dyn_ep4[found].val;
		merge_ep_val_with_static(&prev_eff, &static_eff);
		had_prev = 1;
	} else if (has_exact_static) {
		prev_eff = static_eff;
		had_prev = 1;
	}

	int rc = 0;
	if (fds && fds->ep_v4_slots_fd >= 0) {
		rc = acl_writer_upsert_ep_v4(fds, active_slot, key, &eff);
		if (rc != 0) {
			pthread_mutex_unlock(&acl_ep_lock);
			return rc;
		}
		if (dual_slot) {
			struct lapis_acl_ep_val rollback_static = {}, rollback_eff = val;
			int rollback_exact;
			compute_static_ep4_effective(&rollback_acl_policy, key, now, &rollback_exact, &rollback_static);
			if (rollback_exact && !rollback_static.exp_ns) {
				if (val.exp_ns) rollback_eff = rollback_static;
				else merge_ep_val_with_static(&rollback_eff, &rollback_static);
			} else {
				merge_ep_val_with_static(&rollback_eff, &rollback_static);
			}
			int rc2 = acl_writer_upsert_ep_v4(fds, active_slot ^ 1U, key, &rollback_eff);
			if (rc2 != 0) {
				if (had_prev)
					(void)acl_writer_upsert_ep_v4(fds, active_slot, key, &prev_eff);
				else
					(void)acl_writer_evict_ep_v4(fds, active_slot, key);
				pthread_mutex_unlock(&acl_ep_lock);
				return rc2;
			}
		}
	}

	if (found >= 0) {
		acl_dyn_ep4[found].val = val;
	} else {
		acl_dyn_ep4[acl_dyn_ep4_count++] = (struct lapis_acl_ep4_ent){ .key = *key, .val = val };
	}
	pthread_mutex_unlock(&acl_ep_lock);
	return 0;
}

int acl_dynamic_ep4_evict(struct lapis_acl_map_fds *fds, __u32 active_slot, int dual_slot,
                          const struct lapis_acl_lpm_v4_key *key)
{
	if (!key || active_slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	struct lapis_acl_lpm_v4_key norm = ep4_norm_key(key);
	key = &norm;
	__u64 now = boot_ns();
	pthread_mutex_lock(&acl_ep_lock);
	int found = -1;
	for (__u32 i = 0; i < acl_dyn_ep4_count && i < LAPIS_ACL_DYN_EP_MAX; i++) {
		if (acl_dyn_ep4[i].key.prefixlen == key->prefixlen &&
		    acl_dyn_ep4[i].key.ip4 == key->ip4) {
			found = (int)i;
			break;
		}
	}
	/* If a live static policy entry has this exact prefix, restore it (with static parents & TTL). */
	int has_exact_static = 0;
	struct lapis_acl_ep_val static_eff = {};
	compute_static_ep4_effective(&running_acl_policy, key, now, &has_exact_static, &static_eff);

	int had_prev = 0;
	struct lapis_acl_ep_val prev_eff = {};
	if (found >= 0) {
		prev_eff = acl_dyn_ep4[found].val;
		merge_ep_val_with_static(&prev_eff, &static_eff);
		had_prev = 1;
	}

	int rc = 0;
	if (fds && fds->ep_v4_slots_fd >= 0) {
		rc = has_exact_static ? acl_writer_upsert_ep_v4(fds, active_slot, key, &static_eff)
		                      : acl_writer_evict_ep_v4(fds, active_slot, key);
		if (!rc && dual_slot) {
			struct lapis_acl_ep_val fallback_static = {};
			int fallback_exact;
			compute_static_ep4_effective(&rollback_acl_policy, key, now, &fallback_exact, &fallback_static);
			rc = fallback_exact ? acl_writer_upsert_ep_v4(fds, active_slot ^ 1U, key, &fallback_static)
			                    : acl_writer_evict_ep_v4(fds, active_slot ^ 1U, key);
			if (rc && had_prev) (void)acl_writer_upsert_ep_v4(fds, active_slot, key, &prev_eff);
		}
		if (rc) {
			pthread_mutex_unlock(&acl_ep_lock);
			return rc;
		}
	}

	if (found >= 0) {
		acl_dyn_ep4_count--;
		if ((__u32)found < acl_dyn_ep4_count)
			acl_dyn_ep4[found] = acl_dyn_ep4[acl_dyn_ep4_count];
	}
	pthread_mutex_unlock(&acl_ep_lock);
	return 0;
}

int acl_dynamic_ep4_revoke(struct lapis_acl_map_fds *fds, __u32 active_slot, int dual_slot,
                           const struct lapis_acl_lpm_v4_key *key, unsigned *revoked_out)
{
	if (!key || active_slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	struct lapis_acl_lpm_v4_key norm = ep4_norm_key(key);
	key = &norm;
	struct lapis_acl_cidr4 filter = {
		.ip = norm.ip4,
		.prefixlen = (__u8)norm.prefixlen,
	};
	struct lapis_acl_lpm_v4_key victims[LAPIS_ACL_DYN_EP_MAX];
	unsigned nv = 0;
	pthread_mutex_lock(&acl_ep_lock);
	for (__u32 i = 0; i < acl_dyn_ep4_count && i < LAPIS_ACL_DYN_EP_MAX; i++) {
		if (ep4_prefix_covers(&filter, &acl_dyn_ep4[i].key))
			victims[nv++] = acl_dyn_ep4[i].key;
	}
	pthread_mutex_unlock(&acl_ep_lock);
	int rc = 0;
	if (nv == 0) {
		rc = acl_dynamic_ep4_evict(fds, active_slot, dual_slot, key);
	} else {
		for (unsigned i = 0; i < nv; i++) {
			int erc = acl_dynamic_ep4_evict(fds, active_slot, dual_slot, &victims[i]);
			if (erc && !rc) rc = erc;
		}
	}
	if (revoked_out) *revoked_out = nv;
	return rc;
}

static void *fqdn_worker_fn(void *unused)
{
	(void)unused;
	if (fqdn_worker.pol_copy)
		fqdn_worker.changed = acl_dynamic_refresh_fqdns(fqdn_worker.pol_copy, fqdn_worker.now_ns);
	atomic_store_explicit(&fqdn_worker.done, 1, memory_order_release);
	return NULL;
}

static void apply_fqdn_refresh_result(void)
{
	if (!fqdn_worker.pol_copy || !running_cfg || fqdn_worker.base_gen != bundle_gen)
		return;
	/* Always propagate stale/truncated status flags even when resolved prefix sets did not change. */
	const __u8 dyn_flag_mask = LAPIS_FQDN_F_STALE | LAPIS_FQDN_F_TRUNCATED;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
		struct lapis_acl_fqdn_def *rfq = &running_acl_policy.fqdns[i];
		const struct lapis_acl_fqdn_def *wfq = &fqdn_worker.pol_copy->fqdns[i];
		if (!rfq->used || !wfq->used || rfq->is_v6 != wfq->is_v6 ||
		    rfq->pfx_set_idx != wfq->pfx_set_idx ||
		    strcmp(rfq->hostname, wfq->hostname) != 0)
			continue;
		rfq->flags = (__u8)((rfq->flags & ~dyn_flag_mask) | (wfq->flags & dyn_flag_mask));
	}
	if (!fqdn_worker.changed)
		return;
	if (confirm_pending || commit_preparation_pending()) {
		/* Deferring a changed resolution: reset refresh timers so the next tick retries
		 * once the confirm/commit window clears instead of waiting a full TTL. */
		acl_dynamic_reset_fqdn_timers();
		return;
	}
	struct lapis_acl_policy *proposed = calloc(1, sizeof(*proposed));
	if (!proposed) return;
	*proposed = running_acl_policy;
	int any = 0;
	int sync_cand4[LAPIS_ACL_MAX_SETS] = {0};
	int sync_cand6[LAPIS_ACL_MAX_SETS] = {0};
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
		const struct lapis_acl_fqdn_def *rfq = &running_acl_policy.fqdns[i];
		const struct lapis_acl_fqdn_def *wfq = &fqdn_worker.pol_copy->fqdns[i];
		if (!rfq->used || !wfq->used || rfq->is_v6 != wfq->is_v6 ||
		    rfq->pfx_set_idx != wfq->pfx_set_idx ||
		    rfq->pfx_set_idx >= LAPIS_ACL_MAX_SETS ||
		    strcmp(rfq->hostname, wfq->hostname) != 0)
			continue;
		__u8 idx = rfq->pfx_set_idx;
		int cand_eq = candidate_acl_policy.fqdns[i].used &&
		              candidate_acl_policy.fqdns[i].is_v6 == rfq->is_v6 &&
		              candidate_acl_policy.fqdns[i].pfx_set_idx == idx &&
		              strcmp(candidate_acl_policy.fqdns[i].hostname, rfq->hostname) == 0;
		if (!rfq->is_v6) {
			if (memcmp(&proposed->pfx_sets[idx], &fqdn_worker.pol_copy->pfx_sets[idx],
			           sizeof(proposed->pfx_sets[idx])) != 0) {
				if (cand_eq && memcmp(&candidate_acl_policy.pfx_sets[idx],
				                      &running_acl_policy.pfx_sets[idx],
				                      sizeof(candidate_acl_policy.pfx_sets[idx])) == 0)
					sync_cand4[idx] = 1;
				proposed->pfx_sets[idx] = fqdn_worker.pol_copy->pfx_sets[idx];
				any = 1;
			}
		} else {
			if (memcmp(&proposed->pfx6_sets[idx], &fqdn_worker.pol_copy->pfx6_sets[idx],
			           sizeof(proposed->pfx6_sets[idx])) != 0) {
				if (cand_eq && memcmp(&candidate_acl_policy.pfx6_sets[idx],
				                      &running_acl_policy.pfx6_sets[idx],
				                      sizeof(candidate_acl_policy.pfx6_sets[idx])) == 0)
					sync_cand6[idx] = 1;
				proposed->pfx6_sets[idx] = fqdn_worker.pol_copy->pfx6_sets[idx];
				any = 1;
			}
		}
	}
	char err[256] = "";
	if (any && !acl_validate_antilockout(running_cfg, proposed, err, sizeof(err))) {
		struct lapis_acl_compiled *comp = calloc(1, sizeof(*comp));
		if (comp) {
			if (!acl_compile(running_cfg, proposed, comp, err, sizeof(err))) {
				struct lapis_tx_ctrl tx = {};
				if (!generation_status(&tx)) {
					__u32 active_slot = lapis_active_slot(&tx);
					if (!acl_writer_swap_lpm_slot(&acl_map_fds, active_slot, comp)) {
						running_acl_policy = *proposed;
						acl_dynamic_fqdn_epoch++;
						for (unsigned s = 0; s < LAPIS_ACL_MAX_SETS; s++) {
							if (sync_cand4[s]) candidate_acl_policy.pfx_sets[s] = proposed->pfx_sets[s];
							if (sync_cand6[s]) candidate_acl_policy.pfx6_sets[s] = proposed->pfx6_sets[s];
						}
					}
				}
				acl_compiled_free(comp);
			}
			free(comp);
		}
	}
	free(proposed);
}

int acl_dynamic_shutdown(unsigned timeout_ms)
{
	if (!fqdn_worker.active) return 0;
	__u64 deadline = mono_ns() + (__u64)timeout_ms * 1000000ULL;
	for (;;) {
		int rc = pthread_tryjoin_np(fqdn_worker.thread, NULL);
		if (!rc) {
			fqdn_worker.active = 0;
			free(fqdn_worker.pol_copy);
			fqdn_worker.pol_copy = NULL;
			return 0;
		}
		if (rc != EBUSY || mono_ns() >= deadline) break;
		struct timespec delay = { .tv_nsec = 1000000L };
		nanosleep(&delay, NULL);
	}
	return -1;
}

void acl_dynamic_tick(void)
{
	static __u64 last_tick_ns;
	__u64 now = boot_ns();
	if (last_tick_ns && now - last_tick_ns < L_NS) return;
	last_tick_ns = now;

	(void)acl_dynamic_sync_schedules(&running_acl_policy, &acl_map_fds);

	/* Poll/launch non-blocking background FQDN resolver when any FQDN is due. */
	if (fqdn_worker.active) {
		if (atomic_load_explicit(&fqdn_worker.done, memory_order_acquire) &&
		    pthread_tryjoin_np(fqdn_worker.thread, NULL) == 0) {
			fqdn_worker.active = 0;
			apply_fqdn_refresh_result();
			free(fqdn_worker.pol_copy);
			fqdn_worker.pol_copy = NULL;
		}
	} else if (running_cfg && !confirm_pending && !commit_preparation_pending()) {
		int due = 0;
		pthread_mutex_lock(&fqdn_timer_lock);
		for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++) {
			const struct lapis_acl_fqdn_def *fq = &running_acl_policy.fqdns[i];
			if (!fq->used || !fq->hostname[0] || fq->pfx_set_idx >= LAPIS_ACL_MAX_SETS)
				continue;
			if (!fqdn_next_refresh_ns[i] || now >= fqdn_next_refresh_ns[i]) {
				due = 1;
				break;
			}
		}
		pthread_mutex_unlock(&fqdn_timer_lock);
		if (due) {
			struct lapis_acl_policy *copy = calloc(1, sizeof(*copy));
			if (copy) {
				fqdn_guard_ips[0] = running_cfg->mgmt.src;
				fqdn_guard_ips[1] = running_cfg->mgmt.dst;
				fqdn_guard_ips[2] = running_cfg->gateway_ip;
				fqdn_guard_ips[3] = running_cfg->protected_ip;
				const struct lapis_acl_confirm_guard *pg = acl_get_confirm_probe_guard();
				if (pg && pg->enabled)
					fqdn_probe_guard = *pg;
				else
					memset(&fqdn_probe_guard, 0, sizeof(fqdn_probe_guard));
				*copy = running_acl_policy;
				fqdn_worker.pol_copy = copy;
				fqdn_worker.changed = 0;
				fqdn_worker.base_gen = bundle_gen;
				fqdn_worker.now_ns = now;
				atomic_store(&fqdn_worker.done, 0);
				if (pthread_create(&fqdn_worker.thread, NULL, fqdn_worker_fn, NULL) == 0) {
					fqdn_worker.active = 1;
				} else {
					free(copy);
					fqdn_worker.pol_copy = NULL;
				}
			}
		}
	}

	/* Prune expired RADIUS sessions & expired static ep_v4 entries from both userspace AND kernel LPM trie (RFC 10065 / A14-2). */
	__u32 active_slot = 0;
	int have_active = 0;
	struct lapis_tx_ctrl ep_tx = {};
	if (!generation_status(&ep_tx)) {
		active_slot = lapis_active_slot(&ep_tx);
		have_active = 1;
	}
	pthread_mutex_lock(&acl_ep_lock);
	__u32 kept = 0;
	for (__u32 i = 0; i < acl_dyn_ep4_count && i < LAPIS_ACL_DYN_EP_MAX; i++) {
		if (acl_dyn_ep4[i].val.exp_ns && now >= acl_dyn_ep4[i].val.exp_ns) {
			int evict_ok = 1;
			if (acl_map_fds.ep_v4_slots_fd >= 0) {
				for (__u32 slot = 0; slot < LAPIS_BUNDLE_SLOTS; slot++) {
					if (!have_active || (slot != active_slot && ep_tx.state != TX_PENDING)) continue;
					const struct lapis_acl_policy *policy = slot == active_slot ?
					    &running_acl_policy : &rollback_acl_policy;
					int exact = 0;
					struct lapis_acl_ep_val effective = {};
					compute_static_ep4_effective(policy, &acl_dyn_ep4[i].key, now, &exact, &effective);
					int rc = exact ? acl_writer_upsert_ep_v4(&acl_map_fds, slot, &acl_dyn_ep4[i].key, &effective)
					               : acl_writer_evict_ep_v4(&acl_map_fds, slot, &acl_dyn_ep4[i].key);
					if (rc && rc != -ENOENT) evict_ok = 0;
				}
				if (!have_active) evict_ok = 0;
			}
			if (evict_ok)
				continue;
			/* Retain in acl_dyn_ep4[] to retry BPF eviction on the next tick. */
		}
		if (kept != i) acl_dyn_ep4[kept] = acl_dyn_ep4[i];
		kept++;
	}
	acl_dyn_ep4_count = kept;

	/* Sweep expired static ep_v4 entries that are not shadowed by a live dynamic entry. */
	if (have_active && acl_map_fds.ep_v4_slots_fd >= 0) {
		for (unsigned si = 0; si < LAPIS_ACL_MAX_SETS; si++) {
			struct lapis_acl_ep4_def *sp = &running_acl_policy.ep_v4[si];
			if (!sp->used || !sp->val.exp_ns || now < sp->val.exp_ns)
				continue;
			struct lapis_acl_lpm_v4_key skey = {
				.prefixlen = sp->cidr.prefixlen,
				.ip4 = sp->cidr.ip,
			};
			int dyn_idx = -1;
			for (__u32 j = 0; j < acl_dyn_ep4_count && j < LAPIS_ACL_DYN_EP_MAX; j++) {
				if (acl_dyn_ep4[j].key.prefixlen == skey.prefixlen &&
				    acl_dyn_ep4[j].key.ip4 == skey.ip4) {
					dyn_idx = (int)j;
					break;
				}
			}
			if (dyn_idx >= 0) {
				/* Clear expired static entry and re-upsert the live dynamic entry so BPF
				 * drops the stale static groups and earlier static exp_ns. */
				struct lapis_acl_ep4_def saved_sp = *sp;
				memset(sp, 0, sizeof(*sp));
				int has_exact = 0;
				struct lapis_acl_ep_val static_eff = {};
				compute_static_ep4_effective(&running_acl_policy, &skey, now, &has_exact, &static_eff);
				struct lapis_acl_ep_val eff = acl_dyn_ep4[dyn_idx].val;
				merge_ep_val_with_static(&eff, &static_eff);
				int upsert_ok = 1;
				{
					__u32 slot = active_slot;
					int urc = acl_writer_upsert_ep_v4(&acl_map_fds, slot, &skey, &eff);
					if (urc != 0 && !(have_active && slot != active_slot && urc == -ENOENT))
						upsert_ok = 0;
				}
				if (!upsert_ok)
					*sp = saved_sp;
				continue;
			}
			int evict_rc = acl_writer_evict_ep_v4(&acl_map_fds, active_slot, &skey);
			if (!evict_rc || evict_rc == -ENOENT)
				memset(sp, 0, sizeof(*sp));
		}
	}
	if (have_active) {
		for (__u32 slot = 0; slot < LAPIS_BUNDLE_SLOTS; slot++) {
			if (slot != active_slot && ep_tx.state != TX_PENDING) continue;
			struct lapis_acl_policy *policy = slot == active_slot ? &running_acl_policy : &rollback_acl_policy;
			int inner = -1;
			__u32 id;
			if (acl_map_fds.ep_v6_slots_fd >= 0 &&
			    !bpf_map_lookup_elem(acl_map_fds.ep_v6_slots_fd, &slot, &id))
				inner = bpf_map_get_fd_by_id(id);
			for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++) {
				struct lapis_acl_ep6_def *ep = &policy->ep_v6[i];
				if (inner >= 0 && ep->used && ep->val.exp_ns && now >= ep->val.exp_ns) {
					struct lapis_acl_lpm_v6_key key = {.prefixlen = ep->cidr.prefixlen};
					memcpy(key.ip6, ep->cidr.ip, sizeof(key.ip6));
					struct lapis_acl_ep_val current;
					errno = 0;
					if ((!bpf_map_lookup_elem(inner, &key, &current) && current.exp_ns &&
					     now >= current.exp_ns && !bpf_map_delete_elem(inner, &key)) || errno == ENOENT)
						memset(ep, 0, sizeof(*ep));
				}
				struct lapis_acl_aux_def *aux = &policy->aux[i];
				if (acl_map_fds.aux_fd >= 0 && aux->used && aux->val.exp_ns && now >= aux->val.exp_ns) {
					struct lapis_acl_aux_key key = aux->key;
					key.slot = slot;
					struct lapis_acl_aux_val current;
					errno = 0;
					if ((!bpf_map_lookup_elem(acl_map_fds.aux_fd, &key, &current) && current.exp_ns &&
					     now >= current.exp_ns && !bpf_map_delete_elem(acl_map_fds.aux_fd, &key)) || errno == ENOENT)
						memset(aux, 0, sizeof(*aux));
				}
			}
			if (inner >= 0) close(inner);
		}
	}
	pthread_mutex_unlock(&acl_ep_lock);
}

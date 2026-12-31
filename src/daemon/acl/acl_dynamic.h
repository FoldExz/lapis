/* LAPIS Programmable eBPF ACL — Dynamic Sources (Schedule Evaluator, FQDN Resolver, RADIUS CoA Sync). */
#ifndef LAPIS_USER_ACL_DYNAMIC_H
#define LAPIS_USER_ACL_DYNAMIC_H

#include <time.h>
#include "acl_map_writer.h"

/* Evaluate RFC 10065 schedules against UTC wall-clock time_t -> u64 active_sched_mask. */
__u64 acl_eval_schedules_utc(const struct lapis_acl_policy *pol, time_t now_utc);

/* Evaluate UTC schedules in memory only without writing BPF maps (D03 safe pre-recovery). */
void acl_dynamic_eval_mask_only(const struct lapis_acl_policy *pol);

/* Recompute & sync active_sched_mask to both BPF slots under acl_sched_lock. */
int acl_dynamic_sync_schedules(const struct lapis_acl_policy *pol, struct lapis_acl_map_fds *fds);

/* Refresh due FQDN aliases into pfx_sets/pfx6_sets (TTL-driven, fail-stale on DNS error).
 * Returns count of prefix sets modified (>0 if recompile recommended). */
int acl_dynamic_refresh_fqdns(struct lapis_acl_policy *pol, __u64 now_ns);

/* Runtime RADIUS CoA / Session-Timeout upsert & eviction under acl_ep_lock.
 * Writes active slot AND staging slot (both slots) when dual_slot != 0 (during TX_PENDING). */
int acl_dynamic_ep4_upsert(struct lapis_acl_map_fds *fds, __u32 active_slot, int dual_slot,
                           const struct lapis_acl_lpm_v4_key *key,
                           __u64 user_grp_mask, __u64 dev_grp_mask, __u32 ttl_s);
int acl_dynamic_ep4_evict(struct lapis_acl_map_fds *fds, __u32 active_slot, int dual_slot,
                          const struct lapis_acl_lpm_v4_key *key);
int acl_dynamic_ep4_revoke(struct lapis_acl_map_fds *fds, __u32 active_slot, int dual_slot,
                           const struct lapis_acl_lpm_v4_key *key, unsigned *revoked_out);

/* Periodic non-blocking maintenance tick (~1s from lapis_run main loop). */
void acl_dynamic_tick(void);

/* Monotonic counter bumped whenever a background FQDN refresh rewrites running_acl_policy
 * (invalidates cached diff output). */
extern __u64 acl_dynamic_fqdn_epoch;

/* Reset FQDN refresh timers on policy change (commit / rollback / restore). */
void acl_dynamic_reset_fqdn_timers(void);

/* Join background FQDN resolver worker cleanly on daemon shutdown. */
int acl_dynamic_shutdown(unsigned timeout_ms);

#endif /* LAPIS_USER_ACL_DYNAMIC_H */

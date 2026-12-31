#ifndef LAPIS_CTL_INTERNAL_H
#define LAPIS_CTL_INTERNAL_H

#include <stdint.h>
#include <string.h>
#include "ctl_server.h"
#include "acl_blocks.h"
#include "cfg_store.h"
#include "lapis/userspace/bundle.h"
#include "netif_xdp.h"
#include "telemetry.h"
#include "async_log.h"
#include "confirm_probe.h"
#include "lapis/ml/macro_detector.h"
#include "lapis/ml/micro_detector.h"

extern const char ctl_command_whitespace[];

/* Constant-time string equality for persist-id and daemon instance tokens (A17-6). */
static inline int ctl_ct_streq(const char *a, const char *b)
{
	if (!a || !b) return 0;
	size_t la = strlen(a), lb = strlen(b);
	size_t maxl = la > lb ? la : lb;
	volatile unsigned char diff = (unsigned char)(la != lb);
	for (size_t i = 0; i < maxl; i++) {
		unsigned char ca = i < la ? (unsigned char)a[i] : 0U;
		unsigned char cb = i < lb ? (unsigned char)b[i] : 0U;
		diff |= (unsigned char)(ca ^ cb);
	}
	return diff == 0;
}

int ctl_read_operational_tx(struct lapis_tx_ctrl *tx);
int ctl_count_blocks(unsigned *total);
int ctl_count_ops_blocks_entries(unsigned *entries_out);
int ctl_count_multi_blocks_entries(unsigned *entries_out);
int ctl_count_prefix_blocks_entries(unsigned *entries_out);
int ctl_count_auto_blocks_entries(unsigned *entries_out);
int ctl_ip_prefix_conflicts_mgmt_or_probe(__u32 ip, unsigned prefix, char *why, size_t why_sz);
int ctl_acl_rule_conflicts_mgmt_or_probe(const struct acl_rule *rule, char *why, size_t why_sz);
void ctl_format_blocked_reply(char *why, size_t why_sz);
int ctl_dispatch_blocks(char *line);

void ctl_invalidate_history_cache(void);
void ctl_format_services_reply(char *why, size_t why_sz, const struct ctl_svc *services);
int ctl_dispatch_query(char *line, char *why, size_t why_sz);

int ctl_peer_is_admin(void);
uint64_t ctl_current_session_id(void);
int ctl_dispatch_set(char *line);
int ctl_take_peer_bulk_fd(void);
int ctl_read_sealed_bulk_fd(int fd, char **out_buf, size_t *out_len, char *err, size_t err_sz);

const char *ctl_commit_preparation_state(void);
__u64 ctl_commit_preparation_started_ns(void);
__u64 ctl_commit_preparation_draft_gen(void);
int ctl_console_mode_allowed(void);
const char *ctl_confirmation_probe_status(void);
int ctl_check_candidate_lock(char *why, size_t why_sz);
int ctl_candidate_locked(void);
const char *ctl_pending_persist_id(void);
void ctl_tick_candidate_lock(void);
void ctl_on_peer_disconnect(uint64_t session_id, uid_t uid, pid_t pid);
int ctl_dispatch_tx(char *line, char *why, size_t why_sz);

#endif

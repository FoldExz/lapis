#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>
#include "ctl_internal.h"
#include "acl_dynamic.h"

static int async_commits;
static struct {
	int pending, cancelled, peer_valid, direct_mode, followup;
	enum trial_history history;
	uid_t uid;
	pid_t pid;
	enum ctl_auth_tier tier;
	uint64_t session_id;
	char actor[64], operation[33], persist_id[33];
	int persist_requested;
	__u32 seconds, flags;
	__u64 started_ns, draft_generation, base_generation;
	struct rev_meta meta;
	const char *error;
} commit_preparation;

static char trial_operation[33], confirmation_operation[33];
static char rollback_operation[33];
static int manual_rollback;
static char pending_persist_id[33];
static int pending_persist_required;
static uint64_t pending_confirm_session_id;

static struct {
	int locked, peer_valid, release_after_commit;
	uid_t owner_uid;
	pid_t owner_pid;
	uint64_t owner_session_id;
	char owner_actor[64];
	__u64 acquired_ns, expires_ns;
} candidate_lock;

int ctl_sync_confirm_probe_guard(void)
{
	struct lapis_acl_confirm_guard confirm_guard = {};
	if (confirm_probe_endpoint(&confirm_guard.dst_ip, &confirm_guard.port)) {
		int allow_count = confirm_probe_copy_allowlist(confirm_guard.allow_net,
		                                               confirm_guard.allow_mask,
		                                               LAPIS_ACL_CONFIRM_ALLOW_MAX);
		if (allow_count < 0)
			return allow_count;
		confirm_guard.enabled = 1;
		confirm_guard.has_allowlist = allow_count > 0;
		confirm_guard.allow_count = (__u32)allow_count;
	}
	acl_set_confirm_probe_guard(&confirm_guard);
	return 0;
}

/* A05-7: generate cryptographically random persist-id tokens using getrandom(). */
static int generate_persist_id(char *out, size_t out_sz)
{
	unsigned char rnd[12];
	size_t got = 0;
	while (got < sizeof(rnd)) {
		ssize_t r = getrandom(rnd + got, sizeof(rnd) - got, 0);
		if (r < 0) {
			if (errno == EINTR) continue;
			if (errno == ENOSYS) {
				int ufd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
				if (ufd < 0) return -1;
				while (got < sizeof(rnd)) {
					ssize_t ur = read(ufd, rnd + got, sizeof(rnd) - got);
					if (ur < 0 && errno == EINTR) continue;
					if (ur <= 0) { close(ufd); return -1; }
					got += (size_t)ur;
				}
				close(ufd);
				break;
			}
			return -1;
		}
		got += (size_t)r;
	}
	if (out_sz < 27) return -1;
	out[0] = 'p';
	out[1] = '-';
	static const char hex[] = "0123456789abcdef";
	for (size_t i = 0; i < sizeof(rnd); i++) {
		out[2 + i * 2]     = hex[(rnd[i] >> 4) & 0xf];
		out[2 + i * 2 + 1] = hex[rnd[i] & 0xf];
	}
	out[2 + sizeof(rnd) * 2] = '\0';
	return 0;
}

static int valid_persist_id_token(const char *s)
{
	if (!s || !*s || strlen(s) > 32) return 0;
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') ||
		      (*p >= 'A' && *p <= 'Z') || *p == '-' || *p == '_' || *p == '.'))
			return 0;
	}
	return 1;
}

static void reset_candidate_to_running(void)
{
	*candidate_cfg = *running_cfg;
	candidate_acl_policy = running_acl_policy;
	memcpy(candidate_services, running_services, sizeof(candidate_services));
	candidate_base_rev = revision;
	candidate_label[0] = '\0';
	candidate_generation++;
}

static int lock_owned_by_caller(void)
{
	if (!candidate_lock.locked) return 0;
	if (candidate_lock.peer_valid != ctl_peer_valid) return 0;
	/* RFC 6241 s.7.5 + A13-2: bind lock ownership to SO_PEERCRED UID, PID, session, and actor. */
	if (candidate_lock.peer_valid) {
		if (candidate_lock.owner_uid != ctl_peer_uid)
			return 0;
		if (candidate_lock.owner_pid != ctl_peer_pid)
			return 0;
		if (candidate_lock.owner_session_id != 0 &&
		    candidate_lock.owner_session_id != ctl_current_session_id())
			return 0;
	}
	if (candidate_lock.owner_actor[0] || ctl_peer_actor[0])
		return strcmp(candidate_lock.owner_actor, ctl_peer_actor) == 0;
	return 1;
}

static void format_lock_owner(char *out, size_t out_sz)
{
	if (candidate_lock.owner_actor[0])
		snprintf(out, out_sz, "%s", candidate_lock.owner_actor);
	else if (candidate_lock.peer_valid)
		snprintf(out, out_sz, "uid:%u", (unsigned)candidate_lock.owner_uid);
	else
		snprintf(out, out_sz, "local");
}

void ctl_tick_candidate_lock(void)
{
	if (!candidate_lock.locked) return;
	/* A05-4: freeze candidate lock expiry while async commit preparation is active. */
	if (commit_preparation.pending) return;
	if (mono_ns() < candidate_lock.expires_ns) return;
	int dirty = candidate_policy_dirty();
	if (dirty) reset_candidate_to_running();
	memset(&candidate_lock, 0, sizeof(candidate_lock));
	audit("candidate-lock", dirty ? "expired-discarded" : "expired");
}

int ctl_check_candidate_lock(char *why, size_t why_sz)
{
	ctl_tick_candidate_lock();
	if (!candidate_lock.locked || lock_owned_by_caller()) return 0;
	char owner[72];
	format_lock_owner(owner, sizeof(owner));
	__u64 now = mono_ns();
	__u64 rem_s = candidate_lock.expires_ns > now ? (candidate_lock.expires_ns - now + L_NS - 1) / L_NS : 0;
	if (why && why_sz)
		snprintf(why, why_sz, "candidate locked by %s (ttl_rem=%llus)",
		         owner, (unsigned long long)rem_s);
	return -1;
}

int ctl_candidate_locked(void)
{
	ctl_tick_candidate_lock();
	return candidate_lock.locked;
}

const char *ctl_pending_persist_id(void)
{
	if (!confirm_pending || !pending_persist_id[0])
		return "none";
	/* A05-7: redact persist_id for read-only (RO) clients. */
	if (ctl_peer_valid && ctl_peer_tier < CTL_TIER_OPS)
		return "<redacted>";
	return pending_persist_id;
}

/* A13-2: RFC 6241 §7.5 release candidate lock & §8.4.1 auto-revert non-persistent confirmed commit on disconnect. */
void ctl_on_peer_disconnect(uint64_t session_id, uid_t uid, pid_t pid)
{
	(void)uid;
	(void)pid;
	if (!session_id) return;

	if (commit_preparation.pending && !commit_preparation.persist_requested &&
	    !commit_preparation.direct_mode && commit_preparation.session_id == session_id) {
		commit_preparation.cancelled = 1;
		commit_preparation.error = "session-disconnected";
		audit("commit", "cancelled-disconnect");
	}

	if (confirm_pending && !pending_persist_required &&
	    pending_confirm_session_id == session_id) {
		struct lapis_admin_tx req = {.tx_id = bundle_gen};
		int rc = generation_command(ADMIN_EXPIRE_TX, &req);
		if (!rc || rc == -ESTALE) {
			(void)sync_pending_trial();
			audit("auto-rollback", "session-disconnected");
		} else {
			audit("auto-rollback", "disconnect-expire-failed");
		}
	}

	if (candidate_lock.locked && candidate_lock.owner_session_id == session_id) {
		if (commit_preparation.pending) {
			candidate_lock.release_after_commit = 1;
		} else {
			int dirty = candidate_policy_dirty();
			if (dirty) reset_candidate_to_running();
			memset(&candidate_lock, 0, sizeof(candidate_lock));
			audit("candidate-lock", dirty ? "released-disconnect-discarded" : "released-disconnect");
		}
	}
}

static void audit_associated(const char *operation, const char *action, const char *result)
{
	char saved[33];
	memcpy(saved, ctl_operation, sizeof(saved));
	const int peer_valid = ctl_peer_valid;
	ctl_peer_valid = 0;
	if (operation && operation[0])
		memcpy(ctl_operation, operation, sizeof(ctl_operation));
	else
		ctl_operation[0] = '\0';
	audit(action, result);
	memcpy(ctl_operation, saved, sizeof(ctl_operation));
	ctl_peer_valid = peer_valid;
}

void enable_async_commits(void) { async_commits = 1; }
int commit_preparation_pending(void) { return commit_preparation.pending; }

const char *ctl_commit_preparation_state(void)
{
	return commit_preparation.pending ? (commit_preparation.cancelled ? "cancelling" : "writing") :
	       commit_preparation.error ? commit_preparation.error : "idle";
}

__u64 ctl_commit_preparation_started_ns(void) { return commit_preparation.started_ns; }
__u64 ctl_commit_preparation_draft_gen(void) { return commit_preparation.draft_generation; }

static int remote_confirmation_required(void)
{
	return g_xdp_attached && ctl_peer_valid && ctl_peer_uid != 0;
}

int ctl_console_mode_allowed(void)
{
	return oob_mode_switch && async_commits && ctl_peer_valid && webui_uid && ctl_peer_uid == webui_uid;
}

const char *ctl_confirmation_probe_status(void)
{
	if (!remote_confirmation_required()) return "not_required";
	if (!confirm_probe_enabled()) return "unconfigured";
	if (!confirm_pending) return "ready";
	if (!confirm_probe_active(bundle_gen)) return "unavailable";
	return confirm_probe_verified(bundle_gen) ? "verified" : "waiting";
}

static const char *activate_commit_trial(struct lapis_admin_tx *trial, __u32 seconds, int direct_mode)
{
	char why[512];
	if (reconcile_services(candidate_services)) {
		restore_running_services(); return "service map update failed";
	}
	if (attachment_ready(why, sizeof(why), NULL)) {
		restore_running_services(); return "XDP attachment pair unavailable";
	}
	trial->deadline_boot_ns = boot_ns() + (__u64)seconds * L_NS;
	if (generation_command(ADMIN_ARM_TX, trial)) {
		restore_running_services(); return "bundle activation failed";
	}
	__atomic_store_n(&g_last_switch_mono_ns, mono_ns(), __ATOMIC_RELEASE);
	/* W4-05: arm confirmation probe with the candidate's management source IP
	 * (running_cfg is not updated until after activate_commit_trial succeeds). */
	if (!direct_mode && g_xdp_attached) {
		if (confirm_probe_start(trial->tx_id, trial->deadline_boot_ns, g_ifs[0], candidate_cfg->mgmt.src)) {
			(void)ctl_sync_confirm_probe_guard();
			int rc = generation_command(ADMIN_EXPIRE_TX, trial);
			if (!rc) __atomic_store_n(&g_last_switch_mono_ns, mono_ns(), __ATOMIC_RELEASE);
			if (rc && rc != -ESTALE) control_fault = 1;
			restore_running_services(); return "TCP confirmation probe could not start (check listener and operator allowlist)";
		}
		(void)ctl_sync_confirm_probe_guard();
	}
	return NULL;
}

static void audit_commit_completion(const char *result)
{
	int saved_valid = ctl_peer_valid;
	uid_t saved_uid = ctl_peer_uid;
	pid_t saved_pid = ctl_peer_pid;
	enum ctl_auth_tier saved_tier = ctl_peer_tier;
	char saved_actor[64], saved_operation[33];
	memcpy(saved_operation, ctl_operation, sizeof(saved_operation));
	snprintf(saved_actor, sizeof(saved_actor), "%s", ctl_peer_actor);
	ctl_peer_valid = commit_preparation.peer_valid;
	ctl_peer_uid = commit_preparation.uid;
	ctl_peer_pid = commit_preparation.pid;
	ctl_peer_tier = commit_preparation.tier;
	snprintf(ctl_peer_actor, sizeof(ctl_peer_actor), "%s", commit_preparation.actor);
	memcpy(ctl_operation, commit_preparation.operation, sizeof(ctl_operation));
	audit("commit", result);
	memcpy(ctl_operation, saved_operation, sizeof(ctl_operation));
	ctl_peer_valid = saved_valid;
	ctl_peer_uid = saved_uid;
	ctl_peer_pid = saved_pid;
	ctl_peer_tier = saved_tier;
	snprintf(ctl_peer_actor, sizeof(ctl_peer_actor), "%s", saved_actor);
}

static int finish_confirmation(void)
{
	/* The terminal kernel decision has no confirmation timeout. */
	confirm_deadline = 0;
	confirm_probe_stop();
	(void)ctl_sync_confirm_probe_guard();
	int saved = persist_confirmed_generation(trial_history);
	if (saved) {
		int err_saved = errno;
		if (saved < 0 && err_saved == ESTALE)
			audit("confirm", "persist-stale");
		errno = err_saved;
		return saved;
	}
	struct lapis_tx_ctrl tx_clean;
	if (!generation_status(&tx_clean)) cfg_clean_generation_records_async(&tx_clean);
	confirm_pending = 0;
	pending_persist_id[0] = '\0';
	pending_persist_required = 0;
	pending_confirm_session_id = 0;
	trial_history = HISTORY_SAVE;
	candidate_base_rev = revision;
	candidate_generation++;
	audit_associated(trial_operation, "commit", "saved");
	audit_associated(confirmation_operation, "confirm", "saved");
	trial_operation[0] = confirmation_operation[0] = 0;
	return 0;
}

void sync_pending_commit(void)
{
	if (!commit_preparation.pending) return;
	if (mono_ns() - commit_preparation.started_ns >= 60 * L_NS) {
		commit_preparation.cancelled = 1;
		commit_preparation.error = "timeout";
	}
	int rc = poll_commit_generation();
	if (rc == 1) return;
	commit_preparation.pending = 0;
	if (commit_preparation.cancelled) {
		if (!commit_preparation.error) commit_preparation.error = "cancelled";
		audit_commit_completion(commit_preparation.error);
		if (candidate_lock.locked && candidate_lock.release_after_commit) {
			int dirty = candidate_policy_dirty();
			if (dirty) reset_candidate_to_running();
			memset(&candidate_lock, 0, sizeof(candidate_lock));
			audit("candidate-lock", dirty ? "released-disconnect-discarded" : "released-disconnect");
		}
		return;
	}
	char why[512];
	struct lapis_admin_tx trial;
	const char *failure = rc ? "journal-write-failed" : NULL;
	if (!failure && (candidate_generation != commit_preparation.draft_generation ||
	    bundle_gen != commit_preparation.base_generation ||
	    (!commit_preparation.followup && confirm_pending) ||
	    (commit_preparation.followup && !confirm_pending)))
		failure = "stale";
	if (!failure && (!logger_audit_ready() || (g_xdp_attached && runtime_ready(why, sizeof(why), NULL))))
		failure = "runtime-unavailable";
	if (!failure && publish_commit_generation(&commit_preparation.meta, &trial)) failure = "staging-failed";
	/* D17: Re-check the 60s preparation budget immediately before arming so delayed finalization cannot arm late. */
	if (!failure && mono_ns() - commit_preparation.started_ns >= 60 * L_NS) failure = "timeout";
	if (!failure) failure = activate_commit_trial(&trial, commit_preparation.seconds,
	                                              commit_preparation.direct_mode);
	if (failure) {
		commit_preparation.error = "failed";
		audit_commit_completion(failure);
		if (candidate_lock.locked && candidate_lock.release_after_commit) {
			int dirty = candidate_policy_dirty();
			if (dirty) reset_candidate_to_running();
			memset(&candidate_lock, 0, sizeof(candidate_lock));
			audit("candidate-lock", dirty ? "released-disconnect-discarded" : "released-disconnect");
		}
		return;
	}
	const struct rev_meta *meta = &commit_preparation.meta;
	revision = meta->rev;
	running_parent_rev = meta->parent_rev;
	snprintf(running_tree_id, sizeof(running_tree_id), "%s", meta->tree_id);
	snprintf(running_label, sizeof(running_label), "%s", meta->label);
	trial_history = commit_preparation.history;
	bundle_gen = trial.gen_id;
	snprintf(pending_persist_id, sizeof(pending_persist_id), "%s", commit_preparation.persist_id);
	pending_persist_required = commit_preparation.persist_requested;
	pending_confirm_session_id = commit_preparation.session_id;
	memcpy(trial_operation, commit_preparation.operation, sizeof(trial_operation));
	confirmation_operation[0] = 0;
	if (trial_history == HISTORY_SKIP) candidate_cfg->flags = commit_preparation.flags;
	*running_cfg = *candidate_cfg;
	if (trial_history != HISTORY_SKIP) {
		running_acl_policy = candidate_acl_policy;
		acl_dynamic_reset_fqdn_timers();
	}
	running_acl_rule_count = staged_acl_rule_count;
	if (running_acl_rule_count)
		memcpy(running_acl_origins, staged_acl_origins,
		       running_acl_rule_count * sizeof(running_acl_origins[0]));
	memcpy(running_services, candidate_services, sizeof(running_services));
	sync_tcp_observer_scope();
	candidate_base_rev = revision;
	candidate_label[0] = '\0';
	candidate_generation++;
	confirm_deadline = (double)trial.deadline_boot_ns / L_NS;
	confirm_pending = 1;
	commit_preparation.error = NULL;
	if (commit_preparation.direct_mode) {
		struct lapis_admin_tx req = {.tx_id = bundle_gen};
		if (generation_command(ADMIN_CONFIRM_TX, &req)) {
			commit_preparation.error = "failed";
			int erc = generation_command(ADMIN_EXPIRE_TX, &req);
			if ((!erc || erc == -ESTALE) && !sync_pending_trial()) {
				audit_commit_completion("mode-confirmation-failed");
				if (candidate_lock.locked && candidate_lock.release_after_commit) {
					memset(&candidate_lock, 0, sizeof(candidate_lock));
					audit("candidate-lock", "released-disconnect");
				}
				return;
			}
			control_fault = 1;
			audit_commit_completion("mode-recovery-failed");
			if (candidate_lock.locked && candidate_lock.release_after_commit) {
				memset(&candidate_lock, 0, sizeof(candidate_lock));
				audit("candidate-lock", "released-disconnect");
			}
			return;
		}
	}
	audit_commit_completion("accepted");
	/* A05-15: check finish_confirmation() return code rather than discarding it. */
	if (commit_preparation.direct_mode) {
		int fc_rc = finish_confirmation();
		if (fc_rc < 0)
			audit_commit_completion("persist-failed");
	}
	if (candidate_lock.locked && candidate_lock.release_after_commit) {
		memset(&candidate_lock, 0, sizeof(candidate_lock));
		audit("candidate-lock", "released-disconnect");
	}
}

int sync_pending_trial(void)
{
	if (!confirm_pending) return 0;
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx)) return -1;
	if (tx.tx_id != bundle_gen) {
		/* D10: Reconcile explicit stale mismatch instead of leaving confirm_pending silently wedged. */
		if (tx.state == TX_CONFIRMED && tx.active_gen_id == bundle_gen)
			return finish_confirmation() < 0 ? -1 : 0;
		audit("transaction", "tx-id-mismatch");
		return -1;
	}
	if (tx.state == TX_CONFIRMED) return finish_confirmation() < 0 ? -1 : 0;
	if (tx.state == TX_PENDING) {
		if (boot_ns() < tx.deadline_boot_ns) return 0;
		struct lapis_admin_tx req = {.tx_id = tx.tx_id};
		int rc = generation_command(ADMIN_EXPIRE_TX, &req);
		if ((rc && rc != -ESTALE) || generation_status(&tx)) return -1;
		if (tx.state == TX_CONFIRMED) return finish_confirmation() < 0 ? -1 : 0;
	}
	if (tx.state != TX_EXPIRED || tx.fallback_gen_id != rollback_gen) return -1;
	confirm_deadline = 0;
	confirm_probe_stop();
	(void)ctl_sync_confirm_probe_guard();
	if (reconcile_services(rollback_services)) return -1;
	*running_cfg = *rollback_cfg; *candidate_cfg = *rollback_cfg;
	running_acl_policy = rollback_acl_policy;
	candidate_acl_policy = rollback_acl_policy;
	acl_dynamic_reset_fqdn_timers();
	running_acl_rule_count = rollback_acl_rule_count;
	if (running_acl_rule_count)
		memcpy(running_acl_origins, rollback_acl_origins,
		       running_acl_rule_count * sizeof(running_acl_origins[0]));
	memcpy(candidate_services, rollback_services, sizeof(candidate_services));
	memcpy(running_services, rollback_services, sizeof(running_services));
	sync_tcp_observer_scope();
	revision = rollback_rev;
	running_parent_rev = rollback_parent_rev;
	bundle_gen = rollback_gen;
	__atomic_store_n(&g_last_switch_mono_ns, mono_ns(), __ATOMIC_RELEASE);
	cfg_clean_generation_records_async(&tx);
	candidate_base_rev = rollback_rev;
	snprintf(running_tree_id, sizeof(running_tree_id), "%s", rollback_tree_id[0] ? rollback_tree_id : "1");
	snprintf(running_label, sizeof(running_label), "%s", rollback_label);
	candidate_label[0] = '\0';
	trial_history = HISTORY_SAVE;
	confirm_pending = 0;
	pending_persist_id[0] = '\0';
	pending_persist_required = 0;
	pending_confirm_session_id = 0;
	candidate_generation++;
	if (manual_rollback) {
		if (rollback_operation[0]) audit_associated(rollback_operation, "rollback", "restored");
		else audit("rollback", "restored");
	} else audit("auto-rollback", "accepted");
	manual_rollback = 0;
	rollback_operation[0] = 0;
	audit_associated(trial_operation, "commit", "rolled-back");
	trial_operation[0] = confirmation_operation[0] = 0;
	return 0;
}

static int parse_tx_id_and_gen_args(const char *args, int *conditional_out, __u64 *expected_out,
                                    char *req_pid_out, size_t req_pid_sz)
{
	*conditional_out = 0;
	*expected_out = 0;
	req_pid_out[0] = '\0';
	if (!args || !*args) return 0;
	char buf[LAPIS_CTL_MAX_LINE];
	int sn = snprintf(buf, sizeof(buf), "%s", args);
	if (sn < 0 || (size_t)sn >= sizeof(buf)) return -1;
	char *save = NULL;
	char *tok = strtok_r(buf, ctl_command_whitespace, &save);
	if (!tok) return -1;
	while (tok) {
		if (!strcmp(tok, "IF")) {
			char *g = strtok_r(NULL, ctl_command_whitespace, &save);
			if (*conditional_out || !g || parse_u64_decimal(g, 0, UINT64_MAX, expected_out))
				return -1;
			*conditional_out = 1;
		} else if (!strcmp(tok, "PERSIST")) {
			char *p = strtok_r(NULL, ctl_command_whitespace, &save);
			if (req_pid_out[0] || !p || !valid_persist_id_token(p))
				return -1;
			int psn = snprintf(req_pid_out, req_pid_sz, "%s", p);
			if (psn < 0 || (size_t)psn >= req_pid_sz) return -1;
		} else if (!strncmp(tok, "persist-id=", 11)) {
			if (req_pid_out[0] || !valid_persist_id_token(tok + 11))
				return -1;
			int psn = snprintf(req_pid_out, req_pid_sz, "%s", tok + 11);
			if (psn < 0 || (size_t)psn >= req_pid_sz) return -1;
		} else {
			return -1;
		}
		tok = strtok_r(NULL, ctl_command_whitespace, &save);
	}
	return 0;
}

static void execute_confirmed_rollback(void)
{
	if (manual_rollback) { ctl_reply("ERR rollback recovery already in progress\n"); return; }
	if (!confirm_pending) { ctl_reply("ERR no pending confirmed commit\n"); return; }
	struct lapis_admin_tx req = {.tx_id = bundle_gen};
	int rc = generation_command(ADMIN_EXPIRE_TX, &req);
	if (rc && rc != -ESTALE) { ctl_reply("ERR rollback activation failed\n"); return; }
	struct lapis_tx_ctrl tx;
	int expired = !rc;
	if (!expired && !generation_status(&tx))
		expired = tx.tx_id == req.tx_id && tx.state == TX_EXPIRED && tx.fallback_gen_id == rollback_gen;
	if (expired && !manual_rollback) {
		manual_rollback = 1;
		memcpy(rollback_operation, ctl_operation, sizeof(rollback_operation));
	}
	if (sync_pending_trial()) {
		if (!expired) { ctl_reply("ERR rollback status unavailable\n"); return; }
		audit("rollback", "restoring");
		ctl_reply(ctl_operation[0] ? "OK rolled-back recovery=pending\n" :
		          "ERR rollback service map update failed\n");
		return;
	}
	if (bundle_gen == req.tx_id) { ctl_reply("ERR commit already confirmed\n"); return; }
	ctl_reply("OK rolled back\n");
}

int ctl_dispatch_tx(char *line, char *why, size_t why_sz)
{
	char c[512];
	if (!strcmp(line, "DISCARD")) {
		/* RFC 6241 §8.3.4.2 <discard-changes>: revert uncommitted candidate to running. */
		if (ctl_check_candidate_lock(why, why_sz)) {
			snprintf(c, sizeof(c), "ERR %.480s\n", why);
			ctl_reply(c); return 1;
		}
		/* A05-8: align DISCARD authorization with ADMIN-only UNLOCK --discard-dirty. */
		if (candidate_policy_dirty() && !ctl_peer_is_admin()) {
			audit("control-access", "denied");
			ctl_reply("ERR permission denied: ADMIN privileges required to discard dirty candidate\n");
			return 1;
		}
		reset_candidate_to_running();
		audit("discard", "accepted");
		ctl_reply("OK candidate discarded\n"); return 1;
	}
	if (!strcmp(line, "LOCK") || !strncmp(line, "LOCK ", 5)) {
		__u32 ttl_s = 300;
		if (line[4] == ' ') {
			char lbuf[128];
			int lsn = snprintf(lbuf, sizeof(lbuf), "%s", line + 5);
			if (lsn < 0 || (size_t)lsn >= sizeof(lbuf)) {
				ctl_reply("ERR usage: LOCK [ttl=<1..3600>]\n"); return 1;
			}
			char *save = NULL;
			int bad = 0;
			for (char *tok = strtok_r(lbuf, ctl_command_whitespace, &save); tok;
			     tok = strtok_r(NULL, ctl_command_whitespace, &save)) {
				if (!strncmp(tok, "ttl=", 4)) {
					if (parse_u32_decimal(tok + 4, 1, 3600, &ttl_s)) { bad = 1; break; }
				} else {
					bad = 1; break;
				}
			}
			if (bad) {
				ctl_reply("ERR usage: LOCK [ttl=<1..3600>]\n"); return 1;
			}
		}
		if (confirm_pending) {
			ctl_reply("ERR confirm or rollback pending commit before locking\n"); return 1;
		}
		if (candidate_lock.locked) {
			char owner[72];
			format_lock_owner(owner, sizeof(owner));
			snprintf(c, sizeof(c), "ERR candidate already locked by %s\n", owner);
			ctl_reply(c); return 1;
		}
		if (candidate_policy_dirty()) {
			ctl_reply("ERR candidate has uncommitted changes; commit or DISCARD before LOCK\n"); return 1;
		}
		memset(&candidate_lock, 0, sizeof(candidate_lock));
		candidate_lock.locked = 1;
		candidate_lock.peer_valid = ctl_peer_valid;
		candidate_lock.owner_uid = ctl_peer_uid;
		candidate_lock.owner_pid = ctl_peer_pid;
		candidate_lock.owner_session_id = ctl_current_session_id();
		snprintf(candidate_lock.owner_actor, sizeof(candidate_lock.owner_actor), "%s", ctl_peer_actor);
		candidate_lock.acquired_ns = mono_ns();
		candidate_lock.expires_ns = candidate_lock.acquired_ns + (__u64)ttl_s * L_NS;
		char owner[72];
		format_lock_owner(owner, sizeof(owner));
		audit("candidate-lock", "acquired");
		snprintf(c, sizeof(c), "OK locked owner=%s ttl=%u\n", owner, ttl_s);
		ctl_reply(c); return 1;
	}
	if (!strcmp(line, "UNLOCK") || !strncmp(line, "UNLOCK ", 7)) {
		/* A05-4: reject UNLOCK (including --discard-dirty) during active async commit preparation. */
		if (commit_preparation.pending) {
			ctl_reply("ERR commit preparation pending; cancel or wait\n"); return 1;
		}
		int discard_dirty = 0;
		if (line[6] == ' ') {
			char ubuf[128];
			int usn = snprintf(ubuf, sizeof(ubuf), "%s", line + 7);
			if (usn < 0 || (size_t)usn >= sizeof(ubuf)) {
				ctl_reply("ERR usage: UNLOCK [--discard-dirty]\n"); return 1;
			}
			char *save = NULL;
			int bad = 0;
			for (char *tok = strtok_r(ubuf, ctl_command_whitespace, &save); tok;
			     tok = strtok_r(NULL, ctl_command_whitespace, &save)) {
				if (!strcmp(tok, "--discard-dirty")) discard_dirty = 1;
				else { bad = 1; break; }
			}
			if (bad) {
				ctl_reply("ERR usage: UNLOCK [--discard-dirty]\n"); return 1;
			}
		}
		if (!candidate_lock.locked) {
			ctl_reply("ERR candidate not locked\n"); return 1;
		}
		if (!lock_owned_by_caller()) {
			char owner[72];
			format_lock_owner(owner, sizeof(owner));
			snprintf(c, sizeof(c), "ERR candidate locked by %s\n", owner);
			ctl_reply(c); return 1;
		}
		if (discard_dirty && !ctl_peer_is_admin()) {
			audit("control-access", "denied");
			ctl_reply("ERR permission denied: ADMIN privileges required\n"); return 1;
		}
		int dirty = candidate_policy_dirty();
		if (dirty && !discard_dirty) {
			ctl_reply("ERR candidate has uncommitted changes; pass --discard-dirty or commit/DISCARD first\n");
			return 1;
		}
		if (dirty && discard_dirty)
			reset_candidate_to_running();
		memset(&candidate_lock, 0, sizeof(candidate_lock));
		audit("candidate-lock", dirty ? "unlocked-discarded" : "unlocked");
		ctl_reply(dirty ? "OK unlocked candidate=discarded\n" : "OK unlocked\n");
		return 1;
	}
	if (!strcmp(line, "VALIDATE") || !strncmp(line, "VALIDATE ", 9)) {
		const int guarded = line[8] != '\0';
		if (guarded) {
			char generation[32], tail;
			__u64 expected;
			if (sscanf(line + 9, "IF %31s %c", generation, &tail) != 1 ||
			    parse_u64_decimal(generation, 0, UINT64_MAX, &expected)) {
				ctl_reply("ERR expected VALIDATE IF generation\n"); return 1;
			}
			if (expected != candidate_generation) {
				audit("validate", "candidate-changed");
				ctl_reply("ERR candidate_changed\n"); return 1;
			}
		}
		int vfail = validate_config(candidate_cfg, why, why_sz) ||
		            acl_validate_antilockout(candidate_cfg, &candidate_acl_policy, why, why_sz);
		if (!vfail) {
			struct lapis_acl_compiled *dry = calloc(1, sizeof(*dry));
			if (!dry) {
				snprintf(why, why_sz, "out of memory validating ACL policy");
				vfail = 1;
			} else {
				if (acl_compile(candidate_cfg, &candidate_acl_policy, dry, why, why_sz))
					vfail = 1;
				else
					acl_compiled_free(dry);
				free(dry);
			}
		}
		if (vfail) {
			audit("validate", "rejected"); snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c);
		} else {
			audit("validate", "accepted");
			if (guarded) {
				snprintf(c, sizeof(c), "OK valid generation=%llu\n", (unsigned long long)candidate_generation);
				ctl_reply(c);
			} else ctl_reply("OK valid\n");
		}
		return 1;
	}
	if (!strcmp(line, "COMMIT") || !strncmp(line, "COMMIT ", 7)) {
		if (ctl_check_candidate_lock(why, why_sz)) {
			audit("commit", "locked");
			snprintf(c, sizeof(c), "ERR %.500s\n", why);
			ctl_reply(c);
			return 1;
		}
		int mode_only = !strncmp(line, "COMMIT MODE ", 12);
		int enforce = 0, direct_mode = 0;
		int persist_requested = 0;
		char req_persist_id[33] = "";
		char followup_persist_id[33] = "";
		char *lbl_pos = strstr(line, " LABEL ");
		char req_label[LAPIS_LABEL_MAX] = "";
		if (lbl_pos) {
			sanitize_rev_label(lbl_pos + 7, req_label, sizeof(req_label));
			*lbl_pos = '\0';
		}
		__u32 seconds = 0;
		__u64 expected = 0;
		int conditional = 0, valid_syntax = 0;
		if (mode_only) {
			char mode_arg[8], gen_s[32], tail;
			const char *requested = line + 12;
			char mode_persist[33];
			if (sscanf(requested, "%7s IF %31s PERSIST %32s %c", mode_arg, gen_s, mode_persist, &tail) == 3) {
				if (!valid_persist_id_token(mode_persist) || parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected)) {
					ctl_reply("ERR invalid mode switch generation or persist-id\n"); return 1;
				}
				conditional = persist_requested = 1;
				requested = mode_arg;
				memcpy(req_persist_id, mode_persist, strlen(mode_persist) + 1);
			} else if (sscanf(requested, "%7s IF %31s %c", mode_arg, gen_s, &tail) == 2) {
				direct_mode = conditional = 1;
				requested = mode_arg;
				if (!ctl_console_mode_allowed() || !ctl_operation[0]) {
					ctl_reply("ERR direct mode switching requires the authorized out-of-band console\n"); return 1;
				}
				if (parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected)) {
					ctl_reply("ERR invalid mode switch generation\n"); return 1;
				}
			}
			enforce = !strcmp(requested, "enforce");
			if (lbl_pos || (!enforce && strcmp(requested, "observe"))) {
				ctl_reply("ERR expected COMMIT MODE observe|enforce [IF generation [PERSIST id]]\n"); return 1;
			}
			if (!enforce && !direct_mode && !ctl_peer_is_admin()) {
				audit("control-access", "denied");
				ctl_reply("ERR permission denied: ADMIN privileges required\n");
				return 1;
			}
			if (!g_xdp_attached) {
				ctl_reply("ERR Attach an XDP interface in Network → XDP Attachment first.\n"); return 1;
			}
			valid_syntax = 1;
			seconds = 15;
		} else if (!strcmp(line, "COMMIT")) {
			valid_syntax = 1;
		} else {
			char cbuf[LAPIS_CTL_MAX_LINE];
			int csn = snprintf(cbuf, sizeof(cbuf), "%s", line + 7);
			if (csn < 0 || (size_t)csn >= sizeof(cbuf)) {
				ctl_reply("ERR commit command too long\n"); return 1;
			}
			char *save = NULL;
			char *tok = strtok_r(cbuf, ctl_command_whitespace, &save);
			valid_syntax = (tok != NULL);
			int seen_if = 0, seen_persist = 0, seen_followup = 0, seen_sec = 0;
			while (tok && valid_syntax) {
				if (!strcmp(tok, "IF")) {
					char *g = strtok_r(NULL, ctl_command_whitespace, &save);
					if (seen_if || !g || parse_u64_decimal(g, 0, UINT64_MAX, &expected)) {
						valid_syntax = 0; break;
					}
					conditional = 1; seen_if = 1;
				} else if (!strcmp(tok, "PERSIST")) {
					if (seen_persist) { valid_syntax = 0; break; }
					seen_persist = 1; persist_requested = 1;
					char *nxt = strtok_r(NULL, ctl_command_whitespace, &save);
					if (nxt) {
						if (!strcmp(nxt, "IF")) {
							char *g = strtok_r(NULL, ctl_command_whitespace, &save);
							if (seen_if || !g || parse_u64_decimal(g, 0, UINT64_MAX, &expected)) {
								valid_syntax = 0; break;
							}
							conditional = 1; seen_if = 1;
						} else if (!strncmp(nxt, "persist-id=", 11)) {
							if (seen_followup || !valid_persist_id_token(nxt + 11)) {
								valid_syntax = 0; break;
							}
							seen_followup = 1;
							snprintf(followup_persist_id, sizeof(followup_persist_id), "%s", nxt + 11);
						} else if (valid_persist_id_token(nxt)) {
							snprintf(req_persist_id, sizeof(req_persist_id), "%s", nxt);
						} else {
							valid_syntax = 0; break;
						}
					}
				} else if (!strncmp(tok, "persist-id=", 11)) {
					/* RFC 6241 §8.4.1 / A13-7: persist-id references an active confirmed-commit. */
					if (seen_followup || !valid_persist_id_token(tok + 11)) {
						valid_syntax = 0; break;
					}
					seen_followup = 1;
					snprintf(followup_persist_id, sizeof(followup_persist_id), "%s", tok + 11);
				} else if (!seen_sec && !seen_if && !seen_persist && !seen_followup) {
					if (parse_u32_decimal(tok, 0, UINT32_MAX, &seconds)) {
						valid_syntax = 0; break;
					}
					seen_sec = 1;
				} else {
					valid_syntax = 0; break;
				}
				tok = strtok_r(NULL, ctl_command_whitespace, &save);
			}
		}
		if (!valid_syntax) { ctl_reply("ERR expected COMMIT [seconds] [IF generation] [PERSIST [id]] [persist-id=id] [LABEL text]\n"); return 1; }
		if (conditional && expected != candidate_generation) { ctl_reply("ERR draft changed; reload review\n"); return 1; }

		/* A13-7: RFC 6241 §8.4.1 follow-up confirmed-commit & PERSIST/persist-id semantics. */
		int is_followup = 0;
		if (confirm_pending) {
			if (mode_only || !followup_persist_id[0]) {
				ctl_reply("ERR confirm or rollback the pending commit first\n"); return 1;
			}
			if (!pending_persist_id[0] || !ctl_ct_streq(followup_persist_id, pending_persist_id)) {
				ctl_reply("ERR persist-id mismatch\n"); return 1;
			}
			is_followup = 1;
			if (!persist_requested) {
				/* Keep existing persistence token and requirement on follow-up. */
				persist_requested = pending_persist_required;
				snprintf(req_persist_id, sizeof(req_persist_id), "%s", pending_persist_id);
			}
		} else if (followup_persist_id[0]) {
			ctl_reply("ERR persist-id is only valid for an active confirmed commit; use PERSIST to start one\n");
			return 1;
		}

		if (!req_persist_id[0] && generate_persist_id(req_persist_id, sizeof(req_persist_id))) {
			ctl_reply("ERR failed to generate persist-id token\n"); return 1;
		}
		if (!direct_mode && remote_confirmation_required() && !confirm_probe_enabled()) {
			ctl_reply("ERR configure the TCP confirmation probe or commit from the local root CLI\n"); return 1;
		}
		struct lapis_cfg mode_cfg;
		const struct lapis_cfg *proposed = candidate_cfg;
		if (mode_only) {
			if (candidate_policy_dirty()) {
				ctl_reply("ERR Staged changes exist in Commit. Apply or discard them first.\n"); return 1;
			}
			if (!!(running_cfg->flags & F_ENFORCE) == enforce) {
				ctl_reply("OK unchanged\n"); return 1;
			}
			mode_cfg = *running_cfg;
			if (enforce) mode_cfg.flags |= F_ENFORCE;
			else mode_cfg.flags &= ~F_ENFORCE;
			proposed = &mode_cfg;
		}
		if (seconds == 0) seconds = LAPIS_CTL_DEFAULT_CONFIRM_S;
		if (seconds > 3600) { ctl_reply("ERR confirmation timeout must be <= 3600\n"); return 1; }
		if (is_followup) {
			/* A01: Two bundle slots (active + fallback); replacing trial policy in-place
			 * would require expiring cur_slot first (briefly exposing fallback_slot).
			 * Keep follow-up COMMIT atomic as deadline-only via ADMIN_EXTEND_TX, and require
			 * explicit ROLLBACK or CANCEL-COMMIT before replacing policy. */
			if (candidate_policy_dirty() || req_label[0]) {
				ctl_reply("ERR follow-up COMMIT extends the active trial deadline only; ROLLBACK or CANCEL-COMMIT first to replace trial policy\n");
				return 1;
			}
			if (g_xdp_attached && runtime_ready(why, why_sz, NULL)) {
				audit("commit", "runtime-degraded"); snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return 1;
			}
			struct lapis_tx_ctrl tx;
			if (ctl_read_operational_tx(&tx)) {
				ctl_reply("ERR tx status unavailable\n"); return 1;
			}
			if (tx.state != TX_PENDING || tx.tx_id != bundle_gen) {
				(void)sync_pending_trial();
				ctl_reply("ERR pending trial already expired or changed\n"); return 1;
			}
			__u64 new_deadline = boot_ns() + (__u64)seconds * L_NS;
			if (!direct_mode && g_xdp_attached && confirm_probe_enabled() &&
			    confirm_probe_can_extend(bundle_gen, new_deadline)) {
				ctl_reply("ERR confirmation probe is no longer active for pending trial\n");
				return 1;
			}
			struct lapis_admin_tx ext_req = {
				.tx_id = bundle_gen,
				.gen_id = tx.deadline_boot_ns,
				.deadline_boot_ns = new_deadline,
			};
			int erc = generation_command(ADMIN_EXTEND_TX, &ext_req);
			if (erc) {
				(void)sync_pending_trial();
				audit("commit", "extend-failed");
				ctl_reply(erc == -ESTALE ? "ERR pending trial already expired or changed\n"
				                         : "ERR failed to extend trial deadline\n");
				return 1;
			}
			if (!direct_mode && g_xdp_attached && confirm_probe_enabled()) {
				int prc = confirm_probe_set_deadline(bundle_gen, new_deadline);
				if (prc) {
					/* B21: Probe died/expired concurrently; expire trial so kernel never holds an orphan. */
					struct lapis_admin_tx exp_req = {.tx_id = bundle_gen, .gen_id = bundle_gen};
					(void)generation_command(ADMIN_EXPIRE_TX, &exp_req);
					(void)sync_pending_trial();
					audit("commit", "extend-probe-failed");
					ctl_reply("ERR confirmation probe expired during deadline extend; trial rolled back\n");
					return 1;
				}
			}
			confirm_deadline = (double)new_deadline / L_NS;
			if (persist_requested && req_persist_id[0]) {
				snprintf(pending_persist_id, sizeof(pending_persist_id), "%s", req_persist_id);
				pending_persist_required = persist_requested;
			}
			audit("commit", "extended");
			snprintf(c, sizeof(c), "OK confirmed-commit-extended timeout=%u persist_id=%s\n",
			         seconds, pending_persist_id);
			ctl_reply(c);
			return 1;
		}
		if (validate_config(proposed, why, why_sz) ||
		    (!mode_only && acl_validate_policy_rules(&candidate_acl_policy, why, why_sz)) ||
		    acl_validate_antilockout(proposed, mode_only ? &running_acl_policy : &candidate_acl_policy, why, why_sz) ||
		    validate_live_ingress_blocks(proposed, why, why_sz)) {
			audit("commit", "rejected"); snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return 1;
		}
		/* A20-1/A20-2: verify staged permanent block rules do not lock out mgmt or probe. */
		for (unsigned i = 0; i < proposed->acl_count && i < LAPIS_ACL_MAX; i++) {
			if (ctl_acl_rule_conflicts_mgmt_or_probe(&proposed->acl[i], why, why_sz)) {
				audit("commit", "rejected-antilockout");
				snprintf(c, sizeof(c), "ERR %.500s\n", why);
				ctl_reply(c); return 1;
			}
		}
		if (g_xdp_attached && runtime_ready(why, why_sz, NULL)) {
			audit("commit", "runtime-degraded"); snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return 1;
		}

		/* B21: is_followup returned above; below handles initial confirmed-commit only. */
		__u64 prev_rev = revision;
		__u64 prev_parent_rev = running_parent_rev;
		enum trial_history prev_trial_history = trial_history;
		char prev_tree_id[LAPIS_TREE_ID_MAX];
		char prev_label[LAPIS_LABEL_MAX];
		snprintf(prev_tree_id, sizeof(prev_tree_id), "%s", running_tree_id[0] ? running_tree_id : "1");
		snprintf(prev_label, sizeof(prev_label), "%s", running_label);

		*rollback_cfg = *running_cfg;
		rollback_acl_policy = running_acl_policy;
		rollback_acl_rule_count = running_acl_rule_count;
		if (rollback_acl_rule_count)
			memcpy(rollback_acl_origins, running_acl_origins,
			       rollback_acl_rule_count * sizeof(rollback_acl_origins[0]));
		memcpy(rollback_services, running_services, sizeof(rollback_services));
		rollback_rev = revision;
		rollback_gen = bundle_gen;
		rollback_parent_rev = running_parent_rev;
		snprintf(rollback_tree_id, sizeof(rollback_tree_id), "%s",
		         running_tree_id[0] ? running_tree_id : "1");
		snprintf(rollback_label, sizeof(rollback_label), "%s", running_label);
		const char *label = req_label[0] ? req_label : candidate_label;

		/* A mode switch publishes a new bundle under the existing policy revision. */
		trial_history = mode_only ? HISTORY_SKIP : HISTORY_SAVE;
		int pure_checkout = (!mode_only && candidate_base_rev && candidate_base_rev != revision &&
		                     !label[0] &&
		                     cfg_matches_saved_rev(candidate_base_rev, candidate_cfg, candidate_services));
		if (pure_checkout) {
			char tpath[PATH_MAX];
			struct rev_meta target_meta;
			memset(&target_meta, 0, sizeof(target_meta));
			static struct lapis_cfg tmp_cfg;
			static struct ctl_svc tmp_svcs[LAPIS_CTL_MAX_SERVICES];
			tmp_cfg = *candidate_cfg;
			tmp_cfg.acl_count = 0;
			memset(tmp_svcs, 0, sizeof(tmp_svcs));
			__u64 f_rev = 0; int present = 0;
			if (!history_file(tpath, sizeof(tpath), (unsigned long long)candidate_base_rev) &&
			    !load_config_file(tpath, &tmp_cfg, tmp_svcs, &f_rev, &target_meta, &present) && present) {
				revision = candidate_base_rev;
				running_parent_rev = target_meta.parent_rev;
				snprintf(running_tree_id, sizeof(running_tree_id), "%.31s", target_meta.tree_id);
				snprintf(running_label, sizeof(running_label), "%s", target_meta.label);
				trial_history = HISTORY_ENSURE;
			} else {
				pure_checkout = 0;
			}
		}
		if (!pure_checkout && !mode_only) {
			__u64 base_rev = rollback_rev;
			__u64 next_rev = next_history_rev(base_rev + 1);
			if (next_rev <= base_rev) {
				trial_history = HISTORY_SAVE;
				audit("commit", "cannot allocate a history revision");
				ctl_reply("ERR cannot allocate a history revision\n");
				return 1;
			}
			if (!async_commits && config_path[0] && !history_has_snapshot(rollback_rev)) {
				struct rev_meta rmeta = {
					.rev = rollback_rev,
					.parent_rev = rollback_parent_rev, .bundle_gen = rollback_gen,
				};
				snprintf(rmeta.tree_id, sizeof(rmeta.tree_id), "%s", rollback_tree_id);
				snprintf(rmeta.label, sizeof(rmeta.label), "%s", rollback_label);
				(void)save_history_snapshot(rollback_cfg, rollback_services, rollback_rev, &rmeta);
			}
			__u64 parent_rev = candidate_base_rev ? candidate_base_rev : base_rev;
			char parent_tree[LAPIS_TREE_ID_MAX];
			snprintf(parent_tree, sizeof(parent_tree), "%s", rollback_tree_id);
			if (parent_rev != base_rev && config_path[0]) {
				char ppath[PATH_MAX];
				struct rev_meta pmeta;
				memset(&pmeta, 0, sizeof(pmeta));
				static struct lapis_cfg tmp_cfg;
				static struct ctl_svc tmp_svcs[LAPIS_CTL_MAX_SERVICES];
				tmp_cfg = *running_cfg;
				tmp_cfg.acl_count = 0;
				memset(tmp_svcs, 0, sizeof(tmp_svcs));
				__u64 f_rev = 0; int present = 0;
				if (!history_file(ppath, sizeof(ppath), (unsigned long long)parent_rev) &&
				    !load_config_file(ppath, &tmp_cfg, tmp_svcs, &f_rev, &pmeta, &present) && present) {
					snprintf(parent_tree, sizeof(parent_tree), "%.31s", pmeta.tree_id);
				} else {
					parent_rev = base_rev;
				}
			}
			struct rev_meta entries[LAPIS_HISTORY_MAX];
			int n_hist = load_history_entries(entries, LAPIS_HISTORY_MAX);
			char new_tree[LAPIS_TREE_ID_MAX];
			compute_next_tree_id(entries, n_hist, parent_tree, parent_rev, new_tree, sizeof(new_tree));
			revision = next_rev;
			running_parent_rev = parent_rev;
			snprintf(running_tree_id, sizeof(running_tree_id), "%.31s", new_tree);
			snprintf(running_label, sizeof(running_label), "%s", label);
		}
		struct rev_meta meta = {.rev = revision, .parent_rev = running_parent_rev};
		snprintf(meta.tree_id, sizeof(meta.tree_id), "%s", running_tree_id);
		snprintf(meta.label, sizeof(meta.label), "%s", running_label);
		if (async_commits) {
			enum trial_history history = trial_history;
			/* Metadata above describes the proposed revision. Keep GET running
			 * truthful while the worker prepares its recoverable journal. */
			revision = prev_rev;
			running_parent_rev = prev_parent_rev;
			snprintf(running_tree_id, sizeof(running_tree_id), "%s", prev_tree_id);
			snprintf(running_label, sizeof(running_label), "%s", prev_label);
			trial_history = HISTORY_SAVE;
			commit_preparation.error = NULL;
			if (begin_commit_generation(proposed, &meta, history)) {
				commit_preparation.error = "failed";
				trial_history = prev_trial_history;
				audit("commit", "preparation-start-failed");
				ctl_reply("ERR commit preparation could not start\n"); return 1;
			}
			commit_preparation.pending = 1;
			commit_preparation.cancelled = 0;
			commit_preparation.direct_mode = direct_mode;
			commit_preparation.followup = 0;
			commit_preparation.history = history;
			commit_preparation.flags = proposed->flags;
			commit_preparation.meta = meta;
			commit_preparation.seconds = seconds;
			commit_preparation.started_ns = mono_ns();
			commit_preparation.draft_generation = ++candidate_generation;
			commit_preparation.base_generation = bundle_gen;
			commit_preparation.peer_valid = ctl_peer_valid;
			commit_preparation.uid = ctl_peer_uid;
			commit_preparation.pid = ctl_peer_pid;
			commit_preparation.tier = ctl_peer_tier;
			commit_preparation.session_id = ctl_current_session_id();
			snprintf(commit_preparation.actor, sizeof(commit_preparation.actor), "%s", ctl_peer_actor);
			snprintf(commit_preparation.operation, sizeof(commit_preparation.operation), "%s", ctl_operation);
			snprintf(commit_preparation.persist_id, sizeof(commit_preparation.persist_id), "%s", req_persist_id);
			commit_preparation.persist_requested = persist_requested;
			audit("commit", "preparing");
			if (mode_only) {
				snprintf(c, sizeof(c), "OK preparing-commit generation=%llu job_generation=%llu\n",
				         (unsigned long long)(candidate_generation + 1),
				         (unsigned long long)candidate_generation);
				ctl_reply(c);
			} else if (persist_requested) {
				snprintf(c, sizeof(c), "OK preparing-commit persist_id=%s\n", req_persist_id);
				ctl_reply(c);
			} else ctl_reply("OK preparing-commit\n");
			return 1;
		}
		struct lapis_admin_tx trial;
		const char *failure = NULL;
		if (stage_generation_policy(proposed, candidate_services,
		                            mode_only ? &running_acl_policy : &candidate_acl_policy,
		                            &meta, &trial, 0)) {
			failure = "bundle staging failed";
		} else {
			failure = activate_commit_trial(&trial, seconds, 0);
		}
		if (failure) {
			revision = prev_rev;
			running_parent_rev = prev_parent_rev;
			snprintf(running_tree_id, sizeof(running_tree_id), "%s", prev_tree_id);
			snprintf(running_label, sizeof(running_label), "%s", prev_label);
			trial_history = HISTORY_SAVE;
			audit("commit", failure);
			snprintf(c, sizeof(c), "ERR %s\n", failure);
			ctl_reply(c);
			return 1;
		}
		bundle_gen = trial.gen_id;
		snprintf(pending_persist_id, sizeof(pending_persist_id), "%s", req_persist_id);
		pending_persist_required = persist_requested;
		pending_confirm_session_id = ctl_current_session_id();
		memcpy(trial_operation, ctl_operation, sizeof(trial_operation));
		confirmation_operation[0] = 0;
		*running_cfg = *proposed;
		if (!mode_only) {
			running_acl_policy = candidate_acl_policy;
			acl_dynamic_reset_fqdn_timers();
		}
		running_acl_rule_count = staged_acl_rule_count;
		if (running_acl_rule_count)
			memcpy(running_acl_origins, staged_acl_origins,
			       running_acl_rule_count * sizeof(running_acl_origins[0]));
		if (mode_only) candidate_cfg->flags = proposed->flags;
		memcpy(running_services, candidate_services, sizeof(running_services));
		sync_tcp_observer_scope();
		candidate_base_rev = revision;
		candidate_label[0] = '\0';
		candidate_generation++;
		confirm_deadline = (double)trial.deadline_boot_ns / L_NS;
		confirm_pending = 1;
		audit("commit", "accepted");
		if (mode_only) {
			snprintf(c, sizeof(c), "OK committed-confirmed generation=%llu\n",
			         (unsigned long long)candidate_generation);
			ctl_reply(c);
		} else if (persist_requested) {
			snprintf(c, sizeof(c), "OK committed-confirmed persist_id=%s\n", req_persist_id);
			ctl_reply(c);
		} else ctl_reply("OK committed-confirmed\n");
		return 1;
	}
	if (!strcmp(line, "CANCEL-COMMIT") || !strncmp(line, "CANCEL-COMMIT ", 14)) {
		/* A13-1: RFC 6241 §8.4.4.1 validate candidate_lock and persist-id on CANCEL-COMMIT. */
		int conditional_cc = 0;
		__u64 expected_cc_gen = 0;
		char req_pid[33] = "";
		if (line[13] == ' ' &&
		    parse_tx_id_and_gen_args(line + 14, &conditional_cc, &expected_cc_gen, req_pid, sizeof(req_pid))) {
			ctl_reply("ERR usage: CANCEL-COMMIT [PERSIST <id>|persist-id=<id>] [IF generation]\n");
			return 1;
		}
		if (conditional_cc && expected_cc_gen != candidate_generation) {
			ctl_reply("ERR draft or trial changed; reload review\n"); return 1;
		}
		if (ctl_check_candidate_lock(why, why_sz)) {
			snprintf(c, sizeof(c), "ERR %.480s\n", why);
			ctl_reply(c); return 1;
		}
		if (commit_preparation.pending) {
			if (commit_preparation.persist_requested && !req_pid[0]) {
				ctl_reply("ERR persist-id required for pending commit\n"); return 1;
			}
			if (req_pid[0] && (!commit_preparation.persist_id[0] ||
			                   !ctl_ct_streq(req_pid, commit_preparation.persist_id))) {
				ctl_reply("ERR persist-id mismatch\n"); return 1;
			}
			commit_preparation.cancelled = 1;
			audit("commit", "cancellation-requested");
			ctl_reply("OK commit cancellation requested\n"); return 1;
		}
		if (confirm_pending) {
			if (pending_persist_required && !req_pid[0]) {
				ctl_reply("ERR persist-id required for pending commit\n"); return 1;
			}
			if (req_pid[0] && (!pending_persist_id[0] || !ctl_ct_streq(req_pid, pending_persist_id))) {
				ctl_reply("ERR persist-id mismatch\n"); return 1;
			}
			execute_confirmed_rollback();
			return 1;
		}
		ctl_reply("ERR no commit preparation or confirmed commit pending\n"); return 1;
	}
	if (!strcmp(line, "CONFIRM") || !strncmp(line, "CONFIRM ", 8)) {
		int conditional_confirm = 0;
		__u64 expected_confirm_gen = 0;
		char req_pid[33] = "";
		if (line[7] == ' ' &&
		    parse_tx_id_and_gen_args(line + 8, &conditional_confirm, &expected_confirm_gen, req_pid, sizeof(req_pid))) {
			ctl_reply("ERR usage: CONFIRM [PERSIST <id>|persist-id=<id>] [IF generation]\n");
			return 1;
		}
		if (conditional_confirm && expected_confirm_gen != candidate_generation) {
			ctl_reply("ERR draft or trial changed; reload review\n"); return 1;
		}
		if (!confirm_pending) { ctl_reply("ERR no pending confirmed commit\n"); return 1; }
		if (!pending_persist_required && pending_confirm_session_id != ctl_current_session_id()) {
			ctl_reply("ERR confirmation requires the session that started the commit\n"); return 1;
		}
		if (pending_persist_required && !req_pid[0]) {
			ctl_reply("ERR persist-id required for pending commit\n"); return 1;
		}
		/* A17-6: constant-time persist-id comparison. */
		if (req_pid[0] && (!pending_persist_id[0] || !ctl_ct_streq(req_pid, pending_persist_id))) {
			ctl_reply("ERR persist-id mismatch\n"); return 1;
		}
		struct lapis_tx_ctrl tx;
		struct lapis_admin_tx req = {.tx_id = bundle_gen};
		if (generation_status(&tx) || tx.tx_id != req.tx_id) {
			ctl_reply("ERR transaction status unavailable\n"); return 1;
		}
		if (tx.state == TX_PENDING && attachment_ready(why, why_sz, NULL)) {
			snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return 1;
		}
		if (tx.state == TX_PENDING && remote_confirmation_required() && !confirm_probe_verified(tx.tx_id)) {
			ctl_reply("ERR a fresh TCP confirmation probe is required\n");
			return 1;
		}
		if (tx.state != TX_CONFIRMED) {
			int rc = generation_command(ADMIN_CONFIRM_TX, &req);
			if (rc) {
				if (rc == -ESTALE) (void)sync_pending_trial();
				ctl_reply(rc == -ESTALE ? "ERR no pending confirmed commit\n" : "ERR confirmation failed\n");
				return 1;
			}
			__atomic_store_n(&g_last_switch_mono_ns, mono_ns(), __ATOMIC_RELEASE);
		}
		if (!confirmation_operation[0]) memcpy(confirmation_operation, ctl_operation, sizeof(confirmation_operation));
		int saved = finish_confirmation();
		if (saved < 0) {
			audit("confirm", "persist-failed");
			ctl_reply(ctl_operation[0] ? "OK confirmed persistence=pending\n" :
			          "ERR kernel confirmed; persistence pending\n");
			return 1;
		}
		audit("confirm", saved ? "saving" : "accepted");
		ctl_reply(saved ? "OK confirmed persistence=pending\n" : "OK confirmed\n"); return 1;
	}
	if (!strcmp(line, "ROLLBACK") || !strncmp(line, "ROLLBACK ", 9)) {
		/* A13-1: RFC 6241 §8.4.4.1 validate candidate_lock and persist-id on ROLLBACK. */
		int conditional_rb = 0;
		__u64 expected_rb_gen = 0;
		char req_pid[33] = "";
		if (line[8] == ' ' &&
		    parse_tx_id_and_gen_args(line + 9, &conditional_rb, &expected_rb_gen, req_pid, sizeof(req_pid))) {
			ctl_reply("ERR usage: ROLLBACK [PERSIST <id>|persist-id=<id>] [IF generation]\n");
			return 1;
		}
		if (conditional_rb && expected_rb_gen != candidate_generation) {
			ctl_reply("ERR draft or trial changed; reload review\n"); return 1;
		}
		if (ctl_check_candidate_lock(why, why_sz)) {
			snprintf(c, sizeof(c), "ERR %.480s\n", why);
			ctl_reply(c); return 1;
		}
		if (!confirm_pending) { ctl_reply("ERR no pending confirmed commit\n"); return 1; }
		if (pending_persist_required && !req_pid[0]) {
			ctl_reply("ERR persist-id required for pending commit\n"); return 1;
		}
		if (req_pid[0] && (!pending_persist_id[0] || !ctl_ct_streq(req_pid, pending_persist_id))) {
			ctl_reply("ERR persist-id mismatch\n"); return 1;
		}
		execute_confirmed_rollback();
		return 1;
	}
	return 0;
}

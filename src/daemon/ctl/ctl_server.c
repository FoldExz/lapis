#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <linux/if_link.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <unistd.h>
#include "ctl_internal.h"
#include "latency_probe.h"

const char ctl_command_whitespace[] = " \t\r\n\v\f";

/* A05-1: partition peer slots so RO clients cannot starve OPS/webui or ADMIN. */
enum {
	CTL_RO_MAX_SLOTS = 3,
	CTL_OPS_MAX_SLOTS = LAPIS_CONTROL_PEERS - 2,
	CTL_RO_IDLE_TIMEOUT_S = 2,
};

static struct ctl_peer {
	int active, fd, bulk_fd;
	size_t bulk_fd_end;
	uint64_t session_id;
	uid_t uid;
	gid_t gid;
	pid_t pid;
	enum ctl_auth_tier tier;
	double deadline;
	size_t used;
	char input[LAPIS_CTL_MAX_LINE], actor[64];
} ctl_peers[LAPIS_CONTROL_PEERS];

static struct ctl_peer *ctl_active_peer;
static uint64_t next_peer_session_id;

/* A05-2: cached RBAC group GIDs resolved safely via getgrnam_r(). */
static struct {
	int initialized;
	int has_admin, has_ops, has_ro;
	gid_t admin_gid, ops_gid, ro_gid;
} rbac_gids;

static double peer_idle_timeout_s(enum ctl_auth_tier tier)
{
	return tier <= CTL_TIER_RO ? (double)CTL_RO_IDLE_TIMEOUT_S : (double)LAPIS_CTL_CLIENT_IDLE_S;
}

uint64_t ctl_current_session_id(void)
{
	return ctl_active_peer ? ctl_active_peer->session_id : 0;
}

int ctl_peer_is_admin(void)
{
	if (!ctl_peer_valid)
		return 1;
	if (ctl_peer_tier < CTL_TIER_ADMIN)
		return 0;
	if (ctl_peer_uid == 0)
		return 1;
	return ctl_active_peer && ctl_active_peer->tier >= CTL_TIER_ADMIN;
}

int ctl_take_peer_bulk_fd(void)
{
	if (!ctl_active_peer || ctl_active_peer->bulk_fd < 0) return -1;
	int fd = ctl_active_peer->bulk_fd;
	ctl_active_peer->bulk_fd = -1;
	ctl_active_peer->bulk_fd_end = 0;
	return fd;
}

int ctl_read_sealed_bulk_fd(int fd, char **out_buf, size_t *out_len, char *err, size_t err_sz)
{
	if (fd < 0 || !out_buf || !out_len) {
		if (fd >= 0) close(fd);
		if (err && err_sz) snprintf(err, err_sz, "missing SCM_RIGHTS bulk fd");
		return -1;
	}
	*out_buf = NULL;
	*out_len = 0;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		if (err && err_sz) snprintf(err, err_sz, "bulk fd must be a regular memfd");
		close(fd);
		return -1;
	}
	if (st.st_size <= 0 || (size_t)st.st_size > LAPIS_CTL_MAX_BULK_BYTES) {
		if (err && err_sz) snprintf(err, err_sz, "bulk payload size out of bounds (max %u bytes)", LAPIS_CTL_MAX_BULK_BYTES);
		close(fd);
		return -1;
	}
	const int required_seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
	int seals = fcntl(fd, F_GET_SEALS);
	if (seals < 0 || (seals & required_seals) != required_seals) {
		if (err && err_sz) snprintf(err, err_sz, "bulk memfd missing required seals (F_SEAL_SEAL|SHRINK|GROW|WRITE)");
		close(fd);
		return -1;
	}
	size_t total = (size_t)st.st_size;
	char *buf = malloc(total + 1);
	if (!buf) {
		if (err && err_sz) snprintf(err, err_sz, "out of memory reading bulk payload");
		close(fd);
		return -1;
	}
	/* A05-5: read from offset 0 with pread() so sender cannot race the shared file offset. */
	size_t got = 0;
	while (got < total) {
		ssize_t r = pread(fd, buf + got, total - got, (off_t)got);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) {
			free(buf);
			close(fd);
			if (err && err_sz) snprintf(err, err_sz, "short read from bulk memfd");
			return -1;
		}
		got += (size_t)r;
	}
	buf[total] = '\0';
	close(fd);
	*out_buf = buf;
	*out_len = total;
	return 0;
}

static int lookup_group_gid_r(const char *group_name, gid_t *gid_out)
{
	long init_sz = sysconf(_SC_GETGR_R_SIZE_MAX);
	size_t buflen = (init_sz > 0 && init_sz <= 16384) ? (size_t)init_sz : 4096U;
	for (; buflen <= 65536U; buflen *= 2U) {
		char *buf = malloc(buflen);
		if (!buf) return 0;
		struct group grp, *res = NULL;
		int rc = getgrnam_r(group_name, &grp, buf, buflen, &res);
		if (rc == 0) {
			int found = (res != NULL);
			if (found) *gid_out = res->gr_gid;
			free(buf);
			return found;
		}
		free(buf);
		if (rc != ERANGE) return 0;
	}
	return 0;
}

static void ctl_init_rbac_groups(void)
{
	rbac_gids.has_admin = lookup_group_gid_r("lapis-admin", &rbac_gids.admin_gid);
	rbac_gids.has_ops = lookup_group_gid_r("lapis-ops", &rbac_gids.ops_gid);
	rbac_gids.has_ro = lookup_group_gid_r("lapis-ro", &rbac_gids.ro_gid);
	rbac_gids.initialized = 1;
}

static int gid_in_list(gid_t target, const gid_t *groups, int ng)
{
	for (int i = 0; i < ng; i++)
		if (groups[i] == target) return 1;
	return 0;
}

/* A05-2: thread-safe getpwuid_r() + cached group GIDs + dynamically sized getgrouplist(). */
static enum ctl_auth_tier resolve_peer_tier(const struct ucred *creds)
{
	if (creds->uid == 0) return CTL_TIER_ADMIN;
	if (!rbac_gids.initialized) ctl_init_rbac_groups();

	if (rbac_gids.has_admin && creds->gid == rbac_gids.admin_gid)
		return CTL_TIER_ADMIN;

	enum ctl_auth_tier best = CTL_TIER_NONE;
	if ((webui_uid && creds->uid == webui_uid) ||
	    (rbac_gids.has_ops && creds->gid == rbac_gids.ops_gid))
		best = CTL_TIER_OPS;
	else if (rbac_gids.has_ro && creds->gid == rbac_gids.ro_gid)
		best = CTL_TIER_RO;

	if (!rbac_gids.has_admin && !rbac_gids.has_ops && !rbac_gids.has_ro)
		return best;

	long init_sz = sysconf(_SC_GETPW_R_SIZE_MAX);
	size_t pw_buflen = (init_sz > 0 && init_sz <= 16384) ? (size_t)init_sz : 4096U;
	char *pw_buf = NULL;
	struct passwd pw, *pw_res = NULL;
	for (; pw_buflen <= 65536U; pw_buflen *= 2U) {
		pw_buf = malloc(pw_buflen);
		if (!pw_buf) return best;
		int rc = getpwuid_r(creds->uid, &pw, pw_buf, pw_buflen, &pw_res);
		if (rc == 0) break;
		free(pw_buf);
		pw_buf = NULL;
		if (rc != ERANGE) return best;
	}
	if (!pw_buf || !pw_res) {
		free(pw_buf);
		return best;
	}

	gid_t stack_groups[64];
	gid_t *groups = stack_groups;
	int ng = 64;
	if (getgrouplist(pw_res->pw_name, creds->gid, groups, &ng) < 0) {
		if (ng > 64 && ng <= 4096) {
			gid_t *dyn = malloc((size_t)ng * sizeof(gid_t));
			if (dyn) {
				if (getgrouplist(pw_res->pw_name, creds->gid, dyn, &ng) >= 0)
					groups = dyn;
				else {
					free(dyn);
					ng = 0;
				}
			} else {
				ng = 0;
			}
		} else {
			ng = 0;
		}
	}

	if (ng > 0) {
		if (rbac_gids.has_admin && gid_in_list(rbac_gids.admin_gid, groups, ng))
			best = CTL_TIER_ADMIN;
		else if (best < CTL_TIER_OPS && rbac_gids.has_ops &&
		         gid_in_list(rbac_gids.ops_gid, groups, ng))
			best = CTL_TIER_OPS;
		else if (best < CTL_TIER_RO && rbac_gids.has_ro &&
		         gid_in_list(rbac_gids.ro_gid, groups, ng))
			best = CTL_TIER_RO;
	}

	if (groups != stack_groups) free(groups);
	free(pw_buf);
	return best;
}

static int cmd_has_verb(const char *line, const char *verb)
{
	size_t n = strlen(verb);
	return !strncmp(line, verb, n) &&
	       (line[n] == '\0' || line[n] == ' ' || line[n] == '\t');
}

static enum ctl_auth_tier command_required_tier(const char *line)
{
	if (!strcmp(line, "STATUS") || !strncmp(line, "GET ", 4) ||
	    !strcmp(line, "REVISIONS") || !strncmp(line, "ACTOR ", 6) ||
	    cmd_has_verb(line, "VALIDATE") ||
	    !strcmp(line, "PROBE status")) {
		if (!strncmp(line, "GET acl-policy file=", 20) ||
		    !strncmp(line, "GET candidate-acl-policy file=", 30))
			return CTL_TIER_ADMIN;
		if (!strcmp(line, "GET confirm-probe"))
			return CTL_TIER_OPS;
		return CTL_TIER_RO;
	}
	/* A20-4 & A05-8: structural mutations & dirty-candidate discard are ADMIN-only. */
	if (!strncmp(line, "SET ip ", 7)) {
		const char *p = line + 7;
		while (*p == ' ' || *p == '\t') p++;
		if (cmd_has_verb(p, "protected") || cmd_has_verb(p, "gateway"))
			return CTL_TIER_ADMIN;
	}
	if (!strcmp(line, "DETACH") ||
	    !strncmp(line, "SET management ", 15) ||
	    !strncmp(line, "SET restore ", 12) ||
	    !strcmp(line, "SET acl clear") ||
	    !strcmp(line, "SET mode observe") ||
	    !strcmp(line, "COMMIT MODE observe") ||
	    (!strncmp(line, "SET acl policy-json ", 20) && strcmp(line + 20, "memfd") != 0) ||
	    !strncmp(line, "DELETE-REVISION ", 16) ||
	    cmd_has_verb(line, "DISCARD") ||
	    (!strncmp(line, "UNLOCK ", 7) && strstr(line + 7, "--discard-dirty") != NULL) ||
	    (!strncmp(line, "BLOCK", 5) && strstr(line, "--permanent") != NULL))
		return CTL_TIER_ADMIN;
	return CTL_TIER_OPS;
}

static int is_live_acl_runtime_set(const char *line)
{
	return !strncmp(line, "SET acl ep-session ", 19) || !strncmp(line, "SET acl sched-mask ", 19);
}

static void ctl_dispatch(char *line)
{
	char c[512], why[LAPIS_CTL_MAX_RESPONSE];
	if (!strncmp(line, "ACTOR ", 6)) {
		/* A05-17: preserve existing ctl_peer_actor if new actor name is invalid. */
		char tmp_actor[sizeof(ctl_peer_actor)];
		sanitize_actor_name(line + 6, tmp_actor, sizeof(tmp_actor));
		if (!tmp_actor[0]) {
			ctl_reply("ERR invalid actor name\n");
			return;
		}
		memcpy(ctl_peer_actor, tmp_actor, sizeof(ctl_peer_actor));
		ctl_reply("OK actor set\n");
		return;
	}
	if (!strncmp(line, "DELETE-REVISION ", 16)) {
		char *cursor;
		const char *rev_s = strtok_r(line + 16, ctl_command_whitespace, &cursor);
		const char *guard = strtok_r(NULL, ctl_command_whitespace, &cursor);
		const char *gen_s = strtok_r(NULL, ctl_command_whitespace, &cursor);
		__u64 rev, expected;
		if (!rev_s || !guard || strcmp(guard, "IF") || !gen_s ||
		    strtok_r(NULL, ctl_command_whitespace, &cursor) ||
		    parse_u64_decimal(rev_s, 1, UINT64_MAX, &rev) ||
		    parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected)) {
			ctl_reply("ERR expected DELETE-REVISION revision IF generation\n");
			return;
		}
		if (expected != candidate_generation) {
			ctl_reply("ERR draft or history changed; reload review\n");
			return;
		}
		if (delete_history_snapshot(rev, why, sizeof(why))) {
			audit("delete-revision", "failed");
			snprintf(c, sizeof(c), "ERR %.500s\n", why);
			ctl_reply(c);
			return;
		}
		candidate_generation++;
		ctl_invalidate_history_cache();
		snprintf(c, sizeof(c), "removed revision %llu", (unsigned long long)rev);
		audit("delete-revision", c);
		ctl_reply("OK revision deleted\n");
		return;
	}
	if (!strncmp(line, "ATTACH ", 7)) {
		if (confirm_pending) { ctl_reply("ERR confirm or rollback the pending commit first\n"); return; }
		if (ctl_peer_valid && ctl_peer_uid != 0 && (running_cfg->flags & F_ENFORCE) && !confirm_probe_enabled()) {
			audit("control-access", "denied");
			ctl_reply("ERR configure the TCP confirmation probe or attach from the local root CLI\n");
			return;
		}
		char *cursor;
		int host = running_cfg->topology == TOPOLOGY_HOST;
		if (sk_established_fd >= 0 && !host) {
			ctl_reply("ERR TCP observer standby has its own cgroup scope\n");
			return;
		}
		const char *out_if = strtok_r(line + 7, ctl_command_whitespace, &cursor);
		const char *in_if = host ? NULL : strtok_r(NULL, ctl_command_whitespace, &cursor);
		enum attach_mode mode = ATTACH_DEFAULT;
		int strict_offload = 0, bad_opt = 0, seen_mode = 0;
		for (const char *opt = strtok_r(NULL, ctl_command_whitespace, &cursor); opt;
		     opt = strtok_r(NULL, ctl_command_whitespace, &cursor)) {
			if (!strcmp(opt, "strict-offload") || !strcmp(opt, "--strict-offload")) {
				strict_offload = 1;
			} else if (!seen_mode && !strcmp(opt, "auto")) {
				mode = ATTACH_AUTO; seen_mode = 1;
			} else if (!seen_mode && !strcmp(opt, "native")) {
				mode = ATTACH_NATIVE; seen_mode = 1;
			} else if (!seen_mode && !strcmp(opt, "generic")) {
				mode = ATTACH_GENERIC; seen_mode = 1;
			} else {
				bad_opt = 1;
				break;
			}
		}
		if (!out_if || strlen(out_if) >= IFNAMSIZ ||
		    (!host && (!in_if || strlen(in_if) >= IFNAMSIZ)) || bad_opt) {
			ctl_reply(host ? "ERR attach syntax: ATTACH IFACE [auto|native|generic] [strict-offload]\n" :
			                 "ERR attach syntax: ATTACH OUTSIDE_IF INSIDE_IF [auto|native|generic] [strict-offload]\n"); return;
		}
		if (attach_pair_strict(out_if, in_if, mode, strict_offload, why, sizeof(why))) {
			audit("attach", "rejected");
			snprintf(c, sizeof(c), "ERR %.480s\n", why);
			ctl_reply(c); return;
		}
		candidate_generation++;
		sync_tcp_observer_scope();
		audit("attach", "accepted");
		snprintf(c, sizeof(c), "OK attached out=%s in=%s xdp=%s,%s native_fallback=%u\n",
		         g_ifnames[0], host ? "none" : g_ifnames[1],
		         g_attached_flags[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic",
		         host ? "none" : g_attached_flags[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic", (unsigned)g_native_fallback);
		ctl_reply(c); return;
	}
	if (!strcmp(line, "DETACH")) {
		if (confirm_pending) { ctl_reply("ERR confirm or rollback the pending commit first\n"); return; }
		if (!g_xdp_attached && !egress_cleanup_pending()) { ctl_reply("ERR not attached\n"); return; }
		int rc = detach_pair();
		candidate_generation++;
		audit("detach", rc ? "partial-error" : "accepted");
		if (g_xdp_attached) ctl_reply("ERR XDP detach incomplete; retry DETACH\n");
		else if (egress_cleanup_pending()) ctl_reply("ERR Host egress detach incomplete; retry DETACH\n");
		else ctl_reply(rc ? "ERR detach reported timer stop error (XDP detached)\n" : "OK detached\n");
		return;
	}
	if (ctl_dispatch_query(line, why, sizeof(why))) return;
	if (confirm_pending && ((!strncmp(line, "SET ", 4) && !is_live_acl_runtime_set(line)) || !strcmp(line, "DISCARD"))) {
		ctl_reply("ERR confirm or roll back the active trial before editing\n");
		return;
	}
	if (!strncmp(line, "PROBE ", 6)) {
		const char *arg = line + 6;
		if (!strcmp(arg, "status")) {
			latency_probe_format_status(why, sizeof(why));
			ctl_reply(why);
			return;
		}
		if (!strcmp(arg, "disable")) {
			int prc = latency_probe_configure(0, 0, 0, why, sizeof(why));
			audit("probe", prc ? "disable-failed" : "disabled");
			ctl_reply(why);
			return;
		}
		/* A05-15: strict token parsing & return-code check for PROBE enable. */
		if (!strcmp(arg, "enable") || !strncmp(arg, "enable ", 7)) {
			__u32 iv = 5000U, to = 1500U;
			if (arg[6] == ' ') {
				char pbuf[128];
				int psn = snprintf(pbuf, sizeof(pbuf), "%s", arg + 7);
				if (psn < 0 || (size_t)psn >= sizeof(pbuf)) {
					ctl_reply("ERR usage: PROBE <enable [interval_ms=N] [timeout_ms=N] | disable | status>\n");
					return;
				}
				char *save = NULL;
				int seen_iv = 0, seen_to = 0;
				for (char *tok = strtok_r(pbuf, ctl_command_whitespace, &save); tok;
				     tok = strtok_r(NULL, ctl_command_whitespace, &save)) {
					if (!strncmp(tok, "interval_ms=", 12) && !seen_iv) {
						if (parse_u32_decimal(tok + 12, 100, 3600000, &iv)) {
							ctl_reply("ERR invalid probe interval_ms (expected 100..3600000)\n");
							return;
						}
						seen_iv = 1;
					} else if (!strncmp(tok, "timeout_ms=", 11) && !seen_to) {
						if (parse_u32_decimal(tok + 11, 50, 60000, &to)) {
							ctl_reply("ERR invalid probe timeout_ms (expected 50..60000)\n");
							return;
						}
						seen_to = 1;
					} else {
						ctl_reply("ERR usage: PROBE <enable [interval_ms=N] [timeout_ms=N] | disable | status>\n");
						return;
					}
				}
			}
			int prc = latency_probe_configure(1, iv, to, why, sizeof(why));
			audit("probe", prc ? "enable-failed" : "enabled");
			ctl_reply(why);
			return;
		}
		ctl_reply("ERR usage: PROBE <enable [interval_ms=N] [timeout_ms=N] | disable | status>\n");
		return;
	}
	if (ctl_dispatch_set(line)) return;
	if (ctl_dispatch_blocks(line)) return;
	if (ctl_dispatch_tx(line, why, sizeof(why))) return;
	ctl_reply("ERR unknown command\n");
}

/* Stage a whole form in one daemon command. The main loop cannot process
 * another request until the batch is accepted or the draft is restored. */
static void ctl_command_body(char *line);

static int operation_hex(const char *token)
{
	return strlen(token) == 32 && strspn(token, "0123456789abcdef") == 32;
}

void ctl_command(char *line)
{
	if (!strncmp(line, "@actor=", 7)) {
		char *sp = strchr(line + 7, ' ');
		if (!sp || !sp[1]) {
			ctl_reply("ERR invalid actor prefix\n");
			return;
		}
		*sp = '\0';
		/* A05-17: sanitize into a temporary buffer so an invalid prefix never erases ctl_peer_actor. */
		char tmp_actor[sizeof(ctl_peer_actor)];
		sanitize_actor_name(line + 7, tmp_actor, sizeof(tmp_actor));
		if (!tmp_actor[0]) {
			ctl_reply("ERR invalid actor prefix\n");
			return;
		}
		memcpy(ctl_peer_actor, tmp_actor, sizeof(ctl_peer_actor));
		line = sp + 1;
		while (*line == ' ') line++;
	}
	if (!strncmp(line, "WITH ", 5)) {
		char *rest = line + 5;
		const char *instance = strsep(&rest, " ");
		const char *operation = rest ? strsep(&rest, " ") : "";
		if (!rest || !*rest || !operation_hex(instance) || !operation_hex(operation)) {
			ctl_reply("ERR bad operation envelope\n");
			return;
		}
		/* A17-6: constant-time daemon instance token comparison. */
		if (!ctl_ct_streq(instance, daemon_instance)) {
			ctl_reply("ERR daemon instance changed\n");
			return;
		}
		if (*rest == '@' || !strncmp(rest, "WITH ", 5) || !strncmp(rest, "ACTOR ", 6)) {
			ctl_reply("ERR unsupported operation envelope\n");
			return;
		}
		memcpy(ctl_operation, operation, sizeof(ctl_operation));
		ctl_command_body(rest);
		ctl_operation[0] = 0;
		return;
	}
	ctl_command_body(line);
}

static void ctl_command_body(char *line)
{
	while (*line == ' ' || *line == '\t') line++;
	ctl_tick_candidate_lock();
	if (ctl_peer_valid) {
		enum ctl_auth_tier req_tier = command_required_tier(line);
		if (ctl_peer_tier < req_tier) {
			audit("control-access",
			      ctl_peer_tier == CTL_TIER_NONE ? "denied-tier-none" :
			      ctl_peer_tier == CTL_TIER_RO ? "denied-tier-ro" : "denied-tier-ops");
			if (req_tier == CTL_TIER_ADMIN &&
			    (!strcmp(line, "DETACH") || !strncmp(line, "SET management ", 15) ||
			     !strncmp(line, "GET acl-policy file=", 20) ||
			     !strncmp(line, "GET candidate-acl-policy file=", 30) ||
			     (!strncmp(line, "SET acl policy-json ", 20) && strcmp(line + 20, "memfd") != 0)))
				ctl_reply("ERR root privileges required\n");
			else
				ctl_reply(req_tier == CTL_TIER_ADMIN
				          ? "ERR permission denied: ADMIN privileges required\n"
				          : "ERR permission denied: OPS privileges required\n");
			return;
		}
	}
	if (confirm_pending && ((!strncmp(line, "STAGE ", 6)) || !strncmp(line, "DELETE-REVISION ", 16) ||
	    !strcmp(line, "LOCK") || !strncmp(line, "LOCK ", 5) ||
	    !strcmp(line, "UNLOCK") || !strncmp(line, "UNLOCK ", 7))) {
		ctl_reply("ERR confirm or rollback the pending commit first\n");
		return;
	}
	/* Cancellation must win over a ready worker whose result was not yet
	 * activated. Other requests may collect completion before dispatch. */
	if (strncmp(line, "CANCEL-COMMIT", 13)) sync_pending_commit();
	/* A05-4: block LOCK and UNLOCK (including --discard-dirty) while commit_preparation is active. */
	if (commit_preparation_pending() && ((!strncmp(line, "SET ", 4) && !is_live_acl_runtime_set(line)) || !strncmp(line, "STAGE ", 6) ||
	    !strncmp(line, "COMMIT", 6) || !strncmp(line, "ATTACH", 6) || !strcmp(line, "DETACH") ||
	    !strncmp(line, "DELETE-REVISION ", 16) || !strncmp(line, "DISCARD", 7) ||
	    !strcmp(line, "LOCK") || !strncmp(line, "LOCK ", 5) ||
	    !strcmp(line, "UNLOCK") || !strncmp(line, "UNLOCK ", 7))) {
		ctl_reply("ERR commit preparation pending; cancel or wait\n"); return;
	}
	/* A13-5: handle stale confirmation_writer.files_ready without permanently deadlocking the control plane. */
	int writer_stale = 0;
	if (confirmation_writer_pending()) {
		errno = 0;
		int sync_rc = sync_pending_trial();
		if (sync_rc < 0 && errno == ESTALE) {
			writer_stale = 1;
			audit("confirmation-writer", "stale-error");
		} else if (!confirm_pending && confirmation_writer_pending() &&
		           !strcmp(confirmation_writer_state(), "finishing")) {
			errno = 0;
			int prc = persist_confirmed_generation(trial_history);
			if (prc < 0 && errno == ESTALE) {
				writer_stale = 1;
				audit("confirmation-writer", "stale-files-ready");
			}
		}
	}
	if (!writer_stale && confirmation_writer_pending() &&
	    ((!strncmp(line, "SET ", 4) && !is_live_acl_runtime_set(line)) || !strncmp(line, "STAGE ", 6) ||
	     !strncmp(line, "COMMIT", 6) || !strncmp(line, "ATTACH ", 7) ||
	     !strncmp(line, "DELETE-REVISION ", 16) || !strncmp(line, "DISCARD", 7) ||
	     !strcmp(line, "LOCK") || !strncmp(line, "LOCK ", 5) ||
	     !strcmp(line, "UNLOCK") || !strncmp(line, "UNLOCK ", 7))) {
		ctl_reply("ERR configuration persistence pending; reload after saving\n");
		return;
	}
	/* Keep recovery and read-only inspection available when disk I/O stalls.
	 * New policy changes require audit capacity, with eight records reserved
	 * for lifecycle and emergency operations. */
	if (!logger_audit_ready() && ( !strncmp(line, "SET ", 4) || !strncmp(line, "STAGE ", 6) ||
	    !strncmp(line, "COMMIT", 6) ||
	    !strncmp(line, "ATTACH ", 7) || !strncmp(line, "DELETE-REVISION ", 16) ||
	    (!strcmp(line, "VALIDATE") || !strncmp(line, "VALIDATE ", 9)))) {
		ctl_reply("ERR audit logging unavailable; policy change deferred\n");
		return;
	}
	if (!logger_audit_confirm_ready() && cmd_has_verb(line, "CONFIRM")) {
		ctl_reply("ERR audit logging unavailable; policy change deferred\n");
		return;
	}
	/* A13-1: enforce candidate_lock ownership on ROLLBACK and CANCEL-COMMIT as well as mutating commands. */
	if ((!strncmp(line, "SET ", 4) && !is_live_acl_runtime_set(line)) ||
	    !strncmp(line, "STAGE ", 6) || !strncmp(line, "DELETE-REVISION ", 16) ||
	    cmd_has_verb(line, "DISCARD") ||
	    cmd_has_verb(line, "ROLLBACK") ||
	    cmd_has_verb(line, "CANCEL-COMMIT") || cmd_has_verb(line, "CONFIRM")) {
		char lock_why[256] = "";
		if (ctl_check_candidate_lock(lock_why, sizeof(lock_why))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.280s\n", lock_why);
			ctl_reply(msg);
			return;
		}
	}
	int batch = !strncmp(line, "STAGE ", 6);
	if (!batch && strncmp(line, "SET ", 4)) {
		char verb[16], gen_s[32], tail;
		__u64 expected = 0;
		if (sscanf(line, "%15s IF %31s %c", verb, gen_s, &tail) == 2 &&
		    line[strlen(verb)] == ' ' &&
		    (!strcmp(verb, "CONFIRM") || !strcmp(verb, "ROLLBACK") || !strcmp(verb, "DISCARD") || !strcmp(verb, "CANCEL-COMMIT"))) {
			if (parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected) || expected != candidate_generation) {
				ctl_reply("ERR draft or trial changed; reload review\n"); return;
			}
			ctl_dispatch(verb);
			return;
		}
		ctl_dispatch(line);
		return;
	}
	char *commands = line;
	if (batch) {
		const char *sp = strchr(line + 6, ' ');
		size_t glen = sp ? (size_t)(sp - (line + 6)) : 0;
		char gen_s[32];
		__u64 generation = 0;
		if (!sp || !sp[1] || !glen || glen >= sizeof(gen_s)) {
			ctl_reply("ERR expected STAGE generation commands\n"); return;
		}
		memcpy(gen_s, line + 6, glen);
		gen_s[glen] = '\0';
		if (parse_u64_decimal(gen_s, 0, UINT64_MAX, &generation)) {
			ctl_reply("ERR expected STAGE generation commands\n"); return;
		}
		if (generation != candidate_generation) {
			ctl_reply("ERR draft changed; reload the current values\n"); return;
		}
		commands = (char *)(sp + 1);
	}
	int live_runtime = !batch && is_live_acl_runtime_set(line);
	struct lapis_cfg previous = *candidate_cfg;
	struct ctl_svc previous_services[LAPIS_CTL_MAX_SERVICES];
	struct lapis_acl_policy *prev_acl = NULL;
	__u64 prev_base_rev = candidate_base_rev;
	char prev_label[LAPIS_LABEL_MAX] = "";
	if (batch) {
		prev_acl = calloc(1, sizeof(*prev_acl));
		if (!prev_acl) {
			ctl_reply("ERR out of memory\n");
			return;
		}
		*prev_acl = candidate_acl_policy;
		memcpy(previous_services, candidate_services, sizeof(previous_services));
		snprintf(prev_label, sizeof(prev_label), "%s", candidate_label);
	}
	char reply[LAPIS_CTL_MAX_LINE];
	char *cmd;
	while ((cmd = batch ? strsep(&commands, "|") : commands)) {
		reply[0] = '\0';
		captured_reply = reply;
		if (batch && is_live_acl_runtime_set(cmd))
			ctl_reply("ERR live runtime ACL commands cannot be staged\n");
		else if (batch && ctl_peer_valid && ctl_peer_tier < command_required_tier(cmd)) {
			audit("control-access", "denied");
			ctl_reply("ERR insufficient privileges for staged command\n");
		} else if (!strncmp(cmd, "SET ", 4)) ctl_dispatch(cmd);
		else ctl_reply("ERR only SET commands can be staged\n");
		captured_reply = NULL;
		if (strncmp(reply, "OK ", 3)) {
			if (batch) {
				*candidate_cfg = previous;
				candidate_acl_policy = *prev_acl;
				free(prev_acl);
				memcpy(candidate_services, previous_services, sizeof(previous_services));
				candidate_base_rev = prev_base_rev;
				snprintf(candidate_label, sizeof(candidate_label), "%s", prev_label);
			}
			ctl_reply(reply);
			return;
		}
		if (!batch) break;
	}
	if (batch) {
		char why[LAPIS_CTL_MAX_LINE];
		if (validate_config(candidate_cfg, why, sizeof(why)) ||
		    acl_validate_antilockout(candidate_cfg, &candidate_acl_policy, why, sizeof(why))) {
			*candidate_cfg = previous;
			candidate_acl_policy = *prev_acl;
			free(prev_acl);
			memcpy(candidate_services, previous_services, sizeof(previous_services));
			candidate_base_rev = prev_base_rev;
			snprintf(candidate_label, sizeof(candidate_label), "%s", prev_label);
			snprintf(reply, sizeof(reply), "ERR %.500s\n", why);
			ctl_reply(reply);
			return;
		}
		free(prev_acl);
	}
	if (!live_runtime) candidate_generation++;
	if (batch)
		snprintf(reply, sizeof(reply), "OK generation=%llu\n", (unsigned long long)candidate_generation);
	ctl_reply(reply);
}

static int same_inode(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static void peer_close_slot(struct ctl_peer *peer)
{
	if (!peer || !peer->active) return;
	uint64_t sid = peer->session_id;
	uid_t uid = peer->uid;
	pid_t pid = peer->pid;
	if (peer->bulk_fd >= 0) {
		close(peer->bulk_fd);
		peer->bulk_fd = -1;
	}
	peer->bulk_fd_end = 0;
	if (peer->fd >= 0) {
		close(peer->fd);
		peer->fd = -1;
	}
	peer->active = 0;
	peer->session_id = 0;
	peer->used = 0;
	peer->actor[0] = '\0';
	ctl_on_peer_disconnect(sid, uid, pid);
}

void control_close(void)
{
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++) {
		if (ctl_peers[i].active)
			peer_close_slot(&ctl_peers[i]);
		ctl_peers[i].active = 0;
		ctl_peers[i].fd = -1;
		ctl_peers[i].bulk_fd = -1;
		ctl_peers[i].bulk_fd_end = 0;
	}
	if (ctl_fd >= 0) {
		struct stat current;
		if (!lstat(ctl_socket_path, &current) && same_inode(&current, &ctl_socket_stat))
			unlink(ctl_socket_path);
		close(ctl_fd);
		ctl_fd = -1;
	}
	if (ctl_lock_fd >= 0) {
		close(ctl_lock_fd);
		ctl_lock_fd = -1;
	}
}

static int claim_fail_close_lock(int err)
{
	if (ctl_lock_fd >= 0) {
		close(ctl_lock_fd);
		ctl_lock_fd = -1;
	}
	errno = err;
	return -1;
}

int control_claim(void)
{
	if (ensure_parent_dir(ctl_socket_path, 0755)) return -1;
	/* Keep the lock file across restarts so concurrent starts lock the same inode. */
	char lock_path[sizeof(ctl_socket_path) + sizeof(".lock")];
	int lsn = snprintf(lock_path, sizeof(lock_path), "%s.lock", ctl_socket_path);
	if (lsn < 0 || (size_t)lsn >= sizeof(lock_path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	ctl_lock_fd = open(lock_path, O_CREAT | O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
	if (ctl_lock_fd < 0) return -1;
	/* A05-17: close ctl_lock_fd on every error path after open() succeeds. */
	struct stat lock_stat;
	if (fstat(ctl_lock_fd, &lock_stat)) return claim_fail_close_lock(errno);
	if (!S_ISREG(lock_stat.st_mode) || lock_stat.st_uid != geteuid())
		return claim_fail_close_lock(EACCES);
	if (flock(ctl_lock_fd, LOCK_EX | LOCK_NB))
		return claim_fail_close_lock(errno == EWOULDBLOCK ? EADDRINUSE : errno);

	struct stat old;
	if (lstat(ctl_socket_path, &old))
		return errno == ENOENT ? 0 : claim_fail_close_lock(errno);
	if (!S_ISSOCK(old.st_mode) || old.st_uid != geteuid())
		return claim_fail_close_lock(EEXIST);
	/* An older daemon may be listening without a lock file. */
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int asn = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", ctl_socket_path);
	if (asn < 0 || (size_t)asn >= sizeof(addr.sun_path))
		return claim_fail_close_lock(ENAMETOOLONG);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) return claim_fail_close_lock(errno);
	int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	int saved = rc == 0 ? EADDRINUSE : errno;
	close(fd);
	if (saved == ENOENT) return 0;
	if (saved != ECONNREFUSED)
		return claim_fail_close_lock(saved == EAGAIN ? EADDRINUSE : saved);
	struct stat current;
	if (lstat(ctl_socket_path, &current))
		return errno == ENOENT ? 0 : claim_fail_close_lock(errno);
	if (!same_inode(&old, &current))
		return claim_fail_close_lock(EADDRINUSE);
	if (unlink(ctl_socket_path))
		return claim_fail_close_lock(errno);
	return 0;
}

int control_open(void)
{
	/* A05-2: resolve and cache RBAC group GIDs once at control plane init. */
	ctl_init_rbac_groups();

	/* Bind inside a private 0700 temp directory and rename() into place so we never
	 * mutate process-wide umask() in a multi-threaded daemon (closes umask race & TOCTOU). */
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) return -1;
	char tmp_dir[128] = "";
	char tmp_sock[136] = "";
	int used_tmp = 0;
	const char *slash = strrchr(ctl_socket_path, '/');
	size_t dir_len = slash ? (size_t)(slash - ctl_socket_path) : 0;
	if (dir_len > 0 && dir_len + 24 < sizeof(((struct sockaddr_un *)0)->sun_path) &&
	    dir_len + 24 < sizeof(tmp_dir)) {
		memcpy(tmp_dir, ctl_socket_path, dir_len);
		int dsn = snprintf(tmp_dir + dir_len, sizeof(tmp_dir) - dir_len, "/.lapis-sXXXXXX");
		if (dsn > 0 && (size_t)dsn < sizeof(tmp_dir) - dir_len && mkdtemp(tmp_dir)) {
			int ssn = snprintf(tmp_sock, sizeof(tmp_sock), "%s/s", tmp_dir);
			if (ssn > 0 && (size_t)ssn < sizeof(tmp_sock))
				used_tmp = 1;
			else
				rmdir(tmp_dir);
		}
	}
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	const char *bind_src = used_tmp ? tmp_sock : ctl_socket_path;
	int bsn = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", bind_src);
	if (bsn < 0 || (size_t)bsn >= sizeof(addr.sun_path)) {
		if (used_tmp) rmdir(tmp_dir);
		close(fd);
		errno = ENAMETOOLONG;
		return -1;
	}
	int bind_rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
	int saved = errno;
	if (bind_rc) {
		if (used_tmp) rmdir(tmp_dir);
		close(fd);
		errno = saved;
		return -1;
	}
	const char *bind_path = used_tmp ? tmp_sock : ctl_socket_path;
	int use_group_socket = (webui_uid != 0 || ctl_socket_gid_set);
	gid_t target_gid = ctl_socket_gid_set ? ctl_socket_gid : webui_gid;
	mode_t target_mode = use_group_socket ? 0660 : 0600;
	if ((use_group_socket && chown(bind_path, 0, target_gid)) || chmod(bind_path, target_mode) ||
	    listen(fd, 64)) {
		saved = errno;
		unlink(bind_path);
		if (used_tmp) rmdir(tmp_dir);
		close(fd);
		errno = saved;
		return -1;
	}
	if (used_tmp) {
		if (rename(tmp_sock, ctl_socket_path)) {
			saved = errno;
			unlink(tmp_sock);
			rmdir(tmp_dir);
			close(fd);
			errno = saved;
			return -1;
		}
		rmdir(tmp_dir);
	}
	struct stat bound;
	if (lstat(ctl_socket_path, &bound)) {
		saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	if (ctl_fd >= 0) close(ctl_fd);
	ctl_fd = fd;
	ctl_socket_stat = bound;
	return 0;
}

void ctl_close_client(void)
{
	if (ctl_client >= 0) close(ctl_client);
	ctl_client = -1;
	ctl_peer_valid = 0;
	ctl_peer_tier = CTL_TIER_NONE;
	ctl_peer_actor[0] = '\0';
}

nfds_t control_poll_fds(struct pollfd *fds)
{
	nfds_t count = 0;
	if (ctl_fd >= 0) fds[count++] = (struct pollfd){.fd = ctl_fd, .events = POLLIN};
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++)
		if (ctl_peers[i].active)
			fds[count++] = (struct pollfd){.fd = ctl_peers[i].fd, .events = POLLIN};
	return count;
}

static int find_evictable_ro_slot(unsigned limit, double now, int require_expired)
{
	int best = -1;
	double best_deadline = 0.0;
	int best_idle = 0;
	for (unsigned i = 0; i < limit; i++) {
		const struct ctl_peer *p = &ctl_peers[i];
		if (!p->active || p->tier > CTL_TIER_RO) continue;
		if (require_expired && now < p->deadline) continue;
		int idle = (p->used == 0);
		if (best < 0 || (idle && !best_idle) ||
		    (idle == best_idle && p->deadline < best_deadline)) {
			best = (int)i;
			best_deadline = p->deadline;
			best_idle = idle;
		}
	}
	return best;
}

static void accept_control_peers(double now)
{
	for (unsigned i = 0; ctl_fd >= 0 && i < 64; i++) {
		int fd = accept4(ctl_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
		if (fd < 0) return;
		struct ucred creds = {};
		socklen_t length = sizeof(creds);
		enum ctl_auth_tier tier = CTL_TIER_NONE;
		int cred_ok = (!getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &creds, &length) &&
		               length == sizeof(creds));
		if (!cred_ok ||
		    (tier = resolve_peer_tier(&creds)) == CTL_TIER_NONE) {
			ctl_peer_uid = creds.uid;
			ctl_peer_pid = creds.pid;
			ctl_peer_tier = CTL_TIER_NONE;
			ctl_peer_valid = cred_ok;
			audit("control-access", "denied");
			ctl_peer_valid = 0;
			close(fd);
			continue;
		}
		/* A05-1: enforce separate tier slot quotas:
		 * RO: slots 0..2 (max 3), OPS: slots 0..5 (3+ reserved from RO), ADMIN: slots 0..7 (2 exclusive). */
		unsigned limit = (tier <= CTL_TIER_RO) ? CTL_RO_MAX_SLOTS :
		                 (tier < CTL_TIER_ADMIN ? CTL_OPS_MAX_SLOTS : LAPIS_CONTROL_PEERS);
		unsigned slot = limit;
		while (slot > 0 && ctl_peers[slot - 1].active) slot--;
		if (!slot) {
			int victim = find_evictable_ro_slot(limit, now, tier <= CTL_TIER_RO);
			if (victim >= 0) {
				peer_close_slot(&ctl_peers[victim]);
				slot = (unsigned)victim + 1U;
			}
		}
		if (!slot) {
			close(fd);
			continue;
		}
		uint64_t sid = ++next_peer_session_id;
		if (!sid) sid = ++next_peer_session_id;
		ctl_peers[slot - 1] = (struct ctl_peer){
			.active = 1, .fd = fd, .bulk_fd = -1, .bulk_fd_end = 0,
			.session_id = sid,
			.uid = creds.uid, .gid = creds.gid, .pid = creds.pid,
			.tier = tier,
			.deadline = now + peer_idle_timeout_s(tier),
		};
	}
}

static char *control_line(struct ctl_peer *peer)
{
	return memchr(peer->input, '\n', peer->used);
}

int control_buffered(void)
{
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++)
		if (ctl_peers[i].active && control_line(&ctl_peers[i])) return 1;
	return 0;
}

static void dispatch_peer(struct ctl_peer *peer, char *newline, const char *error)
{
	ctl_active_peer = peer;
	ctl_client = peer->fd;
	ctl_peer_uid = peer->uid;
	ctl_peer_pid = peer->pid;
	ctl_peer_tier = peer->tier;
	ctl_peer_valid = 1;
	memcpy(ctl_peer_actor, peer->actor, sizeof(peer->actor));
	size_t consumed = 0;
	if (error) {
		if (mono() >= peer->deadline) audit("control-client", "idle-timeout");
		ctl_reply(error);
		ctl_close_client();
	} else {
		size_t length = (size_t)(newline - peer->input);
		consumed = length + 1;
		*newline = '\0';
		ctl_command(peer->input);
		peer->used -= consumed;
		memmove(peer->input, newline + 1, peer->used);
		peer->deadline = mono() + peer_idle_timeout_s(peer->tier);
	}
	/* A05-6: do not close bulk_fd prematurely while remaining pipelined commands from the same recvmsg exist. */
	if (peer->bulk_fd >= 0) {
		if (error || ctl_client < 0 || peer->bulk_fd_end <= consumed) {
			close(peer->bulk_fd);
			peer->bulk_fd = -1;
			peer->bulk_fd_end = 0;
		} else {
			peer->bulk_fd_end -= consumed;
		}
	} else {
		peer->bulk_fd_end = 0;
	}
	int disconnected = (ctl_client < 0);
	uint64_t sid = peer->session_id;
	uid_t uid = peer->uid;
	pid_t pid = peer->pid;
	peer->active = !disconnected;
	if (disconnected) {
		peer->fd = -1;
		peer->session_id = 0;
		peer->used = 0;
		peer->actor[0] = '\0';
	} else {
		memcpy(peer->actor, ctl_peer_actor, sizeof(peer->actor));
	}
	ctl_active_peer = NULL;
	ctl_client = -1;
	ctl_peer_valid = 0;
	ctl_peer_tier = CTL_TIER_NONE;
	ctl_peer_actor[0] = '\0';
	if (disconnected)
		ctl_on_peer_disconnect(sid, uid, pid);
}

static int recovery_command(const struct ctl_peer *peer, const char *newline)
{
	const char *line = peer->input;
	if (newline - line >= 7 && !memcmp(line, "@actor=", 7)) {
		line = memchr(line, ' ', newline - line);
		if (!line) return 0;
		while (line < newline && *line == ' ') line++;
	}
	if (newline - line > 71 && !memcmp(line, "WITH ", 5) && line[37] == ' ' && line[70] == ' ')
		line += 71;
	const char *prefixes[] = {"CONFIRM", "ROLLBACK", "CANCEL-COMMIT"};
	for (unsigned i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		size_t n = strlen(prefixes[i]);
		if ((size_t)(newline - line) >= n && !memcmp(line, prefixes[i], n) &&
		    (line + n == newline || line[n] == ' ')) return 1;
	}
	return 0;
}

void control_poll(void)
{
	ctl_tick_candidate_lock();
	double now = mono();
	accept_control_peers(now);
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++) {
		struct ctl_peer *peer = &ctl_peers[i];
		if (!peer->active) continue;
		if (now >= peer->deadline) {
			dispatch_peer(peer, NULL, "ERR idle timeout\n");
			continue;
		}
		if (control_line(peer)) continue;
		struct iovec iov = {
			.iov_base = peer->input + peer->used,
			.iov_len = sizeof(peer->input) - peer->used,
		};
		union {
			char buf[CMSG_SPACE(sizeof(int) * 16)];
			struct cmsghdr align;
		} cmsg_u;
		memset(&cmsg_u, 0, sizeof(cmsg_u));
		struct msghdr msg = {
			.msg_iov = &iov,
			.msg_iovlen = 1,
			.msg_control = cmsg_u.buf,
			.msg_controllen = sizeof(cmsg_u.buf),
		};
		ssize_t n = recvmsg(peer->fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
		if (n > 0) {
			int ctrunc = (msg.msg_flags & MSG_CTRUNC) != 0;
			int received_bulk_fd = 0;
			for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
				if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
				    cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
					size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
					const unsigned char *data = CMSG_DATA(cm);
					for (size_t fi = 0; fi < nfds; fi++) {
						int rfd = -1;
						memcpy(&rfd, data + fi * sizeof(int), sizeof(rfd));
						if (rfd < 0) continue;
						if (!ctrunc && peer->bulk_fd < 0) {
							peer->bulk_fd = rfd;
							received_bulk_fd = 1;
						} else {
							close(rfd); /* Close extra or truncated FDs to prevent FD leaks */
						}
					}
				}
			}
			if (ctrunc && peer->bulk_fd >= 0) {
				close(peer->bulk_fd);
				peer->bulk_fd = -1;
				peer->bulk_fd_end = 0;
				received_bulk_fd = 0;
			}
			peer->used += (size_t)n;
			if (received_bulk_fd)
				peer->bulk_fd_end = peer->used;
		}
		else if (!n || (errno != EAGAIN && errno != EINTR)) {
			peer_close_slot(peer);
			continue;
		}
		if (peer->used == sizeof(peer->input) && !control_line(peer))
			dispatch_peer(peer, NULL, "ERR command too long\n");
	}

	/* Dispatch at most one line per peer, with recovery requests first. */
	unsigned served = 0;
	for (int priority = 1; priority >= 0 && !control_fault; priority--) {
		for (unsigned i = 0; i < LAPIS_CONTROL_PEERS && !control_fault; i++) {
			struct ctl_peer *peer = &ctl_peers[i];
			if (!peer->active || (served & (1U << i))) continue;
			char *line = control_line(peer);
			if (!line || recovery_command(peer, line) != priority) continue;
			const char *error = memchr(peer->input, '\0', line - peer->input) ? "ERR invalid command framing\n" : NULL;
			dispatch_peer(peer, line, error);
			served |= 1U << i;
		}
	}
}

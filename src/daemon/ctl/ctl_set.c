#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "ctl_internal.h"
#include "acl_policy_json.h"
#include "acl_dynamic.h"

/* A05-13: strict unsigned 64-bit mask parser rejecting leading whitespace/control chars and +/- signs. */
static int parse_u64_mask_strict(const char *s, __u64 *out)
{
	if (!s || !*s) return -1;
	if (!(*s >= '0' && *s <= '9')) return -1;
	char *end = NULL;
	errno = 0;
	unsigned long long v = strtoull(s, &end, 0);
	if (errno || end == s || *end != '\0') return -1;
	*out = (__u64)v;
	return 0;
}

int ctl_dispatch_set(char *line)
{
	if (!strncmp(line, "SET label", 9) && (!line[9] || line[9] == ' ')) {
		sanitize_rev_label(line[9] ? line + 10 : "", candidate_label, sizeof(candidate_label));
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET restore ", 12)) {
		char rev_s[32], tail;
		__u64 want = 0;
		char path[PATH_MAX];
		static struct lapis_cfg restored;
		static struct ctl_svc restored_services[LAPIS_CTL_MAX_SERVICES];
		if (sscanf(line + 12, "%31s %c", rev_s, &tail) != 1 ||
		    parse_u64_decimal(rev_s, 0, UINT64_MAX, &want) ||
		    history_file(path, sizeof(path), (unsigned long long)want)) {
			ctl_reply("ERR restore syntax: SET restore REVISION\n"); return 1;
		}
		restored = *running_cfg;          /* keep interfaces, secrets and runtime-only fields */
		restored.acl_count = 0;
		memset(restored_services, 0, sizeof(restored_services));
		__u64 file_rev = 0; int present = 0;
		struct rev_meta meta;
		if (load_config_file(path, &restored, restored_services, &file_rev, &meta, &present) || !present) {
			audit("restore", "unavailable");
			ctl_reply("ERR saved revision not found\n"); return 1;
		}
		char why_restore[256];
		if (validate_config(&restored, why_restore, sizeof(why_restore))) {
			audit("restore", "rejected");
			char msg[320]; snprintf(msg, sizeof(msg), "ERR %.300s\n", why_restore); ctl_reply(msg); return 1;
		}
		if (!ctl_peer_is_admin()) {
			audit("restore", "denied");
			ctl_reply("ERR admin privileges required to restore saved revisions\n"); return 1;
		}
		struct lapis_acl_policy *restored_acl = calloc(1, sizeof(*restored_acl));
		if (!restored_acl) { ctl_reply("ERR out of memory\n"); return 1; }
		acl_policy_init(restored_acl);
		int acl_present = 0;
		if (cfg_load_bound_acl_policy(path, &meta, restored_acl, &acl_present, why_restore, sizeof(why_restore)) < 0) {
			free(restored_acl);
			audit("restore", "acl-corrupt");
			char msg[320]; snprintf(msg, sizeof(msg), "ERR %.300s\n", why_restore[0] ? why_restore : "corrupt ACL revision snapshot");
			ctl_reply(msg); return 1;
		}
		if (acl_validate_antilockout(&restored, restored_acl, why_restore, sizeof(why_restore))) {
			free(restored_acl);
			audit("restore", "rejected-acl");
			char msg[320]; snprintf(msg, sizeof(msg), "ERR %.300s\n", why_restore); ctl_reply(msg); return 1;
		}
		*candidate_cfg = restored;
		candidate_acl_policy = *restored_acl;
		free(restored_acl);
		memcpy(candidate_services, restored_services, sizeof(candidate_services));
		candidate_base_rev = want;
		candidate_label[0] = '\0';
		audit("restore", "staged");
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET block add ", 14)) {
		if (!ctl_peer_is_admin()) {
			audit("control-access", "denied");
			ctl_reply("ERR permission denied: ADMIN privileges required\n"); return 1;
		}
		/* A20-1/A20-2: reject permanent block rules covering mgmt.src or confirmation probe. */
		char bcopy[LAPIS_CTL_MAX_LINE];
		int bsn = snprintf(bcopy, sizeof(bcopy), "%s", line + 14);
		if (bsn < 0 || (size_t)bsn >= sizeof(bcopy)) {
			ctl_reply("ERR block rule too long\n"); return 1;
		}
		struct acl_rule rule = {};
		unsigned seconds = 0;
		if (!parse_acl(bcopy, &rule, &seconds)) {
			char why[256] = "";
			if (ctl_acl_rule_conflicts_mgmt_or_probe(&rule, why, sizeof(why))) {
				char msg[320];
				audit("block-add", "rejected-protected");
				snprintf(msg, sizeof(msg), "ERR %.280s\n", why);
				ctl_reply(msg);
				return 1;
			}
		}
		change_acl(line + 14, 1, 1);
		return 1;
	}
	if (!strncmp(line, "SET block delete ", 17)) {
		if (!ctl_peer_is_admin()) {
			audit("control-access", "denied");
			ctl_reply("ERR permission denied: ADMIN privileges required\n"); return 1;
		}
		change_acl(line + 17, 0, 1);
		return 1;
	}
	if (!strcmp(line, "SET acl clear")) {
		/* A20-4: ADMIN-only structural mutation. */
		if (!ctl_peer_is_admin()) {
			audit("control-access", "denied");
			ctl_reply("ERR permission denied: ADMIN privileges required\n"); return 1;
		}
		acl_policy_init(&candidate_acl_policy);
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl rule add ", 17)) {
		char err[256] = "";
		if (acl_policy_add_rule_cli(&candidate_acl_policy, line + 17, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL rule");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl rule delete ", 20)) {
		char err[256] = "";
		if (acl_policy_del_rule_cli(&candidate_acl_policy, line + 20, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "ACL rule not found");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl def-action ", 19)) {
		char err[256] = "";
		if (acl_policy_set_def_cli(&candidate_acl_policy, line + 19, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL default action");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl frag-miss-action ", 25)) {
		char err[256] = "";
		if (acl_policy_frag_miss_cli(&candidate_acl_policy, line + 25, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL frag-miss-action");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl parse-err-action ", 25)) {
		char err[256] = "";
		if (acl_policy_parse_err_cli(&candidate_acl_policy, line + 25, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL parse-err-action");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl set ", 12)) {
		char err[256] = "";
		if (acl_policy_set_cli(&candidate_acl_policy, line + 12, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL set command");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl aux ", 12)) {
		char err[256] = "";
		if (acl_policy_aux_cli(&candidate_acl_policy, line + 12, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL aux command");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl fqdn ", 13)) {
		char err[256] = "";
		if (acl_policy_fqdn_cli(&candidate_acl_policy, line + 13, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL fqdn command");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl schedule ", 17)) {
		char err[256] = "";
		if (acl_policy_schedule_cli(&candidate_acl_policy, line + 17, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL schedule command");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl attach ", 15)) {
		char err[256] = "";
		if (acl_policy_attach_cli(&candidate_acl_policy, line + 15, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL attach command");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl ep4 ", 12)) {
		char err[256] = "";
		if (acl_policy_ep4_cli(&candidate_acl_policy, line + 12, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL ep4 command");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl ep6 ", 12)) {
		char err[256] = "";
		if (acl_policy_ep6_cli(&candidate_acl_policy, line + 12, candidate_cfg, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.300s\n", err[0] ? err : "invalid ACL ep6 command");
			ctl_reply(msg); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl sched-mask ", 19)) {
		__u64 mask = 0;
		if (parse_u64_mask_strict(line + 19, &mask)) {
			audit("acl-sched-mask", "rejected");
			ctl_reply("ERR invalid sched-mask\n"); return 1;
		}
		/* A05-10: update in-memory acl_active_sched_mask only after BPF write succeeds. */
		pthread_mutex_lock(&acl_sched_lock);
		int rc = acl_writer_set_sched_mask(&acl_map_fds, mask);
		if (!rc)
			acl_active_sched_mask = mask;
		pthread_mutex_unlock(&acl_sched_lock);
		if (rc) {
			audit("acl-sched-mask", "failed");
			ctl_reply("ERR failed to update sched-mask\n"); return 1;
		}
		audit("acl-sched-mask", "updated");
		ctl_reply("OK sched-mask updated\n"); return 1;
	}
	if (!strcmp(line, "SET acl policy-json memfd")) {
		if (!ctl_peer_is_admin()) {
			int bfd = ctl_take_peer_bulk_fd();
			if (bfd >= 0) close(bfd);
			audit("control-access", "denied");
			ctl_reply("ERR root privileges required\n"); return 1;
		}
		int bfd = ctl_take_peer_bulk_fd();
		char *jbuf = NULL;
		size_t jlen = 0;
		char err[256] = "";
		if (ctl_read_sealed_bulk_fd(bfd, &jbuf, &jlen, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.280s\n", err[0] ? err : "invalid sealed memfd");
			audit("acl-policy-memfd", "rejected");
			ctl_reply(msg); return 1;
		}
		struct lapis_acl_policy *parsed = calloc(1, sizeof(*parsed));
		struct lapis_acl_compiled *dry = calloc(1, sizeof(*dry));
		if (!parsed || !dry) {
			free(jbuf); free(parsed); free(dry);
			ctl_reply("ERR out of memory\n"); return 1;
		}
		if (acl_policy_from_json(jbuf, jlen, parsed, err, sizeof(err))) {
			free(jbuf); free(parsed); free(dry);
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.280s\n", err[0] ? err : "failed to parse bulk ACL policy JSON");
			audit("acl-policy-memfd", "parse-failed");
			ctl_reply(msg); return 1;
		}
		free(jbuf);
		if (acl_compile(candidate_cfg, parsed, dry, err, sizeof(err))) {
			free(parsed); free(dry);
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.280s\n", err[0] ? err : "ACL policy validation failed");
			audit("acl-policy-memfd", "validate-failed");
			ctl_reply(msg); return 1;
		}
		if (!ctl_peer_is_admin()) {
			int had_attach = 0, had_acl = 0;
			for (unsigned i = 0; i < LAPIS_ACL_MAX_ATTACH && !had_attach; i++)
				had_attach = running_acl_policy.attaches[i].used || candidate_acl_policy.attaches[i].used;
			had_acl = had_attach;
			for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS && !had_acl; i++)
				had_acl = running_acl_policy.acls[i].used || candidate_acl_policy.acls[i].used;
			int has_effective_bind = 0;
			for (unsigned i = 0; i < dry->bind_count && !has_effective_bind; i++) {
				const struct lapis_acl_bind *b = &dry->binds[i].val;
				has_effective_bind = (b->ntuples > 0U || b->ncomplex > 0U ||
				                      b->def_act == LAPIS_ACL_ACT_DROP ||
				                      b->def_act == LAPIS_ACL_ACT_REJECT);
			}
			int has_acl = has_effective_bind;
			for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS && !has_acl; i++)
				has_acl = parsed->acls[i].used && (parsed->acls[i].rule_count ||
				          parsed->acls[i].def_act == LAPIS_ACL_ACT_DROP ||
				          parsed->acls[i].def_act == LAPIS_ACL_ACT_REJECT);
			if ((had_attach && !has_effective_bind) || (had_acl && !has_acl)) {
				acl_compiled_free(dry);
				free(dry);
				free(parsed);
				audit("control-access", "denied");
				ctl_reply("ERR root privileges required to clear ACL policy\n"); return 1;
			}
		}
		acl_compiled_free(dry);
		free(dry);
		candidate_acl_policy = *parsed;
		free(parsed);
		audit("acl-policy-memfd", "staged");
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl policy-json ", 20)) {
		if (!ctl_peer_is_admin()) {
			audit("control-access", "denied");
			ctl_reply("ERR root privileges required\n"); return 1;
		}
		const char *fpath = line + 20;
		char err[256] = "";
		if (acl_policy_validate_ctl_path(fpath, 0, err, sizeof(err))) {
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.280s\n", err[0] ? err : "invalid ACL policy path");
			ctl_reply(msg); return 1;
		}
		struct lapis_acl_policy *parsed = calloc(1, sizeof(*parsed));
		struct lapis_acl_compiled *dry = calloc(1, sizeof(*dry));
		if (!parsed || !dry) {
			free(parsed); free(dry);
			ctl_reply("ERR out of memory\n"); return 1;
		}
		int present = 0;
		if (acl_policy_load_file_checked(fpath, 1, parsed, &present, err, sizeof(err)) || !present) {
			free(parsed); free(dry);
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.280s\n", err[0] ? err : "failed to parse ACL policy JSON");
			ctl_reply(msg); return 1;
		}
		if (acl_compile(candidate_cfg, parsed, dry, err, sizeof(err))) {
			free(parsed); free(dry);
			char msg[320];
			snprintf(msg, sizeof(msg), "ERR %.280s\n", err[0] ? err : "ACL policy validation failed");
			ctl_reply(msg); return 1;
		}
		acl_compiled_free(dry);
		free(dry);
		candidate_acl_policy = *parsed;
		free(parsed);
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET acl ep-session ", 19)) {
		/* A05-11: reject ep-session while async commit_preparation is active. */
		if (commit_preparation_pending()) {
			audit("acl-ep-session", "rejected-commit-pending");
			ctl_reply("ERR commit preparation pending; retry ep-session after commit\n"); return 1;
		}
		char abuf[256];
		int asn = snprintf(abuf, sizeof(abuf), "%s", line + 19);
		if (asn < 0 || (size_t)asn >= sizeof(abuf)) {
			audit("acl-ep-session", "rejected");
			ctl_reply("ERR ep-session command too long\n"); return 1;
		}
		char *save = NULL;
		char *op = strtok_r(abuf, " \t", &save);
		char *cidr_s = strtok_r(NULL, " \t", &save);
		if (!op || !cidr_s || (strcmp(op, "add") && strcmp(op, "del") && strcmp(op, "revoke"))) {
			audit("acl-ep-session", "rejected");
			ctl_reply("ERR usage: SET acl ep-session add|del|revoke <ip>[/<plen>] [ugrp=M dgrp=M ttl=S]\n"); return 1;
		}
		char ipbuf[64];
		int isn = snprintf(ipbuf, sizeof(ipbuf), "%s", cidr_s);
		if (isn < 0 || (size_t)isn >= sizeof(ipbuf)) {
			audit("acl-ep-session", "rejected");
			ctl_reply("ERR invalid IPv4 address\n"); return 1;
		}
		char *sl = strchr(ipbuf, '/');
		__u32 plen = 32;
		if (sl) {
			*sl++ = '\0';
			if (parse_u32_decimal(sl, 0, 32, &plen)) {
				audit("acl-ep-session", "rejected");
				ctl_reply("ERR invalid prefixlen\n"); return 1;
			}
		}
		struct in_addr ina;
		if (inet_pton(AF_INET, ipbuf, &ina) != 1) {
			audit("acl-ep-session", "rejected");
			ctl_reply("ERR invalid IPv4 address\n"); return 1;
		}
		__u32 mask = plen == 0 ? 0U : (plen >= 32 ? ~0U : htonl(~0U << (32U - plen)));
		struct lapis_acl_lpm_v4_key ek = { .prefixlen = plen, .ip4 = ina.s_addr & mask };
		struct lapis_tx_ctrl tx = {};
		/* A05-11: do not silently fall back to slot 0 if operational tx is unavailable. */
		if (ctl_read_operational_tx(&tx)) {
			audit("acl-ep-session", "tx-unavailable");
			ctl_reply("ERR operational transaction slot unavailable\n"); return 1;
		}
		__u32 slot = lapis_active_slot(&tx);
		int dual = confirm_pending;
		if (!strcmp(op, "del")) {
			int rc = acl_dynamic_ep4_evict(&acl_map_fds, slot, dual, &ek);
			audit("acl-ep-session", rc ? "failed" : "evicted");
			ctl_reply(rc ? "ERR ep-session evict failed\n" : "OK ep-session evicted\n"); return 1;
		}
		if (!strcmp(op, "revoke")) {
			unsigned revoked = 0;
			int rc = acl_dynamic_ep4_revoke(&acl_map_fds, slot, dual, &ek, &revoked);
			audit("acl-ep-session", rc ? "failed" : "revoked");
			if (rc) ctl_reply("ERR ep-session revoke failed\n");
			else    ctl_reply("OK ep-session revoked\n");
			return 1;
		}
		__u64 ugrp = 0, dgrp = 0;
		__u32 ttl_s = 300;
		for (char *tok = strtok_r(NULL, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
			if (!strncmp(tok, "ugrp=", 5)) {
				if (parse_u64_mask_strict(tok + 5, &ugrp)) {
					audit("acl-ep-session", "rejected");
					ctl_reply("ERR invalid ugrp mask\n"); return 1;
				}
			} else if (!strncmp(tok, "dgrp=", 5)) {
				if (parse_u64_mask_strict(tok + 5, &dgrp)) {
					audit("acl-ep-session", "rejected");
					ctl_reply("ERR invalid dgrp mask\n"); return 1;
				}
			} else if (!strncmp(tok, "ttl=", 4)) {
				if (parse_u32_decimal(tok + 4, 0, 86400, &ttl_s)) { audit("acl-ep-session", "rejected"); ctl_reply("ERR invalid ttl\n"); return 1; }
			} else { audit("acl-ep-session", "rejected"); ctl_reply("ERR unknown ep-session key\n"); return 1; }
		}
		/* CTRL-AUD-01: Align with acl_compiler/BPF/recovery invariant (timed EP entries require /32). */
		if (ttl_s && plen != 32U) {
			audit("acl-ep-session", "rejected");
			ctl_reply("ERR ep-session TTL requires /32\n"); return 1;
		}
		if (acl_dynamic_ep4_upsert(&acl_map_fds, slot, dual, &ek, ugrp, dgrp, ttl_s) < 0) {
			audit("acl-ep-session", "failed");
			ctl_reply("ERR ep-session update failed\n"); return 1;
		}
		audit("acl-ep-session", "updated");
		ctl_reply("OK ep-session updated\n"); return 1;
	}
	if (!strncmp(line, "SET detection-mode ", 19) || !strncmp(line, "SET v5-mode ", 12)) {
		const char *arg = !strncmp(line, "SET detection-mode ", 19) ? (line + 19) : (line + 12);
		__u8 mode = 0;
		if (parse_detection_mode(arg, &mode)) {
			ctl_reply("ERR detection-mode must be macro-only|two-tier|shadow\n"); return 1;
		}
		candidate_cfg->detection_mode = mode;
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET macro-engine ", 17)) {
		__u8 eng = 0;
		if (parse_macro_engine(line + 17, &eng)) {
			ctl_reply("ERR macro-engine must be r-plus|hst|loda\n"); return 1;
		}
		if (candidate_cfg->macro_active_eng != eng) {
			candidate_cfg->rebaseline_seq++;
			if (!candidate_cfg->rebaseline_seq) candidate_cfg->rebaseline_seq = 1;
		}
		candidate_cfg->macro_active_eng = eng;
		candidate_cfg->macro_eval_mask = (__u8)(1U << eng);
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strcmp(line, "SET rebaseline") || !strcmp(line, "SET v5-rebaseline")) {
		candidate_cfg->rebaseline_seq++;
		if (!candidate_cfg->rebaseline_seq) candidate_cfg->rebaseline_seq = 1;
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET mode ", 9)) {
		const char *value = line + 9;
		if (!strcmp(value, "enforce")) candidate_cfg->flags |= F_ENFORCE;
		else if (!strcmp(value, "observe")) {
			/* A20-4: switching to observe mode is ADMIN-only. */
			if (!ctl_peer_is_admin()) {
				audit("control-access", "denied");
				ctl_reply("ERR permission denied: ADMIN privileges required\n"); return 1;
			}
			candidate_cfg->flags &= ~F_ENFORCE;
		} else { ctl_reply("ERR invalid mode\n"); return 1; }
		ctl_reply("OK candidate changed\n"); return 1;
	}
	char extra;
	if (!strncmp(line, "SET window-ms ", 14)) {
		char ms_s[32]; __u64 ms = 0;
		if (sscanf(line + 14, "%31s %c", ms_s, &extra) != 1 ||
		    parse_u64_decimal(ms_s, 100, 60000, &ms)) {
			ctl_reply("ERR window-ms must be 100..60000\n"); return 1;
		}
		candidate_cfg->window_ns = ms * 1000000ULL;
		candidate_cfg->recip_sub = (16ULL << 32) / candidate_cfg->window_ns;
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line,"SET flag ",9)) {
		char name[32], val_s[16]; __u32 value = 0;
		if (sscanf(line,"SET flag %31s %15s %c",name,val_s,&extra)!=2 ||
		    parse_u32_decimal(val_s,0,1,&value)) { ctl_reply("ERR flag syntax: SET flag NAME 0|1\n"); return 1; }
		if (!strcmp(name,"challenge")) candidate_cfg->flags=value?(candidate_cfg->flags|F_CHALLENGE):(candidate_cfg->flags&~F_CHALLENGE);
		else if (!strcmp(name,"udp-defdrop")) candidate_cfg->flags=value?(candidate_cfg->flags|F_UDP_DEFDROP):(candidate_cfg->flags&~F_UDP_DEFDROP);
		else if (!strcmp(name,"drop-unsup")) candidate_cfg->flags=value?(candidate_cfg->flags|F_DROP_UNSUP):(candidate_cfg->flags&~F_DROP_UNSUP);
		else if (!strcmp(name,"strict-sockets")) candidate_cfg->flags=value?(candidate_cfg->flags|F_STRICT_SOCKETS):(candidate_cfg->flags&~F_STRICT_SOCKETS);
		else if (!strcmp(name,"host-dnat")) candidate_cfg->flags=value?(candidate_cfg->flags|F_HOST_DNAT):(candidate_cfg->flags&~F_HOST_DNAT);
		else if (!strcmp(name,"ipv6-guard")) candidate_cfg->flags=value?(candidate_cfg->flags|F_IPV6_GUARD_L4):(candidate_cfg->flags&~F_IPV6_GUARD_L4);
		else if (!strcmp(name,"ipv6-multicast")) candidate_cfg->flags=value?(candidate_cfg->flags|F_IPV6_MULTICAST):(candidate_cfg->flags&~F_IPV6_MULTICAST);
		else if (!strcmp(name,"blind-egress")) candidate_cfg->blind_egress=(__u8)value;
		else { ctl_reply("ERR unknown flag\n"); return 1; }
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line,"SET floor ",10)) {
		char cls[16], pps_s[32]; __u32 pps = 0;
		if (sscanf(line,"SET floor %15s %31s %c",cls,pps_s,&extra)!=2 ||
		    parse_u32_decimal(pps_s,0,UINT32_MAX,&pps)) { ctl_reply("ERR floor syntax\n"); return 1; }
		int k=parse_class(cls); if(k<0) { ctl_reply("ERR invalid class\n"); return 1; }
		candidate_cfg->floor_pps[k]=pps;
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET overload ", 13)) {
		unsigned pps = 0, factor = 0;
		if (strcmp(line + 13, "off")) {
			char rate[16], sample[16];
			if (sscanf(line + 13, "%15s %15s %c", rate, sample, &extra) == 2) {
				pps = parse_positive_decimal(rate, LAPIS_OVERLOAD_MAX_PPS);
				factor = parse_positive_decimal(sample, LAPIS_SKETCH_MAX_FACTOR);
			}
			if (!pps || !factor || !cfg_overload_valid(pps, factor)) {
				ctl_reply("ERR expected SET overload PPS FACTOR or SET overload off\n"); return 1;
			}
		}
		candidate_cfg->cpu_overload_pps = pps;
		candidate_cfg->sketch_factor = factor;
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET management ", 15)) {
		if (!ctl_peer_is_admin()) {
			audit("control-access", "denied");
			ctl_reply("ERR root privileges required\n");
			return 1;
		}
		struct lapis_mgmt mgmt = {};
		if (strcmp(line + 15, "off")) {
			/* A05-13: copy before strtok_r so audit_command logs the full untokenized line. */
			char mbuf[256];
			int msn = snprintf(mbuf, sizeof(mbuf), "%s", line + 15);
			if (msn < 0 || (size_t)msn >= sizeof(mbuf)) {
				ctl_reply("ERR management command too long\n"); return 1;
			}
			char *cursor;
			const char *src = strtok_r(mbuf, ctl_command_whitespace, &cursor);
			const char *dst = strtok_r(NULL, ctl_command_whitespace, &cursor);
			const char *port = strtok_r(NULL, ctl_command_whitespace, &cursor);
			const char *rate = strtok_r(NULL, ctl_command_whitespace, &cursor);
			const char *burst = strtok_r(NULL, ctl_command_whitespace, &cursor);
			unsigned pps, packets;
			if (!src || !dst || !port || !rate || !burst || strtok_r(NULL, ctl_command_whitespace, &cursor) ||
			    parse_ip(src, &mgmt.src) || parse_ip(dst, &mgmt.dst) ||
			    !(mgmt.port = parse_positive_decimal(port, 65535)) ||
			    !(pps = parse_positive_decimal(rate, LAPIS_OVERLOAD_MAX_PPS)) ||
			    !(packets = parse_positive_decimal(burst, LAPIS_OVERLOAD_MAX_PPS))) {
				ctl_reply("ERR expected SET management SRC DST PORT PPS BURST or SET management off\n"); return 1;
			}
			gcra_set(&mgmt.limit, pps, packets);
		}
		candidate_cfg->mgmt = mgmt;
		audit_command("set-management", "staged", line, 1);
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line, "SET tcp-cps ", 12)) {
		char ip[INET_ADDRSTRLEN], port[8], rate[16], burst[16];
		__u32 dst, dport, cps = 0, capacity = 0;
		int fields = sscanf(line + 12, "%15s %7s %15s %15s %c", ip, port, rate, burst, &extra);
		if (fields == 4) {
			cps = parse_positive_decimal(rate, LAPIS_OVERLOAD_MAX_PPS);
			capacity = parse_positive_decimal(burst, LAPIS_OVERLOAD_MAX_PPS);
		}
		if (!((fields == 3 && !strcmp(rate, "off")) || (fields == 4 && cps && capacity)) ||
		    parse_ip(ip, &dst) || !(dport = parse_positive_decimal(port, 65535)) ||
		    cfg_set_tcp_cps(candidate_cfg, dst, dport, cps, capacity)) {
			ctl_reply("ERR expected SET tcp-cps DST PORT CPS BURST or SET tcp-cps DST PORT off\n"); return 1;
		}
		ctl_reply("OK candidate changed\n"); return 1;
	}
	if (!strncmp(line,"SET gcra ",9)) {
		char target[24], cls[16], rate_s[32], burst_s[32]; __u32 rate = 0, burst = 0;
		if (sscanf(line,"SET gcra %23s %15s %31s %31s %c",target,cls,rate_s,burst_s,&extra)==4) {
			if (parse_u32_decimal(rate_s,0,100000000U,&rate) || parse_u32_decimal(burst_s,0,UINT32_MAX,&burst) ||
			    !!rate != !!burst) {
				ctl_reply("ERR invalid gcra rate or burst\n"); return 1;
			}
			int k=parse_class(cls); if(k<0) { ctl_reply("ERR invalid class\n"); return 1; }
			struct gcra_p *g=NULL;
			if(!strcmp(target,"l1v")) g=&candidate_cfg->l1v[k];
			else if(!strcmp(target,"l1u")) g=&candidate_cfg->l1u[k];
			else if(!strcmp(target,"l2")) g=&candidate_cfg->l2[k];
			else if(!strcmp(target,"l3")) { g=&candidate_cfg->l3[k]; candidate_cfg->l3_rate[k]=rate; }
			else if(!strcmp(target,"l4")) { g=&candidate_cfg->l4[k]; candidate_cfg->l4_rate[k]=rate; }
			else { ctl_reply("ERR gcra target must be l1v|l1u|l2|l3|l4\n"); return 1; }
			gcra_set(g,rate,burst); ctl_reply("OK candidate changed\n"); return 1;
		}
		if (sscanf(line,"SET gcra %23s %31s %31s %c",target,rate_s,burst_s,&extra)==3) {
			if (parse_u32_decimal(rate_s,0,100000000U,&rate) || parse_u32_decimal(burst_s,0,UINT32_MAX,&burst) ||
			    !!rate != !!burst || (!strcmp(target,"probation-rl") && rate && rate < 4U)) {
				ctl_reply("ERR invalid gcra rate or burst\n"); return 1;
			}
			struct gcra_p *g=NULL;
			if(!strcmp(target,"arp-known")) g=&candidate_cfg->arp_known;
			else if(!strcmp(target,"dns-unmatched")) g=&candidate_cfg->dns_unm;
			else if(!strcmp(target,"icmp-error")) g=&candidate_cfg->icmp_err;
			else if(!strcmp(target,"icmp-unpaired")) g=&candidate_cfg->icmp_unpaired;
			else if(!strcmp(target,"ipv4-frag")) g=&candidate_cfg->ipv4_frag;
			else if(!strcmp(target,"challenge")) g=&candidate_cfg->chal;
			else if(!strcmp(target,"probation-rl")) g=&candidate_cfg->probation_rl;
			else { ctl_reply("ERR unknown gcra target\n"); return 1; }
			gcra_set(g,rate,burst); ctl_reply("OK candidate changed\n"); return 1;
		}
		ctl_reply("ERR gcra syntax\n"); return 1;
	}
	if (!strncmp(line,"SET reserve ",12)) {
		char cls[16], res_s[32]; __u32 reserve = 0;
		if(sscanf(line,"SET reserve %15s %31s %c",cls,res_s,&extra)!=2 ||
		   parse_u32_decimal(res_s,0,UINT32_MAX,&reserve)){ctl_reply("ERR reserve syntax\n");return 1;}
		int k=parse_class(cls); if(k<0){ctl_reply("ERR invalid class\n");return 1;}
		candidate_cfg->reserve_rate[k]=reserve;
		ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET ttl ",8)) {
		char name[24], val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET ttl %23s %31s %c",name,val_s,&extra)!=2 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR ttl syntax\n");return 1;}
		if(!strcmp(name,"verified")) candidate_cfg->ttl_ver_s=value;
		else if(!strcmp(name,"block-min")) candidate_cfg->block0_s=value;
		else if(!strcmp(name,"block-max")) candidate_cfg->blockmax_s=value;
		else if(!strcmp(name,"probation")) candidate_cfg->probation_s=value;
		else if(!strcmp(name,"micro-probation")||!strcmp(name,"v5-probation")) candidate_cfg->micro_probation_ttl_s=value;
		else if(!strcmp(name,"micro-block")||!strcmp(name,"v5-block")) candidate_cfg->micro_block_ttl_s=value;
		else if(!strcmp(name,"micro-ver-host")||!strcmp(name,"v5-ver-host")) candidate_cfg->micro_ver_host_ttl_s=value;
		else {ctl_reply("ERR ttl name must be verified|block-min|block-max|probation|micro-probation|micro-block|micro-ver-host\n");return 1;}
		ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET flow-idle ",14)) {
		char val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET flow-idle %31s %c",val_s,&extra)!=1 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR flow-idle syntax\n");return 1;}
		candidate_cfg->flow_idle_s=value; ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET settle-ms ",14)) {
		char val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET settle-ms %31s %c",val_s,&extra)!=1 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR settle-ms syntax\n");return 1;}
		candidate_cfg->settle_ns=(unsigned long long)value*1000000ULL;
		ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET hh ",7)) {
		char cls[16], name[24], val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET hh %15s %23s %31s %c",cls,name,val_s,&extra)==3){
			if(parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR hh syntax\n");return 1;}
			if(!strcmp(cls,"mult")) { ctl_reply("ERR hh syntax\n"); return 1; }
			int k=parse_class(cls); if(k<0){ctl_reply("ERR invalid class\n");return 1;}
			if(!strcmp(name,"min")) candidate_cfg->hh_min_pkts[k]=value;
			else {ctl_reply("ERR hh field must be min\n");return 1;}
			ctl_reply("OK candidate changed\n");return 1;
		}
		if(sscanf(line,"SET hh mult %31s %c",val_s,&extra)==1 &&
		   !parse_u32_decimal(val_s,0,UINT32_MAX,&value)){candidate_cfg->hh_mult=value;ctl_reply("OK candidate changed\n");return 1;}
		ctl_reply("ERR hh syntax\n");return 1;
	}
	if (!strncmp(line,"SET escalate ",13)) {
		char val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET escalate %31s %c",val_s,&extra)!=1 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR escalate syntax\n");return 1;}
		candidate_cfg->escalate_windows=value;ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET l3-scale ",13)) {
		char level[16], val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET l3-scale %15s %31s %c",level,val_s,&extra)!=2 ||
		   parse_u32_decimal(val_s,0,65535,&value)){ctl_reply("ERR l3-scale syntax\n");return 1;}
		int i=!strcmp(level,"normal")?0:(!strcmp(level,"suspect")?1:(!strcmp(level,"attack")?2:-1));
		if(i<0){ctl_reply("ERR l3 scale level/permille\n");return 1;}
		candidate_cfg->l3_scale_pm[i]=(unsigned short)value;ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET ip ",7)) {
		char name[24], text[INET_ADDRSTRLEN]; __u32 ip;
		if(sscanf(line,"SET ip %23s %15s %c",name,text,&extra)!=2||parse_ip(text,&ip)){ctl_reply("ERR ip syntax or address\n");return 1;}
		if(!strcmp(name,"protected") || !strcmp(name,"gateway")){
			/* A20-4: mutating protected or gateway IP is ADMIN-only. */
			if (!ctl_peer_is_admin()) {
				audit("control-access", "denied");
				ctl_reply("ERR permission denied: ADMIN privileges required\n");
				return 1;
			}
			if(!ip){ctl_reply("ERR protected and gateway addresses must be non-zero\n");return 1;}
		}
		if(!strcmp(name,"protected")) candidate_cfg->protected_ip=ip;
		else if(!strcmp(name,"gateway")) candidate_cfg->gateway_ip=ip;
		else if(!strcmp(name,"outside-net")) candidate_cfg->outside_net=ip;
		else if(!strcmp(name,"outside-mask")) candidate_cfg->outside_mask=ip;
		else if(!strcmp(name,"inside-net")) candidate_cfg->inside_net=ip;
		else if(!strcmp(name,"inside-mask")) candidate_cfg->inside_mask=ip;
		else {ctl_reply("ERR ip name invalid\n");return 1;}
		ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET allow ",10)) {
		char idx_s[16], net_text[INET_ADDRSTRLEN], mask_text[INET_ADDRSTRLEN]; __u32 i = 0, net, mask;
		if(sscanf(line,"SET allow %15s %15s %15s %c",idx_s,net_text,mask_text,&extra)!=3||
		   parse_u32_decimal(idx_s,0,NBOGON_ALLOW-1,&i)||
		   parse_ip(net_text,&net)||parse_ip(mask_text,&mask)){ctl_reply("ERR allow syntax or address\n");return 1;}
		candidate_cfg->allow_net[i]=net;candidate_cfg->allow_mask[i]=mask;
		ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET refl-port ",13)) {
		char idx_s[16], port_s[16]; __u32 i = 0, port = 0;
		if(sscanf(line,"SET refl-port %15s %15s %c",idx_s,port_s,&extra)!=2||
		   parse_u32_decimal(idx_s,0,NREFL-1,&i)||
		   parse_u32_decimal(port_s,0,65535,&port)){ctl_reply("ERR refl-port syntax\n");return 1;}
		candidate_cfg->refl_port[i]=port;ctl_reply("OK candidate changed\n");return 1;
	}
	if (!strncmp(line,"SET service ",12)) {
		char action[8], ip_text[INET_ADDRSTRLEN], port_s[16], proto_text[16], role_text[16];
		__u32 port = 0, ip;
		int nf = sscanf(line, "SET service %7s %15s %15s %15s %15s %c", action, ip_text, port_s, proto_text, role_text, &extra);
		if (nf < 4 || nf > 5 || parse_u32_decimal(port_s, 0, 65535, &port) || parse_ip(ip_text, &ip)) {
			ctl_reply("ERR service syntax: add IP PORT tcp|udp server|client|both | delete IP PORT tcp|udp\n");
			return 1;
		}
		unsigned proto = !strcmp(proto_text, "tcp") ? 6 : (!strcmp(proto_text, "udp") ? 17 : 0);
		if (!proto) { ctl_reply("ERR service protocol must be tcp|udp\n"); return 1; }
		struct svc_key key = { .ip = ip, .port = (unsigned short)port, .proto = (unsigned char)proto };
		if (!strcmp(action, "add")) {
			if (nf != 5) { ctl_reply("ERR service add requires role (server|client|both|one-way)\n"); return 1; }
			unsigned role = !strcmp(role_text, "server") ? SVC_SERVER :
			                (!strcmp(role_text, "client") ? SVC_CLIENT :
			                (!strcmp(role_text, "both") ? (SVC_SERVER | SVC_CLIENT) :
			                (!strcmp(role_text, "one-way") ? SVC_ONE_WAY : 0)));
			if (!role) { ctl_reply("ERR service role must be server|client|both|one-way\n"); return 1; }
			if (set_service(candidate_services, &key, role)) { ctl_reply("ERR too many services\n"); return 1; }
			ctl_reply("OK candidate changed\n"); return 1;
		}
		if (!strcmp(action, "delete") && nf == 4) {
			if (delete_service(candidate_services, &key)) { ctl_reply("ERR service not in candidate\n"); return 1; }
			ctl_reply("OK candidate changed\n"); return 1;
		}
		ctl_reply(!strcmp(action, "delete") ? "ERR service delete takes no role\n"
		                                    : "ERR service action must be add|delete\n");
		return 1;
	}
	return 0;
}

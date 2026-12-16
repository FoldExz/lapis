#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ctl_internal.h"
#include "acl_policy_json.h"
#include "acl_dynamic.h"
#include "latency_probe.h"

void format_config_with_meta(char *out, size_t n, const struct lapis_cfg *cfg,
                             __u64 rev, __u64 parent_rev, const char *tree_id)
{
	if (!out || !n) return;
	const char *tid = (tree_id && tree_id[0]) ? tree_id : "1";
	char mgmt_src[INET_ADDRSTRLEN], mgmt_dst[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &cfg->mgmt.src, mgmt_src, sizeof(mgmt_src));
	inet_ntop(AF_INET, &cfg->mgmt.dst, mgmt_dst, sizeof(mgmt_dst));
	size_t used = 0;
	int truncated = 0;
	out[0] = '\0';
	(void)lapis_appendf(out, n, &used, &truncated,
		"OK revision=%llu generation=%llu parent_revision=%llu tree_id=%.31s version=%s mode=%s window_ms=%llu settle_ms=%llu flags=%u "
		"ttl_ver=%u block0=%u blockmax=%u probation=%u flow_idle=%u escalate=%u hh_mult=%u "
		"overload_pps=%u sketch_factor=%u mgmt_src=%s mgmt_dst=%s mgmt_port=%u mgmt_gcra=%llu,%llu "
		"build_profile=%s v5_mode=%s macro_engine=%s blind_egress=%u rebaseline_seq=%u "
		"v5_probation_ttl=%u v5_block_ttl=%u v5_ver_host_ttl=%u\n",
		(unsigned long long)rev, (unsigned long long)candidate_generation,
		(unsigned long long)parent_rev, tid, LAPIS_VERSION_STR,
		(cfg->flags & F_ENFORCE)?"enforce":"observe",
		(unsigned long long)(cfg->window_ns/1000000ULL),
		(unsigned long long)(cfg->settle_ns/1000000ULL),
		cfg->flags,cfg->ttl_ver_s,cfg->block0_s,
		cfg->blockmax_s,cfg->probation_s,cfg->flow_idle_s,
		cfg->escalate_windows,cfg->hh_mult, cfg->cpu_overload_pps, cfg->sketch_factor,
		mgmt_src, mgmt_dst, cfg->mgmt.port, (unsigned long long)cfg->mgmt.limit.T_ns,
		(unsigned long long)cfg->mgmt.limit.tau_ns, LAPIS_BUILD_PROFILE,
		v5_mode_name(cfg->v5_mode), v5_macro_engine_name(cfg->macro_active_eng),
		(unsigned)cfg->blind_egress, cfg->rebaseline_seq,
		cfg->v5_probation_ttl_s, cfg->v5_block_ttl_s, cfg->v5_ver_host_ttl_s);
	for (int k = 0; k < C_N && !truncated; k++)
		(void)lapis_appendf(out, n, &used, &truncated,
			"class=%d floor=%u hh_min=%u l3=%u l4=%u reserve=%u "
			"l1v=%llu,%llu l1u=%llu,%llu l2=%llu,%llu l3g=%llu,%llu l4g=%llu,%llu\n",
			k,cfg->floor_pps[k],cfg->hh_min_pkts[k],
			cfg->l3_rate[k],cfg->l4_rate[k],cfg->reserve_rate[k],
			(unsigned long long)cfg->l1v[k].T_ns,(unsigned long long)cfg->l1v[k].tau_ns,
			(unsigned long long)cfg->l1u[k].T_ns,(unsigned long long)cfg->l1u[k].tau_ns,
			(unsigned long long)cfg->l2[k].T_ns,(unsigned long long)cfg->l2[k].tau_ns,
			(unsigned long long)cfg->l3[k].T_ns,(unsigned long long)cfg->l3[k].tau_ns,
			(unsigned long long)cfg->l4[k].T_ns,(unsigned long long)cfg->l4[k].tau_ns);
	static const char *const ip_names[] = {"protected", "gateway", "outside-net", "outside-mask", "inside-net", "inside-mask"};
	const __u32 addresses[] = {cfg->protected_ip, cfg->gateway_ip, cfg->outside_net, cfg->outside_mask, cfg->inside_net, cfg->inside_mask};
	for (size_t i = 0; i < sizeof(addresses) / sizeof(addresses[0]) && !truncated; i++) {
		struct in_addr address = {.s_addr = addresses[i]};
		char ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &address, ip, sizeof(ip));
		(void)lapis_appendf(out, n, &used, &truncated, "%s=%s\n", ip_names[i], ip);
	}
	for (int i = 0; i < NBOGON_ALLOW && !truncated; i++) {
		struct in_addr net = {.s_addr = cfg->allow_net[i]}, mask = {.s_addr = cfg->allow_mask[i]};
		char net_text[INET_ADDRSTRLEN], mask_text[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &net, net_text, sizeof(net_text));
		inet_ntop(AF_INET, &mask, mask_text, sizeof(mask_text));
		(void)lapis_appendf(out, n, &used, &truncated, "allow_%d=%s,%s\n", i, net_text, mask_text);
	}
	for (int i = 0; i < NREFL && !truncated; i++)
		(void)lapis_appendf(out, n, &used, &truncated, "refl_%d=%u\n", i, cfg->refl_port[i]);
	if (!truncated)
		(void)lapis_appendf(out, n, &used, &truncated, "l3_normal=%u l3_suspect=%u l3_attack=%u\n",
		                    cfg->l3_scale_pm[0], cfg->l3_scale_pm[1], cfg->l3_scale_pm[2]);
	static const char *const guards[] = {"arp-known", "dns-unmatched", "icmp-error", "icmp-unpaired", "ipv4-frag", "challenge", "probation-rl"};
	const struct gcra_p *const buckets[] = {&cfg->arp_known, &cfg->dns_unm, &cfg->icmp_err, &cfg->icmp_unpaired, &cfg->ipv4_frag, &cfg->chal, &cfg->probation_rl};
	for (size_t i = 0; i < sizeof(buckets) / sizeof(buckets[0]) && !truncated; i++)
		(void)lapis_appendf(out, n, &used, &truncated, "%s=%llu,%llu\n", guards[i],
		                    (unsigned long long)buckets[i]->T_ns, (unsigned long long)buckets[i]->tau_ns);
	for (__u32 i = 0; i < cfg->tcp_cps_count && i < LAPIS_TCP_CPS_RULES && !truncated; i++) {
		const struct lapis_tcp_cps *rule = &cfg->tcp_cps[i];
		char ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &rule->dst, ip, sizeof(ip));
		(void)lapis_appendf(out, n, &used, &truncated, "tcp_cps=%s,%u,%u,%u\n",
		                    ip, rule->port, rule->rate, rule->burst);
	}
	for (unsigned i = 0; i < cfg->acl_count && !truncated; i++)
		(void)lapis_append_acl_row(&cfg->acl[i], out, n, &used, &truncated, "permanent", 0);
	if (truncated)
		snprintf(out, n, "ERR config output truncated\n");
}

void format_config(char *out, size_t n, const struct lapis_cfg *cfg)
{
	format_config_with_meta(out, n, cfg, revision, running_parent_rev, running_tree_id);
}

void ctl_format_services_reply(char *why, size_t why_sz, const struct ctl_svc *services)
{
	if (!why || why_sz < 2) return;
	size_t cap = why_sz - 1, used = 0;
	int found = 0, truncated = 0;
	why[0] = '\0';
	(void)lapis_appendf(why, cap, &used, &truncated, "OK");
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES && !truncated; i++) {
		if (!services[i].used) continue;
		const struct svc_key *sk = &services[i].key;
		const struct svc_ent *se = &services[i].ent;
		struct in_addr addr = { .s_addr = sk->ip };
		char ipbuf[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &addr, ipbuf, sizeof(ipbuf));
		const char *role_s = (se->role == SVC_SERVER) ? "server" :
		                     (se->role == SVC_CLIENT) ? "client" :
		                     (se->role == SVC_ONE_WAY) ? "one-way" : "both";
		if (lapis_appendf(why, cap, &used, &truncated,
		                  " ip=%s port=%u proto=%s role=%s",
		                  ipbuf, (unsigned)sk->port,
		                  sk->proto == 6 ? "tcp" : sk->proto == 17 ? "udp" : "?",
		                  role_s))
			break;
		found++;
	}
	if (!found && !truncated) (void)lapis_appendf(why, cap, &used, &truncated, " (none)");
	snprintf(why + used, why_sz - used, "\n");
}

static void format_v5_status(char *why, size_t why_sz)
{
	const struct lapis_cfg *cfg = running_cfg;
	__u32 zero = 0;
	struct tstate ts = {};
	struct v5_pop_state pop = {};
	__u8 override_triggered = 0;
	if (ts_fd >= 0) (void)bpf_map_lookup_elem(ts_fd, &zero, &ts);
	if (v5_pop_fd >= 0) (void)bpf_map_lookup_elem(v5_pop_fd, &zero, &pop);
	if (v5_macro_state_fd >= 0 && cfg) {
		__u32 eng = cfg->macro_active_eng < V4_ENG_N ? cfg->macro_active_eng : V4_ENG_R_PLUS;
		for (__u32 k = 0; k < C_N; k++) {
			__u32 idx = eng * C_N + k;
			struct v4_cls_state st = {};
			if (!bpf_map_lookup_elem(v5_macro_state_fd, &idx, &st) && st.diag.override_triggered) {
				override_triggered = 1;
				break;
			}
		}
	}
	snprintf(why, why_sz,
		"OK v5_mode=%s macro_engine=%s macro_eval_mask=%u blind_egress=%u "
		"ml_ready=%u pop_ready_obs=%u pop_total_ref=%u "
		"micro_probation_cnt=%u micro_blocked_cnt=%u rebaseline_seq=%u override_triggered=%u\n",
		cfg ? v5_mode_name(cfg->v5_mode) : "macro-only",
		cfg ? v5_macro_engine_name(cfg->macro_active_eng) : "r-plus",
		cfg ? (unsigned)cfg->macro_eval_mask : 1U,
		cfg ? (unsigned)cfg->blind_egress : 0U,
		(unsigned)ts.ml_ready, pop.norm.ready_obs, (unsigned)pop.loda.total_ref,
		ts.micro_probation_cnt, ts.micro_blocked_cnt,
		cfg ? cfg->rebaseline_seq : 0U, (unsigned)override_triggered);
}

static void format_v5_sources(char *why, size_t why_sz)
{
	if (v5_src_policy_fd < 0) {
		snprintf(why, why_sz, "ERR v5_src_policy map unavailable\n");
		return;
	}
	__u64 now = boot_ns(), deadline = now + 5 * 1000000ULL;
	if (!why || why_sz <= sizeof("(truncated)\n")) return;
	size_t cap = why_sz - sizeof("(truncated)\n");
	size_t used = 0;
	int truncated = 0;
	why[0] = '\0';
	(void)lapis_appendf(why, cap, &used, &truncated, "OK\n");
	__u32 key = 0, next = 0;
	int have = 0;
	while (!truncated && !bpf_map_get_next_key(v5_src_policy_fd, have ? &key : NULL, &next)) {
		if (boot_ns() >= deadline) { truncated = 1; break; }
		key = next;
		have = 1;
		struct v5_src_policy_ent ent;
		if (bpf_map_lookup_elem(v5_src_policy_fd, &key, &ent)) continue;
		if (ent.action == V5_ACT_PASS || ent.exp_ns <= now) continue;
		struct in_addr addr = {.s_addr = key};
		char ipbuf[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &addr, ipbuf, sizeof(ipbuf));
		__u64 rem_s = (ent.exp_ns - now + L_NS - 1) / L_NS;
		(void)lapis_appendf(why, cap, &used, &truncated,
			"ip=%s action=%s loda_score=%u cusum=%u ttl_rem_s=%llu\n",
			ipbuf, v5_src_action_name(ent.action),
			(unsigned)ent.last_score, ent.cusum, (unsigned long long)rem_s);
	}
	if (truncated) (void)snprintf(why + used, why_sz - used, "(truncated)\n");
	else if (used == 3) (void)snprintf(why + used, why_sz - used, "(none)\n");
}

static char hist_json_cache[LAPIS_CTL_MAX_RESPONSE];
static __u64 hist_json_cache_ns, hist_json_cache_rev, hist_json_cache_gen, hist_json_cache_cgen;
static int hist_json_cache_pending;

static char diff_json_cache[LAPIS_CTL_MAX_RESPONSE];
static __u64 diff_cache_run_gen = UINT64_MAX, diff_cache_cand_gen = UINT64_MAX;
static __u64 diff_cache_rev = UINT64_MAX, diff_cache_base_rev = UINT64_MAX, diff_cache_fqdn_epoch = UINT64_MAX;

void ctl_invalidate_history_cache(void)
{
	hist_json_cache_ns = 0;
}

static void reply_acl_policy_json(const struct lapis_acl_policy *pol, char *why, size_t why_sz)
{
	size_t cap = why_sz > 16 ? why_sz - 16 : 0;
	char *jbuf = malloc(cap ? cap : 1);
	if (!jbuf) { ctl_reply("ERR out of memory\n"); return; }
	int n = acl_policy_to_json(pol, jbuf, cap);
	if (n < 0) {
		free(jbuf);
		ctl_reply("ERR policy too large for inline reply; use GET [candidate-]acl-policy file=/run/lapis/...\n");
		return;
	}
	snprintf(why, why_sz, "OK %s", jbuf);
	free(jbuf);
	ctl_reply(why);
}

static int path_is_under_dir(const char *path, const char *dir)
{
	if (!path || !dir || !dir[0]) return 0;
	size_t dlen = strlen(dir);
	while (dlen > 1 && dir[dlen - 1] == '/') dlen--;
	if (strncmp(path, dir, dlen) != 0) return 0;
	return path[dlen] == '\0' || path[dlen] == '/';
}

/* A13-4: verify no traversal, no intermediate symlinks (O_NOFOLLOW), and no overwrite
 * of active config, companion .acl.json, or history directories. */
static int validate_acl_export_path_strict(const char *fpath, char *err, size_t err_sz)
{
	if (!fpath || fpath[0] != '/') {
		snprintf(err, err_sz, "ACL export path must be absolute");
		return -1;
	}
	size_t plen = strlen(fpath);
	if (plen >= PATH_MAX || strstr(fpath, "//") != NULL || strstr(fpath, "/../") != NULL ||
	    (plen >= 3 && strcmp(fpath + plen - 3, "/..") == 0) ||
	    strstr(fpath, "/./") != NULL || strstr(fpath, "/.history/") != NULL) {
		snprintf(err, err_sz, "ACL export path traversal or reserved directory rejected");
		return -1;
	}
	for (size_t i = 0; i < plen; i++) {
		unsigned char ch = (unsigned char)fpath[i];
		if (ch < 0x21 || ch >= 0x7f) {
			snprintf(err, err_sz, "ACL export path contains invalid characters");
			return -1;
		}
	}
	if (plen >= 9 && strcmp(fpath + plen - 9, ".acl.json") == 0) {
		snprintf(err, err_sz, "refusing to overwrite active .acl.json policy file");
		return -1;
	}
	if (config_path[0]) {
		if (!strcmp(fpath, config_path)) {
			snprintf(err, err_sz, "refusing to overwrite active config file");
			return -1;
		}
		char active_acl[PATH_MAX];
		if (!acl_policy_path_for_config(config_path, active_acl, sizeof(active_acl)) &&
		    !strcmp(fpath, active_acl)) {
			snprintf(err, err_sz, "refusing to overwrite active ACL policy file");
			return -1;
		}
	}
	char hdir[PATH_MAX];
	if (!history_dir(hdir, sizeof(hdir)) && path_is_under_dir(fpath, hdir)) {
		snprintf(err, err_sz, "refusing to write into config history directory");
		return -1;
	}
	const char *slash = strrchr(fpath, '/');
	if (!slash || !slash[1] || slash == fpath) {
		snprintf(err, err_sz, "ACL export path missing parent directory or filename");
		return -1;
	}
	const char *base = slash + 1;
	if (!strcmp(base, ".") || !strcmp(base, "..")) {
		snprintf(err, err_sz, "invalid ACL export filename");
		return -1;
	}
	char dir_copy[PATH_MAX];
	size_t dlen = (size_t)(slash - fpath);
	if (dlen >= sizeof(dir_copy)) {
		snprintf(err, err_sz, "ACL export directory path too long");
		return -1;
	}
	memcpy(dir_copy, fpath, dlen);
	dir_copy[dlen] = '\0';

	/* Walk every directory component with O_NOFOLLOW to block intermediate symlinks. */
	int dirfd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0) {
		snprintf(err, err_sz, "failed to open root directory");
		return -1;
	}
	char *save = NULL;
	for (char *comp = strtok_r(dir_copy + 1, "/", &save); comp; comp = strtok_r(NULL, "/", &save)) {
		if (!strcmp(comp, ".") || !strcmp(comp, "..")) {
			close(dirfd);
			snprintf(err, err_sz, "ACL export path traversal rejected");
			return -1;
		}
		int next = openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		close(dirfd);
		if (next < 0) {
			snprintf(err, err_sz, errno == ELOOP
			         ? "ACL export path rejects intermediate symlinks"
			         : "ACL export parent directory unavailable");
			return -1;
		}
		dirfd = next;
	}
	struct stat st;
	if (fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
		if (S_ISLNK(st.st_mode) || !S_ISREG(st.st_mode)) {
			close(dirfd);
			snprintf(err, err_sz, "ACL export target must not be a symlink or special file");
			return -1;
		}
	} else if (errno != ENOENT) {
		close(dirfd);
		snprintf(err, err_sz, "cannot stat ACL export target");
		return -1;
	}
	close(dirfd);
	return 0;
}

static void reply_acl_policy_file(const struct lapis_acl_policy *pol, const char *fpath,
                                  __u32 rules, char *why, size_t why_sz)
{
	if (!ctl_peer_is_admin()) {
		audit("control-access", "denied");
		ctl_reply("ERR root privileges required\n");
		return;
	}
	char err[256] = "";
	if (acl_policy_validate_ctl_path(fpath, 0, err, sizeof(err)) ||
	    validate_acl_export_path_strict(fpath, err, sizeof(err))) {
		snprintf(why, why_sz, "ERR %.240s\n", err[0] ? err : "invalid ACL policy file path");
		ctl_reply(why);
		return;
	}
	if (acl_policy_save_file(fpath, pol) < 0) {
		snprintf(why, why_sz, "ERR failed to write ACL policy JSON: %s\n", strerror(errno));
		ctl_reply(why);
		return;
	}
	snprintf(why, why_sz, "OK file=%s rules=%u\n", fpath, rules);
	ctl_reply(why);
}

static int policy_has_dns_service(const struct ctl_svc *svcs)
{
	if (!svcs) return 0;
	for (unsigned i = 0; i < LAPIS_CTL_MAX_SERVICES; i++) {
		if (svcs[i].used && svcs[i].key.port == 53 &&
		    (svcs[i].key.proto == 17 || svcs[i].key.proto == 6))
			return 1;
	}
	return 0;
}

static const struct lapis_acl_rule_spec *find_acl_rule(const struct lapis_acl_policy *pol,
                                                       __u32 acl_id, __u32 seq)
{
	for (__u32 a = 0; a < LAPIS_ACL_MAX_ACLS; a++) {
		const struct lapis_acl_def *d = &pol->acls[a];
		if (!d->used || d->acl_id != acl_id) continue;
		for (__u32 i = 0; i < d->rule_count && i < LAPIS_ACL_MAX_RULES_DEF; i++) {
			if (d->rules[i].seq == seq)
				return &d->rules[i];
		}
	}
	return NULL;
}

static __u32 count_policy_rules(const struct lapis_acl_policy *pol)
{
	__u32 total = 0;
	for (__u32 a = 0; a < LAPIS_ACL_MAX_ACLS; a++) {
		if (pol->acls[a].used)
			total += pol->acls[a].rule_count;
	}
	return total;
}

static void format_diff_json(char *out, size_t out_sz)
{
	size_t used = 0;
	size_t cap = out_sz > 32 ? out_sz - 32 : out_sz;
	int trunc = 0;
	int dirty = candidate_policy_dirty();
	out[0] = '\0';
	(void)lapis_appendf(out, cap, &used, &trunc,
		"OK {\"running_gen\":\"%llu\",\"candidate_gen\":\"%llu\","
		"\"running_revision\":\"%llu\",\"candidate_base_revision\":\"%llu\","
		"\"dirty\":%s,\"config_changes\":[",
		(unsigned long long)bundle_gen, (unsigned long long)candidate_generation,
		(unsigned long long)revision, (unsigned long long)candidate_base_rev,
		dirty ? "true" : "false");

	unsigned cfg_n = 0;
#define DIFF_U64(field, val_r, val_c) do { \
	__u64 _r = (val_r), _c = (val_c); \
	if (_r != _c && !trunc) \
		(void)lapis_appendf(out, cap, &used, &trunc, \
			"%s{\"field\":\"%s\",\"running\":\"%llu\",\"candidate\":\"%llu\"}", \
			cfg_n++ ? "," : "", (field), (unsigned long long)_r, (unsigned long long)_c); \
} while (0)
	if (running_cfg && candidate_cfg) {
		if ((running_cfg->flags & F_ENFORCE) != (candidate_cfg->flags & F_ENFORCE) && !trunc)
			(void)lapis_appendf(out, cap, &used, &trunc,
				"%s{\"field\":\"mode\",\"running\":\"%s\",\"candidate\":\"%s\"}",
				cfg_n++ ? "," : "",
				(running_cfg->flags & F_ENFORCE) ? "enforce" : "observe",
				(candidate_cfg->flags & F_ENFORCE) ? "enforce" : "observe");
		DIFF_U64("window_ms", running_cfg->window_ns / 1000000ULL, candidate_cfg->window_ns / 1000000ULL);
		DIFF_U64("settle_ms", running_cfg->settle_ns / 1000000ULL, candidate_cfg->settle_ns / 1000000ULL);
		DIFF_U64("flags", running_cfg->flags, candidate_cfg->flags);
		DIFF_U64("ttl_ver_s", running_cfg->ttl_ver_s, candidate_cfg->ttl_ver_s);
		DIFF_U64("block0_s", running_cfg->block0_s, candidate_cfg->block0_s);
		DIFF_U64("blockmax_s", running_cfg->blockmax_s, candidate_cfg->blockmax_s);
		DIFF_U64("probation_s", running_cfg->probation_s, candidate_cfg->probation_s);
		DIFF_U64("flow_idle_s", running_cfg->flow_idle_s, candidate_cfg->flow_idle_s);
		DIFF_U64("escalate_windows", running_cfg->escalate_windows, candidate_cfg->escalate_windows);
		DIFF_U64("hh_mult", running_cfg->hh_mult, candidate_cfg->hh_mult);
		DIFF_U64("cpu_overload_pps", running_cfg->cpu_overload_pps, candidate_cfg->cpu_overload_pps);
		DIFF_U64("sketch_factor", running_cfg->sketch_factor, candidate_cfg->sketch_factor);
		DIFF_U64("v5_mode", running_cfg->v5_mode, candidate_cfg->v5_mode);
		DIFF_U64("macro_engine", running_cfg->macro_active_eng, candidate_cfg->macro_active_eng);
		DIFF_U64("blind_egress", running_cfg->blind_egress, candidate_cfg->blind_egress);
		DIFF_U64("protected_ip", ntohl(running_cfg->protected_ip), ntohl(candidate_cfg->protected_ip));
		DIFF_U64("gateway_ip", ntohl(running_cfg->gateway_ip), ntohl(candidate_cfg->gateway_ip));
		if (!cfg_n && memcmp(running_cfg, candidate_cfg, sizeof(*running_cfg)) != 0 && !trunc)
			(void)lapis_appendf(out, cap, &used, &trunc,
				"{\"field\":\"cfg_other\",\"running\":\"changed\",\"candidate\":\"changed\"}");
	}
#undef DIFF_U64

	(void)lapis_appendf(out, cap, &used, &trunc, "],\"service_changes\":[");
	unsigned svc_n = 0;
	for (unsigned i = 0; i < LAPIS_CTL_MAX_SERVICES && !trunc; i++) {
		const struct ctl_svc *cs = &candidate_services[i];
		if (!cs->used) continue;
		const struct ctl_svc *rs = find_service((struct ctl_svc *)running_services, &cs->key);
		if (!rs || rs->ent.role != cs->ent.role) {
			struct in_addr addr = {.s_addr = cs->key.ip};
			char ip[INET_ADDRSTRLEN];
			inet_ntop(AF_INET, &addr, ip, sizeof(ip));
			(void)lapis_appendf(out, cap, &used, &trunc,
				"%s{\"op\":\"%s\",\"ip\":\"%s\",\"port\":%u,\"proto\":%u,\"role\":%u}",
				svc_n++ ? "," : "", rs ? "mod" : "add", ip,
				(unsigned)cs->key.port, (unsigned)cs->key.proto, cs->ent.role);
		}
	}
	for (unsigned i = 0; i < LAPIS_CTL_MAX_SERVICES && !trunc; i++) {
		const struct ctl_svc *rs = &running_services[i];
		if (!rs->used) continue;
		if (!find_service((struct ctl_svc *)candidate_services, &rs->key)) {
			struct in_addr addr = {.s_addr = rs->key.ip};
			char ip[INET_ADDRSTRLEN];
			inet_ntop(AF_INET, &addr, ip, sizeof(ip));
			(void)lapis_appendf(out, cap, &used, &trunc,
				"%s{\"op\":\"del\",\"ip\":\"%s\",\"port\":%u,\"proto\":%u,\"role\":%u}",
				svc_n++ ? "," : "", ip,
				(unsigned)rs->key.port, (unsigned)rs->key.proto, rs->ent.role);
		}
	}

	int acls_def_changed = 0;
	for (__u32 a = 0; a < LAPIS_ACL_MAX_ACLS; a++) {
		const struct lapis_acl_def *ra = &running_acl_policy.acls[a];
		const struct lapis_acl_def *ca = &candidate_acl_policy.acls[a];
		if (ra->used != ca->used || ra->acl_id != ca->acl_id ||
		    ra->def_act != ca->def_act || ra->frag_miss_act != ca->frag_miss_act ||
		    ra->parse_err_act != ca->parse_err_act) {
			acls_def_changed = 1;
			break;
		}
	}
	int sets_changed =
		memcmp(running_acl_policy.pfx_sets, candidate_acl_policy.pfx_sets, sizeof(running_acl_policy.pfx_sets)) != 0 ||
		memcmp(running_acl_policy.pfx6_sets, candidate_acl_policy.pfx6_sets, sizeof(running_acl_policy.pfx6_sets)) != 0 ||
		memcmp(running_acl_policy.port_sets, candidate_acl_policy.port_sets, sizeof(running_acl_policy.port_sets)) != 0 ||
		memcmp(running_acl_policy.proto_sets, candidate_acl_policy.proto_sets, sizeof(running_acl_policy.proto_sets)) != 0 ||
		memcmp(running_acl_policy.aux, candidate_acl_policy.aux, sizeof(running_acl_policy.aux)) != 0;
	int fqdn_changed = memcmp(running_acl_policy.fqdns, candidate_acl_policy.fqdns, sizeof(running_acl_policy.fqdns)) != 0;
	int sched_changed = memcmp(running_acl_policy.schedules, candidate_acl_policy.schedules, sizeof(running_acl_policy.schedules)) != 0;
	int attach_changed = memcmp(running_acl_policy.attaches, candidate_acl_policy.attaches, sizeof(running_acl_policy.attaches)) != 0;
	int ep_changed = memcmp(running_acl_policy.ep_v4, candidate_acl_policy.ep_v4, sizeof(running_acl_policy.ep_v4)) != 0 ||
	                 memcmp(running_acl_policy.ep_v6, candidate_acl_policy.ep_v6, sizeof(running_acl_policy.ep_v6)) != 0;

	__u32 r_rules = count_policy_rules(&running_acl_policy);
	__u32 c_rules = count_policy_rules(&candidate_acl_policy);
	(void)lapis_appendf(out, cap, &used, &trunc,
		"],\"acl_changes\":{\"def_changed\":%s,\"sets_changed\":%s,"
		"\"fqdns_changed\":%s,\"schedules_changed\":%s,"
		"\"attaches_changed\":%s,\"endpoints_changed\":%s,"
		"\"running_rules\":%u,\"candidate_rules\":%u,\"rule_diffs\":[",
		acls_def_changed ? "true" : "false", sets_changed ? "true" : "false",
		fqdn_changed ? "true" : "false", sched_changed ? "true" : "false",
		attach_changed ? "true" : "false", ep_changed ? "true" : "false",
		r_rules, c_rules);

	unsigned r_n = 0;
	for (__u32 a = 0; a < LAPIS_ACL_MAX_ACLS && !trunc; a++) {
		const struct lapis_acl_def *ca = &candidate_acl_policy.acls[a];
		if (!ca->used) continue;
		for (__u32 i = 0; i < ca->rule_count && i < LAPIS_ACL_MAX_RULES_DEF && !trunc; i++) {
			const struct lapis_acl_rule_spec *cr = &ca->rules[i];
			const struct lapis_acl_rule_spec *rr = find_acl_rule(&running_acl_policy, ca->acl_id, cr->seq);
			if (!rr || memcmp(rr, cr, sizeof(*cr)) != 0) {
				(void)lapis_appendf(out, cap, &used, &trunc,
					"%s{\"op\":\"%s\",\"acl_id\":%u,\"seq\":%u,\"action\":%u}",
					r_n++ ? "," : "", rr ? "mod" : "add", ca->acl_id, cr->seq,
					(unsigned)cr->action);
			}
		}
	}
	for (__u32 a = 0; a < LAPIS_ACL_MAX_ACLS && !trunc; a++) {
		const struct lapis_acl_def *ra = &running_acl_policy.acls[a];
		if (!ra->used) continue;
		for (__u32 i = 0; i < ra->rule_count && i < LAPIS_ACL_MAX_RULES_DEF && !trunc; i++) {
			const struct lapis_acl_rule_spec *rr = &ra->rules[i];
			if (!find_acl_rule(&candidate_acl_policy, ra->acl_id, rr->seq)) {
				(void)lapis_appendf(out, cap, &used, &trunc,
					"%s{\"op\":\"del\",\"acl_id\":%u,\"seq\":%u,\"action\":%u}",
					r_n++ ? "," : "", ra->acl_id, rr->seq,
					(unsigned)rr->action);
			}
		}
	}

	if (trunc)
		snprintf(out, out_sz, "ERR diff output too large\n");
	else
		snprintf(out + used, out_sz - used, "]}}\n");
}

static const char *rule_apply_state(const struct lapis_acl_policy *pol,
                                    const struct lapis_acl_rule_spec *r,
                                    __u64 sched_mask)
{
	if (r->sched_mask && (r->sched_mask & sched_mask) == 0)
		return "inactive_schedule";
	__u64 pmask = r->src_pfx_set_req | r->dst_pfx_set_req;
	if (pmask) {
		for (__u32 f = 0; f < LAPIS_ACL_MAX_FQDNS; f++) {
			const struct lapis_acl_fqdn_def *fq = &pol->fqdns[f];
			if (!fq->used || fq->pfx_set_idx >= LAPIS_ACL_MAX_SETS) continue;
			if (!(pmask & (1ULL << fq->pfx_set_idx))) continue;
			if (!fq->is_v6 && pol->pfx_sets[fq->pfx_set_idx].count == 0)
				return "fqdn_unresolved";
			if (fq->is_v6 && pol->pfx6_sets[fq->pfx_set_idx].count == 0)
				return "fqdn_unresolved";
		}
	}
	return "applied";
}

static void reply_acl_effective_json(char *why, size_t why_sz)
{
	__u64 utc_mask = acl_eval_schedules_utc(&running_acl_policy, time(NULL));
	pthread_mutex_lock(&acl_sched_lock);
	__u64 live_mask = acl_active_sched_mask;
	pthread_mutex_unlock(&acl_sched_lock);
	__u64 eff_mask = utc_mask | live_mask;
	size_t used = 0;
	size_t cap = why_sz > 64 ? why_sz - 64 : why_sz;
	int trunc = 0;
	why[0] = '\0';
	(void)lapis_appendf(why, cap, &used, &trunc,
		"OK {\"running_revision\":\"%llu\",\"running_gen\":\"%llu\","
		"\"active_sched_mask\":\"0x%llx\",\"rules\":[",
		(unsigned long long)revision, (unsigned long long)bundle_gen,
		(unsigned long long)eff_mask);
	unsigned rn = 0;
	for (__u32 a = 0; a < LAPIS_ACL_MAX_ACLS && !trunc; a++) {
		const struct lapis_acl_def *d = &running_acl_policy.acls[a];
		if (!d->used) continue;
		for (__u32 i = 0; i < d->rule_count && i < LAPIS_ACL_MAX_RULES_DEF && !trunc; i++) {
			const struct lapis_acl_rule_spec *r = &d->rules[i];
			const char *st = rule_apply_state(&running_acl_policy, r, eff_mask);
			(void)lapis_appendf(why, cap, &used, &trunc,
				"%s{\"acl_id\":%u,\"seq\":%u,\"action\":%u,"
				"\"sched_mask\":\"0x%llx\",\"apply_state\":\"%s\"}",
				rn++ ? "," : "", d->acl_id, r->seq, (unsigned)r->action,
				(unsigned long long)r->sched_mask, st);
		}
	}
	(void)lapis_appendf(why, cap, &used, &trunc, "],\"fqdns\":[");
	unsigned fn = 0;
	for (__u32 i = 0; i < LAPIS_ACL_MAX_FQDNS && !trunc; i++) {
		const struct lapis_acl_fqdn_def *fq = &running_acl_policy.fqdns[i];
		if (!fq->used) continue;
		__u32 cnt = 0;
		if (fq->pfx_set_idx < LAPIS_ACL_MAX_SETS) {
			cnt = fq->is_v6 ? running_acl_policy.pfx6_sets[fq->pfx_set_idx].count
			                : running_acl_policy.pfx_sets[fq->pfx_set_idx].count;
		}
		char esc_host[sizeof(fq->hostname) * 2 + 1];
		size_t eh = 0;
		for (size_t hi = 0; fq->hostname[hi] && eh + 2 < sizeof(esc_host); hi++) {
			unsigned char ch = (unsigned char)fq->hostname[hi];
			if (ch == '"' || ch == '\\') { esc_host[eh++] = '\\'; esc_host[eh++] = (char)ch; }
			else if (ch >= 0x20 && ch < 0x7f) esc_host[eh++] = (char)ch;
		}
		esc_host[eh] = '\0';
		(void)lapis_appendf(why, cap, &used, &trunc,
			"%s{\"idx\":%u,\"hostname\":\"%s\",\"pfx_set\":%u,\"family\":\"%s\","
			"\"resolved_count\":%u,\"stale\":%s,\"truncated\":%s}",
			fn++ ? "," : "", i, esc_host, (unsigned)fq->pfx_set_idx + 1U,
			fq->is_v6 ? "v6" : "v4", cnt,
			(fq->flags & LAPIS_FQDN_F_STALE) ? "true" : "false",
			(fq->flags & LAPIS_FQDN_F_TRUNCATED) ? "true" : "false");
	}
	if (trunc) {
		ctl_reply("ERR effective ACL reply truncated\n");
		return;
	}
	snprintf(why + used, why_sz - used, "]}\n");
	ctl_reply(why);
}


static int is_percpu_map_type(__u32 t)
{
	return t == BPF_MAP_TYPE_PERCPU_HASH || t == BPF_MAP_TYPE_PERCPU_ARRAY ||
	       t == BPF_MAP_TYPE_LRU_PERCPU_HASH;
}

static __u64 map_info_memory_bytes(const struct bpf_map_info *info, unsigned ncpu)
{
	__u64 elem = (__u64)info->key_size + (__u64)info->value_size;
	if (!elem) elem = 8;
	__u64 mult = is_percpu_map_type(info->type) ? (__u64)(ncpu ? ncpu : 1U) : 1ULL;
	return (__u64)info->max_entries * elem * mult;
}

static void format_kernel_json(char *why, size_t why_sz)
{
	unsigned ncpu = g_ncpu > 0 ? (unsigned)g_ncpu : 1U;
	if (!g_counter_reset_mono_ns) g_counter_reset_mono_ns = mono_ns();

	const char *xdp_out = !g_xdp_attached ? "none" :
		g_attached_flags[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic";
	const char *xdp_in = (!g_xdp_attached || (running_cfg && running_cfg->topology == TOPOLOGY_HOST)) ? "none" :
		g_attached_flags[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic";
	const char *xdp_mode = "detached";
	if (g_xdp_attached) {
		if (running_cfg && running_cfg->topology == TOPOLOGY_HOST)
			xdp_mode = xdp_out;
		else if (!strcmp(xdp_out, xdp_in))
			xdp_mode = xdp_out;
		else
			xdp_mode = "mixed";
	}

	__u32 link_ids[2] = { 0, 0 };
	for (int i = 0; i < 2; i++) {
		if (g_link_fds[i] >= 0) {
			struct bpf_link_info linfo = {};
			__u32 llen = sizeof(linfo);
			if (!bpf_obj_get_info_by_fd(g_link_fds[i], &linfo, &llen))
				link_ids[i] = linfo.id;
		}
	}

	__u32 prog_id = 0;
	char prog_tag[17] = "0000000000000000";
	if (g_in_prog) {
		int pfd = bpf_program__fd(g_in_prog);
		if (pfd >= 0) {
			struct bpf_prog_info pinfo = {};
			__u32 plen = sizeof(pinfo);
			if (!bpf_obj_get_info_by_fd(pfd, &pinfo, &plen)) {
				prog_id = pinfo.id;
				for (int i = 0; i < BPF_TAG_SIZE; i++)
					snprintf(prog_tag + i * 2, 3, "%02x", pinfo.tag[i]);
			}
		}
	}

	__u32 zero = 0;
	struct tstate ts = {};
	if (ts_fd >= 0) (void)bpf_map_lookup_elem(ts_fd, &zero, &ts);
	__u64 rb_drops = ts.ev_drops + acl_log_ring_dropped();

	enum { MAP_CNT_NONE = 0, MAP_CNT_OPS, MAP_CNT_PREFIX, MAP_CNT_MULTI, MAP_CNT_AUTO };
	struct { const char *name; int fd; int count_kind; } tracked[] = {
		{ "cfg_bundles", bundle_fd, MAP_CNT_NONE },
		{ "admin_tx", tx_fd, MAP_CNT_NONE },
		{ "runtime_meta", meta_fd, MAP_CNT_NONE },
		{ "tstate", ts_fd, MAP_CNT_NONE },
		{ "services", svc_fd, MAP_CNT_NONE },
		{ "ops_blocks", ops_blocks_fd, MAP_CNT_OPS },
		{ "ops_block_ctrl", ops_block_ctrl_fd, MAP_CNT_PREFIX },
		{ "multi_blocks", multi_blocks_fd, MAP_CNT_MULTI },
		{ "blocked", policy_maps.blocks, MAP_CNT_AUTO },
		{ "meter_pool", policy_maps.meter_pool, 0 },
		{ "mode_state", policy_maps.mode, 0 },
		{ "budgets", policy_maps.budgets, 0 },
		{ "v5_pop_state", v5_pop_fd, 0 },
		{ "v5_src_policy", v5_src_policy_fd, 0 },
		{ "v5_src_state", v5_src_state_fd, 0 },
		{ "v5_macro_state", v5_macro_state_fd, 0 },
		{ "acl_bind", acl_map_fds.bind_fd, 0 },
		{ "acl_bmp", acl_map_fds.bmp_fd, 0 },
		{ "acl_tuples", acl_map_fds.tuples_fd, 0 },
		{ "acl_complex", acl_map_fds.complex_fd, 0 },
		{ "acl_stats", acl_map_fds.stats_fd, 0 },
		{ "verdicts", verdict_fd, 0 },
		{ "why_counters", why_fd, 0 },
	};

	__u64 total_mem = 0;
	char maps_buf[4096];
	size_t mused = 0;
	int mtrunc = 0;
	unsigned mcount = 0;
	maps_buf[0] = '\0';

	for (size_t i = 0; i < sizeof(tracked) / sizeof(tracked[0]); i++) {
		if (tracked[i].fd < 0) continue;
		struct bpf_map_info minfo = {};
		__u32 mlen = sizeof(minfo);
		if (bpf_obj_get_info_by_fd(tracked[i].fd, &minfo, &mlen)) continue;
		__u64 mem = map_info_memory_bytes(&minfo, ncpu);
		total_mem += mem;
		unsigned entries = 0;
		if (tracked[i].count_kind == MAP_CNT_OPS)
			(void)ctl_count_ops_blocks_entries(&entries);
		else if (tracked[i].count_kind == MAP_CNT_PREFIX)
			(void)ctl_count_prefix_blocks_entries(&entries);
		else if (tracked[i].count_kind == MAP_CNT_MULTI)
			(void)ctl_count_multi_blocks_entries(&entries);
		else if (tracked[i].count_kind == MAP_CNT_AUTO)
			(void)ctl_count_auto_blocks_entries(&entries);
		double util_pct = (minfo.max_entries > 0 && entries > 0)
			? (100.0 * (double)entries / (double)minfo.max_entries) : 0.0;
		if (!mtrunc) {
			(void)lapis_appendf(maps_buf, sizeof(maps_buf), &mused, &mtrunc,
				"%s{\"name\":\"%s\",\"entries\":%u,\"max_entries\":%u,"
				"\"utilization_pct\":%.2f,\"memory_bytes\":\"%llu\"}",
				mcount++ ? "," : "", tracked[i].name, entries, minfo.max_entries,
				util_pct, (unsigned long long)mem);
		}
	}

	int xdp_native_cap = (!g_force_generic && native_rejected_ifindex[0] == 0 && native_rejected_ifindex[1] == 0);
	int tc_egress_cap = 1;
	int bpf_link_cap = (link_ids[0] != 0 || g_link_fds[0] >= 0 || !g_xdp_attached);

	size_t used = 0;
	int trunc = 0;
	why[0] = '\0';
	(void)lapis_appendf(why, why_sz, &used, &trunc,
		"OK {\"version\":\"%s\",\"running\":%s,\"attached\":%s,"
		"\"instance_id\":\"%s\",\"boot_id\":\"%s\",\"topology\":\"%s\","
		"\"xdp_mode\":\"%s\",\"xdp_policy\":\"%s\","
		"\"xdp_out\":\"%s\",\"xdp_in\":\"%s\",\"strict_offload\":%s,"
		"\"bpf_link_id\":%u,\"bpf_link_ids\":[%u,%u],"
		"\"prog_id\":%u,\"prog_tag\":\"%s\","
		"\"bpf_map_memory_bytes\":\"%llu\",\"bpf_maps\":[%s],"
		"\"hook_capabilities\":{\"xdp_native\":%s,\"xdp_generic\":true,"
		"\"tc_egress\":%s,\"xdp_frags\":true,\"bpf_link\":%s,\"tail_call_max\":33},"
		"\"parser_limits\":{\"max_vlan\":2,\"max_mpls\":3,\"max_ipv6_ext\":4,\"reject_ipv4_mapped_v6\":true},"
		"\"map_full_errors\":\"%llu\",\"ops_blocks_high_watermark_alerts\":\"%llu\","
		"\"ringbuf_drops\":\"%llu\",\"counter_epoch\":\"%llu\","
		"\"counter_reset_mono_ns\":\"%llu\",\"last_switch_mono_ns\":\"%llu\","
		"\"rcu_cooldown_ms\":20,\"pending_confirm\":%s,\"cpus\":%u}\n",
		LAPIS_VERSION_STR, running_cfg ? "true" : "false", g_xdp_attached ? "true" : "false",
		daemon_instance, daemon_boot_id,
		(running_cfg && running_cfg->topology == TOPOLOGY_HOST) ? "host" : "inline",
		xdp_mode, g_require_native ? "native" : g_force_generic ? "generic" : "auto",
		xdp_out, xdp_in, g_strict_offload_active ? "true" : "false",
		link_ids[0], link_ids[0], link_ids[1],
		prog_id, prog_tag,
		(unsigned long long)total_mem, maps_buf,
		xdp_native_cap ? "true" : "false",
		tc_egress_cap ? "true" : "false",
		bpf_link_cap ? "true" : "false",
		(unsigned long long)g_map_full_errors,
		(unsigned long long)g_ops_blocks_high_watermark_alerts,
		(unsigned long long)rb_drops,
		(unsigned long long)g_counter_epoch,
		(unsigned long long)g_counter_reset_mono_ns,
		(unsigned long long)__atomic_load_n(&g_last_switch_mono_ns, __ATOMIC_ACQUIRE),
		confirm_pending ? "true" : "false", ncpu);
	if (trunc || mtrunc)
		snprintf(why, why_sz, "ERR kernel status output truncated\n");
}

int ctl_dispatch_query(char *line, char *why, size_t why_sz)
{
	char c[512];
	if (!strcmp(line, "GET kernel json") || !strcmp(line, "GET kernel")) {
		format_kernel_json(why, why_sz);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET storage json")) {
		format_storage_json(why, why_sz);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET ddos-status") || !strcmp(line, "GET v5-status")) {
		format_v5_status(why, why_sz);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET ddos-sources") || !strcmp(line, "GET v5-sources")) {
		format_v5_sources(why, why_sz);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET config") || !strcmp(line, "GET running-config")) {
		format_config(why, why_sz, !strcmp(line, "GET config") ? candidate_cfg : running_cfg);
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET running")) {
		double rem = confirm_pending ? confirm_deadline - (double)boot_ns() / L_NS : 0.0;
		if (rem < 0.0) rem = 0.0;
		const char *recovery = "none";
		if (confirm_pending && confirm_deadline == 0.0) {
			struct lapis_tx_ctrl tx;
			recovery = generation_status(&tx) ? "unknown" :
			           tx.state == TX_CONFIRMED ? "saving" : "restoring";
		}
		int prep_pending = commit_preparation_pending();
		int used = snprintf(why, why_sz,
			"OK running_revision=%llu running_parent_revision=%llu running_tree_id=%.31s "
			"candidate_base_revision=%llu mode=%s window_ms=%llu flags=%u "
			"pending_confirm=%d confirm_remaining_s=%.1f running_gen=%llu candidate_generation=%llu "
			"confirm_probe=%s confirm_recovery=%s persistence=%s persistence_age_ms=%llu "
			"commit_preparing=%d commit_preparation=%s commit_preparation_age_ms=%llu commit_generation=%llu "
			"mode_commit=1 mode_switch=%d persist_id=%s candidate_locked=%d\n",
			(unsigned long long)revision,
			(unsigned long long)running_parent_rev,
			running_tree_id[0] ? running_tree_id : "1",
			(unsigned long long)candidate_base_rev,
			(running_cfg && (running_cfg->flags & F_ENFORCE)) ? "enforce" : "observe",
			running_cfg ? (unsigned long long)(running_cfg->window_ns / 1000000ULL) : 0ULL,
			running_cfg ? running_cfg->flags : 0U,
			confirm_pending, rem, (unsigned long long)bundle_gen, (unsigned long long)candidate_generation,
			ctl_confirmation_probe_status(), recovery,
			confirmation_writer_state(), confirmation_writer_age_ms(),
			prep_pending, ctl_commit_preparation_state(),
			prep_pending ? (unsigned long long)((mono_ns() - ctl_commit_preparation_started_ns()) / 1000000) : 0ULL,
			(unsigned long long)ctl_commit_preparation_draft_gen(), ctl_console_mode_allowed(),
			ctl_pending_persist_id(), ctl_candidate_locked());
		if (used < 0 || (size_t)used >= why_sz) {
			ctl_reply("ERR running status truncated\n"); return 1;
		}
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET services") || !strcmp(line, "GET candidate-services")) {
		const struct ctl_svc *services = !strcmp(line, "GET services") ? running_services : candidate_services;
		ctl_format_services_reply(why, why_sz, services);
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET mode")) {
		/* Operational datastore query (RFC 8342 §5.3): live per-class defense mode & EWMA baseline. */
		struct lapis_tx_ctrl tx;
		if (policy_maps.mode < 0 || ctl_read_operational_tx(&tx)) {
			ctl_reply("ERR mode map unavailable\n"); return 1;
		}
		__u32 slot = lapis_active_slot(&tx);
		size_t used = 0;
		int mode_trunc = 0;
		why[0] = '\0';
		(void)lapis_appendf(why, why_sz, &used, &mode_trunc, "OK\n");
		for (__u32 k = 0; k < C_N && !mode_trunc; k++) {
			struct mode_s ms = {0};
			__u32 key = slot * C_N + k;
			if (bpf_map_lookup_elem(policy_maps.mode, &key, &ms)) continue;
			const char *mname = ms.mode < M_N ? MODENAME[ms.mode] : "UNKNOWN";
			(void)lapis_appendf(why, why_sz, &used, &mode_trunc,
				"class=%s mode=%s baseline_pps=%llu streak_atk=%u stable=%u since_epoch=%u\n",
				CLSNAME[k], mname, (unsigned long long)ms.baseline_pps,
				ms.streak_atk, ms.stable, ms.since_epoch);
		}
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET tcp-observer")) {
		__u32 zero = 0;
		__u64 counts[LAPIS_MAXCPU], total = 0;
		if (sk_established_fd < 0) { ctl_reply("OK active=no\n"); return 1; }
		if (bpf_map_lookup_elem(sk_established_fd, &zero, counts)) {
			ctl_reply("ERR TCP observer counters unavailable\n"); return 1;
		}
		for (int cpu = 0; cpu < g_ncpu; cpu++) total += counts[cpu];
		snprintf(why, why_sz, "OK active=yes sk_established_cnt=%llu\n", (unsigned long long)total);
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET confirm-probe")) {
		if (!confirm_pending || confirm_probe_format(bundle_gen, why, why_sz))
			ctl_reply("ERR no pending TCP confirmation probe\n");
		else ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET identity")) {
		snprintf(why, why_sz, "OK instance_id=%s boot_id=%s direction_counters=%d\n",
		         daemon_instance, daemon_boot_id, verdict_fd >= 0);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET directional-traffic")) {
		char directions[768];
		if (!g_xdp_attached || attachment_ready(why, why_sz, NULL) ||
		    format_directional_verdicts(directions, sizeof(directions))) {
			ctl_reply("ERR directional verdicts unavailable\n");
			return 1;
		}
		snprintf(why, why_sz, "OK {\"attachment\":\"%.9f\",\"sample_ns\":\"%llu\","
		         "\"instance_id\":\"%s\",\"directions\":%s}\n", attached_at,
		         (unsigned long long)mono_ns(), daemon_instance, directions);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET traffic-history")) {
		if (traffic_hist_format(why, why_sz))
			ctl_reply("ERR traffic history unavailable\n");
		else
			ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET latency")) {
		latency_format_summary(why, why_sz);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET latency-history") || !strncmp(line, "GET latency-history ", 20)) {
		const char *src = (strlen(line) > 20) ? line + 20 : "combined";
		latency_format_history(src, why, why_sz);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET class-traffic")) {
		if (!g_xdp_attached) { ctl_reply("ERR XDP is detached\n"); return 1; }
		if (why_fd < 0) { ctl_reply("ERR why_cnt map unavailable\n"); return 1; }
		int ncpu = g_ncpu > 0 ? g_ncpu : 1;
		struct why_s *w = calloc((size_t)ncpu, sizeof(*w));
		if (!w) { ctl_reply("ERR out of memory\n"); return 1; }
		__u32 z = 0;
		if (bpf_map_lookup_elem(why_fd, &z, w)) {
			free(w);
			ctl_reply("ERR why_cnt lookup failed\n");
			return 1;
		}
		__u64 cls_pass[C_N + 1] = {0};
		__u64 cls_drop[C_N + 1] = {0};
		for (int cpu = 0; cpu < ncpu; cpu++) {
			for (int k = 0; k <= C_N; k++) {
				const __u64 *wc = &w[cpu].c[k * W_N];
				cls_pass[k] += wc[W_PASS_VERIFIED] + wc[W_PASS_BUDGET] + wc[W_PASS_DNS_MATCH] +
				               wc[W_PASS_REVERSE] + wc[W_PASS_FLOW] + wc[W_PASS_DNS_BUDGET] +
				               wc[W_PASS_MGMT] + wc[W_UNSUPPORTED] + wc[W_OUT_OF_SCOPE] +
				               wc[W_FAILOPEN_CAS] + wc[W_FAILOPEN_FULL];
				cls_drop[k] += wc[W_DROP_MALFORMED] + wc[W_DROP_SPOOF] + wc[W_DROP_BOGON] +
				               wc[W_DROP_FLAGS] + wc[W_DROP_ICMPT] + wc[W_DROP_FRAG] +
				               wc[W_DROP_BLOCKED] + wc[W_DROP_GUARD] + wc[W_DROP_DNS_UNM] +
				               wc[W_DROP_L1] + wc[W_DROP_L2] + wc[W_DROP_L3] + wc[W_DROP_L4] +
				               wc[W_DROP_PROTO] + wc[W_DROP_IPV6_EXT] + wc[W_DROP_MGMT] +
				               wc[W_DROP_TCP_CPS] + wc[W_DROP_ML_BLOCK] +
				               wc[W_DROP_ML_PROBATION] + wc[W_DROP_ACL];
			}
		}
		free(w);
		snprintf(why, why_sz,
		         "OK sample_ns=%llu "
		         "arp_pass=%llu arp_drop=%llu "
		         "icmp_pass=%llu icmp_drop=%llu "
		         "tcp_pass=%llu tcp_drop=%llu "
		         "udp_pass=%llu udp_drop=%llu "
		         "dns_pass=%llu dns_drop=%llu "
		         "other_pass=%llu other_drop=%llu\n",
		         (unsigned long long)mono_ns(),
		         (unsigned long long)cls_pass[C_ARP],  (unsigned long long)cls_drop[C_ARP],
		         (unsigned long long)cls_pass[C_ICMP], (unsigned long long)cls_drop[C_ICMP],
		         (unsigned long long)cls_pass[C_TCP],  (unsigned long long)cls_drop[C_TCP],
		         (unsigned long long)cls_pass[C_UDP],  (unsigned long long)cls_drop[C_UDP],
		         (unsigned long long)cls_pass[C_DNS],  (unsigned long long)cls_drop[C_DNS],
		         (unsigned long long)cls_pass[C_N],    (unsigned long long)cls_drop[C_N]);
		ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET traffic")) {
		__u64 totals[5];
		if (!g_xdp_attached) { ctl_reply("ERR XDP is detached\n"); return 1; }
		if (attachment_ready(why, why_sz, NULL)) {
			snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return 1;
		}
		if (read_verdict_totals(totals)) { ctl_reply("ERR verdict counters unavailable\n"); return 1; }
		snprintf(why, why_sz, "OK attachment=%.9f sample_ns=%llu rx=%llu pass=%llu drop=%llu\n",
		         attached_at, (unsigned long long)mono_ns(),
		         (unsigned long long)(totals[XDP_ABORTED] + totals[XDP_DROP] + totals[XDP_PASS] + totals[XDP_TX] + totals[XDP_REDIRECT]),
		         (unsigned long long)totals[XDP_PASS], (unsigned long long)totals[XDP_DROP]);
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET blocked-count")) {
		unsigned count;
		if (ctl_count_blocks(&count)) { ctl_reply("ERR blocked count unavailable\n"); return 1; }
		snprintf(why, why_sz, "OK %u\n", count);
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET blocked")) {
		ctl_format_blocked_reply(why, why_sz);
		return 1;
	}
	if (!strcmp(line, "GET interfaces") || !strcmp(line, "GET interfaces json")) {
		/* Operational interface inventory (RFC 8343 + RFC 8342 §5.3) for GUI dropdown selection. */
		struct netif_info list[LAPIS_MAX_NETIFS];
		int count = discover_interfaces(list, LAPIS_MAX_NETIFS);
		if (count < 0) { ctl_reply("ERR interface discovery failed\n"); return 1; }
		if (!strcmp(line, "GET interfaces json"))
			format_interfaces_json(why, why_sz, list, count, 1);
		else
			format_interfaces_text(why, why_sz, list, count, 1);
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "STATUS") || !strcmp(line, "GET status")) {
		const char *health_state = "standby";
		char health_reason[128] = "none";
		unsigned present = 0;
		struct in_addr target = { .s_addr = running_cfg ? running_cfg->protected_ip : 0 };
		char target_text[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &target, target_text, sizeof(target_text));
		if (g_xdp_attached) {
			health_state = runtime_ready(health_reason, sizeof(health_reason), &present) ? "degraded" :
			               last_window_at <= attached_at ? "warming" : "ready";
			if (!strcmp(health_state, "ready")) strcpy(health_reason, "none");
			else if (!strcmp(health_state, "warming")) strcpy(health_reason, "waiting_for_valid_windows");
		} else if (attachment_ready(health_reason, sizeof(health_reason), NULL)) {
			health_state = "degraded";
		}
		for (char *p = health_reason; *p; p++)
			if (*p == ' ' || *p == '\t' || *p == '\n') *p = '_';
		snprintf(why, why_sz, "OK running=%s attached=%s out=%s in=%s pending_confirm=%d health=%s version=%s "
		         "xdp_policy=%s xdp_out=%s xdp_in=%s native_fallback=%u port_blocks=%d protected=%s ingress_blocks=%d prefix_blocks=%d block_policy=%d topology=%s health_reason=%s logging=%s v5_mode=%s macro_engine=%s build_profile=%s\n",
		         running_cfg ? "yes" : "no", present ? "yes" : "no",
		         present & 1 ? g_ifnames[0] : "none",
		         present & 2 ? g_ifnames[1] : "none", confirm_pending, health_state, LAPIS_VERSION_STR,
		         g_require_native ? "native" : g_force_generic ? "generic" : "auto",
		         !(present & 1) ? "none" : g_attached_flags[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic",
		         !(present & 2) ? "none" : g_attached_flags[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic",
		         (unsigned)g_native_fallback & present, ops_blocks_fd >= 0, target_text, ops_blocks_fd >= 0,
		         ops_block_ctrl_fd >= 0, acl_map_fds.bind_fd >= 0,
		         running_cfg && running_cfg->topology == TOPOLOGY_HOST ? "host" : "inline",
		         health_reason, logging_problem() ? "degraded" : "ok",
		         running_cfg ? v5_mode_name(running_cfg->v5_mode) : "macro-only",
		         running_cfg ? v5_macro_engine_name(running_cfg->macro_active_eng) : "r-plus", LAPIS_BUILD_PROFILE);
		ctl_reply(why); return 1;
	}
	if (!strcmp(line, "GET acl-stats") || !strncmp(line, "GET acl-stats ", 14)) {
		__u32 offset = 0, limit = 256;
		if (line[13] == ' ') {
			char abuf[128];
			int asn = snprintf(abuf, sizeof(abuf), "%s", line + 14);
			if (asn < 0 || (size_t)asn >= sizeof(abuf)) {
				ctl_reply("ERR usage: GET acl-stats [offset=N limit=M]\n"); return 1;
			}
			char *save = NULL;
			for (char *tok = strtok_r(abuf, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
				if (!strncmp(tok, "offset=", 7)) {
					if (parse_u32_decimal(tok + 7, 0, LAPIS_ACL_MAX_RULES, &offset)) {
						ctl_reply("ERR invalid offset\n"); return 1;
					}
				} else if (!strncmp(tok, "limit=", 6)) {
					if (parse_u32_decimal(tok + 6, 1, LAPIS_ACL_MAX_RULES, &limit)) {
						ctl_reply("ERR invalid limit\n"); return 1;
					}
				} else {
					ctl_reply("ERR usage: GET acl-stats [offset=N limit=M]\n"); return 1;
				}
			}
		}
		struct lapis_tx_ctrl tx;
		if (ctl_read_operational_tx(&tx)) { ctl_reply("ERR tx status unavailable\n"); return 1; }
		__u32 slot = lapis_active_slot(&tx);
		/* A05-12: when TX_EXPIRED, dataplane has fallen back to rollback origins. */
		int use_rollback = (tx.state == TX_EXPIRED && confirm_pending);
		__u32 rule_cnt = use_rollback ? rollback_acl_rule_count : running_acl_rule_count;
		const struct lapis_acl_rule_origin *origins = use_rollback ? rollback_acl_origins : running_acl_origins;
		size_t used = 0;
		size_t cap = why_sz > sizeof("truncated=1\n") ? why_sz - sizeof("truncated=1\n") : why_sz;
		int truncated = 0;
		why[0] = '\0';
		if (!g_counter_reset_mono_ns) g_counter_reset_mono_ns = mono_ns();
		(void)lapis_appendf(why, cap, &used, &truncated, "OK slot=%u rules=%u total=%u offset=%u limit=%u counter_epoch=%llu counter_reset_mono_ns=%llu\n",
		                    slot, rule_cnt, rule_cnt, offset, limit,
		                    (unsigned long long)g_counter_epoch, (unsigned long long)g_counter_reset_mono_ns);
		unsigned ncpu = g_ncpu > 0 ? (unsigned)g_ncpu : 1U;
		__u32 end = offset + limit;
		if (end > rule_cnt || end < offset) end = rule_cnt;
		for (__u32 i = offset; i < end && !truncated; i++) {
			struct lapis_acl_stats st = {};
			if (acl_writer_read_stats(&acl_map_fds, slot, i, ncpu, &st)) continue;
			const struct lapis_acl_rule_origin *o = &origins[i];
			(void)lapis_appendf(why, cap, &used, &truncated,
			                    "rule=%u acl_id=%u seq=%u dir=%s stage=%s if=%u act=%u pkts=%llu bytes=%llu rl_drops=%llu last_ns=%llu\n",
			                    i, o->orig_acl_id, o->orig_seq,
			                    o->dir == LAPIS_ACL_DIR_EGRESS ? "egress" : "ingress",
			                    o->stage == LAPIS_ACL_STAGE_PRE_DDOS ? "pre" : "post",
			                    o->ifindex, (unsigned)o->action,
			                    (unsigned long long)st.matched_packets,
			                    (unsigned long long)st.matched_bytes,
			                    (unsigned long long)st.rl_drops,
			                    (unsigned long long)st.last_hit_ns);
		}
		if (truncated)
			(void)snprintf(why + used, why_sz - used, "truncated=1\n");
		ctl_reply(why); return 1;
	}
	if (!strncmp(line, "GET acl-policy file=", 20)) {
		reply_acl_policy_file(&running_acl_policy, line + 20, running_acl_rule_count, why, why_sz);
		return 1;
	}
	if (!strcmp(line, "GET acl-policy json")) {
		reply_acl_policy_json(&running_acl_policy, why, why_sz);
		return 1;
	}
	if (!strncmp(line, "GET candidate-acl-policy file=", 30)) {
		reply_acl_policy_file(&candidate_acl_policy, line + 30, count_policy_rules(&candidate_acl_policy), why, why_sz);
		return 1;
	}
	if (!strcmp(line, "GET candidate-acl-policy json")) {
		reply_acl_policy_json(&candidate_acl_policy, why, why_sz);
		return 1;
	}
	if (!strcmp(line, "GET acl-policy effective json")) {
		reply_acl_effective_json(why, why_sz);
		return 1;
	}
	if (!strcmp(line, "GET acl-analyze") || !strcmp(line, "GET acl-analyze candidate") ||
	    !strcmp(line, "GET acl-analyze running")) {
		int use_run = !strcmp(line, "GET acl-analyze running");
		const struct lapis_acl_policy *pol = use_run ? &running_acl_policy : &candidate_acl_policy;
		const struct lapis_cfg *cfg = use_run ? running_cfg : candidate_cfg;
		const struct ctl_svc *svcs = use_run ? running_services : candidate_services;
		if (acl_analyze_to_json(cfg, pol, policy_has_dns_service(svcs), why, why_sz) < 0)
			ctl_reply("ERR acl-analyze failed or output truncated\n");
		else
			ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET acl-logs") || !strncmp(line, "GET acl-logs ", 13)) {
		__u64 after_seq = 0;
		__u32 limit = 128;
		if (line[12] == ' ') {
			char lbuf[160];
			int lsn = snprintf(lbuf, sizeof(lbuf), "%s", line + 13);
			if (lsn < 0 || (size_t)lsn >= sizeof(lbuf)) {
				ctl_reply("ERR usage: GET acl-logs [after_seq=N] [limit=M]\n"); return 1;
			}
			char *save = NULL;
			for (char *tok = strtok_r(lbuf, ctl_command_whitespace, &save); tok;
			     tok = strtok_r(NULL, ctl_command_whitespace, &save)) {
				if (!strncmp(tok, "after_seq=", 10)) {
					if (parse_u64_decimal(tok + 10, 0, UINT64_MAX, &after_seq)) {
						ctl_reply("ERR invalid after_seq\n"); return 1;
					}
				} else if (!strncmp(tok, "limit=", 6)) {
					if (parse_u32_decimal(tok + 6, 1, LAPIS_ACL_LOGS_MAX_LIMIT, &limit)) {
						ctl_reply("ERR invalid limit\n"); return 1;
					}
				} else {
					ctl_reply("ERR usage: GET acl-logs [after_seq=N] [limit=M]\n"); return 1;
				}
			}
		}
		if (acl_log_ring_query(after_seq, limit, why, why_sz) < 0)
			ctl_reply("ERR acl-logs query failed\n");
		else
			ctl_reply(why);
		return 1;
	}
	if (!strcmp(line, "GET diff") || !strcmp(line, "GET diff json")) {
		if (diff_cache_run_gen != bundle_gen || diff_cache_cand_gen != candidate_generation ||
		    diff_cache_rev != revision || diff_cache_base_rev != candidate_base_rev ||
		    diff_cache_fqdn_epoch != acl_dynamic_fqdn_epoch) {
			format_diff_json(diff_json_cache, sizeof(diff_json_cache));
			diff_cache_fqdn_epoch = acl_dynamic_fqdn_epoch;
			diff_cache_run_gen = bundle_gen;
			diff_cache_cand_gen = candidate_generation;
			diff_cache_rev = revision;
			diff_cache_base_rev = candidate_base_rev;
		}
		ctl_reply(diff_json_cache);
		return 1;
	}
	if (!strcmp(line, "REVISIONS")) {
		char list[LAPIS_CTL_MAX_LINE];
		list_history(list, sizeof(list));
		ctl_reply(list); return 1;
	}
	if (!strcmp(line, "GET revisions json")) {
		__u64 now = mono_ns();
		if (!hist_json_cache_ns || now - hist_json_cache_ns >= 2ULL * L_NS ||
		    hist_json_cache_rev != revision || hist_json_cache_gen != bundle_gen ||
		    hist_json_cache_cgen != candidate_generation || hist_json_cache_pending != confirm_pending) {
			format_history_json(hist_json_cache, sizeof(hist_json_cache));
			hist_json_cache_ns = now;
			hist_json_cache_rev = revision;
			hist_json_cache_gen = bundle_gen;
			hist_json_cache_cgen = candidate_generation;
			hist_json_cache_pending = confirm_pending;
		}
		ctl_reply(hist_json_cache); return 1;
	}
	if (!strncmp(line, "GET revision ", 13) || !strncmp(line, "GET revision-services ", 22)) {
		int want_svcs = !strncmp(line, "GET revision-services ", 22);
		const char *arg = want_svcs ? line + 22 : line + 13;
		char rev_s[32], tail;
		__u64 want = 0;
		char path[PATH_MAX];
		static struct lapis_cfg snap;
		static struct ctl_svc snap_services[LAPIS_CTL_MAX_SERVICES];
		if (sscanf(arg, "%31s %c", rev_s, &tail) != 1 ||
		    parse_u64_decimal(rev_s, 0, UINT64_MAX, &want) ||
		    history_file(path, sizeof(path), (unsigned long long)want)) {
			ctl_reply(want_svcs ? "ERR syntax: GET revision-services REVISION\n"
			                    : "ERR syntax: GET revision REVISION\n");
			return 1;
		}
		snap = *running_cfg;
		snap.acl_count = 0;
		memset(snap_services, 0, sizeof(snap_services));
		__u64 file_rev = 0; int present = 0;
		struct rev_meta meta;
		if (load_config_file(path, &snap, snap_services, &file_rev, &meta, &present) || !present) {
			ctl_reply("ERR saved revision not found\n"); return 1;
		}
		if (want_svcs)
			ctl_format_services_reply(why, why_sz, snap_services);
		else
			format_config_with_meta(why, why_sz, &snap, want, meta.parent_rev, meta.tree_id);
		ctl_reply(why); return 1;
	}
	return 0;
}

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "cfg_internal.h"
#include "acl_policy_json.h"

/* Confirmed-revision history tree: every confirmed running config is archived to
 * <config>.history/rev-N.conf with parent_rev, tree_id, and optional commit note.
 * Returning to an older revision checks it out or branches from it (1 -> 1a, 2 -> 2a). */

int history_dir(char *out, size_t size)
{
	return snprintf(out, size, "%s.history", config_path) >= (int)size ? -1 : 0;
}

int history_file(char *out, size_t size, unsigned long long rev)
{
	char dir[PATH_MAX];
	if (history_dir(dir, sizeof(dir))) return -1;
	return snprintf(out, size, "%s/rev-%llu.conf", dir, rev) >= (int)size ? -1 : 0;
}

int history_has_snapshot(__u64 rev)
{
	char dir[PATH_MAX], name[48];
	if (history_dir(dir, sizeof(dir))) return 0;
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dfd < 0) return 0;
	snprintf(name, sizeof(name), "rev-%llu.conf", (unsigned long long)rev);
	struct stat st;
	int ok = !fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode);
	close(dfd);
	return ok;
}

int history_has_valid_snapshot(__u64 rev)
{
	char dir[PATH_MAX], name[48];
	if (history_dir(dir, sizeof(dir))) return 0;
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dfd < 0) return 0;
	snprintf(name, sizeof(name), "rev-%llu.conf", (unsigned long long)rev);
	char *storage = NULL;
	FILE *f = cfg_open_config_record(dfd, name, &storage, NULL);
	close(dfd);
	if (!f) return 0;
	int closed = fclose(f);
	free(storage);
	return !closed;
}

static void unlink_rev_acl_digests(int dfd, const char *rev_name, int *changed)
{
	int dup_fd = dup(dfd);
	if (dup_fd < 0) return;
	DIR *dir = fdopendir(dup_fd);
	if (!dir) { close(dup_fd); return; }
	size_t rlen = strlen(rev_name);
	struct dirent *e;
	while ((e = readdir(dir))) {
		if (strncmp(e->d_name, rev_name, rlen)) continue;
		const char *p = e->d_name + rlen;
		if (strncmp(p, ".acl.", 5)) continue;
		const char *h = p + 5;
		int hex_ok = 1;
		for (size_t i = 0; i < 16; i++) {
			char ch = h[i];
			if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) { hex_ok = 0; break; }
		}
		if (!hex_ok || strcmp(h + 16, ".json") != 0) continue;
		if (!unlinkat(dfd, e->d_name, 0) && changed) *changed = 1;
	}
	closedir(dir);
}

static DIR *open_dir_nofollow(const char *path)
{
	int dfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dfd < 0) return NULL;
	DIR *d = fdopendir(dfd);
	if (!d) {
		int saved = errno;
		close(dfd);
		errno = saved;
		return NULL;
	}
	return d;
}

static int history_entry_rev(DIR *dir, const struct dirent *entry, __u64 *rev)
{
	const char *suffix;
	if (!cfg_numbered_file(entry->d_name, "rev-", rev, &suffix) || strcmp(suffix, ".conf")) return 0;
	struct stat st;
	if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW))
		return errno == ENOENT ? 0 : -1;
	return S_ISREG(st.st_mode);
}

static int history_revs(unsigned long long *revs, int max)
{
	if (!config_path[0]) return 0;
	char dir[PATH_MAX];
	if (history_dir(dir, sizeof(dir))) return -1;
	DIR *d = open_dir_nofollow(dir);
	if (!d) return errno == ENOENT ? 0 : -1;
	int n = 0;
	for (;;) {
		errno = 0;
		struct dirent *entry = readdir(d);
		if (!entry) {
			if (errno) n = -1;
			break;
		}
		__u64 rev;
		int found = history_entry_rev(d, entry, &rev);
		if (found < 0) { n = -1; break; }
		if (!found || (n == max && rev <= revs[max - 1])) continue;
		int pos = n < max ? n++ : max - 1;
		while (pos > 0 && rev > revs[pos - 1]) {
			revs[pos] = revs[pos - 1];
			pos--;
		}
		revs[pos] = rev;
	}
	closedir(d);
	return n;
}

static void prune_history(__u64 protected_revision)
{
	unsigned long long newest[LAPIS_HISTORY_MAX];
	if (history_revs(newest, LAPIS_HISTORY_MAX) < LAPIS_HISTORY_MAX) return;
	char path[PATH_MAX];
	if (history_dir(path, sizeof(path))) return;
	DIR *dir = open_dir_nofollow(path);
	if (!dir) return;
	int dfd = dirfd(dir);
	int changed = 0;
	struct dirent *entry;
	while ((entry = readdir(dir))) {
		__u64 rev;
		if (history_entry_rev(dir, entry, &rev) > 0 &&
		    rev < newest[LAPIS_HISTORY_MAX - 1] && rev != protected_revision) {
			if (!unlinkat(dfd, entry->d_name, 0))
				changed = 1;
			else if (errno != ENOENT)
				continue;
			char acl_name[PATH_MAX];
			if (snprintf(acl_name, sizeof(acl_name), "%s.acl.json", entry->d_name) < (int)sizeof(acl_name)) {
				if (!unlinkat(dfd, acl_name, 0))
					changed = 1;
			}
			unlink_rev_acl_digests(dfd, entry->d_name, &changed);
		}
	}
	if (changed)
		(void)fsync(dfd);
	closedir(dir);
}

static int history_revision_deletable(__u64 rev, __u64 newest)
{
	return !confirm_pending && !cfg_commit_writer_active() && newest && rev < newest &&
	       rev != revision && rev != candidate_base_rev;
}

int delete_history_snapshot(__u64 rev, char *why, size_t size)
{
	unsigned long long newest;
	struct lapis_tx_ctrl tx;
	if (confirm_pending || cfg_commit_writer_active() || generation_status(&tx) ||
	    (tx.state != TX_CONFIRMED && tx.state != TX_EXPIRED)) {
		snprintf(why, size, "Finish the pending trial or wait for policy recovery first");
		return -1;
	}
	if (history_revs(&newest, 1) != 1) {
		snprintf(why, size, "No accessible revision history");
		return -1;
	}
	if (!history_revision_deletable(rev, newest)) {
		snprintf(why, size, "The running revision, draft base and newest snapshot are protected");
		return -1;
	}

	char path[PATH_MAX], name[48];
	if (history_dir(path, sizeof(path))) {
		snprintf(why, size, "Revision history path is too long");
		return -1;
	}
	int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dir < 0) {
		snprintf(why, size, "Cannot open revision history: %s", strerror(errno));
		return -1;
	}
	snprintf(name, sizeof(name), "rev-%llu.conf", (unsigned long long)rev);
	struct stat st;
	int rc = -1;
	if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) {
		snprintf(why, size, "Revision snapshot is missing or is not a regular file");
	} else if (unlinkat(dir, name, 0)) {
		snprintf(why, size, "Cannot delete revision: %s", strerror(errno));
	} else {
		char acl_name[64];
		snprintf(acl_name, sizeof(acl_name), "%s.acl.json", name);
		if (unlinkat(dir, acl_name, 0) && errno != ENOENT) {
			int saved_err = errno;
			(void)fsync(dir);
			snprintf(why, size, "Cannot delete revision ACL snapshot: %s", strerror(saved_err));
		} else {
			unlink_rev_acl_digests(dir, name, NULL);
			if (fsync(dir)) {
				snprintf(why, size, "Revision removed but disk synchronization failed");
			} else {
				rc = 0;
			}
		}
	}
	close(dir);
	if (!rc) cfg_clean_generation_records(&tx);
	return rc;
}

int cfg_save_history_snapshot_protected_acl(const struct lapis_cfg *c,
                                            const struct ctl_svc *services,
                                            const struct lapis_acl_policy *acl_pol,
                                            __u64 rev, const struct rev_meta *meta,
                                            __u64 protected_revision)
{
	if (!config_path[0]) return 0;
	char dst[PATH_MAX];
	if (history_file(dst, sizeof(dst), (unsigned long long)rev)) return -1;
	if (save_config_to_with_acl(dst, c, services, acl_pol, rev, meta)) return -1;
	prune_history(protected_revision);
	return 0;
}

int cfg_save_history_snapshot_protected(const struct lapis_cfg *c,
                                        const struct ctl_svc *services, __u64 rev,
                                        const struct rev_meta *meta, __u64 protected_revision)
{
	return cfg_save_history_snapshot_protected_acl(c, services, &running_acl_policy, rev, meta, protected_revision);
}

int save_history_snapshot(const struct lapis_cfg *c, const struct ctl_svc *services,
                          __u64 rev, const struct rev_meta *meta)
{
	return cfg_save_history_snapshot_protected(c, services, rev, meta, revision);
}

int load_history_entries(struct rev_meta *out, int max)
{
	if (!out || max <= 0) return 0;
	unsigned long long revs[256];
	int n = history_revs(revs, 256);
	if (n <= 0) return 0;
	char dir[PATH_MAX];
	if (history_dir(dir, sizeof(dir))) return 0;
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dfd < 0) return 0;
	int count = 0;
	for (int i = 0; i < n && count < max; i++) {
		char name[48], line[LAPIS_CTL_MAX_LINE], *key, *val, *storage;
		struct stat st;
		snprintf(name, sizeof(name), "rev-%llu.conf", revs[i]);
		FILE *f = cfg_open_config_record(dfd, name, &storage, &st);
		if (!f) continue;
		struct rev_meta m;
		memset(&m, 0, sizeof(m));
		m.rev = revs[i];
		m.mtime_s = (__u64)st.st_mtime;
		snprintf(m.mode, sizeof(m.mode), "%s", "observe");
		int rc;
		while ((rc = cfg_read_config_record(f, line, sizeof(line), &key, &val)) > 0) {
			if (!strcmp(key, "storage_format") || !strcmp(key, "record_crc32")) { rc = -EINVAL; break; }
			if (!strcmp(key, "parent_rev")) {
				if (parse_u64_decimal(val, 0, UINT64_MAX, &m.parent_rev)) { rc = -EINVAL; break; }
			}
			else if (!strcmp(key, "tree_id")) snprintf(m.tree_id, sizeof(m.tree_id), "%.31s", val);
			else if (!strcmp(key, "mode")) {
				if (strcmp(val, "enforce") && strcmp(val, "observe")) { rc = -EINVAL; break; }
				snprintf(m.mode, sizeof(m.mode), "%.15s", val);
			}
			else if (!strcmp(key, "label")) sanitize_rev_label(val, m.label, sizeof(m.label));
		}
		int closed = fclose(f);
		free(storage);
		if (closed || rc < 0) continue;
		if (!m.tree_id[0])
			snprintf(m.tree_id, sizeof(m.tree_id), "%llu", (unsigned long long)m.rev);
		out[count++] = m;
	}
	close(dfd);
	return count;
}

__u64 next_history_rev(__u64 min_rev)
{
	unsigned long long latest;
	int n = history_revs(&latest, 1);
	if (n < 0 || (n > 0 && latest == UINT64_MAX)) return 0;
	__u64 next = min_rev ? min_rev : 1;
	if (n > 0 && latest >= next) next = latest + 1;
	return next;
}

static int tree_id_exists(const struct rev_meta *entries, int n, const char *id)
{
	for (int i = 0; i < n; i++)
		if (!strcmp(entries[i].tree_id, id)) return 1;
	return 0;
}

static int rev_has_child(const struct rev_meta *entries, int n, __u64 parent_rev)
{
	for (int i = 0; i < n; i++)
		if (entries[i].parent_rev == parent_rev) return 1;
	return 0;
}

static int is_digits_only(const char *s)
{
	if (!s || !*s) return 0;
	for (const char *p = s; *p; p++)
		if (*p < '0' || *p > '9') return 0;
	return 1;
}

void compute_next_tree_id(const struct rev_meta *entries, int n,
                          const char *parent_tree_id, __u64 parent_rev,
                          char *out, size_t out_sz)
{
	if (!out || !out_sz) return;
	if (!parent_rev || !parent_tree_id || !parent_tree_id[0]) {
		snprintf(out, out_sz, "1");
		return;
	}
	int has_child = rev_has_child(entries, n, parent_rev);
	if (is_digits_only(parent_tree_id)) {
		char *end = NULL;
		errno = 0;
		unsigned long long trunk = strtoull(parent_tree_id, &end, 10);
		if (!has_child && !errno && end && !*end && trunk < ULLONG_MAX) {
			snprintf(out, out_sz, "%llu", trunk + 1);
			if (!tree_id_exists(entries, n, out)) return;
		}
		for (int i = 0; i < 26; i++) {
			snprintf(out, out_sz, "%s%c", parent_tree_id, 'a' + i);
			if (!tree_id_exists(entries, n, out)) return;
		}
		for (int k = 1; k < 1000; k++) {
			snprintf(out, out_sz, "%s.b%d", parent_tree_id, k);
			if (!tree_id_exists(entries, n, out)) return;
		}
		return;
	}
	if (!has_child) {
		const char *dot = strrchr(parent_tree_id, '.');
		if (dot && is_digits_only(dot + 1)) {
			size_t prefix = (size_t)(dot - parent_tree_id);
			char *end = NULL;
			errno = 0;
			unsigned long long step = strtoull(dot + 1, &end, 10);
			if (!errno && end && !*end && step < ULLONG_MAX)
				snprintf(out, out_sz, "%.*s.%llu", (int)prefix, parent_tree_id, step + 1);
			else
				snprintf(out, out_sz, "%s.2", parent_tree_id);
		} else {
			snprintf(out, out_sz, "%s.2", parent_tree_id);
		}
		if (!tree_id_exists(entries, n, out)) return;
	}
	size_t plen = strlen(parent_tree_id);
	int ended_digit = plen > 0 && parent_tree_id[plen - 1] >= '0' && parent_tree_id[plen - 1] <= '9';
	for (int i = 0; i < 26; i++) {
		snprintf(out, out_sz, ended_digit ? "%s%c" : "%s.%c", parent_tree_id, 'a' + i);
		if (!tree_id_exists(entries, n, out)) return;
	}
	for (int k = 1; k < 1000; k++) {
		snprintf(out, out_sz, "%s.b%d", parent_tree_id, k);
		if (!tree_id_exists(entries, n, out)) return;
	}
}

static int services_equal(const struct ctl_svc *a, const struct ctl_svc *b)
{
	int na = 0, nb = 0;
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++) {
		if (a[i].used) na++;
		if (b[i].used) nb++;
	}
	if (na != nb) return 0;
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++) {
		if (!a[i].used) continue;
		const struct ctl_svc *m = find_service((struct ctl_svc *)b, &a[i].key);
		if (!m || m->ent.role != a[i].ent.role) return 0;
	}
	return 1;
}

static int acl_equal(const struct acl_rule *a, const struct acl_rule *b)
{
	if (a->src != b->src || a->dst != b->dst ||
	    a->src_mask != b->src_mask || a->dst_mask != b->dst_mask ||
	    a->proto != b->proto || a->nports != b->nports)
		return 0;
	for (__u8 i = 0; i < a->nports && i < LAPIS_ACL_INTERVALS; i++)
		if (a->ports[i].first != b->ports[i].first || a->ports[i].last != b->ports[i].last)
			return 0;
	return 1;
}

static int mgmt_equal(const struct lapis_mgmt *a, const struct lapis_mgmt *b)
{
	return a->limit.T_ns == b->limit.T_ns &&
	       a->limit.tau_ns == b->limit.tau_ns &&
	       a->src == b->src && a->dst == b->dst && a->port == b->port;
}

static int tcp_cps_equal(const struct lapis_cfg *a, const struct lapis_cfg *b)
{
	if (a->tcp_cps_count != b->tcp_cps_count) return 0;
	__u32 count = a->tcp_cps_count < LAPIS_TCP_CPS_RULES ? a->tcp_cps_count : LAPIS_TCP_CPS_RULES;
	for (__u32 i = 0; i < count; i++) {
		const struct lapis_tcp_cps *x = &a->tcp_cps[i], *y = &b->tcp_cps[i];
		if (x->limit.T_ns != y->limit.T_ns || x->limit.tau_ns != y->limit.tau_ns ||
		    x->dst != y->dst || x->port != y->port ||
		    x->rate != y->rate || x->burst != y->burst)
			return 0;
	}
	return 1;
}

/* Padding-immune comparison of ACL policies via canonical JSON serialization (A07-11). */
static int acl_policy_equal(const struct lapis_acl_policy *a, const struct lapis_acl_policy *b)
{
	if (a == b) return 1;
	if (!a || !b) return 0;
	char *ja = malloc(LAPIS_ACL_JSON_MAX_BYTES);
	char *jb = malloc(LAPIS_ACL_JSON_MAX_BYTES);
	if (!ja || !jb) {
		free(ja);
		free(jb);
		return 0;
	}
	struct timespec ts = {};
	clock_gettime(CLOCK_MONOTONIC, &ts);
	__u64 now_mono = (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
	int la = acl_policy_to_json_at(a, ja, LAPIS_ACL_JSON_MAX_BYTES, now_mono, 0ULL);
	int lb = acl_policy_to_json_at(b, jb, LAPIS_ACL_JSON_MAX_BYTES, now_mono, 0ULL);
	int eq = (la >= 0 && lb >= 0 && la == lb && memcmp(ja, jb, (size_t)la) == 0);
	free(ja);
	free(jb);
	return eq;
}

static int cfg_policy_equal(const struct lapis_cfg *a, const struct lapis_cfg *b)
{
	if (a->topology != b->topology || a->flags != b->flags || a->window_ns != b->window_ns || a->settle_ns != b->settle_ns ||
	    a->ttl_ver_s != b->ttl_ver_s || a->block0_s != b->block0_s || a->blockmax_s != b->blockmax_s ||
	    a->probation_s != b->probation_s || a->flow_idle_s != b->flow_idle_s ||
	    a->escalate_windows != b->escalate_windows || a->hh_mult != b->hh_mult ||
	    a->protected_ip != b->protected_ip || a->gateway_ip != b->gateway_ip ||
	    a->outside_net != b->outside_net || a->outside_mask != b->outside_mask ||
	    a->inside_net != b->inside_net || a->inside_mask != b->inside_mask ||
	    a->cpu_overload_pps != b->cpu_overload_pps || a->sketch_factor != b->sketch_factor ||
	    !mgmt_equal(&a->mgmt, &b->mgmt) ||
	    !tcp_cps_equal(a, b) ||
	    a->v5_mode != b->v5_mode || a->blind_egress != b->blind_egress ||
	    a->macro_eval_mask != b->macro_eval_mask || a->macro_active_eng != b->macro_active_eng ||
	    a->rebaseline_seq != b->rebaseline_seq ||
	    a->v5_probation_ttl_s != b->v5_probation_ttl_s || a->v5_block_ttl_s != b->v5_block_ttl_s ||
	    a->v5_ver_host_ttl_s != b->v5_ver_host_ttl_s ||
	    a->acl_count != b->acl_count)
		return 0;
	for (int i = 0; i < 3; i++)
		if (a->l3_scale_pm[i] != b->l3_scale_pm[i]) return 0;
	const struct gcra_p *ga[] = {&a->arp_known, &a->dns_unm, &a->icmp_err, &a->icmp_unpaired, &a->ipv4_frag, &a->chal, &a->probation_rl};
	const struct gcra_p *gb[] = {&b->arp_known, &b->dns_unm, &b->icmp_err, &b->icmp_unpaired, &b->ipv4_frag, &b->chal, &b->probation_rl};
	for (int i = 0; i < 7; i++)
		if (ga[i]->T_ns != gb[i]->T_ns || ga[i]->tau_ns != gb[i]->tau_ns) return 0;
	for (int i = 0; i < NBOGON_ALLOW; i++)
		if (a->allow_net[i] != b->allow_net[i] || a->allow_mask[i] != b->allow_mask[i]) return 0;
	for (int i = 0; i < NREFL; i++)
		if (a->refl_port[i] != b->refl_port[i]) return 0;
	for (int k = 0; k < C_N; k++) {
		if (a->floor_pps[k] != b->floor_pps[k] ||
		    a->hh_min_pkts[k] != b->hh_min_pkts[k] || a->l3_rate[k] != b->l3_rate[k] ||
		    a->l4_rate[k] != b->l4_rate[k] || a->reserve_rate[k] != b->reserve_rate[k])
			return 0;
		const struct gcra_p *ca[] = {&a->l1v[k], &a->l1u[k], &a->l2[k], &a->l3[k], &a->l4[k]};
		const struct gcra_p *cb[] = {&b->l1v[k], &b->l1u[k], &b->l2[k], &b->l3[k], &b->l4[k]};
		for (int g = 0; g < 5; g++)
			if (ca[g]->T_ns != cb[g]->T_ns || ca[g]->tau_ns != cb[g]->tau_ns) return 0;
	}
	for (unsigned i = 0; i < a->acl_count && i < LAPIS_ACL_MAX; i++)
		if (!acl_equal(&a->acl[i], &b->acl[i])) return 0;
	return 1;
}

int candidate_policy_dirty(void)
{
	return candidate_label[0] || candidate_base_rev != revision ||
	       !cfg_policy_equal(candidate_cfg, running_cfg) ||
	       !services_equal(candidate_services, running_services) ||
	       !acl_policy_equal(&candidate_acl_policy, &running_acl_policy);
}

int cfg_matches_saved_rev(__u64 rev, const struct lapis_cfg *cfg,
                          const struct ctl_svc *svcs)
{
	char path[PATH_MAX];
	if (!rev || !config_path[0] || history_file(path, sizeof(path), (unsigned long long)rev))
		return 0;
	struct lapis_cfg saved = *cfg;
	saved.acl_count = 0;
	memset(saved.acl, 0, sizeof(saved.acl));
	/* Heap-allocate saved_svcs so cfg_matches_saved_rev is reentrant (A07-11). */
	struct ctl_svc *saved_svcs = calloc(LAPIS_CTL_MAX_SERVICES, sizeof(*saved_svcs));
	if (!saved_svcs) return 0;
	__u64 f_rev = 0;
	struct rev_meta meta;
	int present = 0;
	int loaded = (!load_config_file(path, &saved, saved_svcs, &f_rev, &meta, &present) && present);
	int matched = loaded && cfg_policy_equal(cfg, &saved) && services_equal(svcs, saved_svcs);
	free(saved_svcs);
	if (!matched) return 0;
	/* Also compare companion ACL policy snapshot against candidate_acl_policy. */
	struct lapis_acl_policy *saved_acl = calloc(1, sizeof(*saved_acl));
	if (!saved_acl) return 0;
	acl_policy_init(saved_acl);
	char acl_path[PATH_MAX];
	int acl_present = 0;
	int acl_ok = 1;
	if (acl_policy_path_for_config(path, acl_path, sizeof(acl_path)) ||
	    acl_policy_load_file(acl_path, saved_acl, &acl_present, NULL, 0) < 0)
		acl_ok = 0;
	int eq = acl_ok && acl_policy_equal(&candidate_acl_policy, saved_acl);
	free(saved_acl);
	return eq;
}

static int append_json_escaped(char *out, size_t size, size_t *used, const char *s)
{
	if (!out || !used || *used + 2 >= size) return -1;
	size_t pos = *used;
	out[pos++] = '"';
	for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
		if (*p == '"' || *p == '\\') {
			if (pos + 3 >= size) return -1;
			out[pos++] = '\\';
			out[pos++] = (char)*p;
		} else if (*p >= 0x20 && *p != 0x7f) {
			if (pos + 2 >= size) return -1;
			out[pos++] = (char)*p;
		}
	}
	out[pos++] = '"';
	out[pos] = '\0';
	*used = pos;
	return 0;
}

void format_history_json(char *out, size_t size)
{
	if (!out || size < 4) return;
	struct rev_meta entries[LAPIS_HISTORY_MAX];
	int n = load_history_entries(entries, LAPIS_HISTORY_MAX);
	unsigned long long newest = 0;
	if (history_revs(&newest, 1) != 1) newest = 0;
	const char *base_tree = running_tree_id[0] ? running_tree_id : "1";
	for (int i = 0; i < n; i++) {
		if (entries[i].rev == candidate_base_rev) {
			base_tree = entries[i].tree_id;
			break;
		}
	}
	/* Reserve 3 bytes for the closing "]}\n". */
	size_t cap = size - 3, used = 0;
	out[0] = '\0';
	if (lapis_appendf(out, cap, &used, NULL, "OK {\"current_revision\":%llu,\"current_tree_id\":",
	                  (unsigned long long)revision) ||
	    append_json_escaped(out, cap, &used, running_tree_id[0] ? running_tree_id : "1") ||
	    lapis_appendf(out, cap, &used, NULL, ",\"candidate_base_revision\":%llu,\"candidate_base_tree_id\":",
	                  (unsigned long long)candidate_base_rev) ||
	    append_json_escaped(out, cap, &used, base_tree) ||
	    lapis_appendf(out, cap, &used, NULL, ",\"retention_limit\":%u,\"revisions\":[",
	                  (unsigned)LAPIS_HISTORY_MAX)) {
		snprintf(out, size, "ERR history response truncated\n");
		return;
	}
	for (int i = 0; i < n; i++) {
		size_t mark = used;
		if ((i > 0 && lapis_appendf(out, cap, &used, NULL, ",")) ||
		    lapis_appendf(out, cap, &used, NULL,
		                  "{\"rev\":%llu,\"parent_rev\":%llu,\"mtime\":%llu,\"tree_id\":",
		                  (unsigned long long)entries[i].rev,
		                  (unsigned long long)entries[i].parent_rev,
		                  (unsigned long long)entries[i].mtime_s) ||
		    append_json_escaped(out, cap, &used, entries[i].tree_id) ||
		    lapis_appendf(out, cap, &used, NULL, ",\"mode\":") ||
		    append_json_escaped(out, cap, &used, entries[i].mode) ||
		    lapis_appendf(out, cap, &used, NULL, ",\"label\":") ||
		    append_json_escaped(out, cap, &used, entries[i].label) ||
		    lapis_appendf(out, cap, &used, NULL, ",\"deletable\":%s}",
		                  history_revision_deletable(entries[i].rev, newest) ? "true" : "false")) {
			used = mark;
			out[used] = '\0';
			break;
		}
	}
	snprintf(out + used, size - used, "]}\n");
}

void list_history(char *out, size_t size)
{
	if (!out || size < 2) return;
	struct rev_meta entries[LAPIS_HISTORY_MAX];
	int n = load_history_entries(entries, LAPIS_HISTORY_MAX);
	size_t cap = size - 1, used = 0;
	out[0] = '\0';
	(void)lapis_appendf(out, cap, &used, NULL, "OK revisions=");
	for (int i = 0; i < n; i++) {
		size_t mark = used;
		if (lapis_appendf(out, cap, &used, NULL, "%s%llu:%llu:%s", used > 13 ? "," : "",
		                  (unsigned long long)entries[i].rev,
		                  (unsigned long long)entries[i].mtime_s, entries[i].mode)) {
			used = mark;
			break;
		}
	}
	snprintf(out + used, size - used, "\n");
}

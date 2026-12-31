#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/membarrier.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "cfg_internal.h"
#include "acl_dynamic.h"
#include "acl_policy_json.h"
#include "lapis/userspace/bundle.h"
#include "netif_xdp.h"

static __u64 saturating_add_u64(__u64 a, __u64 b)
{
	return (UINT64_MAX - a < b) ? UINT64_MAX : a + b;
}

static void record_slot_switch(void)
{
	__atomic_store_n(&g_last_switch_mono_ns, mono_ns(), __ATOMIC_RELEASE);
}

/* Fill buffer via getrandom() with EINTR retry and non-zero verification (A07-6, A17-8). */
static int fill_random_nonzero(void *buf, size_t len)
{
	unsigned char *p = (unsigned char *)buf;
	for (int attempt = 0; attempt < 2; attempt++) {
		size_t off = 0;
		while (off < len) {
			ssize_t n = getrandom(p + off, len - off, 0);
			if (n < 0) {
				if (errno == EINTR) continue;
				return -1;
			}
			if (n == 0) {
				errno = EIO;
				return -1;
			}
			off += (size_t)n;
		}
		unsigned char nonzero = 0;
		for (size_t i = 0; i < len; i++) nonzero |= p[i];
		if (nonzero) return 0;
	}
	errno = EIO;
	return -1;
}

static int generation_file(char *path, size_t len, __u64 gen, const char *suffix)
{
	int n = snprintf(path, len, "%s.staging-%llu.%s", config_path,
	                 (unsigned long long)gen, suffix);
	return n < 0 || (size_t)n >= len ? -1 : 0;
}

static int read_generation_ref(int dir, const char *name, __u64 *gen, int allow_missing)
{
	*gen = 0;
	char *storage;
	FILE *file = cfg_open_config_record(dir, name, &storage, NULL);
	if (!file) return allow_missing && errno == ENOENT ? 0 : -1;
	char line[LAPIS_CTL_MAX_LINE], *key, *value;
	int rc;
	while ((rc = cfg_read_config_record(file, line, sizeof(line), &key, &value)) > 0) {
		if (!strcmp(key, "storage_format") || !strcmp(key, "record_crc32")) { rc = -EINVAL; break; }
		if (!strcmp(key, "bundle_gen_id") && parse_u64_decimal(value, 1, LAPIS_GEN_MAX, gen)) {
			rc = -EINVAL;
			break;
		}
	}
	int closed = fclose(file);
	free(storage);
	return closed || rc < 0 ? -1 : 0;
}

/* Before creating another candidate, remove only files owned by this journal.
 * A generation may still be needed by a kernel route or the persisted config. */
/* B19: Serialize staging directory pruning vs commit_writer/stage_generation_policy I/O
 * and protect newly written staging generations before ADMIN_ARM_TX publishes them.
 * Lock order (always): staging_fs_mu -> cleanup_worker.mu. */
static pthread_mutex_t staging_fs_mu = PTHREAD_MUTEX_INITIALIZER;
static __u64 protected_staging_gen;

/* Caller must hold staging_fs_mu. */
static int prune_generation_records(const struct lapis_tx_ctrl *tx, __u64 running_gen)
{
	char parent[PATH_MAX], prefix[PATH_MAX];
	const char *slash = strrchr(config_path, '/');
	const char *base = slash ? slash + 1 : config_path;
	if (snprintf(prefix, sizeof(prefix), "%s.staging-", base) >= (int)sizeof(prefix)) return -1;
	if (!slash) strcpy(parent, ".");
	else if (slash == config_path) strcpy(parent, "/");
	else {
		size_t plen = (size_t)(slash - config_path);
		while (plen > 1 && config_path[plen - 1] == '/') plen--;
		if (plen >= sizeof(parent)) { errno = ENAMETOOLONG; return -1; }
		memcpy(parent, config_path, plen);
		parent[plen] = '\0';
	}
	/* A07-4: Open directory with O_NOFOLLOW + fdopendir(). */
	int dfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dfd < 0) return errno == ENOENT ? 0 : -1;
	DIR *dir = fdopendir(dfd);
	if (!dir) {
		int saved = errno;
		close(dfd);
		errno = saved;
		return -1;
	}
	__u64 disk_gen;
	int rc = read_generation_ref(dfd, base, &disk_gen, 1);
	int changed = 0;
	while (!rc) {
		errno = 0;
		struct dirent *item = readdir(dir);
		if (!item) { rc = errno ? -1 : 0; break; }
		__u64 gen;
		const char *suffix;
		if (!cfg_numbered_file(item->d_name, prefix, &gen, &suffix) || gen > LAPIS_GEN_MAX) continue;
		if (!strncmp(suffix, ".conf", 5)) suffix += 5;
		else continue;
		if (!strncmp(suffix, ".acl.json", 9)) {
			suffix += 9;
		} else if (!strncmp(suffix, ".acl.", 5)) {
			const char *h = suffix + 5;
			int hex_ok = 1;
			for (size_t hi = 0; hi < 16; hi++) {
				char ch = h[hi];
				if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) { hex_ok = 0; break; }
			}
			if (!hex_ok || strncmp(h + 16, ".json", 5)) continue;
			suffix = h + 21;
		}
		int temp = strncmp(suffix, ".tmp.", 5) == 0 && strlen(suffix + 5) == 6 &&
		           strspn(suffix + 5, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == 6;
		if (*suffix && !temp) continue;
		if (!temp && (gen == disk_gen || gen == running_gen ||
		    (protected_staging_gen && gen == protected_staging_gen) ||
		    gen == tx->fallback_gen_id ||
		    (tx->state != TX_EXPIRED && gen == tx->active_gen_id))) continue;
		struct stat st;
		/* A07-5: Treat concurrent ENOENT as non-fatal. */
		if (fstatat(dfd, item->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
			if (errno == ENOENT) continue;
			rc = -1;
			break;
		}
		if (!S_ISREG(st.st_mode)) continue;
		if (unlinkat(dfd, item->d_name, 0)) {
			if (errno == ENOENT) continue;
			rc = -1;
			break;
		}
		changed = 1;
	}
	if (changed && fsync(dfd)) rc = -1;
	closedir(dir);
	return rc;
}

static int save_generation(const struct lapis_gen_bundle *bundle, const struct ctl_svc *services,
                           const struct lapis_acl_policy *acl_pol,
                           const struct rev_meta *meta, const struct lapis_cfg *desired_cfg)
{
	if (!config_path[0]) return 0;
	char path[PATH_MAX];
	if (generation_file(path, sizeof(path), bundle->gen_id, "conf")) return -1;
	return save_config_to_with_acl(path, desired_cfg, services, acl_pol, meta->rev, meta);
}

/* Saturating CLOCK_REALTIME -> microsecond generation ID conversion (A07-8, D10). */
static __u64 next_generation(__u64 base)
{
	if (base >= LAPIS_GEN_MAX) { errno = EOVERFLOW; return 0; }
	struct timespec now;
	if (clock_gettime(CLOCK_REALTIME, &now)) return 0;
	__u64 gen = 0;
	if (now.tv_sec > 0 && now.tv_nsec >= 0) {
		__u64 sec = (__u64)now.tv_sec;
		__u64 usec = (__u64)(now.tv_nsec / 1000L);
		if (usec >= 1000000ULL) usec = 999999ULL;
		if (sec > (LAPIS_GEN_MAX - usec) / 1000000ULL)
			gen = LAPIS_GEN_MAX;
		else
			gen = sec * 1000000ULL + usec;
	}
	if (gen <= base) gen = base + 1;
	while (config_path[0] && gen && gen <= LAPIS_GEN_MAX) {
		char path[PATH_MAX];
		struct stat st;
		if (generation_file(path, sizeof(path), gen, "conf")) { errno = ENAMETOOLONG; return 0; }
		if (lstat(path, &st)) {
			if (errno != ENOENT) return 0;
			break;
		}
		if (gen == LAPIS_GEN_MAX) { errno = EOVERFLOW; return 0; }
		gen++;
	}
	if (!gen || gen > LAPIS_GEN_MAX) { errno = EOVERFLOW; return 0; }
	return gen;
}

static int prepare_bundle(struct lapis_gen_bundle *b, __u64 gen, const struct lapis_cfg *cfg,
                          const struct ctl_svc *services)
{
	memset(b, 0, sizeof(*b));
	b->gen_id = gen;
	b->schema_hash = LAPIS_SCHEMA_HASH;
	b->cfg = *cfg;
	cfg_prepare_slices(&b->cfg);
	b->cfg.service_count = 0;
	memset(b->cfg.services, 0, sizeof(b->cfg.services));
	for (unsigned i = 0; i < LAPIS_CTL_MAX_SERVICES; i++)
		if (services[i].used && cfg_add_service(&b->cfg, &services[i].key, services[i].ent.role))
			return -1;
	return 0;
}

int generation_command(enum lapis_admin_cmd cmd, const struct lapis_admin_tx *req)
{
	if (cmd == ADMIN_ARM_TX && micro_src_policy_fd >= 0 && running_cfg &&
	    running_cfg->detection_mode == DETECT_MODE_SHADOW) {
		struct lapis_gen_bundle next;
		if (lapis_bundle_read(bundle_fd, req->slot, &next)) return -errno;
		if (next.cfg.detection_mode == DETECT_MODE_TWOTIER) {
			/* Each deletion restarts at the first key. The dataplane also
			 * ignores shadow entries published by an in-flight timer. */
			for (unsigned i = 0; i < 32768U; i++) {
				__u32 ip;
				if (bpf_map_get_next_key(micro_src_policy_fd, NULL, &ip)) {
					if (errno != ENOENT) return -errno;
					break;
				}
				if (bpf_map_delete_elem(micro_src_policy_fd, &ip) && errno != ENOENT)
					return -errno;
			}
		}
	}
	return lapis_tx_command(bpf_program__fd(g_adm_prog), cmd, req);
}

int generation_status(struct lapis_tx_ctrl *tx)
{
	return lapis_tx_read(tx_fd, tx);
}

/* Wait out any concurrent XDP reader that may still hold an excluded slot index
 * before overwriting that slot in flat 2-slot cfg_bundles / per-slot arrays. */
#define LAPIS_RCU_COOLDOWN_NS 20000000ULL

static int sync_excluded_slot(int attached)
{
	if (!attached) return 0;
	/* Enforce explicit RCU quiescent cooldown barrier against last_switch_mono_ns.
	 * Note: MEMBARRIER_CMD_GLOBAL only synchronizes userspace threads and does NOT
	 * wait for kernel XDP/TC softirq RCU readers, so always honor the cooldown wait. */
	__u64 rem = LAPIS_RCU_COOLDOWN_NS;
	__u64 last_switch = __atomic_load_n(&g_last_switch_mono_ns, __ATOMIC_ACQUIRE);
	if (last_switch) {
		__u64 now = mono_ns();
		if (now >= last_switch) {
			__u64 elapsed = now - last_switch;
			rem = elapsed < LAPIS_RCU_COOLDOWN_NS ? (LAPIS_RCU_COOLDOWN_NS - elapsed) : 0ULL;
		}
	}
	if (rem > 0) {
		struct timespec cd = { .tv_sec = (time_t)(rem / L_NS), .tv_nsec = (long)(rem % L_NS) };
		while (nanosleep(&cd, &cd) && errno == EINTR) {}
	}
	if (syscall(SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0) && errno != ENOSYS && errno != EPERM)
		return -1;
	return 0;
}

static int stage_acl_for_slot(const struct lapis_cfg *cfg,
                              const struct lapis_acl_policy *pol,
                              __u32 target_slot,
                              struct lapis_acl_rule_origin *origins_out,
                              __u32 *rcnt_out)
{
	struct lapis_acl_compiled *comp = calloc(1, sizeof(*comp));
	if (!comp) return -ENOMEM;
	char err[256] = "";
	int rc = acl_compile(cfg, pol, comp, err, sizeof(err));
	if (rc) {
		free(comp);
		return rc;
	}

	/* Synchronize current active_sched_mask under acl_sched_lock (ADR-06/§3.2). */
	pthread_mutex_lock(&acl_sched_lock);
	if (comp->bmp_bank)
		comp->bmp_bank[LAPIS_ACL_BMP_SCHED_OFF] = acl_active_sched_mask;
	pthread_mutex_unlock(&acl_sched_lock);

	/* Replay live RADIUS / dynamic EP sessions into target_slot under acl_ep_lock.
	 * CTRL-AUD-01: Do not mutate/compact acl_dyn_ep4[] here; leave active-slot BPF
	 * eviction + compaction atomic to acl_dynamic_tick() in case staging rolls back. */
	__u64 now = boot_ns();
	pthread_mutex_lock(&acl_ep_lock);
	for (__u32 i = 0; i < acl_dyn_ep4_count && i < LAPIS_ACL_DYN_EP_MAX; i++) {
		if (acl_dyn_ep4[i].val.exp_ns && now >= acl_dyn_ep4[i].val.exp_ns)
			continue;
		if (!rc)
			rc = acl_compiled_merge_ep4(comp, &acl_dyn_ep4[i].key, &acl_dyn_ep4[i].val);
	}
	/* Re-propagate parent CIDR endpoint masks so dynamic /32 entries inherit static /24 parents. */
	acl_compiled_propagate_ep_v4(comp);
	unsigned ncpu = policy_maps.ncpu ? policy_maps.ncpu : (g_ncpu > 0 ? (unsigned)g_ncpu : 1U);
	if (!rc) rc = acl_writer_stage_slot(&acl_map_fds, target_slot, comp, ncpu);
	pthread_mutex_unlock(&acl_ep_lock);

	/* Re-apply live schedule mask after bmp_pool memcpy so concurrent SET acl sched-mask cannot be clobbered. */
	if (!rc) {
		pthread_mutex_lock(&acl_sched_lock);
		(void)acl_writer_set_sched_mask(&acl_map_fds, acl_active_sched_mask);
		pthread_mutex_unlock(&acl_sched_lock);
	}

	if (!rc && comp->rule_count > LAPIS_ACL_MAX_RULES) {
		rc = -E2BIG;
	} else if (!rc && origins_out && rcnt_out) {
		*rcnt_out = comp->rule_count;
		if (comp->rule_count)
			memcpy(origins_out, comp->origins, comp->rule_count * sizeof(comp->origins[0]));
	}
	acl_compiled_free(comp);
	free(comp);
	return rc;
}

/* The main loop owns this payload until pthread_create and regains it after
 * join. The worker uses captured map FDs and writes only the excluded slot. */
static struct {
	int active;
	pthread_t thread;
	_Atomic int done, error;
	struct lapis_cfg cfg, old_cfg;
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES], old_services[LAPIS_CTL_MAX_SERVICES];
	struct rev_meta meta, old_meta;
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle bundle;
	struct lapis_acl_policy acl_policy, old_acl_policy;
	struct lapis_acl_rule_origin acl_origins[LAPIS_ACL_MAX_RULES];
	__u32 acl_rule_count;
	struct lapis_policy_maps maps;
	int outer, control, attached, stage_error;
	enum trial_history history;
	__u32 slot;
} commit_writer;

static int confirmation_writer_active(void);

int cfg_commit_writer_active(void)
{
	return commit_writer.active;
}

/* D09 + B19: Coalesced background cleanup worker synchronized with commit_writer via
 * staging_fs_mu and inhibit flag so active .tmp/.staging files are never unlinked. */
static struct {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	pthread_t thread;
	int started;
	int stop;
	int pending;
	int inhibit;
	struct lapis_tx_ctrl tx;
	__u64 running_gen;
	_Atomic int last_error;
} cleanup_worker = {
	.mu = PTHREAD_MUTEX_INITIALIZER,
	.cv = PTHREAD_COND_INITIALIZER,
};

static void commit_writer_clear_active(void)
{
	commit_writer.active = 0;
	pthread_mutex_lock(&cleanup_worker.mu);
	cleanup_worker.inhibit = 0;
	pthread_cond_signal(&cleanup_worker.cv);
	pthread_mutex_unlock(&cleanup_worker.mu);
}

static void *cleanup_worker_main(void *unused)
{
	(void)unused;
	for (;;) {
		struct lapis_tx_ctrl tx;
		__u64 running_gen;
		pthread_mutex_lock(&cleanup_worker.mu);
		while ((!cleanup_worker.pending || cleanup_worker.inhibit) && !cleanup_worker.stop)
			pthread_cond_wait(&cleanup_worker.cv, &cleanup_worker.mu);
		if (cleanup_worker.stop) {
			pthread_mutex_unlock(&cleanup_worker.mu);
			break;
		}
		tx = cleanup_worker.tx;
		running_gen = cleanup_worker.running_gen;
		cleanup_worker.pending = 0;
		pthread_mutex_unlock(&cleanup_worker.mu);

		pthread_mutex_lock(&staging_fs_mu);
		pthread_mutex_lock(&cleanup_worker.mu);
		int skip = cleanup_worker.inhibit || cleanup_worker.stop;
		pthread_mutex_unlock(&cleanup_worker.mu);
		if (!skip && config_path[0]) {
			if (prune_generation_records(&tx, running_gen))
				atomic_store(&cleanup_worker.last_error, errno ? errno : EIO);
			else
				atomic_store(&cleanup_worker.last_error, 0);
		}
		pthread_mutex_unlock(&staging_fs_mu);
	}
	return NULL;
}

void cfg_clean_generation_records(const struct lapis_tx_ctrl *tx)
{
	/* A07-2 / B19: Never prune staging temp files while commit_writer is actively writing. */
	if (commit_writer.active || !config_path[0]) return;
	pthread_mutex_lock(&staging_fs_mu);
	pthread_mutex_lock(&cleanup_worker.mu);
	int skip = cleanup_worker.inhibit || commit_writer.active;
	pthread_mutex_unlock(&cleanup_worker.mu);
	int rc = 0;
	if (!skip)
		rc = prune_generation_records(tx, bundle_gen);
	pthread_mutex_unlock(&staging_fs_mu);
	if (rc)
		fprintf(stderr, "could not prune obsolete LAPIS generation records\n");
}

void cfg_clean_generation_records_async(const struct lapis_tx_ctrl *tx)
{
	if (!tx || !config_path[0] || commit_writer.active) return;
	pthread_mutex_lock(&cleanup_worker.mu);
	if (cleanup_worker.inhibit) {
		pthread_mutex_unlock(&cleanup_worker.mu);
		return;
	}
	if (!cleanup_worker.started) {
		cleanup_worker.stop = 0;
		if (pthread_create(&cleanup_worker.thread, NULL, cleanup_worker_main, NULL) == 0) {
			cleanup_worker.started = 1;
		} else {
			pthread_mutex_unlock(&cleanup_worker.mu);
			return;
		}
	}
	cleanup_worker.tx = *tx;
	cleanup_worker.running_gen = bundle_gen;
	cleanup_worker.pending = 1;
	pthread_cond_signal(&cleanup_worker.cv);
	pthread_mutex_unlock(&cleanup_worker.mu);
}

int stop_cleanup_worker(unsigned timeout_ms)
{
	pthread_mutex_lock(&cleanup_worker.mu);
	if (!cleanup_worker.started) {
		pthread_mutex_unlock(&cleanup_worker.mu);
		return 0;
	}
	cleanup_worker.stop = 1;
	pthread_cond_signal(&cleanup_worker.cv);
	pthread_mutex_unlock(&cleanup_worker.mu);
	__u64 deadline = saturating_add_u64(mono_ns(), (__u64)timeout_ms * 1000000ULL);
	for (;;) {
		int rc = pthread_tryjoin_np(cleanup_worker.thread, NULL);
		if (!rc) {
			cleanup_worker.started = 0;
			return 0;
		}
		if (rc != EBUSY) {
			cleanup_worker.started = 0;
			errno = rc;
			return -1;
		}
		if (mono_ns() >= deadline) break;
		struct timespec delay = {.tv_nsec = 1000000};
		nanosleep(&delay, NULL);
	}
	errno = ETIMEDOUT;
	return -1;
}

int stage_generation_policy(const struct lapis_cfg *cfg, const struct ctl_svc *services,
                            const struct lapis_acl_policy *acl_pol,
                            struct rev_meta *meta, struct lapis_admin_tx *req, int passive)
{
	/* A07-2: Reject staging while async commit_writer is active. */
	if (confirm_pending || commit_writer.active || confirmation_writer_active()) return -EBUSY;
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx)) return -1;
	if (tx.state == TX_PENDING) return -EBUSY;
	__u32 slot = lapis_staging_slot(&tx);
	if (slot >= LAPIS_BUNDLE_SLOTS) return -EPROTO;
	struct lapis_gen_bundle b;
	const struct lapis_acl_policy *eff_acl = acl_pol ? acl_pol : &running_acl_policy;
	pthread_mutex_lock(&staging_fs_mu);
	pthread_mutex_lock(&cleanup_worker.mu);
	cleanup_worker.pending = 0;
	pthread_mutex_unlock(&cleanup_worker.mu);
	protected_staging_gen = 0;
	if (config_path[0] && prune_generation_records(&tx, bundle_gen))
		fprintf(stderr, "could not prune obsolete LAPIS generation records\n");
	__u64 gen = next_generation(tx.active_gen_id);
	if (!gen) {
		int err = errno ? errno : EOVERFLOW;
		pthread_mutex_unlock(&staging_fs_mu);
		return -err;
	}
	meta->bundle_gen = gen;
	int prep_rc = prepare_bundle(&b, gen, cfg, services);
	if (!prep_rc) {
		/* A07-6: Ensure F_PASSIVE never leaks into an active staged bundle. */
		if (passive) b.cfg.flags = (b.cfg.flags & ~F_ENFORCE) | F_PASSIVE;
		else b.cfg.flags &= ~F_PASSIVE;
		protected_staging_gen = gen;
		prep_rc = save_generation(&b, services, eff_acl, meta, cfg);
		if (prep_rc) protected_staging_gen = 0;
	}
	pthread_mutex_unlock(&staging_fs_mu);
	if (prep_rc ||
	    sync_excluded_slot(g_xdp_attached) ||
	    lapis_stage_generation(bundle_fd, &policy_maps, lapis_active_slot(&tx), slot, &b) ||
	    stage_acl_for_slot(&b.cfg, eff_acl, slot,
	                       staged_acl_origins, &staged_acl_rule_count)) return -1;
	*req = (struct lapis_admin_tx){.tx_id = gen, .gen_id = gen, .slot = slot};
	return 0;
}

int stage_generation(const struct lapis_cfg *cfg, const struct ctl_svc *services,
                     struct rev_meta *meta, struct lapis_admin_tx *req)
{
	const struct lapis_acl_policy *pol = (cfg == running_cfg) ? &running_acl_policy : &candidate_acl_policy;
	return stage_generation_policy(cfg, services, pol, meta, req, 0);
}

static int commit_route_matches(const struct lapis_tx_ctrl *tx)
{
	const struct lapis_tx_ctrl *base = &commit_writer.tx;
	return tx->state != TX_PENDING && tx->state == base->state && tx->tx_id == base->tx_id &&
	       tx->active_gen_id == base->active_gen_id && tx->fallback_gen_id == base->fallback_gen_id &&
	       tx->cur_slot == base->cur_slot && tx->fallback_slot == base->fallback_slot &&
	       tx->retired_slot == base->retired_slot && tx->route == base->route;
}

static int stage_commit_slot(void)
{
	struct lapis_tx_ctrl tx;
	if (lapis_tx_read(commit_writer.control, &tx) || !commit_route_matches(&tx))
		return ESTALE;
	__u32 slot = lapis_staging_slot(&tx);
	if (slot >= LAPIS_BUNDLE_SLOTS) return EPROTO;
	if (sync_excluded_slot(commit_writer.attached))
		return errno ? errno : EIO;
	int rc = lapis_stage_generation(commit_writer.outer, &commit_writer.maps, lapis_active_slot(&tx),
	                                slot, &commit_writer.bundle);
	if (!rc) rc = stage_acl_for_slot(&commit_writer.bundle.cfg, &commit_writer.acl_policy, slot,
	                                 commit_writer.acl_origins, &commit_writer.acl_rule_count);
	if (rc) return rc < -1 ? -rc : errno ? errno : EIO;
	commit_writer.slot = slot;
	return 0;
}

static void *write_commit_journal(void *unused)
{
	(void)unused;
	errno = 0;
	int rc = 0;
	pthread_mutex_lock(&staging_fs_mu);
	protected_staging_gen = 0;
	if (config_path[0]) {
		/* Pruning is best effort, as on the synchronous startup path. */
		(void)prune_generation_records(&commit_writer.tx, commit_writer.old_meta.bundle_gen);
		if (commit_writer.history != HISTORY_SKIP && !history_has_valid_snapshot(commit_writer.old_meta.rev))
			rc = cfg_save_history_snapshot_protected_acl(&commit_writer.old_cfg, commit_writer.old_services,
			        &commit_writer.old_acl_policy, commit_writer.old_meta.rev,
			        &commit_writer.old_meta, commit_writer.old_meta.rev);
	}
	__u64 gen = rc ? 0 : next_generation(commit_writer.tx.active_gen_id);
	if (!rc && !gen) { if (!errno) errno = EOVERFLOW; rc = -1; }
	commit_writer.meta.bundle_gen = gen;
	if (!rc) {
		rc = prepare_bundle(&commit_writer.bundle, gen, &commit_writer.cfg, commit_writer.services);
		if (!rc) commit_writer.bundle.cfg.flags &= ~F_PASSIVE;
	}
	if (!rc) {
		protected_staging_gen = gen;
		rc = save_generation(&commit_writer.bundle, commit_writer.services,
		                     &commit_writer.acl_policy,
		                     &commit_writer.meta, &commit_writer.cfg);
		if (rc) protected_staging_gen = 0;
	}
	pthread_mutex_unlock(&staging_fs_mu);
	int error = rc ? (errno ? errno : EIO) : 0;
	cfg_set_persistence_errno(error);
	atomic_store(&commit_writer.error, error);
	if (!error) commit_writer.stage_error = stage_commit_slot();
	atomic_store_explicit(&commit_writer.done, 1, memory_order_release);
	return NULL;
}

int begin_commit_generation(const struct lapis_cfg *cfg, const struct rev_meta *meta,
                            enum trial_history history)
{
	if (commit_writer.active || confirm_pending || confirmation_writer_active()) { errno = EBUSY; return -1; }
	if (generation_status(&commit_writer.tx) || commit_writer.tx.state == TX_PENDING) {
		errno = EBUSY; return -1;
	}
	commit_writer.cfg = *cfg;
	commit_writer.old_cfg = *running_cfg;
	commit_writer.acl_policy = (history == HISTORY_SKIP) ? running_acl_policy : candidate_acl_policy;
	commit_writer.old_acl_policy = running_acl_policy;
	commit_writer.acl_rule_count = 0;
	memcpy(commit_writer.services, candidate_services, sizeof(candidate_services));
	memcpy(commit_writer.old_services, running_services, sizeof(running_services));
	commit_writer.meta = *meta;
	commit_writer.old_meta = cfg_running_meta();
	commit_writer.history = history;
	commit_writer.maps = policy_maps;
	commit_writer.outer = bundle_fd;
	commit_writer.control = tx_fd;
	commit_writer.attached = g_xdp_attached;
	commit_writer.stage_error = 0;
	atomic_store(&commit_writer.done, 0);
	atomic_store(&commit_writer.error, 0);
	pthread_mutex_lock(&cleanup_worker.mu);
	cleanup_worker.inhibit = 1;
	cleanup_worker.pending = 0;
	pthread_mutex_unlock(&cleanup_worker.mu);
	int rc = pthread_create(&commit_writer.thread, NULL, write_commit_journal, NULL);
	if (rc) {
		commit_writer_clear_active();
		errno = rc;
		return -1;
	}
	commit_writer.active = 1;
	return 0;
}

int poll_commit_generation(void)
{
	if (!commit_writer.active) { errno = EINVAL; return -1; }
	if (!atomic_load_explicit(&commit_writer.done, memory_order_acquire)) return 1;
	int rc = pthread_tryjoin_np(commit_writer.thread, NULL);
	if (rc == EBUSY) return 1;
	commit_writer_clear_active();
	if (rc) { errno = rc; return -1; }
	if (atomic_load(&commit_writer.error)) { errno = atomic_load(&commit_writer.error); return -1; }
	return 0;
}

int publish_commit_generation(struct rev_meta *meta, struct lapis_admin_tx *req)
{
	if (commit_writer.active || !atomic_load_explicit(&commit_writer.done, memory_order_acquire) ||
	    atomic_load(&commit_writer.error)) { errno = EBUSY; return -1; }
	if (commit_writer.stage_error) { errno = commit_writer.stage_error; return -1; }
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx) || !commit_route_matches(&tx) ||
	    commit_writer.slot != lapis_staging_slot(&tx)) {
		errno = ESTALE; return -1;
	}
	*meta = commit_writer.meta;
	staged_acl_rule_count = commit_writer.acl_rule_count <= LAPIS_ACL_MAX_RULES ?
	                        commit_writer.acl_rule_count : LAPIS_ACL_MAX_RULES;
	if (staged_acl_rule_count)
		memcpy(staged_acl_origins, commit_writer.acl_origins,
		       staged_acl_rule_count * sizeof(staged_acl_origins[0]));
	__u64 gen = meta->bundle_gen;
	*req = (struct lapis_admin_tx){.tx_id = gen, .gen_id = gen, .slot = commit_writer.slot};
	return 0;
}

int stop_commit_writer(unsigned timeout_ms)
{
	if (!commit_writer.active) return 0;
	__u64 deadline = saturating_add_u64(mono_ns(), (__u64)timeout_ms * 1000000ULL);
	for (;;) {
		/* A07-7: Deterministic pthread_join once worker signals done. */
		if (atomic_load_explicit(&commit_writer.done, memory_order_acquire)) {
			int rc = pthread_join(commit_writer.thread, NULL);
			commit_writer_clear_active();
			if (rc) { errno = rc; return -1; }
			return 0;
		}
		int rc = pthread_tryjoin_np(commit_writer.thread, NULL);
		if (!rc) {
			commit_writer_clear_active();
			return 0;
		}
		if (rc != EBUSY) {
			commit_writer_clear_active();
			errno = rc;
			return -1;
		}
		if (mono_ns() >= deadline) break;
		struct timespec delay = {.tv_nsec = 1000000};
		nanosleep(&delay, NULL);
	}
	if (atomic_load_explicit(&commit_writer.done, memory_order_acquire)) {
		int rc = pthread_join(commit_writer.thread, NULL);
		commit_writer_clear_active();
		if (rc) { errno = rc; return -1; }
		return 0;
	}
	errno = ETIMEDOUT;
	return -1;
}

int persist_generation(int snapshot)
{
	if (config_path[0]) {
		if (save_config(running_cfg, running_services)) {
			int err = errno ? errno : EIO;
			cfg_set_persistence_errno(err);
			errno = err;
			return -1;
		}
		cfg_set_persistence_errno(0);
	}
	__u32 zero = 0;
	struct lapis_runtime_meta rmeta;
	if (bpf_map_lookup_elem(meta_fd, &zero, &rmeta)) return -1;
	rmeta.active_gen_id = bundle_gen;
	if (bpf_map_update_elem(meta_fd, &zero, &rmeta, BPF_ANY)) return -1;
	if (!config_path[0]) return 0;
	struct rev_meta meta = cfg_running_meta();
	if (snapshot && save_history_snapshot(running_cfg, running_services, revision, &meta)) {
		int err = errno ? errno : EIO;
		cfg_set_persistence_errno(err);
		errno = err;
		return -1;
	}
	return 0;
}

/* One immutable confirmation snapshot. The worker performs file I/O only;
 * generation publication and control state remain owned by the main loop. */
static struct {
	int enabled, active, files_ready;
	pthread_t thread;
	_Atomic int done, error;
	struct lapis_cfg cfg;
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES];
	struct lapis_acl_policy acl_policy;
	struct rev_meta meta;
	__u64 started_ns;
	__u64 retry_after_ns;
	enum trial_history history;
} confirmation_writer;

static int confirmation_writer_active(void)
{
	return confirmation_writer.active;
}

static void *write_confirmation(void *unused)
{
	(void)unused;
	errno = 0;
	int rc = 0;
	if (config_path[0]) {
		rc = save_config_to_with_acl(config_path, &confirmation_writer.cfg, confirmation_writer.services,
		                             &confirmation_writer.acl_policy,
		                             confirmation_writer.meta.rev, &confirmation_writer.meta);
		if (!rc && (confirmation_writer.history == HISTORY_SAVE ||
		    (confirmation_writer.history == HISTORY_ENSURE && !history_has_valid_snapshot(confirmation_writer.meta.rev)))) {
			rc = cfg_save_history_snapshot_protected_acl(&confirmation_writer.cfg,
			        confirmation_writer.services, &confirmation_writer.acl_policy,
			        confirmation_writer.meta.rev, &confirmation_writer.meta,
			        confirmation_writer.meta.rev);
		}
	}
	int error = rc ? (errno ? errno : EIO) : 0;
	cfg_set_persistence_errno(error);
	atomic_store(&confirmation_writer.error, error);
	atomic_store_explicit(&confirmation_writer.done, 1, memory_order_release);
	return NULL;
}

void enable_async_confirmation(void) { confirmation_writer.enabled = 1; }
int confirmation_writer_pending(void)
{
	return confirmation_writer.enabled && (confirmation_writer.active || confirmation_writer.files_ready ||
	                                       atomic_load(&confirmation_writer.error));
}
const char *confirmation_writer_state(void)
{
	if (!confirmation_writer.enabled) return "synchronous";
	if (confirmation_writer.active) return atomic_load(&confirmation_writer.done) ?
		(atomic_load(&confirmation_writer.error) ? "retrying" : "finishing") : "writing";
	return confirmation_writer.files_ready ? "finishing" : atomic_load(&confirmation_writer.error) ? "retrying" : "idle";
}
unsigned long long confirmation_writer_age_ms(void)
{
	if (!confirmation_writer.started_ns ||
	    (!confirmation_writer_pending() && !atomic_load(&confirmation_writer.error)))
		return 0;
	__u64 now = mono_ns();
	return now > confirmation_writer.started_ns ? (now - confirmation_writer.started_ns) / 1000000ULL : 0;
}

static int finish_confirmation_writer(void)
{
	struct lapis_tx_ctrl tx;
	__u64 expected = confirmation_writer.meta.bundle_gen;
	if (expected != bundle_gen) {
		confirmation_writer.files_ready = 0;
		confirmation_writer.started_ns = 0;
		atomic_store(&confirmation_writer.error, 0);
		errno = ESTALE;
		return -1;
	}
	if (generation_status(&tx)) {
		/* D10: Keep files_ready intact on transient BPF read failure instead of discarding as ESTALE. */
		errno = errno ? errno : EIO;
		return -1;
	}
	if (tx.state != TX_CONFIRMED || tx.active_gen_id != expected || tx.tx_id != expected) {
		/* A13-5: Reset files_ready on ESTALE so control plane is never permanently locked. */
		confirmation_writer.files_ready = 0;
		confirmation_writer.started_ns = 0;
		atomic_store(&confirmation_writer.error, 0);
		errno = ESTALE;
		return -1;
	}
	struct lapis_runtime_meta rmeta;
	__u32 zero = 0;
	if (bpf_map_lookup_elem(meta_fd, &zero, &rmeta))
		return -1;
	rmeta.active_gen_id = expected;
	if (bpf_map_update_elem(meta_fd, &zero, &rmeta, BPF_ANY))
		return -1;
	confirmation_writer.files_ready = 0;
	confirmation_writer.started_ns = 0;
	return 0;
}

int persist_confirmed_generation(enum trial_history history)
{
	if (!confirmation_writer.enabled) {
		int snapshot = history == HISTORY_SAVE ||
		               (history == HISTORY_ENSURE && config_path[0] && !history_has_valid_snapshot(revision));
		return persist_generation(snapshot);
	}
	if (confirmation_writer.active) {
		if (!atomic_load_explicit(&confirmation_writer.done, memory_order_acquire)) return 1;
		int rc = pthread_tryjoin_np(confirmation_writer.thread, NULL);
		if (rc == EBUSY) return 1;
		confirmation_writer.active = 0;
		if (rc) {
			confirmation_writer.files_ready = 0;
			errno = rc;
			return -1;
		}
		if (atomic_load(&confirmation_writer.error)) {
			confirmation_writer.files_ready = 0;
			confirmation_writer.retry_after_ns = saturating_add_u64(mono_ns(), L_NS);
			errno = atomic_load(&confirmation_writer.error);
			return -1;
		}
		confirmation_writer.files_ready = 1;
	}
	if (confirmation_writer.files_ready) {
		return finish_confirmation_writer();
	}
	if (atomic_load(&confirmation_writer.error) && mono_ns() < confirmation_writer.retry_after_ns) {
		errno = atomic_load(&confirmation_writer.error);
		return -1;
	}
	confirmation_writer.cfg = *running_cfg;
	memcpy(confirmation_writer.services, running_services, sizeof(running_services));
	confirmation_writer.acl_policy = running_acl_policy;
	confirmation_writer.meta = cfg_running_meta();
	confirmation_writer.history = history;
	confirmation_writer.started_ns = mono_ns();
	atomic_store(&confirmation_writer.done, 0);
	atomic_store(&confirmation_writer.error, 0);
	int rc = pthread_create(&confirmation_writer.thread, NULL, write_confirmation, NULL);
	if (rc) {
		confirmation_writer.files_ready = 0;
		atomic_store(&confirmation_writer.error, rc);
		cfg_set_persistence_errno(rc);
		confirmation_writer.retry_after_ns = saturating_add_u64(mono_ns(), L_NS);
		errno = rc;
		return -1;
	}
	confirmation_writer.active = 1;
	return 1;
}

int stop_confirmation_writer(unsigned timeout_ms)
{
	if (!confirmation_writer.active) {
		confirmation_writer.enabled = 0;
		int error = atomic_load(&confirmation_writer.error);
		if (error) {
			confirmation_writer.files_ready = 0;
			errno = error;
			return -1;
		}
		return confirmation_writer.files_ready ? finish_confirmation_writer() : 0;
	}
	__u64 deadline = saturating_add_u64(mono_ns(), (__u64)timeout_ms * 1000000ULL);
	for (;;) {
		int rc;
		if (atomic_load_explicit(&confirmation_writer.done, memory_order_acquire))
			rc = pthread_join(confirmation_writer.thread, NULL);
		else
			rc = pthread_tryjoin_np(confirmation_writer.thread, NULL);
		if (!rc) {
			confirmation_writer.active = confirmation_writer.enabled = 0;
			int error = atomic_load(&confirmation_writer.error);
			if (error) {
				confirmation_writer.files_ready = 0;
				errno = error;
				return -1;
			}
			confirmation_writer.files_ready = 1;
			return finish_confirmation_writer();
		}
		if (rc != EBUSY) {
			confirmation_writer.active = confirmation_writer.enabled = 0;
			confirmation_writer.files_ready = 0;
			errno = rc;
			return -1;
		}
		if (mono_ns() >= deadline) break;
		struct timespec delay = {.tv_nsec = 1000000};
		nanosleep(&delay, NULL);
	}
	if (atomic_load_explicit(&confirmation_writer.done, memory_order_acquire)) {
		int rc = pthread_join(confirmation_writer.thread, NULL);
		confirmation_writer.active = confirmation_writer.enabled = 0;
		if (rc) {
			confirmation_writer.files_ready = 0;
			errno = rc;
			return -1;
		}
		int error = atomic_load(&confirmation_writer.error);
		if (error) {
			confirmation_writer.files_ready = 0;
			errno = error;
			return -1;
		}
		confirmation_writer.files_ready = 1;
		return finish_confirmation_writer();
	}
	confirmation_writer.enabled = 0;
	confirmation_writer.files_ready = 0;
	errno = ETIMEDOUT;
	return -1;
}

static int recover_acl_ep4(__u32 slot, const struct lapis_acl_compiled *compiled)
{
	if (acl_map_fds.ep_v4_slots_fd < 0) return 0;
	__u32 id;
	if (bpf_map_lookup_elem(acl_map_fds.ep_v4_slots_fd, &slot, &id)) return -1;
	int fd = bpf_map_get_fd_by_id(id);
	if (fd < 0) return -1;
	struct lapis_acl_lpm_v4_key key, next;
	__u64 now = boot_ns();
	int have = 0, rc = 0;
	unsigned scanned = 0;
	acl_dyn_ep4_count = 0;
	while (!bpf_map_get_next_key(fd, have ? &key : NULL, &next)) {
		if (++scanned > LAPIS_ACL_MAX_EP_V4) { errno = EAGAIN; rc = -1; break; }
		key = next;
		have = 1;
		if (key.prefixlen != 32U) continue;
		struct lapis_acl_ep_val val;
		if (bpf_map_lookup_elem(fd, &key, &val) || !val.exp_ns || val.exp_ns <= now) continue;
		for (unsigned i = 0; i < compiled->ep_v4_count; i++) {
			const struct lapis_acl_ep4_ent *static_ep = &compiled->ep_v4[i];
			__u32 bits = static_ep->key.prefixlen;
			__u32 mask = bits ? htonl(~0U << (32U - bits)) : 0U;
			if ((key.ip4 & mask) != static_ep->key.ip4) continue;
			val.user_grp_mask &= ~static_ep->val.user_grp_mask;
			val.dev_grp_mask &= ~static_ep->val.dev_grp_mask;
		}
		if (!val.user_grp_mask && !val.dev_grp_mask) continue;
		if (acl_dyn_ep4_count >= LAPIS_ACL_DYN_EP_MAX) { errno = ENOSPC; rc = -1; break; }
		acl_dyn_ep4[acl_dyn_ep4_count++] = (struct lapis_acl_ep4_ent){ .key = key, .val = val };
	}
	if (!rc && errno != ENOENT) rc = -1;
	int saved = errno;
	close(fd);
	errno = saved;
	return rc;
}

int init_generation(struct lapis_cfg *cfg, struct ctl_svc *services)
{
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx)) return -1;
	struct lapis_gen_bundle b;
	if (!tx.state) {
		cfg_clean_generation_records(&tx);
		__u64 gen = next_generation(bundle_gen);
		if (!gen || prepare_bundle(&b, gen, cfg, services)) return -1;
		struct rev_meta meta = cfg_running_meta();
		meta.bundle_gen = gen;
		/* A13-3: Stage ACL into slot 0 BEFORE publishing TX_CONFIRMED via
		 * lapis_bundle_bootstrap() so a mid-boot crash never leaves warm-recovery fail-open. */
		if (save_generation(&b, services, &running_acl_policy, &meta, cfg) ||
		    stage_acl_for_slot(&b.cfg, &running_acl_policy, 0,
		                       running_acl_origins, &running_acl_rule_count) ||
		    lapis_bundle_bootstrap(bundle_fd, tx_fd, &policy_maps, &b)) return -1;
		struct lapis_runtime_meta rmeta = {
			.version = LAPIS_SCHEMA_VERSION, .schema_hash = LAPIS_SCHEMA_HASH,
			.map_flags_mask = 0, .active_gen_id = gen,
		};
		if (fill_random_nonzero(rmeta.instance_uuid, sizeof(rmeta.instance_uuid)) ||
		    bpf_map_update_elem(meta_fd, &(__u32){0}, &rmeta, BPF_ANY)) return -1;
		bundle_gen = gen;
		record_slot_switch();
		return 0;
	}
	if (tx.state == TX_PENDING) {
		struct lapis_admin_tx req = {.tx_id = tx.tx_id};
		int rc = generation_command(ADMIN_EXPIRE_TX, &req);
		if (rc && rc != -ESTALE) return -1;
		record_slot_switch();
		if (generation_status(&tx)) return -1;
	}
	if (tx.state != TX_CONFIRMED && tx.state != TX_EXPIRED) return -1;
	__u32 slot = lapis_active_slot(&tx);
	__u64 gen = tx.state == TX_EXPIRED ? tx.fallback_gen_id : tx.active_gen_id;
	if (lapis_bundle_read(bundle_fd, slot, &b) || b.gen_id != gen)
		return -1;
	__u32 desired_mode = cfg->flags & F_ENFORCE;
	*cfg = b.cfg;
	if (cfg->service_count > LAPIS_MAX_SERVICES) return -1;
	int repaired = bundle_gen != gen;
	int passive = !!(b.cfg.flags & F_PASSIVE);
	if (config_path[0] && (repaired || passive)) {
		char path[PATH_MAX];
		struct rev_meta meta;
		struct lapis_cfg disk = b.cfg;
		disk.acl_count = 0;
		memset(services, 0, sizeof(struct ctl_svc) * LAPIS_CTL_MAX_SERVICES);
		__u64 rev = 0;
		int present = 0;
		if (generation_file(path, sizeof(path), gen, "conf") ||
		    load_config_file(path, &disk, services, &rev, &meta, &present) ||
		    !present || meta.bundle_gen != gen) return -1;
		{
			char acl_err[256] = "";
			int acl_present = 0;
			struct lapis_acl_policy *rec_acl = calloc(1, sizeof(*rec_acl));
			if (!rec_acl) return -1;
			if (cfg_load_bound_acl_policy(path, &meta, rec_acl, &acl_present, acl_err, sizeof(acl_err))) {
				free(rec_acl);
				return -1;
			}
			running_acl_policy = *rec_acl;
			candidate_acl_policy = running_acl_policy;
			rollback_acl_policy = running_acl_policy;
			free(rec_acl);
		}
		desired_mode = disk.flags & F_ENFORCE;
		revision = candidate_base_rev = rev;
		running_parent_rev = meta.parent_rev;
		snprintf(running_tree_id, sizeof(running_tree_id), "%s", meta.tree_id);
		snprintf(running_label, sizeof(running_label), "%s", meta.label);
	}
	if (passive) cfg->flags = (cfg->flags & ~(F_PASSIVE | F_ENFORCE)) | desired_mode;
	memset(services, 0, sizeof(struct ctl_svc) * LAPIS_CTL_MAX_SERVICES);
	for (__u32 i = 0; i < cfg->service_count; i++) {
		__u64 encoded = cfg->services[i].key;
		struct svc_key key = {.ip = encoded >> 24, .port = encoded, .proto = encoded >> 16};
		__u32 role = cfg->services[i].role;
		if (!role || (role & ~(SVC_SERVER | SVC_CLIENT | SVC_ONE_WAY)) || set_service(services, &key, role))
			return -1;
	}
	bundle_gen = gen;
	/* D02: Validate recovered ACL compilation and dynamic EP recovery BEFORE any repair persist_generation(). */
	{
		struct lapis_acl_compiled *dry = calloc(1, sizeof(*dry));
		if (!dry) return -1;
		char err[256] = "";
		if (!acl_compile(cfg, &running_acl_policy, dry, err, sizeof(err))) {
			running_acl_rule_count = dry->rule_count <= LAPIS_ACL_MAX_RULES ?
			                         dry->rule_count : LAPIS_ACL_MAX_RULES;
			if (running_acl_rule_count)
				memcpy(running_acl_origins, dry->origins,
				       running_acl_rule_count * sizeof(running_acl_origins[0]));
			acl_map_fds.slot_redirect_count[slot] = dry->redirect_count;
			memcpy(acl_map_fds.slot_redirect_targets[slot], dry->redirect_targets,
			       dry->redirect_count * sizeof(__u32));
			int recovered = recover_acl_ep4(slot, dry);
			acl_compiled_free(dry);
			free(dry);
			if (recovered) return -1;
		} else {
			free(dry);
			return -1;
		}
	}
	__u32 zero = 0;
	struct lapis_runtime_meta rmeta;
	if (bpf_map_lookup_elem(meta_fd, &zero, &rmeta)) return -1;
	if (config_path[0]) {
		int snapshot = !history_has_valid_snapshot(revision);
		if ((repaired || snapshot || rmeta.active_gen_id != gen) && persist_generation(snapshot))
			return -1;
	} else if (rmeta.active_gen_id != gen && persist_generation(0)) {
		return -1;
	}
	cfg_clean_generation_records(&tx);
	return 0;
}

/* Explicit flags on a warm start apply to the recovered policy and keep
 * its predecessor in the commit tree. */
int commit_startup_override(const struct lapis_cfg *cfg)
{
	struct rev_meta entries[LAPIS_HISTORY_MAX];
	int count = load_history_entries(entries, LAPIS_HISTORY_MAX);
	struct rev_meta meta = {.rev = next_history_rev(revision + 1), .parent_rev = revision};
	if (meta.rev <= revision) return -EOVERFLOW;
	compute_next_tree_id(entries, count, running_tree_id, revision, meta.tree_id, sizeof(meta.tree_id));
	snprintf(meta.label, sizeof(meta.label), "Startup override");
	struct lapis_cfg active = *cfg;
	active.flags &= ~F_PASSIVE;
	struct lapis_admin_tx req;
	if (stage_generation_policy(&active, running_services, &running_acl_policy, &meta, &req, 0)) return -1;
	req.deadline_boot_ns = saturating_add_u64(boot_ns(), 30ULL * L_NS);
	int rc = generation_command(ADMIN_ARM_TX, &req);
	if (!rc) {
		record_slot_switch();
		rc = generation_command(ADMIN_CONFIRM_TX, &req);
		if (rc) {
			(void)generation_command(ADMIN_EXPIRE_TX, &req);
			record_slot_switch();
		}
	}
	if (rc) return rc;
	*running_cfg = active;
	running_acl_rule_count = staged_acl_rule_count;
	if (running_acl_rule_count)
		memcpy(running_acl_origins, staged_acl_origins,
		       running_acl_rule_count * sizeof(running_acl_origins[0]));
	revision = candidate_base_rev = meta.rev;
	running_parent_rev = meta.parent_rev;
	bundle_gen = req.gen_id;
	record_slot_switch();
	snprintf(running_tree_id, sizeof(running_tree_id), "%s", meta.tree_id);
	snprintf(running_label, sizeof(running_label), "%s", meta.label);
	return persist_generation(1);
}

int arm_attachment(const struct lapis_cfg *cfg, struct lapis_admin_tx *req)
{
	*req = (struct lapis_admin_tx){};
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle selected;
	if (generation_status(&tx) || tx.state == TX_PENDING ||
	    lapis_bundle_read(bundle_fd, lapis_active_slot(&tx), &selected)) return -1;

	/* Publish a passive fallback while detached. The journal stores the
	 * desired mode so recovery can reopen in standby and retry the attach. */
	struct rev_meta meta = cfg_running_meta();
	if (!(selected.cfg.flags & F_PASSIVE)) {
		struct lapis_admin_tx passive;
		if (stage_generation_policy(running_cfg, running_services, &running_acl_policy, &meta, &passive, 1)) return -1;
		passive.deadline_boot_ns = saturating_add_u64(boot_ns(), 30ULL * L_NS);
		int rc = generation_command(ADMIN_ARM_TX, &passive);
		if (rc) return rc;
		record_slot_switch();
		rc = confirm_attachment(&passive);
		if (rc) {
			(void)generation_command(ADMIN_EXPIRE_TX, &passive);
			record_slot_switch();
			return rc;
		}
	}
	if (stage_generation_policy(cfg, running_services, &running_acl_policy, &meta, req, 0)) return -1;
	req->first_attach = 1;
	req->deadline_boot_ns = saturating_add_u64(boot_ns(), 30ULL * L_NS);
	int arm_rc = generation_command(ADMIN_ARM_TX, req);
	if (!arm_rc) record_slot_switch();
	return arm_rc;
}

int confirm_attachment(const struct lapis_admin_tx *req)
{
	if (!req->tx_id) return 0;
	int rc = generation_command(ADMIN_CONFIRM_TX, req);
	if (rc) return rc;
	bundle_gen = req->gen_id;
	record_slot_switch();
	running_acl_rule_count = staged_acl_rule_count;
	if (running_acl_rule_count)
		memcpy(running_acl_origins, staged_acl_origins,
		       running_acl_rule_count * sizeof(running_acl_origins[0]));
	return 0;
}

/* A recovered standby remains the fallback until its active timer starts. */
int activate_recovered_bundle(unsigned ifindex, unsigned inside)
{
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle selected;
	int rc = generation_status(&tx);
	if (rc) return rc < 0 ? rc : -EIO;
	if (tx.state == TX_PENDING) return -EBUSY;
	rc = lapis_bundle_read(bundle_fd, lapis_active_slot(&tx), &selected);
	if (rc) return rc < 0 ? rc : -EINVAL;
	if (!(selected.cfg.flags & F_PASSIVE))
		return run_admin(g_adm_prog, ADMIN_TIMER_START, NULL, 0) ? -EIO : 0;

	struct lapis_cfg active = *running_cfg;
	active.flags &= ~F_PASSIVE;
	active.outside_if = ifindex;
	active.inside_if = inside;
	struct rev_meta meta = cfg_running_meta();
	struct lapis_admin_tx req;
	if (stage_generation_policy(&active, running_services, &running_acl_policy, &meta, &req, 0))
		return -EINVAL;
	req.deadline_boot_ns = saturating_add_u64(boot_ns(), 30ULL * L_NS);
	rc = generation_command(ADMIN_ARM_TX, &req);
	if (rc) return rc < 0 ? rc : -EIO;
	record_slot_switch();
	int started = !run_admin(g_adm_prog, ADMIN_TIMER_START, NULL, 0);
	rc = started ? confirm_attachment(&req) : -EIO;
	if (rc) {
		if (started) (void)run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
		(void)generation_command(ADMIN_EXPIRE_TX, &req);
		record_slot_switch();
		return rc < 0 ? rc : -EIO;
	}
	*running_cfg = active;
	if (candidate_cfg) {
		candidate_cfg->flags &= ~F_PASSIVE;
		candidate_cfg->outside_if = ifindex;
		candidate_cfg->inside_if = inside;
	}
	if (rollback_cfg) {
		rollback_cfg->flags &= ~F_PASSIVE;
		rollback_cfg->outside_if = ifindex;
		rollback_cfg->inside_if = inside;
	}
	/* A07-6/D10: Check persist_generation() without misattributing BPF meta_fd failures to storage. */
	if (persist_generation(0))
		return -(errno ? errno : EIO);
	return 0;
}

int activate_recovered_host_bundle(unsigned ifindex)
{
	return activate_recovered_bundle(ifindex, 0);
}

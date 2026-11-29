/* Host-side bundle publication shared by the daemon and standalone loader tools. */
#ifndef LAPIS_BUNDLE_H
#define LAPIS_BUNDLE_H
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "lapis_cfg.h"

static inline int lapis_object_profile_matches(const struct bpf_object *object)
{
	struct bpf_map *outer = bpf_object__find_map_by_name(object, "bundle_outer");
	struct bpf_map *inner = outer ? bpf_map__inner_map(outer) : NULL;
	return inner && bpf_map__value_size(inner) == sizeof(struct lapis_gen_bundle);
}

static inline int lapis_bundle_stage(int outer, __u32 slot, const struct lapis_gen_bundle *bundle)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = LAPIS_INNER_FLAGS);
	int fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "lapis_bundle", sizeof(__u32),
	                        sizeof(*bundle), 1, &opts);
	if (fd < 0) return fd;
	__u32 zero = 0;
	int rc = bpf_map_update_elem(fd, &zero, bundle, BPF_ANY);
	if (!rc) rc = bpf_map_freeze(fd);
	if (!rc) rc = bpf_map_update_elem(outer, &slot, &fd, BPF_ANY);
	int saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return rc;
}

static inline int lapis_slot_open(int outer, __u32 slot)
{
	__u32 map_id;
	if (slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	int rc = bpf_map_lookup_elem(outer, &slot, &map_id);
	if (rc) return rc;
	return bpf_map_get_fd_by_id(map_id);
}

static inline int lapis_bundle_fd_frozen(int fd)
{
	char path[64], line[128];
	snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
	FILE *info = fopen(path, "re");
	if (!info) return 0;
	unsigned frozen = 0;
	while (fgets(line, sizeof(line), info))
		if (sscanf(line, "frozen: %u", &frozen) == 1) break;
	fclose(info);
	return frozen == 1;
}

static inline int lapis_bundle_read(int outer, __u32 slot, struct lapis_gen_bundle *bundle)
{
	int fd = lapis_slot_open(outer, slot);
	if (fd < 0) return fd;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), zero = 0;
	int rc = bpf_obj_get_info_by_fd(fd, &info, &len);
	if (!rc && (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(zero) ||
	            info.value_size != sizeof(*bundle) || info.max_entries != 1 ||
	            info.map_flags != LAPIS_INNER_FLAGS))
		rc = -EPROTO;
	if (!rc) rc = bpf_map_lookup_elem(fd, &zero, bundle);
	if (!rc && (bundle->schema_hash != LAPIS_SCHEMA_HASH || bundle->cfg.abi != LAPIS_ABI ||
	            !bundle->gen_id || bundle->gen_id > LAPIS_GEN_MAX))
		rc = -EPROTO;
	close(fd);
	return rc;
}

static inline int lapis_tx_read(int fd, struct lapis_tx_ctrl *tx)
{
	const __u32 zero = 0;
	return bpf_map_lookup_elem_flags(fd, &zero, tx, BPF_F_LOCK);
}

static inline __u32 lapis_active_slot(const struct lapis_tx_ctrl *tx)
{
	return tx->state == TX_EXPIRED ? tx->fallback_slot : tx->cur_slot;
}

struct lapis_policy_maps {
	int blocks, proof, unverified, verified, prefix;
	int mode, budgets, tcp_cps;
	unsigned ncpu;
};

/* A shared target needs no affinity changes. For a legacy sharded target,
 * spread inserts over the allowed CPUs first, then let its LRU handle any
 * overflow. A restricted cpuset cannot populate the remaining shards. */
static inline int lapis_copy_blocks(int source, int target, unsigned shard)
{
	enum { BATCH = 256 };
	struct skey keys[BATCH];
	struct blocked_ent values[BATCH];
	cpu_set_t available;
	unsigned cpu = 0, used = shard;
	if (shard && sched_getaffinity(0, sizeof(available), &available)) shard = 0;

	__u32 cursor = 0, next = 0;
	void *in = NULL;
	int rc = 0, pinned = 0;
	for (;;) {
		__u32 count = BATCH;
		int lookup = bpf_map_lookup_batch(source, in, &next, keys, values, &count, NULL);
		if (lookup && lookup != -ENOENT) { rc = lookup; break; }
		for (__u32 offset = 0; offset < count;) {
			__u32 n = count - offset;
			if (shard) {
				if (used == shard) {
					while (cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &available)) cpu++;
					if (cpu < CPU_SETSIZE) {
						cpu_set_t single;
						CPU_ZERO(&single);
						CPU_SET(cpu++, &single);
						if (!sched_setaffinity(0, sizeof(single), &single)) {
							pinned = 1;
							used = 0;
						}
					}
					if (used == shard) {
						if (pinned && sched_setaffinity(0, sizeof(available), &available)) {
							rc = -errno; break;
						}
						pinned = 0;
						shard = 0;
					}
				}
				if (shard && n > shard - used) n = shard - used;
			}
			rc = bpf_map_update_batch(target, keys + offset, values + offset, &n, NULL);
			if (rc) break;
			if (!n) { rc = -EIO; break; }
			offset += n;
			used += n;
		}
		if (rc || lookup == -ENOENT) break;
		if (in && next <= cursor) { rc = -EIO; break; }
		cursor = next;
		in = &cursor;
	}
	if (pinned && sched_setaffinity(0, sizeof(available), &available) && !rc) rc = -errno;
	return rc;
}

static inline int lapis_install_blocks(int outer, __u32 to, int source,
                                       unsigned max, __u32 flags, unsigned shard, int *mismatch)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = flags);
	int fd = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, "lapis_policy", sizeof(struct skey),
	                        sizeof(struct blocked_ent), max, &opts);
	if (fd < 0) return fd;
	int rc = source < 0 ? 0 : lapis_copy_blocks(source, fd, shard);
	if (!rc) {
		rc = bpf_map_update_elem(outer, &to, &fd, BPF_ANY);
		if (mismatch) *mismatch = rc == -EINVAL;
	}
	int saved = errno;
	close(fd);
	errno = saved;
	return rc;
}

static inline int lapis_stage_blocks(int outer, __u32 from, __u32 to, unsigned ncpu)
{
	int source = -1, mismatch = 0;
	struct bpf_map_info info = {};
	if (from < LAPIS_BUNDLE_SLOTS) {
		source = lapis_slot_open(outer, from);
		if (source < 0) return source;
		__u32 len = sizeof(info);
		int rc = bpf_obj_get_info_by_fd(source, &info, &len);
		if (rc) { close(source); return rc; }
	}
	int rc;
	/* An installed source already matches the outer map's inner template. */
	if (source >= 0 && info.map_flags == BPF_F_NO_COMMON_LRU) {
		rc = lapis_install_blocks(outer, to, source, info.max_entries, info.map_flags,
		                          info.max_entries / ncpu, NULL);
	} else {
		rc = lapis_install_blocks(outer, to, source, LAPIS_BLOCK_MAX, 0, 0, &mismatch);
		if (mismatch && source < 0) {
			unsigned max = (LAPIS_BLOCK_MAX + ncpu - 1) / ncpu * ncpu;
			rc = lapis_install_blocks(outer, to, source, max, BPF_F_NO_COMMON_LRU,
			                          max / ncpu, NULL);
		}
	}
	if (source >= 0) {
		int saved = errno;
		close(source);
		errno = saved;
	}
	return rc;
}

static inline int lapis_seed_debt(int fd, __u32 from, __u32 to, size_t count)
{
	size_t bytes = LAPIS_BUNDLE_SLOTS * count * sizeof(lapis_meter);
	lapis_meter *base = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (base == MAP_FAILED) return -errno;
	lapis_meter *source = base + from * count;
	lapis_meter *target = base + to * count;
	for (size_t i = 0; i < count; i++)
		*lapis_meter_tat(&target[i]) = __atomic_load_n(lapis_meter_tat(&source[i]), __ATOMIC_RELAXED);
	return munmap(base, bytes);
}

/* Stage after the bundle outer-map update has drained retired readers.
 * The incumbent keeps receiving traffic during this per-entry snapshot. */
static inline int lapis_stage_policy(const struct lapis_policy_maps *maps, __u32 from, __u32 to)
{
	if (from == to || to >= LAPIS_BUNDLE_SLOTS || !maps->ncpu ||
	    maps->ncpu > LAPIS_MAXCPU) return -EINVAL;
	if (from < LAPIS_BUNDLE_SLOTS) {
		if (lapis_seed_debt(maps->unverified, from, to, LAPIS_UNV_BUD) ||
		    lapis_seed_debt(maps->verified, from, to, LAPIS_VER_BUD) ||
		    lapis_seed_debt(maps->prefix, from, to, LAPIS_PFX_BUD)) return -1;
	}
	int rc = lapis_stage_blocks(maps->blocks, from, to, maps->ncpu);
	if (rc) return rc;
#if LAPIS_COMPAT_PROOF_MAP
	/* Keep the ABI 10 compatibility slot but never copy obsolete proof debt. */
	int proof = bpf_map_create(BPF_MAP_TYPE_LRU_HASH, "lapis_policy", sizeof(struct proof_bud_key),
	                           sizeof(__u64), LAPIS_PROOF_BUD_MAX, NULL);
	if (proof < 0) return proof;
	rc = bpf_map_update_elem(maps->proof, &to, &proof, BPF_ANY);
	close(proof);
	return rc;
#else
	return 0;
#endif
}

/* Publish complete meter values in the private slot before switching the route. */
static inline int lapis_seed_policy_slot(int outer, const struct lapis_policy_maps *maps,
                                        const struct lapis_gen_bundle *bundle, __u32 source, __u32 target)
{
	const struct lapis_cfg *cfg = &bundle->cfg;
	if (source == target || source > LAPIS_BUNDLE_SLOTS || target >= LAPIS_BUNDLE_SLOTS ||
	    !maps->ncpu || maps->ncpu > LAPIS_MAXCPU || !cfg->ncpu || cfg->ncpu > LAPIS_MAXCPU)
		return -EINVAL;
	int inherit = source < LAPIS_BUNDLE_SLOTS;
	struct lapis_gen_bundle incumbent;
	if (inherit && lapis_bundle_read(outer, source, &incumbent)) return -1;
	__u32 share = SHARE_ONE / cfg->ncpu;
	struct slice slices[LAPIS_MAXCPU];
	for (__u32 k = 0; k < C_N; k++) {
		__u32 from_class = source * C_N + k, to_class = target * C_N + k;
		struct mode_s snapshot = {};
		if ((inherit && bpf_map_lookup_elem(maps->mode, &from_class, &snapshot)) ||
		    bpf_map_update_elem(maps->mode, &to_class, &snapshot, BPF_ANY)) return -1;

		for (__u32 lv = 0; lv < LV_N; lv++) {
			const struct gcra_p *param = cfg_slice_param(cfg, k, lv);
			if (!param) continue;
			__u32 from = from_class * LV_N + lv, to = to_class * LV_N + lv;
			if (inherit && bpf_map_lookup_elem(maps->budgets, &from, slices)) return -1;
			int shared = cfg_shared_budget(cfg, k, lv);
			int was_shared = inherit && cfg_shared_budget(&incumbent.cfg, k, lv);
			__u64 common_tat = was_shared ? slices[0].tat : 0;
			/* When merging shards, retain the furthest outstanding debt. */
			if (inherit && shared && !was_shared)
				for (unsigned cpu = 0; cpu < maps->ncpu; cpu++)
					if (slices[cpu].tat > common_tat) common_tat = slices[cpu].tat;
			struct gcra_p limit = *param;
			if (lv == LV_L3) l3_mode_limit(&limit, cfg, snapshot.mode);
			struct slice initial = {.gen_id = bundle->gen_id};
			slice_calc(&initial, &limit, shared ? SHARE_ONE : share, SHARE_ONE);
			for (unsigned cpu = 0; cpu < maps->ncpu; cpu++) {
				__u64 tat = inherit && !shared && !was_shared ? slices[cpu].tat : common_tat;
				slices[cpu] = shared && cpu ? (struct slice){} : initial;
				if (!shared || !cpu) slices[cpu].tat = tat;
			}
			if (bpf_map_update_elem(maps->budgets, &to, slices, BPF_ANY)) return -1;
		}
	}
	if (cfg->tcp_cps_count > LAPIS_TCP_CPS_RULES) return -EINVAL;
	for (__u32 i = 0; i < cfg->tcp_cps_count; i++) {
		const struct lapis_tcp_cps *rule = &cfg->tcp_cps[i];
		__u64 tat = 0;
		int previous = inherit ? lapis_cps_index(&incumbent.cfg, lapis_cps_key(rule->dst, rule->port)) : -1;
		if (previous >= 0) {
			__u32 from = source * LAPIS_TCP_CPS_RULES + (__u32)previous;
			if (bpf_map_lookup_elem(maps->tcp_cps, &from, &tat)) return -1;
		}
		__u32 to = target * LAPIS_TCP_CPS_RULES + i;
		if (bpf_map_update_elem(maps->tcp_cps, &to, &tat, BPF_ANY)) return -1;
	}
	return 0;
}

static inline int lapis_stage_generation(int outer, const struct lapis_policy_maps *maps,
                                         __u32 source, __u32 target, const struct lapis_gen_bundle *bundle)
{
	if (source == target || source > LAPIS_BUNDLE_SLOTS || target >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	int rc = lapis_bundle_stage(outer, target, bundle);
	if (!rc) rc = lapis_stage_policy(maps, source, target);
	if (!rc) rc = lapis_seed_policy_slot(outer, maps, bundle, source, target);
	return rc;
}

/* Only used while the instance has no published generation. */
static inline int lapis_bundle_bootstrap(int outer, int control, const struct lapis_policy_maps *maps,
                                         const struct lapis_gen_bundle *bundle)
{
	struct lapis_tx_ctrl initial = {
		.state = TX_CONFIRMED, .tx_id = bundle->gen_id,
		.active_gen_id = bundle->gen_id, .fallback_gen_id = bundle->gen_id,
		.retired_slot = LAPIS_BUNDLE_SLOTS,
		.route = lapis_tx_route(bundle->gen_id, 0, TX_CONFIRMED, 0),
	};
	const __u32 zero = 0;
	int rc = lapis_stage_generation(outer, maps, LAPIS_BUNDLE_SLOTS, zero, bundle);
	return rc ? rc : bpf_map_update_elem(control, &zero, &initial, BPF_F_LOCK);
}

static inline int lapis_tx_command(int prog_fd, enum lapis_admin_cmd cmd, const struct lapis_admin_tx *req)
{
	unsigned char in[64] = {}, out[64] = {};
	in[14] = cmd;
	memcpy(in + LAPIS_ADMIN_TX_OFFSET, req, sizeof(*req));
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = in, .data_size_in = sizeof(in),
	            .data_out = out, .data_size_out = sizeof(out), .repeat = 1);
	int rc = bpf_prog_test_run_opts(prog_fd, &opts);
	if (rc) return rc;
	if (opts.retval != XDP_PASS || opts.data_size_out < LAPIS_ADMIN_TX_OFFSET + sizeof(__s32))
		return -EIO;
	__s32 result;
	memcpy(&result, out + LAPIS_ADMIN_TX_OFFSET, sizeof(result));
	return result;
}

/* Prefer the slot that was never selected in the preceding transaction.
 * An outer-map update waits for prior non-sleepable BPF invocations before
 * returning, so the previously retired slot can be reused on the next turn. */
static inline __u32 lapis_staging_slot(const struct lapis_tx_ctrl *tx)
{
	for (__u32 i = 0; i < LAPIS_BUNDLE_SLOTS; i++)
		if (i != tx->cur_slot && i != tx->fallback_slot &&
		    (tx->state != TX_CONFIRMED || i != tx->retired_slot))
			return i;
	return LAPIS_BUNDLE_SLOTS;
}

/* Standalone fixtures have no disk journal or pending-confirm UI. */
static inline int lapis_bundle_publish_confirmed(int outer, int control, int admin,
                                                const struct lapis_policy_maps *maps,
                                                const struct lapis_gen_bundle *bundle)
{
	struct lapis_tx_ctrl tx;
	int rc = lapis_tx_read(control, &tx);
	if (rc) return rc;
	if (!tx.state) return lapis_bundle_bootstrap(outer, control, maps, bundle);
	__u32 slot = lapis_staging_slot(&tx);
	if (slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	struct lapis_admin_tx req = {
		.tx_id = bundle->gen_id, .gen_id = bundle->gen_id,
		.slot = slot, .deadline_boot_ns = ~0ULL,
	};
	rc = lapis_stage_generation(outer, maps, lapis_active_slot(&tx), slot, bundle);
	if (!rc) rc = lapis_tx_command(admin, ADMIN_ARM_TX, &req);
	if (!rc) rc = lapis_tx_command(admin, ADMIN_CONFIRM_TX, &req);
	return rc;
}
#endif

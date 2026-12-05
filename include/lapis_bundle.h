/* Host-side bundle publication for LAPIS v5 (ABI 15).
 * Uses a flat 2-slot cfg_bundles array and flat blocked LRU map (no blocked copy; closes W4-04).
 */
#ifndef LAPIS_BUNDLE_H
#define LAPIS_BUNDLE_H
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "lapis_cfg.h"

static inline int lapis_object_profile_matches(const struct bpf_object *object)
{
	struct bpf_map *bundles = bpf_object__find_map_by_name(object, "cfg_bundles");
	return bundles && bpf_map__value_size(bundles) == sizeof(struct lapis_gen_bundle) &&
	       bpf_map__max_entries(bundles) == LAPIS_BUNDLE_SLOTS;
}

static inline int lapis_bundle_stage(int bundles_fd, __u32 slot, const struct lapis_gen_bundle *bundle)
{
	if (slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	return bpf_map_update_elem(bundles_fd, &slot, bundle, BPF_ANY);
}

static inline int lapis_bundle_read(int bundles_fd, __u32 slot, struct lapis_gen_bundle *bundle)
{
	if (slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	int rc = bpf_map_lookup_elem(bundles_fd, &slot, bundle);
	if (!rc && (bundle->schema_hash != LAPIS_SCHEMA_HASH || bundle->cfg.abi != LAPIS_ABI ||
	            !bundle->gen_id || bundle->gen_id > LAPIS_GEN_MAX))
		rc = -EPROTO;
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
	int blocks, unverified, verified, prefix;
	int mode, budgets, tcp_cps;
	unsigned ncpu;
};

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

/* Stage per-slot GCRA debt only; flat blocked map needs zero copying (closes W4-04). */
static inline int lapis_stage_policy(const struct lapis_policy_maps *maps, __u32 from, __u32 to)
{
	if (from == to || to >= LAPIS_BUNDLE_SLOTS || !maps->ncpu ||
	    maps->ncpu > LAPIS_MAXCPU) return -EINVAL;
	if (from < LAPIS_BUNDLE_SLOTS) {
		if (lapis_seed_debt(maps->unverified, from, to, LAPIS_UNV_BUD) ||
		    lapis_seed_debt(maps->verified, from, to, LAPIS_VER_BUD) ||
		    lapis_seed_debt(maps->prefix, from, to, LAPIS_PFX_BUD)) return -1;
	}
	return 0;
}

static inline int lapis_seed_policy_slot(int bundles_fd, const struct lapis_policy_maps *maps,
                                         const struct lapis_gen_bundle *bundle, __u32 source, __u32 target)
{
	const struct lapis_cfg *cfg = &bundle->cfg;
	if (source == target || source > LAPIS_BUNDLE_SLOTS || target >= LAPIS_BUNDLE_SLOTS ||
	    !maps->ncpu || maps->ncpu > LAPIS_MAXCPU || !cfg->ncpu || cfg->ncpu > LAPIS_MAXCPU)
		return -EINVAL;
	int inherit = source < LAPIS_BUNDLE_SLOTS;
	struct lapis_gen_bundle incumbent;
	if (inherit && lapis_bundle_read(bundles_fd, source, &incumbent)) return -1;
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

static inline int lapis_stage_generation(int bundles_fd, const struct lapis_policy_maps *maps,
                                         __u32 source, __u32 target, const struct lapis_gen_bundle *bundle)
{
	if (source == target || source > LAPIS_BUNDLE_SLOTS || target >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	int rc = lapis_bundle_stage(bundles_fd, target, bundle);
	if (!rc) rc = lapis_stage_policy(maps, source, target);
	if (!rc) rc = lapis_seed_policy_slot(bundles_fd, maps, bundle, source, target);
	return rc;
}

static inline int lapis_bundle_bootstrap(int bundles_fd, int control, const struct lapis_policy_maps *maps,
                                         const struct lapis_gen_bundle *bundle)
{
	struct lapis_tx_ctrl initial = {
		.state = TX_CONFIRMED, .tx_id = bundle->gen_id,
		.active_gen_id = bundle->gen_id, .fallback_gen_id = bundle->gen_id,
		.retired_slot = LAPIS_BUNDLE_SLOTS,
		.route = lapis_tx_route(bundle->gen_id, 0, TX_CONFIRMED, 0),
	};
	const __u32 zero = 0;
	int rc = lapis_stage_generation(bundles_fd, maps, LAPIS_BUNDLE_SLOTS, zero, bundle);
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

static inline __u32 lapis_staging_slot(const struct lapis_tx_ctrl *tx)
{
	if (tx->state == TX_PENDING) return LAPIS_BUNDLE_SLOTS;
	__u32 live = lapis_active_slot(tx);
	return live < LAPIS_BUNDLE_SLOTS ? (1U - live) : 0U;
}

static inline int lapis_bundle_publish_confirmed(int bundles_fd, int control, int admin,
                                                 const struct lapis_policy_maps *maps,
                                                 const struct lapis_gen_bundle *bundle)
{
	struct lapis_tx_ctrl tx;
	int rc = lapis_tx_read(control, &tx);
	if (rc) return rc;
	if (!tx.state) return lapis_bundle_bootstrap(bundles_fd, control, maps, bundle);
	__u32 slot = lapis_staging_slot(&tx);
	if (slot >= LAPIS_BUNDLE_SLOTS) return -EINVAL;
	struct lapis_admin_tx req = {
		.tx_id = bundle->gen_id, .gen_id = bundle->gen_id,
		.slot = slot, .deadline_boot_ns = ~0ULL,
	};
	rc = lapis_stage_generation(bundles_fd, maps, lapis_active_slot(&tx), slot, bundle);
	if (!rc) rc = lapis_tx_command(admin, ADMIN_ARM_TX, &req);
	if (!rc) rc = lapis_tx_command(admin, ADMIN_CONFIRM_TX, &req);
	return rc;
}
#endif

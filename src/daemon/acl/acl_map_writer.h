/* LAPIS Programmable eBPF ACL — Atomic 2-Slot BPF Map Writer (Sub-Gate 1A).
 *
 * Implements:
 *  - Create-and-swap FD for ARRAY_OF_MAPS (acl_lpm_v4_slots, acl_tss_slots) with kernel RCU auto-free.
 *  - Zero-syscall direct mmap bank write (< 50 us) for BPF_F_MMAPABLE acl_bmp_pool.
 *  - Inactive-slot scrub for acl_bind_map, acl_tuples, acl_complex_rules, and per-CPU acl_stats
 *    before atomic tx_ctrl flip (prevents slot-reuse pollution; RFC 6241 §8.4).
 */
#ifndef LAPIS_USER_ACL_MAP_WRITER_H
#define LAPIS_USER_ACL_MAP_WRITER_H

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "acl_compiler.h"

struct lapis_acl_map_fds {
	int bind_fd;
	int bmp_fd;
	int lpm_v4_slots_fd;
	int lpm_v6_slots_fd;
	int tuples_fd;
	int tss_slots_fd;
	int complex_fd;
	int stats_fd;
	int ext_fd;
	int frag_fd;
	int meters_fd;
	int ep_v4_slots_fd;
	int ep_v6_slots_fd;
	int aux_fd;
	int devmap_fd;
	__u64 *bmp_mmap;
	size_t bmp_mmap_bytes;
	struct lapis_acl_meters *meters_mmap;
	size_t meters_mmap_bytes;
	__u32 slot_rule_hwm[LAPIS_BUNDLE_SLOTS];
	__u32 slot_tuple_hwm[LAPIS_BUNDLE_SLOTS];
	__u32 slot_complex_hwm[LAPIS_BUNDLE_SLOTS];
	__u32 slot_ext_hwm[LAPIS_BUNDLE_SLOTS];
	__u32 slot_meter_hwm[LAPIS_BUNDLE_SLOTS];
	__u32 slot_redirect_targets[LAPIS_BUNDLE_SLOTS][LAPIS_ACL_MAX_REDIRECT];
	__u32 slot_redirect_count[LAPIS_BUNDLE_SLOTS];
};

void acl_map_fds_reset(struct lapis_acl_map_fds *fds);
int  acl_map_fds_init_from_obj(struct lapis_acl_map_fds *fds, struct bpf_object *obj);
void acl_map_fds_close(struct lapis_acl_map_fds *fds);

/* Write & scrub target_slot (inactive slot) atomically before ADMIN_ARM_TX. */
int acl_writer_stage_slot(struct lapis_acl_map_fds *fds, __u32 target_slot,
                          const struct lapis_acl_compiled *comp, unsigned ncpu);

/* Aggregate per-CPU acl_stats for active_slot & rule_idx. */
int acl_writer_read_stats(const struct lapis_acl_map_fds *fds, __u32 active_slot,
                          __u32 rule_idx, unsigned ncpu, struct lapis_acl_stats *out);

/* Sub-Gate 2.2: Atomic dual-slot schedule bitmask update & live RADIUS EP upsert/evict. */
int acl_writer_set_sched_mask(struct lapis_acl_map_fds *fds, __u64 mask);
int acl_writer_upsert_ep_v4(const struct lapis_acl_map_fds *fds, __u32 slot,
                            const struct lapis_acl_lpm_v4_key *key,
                            const struct lapis_acl_ep_val *val);
int acl_writer_evict_ep_v4(const struct lapis_acl_map_fds *fds, __u32 slot,
                           const struct lapis_acl_lpm_v4_key *key);
int acl_writer_swap_lpm_slot(struct lapis_acl_map_fds *fds, __u32 active_slot,
                             const struct lapis_acl_compiled *comp);

#endif /* LAPIS_USER_ACL_MAP_WRITER_H */

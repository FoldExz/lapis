/* BPF maps and writer/reader ownership:
 *   packet path writes: per-CPU banks, GCRA words (atomic), state tables fed by protocol evidence
 *   timer writes:       epoch, mode, baseline, slices, blocked, cand, scratch
 *   loader writes:      frozen generation bundles and ABI metadata
 * Epoch registration uses a shared short lock. */
#ifndef LAPIS_MAPS_H
#define LAPIS_MAPS_H
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "lapis.h"
#include "lapis_v4.h"

#define MAP(n, t, k, v, m) struct { __uint(type, t); __uint(max_entries, m); __type(key, k); __type(value, v); } n SEC(".maps")
#define MAPF(n, t, k, v, m, f) struct { __uint(type, t); __uint(max_entries, m); __uint(map_flags, f); __type(key, k); __type(value, v); } n SEC(".maps")

struct bundle_inner_map {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, LAPIS_INNER_FLAGS);
	__type(key, __u32);
	__type(value, struct lapis_gen_bundle);
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, LAPIS_BUNDLE_SLOTS);
	__type(key, __u32);
	__array(values, struct bundle_inner_map);
} bundle_outer SEC(".maps");
MAP(tx_ctrl, BPF_MAP_TYPE_ARRAY, __u32, struct lapis_tx_ctrl, 1);
MAP(abi_meta, BPF_MAP_TYPE_ARRAY, __u32, struct lapis_abi_meta, 1);
struct scope_inner_map {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LAPIS_LOCAL_ADDRS + 1);
	__uint(map_flags, LAPIS_SCOPE_FLAGS);
	__uint(key_size, sizeof(struct lapis_scope_key));
	__uint(value_size, sizeof(struct lapis_local_scope));
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__array(values, struct scope_inner_map);
} local_scope_map SEC(".maps");
MAP(epoch,   BPF_MAP_TYPE_ARRAY, __u32, struct epoch_s, 1);
MAP(win_cpu, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct win_cpu_s, 1);
MAP(tcp_cps_tat, BPF_MAP_TYPE_ARRAY, __u32, __u64, LAPIS_BUNDLE_SLOTS * LAPIS_TCP_CPS_RULES);

/* per-CPU window data (two banks, lazily reset by the owning CPU) */
MAP(btag,  BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct bank_tag, 1);
MAP(pcb,   BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pc_bank, 2);
MAP(hll,   BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct hll_reg, 2 * C_N);
MAP(ss,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct ss_bank, 2);
#if LAPIS_ABI == 12
struct v3_capture_source { __u64 id, packets, nonverified; };
struct v3_sources {
	struct v3_capture_source entries[V3_CAPTURE_SRC_SLOTS];
};
struct v3_capture_bucket {
	__u64 generation, start_ns;
	__u32 epoch, mixed, source_loss, pad;
	struct v3_capture_counts counts;
	struct v3_sources sources;
};
struct v3_capture_pins { __u32 active[2]; };
struct v3_source_history {
	__u64 generation, end_ns, nonest_pps;
	__u32 epoch, valid;
	struct v3_sources sources;
};
struct v3_capture_timer {
	__u64 loss, generation, capture_drops, previous_capture_drops;
	__u32 started, loss_changed, epoch, pad;
	struct v3_capture_event merged;
	struct v3_shadow_params shadow_params;
	struct v3_sources sources;
	struct v3_source_history history[C_N];
};
MAP(v3_ingress, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v3_capture_bucket, 2 * C_N);
MAP(v3_reverse, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v3_capture_bucket, 2 * C_N);
MAP(v3_pins, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v3_capture_pins, 2);
MAP(v3_loss, BPF_MAP_TYPE_ARRAY, __u32, __u64, 1);
MAP(v3_timer, BPF_MAP_TYPE_ARRAY, __u32, struct v3_capture_timer, 1);
struct v3_dns_key {
	__u64 generation;
	struct dnsq_key dns;
	__u32 pad;
};
MAP(v3_dns, BPF_MAP_TYPE_LRU_HASH, struct v3_dns_key, __u64, 16384);
struct v3_tcp_key {
	__u64 generation;
	__u32 client, server, client_next, server_next;
	__u16 client_port, server_port;
	__u32 pad;
};
struct v3_echo_key {
	__u64 generation;
	__u32 client, server;
	__u16 id, seq;
	__u32 pad;
};
MAP(v3_tcp_ctx, BPF_MAP_TYPE_LRU_HASH, struct v3_tcp_key, __u64, 16384);
MAP(v3_echo_ctx, BPF_MAP_TYPE_LRU_HASH, struct v3_echo_key, __u64, 4096);
struct v3_udp_echo_key {
	__u64 generation;
	__u32 client, server;
	__u16 client_port, server_port, len, pad;
	__u8 payload[V3_UDP_ECHO_MAX];
};
MAP(v3_udp_echo_ctx, BPF_MAP_TYPE_LRU_HASH, struct v3_udp_echo_key, __u64, 1024);
MAP(v3_udp_echo_key, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v3_udp_echo_key, 1);
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 17); } v3_events SEC(".maps");
#endif
MAP(why_cnt, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct why_s, 1);
/* One slot per XDP action (0 aborted, 1 drop, 2 pass, 3 tx, 4 redirect), counted at the single exit of lapis_in. */
MAP(verdict_cnt, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, 8);
MAPF(sockobs_scope, BPF_MAP_TYPE_ARRAY, __u32, struct lapis_observer_scope, 1, BPF_F_RDONLY_PROG);
MAP(sk_established, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, 1);
MAP(sk_born, BPF_MAP_TYPE_LRU_HASH, struct hs_key, __u64, 1024);
/* Packet context holds the 132-byte canonical DNS question (RFC 5452).
 * Keep it in per-CPU scratch storage instead of the XDP call stack. XDP runs
 * non-reentrantly per CPU, and the context is consumed before return. */
MAP(pctx_scratch, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pctx, 1);
MAP(egress_scratch, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pctx, 1);
union ml_workspace {
	struct lapis_q14_mlp pc;
#if LAPIS_ENABLE_PROPOSAL
	struct lapis_prop_mlp prop;
#endif
#if LAPIS_ABI == 12
	struct {
		struct v3_obs obs;
		struct v3_baseline_state ms;
		struct v3_feat_aux aux;
	} v3;
#endif
};
MAP(ml_scratch, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, union ml_workspace, 1);

/* Format-5 telemetry only. These maps are per object and have no ABI pins.
 * Limit exact source tracking to sixteen distinct IDs per class and window. */
#define E13_SOURCES 16
struct e13_source { __u64 id, count; };
struct e13_counts {
	__u64 offered, structural, bytes_clipped, start_ns;
	struct e13_source src[E13_SOURCES];
	__u32 epoch, incomplete;
};
struct e13_history {
	__u64 baseline_q14, gen;
	__u32 epoch, windows;
};
struct e13_timer_state {
	struct e13_history history[C_N];
	struct e13_counts merged;
	__u64 start_loss, retired_loss;
	__u32 tracked_epoch;
	int started, window_complete;
};
MAP(e13_offered, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct e13_counts, 2 * C_N);
MAP(e13_timer, BPF_MAP_TYPE_ARRAY, __u32, struct e13_timer_state, 1);
MAP(e13_loss, BPF_MAP_TYPE_ARRAY, __u32, __u64, 1);

/* LAPIS v4 shadow-first / selectable-enforcement maps (per-object, unpinned, non-ABI-10-breaking). */
MAP(v4_obs_bank, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v4_obs_counts, 2 * C_N);
MAP(v4_ss_bank, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v4_ss_bank, 2 * C_N);
MAP(v4_rev_bank, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v4_rev_counts, 2);
MAP(v4_loss, BPF_MAP_TYPE_ARRAY, __u32, __u64, 1);
MAP(v4_state, BPF_MAP_TYPE_ARRAY, __u32, struct v4_cls_state, V4_ENG_N * C_N);
MAP(v4_ctrl, BPF_MAP_TYPE_ARRAY, __u32, struct v4_ctrl_cfg, 1);
MAP(v4_scratch, BPF_MAP_TYPE_ARRAY, __u32, struct v4_scratch_buf, 1);

/* admission state */
MAP(verified, BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 32768);
MAP(chal_verified, BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 8192);
/* New admissions use the larger table. Keep the ABI 10 map for older pins. */
MAPF(chal_grants, BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 65536, BPF_F_NO_COMMON_LRU);
MAP(chal_src, BPF_MAP_TYPE_ARRAY, __u32, lapis_meter, LAPIS_UNV_BUD);
#define V6_METER_SIZE LAPIS_V6_BUD
/* Separate source and prefix meters for unverified, verified and control traffic. */
MAP(v6_bud, BPF_MAP_TYPE_ARRAY, __u32, lapis_meter, 6 * V6_METER_SIZE);
/* Separate inner maps also separate LRU capacity and eviction. */
#define POLICY_LRU(name, key_type, value_type, capacity, flags) \
	struct name##_inner { \
		__uint(type, BPF_MAP_TYPE_LRU_HASH); \
		__uint(max_entries, capacity); \
		__uint(map_flags, flags); \
		__uint(key_size, sizeof(key_type)); \
		__uint(value_size, sizeof(value_type)); \
	}; \
	struct { \
		__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS); \
		__uint(max_entries, LAPIS_BUNDLE_SLOTS); \
		__type(key, __u32); \
		__array(values, struct name##_inner); \
	} name SEC(".maps")
POLICY_LRU(blocked, struct skey, struct blocked_ent, LAPIS_BLOCK_MAX, 0);
MAPF(manual_blocks, BPF_MAP_TYPE_HASH, __u32, struct manual_block, LAPIS_BLOCK_MAX, BPF_F_RDONLY_PROG);
MAPF(v6_blocks, BPF_MAP_TYPE_HASH, struct v6_block_key, __u64, LAPIS_V6_BLOCK_MAX, BPF_F_RDONLY_PROG);
#if LAPIS_COMPAT_PROOF_MAP
POLICY_LRU(proof_bud, struct proof_bud_key, __u64, LAPIS_PROOF_BUD_MAX, 0);
#endif
MAP(ingress_blocks, BPF_MAP_TYPE_HASH, struct port_block_key, __u64, LAPIS_PORT_BLOCK_MAX);
/* One reserved entry stores an upper bound on all rule deadlines. */
MAP(ingress_prefix, BPF_MAP_TYPE_HASH, struct prefix_block_key, __u64, LAPIS_PREFIX_BLOCK_MAX + 1);
MAP(ingress_multi, BPF_MAP_TYPE_HASH, struct acl_rule, __u64, LAPIS_ACL_MAX + 1);
MAPF(block_gate, BPF_MAP_TYPE_ARRAY, __u32, __u64, 1, BPF_F_RDONLY_PROG);
MAPF(unv_bud, BPF_MAP_TYPE_ARRAY, __u32, lapis_meter, LAPIS_BUNDLE_SLOTS * LAPIS_UNV_BUD, BPF_F_MMAPABLE);
MAPF(ver_bud, BPF_MAP_TYPE_ARRAY, __u32, lapis_meter, LAPIS_BUNDLE_SLOTS * LAPIS_VER_BUD, BPF_F_MMAPABLE);
MAPF(pfx_bud, BPF_MAP_TYPE_ARRAY, __u32, lapis_meter, LAPIS_BUNDLE_SLOTS * LAPIS_PFX_BUD, BPF_F_MMAPABLE);
MAP(glob_bud, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct slice, LAPIS_BUNDLE_SLOTS * C_N * LV_N);
MAP(svc_policy, BPF_MAP_TYPE_HASH, struct svc_key, struct svc_ent, 256);

/* protocol evidence tables, all bounded LRU */
MAPF(chal_consumed, BPF_MAP_TYPE_LRU_HASH, struct chal_replay_key, __u8, CHAL_REPLAY_MAX, BPF_F_NO_COMMON_LRU);
MAPF(tcp_hs,    BPF_MAP_TYPE_LRU_HASH, struct hs_key,   struct hs_ent,  65536, BPF_F_NO_COMMON_LRU);
MAPF(tcp_flow,  BPF_MAP_TYPE_LRU_HASH, struct hs_key,   struct flow_ent, 131072, BPF_F_NO_COMMON_LRU);
MAPF(ipv6_tx, BPF_MAP_TYPE_LRU_HASH, struct v6_evidence_key, struct exp_ent, 32768, BPF_F_NO_COMMON_LRU);
MAPF(dns_q,     BPF_MAP_TYPE_LRU_HASH, struct dnsq_key, struct dnsq_ent, 65536, BPF_F_NO_COMMON_LRU);
MAP(icmp_echo, BPF_MAP_TYPE_LRU_HASH, struct echo_key, struct exp_ent, 16384);
MAPF(udp_assoc, BPF_MAP_TYPE_LRU_HASH, struct u5_key,   struct exp_ent, 65536, BPF_F_NO_COMMON_LRU);
MAPF(udp_server, BPF_MAP_TYPE_LRU_HASH, struct u5_key, struct exp_ent, 65536, BPF_F_NO_COMMON_LRU);
MAP(udp_quote, BPF_MAP_TYPE_LRU_HASH, struct u5_key,   struct exp_ent, 65536);
MAP(arp_mac,   BPF_MAP_TYPE_LRU_HASH, __u64,           struct arp_ent, 16384);

/* periodic-path state (timer is the only writer) */
MAP(mode_map,  BPF_MAP_TYPE_ARRAY, __u32, struct mode_s, LAPIS_BUNDLE_SLOTS * C_N);

MAP(tstate,    BPF_MAP_TYPE_ARRAY, __u32, struct tstate, 1);
MAP(hll_cur,   BPF_MAP_TYPE_ARRAY, __u32, struct hll_reg, C_N);
MAP(hll_prev,  BPF_MAP_TYPE_ARRAY, __u32, struct hll_reg, C_N);
MAP(cand,      BPF_MAP_TYPE_ARRAY, __u32, struct cand_ent, CAND_N);   /* timer scratch: the ONLY writer is the timer */
MAP(timer_ctl, BPF_MAP_TYPE_ARRAY, __u32, struct tctl, 1);

struct events_map { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 22); } events SEC(".maps");

/* Test hooks */
#ifdef LAPIS_TEST
MAP(test_now, BPF_MAP_TYPE_ARRAY, __u32, __u64, 1);
MAP(test_if,  BPF_MAP_TYPE_ARRAY, __u32, __u32, 1);
MAP(test_io,  BPF_MAP_TYPE_ARRAY, __u32, struct test_io, 1);
MAP(test_v4_io, BPF_MAP_TYPE_ARRAY, __u32, struct v4_test_io, 1);
#if LAPIS_ABI == 12
MAP(test_v3_io, BPF_MAP_TYPE_ARRAY, __u32, struct v3_score_fixture, 1);
#endif
static __always_inline __u64 L_NOW(void)
{ __u32 z = 0; __u64 *v = bpf_map_lookup_elem(&test_now, &z); return v ? *v : 0; }
#define L_BOOT() L_NOW()
static __always_inline __u32 L_INGRESS(struct xdp_md *ctx)
{ (void)ctx; __u32 z = 0; __u32 *v = bpf_map_lookup_elem(&test_if, &z); return v ? *v : 0; }
#else
#define L_NOW() bpf_ktime_get_ns()
#define L_BOOT() bpf_ktime_get_boot_ns()
#define L_INGRESS(ctx) ((ctx)->ingress_ifindex)
#endif
#endif

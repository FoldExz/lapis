/* LAPIS v5 (ABI 15) BPF maps and writer/reader ownership:
 *   packet path writes: per-CPU banks, GCRA words (atomic), protocol evidence LRU,
 *                       verified_host, udp_pending, v5_src_obs_{0,1}, v5_src_cand
 *   timer writes:       epoch, mode_map, slices, blocked, cand, tstate,
 *                       v5_macro_state, v5_pop_state, v5_src_state, v5_src_policy
 *   loader writes:      2-slot flat cfg_bundles, tx_ctrl, abi_meta, local_scope_map
 *
 * Clean-slate ABI 15:
 *   - Flat 2-slot cfg_bundles + flat blocked LRU (no ARRAY_OF_MAPS blocked copy; closes W4-04)
 *   - No legacy E13, LAPIS+A, v3 capture, or proof_bud maps.
 */
#ifndef LAPIS_MAPS_H
#define LAPIS_MAPS_H
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "lapis.h"
#include "lapis_v4.h"
#include "lapis_v5_persrc.h"

#define MAP(n, t, k, v, m) struct { __uint(type, t); __uint(max_entries, m); __type(key, k); __type(value, v); } n SEC(".maps")
#define MAPF(n, t, k, v, m, f) struct { __uint(type, t); __uint(max_entries, m); __uint(map_flags, f); __type(key, k); __type(value, v); } n SEC(".maps")

/* Live O(1) XDP per-source accumulator wrapping struct v5_src_obs (96 bytes). */
struct v5_src_live_obs {
	struct v5_src_obs obs;     /* 64 B: passed directly to v5_persrc_step() */
	__u64 last_ts_ns;          /* last forward packet timestamp */
	__u64 prev_iat_ns;         /* previous IAT delta */
	__u32 epoch;               /* epoch this bank entry belongs to */
	__u32 flags_word;          /* atomic V5_OBS_F_* bits */
	__u16 last_len;            /* previous packet wire length */
	__u16 last_dport;          /* previous L4 destination port */
	__u16 cur_sub_pkts;        /* packet count in cur_sub_idx */
	__u8  cur_sub_idx;         /* current sub-window 0..15 */
	__u8  pad0;
};
_Static_assert(sizeof(struct v5_src_live_obs) == 96 && sizeof(struct v5_src_live_obs) % 8 == 0,
               "v5_src_live_obs layout");

/* 2-slot flat atomic configuration array & transaction control (closes W4-04). */
MAP(cfg_bundles, BPF_MAP_TYPE_ARRAY, __u32, struct lapis_gen_bundle, LAPIS_BUNDLE_SLOTS);
MAP(tx_ctrl,     BPF_MAP_TYPE_ARRAY, __u32, struct lapis_tx_ctrl, 1);
MAP(abi_meta,    BPF_MAP_TYPE_ARRAY, __u32, struct lapis_abi_meta, 1);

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

MAP(epoch,       BPF_MAP_TYPE_ARRAY,        __u32, struct epoch_s, 1);
MAP(win_cpu,     BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct win_cpu_s, 1);
MAP(tcp_cps_tat, BPF_MAP_TYPE_ARRAY,        __u32, __u64, LAPIS_BUNDLE_SLOTS * LAPIS_TCP_CPS_RULES);

/* per-CPU window data (two banks, lazily reset by the owning CPU) */
MAP(btag,        BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct bank_tag, 1);
MAP(pcb,         BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pc_bank, 2);
MAP(hll,         BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct hll_reg, 2 * C_N);
MAP(ss,          BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct ss_bank, 2);

MAP(why_cnt,     BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct why_s, 1);
MAP(verdict_cnt, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, LAPIS_VERDICT_STRIDE);
MAP(verdict_side, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, VERDICT_SIDE_COUNT * LAPIS_VERDICT_STRIDE);
MAPF(sockobs_scope, BPF_MAP_TYPE_ARRAY,     __u32, struct lapis_observer_scope, 1, BPF_F_RDONLY_PROG);
MAP(sk_established, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, 1);
MAP(sk_born,     BPF_MAP_TYPE_LRU_HASH,     struct hs_key, __u64, 1024);

/* Per-CPU packet scratch (keeps 132B DNS question & IPv6 parse off XDP stack). */
MAP(pctx_scratch,   BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pctx, 1);
MAP(egress_scratch, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pctx, 1);

/* Tier 2A Macro Class Guard (LAPIS-R+ / selectable macro engines; pre-action). */
MAP(v5_obs_bank,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v4_obs_counts, 2 * C_N);
MAP(v5_ss_bank,     BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v4_ss_bank, 2 * C_N);
MAP(v5_rev_bank,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct v4_rev_counts, 2);
MAP(v5_loss,        BPF_MAP_TYPE_ARRAY,        __u32, __u64, 1);
MAP(v5_macro_state, BPF_MAP_TYPE_ARRAY,        __u32, struct v4_cls_state, V4_ENG_N * C_N);
MAP(v5_scratch,     BPF_MAP_TYPE_ARRAY,        __u32, struct v4_scratch_buf, 1);

/* Tier 2B Micro Per-Source In-Kernel ML (v5-PerSrc-LODA). */
MAPF(v5_src_policy, BPF_MAP_TYPE_LRU_HASH, __u32, struct v5_src_policy_ent, 32768, BPF_F_NO_COMMON_LRU);
MAP(v5_src_obs_0,   BPF_MAP_TYPE_LRU_HASH, __u32, struct v5_src_live_obs, V5_SRC_OBS_MAX);
MAP(v5_src_obs_1,   BPF_MAP_TYPE_LRU_HASH, __u32, struct v5_src_live_obs, V5_SRC_OBS_MAX);
MAP(v5_src_cand,    BPF_MAP_TYPE_ARRAY,    __u32, struct v5_cand_ring, 2);
MAP(v5_pop_state,   BPF_MAP_TYPE_ARRAY,    __u32, struct v5_pop_state, 1);
MAPF(v5_src_state,  BPF_MAP_TYPE_LRU_HASH, __u32, struct v5_src_state, 32768, BPF_F_NO_COMMON_LRU);

/* admission state */
MAP(verified,       BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 32768);
MAPF(verified_host, BPF_MAP_TYPE_LRU_HASH, __u32, struct verified_host_ent, 32768, BPF_F_NO_COMMON_LRU);
MAP(chal_verified,  BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 8192);
MAPF(chal_grants,   BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 65536, BPF_F_NO_COMMON_LRU);
MAP(chal_src,       BPF_MAP_TYPE_ARRAY,    __u32, lapis_meter, LAPIS_UNV_BUD);
#define V6_METER_SIZE LAPIS_V6_BUD
MAP(v6_bud,         BPF_MAP_TYPE_ARRAY,    __u32, lapis_meter, 6 * V6_METER_SIZE);

/* Flat blocked map (replaces 3-slot ARRAY_OF_MAPS; zero copy on config commit). */
MAP(blocked,        BPF_MAP_TYPE_LRU_HASH, struct skey, struct blocked_ent, LAPIS_BLOCK_MAX);
MAPF(manual_blocks, BPF_MAP_TYPE_HASH,     __u32, struct manual_block, LAPIS_BLOCK_MAX, BPF_F_RDONLY_PROG);
MAPF(v6_blocks,     BPF_MAP_TYPE_HASH,     struct v6_block_key, __u64, LAPIS_V6_BLOCK_MAX, BPF_F_RDONLY_PROG);
MAP(ingress_blocks, BPF_MAP_TYPE_HASH,     struct port_block_key, __u64, LAPIS_PORT_BLOCK_MAX);
MAP(ingress_prefix, BPF_MAP_TYPE_HASH,     struct prefix_block_key, __u64, LAPIS_PREFIX_BLOCK_MAX + 1);
MAP(ingress_multi,  BPF_MAP_TYPE_HASH,     struct acl_rule, __u64, LAPIS_ACL_MAX + 1);
MAPF(block_gate,    BPF_MAP_TYPE_ARRAY,    __u32, __u64, 1, BPF_F_RDONLY_PROG);

MAPF(unv_bud,       BPF_MAP_TYPE_ARRAY,    __u32, lapis_meter, LAPIS_BUNDLE_SLOTS * LAPIS_UNV_BUD, BPF_F_MMAPABLE);
MAPF(ver_bud,       BPF_MAP_TYPE_ARRAY,    __u32, lapis_meter, LAPIS_BUNDLE_SLOTS * LAPIS_VER_BUD, BPF_F_MMAPABLE);
MAPF(pfx_bud,       BPF_MAP_TYPE_ARRAY,    __u32, lapis_meter, LAPIS_BUNDLE_SLOTS * LAPIS_PFX_BUD, BPF_F_MMAPABLE);
MAP(glob_bud,       BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct slice, LAPIS_BUNDLE_SLOTS * C_N * LV_N);
MAP(svc_policy,     BPF_MAP_TYPE_HASH,     struct svc_key, struct svc_ent, 256);

/* protocol evidence tables, all bounded LRU */
MAPF(chal_consumed, BPF_MAP_TYPE_LRU_HASH, struct chal_replay_key, __u8, CHAL_REPLAY_MAX, BPF_F_NO_COMMON_LRU);
MAPF(tcp_hs,        BPF_MAP_TYPE_LRU_HASH, struct hs_key,   struct hs_ent,   65536, BPF_F_NO_COMMON_LRU);
MAPF(tcp_flow,      BPF_MAP_TYPE_LRU_HASH, struct hs_key,   struct flow_ent, 131072, BPF_F_NO_COMMON_LRU);
MAPF(ipv6_tx,       BPF_MAP_TYPE_LRU_HASH, struct v6_evidence_key, struct exp_ent, 32768, BPF_F_NO_COMMON_LRU);
MAPF(dns_q,         BPF_MAP_TYPE_LRU_HASH, struct dnsq_key, struct dnsq_ent, 65536, BPF_F_NO_COMMON_LRU);
MAP(icmp_echo,      BPF_MAP_TYPE_LRU_HASH, struct echo_key, struct exp_ent,  16384);
MAPF(udp_assoc,     BPF_MAP_TYPE_LRU_HASH, struct u5_key,   struct exp_ent,  65536, BPF_F_NO_COMMON_LRU);
/* Separate pending vs active UDP server LRU tables (closes W2-05 spoofed churn). */
MAPF(udp_pending,   BPF_MAP_TYPE_LRU_HASH, struct u5_key,   struct exp_ent,  65536, BPF_F_NO_COMMON_LRU);
MAPF(udp_server,    BPF_MAP_TYPE_LRU_HASH, struct u5_key,   struct exp_ent,  65536, BPF_F_NO_COMMON_LRU);
MAP(udp_quote,      BPF_MAP_TYPE_LRU_HASH, struct u5_key,   struct exp_ent,  65536);
MAP(arp_mac,        BPF_MAP_TYPE_LRU_HASH, __u64,           struct arp_ent,  16384);

/* periodic-path state (timer is the only writer) */
MAP(mode_map,  BPF_MAP_TYPE_ARRAY, __u32, struct mode_s,   LAPIS_BUNDLE_SLOTS * C_N);
MAP(tstate,    BPF_MAP_TYPE_ARRAY, __u32, struct tstate,   1);
MAP(hll_cur,   BPF_MAP_TYPE_ARRAY, __u32, struct hll_reg,  C_N);
MAP(hll_prev,  BPF_MAP_TYPE_ARRAY, __u32, struct hll_reg,  C_N);
MAP(cand,      BPF_MAP_TYPE_ARRAY, __u32, struct cand_ent, CAND_N);
MAP(timer_ctl, BPF_MAP_TYPE_ARRAY, __u32, struct tctl,     1);

struct events_map { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 22); } events SEC(".maps");

/* Test hooks */
#ifdef LAPIS_TEST
MAP(test_now,   BPF_MAP_TYPE_ARRAY, __u32, __u64, 1);
MAP(test_if,    BPF_MAP_TYPE_ARRAY, __u32, __u32, 1);
MAP(test_io,    BPF_MAP_TYPE_ARRAY, __u32, struct test_io, 1);
MAP(test_v4_io, BPF_MAP_TYPE_ARRAY, __u32, struct v4_test_io, 1);
MAP(test_v5_io, BPF_MAP_TYPE_ARRAY, __u32, struct v5_test_io, 1);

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

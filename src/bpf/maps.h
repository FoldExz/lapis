/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS 0.x BPF maps and writer/reader ownership:
 *   packet path writes: per-CPU banks, GCRA words (atomic), protocol evidence LRU,
 *                       verified_host, udp_pending, micro_src_obs_{0,1}, micro_src_cand
 *   timer writes:       epoch, mode_map, slices, blocked, cand, tstate,
 *                       macro_state, micro_pop_state, micro_src_state, micro_src_policy
 *   loader writes:      2-slot flat cfg_bundles, tx_ctrl, runtime_meta, local_scope_map
 *
 * Clean-slate schema (LAPIS_SCHEMA_VERSION == 1):
 *   - Flat 2-slot cfg_bundles + flat blocked LRU (no ARRAY_OF_MAPS blocked copy; closes W4-04)
 *   - No legacy E13, LAPIS+A, v3 capture, or proof_bud maps.
 */
#ifndef LAPIS_MAPS_H
#define LAPIS_MAPS_H
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "lapis/types.h"
#include "lapis/acl.h"
#include "lapis/ml/macro_detector.h"
#include "lapis/ml/micro_detector.h"

#define MAP(n, t, k, v, m) struct { __uint(type, t); __uint(max_entries, m); __type(key, k); __type(value, v); } n SEC(".maps")
#define MAPF(n, t, k, v, m, f) struct { __uint(type, t); __uint(max_entries, m); __uint(map_flags, f); __type(key, k); __type(value, v); } n SEC(".maps")

/* Live O(1) XDP per-source accumulator wrapping struct micro_src_obs (112 bytes). */
#define MICRO_EPOCH_RESET_BIT 0x80000000U
struct micro_src_live_obs {
	struct micro_src_obs obs;     /* 64 B: passed directly to micro_persrc_step() */
	__u64 last_ts_ns;          /* last forward packet timestamp (atomic CAS) */
	__u64 prev_iat_ns;         /* previous IAT delta (atomic CAS) */
	__u64 len_dport_word;      /* packed [len_min:16 | len_max:16 | last_len:16 | last_dport:16] */
	__u32 sub_state_word;      /* [15:0] 16-bin active sub-window mask */
	__u32 epoch;               /* epoch this bank entry belongs to (bit31 = reset in progress) */
	__u32 flags_word;          /* atomic MICRO_OBS_F_* bits */
	__u32 prob_drop_pkts;      /* C2-P0-1: W_DROP_ML_PROBATION drops (was pad_obs; 0 ABI change) */
	__u64 sub_word64;          /* [63:32] full 32-bit active sub-window pkts | [31:0] sub_idx (was pad_tail) */
	__u32 key_ip;              /* CONC-AUD-04: embedded key_ip for lockless LRU_HASH reuse detection */
	__u32 pad_ip;
};
_Static_assert(sizeof(struct micro_src_live_obs) == 120 && sizeof(struct micro_src_live_obs) % 8 == 0,
               "micro_src_live_obs layout");

/* 2-slot flat atomic configuration array & transaction control (closes W4-04). */
MAP(cfg_bundles, BPF_MAP_TYPE_ARRAY, __u32, struct lapis_gen_bundle, LAPIS_BUNDLE_SLOTS);
MAP(tx_ctrl,     BPF_MAP_TYPE_ARRAY, __u32, struct lapis_tx_ctrl, 1);
MAP(runtime_meta, BPF_MAP_TYPE_ARRAY, __u32, struct lapis_runtime_meta, 1);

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

/* per-CPU window data (two banks, lazily reset by the owning CPU) */
MAP(btag,        BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct bank_tag, 1);
MAP(pcb,         BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pc_bank, 2);
MAP(hll,         BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct hll_reg, 2 * C_N);
MAP(ss,          BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct ss_bank, 2);

MAP(why_cnt,     BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct why_s, 1);
MAP(verdict_stats, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, LAPIS_VERDICT_TOTAL_ENTRIES);
MAPF(sockobs_scope, BPF_MAP_TYPE_ARRAY,     __u32, struct lapis_observer_scope, 1, BPF_F_RDONLY_PROG);
MAP(sk_established, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, 1);
MAP(sk_born,     BPF_MAP_TYPE_LRU_HASH,     struct hs_key, __u64, 1024);

/* Passive real-traffic latency histogram (RFC 2681 / RFC 6298, 10 log buckets in us):
 * 0:<1ms, 1:1-2ms, 2:2-5ms, 3:5-10ms, 4:10-25ms, 5:25-50ms, 6:50-100ms, 7:100-250ms, 8:250ms-1s, 9:>1s */
#define LAPIS_LAT_BUCKETS 10U
MAP(lat_hist,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, LAPIS_LAT_BUCKETS);

static __always_inline void lat_hist_record_us(__u64 rtt_us)
{
	__u32 b;
	if (rtt_us < 1000ULL) b = 0;
	else if (rtt_us < 2000ULL) b = 1;
	else if (rtt_us < 5000ULL) b = 2;
	else if (rtt_us < 10000ULL) b = 3;
	else if (rtt_us < 25000ULL) b = 4;
	else if (rtt_us < 50000ULL) b = 5;
	else if (rtt_us < 100000ULL) b = 6;
	else if (rtt_us < 250000ULL) b = 7;
	else if (rtt_us < 1000000ULL) b = 8;
	else b = 9;
	__u64 *cnt = bpf_map_lookup_elem(&lat_hist, &b);
	if (cnt) (*cnt)++;
}

/* Per-CPU packet scratch (keeps 132B DNS question & IPv6 parse off XDP stack). */
MAP(pctx_scratch,   BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pctx, 1);
MAP(egress_scratch, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pctx, 1);

/* Tier 2A Macro Class Guard (LAPIS-R+ / selectable macro engines; pre-action). */
MAP(macro_obs_bank,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct macro_obs_counts, 2 * C_N);
MAP(macro_ss_bank,     BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct macro_ss_bank_s, 2 * C_N);
MAP(macro_rev_bank,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct macro_rev_counts, 2);
MAP(macro_loss,        BPF_MAP_TYPE_ARRAY,        __u32, __u64, 1);
MAP(macro_state, BPF_MAP_TYPE_ARRAY,        __u32, struct macro_cls_state, MACRO_ENG_N * C_N);
MAP(macro_scratch,     BPF_MAP_TYPE_ARRAY,        __u32, struct macro_scratch_buf, 1);

/* Tier 2B Micro Per-Source In-Kernel ML (v5-PerSrc-LODA). */
MAP(micro_src_policy, BPF_MAP_TYPE_LRU_HASH, __u32, struct micro_src_policy_ent, 32768);
MAPF(micro_src_obs_0,   BPF_MAP_TYPE_LRU_HASH, __u32, struct micro_src_live_obs, MICRO_SRC_OBS_MAX, BPF_F_NO_COMMON_LRU);
MAPF(micro_src_obs_1,   BPF_MAP_TYPE_LRU_HASH, __u32, struct micro_src_live_obs, MICRO_SRC_OBS_MAX, BPF_F_NO_COMMON_LRU);
MAP(micro_src_cand,    BPF_MAP_TYPE_ARRAY,    __u32, struct micro_cand_ring, 2);
/* AUD-S71-MQ-IAT: Lockless per-CPU IAT tracker (internal unpinned map; zero ABI change). */
#define MICRO_IAT_PCPU_SLOTS 4096U
struct micro_iat_slot {
	__u32 ip;
	__u32 epoch;
	__u64 last_ts_ns;
	__u64 prev_iat_ns;
};
MAP(micro_iat_pcpu,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct micro_iat_slot, MICRO_IAT_PCPU_SLOTS);
MAP(micro_pop_state,   BPF_MAP_TYPE_ARRAY,    __u32, struct micro_pop_state, 1);
MAP(micro_src_state,  BPF_MAP_TYPE_LRU_HASH, __u32, struct micro_src_state, 32768);

/* admission state */
MAP(verified,       BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 32768);
MAPF(verified_host, BPF_MAP_TYPE_LRU_HASH, __u32, struct verified_host_ent, 32768, BPF_F_NO_COMMON_LRU);
MAP(chal_verified,  BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 8192);
MAPF(chal_grants,   BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 65536, BPF_F_NO_COMMON_LRU);
#define V6_METER_SIZE LAPIS_V6_BUD

/* Flat blocked map (replaces 3-slot ARRAY_OF_MAPS; zero copy on config commit). */
MAP(blocked,        BPF_MAP_TYPE_LRU_HASH, struct skey, struct blocked_ent, LAPIS_BLOCK_MAX);
/* Consolidated Tier-1 operational blocks (manual + ingress + v6 -> ops_blocks; prefix + gate -> ops_block_ctrl). */
MAPF(ops_blocks,     BPF_MAP_TYPE_HASH,  struct lapis_ops_block_key, struct lapis_ops_block_val, LAPIS_OPS_BLOCK_MAX, BPF_F_RDONLY_PROG | BPF_F_NO_PREALLOC);
MAPF(ops_block_ctrl, BPF_MAP_TYPE_ARRAY, __u32, struct lapis_ops_block_ctrl, LAPIS_OPS_CTRL_SLOTS, BPF_F_RDONLY_PROG);

/* Programmable eBPF ACL (Sub-Gate 1A IPv4 — 7 consolidated core maps; ingress_multi retired). */
MAP(acl_bind_map,      BPF_MAP_TYPE_HASH,  struct lapis_acl_bind_key, struct lapis_acl_bind, LAPIS_ACL_MAX_BINDS);
MAPF(acl_bmp_pool,     BPF_MAP_TYPE_ARRAY, __u32, __u64, LAPIS_ACL_BMP_TOTAL_ENTRIES, BPF_F_MMAPABLE);

struct acl_lpm_v4_inner_map {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, LAPIS_ACL_MAX_LPM_V4);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(key_size, sizeof(struct lapis_acl_lpm_v4_key));
	__uint(value_size, sizeof(__u64));
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, LAPIS_BUNDLE_SLOTS);
	__type(key, __u32);
	__array(values, struct acl_lpm_v4_inner_map);
} acl_lpm_v4_slots SEC(".maps");

struct acl_lpm_v6_inner_map {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, LAPIS_ACL_MAX_LPM_V6);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(key_size, sizeof(struct lapis_acl_lpm_v6_key));
	__uint(value_size, sizeof(__u64));
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, LAPIS_BUNDLE_SLOTS);
	__type(key, __u32);
	__array(values, struct acl_lpm_v6_inner_map);
} acl_lpm_v6_slots SEC(".maps");

MAP(acl_tuples,        BPF_MAP_TYPE_ARRAY, __u32, struct lapis_acl_tuple_def, LAPIS_BUNDLE_SLOTS * LAPIS_ACL_MAX_TUPLES);

struct acl_tss_inner_map {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LAPIS_ACL_MAX_RULES);
	__uint(key_size, sizeof(struct lapis_acl_tss_key));
	__uint(value_size, sizeof(struct lapis_ace));
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, LAPIS_BUNDLE_SLOTS);
	__type(key, __u32);
	__array(values, struct acl_tss_inner_map);
} acl_tss_slots SEC(".maps");

MAP(acl_complex_rules, BPF_MAP_TYPE_ARRAY,        __u32, struct lapis_ace, LAPIS_BUNDLE_SLOTS * LAPIS_ACL_MAX_COMPLEX);
MAP(acl_ext_match,     BPF_MAP_TYPE_ARRAY,        __u32, struct lapis_ace_ext, LAPIS_BUNDLE_SLOTS * LAPIS_ACL_MAX_EXT);
MAPF(acl_frag_cache,   BPF_MAP_TYPE_LRU_HASH,     struct lapis_acl_frag_key, struct lapis_frag_val, LAPIS_ACL_MAX_FRAG_CACHE, BPF_F_NO_COMMON_LRU);
MAPF(acl_meters,       BPF_MAP_TYPE_ARRAY,        __u32, struct lapis_acl_meters, LAPIS_ACL_METERS_TOTAL, BPF_F_MMAPABLE);
MAP(acl_stats,         BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct lapis_acl_stats, LAPIS_BUNDLE_SLOTS * LAPIS_ACL_MAX_RULES);

/* Sub-Gate 2.2: RFC 10065 Endpoint Groups (LPM + TTL) & Aux Hash (MAC/EP_APP/ICMP_TC). */
struct acl_ep_v4_inner_map {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, LAPIS_ACL_MAX_EP_V4);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(key_size, sizeof(struct lapis_acl_lpm_v4_key));
	__uint(value_size, sizeof(struct lapis_acl_ep_val));
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, LAPIS_BUNDLE_SLOTS);
	__type(key, __u32);
	__array(values, struct acl_ep_v4_inner_map);
} acl_ep_v4_slots SEC(".maps");

struct acl_ep_v6_inner_map {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, LAPIS_ACL_MAX_EP_V6);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(key_size, sizeof(struct lapis_acl_lpm_v6_key));
	__uint(value_size, sizeof(struct lapis_acl_ep_val));
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, LAPIS_BUNDLE_SLOTS);
	__type(key, __u32);
	__array(values, struct acl_ep_v6_inner_map);
} acl_ep_v6_slots SEC(".maps");

MAPF(acl_aux_hash,     BPF_MAP_TYPE_HASH, struct lapis_acl_aux_key, struct lapis_acl_aux_val, LAPIS_ACL_MAX_AUX, BPF_F_NO_PREALLOC);

/* Sub-Gate 2.3: XDP REDIRECT map (DEVMAP_HASH default ON; CPUMAP/XSKMAP compile-gated OFF). */
MAP(acl_devmap,        BPF_MAP_TYPE_DEVMAP_HASH, __u32, __u32, LAPIS_ACL_MAX_REDIRECT);
#ifndef CONFIG_LAPIS_ACL_XDP_CPUMAP
#define CONFIG_LAPIS_ACL_XDP_CPUMAP 0
#endif
#if CONFIG_LAPIS_ACL_XDP_CPUMAP
MAP(acl_cpumap,        BPF_MAP_TYPE_CPUMAP, __u32, struct bpf_cpumap_val, LAPIS_MAXCPU);
#endif
#ifndef CONFIG_LAPIS_ACL_XDP_XSKMAP
#define CONFIG_LAPIS_ACL_XDP_XSKMAP 0
#endif
#if CONFIG_LAPIS_ACL_XDP_XSKMAP
MAP(acl_xskmap,        BPF_MAP_TYPE_XSKMAP, __u32, __u32, LAPIS_MAXCPU);
#endif

/* Consolidated Tier-2 GCRA meter pool (unv_bud + ver_bud + pfx_bud + chal_src + v6_bud + tcp_cps_tat). */
MAPF(meter_pool,    BPF_MAP_TYPE_ARRAY,    __u32, lapis_meter, METER_POOL_TOTAL, BPF_F_MMAPABLE);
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
MAP(test_ctx,   BPF_MAP_TYPE_ARRAY, __u32, struct lapis_test_ctx, 1);
MAP(test_io,    BPF_MAP_TYPE_ARRAY, __u32, struct test_io, 1);
MAP(test_macro_io, BPF_MAP_TYPE_ARRAY, __u32, struct macro_test_io, 1);
MAP(test_micro_io, BPF_MAP_TYPE_ARRAY, __u32, struct micro_test_io, 1);

static __always_inline __u64 L_NOW(void)
{ __u32 z = 0; struct lapis_test_ctx *v = bpf_map_lookup_elem(&test_ctx, &z); return v ? v->now_ns : 0; }
#define L_BOOT() L_NOW()
static __always_inline __u32 L_INGRESS(struct xdp_md *ctx)
{ (void)ctx; __u32 z = 0; struct lapis_test_ctx *v = bpf_map_lookup_elem(&test_ctx, &z); return v ? v->ingress_ifindex : 0; }
#else
/* A17-2: Standardize all dataplane/TTL/expiry clocks to CLOCK_BOOTTIME so suspend/resume
 * cannot create monotonic-vs-boottime skew against tx deadlines or ops_blocks expiries. */
#define L_NOW() bpf_ktime_get_boot_ns()
#define L_BOOT() L_NOW()
#define L_INGRESS(ctx) ((ctx)->ingress_ifindex)
#endif
#endif

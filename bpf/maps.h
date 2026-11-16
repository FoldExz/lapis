/* Maps. Writer / reader discipline is part of the design (spec 4):
 *   packet path writes: per-CPU banks, GCRA words (atomic), state tables fed by protocol evidence
 *   timer writes:       epoch, mode, baseline, slices, blocked, cand, scratch
 *   loader writes:      cfg slots + cfg_idx
 * Epoch registration uses a shared short lock; challenge consumption uses its slot lock. */
#ifndef LAPIS_MAPS_H
#define LAPIS_MAPS_H
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "lapis.h"

#define MAP(n, t, k, v, m) struct { __uint(type, t); __uint(max_entries, m); __type(key, k); __type(value, v); } n SEC(".maps")
#define MAPF(n, t, k, v, m, f) struct { __uint(type, t); __uint(max_entries, m); __uint(map_flags, f); __type(key, k); __type(value, v); } n SEC(".maps")

/* configuration, double buffered */
MAP(cfg,     BPF_MAP_TYPE_ARRAY, __u32, struct lapis_cfg, 2);
MAP(cfg_idx, BPF_MAP_TYPE_ARRAY, __u32, __u32, 1);
MAP(epoch,   BPF_MAP_TYPE_ARRAY, __u32, struct epoch_s, 1);

/* per-CPU window data (two banks, lazily reset by the owning CPU) */
MAP(btag,  BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct bank_tag, 1);
MAP(pcb,   BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pc_bank, 2);
MAP(hll,   BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct hll_reg, 2 * C_N);
MAP(ss,    BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct ss_bank, 2);
MAP(why_cnt, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct why_s, 1);
/* One slot per XDP action (0 aborted, 1 drop, 2 pass, 3 tx, 4 redirect), counted at the single exit of lapis_in. */
MAP(verdict_cnt, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, __u64, 8);
/* Packet context is large because ABI 8 carries the canonical DNS question.
 * Keep it in per-CPU scratch storage instead of the XDP call stack. XDP runs
 * non-reentrantly per CPU, and the context is consumed before return. */
MAP(pctx_scratch, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct pctx, 1);

/* admission state */
MAP(verified, BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 32768);
MAP(chal_verified, BPF_MAP_TYPE_LRU_HASH, struct skey, struct verified_ent, 8192);
MAP(blocked,  BPF_MAP_TYPE_LRU_HASH, struct skey, struct blocked_ent, 65536);
MAP(unv_bud,  BPF_MAP_TYPE_ARRAY, __u32, __u64, 65536);
MAP(ver_bud,  BPF_MAP_TYPE_ARRAY, __u32, __u64, 16384);
MAP(pfx_bud,  BPF_MAP_TYPE_ARRAY, __u32, __u64, 16384);
MAP(glob_bud, BPF_MAP_TYPE_PERCPU_ARRAY, __u32, struct slice, C_N * LV_N);
MAP(svc_policy, BPF_MAP_TYPE_HASH, struct svc_key, struct svc_ent, 256);

/* protocol evidence tables, all bounded LRU */
MAP(tcp_chal, BPF_MAP_TYPE_ARRAY, __u32, struct chal_ent, CHAL_SLOTS);
MAP(tcp_hs,    BPF_MAP_TYPE_LRU_HASH, struct hs_key,   struct hs_ent,  65536);
MAP(tcp_flow,  BPF_MAP_TYPE_LRU_HASH, struct hs_key,   struct flow_ent, 131072);
MAP(dns_q,     BPF_MAP_TYPE_LRU_HASH, struct dnsq_key, struct dnsq_ent, 65536);
MAP(icmp_echo, BPF_MAP_TYPE_LRU_HASH, struct echo_key, struct exp_ent, 16384);
MAP(udp_assoc, BPF_MAP_TYPE_LRU_HASH, struct u5_key,   struct exp_ent, 65536);
MAP(arp_mac,   BPF_MAP_TYPE_LRU_HASH, __u64,           struct arp_ent, 16384);

/* periodic-path state (timer is the only writer) */
MAP(mode_map,  BPF_MAP_TYPE_ARRAY, __u32, struct mode_s, C_N);

MAP(tstate,    BPF_MAP_TYPE_ARRAY, __u32, struct tstate, 1);
MAP(hll_cur,   BPF_MAP_TYPE_ARRAY, __u32, struct hll_reg, C_N);
MAP(hll_prev,  BPF_MAP_TYPE_ARRAY, __u32, struct hll_reg, C_N);
MAP(cand,      BPF_MAP_TYPE_ARRAY, __u32, struct cand_ent, CAND_N);   /* timer scratch: the ONLY writer is the timer */
MAP(timer_ctl, BPF_MAP_TYPE_ARRAY, __u32, struct tctl, 1);

struct events_map { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 22); } events SEC(".maps");

/* ---- test hooks --------------------------------------------------------------- */
#ifdef LAPIS_TEST
MAP(test_now, BPF_MAP_TYPE_ARRAY, __u32, __u64, 1);
MAP(test_if,  BPF_MAP_TYPE_ARRAY, __u32, __u32, 1);
MAP(test_io,  BPF_MAP_TYPE_ARRAY, __u32, struct test_io, 1);
static __always_inline __u64 L_NOW(void)
{ __u32 z = 0; __u64 *v = bpf_map_lookup_elem(&test_now, &z); return v ? *v : 0; }
static __always_inline __u32 L_INGRESS(struct xdp_md *ctx)
{ (void)ctx; __u32 z = 0; __u32 *v = bpf_map_lookup_elem(&test_if, &z); return v ? *v : 0; }
#else
#define L_NOW() bpf_ktime_get_ns()
#define L_INGRESS(ctx) ((ctx)->ingress_ifindex)
#endif
#endif

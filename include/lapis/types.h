/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS 0.1.0 -- contract shared between BPF, loader, and tests.
 * Layered Admission and Protection In-kernel System (Two-Tier: LAPIS-R+ + v5-PerSrc-LODA).
 *
 * Conventions
 *  - IPv4 addresses are kept in network byte order exactly as loaded from the wire.
 *  - Ports in struct pkt are host order.
 *  - Offered counters precede policy; Tier 2A macro inputs are strictly pre-action.
 *  - No floating point anywhere. Division only in the periodic timer path.
 */
#ifndef LAPIS_H
#define LAPIS_H
#include "lapis/compat.h"

#define LAPIS_VERSION_STR       "0.1.0"
#define LAPIS_SCHEMA_VERSION    1U

#define LAPIS_PIN_BASE          "/sys/fs/bpf/lapis"
#define LAPIS_PIN_DIR           LAPIS_PIN_BASE
#define LAPIS_BUILD_PROFILE     "v5"
#define LAPIS_MAXCPU            128
#define L_NS                    1000000000ULL

/* 2-slot flat atomic config array (no ARRAY_OF_MAPS blocked copy race; closes W4-04). */
#define LAPIS_BUNDLE_SLOTS 2U
#define LAPIS_BLOCK_MAX    65536U
#define LAPIS_UNV_BUD      65536U
#define LAPIS_VER_BUD_SHIFT 48
#define LAPIS_VER_BUD      (1U << (64 - LAPIS_VER_BUD_SHIFT))
#define LAPIS_PFX_BUD      16384U
#define LAPIS_V6_BUD       16384U

/* Consolidated GCRA meter pool layout (6 homogeneous arrays -> 1 BPF_F_MMAPABLE map). */
#define METER_OFF_UNV      0U
#define METER_OFF_VER      (LAPIS_BUNDLE_SLOTS * LAPIS_UNV_BUD)
#define METER_OFF_PFX      (METER_OFF_VER + LAPIS_BUNDLE_SLOTS * LAPIS_VER_BUD)
#define METER_OFF_CHAL     (METER_OFF_PFX + LAPIS_BUNDLE_SLOTS * LAPIS_PFX_BUD)
#define METER_OFF_V6       (METER_OFF_CHAL + LAPIS_UNV_BUD)
#define METER_OFF_TCP_CPS  (METER_OFF_V6 + 6U * LAPIS_V6_BUD)
#define METER_POOL_TOTAL   (METER_OFF_TCP_CPS + LAPIS_BUNDLE_SLOTS * LAPIS_TCP_CPS_RULES)

#define LAPIS_LOCAL_ADDRS 8192U
#define LAPIS_SCOPE_FLAGS (BPF_F_NO_PREALLOC | BPF_F_RDONLY_PROG)
enum lapis_scope_family { SCOPE_METADATA, SCOPE_IPV4, SCOPE_IPV6 };
struct lapis_scope_key { __u32 family; __u8 address[16]; };
struct lapis_local_scope {
	__u64 netns_ino, strict_until_boot_ns;
	__u32 ifindex, gateway, link_flags;
	__u8 mac[6], gateway_mac[6];
	char ifname[16];
};

/* Optional diagnostics in the synthetic frame returned by lapis_admin. */
#define LAPIS_TIMER_DIAG_OFFSET 16
enum lapis_timer_stage { TIMER_INIT = 1, TIMER_CALLBACK, TIMER_START, TIMER_CANCEL };
enum lapis_admin_cmd {
	ADMIN_TIMER_START = 1, ADMIN_TIMER_STOP, ADMIN_ARM_TX, ADMIN_CONFIRM_TX, ADMIN_EXPIRE_TX,
	ADMIN_EXTEND_TX,
};
struct lapis_timer_diag {
	__u32 stage;
	__s32 error;
};

struct lapis_observer_scope {
	__u64 netns_cookie;
	__u32 local_ip;
	__u32 ifindex;
};

/* protocol classes (mutually exclusive) */
enum cls { C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N };
enum mode { M_NORMAL, M_SUSPECT, M_ATTACK, M_N };

/* LAPIS 0.x operational modes (explicit config field; 0 bit-hacks). */
enum detection_mode {
	DETECT_MODE_MACRO_ONLY = 0, /* Tier 2A LAPIS-R+ macro class guard only */
	DETECT_MODE_TWOTIER    = 1, /* Tier 2A LAPIS-R+ + Tier 2B v5-PerSrc-LODA active enforcement */
	DETECT_MODE_SHADOW     = 2, /* Tier 2A active + Tier 2B v5-PerSrc-LODA shadow observe only */
};

/* verdict reasons: one counter per (class, reason) */
enum why {
	W_PASS_VERIFIED, W_PASS_BUDGET, W_PASS_DNS_MATCH, W_PASS_REVERSE, W_CHALLENGE_TX, W_CHALLENGE_OK,
	W_DROP_MALFORMED, W_DROP_SPOOF, W_DROP_BOGON, W_DROP_FLAGS, W_DROP_ICMPT,
	W_DROP_FRAG, W_DROP_BLOCKED, W_DROP_GUARD, W_DROP_DNS_UNM,
	W_DROP_L1, W_DROP_L2, W_DROP_L3, W_DROP_L4,
	W_TX_CHALLENGE, W_FAILOPEN_CAS, W_FAILOPEN_FULL,
	W_UNSUPPORTED, W_OUT_OF_SCOPE,
	W_DROP_PROTO, W_PASS_FLOW,
	W_OBS_DNS_INCOMPLETE, W_PASS_DNS_BUDGET, W_DROP_IPV6_EXT,
	W_PASS_MGMT, W_DROP_MGMT,
	W_DROP_TCP_CPS,
	W_DROP_ML_BLOCK, W_DROP_ML_PROBATION,
	W_DROP_ACL,
	W_N
};

/* config flags */
#define F_ENFORCE         (1U << 0)   /* verdicts applied; otherwise observe only */
#define F_CHALLENGE       (1U << 3)   /* RST-cookie challenge in ATTACK mode (XDP_TX) */
#define F_UDP_DEFDROP     (1U << 4)   /* UDP to unregistered service is dropped */
#define F_DROP_UNSUP      (1U << 5)   /* IPv4 protocol other than ICMP/TCP/UDP dropped */
#define F_PASSIVE         (1U << 6)   /* Unconfirmed first attach fallback */
#define F_STRICT_SOCKETS  (1U << 7)
#define F_HOST_DNAT       (1U << 8)
#define F_IPV6_GUARD_L4   (1U << 9)
#define F_IPV6_MULTICAST  (1U << 10)

enum lapis_topology { TOPOLOGY_INLINE, TOPOLOGY_HOST };

/* GCRA parameters: T = 1e9/rate, tau = (burst-1)*T */
struct gcra_p { __u64 T_ns, tau_ns; };
enum { LV_L3 = 0, LV_L4, LV_DNSU, LV_ICMPE, LV_ICMPU, LV_CHAL, LV_PROOF,
       LV_IPV4_FRAG, LV_IPV6_FRAG, LV_IPV6_CTRL, LV_IPV6_PTB, LV_IPV6_L4, LV_MGMT, LV_N };
_Static_assert(C_N * LV_N <= 128, "all budget levels must fit in shared_budget_mask[2]");

#define LAPIS_OVERLOAD_MAX_PPS 100000000U
#define LAPIS_SKETCH_MAX_FACTOR 256U
#define LAPIS_OVERLOAD_MIN_NS 10000000ULL
struct lapis_mgmt {
	struct gcra_p limit;
	__u32 src, dst, port, pad; /* exact IPv4 endpoints, TCP destination port */
};

#define LAPIS_TCP_CPS_RULES 32U
struct lapis_tcp_cps {
	struct gcra_p limit;
	__u32 dst, port, rate, burst;
};

#define NREFL 8
#define NBOGON_ALLOW 4
#define LAPIS_ACL_MAX 32
#define LAPIS_ACL_INTERVALS 8
#define LAPIS_ACL_PORT_TEXT (12 * LAPIS_ACL_INTERVALS)

struct acl_ports { __u16 first, last; };
struct acl_rule {
	__u32 src, dst, src_mask, dst_mask;
	__u8 proto, nports;
	__u16 pad;
	struct acl_ports ports[LAPIS_ACL_INTERVALS];
};

#define LAPIS_MAX_SERVICES 256
struct service_rule { __u64 key; __u32 role, pad; };

struct lapis_cfg {
	__u32 version, flags;
	__u64 window_ns, settle_ns;
	__u64 recip_sub;                    /* (16<<32)/window_ns                */
	__u32 ncpu;                         /* CPUs summed by the timer          */
	__u32 outside_if, inside_if;
	__u32 protected_ip, gateway_ip;     /* network order                     */
	__u32 outside_net, outside_mask;    /* legitimate source prefix on outside */
	__u32 inside_net,  inside_mask;     /* protected prefix                  */
	__u32 allow_net[NBOGON_ALLOW], allow_mask[NBOGON_ALLOW]; /* RFC 6890 / RFC 2544 allow-list */
	__u32 floor_pps[C_N];
	struct gcra_p l1v[C_N], l1u[C_N], l2[C_N], l3[C_N], l4[C_N];
	__u32 l3_rate[C_N], l4_rate[C_N], reserve_rate[C_N]; /* pps, config invariant + slices */
	struct gcra_p arp_known;            /* per known MAC                     */
	struct gcra_p dns_unm;              /* global pool for UNMATCHED DNS     */
	struct gcra_p icmp_err, icmp_unpaired;
	struct gcra_p ipv4_frag;            /* IPv4 fragment budget (closes W2-07) */
	struct gcra_p chal;                 /* challenge (SYN-ACK) global limiter */
	struct gcra_p probation_rl;         /* Tier 2B MICRO_ACT_PROBATION soft GCRA per-source cap */
	__u16 l3_scale_pm[M_N];             /* 1000, 500, 250                    */
	__u16 pad0;
	__u32 ttl_ver_s, block0_s, blockmax_s, probation_s;
	__u32 escalate_windows;
	__u32 hh_mult;                      /* heavy hitter = est > hh_mult * fair share */
	__u32 hh_min_pkts[C_N];
	__u32 seed;
	__u32 refl_port[NREFL];             /* known reflection source ports (0 = end) */
	__u64 secret[2][2];                 /* secret[0]: active 128-bit CSPRNG key; secret[1]: previous rotation key */
	__u32 test_cost_iters;              /* unused in production              */
	__u32 flow_idle_s;                  /* established-flow idle lifetime    */
	__u32 acl_count;
	struct acl_rule acl[LAPIS_ACL_MAX];
	__u32 topology, service_count;
	struct service_rule services[LAPIS_MAX_SERVICES];
	__u64 shared_budget_mask[2];        /* 128-bit mask for C_N * LV_N <= 128 */
	__u32 cpu_overload_pps, sketch_factor;
	struct lapis_mgmt mgmt;
	__u32 tcp_cps_count;
	struct lapis_tcp_cps tcp_cps[LAPIS_TCP_CPS_RULES];
	/* LAPIS 0.x explicit control fields (0 bit-hacks; atomic via 2-slot cfg_bundles). */
	__u8  detection_mode;                      /* enum detection_mode: MACRO_ONLY / TWOTIER / SHADOW */
	__u8  blind_egress;                 /* 1 = no reverse/egress observer (closes W2-10) */
	__u8  macro_eval_mask;              /* bitmask of active Tier 2A engines (closes W2-08/W4-01) */
	__u8  macro_active_eng;             /* active Tier 2A engine index (default MACRO_ENG_R_PLUS=0) */
	__u32 rebaseline_seq;               /* bump to safely reset macro & micro online baselines */
	__u32 micro_probation_ttl_s;           /* TTL for MICRO_ACT_PROBATION policy entry */
	__u32 micro_block_ttl_s;               /* TTL for MICRO_ACT_BLOCK policy entry */
	__u32 micro_ver_host_ttl_s;            /* TTL for cross-class verified_host grant (W2-02) */
	__u32 ml_pad0;
};

static __inline __attribute__((always_inline)) __u64 lapis_cps_key(__u32 dst, __u32 port)
{
	return ((__u64)dst << 16) | port;
}

static __inline __attribute__((always_inline)) int lapis_cps_index(const struct lapis_cfg *cfg, __u64 key)
{
	__u32 lo = 0, hi = cfg->tcp_cps_count;
	if (hi > LAPIS_TCP_CPS_RULES) return -1;
#ifdef __clang__
#pragma clang loop unroll(disable)
#endif
	for (int i = 0; i < 6 && lo < hi; i++) {
		__u32 mid = (lo + hi) >> 1;
		if (mid >= LAPIS_TCP_CPS_RULES) break;
		const struct lapis_tcp_cps *rule = &cfg->tcp_cps[mid];
		__u64 found = lapis_cps_key(rule->dst, rule->port);
		if (found == key) return mid;
		if (found < key) lo = mid + 1;
		else hi = mid;
	}
	return -1;
}

struct lapis_gen_bundle {
	__u64 gen_id, schema_hash;
	struct lapis_cfg cfg;
};

enum tx_state { TX_CONFIRMED = 1, TX_PENDING, TX_EXPIRED };
struct lapis_tx_ctrl {
	struct bpf_spin_lock lock;
	__u32 state;
	__u64 tx_id, active_gen_id, fallback_gen_id, deadline_boot_ns;
	__u32 cur_slot, fallback_slot, first_attach, retired_slot;
	/* One aligned publication for lockless readers on the x86 data plane. */
	__u64 route;
};
struct lapis_runtime_meta {
	__u32 version, map_flags_mask;
	__u64 schema_hash;
	__u8 instance_uuid[16];
	__u64 active_gen_id;
};
struct lapis_admin_tx {
	__u64 tx_id, gen_id, deadline_boot_ns;
	__u32 slot, first_attach;
};
#define LAPIS_ADMIN_TX_OFFSET 16
#define LAPIS_GEN_MAX (~0ULL >> 5)

static __inline __attribute__((always_inline)) __u64 lapis_tx_route(__u64 gen, __u32 slot,
                                                                  __u32 state, __u32 first)
{
	return (gen << 5) | ((__u64)(first & 1) << 4) | ((__u64)(state & 3) << 2) | (slot & 3);
}

/* parsed packet */
#define DNS_QUESTION_BYTES 132 /* existing parser bound: 128 name bytes + QTYPE/QCLASS */
struct dnsq_key {
	__u32 cip, sip; __u16 cport, txid; __u32 pad;
	__u8 question[DNS_QUESTION_BYTES]; /* exact bounded question, not a 32-bit hash identity */
};
struct quoted_ipv4 {
	__u32 src, dst;
	union {
		struct { __u16 sport, dport; };
		struct { __u16 icmpid, icmpseq; };
	};
	__u8 proto, df;
	__u16 total_len;
};
struct pkt {
	__u32 src, dst, len;
	union { __u32 seq, quoted_tcp_seq; };
	__u32 ack, qfp, tpa;
	__u16 sport, dport, dnsid, icmpid, udplen, ip_pl;
	union { __u16 icmpseq, icmp_mtu; };
	__u16 tcp_hlen;
	__u8  proto, tcpflags, icmptype, icmpcode;
	__u8  is_arp, arpop, is_frag, first_frag;
	__u8  qr, qcomplete, dns_ok, ihl, l3_off, eth_bcast;
	__u8  smac[6];
	union { __u8 sha[6], dhcp_chaddr[6]; };
	__u8  dhcp_reply_header, quic_undersized;
	struct quoted_ipv4 quoted;
	struct dnsq_key dns_key; /* canonical question, zero-padded; qfp is diagnostic only */
};

/* map value types */
struct skey { __u64 id; __u32 cls; __u32 pad; };

static __inline__ struct skey lapis_tcp_grant_key(__u32 src, __u32 dst, __u16 dport)
{
	return (struct skey){.id = ((__u64)dst << 32) | src, .cls = C_TCP, .pad = dport};
}

struct verified_ent { __u64 exp_ns; __u8 mac[6]; __u8 pad[2]; __u32 flags; __u32 pad2; };

/* Cross-class verified host entry (W2-02): populated ONLY after genuine return-path proof. */
struct verified_host_ent {
	__u64 exp_ns;
	__u32 proof_mask;
	__u32 pad;
};

/* Stage S2 per-source surgical ML policy entry (Tier 2B v5-PerSrc-LODA). */
struct micro_src_policy_ent {
	__u64 exp_ns;      /* absolute expiry timestamp */
	__u64 prob_tat;    /* GCRA TAT for MICRO_ACT_PROBATION soft rate-limit */
	__u32 cusum;       /* latest diagnostic per-source CUSUM */
	__u16 last_score;  /* latest LODA anomaly score [0..1000] */
	__u8  action;      /* enum micro_src_action: PASS=0, PROBATION=1, BLOCK=2 */
	__u8  pad;
};

/* Tier 2B per-source behavioral observer constants & candidate ring. */
#define MICRO_SRC_OBS_MAX   16384U
#define MICRO_CAND_MAX      256U
#define MICRO_MIN_SRC_PKTS  4U
#define MICRO_OBS_F_HAS_IAT (1U << 0)
#define MICRO_OBS_F_ONE_WAY (1U << 1)
#define MICRO_OBS_F_IN_CAND (1U << 2)

struct micro_cand_ring {
	struct bpf_spin_lock lock;
	__u32 epoch;
	__u32 count;
	__u32 seen_total;
	__u32 ips[MICRO_CAND_MAX];
};

struct blocked_ent {
	__u64 exp_ns;
	__u32 strikes, ttl_s;
	__u64 last_ns, created_gen_id;
};
struct manual_block { __u64 expires[C_N - C_ICMP]; }; /* per IPv4 traffic class */
struct v6_evidence_key { __u8 src[16], dst[16], l4[8], proto, gso; __u16 payload_len; };
#define LAPIS_V6_BLOCK_MAX 4096
struct v6_block_key { __u32 prefix_len; __u8 addr[16]; };
#define LAPIS_CHAL_BUD_KEY (1U << 16)
#define LAPIS_SYN_BUD_KEY  (1U << 17)
#define LAPIS_PORT_BLOCK_MAX 128
#define BLOCK_TCP_UDP 0
#define BLOCK_ICMP_ECHO 1
struct port_block_key { __u32 src, dst; __u16 dport; __u8 proto, pad; };
#define LAPIS_PREFIX_BLOCK_MAX 32
#define PREFIX_BLOCK_GATE_PROTO 255
struct prefix_block_key { struct port_block_key tuple; __u32 src_mask, dst_mask; };

/* Consolidated Tier-1 operational block maps (ops_blocks + double-buffered ops_block_ctrl). */
#define LAPIS_OPS_BLOCK_MAX (LAPIS_BLOCK_MAX + LAPIS_V6_BLOCK_MAX + LAPIS_PORT_BLOCK_MAX)
enum lapis_ops_block_kind {
	LAPIS_OPS_KIND_MANUAL  = 0,
	LAPIS_OPS_KIND_INGRESS = 1,
	LAPIS_OPS_KIND_V6      = 2,
};
struct lapis_ops_block_key {
	__u8  kind;       /* enum lapis_ops_block_kind */
	__u8  proto;      /* kind=1: IP proto / BLOCK_TCP_UDP / BLOCK_ICMP_ECHO */
	__u16 dport;      /* kind=1: host byte order dport (0 = any) */
	__u32 prefix_len; /* kind=2: 64 or 128 */
	__u8  addr[16];   /* kind=0: [0..3]=src4; kind=1: [0..3]=src4,[4..7]=dst4; kind=2: ipv6 */
};
struct lapis_ops_block_val {
	__u64 expires[C_N - C_ICMP]; /* kind=0: per-class; kind=1,2: expires[0] */
};
struct lapis_ops_prefix_ent {
	__u32 src;
	__u32 dst;
	__u32 src_mask;
	__u32 dst_mask;
	__u16 dport;
	__u8  proto;
	__u8  pad0;
	__u32 pad1;
	__u64 exp_ns;
};
#define LAPIS_OPS_CTRL_BANK0  0U
#define LAPIS_OPS_CTRL_BANK1  1U
#define LAPIS_OPS_CTRL_GATE   2U
#define LAPIS_OPS_CTRL_SLOTS  3U

/* Gate word encoding in ops_block_ctrl[LAPIS_OPS_CTRL_GATE].gate:
 *   bit 63:      active_bank (0 or 1) for double-buffered prefixes
 *   bits 58..62: 5-bit gate_mask (MANUAL | INGRESS | PREFIX | MULTI | V6)
 *   bits 0..57:  monotonic expiry (~9.1 years uptime)
 */
#define LAPIS_GATE_MANUAL      (1U << 0)
#define LAPIS_GATE_INGRESS     (1U << 1)
#define LAPIS_GATE_PREFIX      (1U << 2)
#define LAPIS_GATE_MULTI       (1U << 3)
#define LAPIS_GATE_V6          (1U << 4)
#define LAPIS_GATE_ALL         0x1FU
#define LAPIS_GATE_BANK_SHIFT  63
#define LAPIS_GATE_BANK_BIT    (1ULL << 63)
#define LAPIS_GATE_MASK_SHIFT  58
#define LAPIS_GATE_MASK_BITS   0x1FU
#define LAPIS_GATE_EXP_MASK    ((1ULL << 58) - 1ULL)

struct lapis_ops_block_ctrl {
	__u64 gate;       /* slot 2: packed gate_word; bank 0/1: prefix max expiry */
	__u32 count;      /* bank 0/1: active prefix entries (<= LAPIS_PREFIX_BLOCK_MAX) */
	__u32 pad0;
	struct lapis_ops_prefix_ent prefixes[LAPIS_PREFIX_BLOCK_MAX];
};
_Static_assert(sizeof(struct lapis_ops_block_key) == 24, "lapis_ops_block_key size");
_Static_assert(sizeof(struct lapis_ops_block_val) == 32, "lapis_ops_block_val size");
_Static_assert(sizeof(struct lapis_ops_prefix_ent) == 32, "lapis_ops_prefix_ent size");
_Static_assert(sizeof(struct lapis_ops_block_ctrl) == 1040, "lapis_ops_block_ctrl size");
struct arp_ent      { __u64 grant; __u64 known_until; };
struct hs_key  { __u32 cip, sip; __u16 cport, sport; };
struct hs_ent  { __u32 seq; __u32 client_next; __u64 exp_ns; };
#define HS_ACTIVE_BIT (1ULL << 63)
#define FLOW_CLOSING_BIT (1ULL << 63)
#define FLOW_PASSIVE_BIT (1ULL << 62)
#define FLOW_ACTIVE_BIT (1ULL << 61)
#define FLOW_PROOF_MASK (FLOW_PASSIVE_BIT | FLOW_ACTIVE_BIT)
#define FLOW_DEADLINE_MASK (~(FLOW_CLOSING_BIT | FLOW_PROOF_MASK))
struct flow_ent { __u64 exp_ns; };
#define FLOW_NEW_NS       (30ULL * L_NS)
#define FLOW_CLOSE_NS     (30ULL * L_NS)
#define FLOW_RST_DRAIN_NS (500ULL * 1000000ULL)
struct chal_replay_key { struct hs_key tuple; __u32 pad; __u64 bucket; };
#define CHAL_BUCKET_NS (2ULL * L_NS)
#define CHAL_REPLAY_MAX 65536
#define FAILSAFE_INVALID_WINDOWS 3
#define STALE_WINDOWS 5
struct dnsq_ent { __u32 qfp; __u32 pad; __u64 exp_ns; };
struct echo_key { __u32 remote, local; __u16 id, seq; };
struct u5_key   { __u32 remote, local; __u16 rport, lport; __u8 proto, pad[3]; };
struct svc_key  { __u32 ip; __u16 port; __u8 proto, pad; };
#define SVC_SERVER  1U
#define SVC_CLIENT  2U
#define SVC_ONE_WAY 4U  /* 1-way fire-and-forget UDP service (no f4 asymmetry FP) */
struct svc_ent  { __u32 role; __u32 pad; };
static __inline __attribute__((always_inline)) __u64 lapis_service_key(const struct svc_key *key)
{
	return ((__u64)key->ip << 24) | ((__u64)key->proto << 16) | key->port;
}
struct exp_ent  { __u64 exp_ns; };

/* per-CPU window banks */
struct bank_tag { __u32 ep[2]; };
struct pc_bank {
	__u64 off_ver[C_N], pass_ver[C_N], hs_ack_matched;
	__u64 off_total;
	__u64 off_pkts[C_N], off_bytes[C_N], off_unver[C_N];
	__u64 try_[C_N], ok_[C_N];
	__u64 drops[C_N], l4hit[C_N];
	__u32 szh[C_N][8];
	__u32 sub[C_N][16];
	__u64 v6_off_pkts, v6_off_bytes, v6_pass_pkts, v6_drop_pkts, v6_ver_pkts;
	__u32 sketch_factor;
	__u32 tcp_syn;
};
_Static_assert(sizeof(struct pc_bank) % 8 == 0, "pc_bank alignment");

#define HLL_M 1024
struct hll_reg { __u8 r[HLL_M]; };
#define SS_SETS 32
#define SS_WAYS 4
struct ss_ent  { __u64 key; __u32 cnt; __u32 err; };
struct ss_bank { struct ss_ent e[SS_SETS * SS_WAYS]; };
_Static_assert(sizeof(struct ss_bank) % 8 == 0, "ss_bank alignment");

struct why_s { __u64 c[(C_N + 1) * W_N]; };

/* global budget slice (per CPU, cache-line aligned 64B) */
struct slice {
	__u64 tat, T_ns, tau_ns, gen_id;
	__u32 seq, unlimited;
	__u8 pad[24];
} __attribute__((aligned(64)));

typedef struct { __u64 tat; __u8 pad[56]; } __attribute__((aligned(64))) lapis_meter;
_Static_assert(sizeof(struct slice) == 64 && _Alignof(struct slice) == 64, "slice size/alignment");
_Static_assert(sizeof(lapis_meter) == 64 && _Alignof(lapis_meter) == 64, "meter size/alignment");

static __inline __attribute__((always_inline)) __u64 *lapis_meter_tat(lapis_meter *meter)
{
	return meter ? &meter->tat : (void *)0;
}

/* epoch */
struct epoch_s {
	__u32 seq;
	__u32 epoch;
	__u64 ws_ns;
};
struct win_cpu_s {
	__u32 active[2];
	__u32 mixed[2];
	__u64 bank_gen[2];
};

#define L_COMPILER_BARRIER() __asm__ __volatile__("" ::: "memory")
#ifdef __clang__
#define L_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define L_NO_UNROLL
#endif
/* Strict-aliasing & alignment-safe 8-byte zeroing loop; prevents LLVM 18 memset lowering. */
#define L_ZERO_OBJ(p) do { \
	_Static_assert(sizeof(*(p)) % 8 == 0, "L_ZERO_OBJ requires 8-byte multiple"); \
	L_NO_UNROLL \
	for (__u32 _l_zi = 0U; _l_zi < sizeof(*(p)); _l_zi += 8U) { \
		__u64 _l_zz = 0ULL; \
		__builtin_memcpy((__u8 *)(p) + _l_zi, &_l_zz, 8U); \
		L_COMPILER_BARRIER(); \
	} \
} while (0)
#if !defined(__BPF__)
#define L_READ_ONCE(x)      __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define L_WRITE_ONCE(x, v)  __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)
#else
#define L_READ_ONCE(x)      (*(const volatile __typeof__(x) *)&(x))
#define L_WRITE_ONCE(x, v)  (*(volatile __typeof__(x) *)&(x) = (v))
#endif

/* A15-2 & A15-5 (LKMM + BPF ISA v3 / LLVM 18 compatibility):
 *  - BPF_ARCH is auto-detected from $(CC) -dumpmachine in Makefile (never hardcoded x86).
 *  - BPF ISA v3 (-mcpu=v3, LLVM 18) does not support standalone BPF_LOAD_ACQ / BPF_STORE_REL
 *    (__atomic_load_n(..., __ATOMIC_ACQUIRE) crashes LLVM 18 SelectionDAG).
 *  - L_RMW_ADD always fetches the result (BPF_FETCH) so ARM64 emits full-barrier LDADDAL
 *    rather than relaxed STADD.
 *  - On x86 TSO, L_BARRIER(x) is a compiler barrier (zero MESI write ping-pong); on non-x86
 *    BPF targets, it issues a stack-local BPF_FETCH RMW fence (no shared cache-line write). */
#if defined(__BPF__)
#define L_RMW_ADD(x, v) do { \
	__u64 __l_old = (__u64)__sync_fetch_and_add(&(x), (v)); \
	__asm__ __volatile__("" : "+r"(__l_old) :: "memory"); \
} while (0)
#if defined(__TARGET_ARCH_x86)
#define L_BARRIER(x) do { (void)&(x); L_COMPILER_BARRIER(); } while (0)
#define L_LOAD_ACQ(x) ({ __typeof__(x) __l_v = L_READ_ONCE(x); L_COMPILER_BARRIER(); __l_v; })
#define L_STORE_REL(x, v) do { L_COMPILER_BARRIER(); L_WRITE_ONCE(x, v); } while (0)
#else
#define L_BARRIER(x) do { \
	(void)&(x); \
	__u64 __l_fence = 0; \
	__u64 __l_old = (__u64)__sync_fetch_and_add(&__l_fence, 0); \
	__asm__ __volatile__("" : "+r"(__l_old) :: "memory"); \
} while (0)
#define L_LOAD_ACQ(x) ({ __typeof__(x) __l_v = L_READ_ONCE(x); L_BARRIER(x); __l_v; })
#define L_STORE_REL(x, v) do { L_BARRIER(x); L_WRITE_ONCE(x, v); } while (0)
#endif
#else
#define L_LOAD_ACQ(x)       __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define L_STORE_REL(x, v)   __atomic_store_n(&(x), (v), __ATOMIC_RELEASE)
#define L_RMW_ADD(x, v)     ((void)__sync_fetch_and_add(&(x), (v)))
#define L_BARRIER(x)        do { (void)&(x); __atomic_thread_fence(__ATOMIC_ACQ_REL); } while (0)
#endif

/* mode / baseline state (timer is the only writer) */
struct mode_s {
	__u32 mode, since_epoch, stable, streak_atk, ncold, pad;
	__u64 baseline_pps;
};

/* Raw window telemetry vector (14 metrics; F_DROP is post-action telemetry only). */
#define NFEAT 14
enum { F_PPS, F_PPSU, F_UNVR, F_VS, F_NEWSRC, F_UNIQ, F_TOP1, F_TOP8, F_AVG, F_SZMODE,
       F_BURST, F_BASE, F_POOL, F_DROP };

/* Telemetry events (0 bit-hacks; closes W2-11 model_sel collision). */
enum { EV_WINDOW = 1, EV_MODE = 2, EV_BLOCK = 3, EV_SUMMARY = 4, EV_MICRO_SRC = 5, EV_ACL_LOG = 6 };
enum { BLK_REASON_HH = 0, BLK_REASON_MICRO = 1 };
enum micro_pub_status {
	MICRO_PUB_ENFORCED = 0,
	MICRO_PUB_SHADOW = 1,
	MICRO_PUB_UNCHANGED = 2,
	MICRO_PUB_FAILED = 3,
};

/* Common 8-byte ringbuf header shared by struct lapis_event (296B) and struct lapis_acl_log_event (96B). */
struct lapis_ev_hdr { __u32 version, type; };
_Static_assert(sizeof(struct lapis_ev_hdr) == 8, "lapis_ev_hdr");

struct lapis_event {
	__u32 version, type, cls, valid;
	__u32 mode, prev_mode, enforce;
	__u8  macro_engine;           /* Tier 2A active engine id */
	__u8  detection_mode;                /* enum detection_mode */
	__u8  ml_ready;               /* 1 when Tier 2B LODA population warmup complete */
	__u8  override_triggered;     /* 1 when Hard Capacity Saturation Override fired */
	__u8  src_action;             /* EV_MICRO_SRC: enum micro_src_action */
	__u8  prev_src_action;        /* EV_MICRO_SRC: previous action */
	__u8  block_reason;           /* EV_BLOCK: BLK_REASON_* */
	__u8  ev_pad0;
	__u32 micro_probation_cnt;    /* EV_WINDOW: active micro probation count */
	__u32 micro_blocked_cnt;      /* EV_WINDOW: active micro blocked count */
	__u32 loda_score;             /* EV_MICRO_SRC: [0..1000] */
	__u32 src_cusum;              /* EV_MICRO_SRC: [0..MICRO_CUSUM_MAX] */
	__u32 macro_r_score;          /* EV_WINDOW: Tier 2A protocol risk score */
	__u32 macro_cusum;            /* EV_WINDOW: Tier 2A class CUSUM */
	__u64 epoch, start_ns, end_ns;
	__u64 raw[NFEAT];
	__u64 off_pkts, off_unver, drops, cb_ns;
	union { __u64 ip; __u64 window_gen_id; }; /* EV_BLOCK/EV_MICRO_SRC IP or EV_WINDOW gen */
	__u32 aux0, aux1;
	__u64 off_ver, pass_ver, hs_ack_matched, hs_ack_admitted;
	__u32 sketch_factor, sampled_cpus;
	__u32 sketch_history_sampled, sketch_history_invalid;
};
_Static_assert(sizeof(struct lapis_event) % 8 == 0, "lapis_event alignment");

/* periodic path state (timer is the only writer) */
#define CAND_N  512
struct cand_ent  { __u64 key; __u32 est; __u32 err; };

struct cagg {
	__u64 off_pkts, off_bytes, off_unver, try_, ok_, drops, l4hit;
	__u64 off_ver, pass_ver, hs_ack_matched;
	__u32 szh[8], sub[16];
	__u64 cpu_pkts[LAPIS_MAXCPU];
	__u32 uniq, new_src, top1, top8, top[8];
	__u64 raw[NFEAT];
};
_Static_assert(sizeof(struct cagg) % 8 == 0, "cagg alignment");

struct tstate {
	__u32 phase, running, ep_old, seen;
	__u64 ws_old, we_old, dt_ns, cb_start, cb_max_ns, off_total;
	__u64 window_gen_id, last_rebal_gen_id, rejected_gen_id, selected_gen_id;
	__u32 generation_changed, policy_slot;
	__u32 valid, windows, ev_drops, cand_over;
	__u32 sketch_factor, sampled_cpus, prev_sampled, prev_hll_invalid;
	__u32 prev_uniq[C_N];
	__u32 share[LAPIS_MAXCPU];
	__u32 hll_pos[C_N], hll_cpu_pos[C_N], hll_zu[C_N], hll_zc[C_N];
	__u64 hll_su[C_N], hll_sc[C_N];
	__u32 invalid_run;
	/* Tier 2B micro telemetry & rebaseline tracking */
	__u32 micro_probation_cnt, micro_blocked_cnt;
	__u32 micro_last_rebaseline_seq, micro_evals;
	__u8  ml_ready, ml_retry_pad[3];
	__u64 v6_off_pkts, v6_off_bytes, v6_pass_pkts, v6_drop_pkts, v6_ver_pkts;
	__u32 v6_attack, v6_state;
	struct cagg c[C_N];
};
struct tctl { struct bpf_timer t; __u32 running; __u32 pad; };

enum {
	PH_ROTATE = 0, PH_SUM,
	PH_HLL0, PH_HLL1, PH_HLL2, PH_HLL3, PH_HLL4,
	PH_HH, PH_DECIDE, PH_MICRO, PH_BLOCK, PH_REBAL, PH_END, PH_N
};
#define LAPIS_MODE_UNK 6

/* Process-local verdict telemetry. Consolidated into verdict_stats (32 entries). */
enum lapis_verdict_side { VERDICT_OUTSIDE, VERDICT_INSIDE, VERDICT_UNKNOWN, VERDICT_SIDE_COUNT };
#define LAPIS_VERDICT_STRIDE        8U
#define LAPIS_VERDICT_TOTAL_ENTRIES ((1U + VERDICT_SIDE_COUNT) * LAPIS_VERDICT_STRIDE)

/* Exact shared struct size assertions (complementing macro_detector.h assertions). */
_Static_assert(sizeof(struct lapis_cfg) == 7712, "lapis_cfg");
_Static_assert(sizeof(struct lapis_gen_bundle) == 7728, "lapis_gen_bundle");
_Static_assert(sizeof(struct lapis_tx_ctrl) == 64, "lapis_tx_ctrl");
_Static_assert(sizeof(struct lapis_runtime_meta) == 40, "lapis_runtime_meta");
_Static_assert(sizeof(struct pc_bank) == 904, "pc_bank");
_Static_assert(sizeof(struct ss_bank) == 2048, "ss_bank");
_Static_assert(sizeof(struct lapis_event) == 296, "lapis_event");
_Static_assert(sizeof(struct cagg) == 1360, "cagg");
_Static_assert(sizeof(struct tstate) == 7704, "tstate");
_Static_assert(sizeof(struct blocked_ent) == 32, "blocked_ent");
_Static_assert(sizeof(struct verified_ent) == 24, "verified_ent");
_Static_assert(sizeof(struct micro_src_policy_ent) == 24, "micro_src_policy_ent");
_Static_assert(sizeof(struct v6_evidence_key) == 44, "v6_evidence_key");
_Static_assert(sizeof(struct epoch_s) == 16, "epoch_s");
_Static_assert(sizeof(struct win_cpu_s) == 32, "win_cpu_s");
_Static_assert(sizeof(struct mode_s) == 32, "mode_s");

/* Non-commutative FNV-1a-style compile-time schema hash over shared dataplane structs. */
#define LAPIS_SH_STEP(h, v) ((((__u64)(h)) ^ ((__u64)(v))) * 0x100000001b3ULL)
#define LAPIS_SCHEMA_HASH \
	LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP( \
	LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP( \
	LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP( \
	LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP(LAPIS_SH_STEP(0x6c61706973303130ULL, \
	sizeof(struct lapis_gen_bundle)), sizeof(struct lapis_cfg)), \
	sizeof(struct lapis_tx_ctrl)), sizeof(struct tstate)), \
	sizeof(struct blocked_ent)), sizeof(struct epoch_s)), \
	sizeof(struct slice)), sizeof(struct lapis_event)), \
	sizeof(struct micro_src_policy_ent)), sizeof(struct lapis_ops_block_key)), \
	sizeof(struct lapis_ops_block_ctrl)), METER_POOL_TOTAL), \
	LAPIS_VERDICT_TOTAL_ENTRIES), 0x61636c34ULL), LAPIS_SCHEMA_VERSION), \
	ADMIN_EXTEND_TX)

/* test plumbing (only used by the test object) */
struct lapis_test_ctx {
	__u64 now_ns;
	__u32 ingress_ifindex;
	__u32 pad0;
};
_Static_assert(sizeof(struct lapis_test_ctx) == 16, "lapis_test_ctx");

struct test_io {
	__s32 code;
	__u32 verdict;
	struct pkt p;
};

#ifndef L_INLINE
#define L_INLINE static __inline__ __attribute__((always_inline))
#endif
#endif

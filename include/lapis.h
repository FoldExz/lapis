/* LAPIS ABI -- shared between the BPF object, the loader and the tests.
 * Layered Admission and Protection In-kernel System.
 *
 * Conventions
 *  - IPv4 addresses are kept in network byte order exactly as loaded from the wire.
 *  - Ports in struct pkt are host order.
 *  - Offered counters precede policy; verification and baseline features are state-dependent.
 *  - No floating point anywhere. Division only in the periodic path.
 */
#ifndef LAPIS_H
#define LAPIS_H
#include <linux/types.h>
#include <linux/bpf.h>

#ifndef LAPIS_ABI
#define LAPIS_ABI      10
#endif
#define LAPIS_COMPAT_PROOF_MAP (LAPIS_ABI == 10)
#if LAPIS_ABI == 10
#define LAPIS_PIN_BASE "/sys/fs/bpf/lapis/abi10"
#define LAPIS_CONFIG_ABI_SUFFIX ""
#elif LAPIS_ABI == 11
#define LAPIS_PIN_BASE "/sys/fs/bpf/lapis/abi11"
#define LAPIS_CONFIG_ABI_SUFFIX "-abi11"
#elif LAPIS_ABI == 12
#define LAPIS_PIN_BASE "/sys/fs/bpf/lapis/abi12"
#define LAPIS_CONFIG_ABI_SUFFIX "-abi12"
#else
#error Unsupported LAPIS ABI
#endif
#define LAPIS_MAXCPU   128
#define L_NS           1000000000ULL
#ifndef LAPIS_ENABLE_PROPOSAL
#define LAPIS_ENABLE_PROPOSAL 1
#endif
#if LAPIS_ENABLE_PROPOSAL
#define LAPIS_BUILD_PROFILE "demo"
#if LAPIS_ABI == 12
#define LAPIS_MODEL_MAX 7
#define LAPIS_MODEL_NAMES "r|dt|rf|mlp|prop-dt|prop-rf|prop-mlp"
#define LAPIS_PIN_DIR LAPIS_PIN_BASE
#define LAPIS_MODEL_RECORD_SCHEMA 0x76335f3132677331ULL
#else
#define LAPIS_MODEL_MAX 6
#define LAPIS_MODEL_NAMES "r|dt|rf|mlp|prop-dt|prop-rf|prop-mlp"
#define LAPIS_PIN_DIR LAPIS_PIN_BASE
#define LAPIS_MODEL_RECORD_SCHEMA 0xce3e2dc913575422ULL
#endif
#else
#define LAPIS_BUILD_PROFILE "production"
#if LAPIS_ABI == 12
#define LAPIS_MODEL_MAX 7
#define LAPIS_MODEL_NAMES "r|dt|rf|mlp"
#define LAPIS_PIN_DIR LAPIS_PIN_BASE "-production"
#define LAPIS_MODEL_RECORD_SCHEMA 0x76335f3132677332ULL
#else
#define LAPIS_MODEL_MAX 3
#define LAPIS_MODEL_NAMES "r|dt|rf|mlp"
#define LAPIS_PIN_DIR LAPIS_PIN_BASE "-production"
#define LAPIS_MODEL_RECORD_SCHEMA 0x1b16416c5cbdbc1dULL
#endif
#endif

#define LAPIS_BUNDLE_SLOTS 3
#define LAPIS_INNER_FLAGS BPF_F_RDONLY_PROG
#define LAPIS_BLOCK_MAX 65536U
#define LAPIS_PROOF_BUD_MAX 65536U
#define LAPIS_UNV_BUD 65536U
#if LAPIS_ABI >= 11
#define LAPIS_VER_BUD_SHIFT 48
#define LAPIS_V6_BUD 16384U
#else
#define LAPIS_VER_BUD_SHIFT 50
#define LAPIS_V6_BUD 4096U
#endif
#define LAPIS_VER_BUD (1U << (64 - LAPIS_VER_BUD_SHIFT))
#define LAPIS_PFX_BUD 16384U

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
	W_N
};

/* config flags */
#define F_ENFORCE      (1U << 0)   /* verdicts applied; otherwise observe only        */
#define F_CHALLENGE    (1U << 3)   /* RST-cookie challenge in ATTACK mode (XDP_TX)    */
#define F_UDP_DEFDROP  (1U << 4)   /* UDP to unregistered service is dropped          */
#define F_DROP_UNSUP   (1U << 5)   /* IPv4 protocol other than ICMP/TCP/UDP toward the protected host is dropped (enforce) */
#define F_PASSIVE     (1U << 6)   /* Unconfirmed first attach fallback has no observer. */
#define F_STRICT_SOCKETS  (1U << 7)
#define F_HOST_DNAT       (1U << 8)
#define F_IPV6_GUARD_L4   (1U << 9)
#define F_IPV6_MULTICAST  (1U << 10)
#if LAPIS_ABI == 12
#define F_V3_OBSERVE     (1U << 11)  /* v3 observer, no effect on admission */
#define F_V3_SHADOW      (1U << 12)  /* score observation while LAPIS-R holds the verdict */
#endif

enum lapis_topology { TOPOLOGY_INLINE, TOPOLOGY_HOST };

/* GCRA parameters: T = 1e9/rate, tau = (burst-1)*T */
struct gcra_p { __u64 T_ns, tau_ns; };
enum { LV_L3 = 0, LV_L4, LV_DNSU, LV_ICMPE, LV_ICMPU, LV_CHAL, LV_PROOF,
       LV_IPV6_FRAG, LV_IPV6_CTRL, LV_IPV6_PTB, LV_IPV6_L4, LV_MGMT, LV_N };
_Static_assert(C_N * LV_N <= 64, "all budget levels must fit in shared_budget_mask");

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

/* Rule thresholds for LAPIS-R (permille unless stated). -1 disables a term. */
struct rule_cfg {
	__s32 atk_ratio_pm, sus_ratio_pm;   /* baseline_ratio_pm                */
	__s32 atk_vs_pm,    sus_vs_pm;      /* verif_success_pm <= value        */
	__s32 atk_pool_pm,  sus_pool_pm;    /* pool_util_pm >= value            */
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

#if LAPIS_ABI == 12
struct lapis_v3_service_scope {
	__u64 arp_peer_mac; /* mac64(), on the untagged outside segment */
	__u32 arp_peer_ip;  /* network byte order */
	__u16 udp_echo_port;
	__u16 pad;
};
#endif

struct lapis_cfg {
	__u32 abi, flags;
	__u64 window_ns, settle_ns;
	__u64 recip_sub;                    /* (16<<32)/window_ns                */
	__u32 ncpu;                         /* CPUs summed by the timer          */
	__u32 outside_if, inside_if;
	__u32 protected_ip, gateway_ip;     /* network order                     */
	__u32 outside_net, outside_mask;    /* legitimate source prefix on outside */
	__u32 inside_net,  inside_mask;     /* protected prefix                  */
	__u32 allow_net[NBOGON_ALLOW], allow_mask[NBOGON_ALLOW]; /* lab special-purpose allow-list */
	__u32 floor_pps[C_N];
	struct gcra_p l1v[C_N], l1u[C_N], l2[C_N], l3[C_N], l4[C_N];
	__u32 l3_rate[C_N], l4_rate[C_N], reserve_rate[C_N]; /* pps, for the config invariant + slices */
	struct gcra_p arp_known;            /* per known MAC                     */
	struct gcra_p dns_unm;              /* global pool for UNMATCHED DNS     */
	struct gcra_p icmp_err, icmp_unpaired;
	struct gcra_p chal;                 /* challenge (SYN-ACK) global limiter */
	__u16 l3_scale_pm[M_N];             /* 1000, 500, 250                    */
	__u16 pad0;
	__u32 ttl_ver_s, block0_s, blockmax_s, probation_s;
	__u32 escalate_windows;
	__u32 hh_mult;                      /* heavy hitter = est > hh_mult * fair share */
	__u32 hh_min_pkts[C_N];
	__u8  model_sel[C_N];               /* 0=R 1=DT 2=RF 3=MLP 4=PROP-DT 5=PROP-RF 6=PROP-MLP */
	__u32 seed;
	__u32 refl_port[NREFL];             /* known reflection source ports (0 = end) */
	struct rule_cfg rule[C_N];
	__u64 secret[2][2];                 /* secret[0]: immutable per-load 128-bit CSPRNG key */
	__u32 test_cost_iters;              /* unused in production              */
	__u32 flow_idle_s;                  /* established-flow idle lifetime, refreshed only by the protected host */
	__u32 acl_count;
	struct acl_rule acl[LAPIS_ACL_MAX];
	__u32 topology, service_count;
	struct service_rule services[LAPIS_MAX_SERVICES];
	__u64 shared_budget_mask;           /* small aggregate bursts use the CPU 0 meter */
	__u32 cpu_overload_pps, sketch_factor;
	struct lapis_mgmt mgmt;
	__u32 tcp_cps_count;
	struct lapis_tcp_cps tcp_cps[LAPIS_TCP_CPS_RULES];
#if LAPIS_ABI == 12
	struct lapis_v3_service_scope v3_scope;
#endif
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

#define MAX_NODES 63
#define ML_TREE_DEPTH 8
#define ML_INPUTS 13
#define ML_HIDDEN 16
#define ML_RF_TREES 7
#if LAPIS_ENABLE_PROPOSAL
#define ML_PROP_INPUTS 9
#define ML_PROP_HIDDEN 12
#define ML_PROP_CLASSES 6
#define ML_PROP_RF_TREES 5
#endif
#define ML_LEAF 255
/* Per-class DT header metadata applies to all three E13 models for this class. */
#define ML_E13_P2 1U
#define ML_E13_ABLATED 2U
#define ML_E13_FORMAT5 (ML_E13_P2 | 4U)
#define ML_E13_MASKED ((1U << 0) | (1U << 1) | (1U << 4) | (1U << 5) | (1U << 9) | (1U << 10))
#define ML_PROP_P2 1U
#if LAPIS_ABI == 12
#include "lapis_v3_types.h"
#endif

struct lapis_ml_node {
	__u64 threshold;
	__u8 feature, left, right, label;
	__u32 reserved;
};
struct lapis_ml_tree {
	__u32 count, reserved;
	struct lapis_ml_node nodes[MAX_NODES];
};
struct lapis_q14_mlp {
	__s32 scale[ML_INPUTS], bias[ML_HIDDEN], output[ML_HIDDEN], intercept;
	__s16 weight[ML_HIDDEN][ML_INPUTS];
};
#if LAPIS_ENABLE_PROPOSAL
struct lapis_prop_mlp {
	__u32 clip[ML_PROP_INPUTS], mean[ML_PROP_INPUTS], scale[ML_PROP_INPUTS];
	__s32 bias[ML_PROP_HIDDEN], intercept[ML_PROP_CLASSES];
	__s16 weight[ML_PROP_HIDDEN][ML_PROP_INPUTS], output[ML_PROP_CLASSES][ML_PROP_HIDDEN];
};
#endif
struct lapis_ml_class {
	__u32 rf_count, mlp_ready;
	struct lapis_ml_tree dt, rf[ML_RF_TREES];
	struct lapis_q14_mlp mlp;
};
struct lapis_ml_bank {
	struct lapis_ml_class per_class[C_N];
#if LAPIS_ENABLE_PROPOSAL
	struct lapis_ml_tree prop_dt, prop_rf[ML_PROP_RF_TREES];
	struct lapis_prop_mlp prop_mlp;
	__u32 prop_rf_count, prop_mlp_ready;
#endif
#if LAPIS_ABI == 12
	__u32 v3_ready, v3_pad;
	struct v3_gbdt_model v3_gbdt[C_N];
	struct v3_shadow_bank v3_shadow;
#endif
};
struct lapis_gen_bundle {
	__u64 gen_id, schema_hash;
	struct lapis_cfg cfg;
	struct lapis_ml_bank ml;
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
struct lapis_abi_meta {
	__u32 abi_version, map_flags_mask;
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

/* Bump the layout salt for semantic changes that preserve sizes and offsets. */
#if LAPIS_ABI == 12
#define LAPIS_ABI12_SCHEMA_SALT (0x563305ULL ^ ((__u64)sizeof(struct pc_bank) << 20) ^ ((__u64)sizeof(struct mode_s) << 36))
#else
#define LAPIS_ABI12_SCHEMA_SALT 0ULL
#endif
#define LAPIS_SCHEMA_HASH (0xb37ea81dc4ef9652ULL ^ LAPIS_ABI12_SCHEMA_SALT ^ \
	((__u64)sizeof(struct lapis_gen_bundle) << 32) ^ \
	((__u64)__builtin_offsetof(struct lapis_gen_bundle, ml) << 16) ^ \
	((__u64)sizeof(struct lapis_tx_ctrl) << 8) ^ sizeof(struct lapis_cfg) ^ \
	((__u64)sizeof(struct tstate) << 40) ^ ((unsigned long long)sizeof(struct blocked_ent) << 24) ^ \
	((__u64)sizeof(struct epoch_s) << 48) ^ ((__u64)sizeof(struct slice) << 56) ^ \
	((__u64)(LAPIS_ABI - 10) << 16))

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
	__u8  qr, qcomplete, dns_ok, ihl, l3_off;
	__u8  smac[6];
	union { __u8 sha[6], dhcp_chaddr[6]; };
	__u8  dhcp_reply_header, quic_undersized;
	struct quoted_ipv4 quoted;
	struct dnsq_key dns_key; /* canonical question, zero-padded; qfp is diagnostic only */
};

/* map value types */
struct skey { __u64 id; __u32 cls; __u32 pad; };

/* TCP grants and their meters use the local IPv4 and port as the service.
 * Source-only policy and accounting keys retain a zero pad. */
static __inline__ struct skey lapis_tcp_grant_key(__u32 src, __u32 dst, __u16 dport)
{
	return (struct skey){.id = ((__u64)dst << 32) | src, .cls = C_TCP, .pad = dport};
}

struct verified_ent { __u64 exp_ns; __u8 mac[6]; __u8 pad[2]; __u32 flags; };
struct blocked_ent {
	__u64 exp_ns;
	__u32 strikes, ttl_s;
	__u64 last_ns, created_gen_id;
};
struct manual_block { __u64 expires[C_N - C_ICMP]; }; /* per IPv4 traffic class */
/* Legacy pinned map format. Admission uses the fixed ver_bud array. */
struct proof_bud_key { struct skey source; __u64 reserved; };
struct v6_evidence_key { __u8 src[16], dst[16], l4[8], proto, gso; __u16 payload_len; };
#define LAPIS_V6_BLOCK_MAX 4096
struct v6_block_key { __u32 prefix_len; __u8 addr[16]; };
#define LAPIS_CHAL_BUD_KEY (1U << 16)
#define LAPIS_SYN_BUD_KEY  (1U << 17)
#define LAPIS_PORT_BLOCK_MAX 128
/* Rule selectors. Zero in the source or port field is a wildcard. */
#define BLOCK_TCP_UDP 0
#define BLOCK_ICMP_ECHO 1
/* Addresses are wire order. Port is host order. Destination is always exact. */
struct port_block_key { __u32 src, dst; __u16 dport; __u8 proto, pad; };
#define LAPIS_PREFIX_BLOCK_MAX 32
#define PREFIX_BLOCK_GATE_PROTO 255
/* Canonical networks and contiguous masks, both in wire order. */
struct prefix_block_key { struct port_block_key tuple; __u32 src_mask, dst_mask; };
struct arp_ent      { __u64 grant; __u64 known_until; };
struct hs_key  { __u32 cip, sip; __u16 cport, sport; };
struct hs_ent  { __u32 seq; __u32 client_next; __u64 exp_ns; };
/* For local active opens, seq is the SYN sequence and client_next bounds the
 * sequence of the first local ACK, including any data sent on the SYN. */
#define HS_ACTIVE_BIT (1ULL << 63)
/* Established TCP flow. Same 4-tuple key as tcp_hs. Created by a completed
 * passive handshake or a local ACK following a witnessed local SYN;
 * extended ONLY by packets from the protected host while still live;
 * shortened by host FIN, removed by host RST. Unsolicited ACKs cannot create or revive trust.
 * Losing an entry (LRU, expiry) degrades the flow to the budgeted unverified path; it never hard-cuts a low-rate flow. */
/* Store closing state and deadline in one aligned word for atomic transitions. */
#define FLOW_CLOSING_BIT (1ULL << 63)
#define FLOW_PASSIVE_BIT (1ULL << 62)
#define FLOW_ACTIVE_BIT (1ULL << 61)
#define FLOW_PROOF_MASK (FLOW_PASSIVE_BIT | FLOW_ACTIVE_BIT)
#define FLOW_DEADLINE_MASK (~(FLOW_CLOSING_BIT | FLOW_PROOF_MASK))
struct flow_ent { __u64 exp_ns; }; /* deadline and proof flags share one atomic word */
#define FLOW_NEW_NS   (30ULL * L_NS)   /* host-originated SYN: pending until the host ACKs                 */
#define FLOW_CLOSE_NS (30ULL * L_NS)   /* host FIN: keep long enough for the closing ACKs, then forget     */
/* Pending challenges are bounded, short-lived and consumed under a map-value lock. */
struct chal_replay_key { struct hs_key tuple; __u32 pad; __u64 bucket; };
#define CHAL_BUCKET_NS (2ULL * L_NS)
#define CHAL_REPLAY_MAX 65536
/* Detection watchdog. mode_step() ignores invalid windows, so a starved timer would freeze the mode in NORMAL
 * exactly when an attack saturates the CPUs. Fail-safe: after FAILSAFE_INVALID_WINDOWS consecutive invalid windows the mode
 * rises one level per window (blind -> assume the worst); valid windows resume the normal controller and its hysteresis.
 * If the timer stops completely (no rotation for STALE_WINDOWS windows after it has run once), the packet path itself
 * treats TCP as ATTACK for challenge issuance. */
#define FAILSAFE_INVALID_WINDOWS 3
#define STALE_WINDOWS 5
struct dnsq_ent { __u32 qfp; __u32 pad; __u64 exp_ns; };
struct echo_key { __u32 remote, local; __u16 id, seq; };
struct u5_key   { __u32 remote, local; __u16 rport, lport; __u8 proto, pad[3]; };
struct svc_key  { __u32 ip; __u16 port; __u8 proto, pad; };
#define SVC_SERVER 1
#define SVC_CLIENT 2
struct svc_ent  { __u32 role; __u32 pad; };
static __inline __attribute__((always_inline)) __u64 lapis_service_key(const struct svc_key *key)
{
	return ((__u64)key->ip << 24) | ((__u64)key->proto << 16) | key->port;
}
struct exp_ent  { __u64 exp_ns; };

/* per-CPU window banks */
struct bank_tag { __u32 ep[2]; };                         /* epoch whose data each bank holds */
struct pc_bank {
	__u64 off_ver[C_N], pass_ver[C_N], hs_ack_matched;
	__u64 off_total;
	__u64 off_pkts[C_N], off_bytes[C_N], off_unver[C_N];
	__u64 try_[C_N], ok_[C_N];                        /* verification attempts / successes  */
	__u64 drops[C_N], l4hit[C_N];                     /* post-action (never model input)    */
	__u32 szh[C_N][8];
	__u32 sub[C_N][16];
#if LAPIS_ENABLE_PROPOSAL
	__u64 syn_cnt, dns_cnt;                           /* proposal features: SYN w/o ACK, any UDP port 53 */
#endif
	__u64 v6_off_pkts, v6_off_bytes, v6_pass_pkts, v6_drop_pkts, v6_ver_pkts;
	__u32 sketch_factor;
	union { __u32 pad, tcp_syn; };
#if LAPIS_ABI == 12
	__u64 off_struct_ok[C_N], off_ver_pre[C_N], off_opener[C_N], off_unver_req[C_N], off_port_anom[C_N];
	__u64 dport_mask[C_N];
	__u32 sub_unv[C_N][16];
	__u64 udp_srv_new, dns_bad_or_incomp, icmp_bad_err_or_unp, arp_unsol_reply;
	__u32 udp_srv_active, pad_v3;
#endif
};
#define HLL_M 1024
struct hll_reg { __u8 r[HLL_M]; };
#define SS_SETS 32
#define SS_WAYS 4
struct ss_ent  { __u64 key; __u32 cnt; __u32 err; };
struct ss_bank { struct ss_ent e[SS_SETS * SS_WAYS]; };
#if LAPIS_ABI == 12
_Static_assert(sizeof(struct pc_bank) % 8 == 0, "ABI 12 pc_bank alignment");
_Static_assert(sizeof(struct ss_bank) % 8 == 0, "ABI 12 ss_bank alignment");
#endif

struct why_s { __u64 c[(C_N + 1) * W_N]; };              /* reason counters, index cls*W_N+why, cls==C_N: none */

/* global budget slice (per CPU) */
struct slice {
	__u64 tat, T_ns, tau_ns, gen_id;
	__u32 seq, unlimited;
#if LAPIS_ABI >= 11
	__u8 pad[24];
#endif
}
#if LAPIS_ABI >= 11
__attribute__((aligned(64)))
#endif
;

#if LAPIS_ABI >= 11
typedef struct { __u64 tat; __u8 pad[56]; } lapis_meter;
_Static_assert(sizeof(struct slice) == 64 && _Alignof(struct slice) == 64, "ABI >= 11 slice");
_Static_assert(sizeof(lapis_meter) == 64, "ABI >= 11 meter");
#else
typedef __u64 lapis_meter;
#endif

static __inline __attribute__((always_inline)) __u64 *lapis_meter_tat(lapis_meter *meter)
{
#if LAPIS_ABI >= 11
	return meter ? &meter->tat : (void *)0;
#else
	return meter;
#endif
}

/* epoch */
/* Asymmetric seqlock (timer is the sole writer) paired with per-CPU active bank
 * counters (win_cpu) so packet paths never take a global spinlock. */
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

/* Single-copy accesses, with explicit ordering at publication sites. BPF v3
 * has no standalone fence, so weakly ordered JITs need the fetch form of a
 * map-value RMW. Do not use it on read-only maps or context fields. */
#define L_COMPILER_BARRIER() __asm__ __volatile__("" ::: "memory")
#if !defined(__BPF__) && !defined(__x86_64__) && !defined(__i386__)
#define L_READ_ONCE(x)      __atomic_load_n(&(x), __ATOMIC_RELAXED)
#define L_WRITE_ONCE(x, v)  __atomic_store_n(&(x), (v), __ATOMIC_RELAXED)
#else
#define L_READ_ONCE(x)      (*(const volatile __typeof__(x) *)&(x))
#define L_WRITE_ONCE(x, v)  (*(volatile __typeof__(x) *)&(x) = (v))
#endif

#if defined(__BPF__) && !defined(__TARGET_ARCH_x86)
#define L_RMW_ADD(x, v) do { \
	__typeof__(x) old = __sync_fetch_and_add(&(x), (v)); \
	__asm__ __volatile__("" : "+r"(old) :: "memory"); \
} while (0)
#define L_BARRIER(x) L_RMW_ADD(x, 0)
#else
#define L_RMW_ADD(x, v) ((void)__sync_fetch_and_add(&(x), (v)))
#if defined(__BPF__) || defined(__x86_64__) || defined(__i386__)
#define L_BARRIER(x) L_COMPILER_BARRIER()
#else
#define L_BARRIER(x) __atomic_thread_fence(__ATOMIC_ACQ_REL)
#endif
#endif

/* mode / baseline state (timer is the only writer) */
struct mode_s {
	__u32 mode, since_epoch, stable, streak_atk, ncold, pad;
	__u64 baseline_pps;
#if LAPIS_ABI == 12
	__s32 cusum;
	__u32 prev_srv_syn_resp, prev_hs_ack_matched, dist_init_mask;
	__u64 prev_nv_rate, anchor_pps, base_unv_pps;
	__u16 base_szh_q14[8];
	__u16 base_unvr_q14, base_open_q14, base_churn_q14, base_upp_q14;
	__u16 base_unv_top8_q14, base_port_anom_q14, base_burst_q14, base_dport_bits_q14;
#endif
};

/* model input vector (13 features, u16, <= 32767)
 * raw[NFEAT] is the log vector: 13 model features + F_DROP (metric, R_hard; post-action, never a model input).
 * enc.f[0..12] is the model input. F_DROP and trailing fields in struct feat stay zero.
 * For C_TCP, enc.f[F_VS] is the offered SYN fraction. raw[F_VS] is verification success. */
#define NFEAT 14
struct feat { __u16 f[16]; };
enum { F_PPS, F_PPSU, F_UNVR, F_VS, F_NEWSRC, F_UNIQ, F_TOP1, F_TOP8, F_AVG, F_SZMODE,
       F_BURST, F_BASE, F_POOL, F_DROP };   /* F_DROP: post-action metric in raw[] only */

/* events */
enum { EV_WINDOW = 1, EV_MODE = 2, EV_BLOCK = 3, EV_SUMMARY = 4 };
struct lapis_event {
	__u32 abi, type, cls, valid;
	__u32 mode, prev_mode, enforce, model_sel;
	__u64 epoch, start_ns, end_ns;
	__u64 raw[NFEAT];            /* un-encoded evidence (pps etc.)                 */
	__u16 enc[16];               /* exact model input                              */
	__u64 off_pkts, off_unver, drops, cb_ns;
	union { __u64 ip; __u64 window_gen_id; }; /* EV_BLOCK source ID or EV_WINDOW generation */
	__u32 aux0, aux1;
	__u64 off_ver, pass_ver, hs_ack_matched, hs_ack_admitted;
	__u32 sketch_factor, sampled_cpus;
	__u32 sketch_history_sampled, sketch_history_invalid;
};

/* periodic path state (timer is the only writer) */
#define CAND_N  512
struct cand_ent  { __u64 key; __u32 est; __u32 err; };    /* key = ((cls+1)<<56)|id, est = summed sketch count */

struct cagg {                                              /* one window, one class, summed over CPUs */
	__u64 off_pkts, off_bytes, off_unver, try_, ok_, drops, l4hit;
	__u64 off_ver, pass_ver, hs_ack_matched;
	__u32 szh[8], sub[16];
	__u64 cpu_pkts[LAPIS_MAXCPU];
	__u32 uniq, new_src, top1, top8, top[8];
	__u64 raw[NFEAT];
	struct feat enc;
#if LAPIS_ABI == 12
	__u64 off_struct_ok, off_ver_pre, off_opener, off_unver_req, off_port_anom, dport_mask;
	__u32 sub_unv[16];
#endif
};
struct tstate {
	__u32 phase, running, ep_old, seen;
	__u64 ws_old, we_old, dt_ns, cb_start, cb_max_ns, off_total;
	__u64 window_gen_id, last_rebal_gen_id, rejected_gen_id, selected_gen_id;
	__u32 generation_changed, policy_slot;
	__u32 valid, windows, ev_drops, cand_over;
	__u32 sketch_factor, sampled_cpus, prev_sampled, prev_hll_invalid;
	__u32 prev_uniq[C_N];
	__u32 share[LAPIS_MAXCPU];                 /* scratch: per-CPU budget shares (rebal) */
	__u32 hll_pos[C_N], hll_cpu_pos[C_N], hll_zu[C_N], hll_zc[C_N];
	__u64 hll_su[C_N], hll_sc[C_N];
#if LAPIS_ENABLE_PROPOSAL
	__u32 a_unique;                 /* window-wide unique sources (proposal f[8]) */
#endif
	__u32 invalid_run;             /* consecutive invalid windows (watchdog) */
#if LAPIS_ENABLE_PROPOSAL
	__u64 a_syn, a_dns;              /* proposal features f[3], f[6]: window totals summed over CPUs */
	__s32 a_pred; __u32 a_pad;       /* proposal model verdict for this window: -1 none, 0 normal, 1..5 = class k+1 */
	__u64 a_f[9];                    /* the 9-feature vector the proposal model last saw (evidence/tests) */
#endif
#if LAPIS_ABI == 12
	__u64 v3_udp_srv_new, v3_dns_bad_or_incomp, v3_icmp_bad_err_or_unp, v3_arp_unsol_reply;
	__u64 v3_rev_synack_tx, v3_rev_rst_tx, v3_rev_dns_q, v3_rev_udp_promoted, v3_rev_total;
	__u32 v3_udp_srv_active, v3_pad;
#endif
	__u64 v6_off_pkts, v6_off_bytes, v6_pass_pkts, v6_drop_pkts, v6_ver_pkts;
	__u32 v6_attack, v6_state;
	struct cagg c[C_N];
};
#if LAPIS_ABI == 12
_Static_assert(sizeof(struct cagg) % 8 == 0, "ABI 12 cagg alignment");
#endif
struct tctl { struct bpf_timer t; __u32 running; __u32 pad; };
enum { PH_ROTATE = 0, PH_SUM, PH_HLL0, PH_HLL1, PH_HLL2, PH_HLL3, PH_HLL4, PH_HH, PH_DECIDE, PH_BLOCK,
       PH_REBAL, PH_END, PH_N };
#define LAPIS_MODE_UNK 6

/* test plumbing (only used by the test object) */
struct test_io {
	__s32 code;
	__u32 verdict;
	struct pkt p;
	__u32 ml_class, ml_selector;
	struct feat ml_input;
};

/* helpers shared with the host */
#ifndef L_INLINE
#define L_INLINE static __inline__ __attribute__((always_inline))
#endif
#endif

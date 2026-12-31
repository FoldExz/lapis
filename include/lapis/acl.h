/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Shared ABI & Zero-Padding Data Structures.
 *
 * Standards & Kernel Alignment:
 *  - RFC 8519 (ACL model, ordered-by user, attachment points, statistics)
 *  - RFC 9899 (defined-sets, TCP flags operator, fragments df/isf/ff/lf, device-global)
 *  - RFC 10065 (endpoint-groups multi-group bitmasks, schedule bitmask)
 *  - RFC 9669 (portable eBPF ISA: integer/fixed-point only, zero hidden padding)
 *  - Linux 6.8+ verifier (6.8 / 7.0): all structs verified with clang-18 -Wpadded -Wall -Wextra -Werror.
 */
#ifndef LAPIS_ACL_H
#define LAPIS_ACL_H

#include <linux/types.h>
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wpadded"
#endif
#include "lapis/types.h"
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

/* Uniform capacity invariants across all rule-indexed maps (prevents OOB). */
#define LAPIS_ACL_MAX_RULES           4096U
#define LAPIS_ACL_MAX_BINDS           512U
#define LAPIS_ACL_MAX_TUPLES          256U
#define LAPIS_ACL_MAX_TUPLES_PER_ACL  16U
#define LAPIS_ACL_MAX_COMPLEX         256U
#define LAPIS_ACL_MAX_COMPLEX_PER_ACL 32U
#define LAPIS_ACL_MAX_EXT             1024U
#define LAPIS_ACL_MAX_LPM_V4          65536U
#define LAPIS_ACL_MAX_LPM_V6          65536U
#define LAPIS_ACL_MAX_EP_V4           16384U
#define LAPIS_ACL_MAX_EP_V6           8192U
#define LAPIS_ACL_MAX_AUX             8192U
#define LAPIS_ACL_MAX_REDIRECT        64U
#define LAPIS_ACL_MAX_FRAG_CACHE      32768U
#define LAPIS_ACL_FRAG_TTL_NS         (5ULL * L_NS)
#define LAPIS_ACL_LOG_INTERVAL_NS     (100000000ULL)  /* 10 logs/s per rule */
#define LAPIS_ACL_LOG_BURST_NS        (900000000ULL)  /* burst 10: (10 - 1) * T */
#define LAPIS_ACL_REJECT_GLOB_T_NS    (1000000ULL)    /* default 1000 pps global REJECT */
#define LAPIS_ACL_REJECT_GLOB_TAU_NS  (199000000ULL)  /* burst 200: (200 - 1) * T (ITU-T I.371) */
#define LAPIS_ACL_REJECT_SRC_T_NS     (50000000ULL)   /* default 20 pps per-src REJECT */
#define LAPIS_ACL_REJECT_SRC_TAU_NS   (450000000ULL)  /* burst 10: (10 - 1) * T (ITU-T I.371) */
#define LAPIS_ACL_REDIRECT_INGRESS_F  0x80000000U     /* bit 31 in redirect_id -> TC BPF_F_INGRESS */
#define LAPIS_ACL_RL_BPS_SHIFT        12U             /* Q12 ns/byte fixed-point */

/* Consolidated acl_meters layout (BPF_F_MMAPABLE, 128B cache-line isolated):
 *   [0..8191]     2-slot rule meters (slot * 4096 + rule_idx; scrubbed on stage)
 *   [8192]        global REJECT rate-limiter (cross-slot, NOT scrubbed)
 *   [8193..9216]  1024 per-src REJECT rate-limiter buckets (cross-slot, NOT scrubbed)
 */
#define LAPIS_ACL_METER_REJECT_GLOBAL  (LAPIS_BUNDLE_SLOTS * LAPIS_ACL_MAX_RULES)
#define LAPIS_ACL_METER_REJECT_SRC_OFF (LAPIS_ACL_METER_REJECT_GLOBAL + 1U)
#define LAPIS_ACL_METER_REJECT_SRC_N   1024U
#define LAPIS_ACL_METERS_TOTAL         (LAPIS_ACL_METER_REJECT_SRC_OFF + LAPIS_ACL_METER_REJECT_SRC_N)
#define LAPIS_ACL_RULE_NONE            0xFFFFFFFFU
#define LAPIS_ACL_PAY_OFF_MAX          4096U
#define LAPIS_ACL_PAY_LEN_MAX          32U
#define LAPIS_ACL_REJECT_QUOTE_MAX     1232U

/* Consolidated O(1) bitmap pool layout (split 2-slot banks, BPF_F_MMAPABLE):
 *   bank_base = slot * LAPIS_ACL_BMP_BANK_STRIDE
 *   [0..65535]     port-sets
 *   [65536..65791] protocol-sets (IP proto 0..255)
 *   [65792..66047] ICMPv4 wildcard-code type-sets (type 0..255)
 *   [66048..66303] ICMPv6 wildcard-code type-sets (type 0..255)
 *   [66304]        active_sched_mask (RFC 10065, max 64 schedules)
 */
#define LAPIS_ACL_BMP_PORT_OFF        0U
#define LAPIS_ACL_BMP_PROTO_OFF       65536U
#define LAPIS_ACL_BMP_ICMP4_OFF       65792U
#define LAPIS_ACL_BMP_ICMP6_OFF       66048U
#define LAPIS_ACL_BMP_SCHED_OFF       66304U
#define LAPIS_ACL_BMP_BANK_STRIDE     66305U
#define LAPIS_ACL_BMP_TOTAL_ENTRIES   (LAPIS_BUNDLE_SLOTS * LAPIS_ACL_BMP_BANK_STRIDE)

#define LAPIS_ACL_EXT_NONE            0xFFFFFFFFU
#define LAPIS_ACL_DSCP_NONE           0xFFU
#define LAPIS_ACL_SEQ_NONE            0xFFFFFFFFU

enum lapis_acl_dir {
	LAPIS_ACL_DIR_INGRESS = 0,
	LAPIS_ACL_DIR_EGRESS  = 1,
};

enum lapis_acl_hook {
	LAPIS_ACL_HOOK_XDP = 0,
	LAPIS_ACL_HOOK_TC  = 1,
};

enum lapis_acl_stage {
	LAPIS_ACL_STAGE_PRE_DDOS  = 0, /* honors def_act (DROP/REJECT/PERMIT_INSPECT) on no-match */
	LAPIS_ACL_STAGE_POST_DDOS = 1, /* final def_act enforced on no-match (also egress) */
};

enum lapis_acl_action {
	LAPIS_ACL_ACT_NONE           = 0,
	LAPIS_ACL_ACT_PERMIT_INSPECT = 1,
	LAPIS_ACL_ACT_PERMIT_BYPASS  = 2,
	LAPIS_ACL_ACT_DROP           = 3,
	LAPIS_ACL_ACT_REJECT         = 4,
	LAPIS_ACL_ACT_REDIRECT       = 5,
};

enum lapis_acl_l3_proto {
	LAPIS_L3_OTHER = 0,
	LAPIS_L3_IPV4  = 4,
	LAPIS_L3_IPV6  = 6,
	LAPIS_L3_ARP   = 0x86,
};

/* RFC 9899 §3.5 fragment bits + RFC 1858/3128/7112 security guard flags. */
#define LAPIS_FRAG_DF    (1U << 0)
#define LAPIS_FRAG_ISF   (1U << 1)
#define LAPIS_FRAG_FF    (1U << 2)
#define LAPIS_FRAG_LF    (1U << 3)
#define LAPIS_FRAG_TINY  (1U << 4) /* IPv4 tiny/overlapping fragment (RFC 1858/3128) */
#define LAPIS_FRAG_SPLIT (1U << 5) /* IPv6 split header chain / >6 ext hdrs (RFC 7112) */

/* RFC 9899 §3.3 IPv6 extension-header presence bitmask (lapis_pkt_meta.ipv6_ext_mask). */
#define LAPIS_V6EXT_HOP_BY_HOP (1U << 0) /* NH = 0 */
#define LAPIS_V6EXT_ROUTING    (1U << 1) /* NH = 43 */
#define LAPIS_V6EXT_FRAGMENT   (1U << 2) /* NH = 44 (RFC 8200 §4.5) */
#define LAPIS_V6EXT_ESP        (1U << 3) /* NH = 50 */
#define LAPIS_V6EXT_AH         (1U << 4) /* NH = 51 */
#define LAPIS_V6EXT_DEST_OPTS  (1U << 5) /* NH = 60 */
#define LAPIS_V6EXT_MOBILITY   (1U << 6) /* NH = 135 */
#define LAPIS_V6EXT_OVERFLOW   (1U << 7) /* > 6 extension headers */
#define LAPIS_ACL_V6_EXT_MAX   6U

/* RFC 9899 §3.4 TCP flags operator modes. */
enum lapis_acl_tcp_op {
	LAPIS_TCP_OP_OFF   = 0, /* disabled */
	LAPIS_TCP_OP_ANY   = 1, /* (pkt_flags & (mask ? (val & mask) : val)) != 0 */
	LAPIS_TCP_OP_NOT   = 2, /* (pkt_flags & val) == 0 */
	LAPIS_TCP_OP_MATCH = 3, /* (pkt_flags & val) == val */
	LAPIS_TCP_OP_EXACT = 4, /* (pkt_flags & mask) == (val & mask) */
};

enum lapis_acl_ttl_op {
	LAPIS_TTL_OP_OFF = 0,
	LAPIS_TTL_OP_EQ  = 1,
	LAPIS_TTL_OP_NEQ = 2,
	LAPIS_TTL_OP_LT  = 3,
	LAPIS_TTL_OP_GT  = 4,
	LAPIS_TTL_OP_LE  = 5,
	LAPIS_TTL_OP_GE  = 6,
};

/* Explicit match-enable flags on lapis_ace (native fast-path fields). */
#define LAPIS_ACE_F_ETHERTYPE (1U << 0)
#define LAPIS_ACE_F_L3_PROTO  (1U << 1)
#define LAPIS_ACE_F_L4_PROTO  (1U << 2)
#define LAPIS_ACE_F_ICMP_TYPE (1U << 3)
#define LAPIS_ACE_F_VLAN      (1U << 4)
#define LAPIS_ACE_F_SPORT_RNG (1U << 5)
#define LAPIS_ACE_F_DPORT_RNG (1U << 6)
#define LAPIS_ACE_F_DISABLED  (1U << 7)

/* Packet metadata presence flags in lapis_pkt_meta.meta_flags. */
#define LAPIS_META_F_PRELOOKED    (1U << 0)
#define LAPIS_META_F_VLAN_PRESENT (1U << 1)
#define LAPIS_META_F_QINQ         (1U << 2)
#define LAPIS_META_F_MPLS_PRESENT (1U << 3)
#define LAPIS_META_F_PBB_PRESENT  (1U << 4)
#define LAPIS_META_F_GSO          (1U << 5)
#define LAPIS_META_F_HAS_POST     (1U << 6)

/* RFC 9899 payload-match operators (low 4 bits of lapis_ace.op_flags). */
enum lapis_acl_pay_op {
	LAPIS_PAY_OP_MATCH = 0,
	LAPIS_PAY_OP_NOT   = 1,
	LAPIS_PAY_OP_ANY   = 2,
};

/* RFC 9899 fragment operators (high 4 bits of lapis_ace.op_flags). */
enum lapis_acl_frag_op {
	LAPIS_FRAG_OP_MASK  = 0, /* (pkt.frag_bits & frag_mask) == (frag_req & frag_mask) */
	LAPIS_FRAG_OP_MATCH = 1, /* (pkt.frag_bits & frag_req) == frag_req */
	LAPIS_FRAG_OP_NOT   = 2, /* (pkt.frag_bits & frag_req) == 0 */
	LAPIS_FRAG_OP_ANY   = 3, /* (pkt.frag_bits & frag_req) != 0 */
};

#define LAPIS_ACE_PAY_OP(ace)              ((__u8)((ace)->op_flags & 0x0FU))
#define LAPIS_ACE_FRAG_OP(ace)             ((__u8)(((ace)->op_flags >> 4) & 0x0FU))
#define LAPIS_ACE_MAKE_OP(pay_op, frag_op) ((__u8)(((pay_op) & 0x0FU) | (((frag_op) & 0x0FU) << 4)))

/* Extended match flags on lapis_ace_ext.flags. */
#define LAPIS_EXT_F_MPLS_LABEL    (1U << 0)
#define LAPIS_EXT_F_MPLS_TC       (1U << 1)
#define LAPIS_EXT_F_MPLS_BOS      (1U << 2)
#define LAPIS_EXT_F_MPLS_TTL      (1U << 3)
#define LAPIS_EXT_F_ISID          (1U << 4)
#define LAPIS_EXT_F_V6_FLOW       (1U << 5)
#define LAPIS_EXT_F_ICMP_CODE     (1U << 6)
#define LAPIS_EXT_F_ICMP_REST     (1U << 7)
#define LAPIS_EXT_F_SRC4_MASK     (1U << 8)
#define LAPIS_EXT_F_DST4_MASK     (1U << 9)
#define LAPIS_EXT_F_SRC6_MASK     (1U << 10)
#define LAPIS_EXT_F_DST6_MASK     (1U << 11)
#define LAPIS_EXT_F_INNER_VLAN    (1U << 12)
#define LAPIS_EXT_F_VLAN_PCP      (1U << 13)
#define LAPIS_EXT_F_VLAN_FTYPE    (1U << 14) /* 1=untagged, 2=single-tagged, 3=qinq */
#define LAPIS_EXT_F_PKT_LEN       (1U << 15)
#define LAPIS_EXT_F_ECN           (1U << 16)
#define LAPIS_EXT_F_TCP_WIN       (1U << 17)
#define LAPIS_EXT_F_TCP_DOFF      (1U << 18)
#define LAPIS_EXT_F_SMAC          (1U << 19)
#define LAPIS_EXT_F_DMAC          (1U << 20)
#define LAPIS_EXT_F_ETHERTYPE     (1U << 21)
#define LAPIS_EXT_F_L3_PROTO      (1U << 22)
#define LAPIS_EXT_F_ICMP_TYPE     (1U << 23)

/* Native Conntrack state bitmask (ADR-04; m->ct_state & ace->ct_req). */
#define LAPIS_CT_NEW            (1U << 0)
#define LAPIS_CT_ESTABLISHED    (1U << 1)
#define LAPIS_CT_RELATED        (1U << 2)
#define LAPIS_CT_INVALID        (1U << 3)

/* Aux hash record kinds in acl_aux_hash (24B key -> 24B val). */
enum lapis_acl_aux_kind {
	LAPIS_AUX_MAC_SET = 1, /* data[0..5]=MAC -> mask0=mac_set_mask */
	LAPIS_AUX_EP_APP  = 2, /* l3/l4/port/data=ip -> mask0=app_grp_mask */
	LAPIS_AUX_ICMP_TC = 3, /* l3/l4=icmp_type/port=icmp_code -> mask0=icmp_set_mask */
};

/* Tuple field selection bitmask for TSS exact-key construction. */
#define LAPIS_TUPLE_F_L3_PROTO  (1U << 0)
#define LAPIS_TUPLE_F_L4_PROTO  (1U << 1)
#define LAPIS_TUPLE_F_ETHERTYPE (1U << 2)
#define LAPIS_TUPLE_F_VLAN      (1U << 3)
#define LAPIS_TUPLE_F_SRC_PFX   (1U << 4)
#define LAPIS_TUPLE_F_DST_PFX   (1U << 5)
#define LAPIS_TUPLE_F_SPORT_SET (1U << 6)
#define LAPIS_TUPLE_F_DPORT_SET (1U << 7)
#define LAPIS_TUPLE_F_SRC_UGRP  (1U << 8)
#define LAPIS_TUPLE_F_DST_DGRP  (1U << 9)
#define LAPIS_TUPLE_F_APP_GRP   (1U << 10)

/* Bind flags on lapis_acl_bind. */
#define LAPIS_ACL_BIND_F_ACTIVE (1U << 0)

struct lapis_acl_bind_key {
	__u8  slot;
	__u8  dir;           /* enum lapis_acl_dir */
	__u8  hook;          /* enum lapis_acl_hook */
	__u8  stage;         /* enum lapis_acl_stage */
	__u32 ifindex;       /* 0 = device-global (RFC 9899 App. A.3) */
};

struct lapis_acl_bind {
	__u32 acl_id;        /* compiled effective chain ID */
	__u16 tuple_off;     /* slice start in acl_tuples[slot] */
	__u16 ntuples;       /* <= LAPIS_ACL_MAX_TUPLES_PER_ACL (16) */
	__u16 complex_off;   /* slice start in acl_complex_rules[slot] */
	__u16 ncomplex;      /* <= LAPIS_ACL_MAX_COMPLEX_PER_ACL (32) */
	__u8  def_act;       /* stage=0 default PERMIT_INSPECT; final def_act at stage=1 */
	__u8  frag_miss_act; /* out-of-order frag miss policy (default DROP) */
	__u8  flags;
	__u8  pad0;
};

struct lapis_acl_frag_key {
	__u8  dir_slot_stage; /* (dir & 1) | ((slot & 1) << 2) | ((stage & 1) << 4) | L2 tag bits [5..7] */
	__u8  l3_proto;
	__u8  l4_proto;
	__u8  l2_tag_hash;    /* A02-13: folded VLAN/QinQ/I-SID domain tag (preserves 44B ABI) */
	__u32 ifindex;
	__u32 ip_id;          /* 16-bit IPv4 ID or 32-bit IPv6 Frag ID (RFC 8200 §4.5) */
	__u8  src[16];        /* IPv4 in [0..3], IPv6 in [0..15] */
	__u8  dst[16];
};

struct lapis_frag_val {
	__u64 gen_id;        /* tx_ctrl.active_gen_id anti slot-reuse */
	__u64 exp_ns;
	__u64 key_tag;       /* CONC-AUD-04: key digest for lockless LRU_HASH torn-read check */
	__u32 rule_idx;      /* LAPIS_ACL_RULE_NONE (0xFFFFFFFFU) for default no-match */
	__u32 redirect_id;
	__u8  action;
	__u8  remark_dscp;   /* LAPIS_ACL_DSCP_NONE = none */
	__u8  ddos_stage;
	__u8  rl_mode;       /* 0 = off, 1 = bps, 2 = pps */
	__u32 seq;           /* winning rule seq (LAPIS_ACL_SEQ_NONE for default no-match) */
};

struct lapis_pkt_meta {
	__u32 ifindex;
	__u8  dir;              /* 0 = ingress, 1 = egress */
	__u8  l3_proto;         /* enum lapis_acl_l3_proto */
	__u8  l4_proto;
	__u8  frag_bits;        /* LAPIS_FRAG_* */

	__u8  smac[6];
	__u8  dmac[6];
	__u16 ethertype;        /* host byte order */
	__u16 outer_vlan;       /* 12-bit VID, 0 if untagged or priority-tagged */

	__u16 inner_vlan;
	__u16 vlan_tpid;        /* outer VLAN TPID (0x8100 / 0x88A8) */
	__u32 pkt_len;          /* full wire length (BIG TCP ready) */
	__u32 mpls_label;       /* outer LSE: (label<<12)|(tc<<9)|(bos<<8)|ttl */
	__u32 isid;             /* 24-bit IEEE 802.1ah I-SID */
	__u32 ipv6_flow_label;
	__u32 ip_id;            /* 16-bit IPv4 ID or 32-bit IPv6 Frag ID */

	__u32 src4;             /* network byte order */
	__u32 dst4;             /* network byte order */
	__u8  src6[16];
	__u8  dst6[16];

	__u8  dscp_ecn;         /* IPv4 TOS / IPv6 TC */
	__u8  ttl;              /* IPv4 TTL / IPv6 Hop Limit */
	__u8  ihl;              /* IPv4 header length in bytes */
	__u8  tcp_flags;
	__u16 ipv6_ext_mask;
	__u16 sport;            /* host byte order */
	__u16 dport;            /* host byte order */
	__u16 tcp_win;
	__u8  tcp_doff;
	__u8  ct_state;

	__u8  icmp_type;
	__u8  icmp_code;
	__u8  vlan_pcp;
	__u8  meta_flags;       /* LAPIS_META_F_* */
	__u16 l2_len;
	__u32 icmp_rest;

	__u16 l3_off;
	__u16 l4_off;
	__u16 payload_off;
	__u16 pad0;

	/* Pre-resolved defined-sets & endpoint-group masks */
	__u64 src_pfx_mask;
	__u64 dst_pfx_mask;
	__u64 sport_set_mask;
	__u64 dport_set_mask;
	__u64 proto_set_mask;
	__u64 icmp_set_mask;
	__u64 smac_set_mask;
	__u64 dmac_set_mask;
	__u64 src_user_grp_mask;
	__u64 dst_user_grp_mask;
	__u64 src_dev_grp_mask;
	__u64 dst_dev_grp_mask;
	__u64 app_grp_mask;
	__u32 eq_class_id;
	__u32 tcp_ack;          /* A02-4: host-order TCP ACK for IPv6 CT window check (preserves 232B ABI) */
};

struct lapis_ace {
	__u32 acl_id;           /* scoping across interface/dir/stage */
	__u32 rule_idx;         /* < LAPIS_ACL_MAX_RULES (4096 uniform) */
	__u32 seq;              /* smallest seq wins (RFC 8519 ordered-by user) */
	__u32 ext_idx;          /* LAPIS_ACL_EXT_NONE = none */
	__u64 sched_mask;       /* 0 = always active */

	__u64 src_pfx_req;
	__u64 dst_pfx_req;
	__u64 sport_set_req;
	__u64 dport_set_req;
	__u64 proto_set_req;
	__u64 icmp_set_req;
	__u64 smac_set_req;
	__u64 dmac_set_req;
	__u64 src_user_grp_req;
	__u64 dst_user_grp_req;
	__u64 src_dev_grp_req;
	__u64 dst_dev_grp_req;
	__u64 app_grp_req;
	struct gcra_p rate_limit; /* 16 B, 8-byte aligned; accept-only (RFC 9899) */

	__u32 log_id;
	__u32 redirect_id;

	__u16 vlan_min;
	__u16 vlan_max;
	__u16 sport_min;
	__u16 sport_max;
	__u16 dport_min;
	__u16 dport_max;
	__u16 ipv6_ext_req;
	__u16 pay_off;

	__u8  tcp_flags_val;
	__u8  tcp_flags_mask;
	__u8  tcp_flags_op;     /* enum lapis_acl_tcp_op */
	__u8  frag_req;         /* expected fragment bits */
	__u8  ttl_op;           /* enum lapis_acl_ttl_op */
	__u8  ttl_val;
	__u8  dscp_val;         /* 6-bit DSCP (0..63) */
	__u8  dscp_mask;        /* 0 = wildcard, else 0x3F */
	__u8  ct_req;           /* 0 = stateless */
	__u8  pay_anchor;       /* 0=l2, 1=l3, 2=l4 */
	__u8  pay_len;          /* 0 = off, max 32 */
	__u8  action;           /* enum lapis_acl_action */
	__u8  ddos_stage;       /* enum lapis_acl_stage */
	__u8  log_mode;         /* 0 = none, 1 = ringbuf */
	__u8  rl_mode;          /* 0 = off, 1 = bps, 2 = pps */
	__u8  remark_dscp;      /* LAPIS_ACL_DSCP_NONE = unchanged */

	__u16 ethertype;        /* native match when LAPIS_ACE_F_ETHERTYPE */
	__u8  l3_proto;         /* native match when LAPIS_ACE_F_L3_PROTO */
	__u8  l4_proto;         /* native match when LAPIS_ACE_F_L4_PROTO */
	__u8  icmp_type;        /* native match when LAPIS_ACE_F_ICMP_TYPE */
	__u8  frag_mask;        /* 0 = wildcard, else (pkt.frag_bits & frag_mask) == frag_req */
	__u8  match_flags;      /* LAPIS_ACE_F_* */
	__u8  op_flags;         /* low 4b: pay_op, high 4b: frag_op */

	__u8  pay_pat[32];
	__u8  pay_mask[32];
};

struct lapis_ace_ext {
	__u32 flags;
	__u32 mpls_label_min;
	__u32 mpls_label_max;
	__u32 isid_min;
	__u32 isid_max;
	__u32 ipv6_flow_val;
	__u32 ipv6_flow_mask;
	__u32 icmp_rest_val;
	__u32 icmp_rest_mask;
	__u32 src4_val;
	__u32 src4_mask;
	__u32 dst4_val;
	__u32 dst4_mask;
	__u16 ethertype;
	__u16 inner_vlan_min;
	__u16 inner_vlan_max;
	__u16 pkt_len_min;
	__u16 pkt_len_max;
	__u16 tcp_win_min;
	__u16 tcp_win_max;
	__u8  l3_proto;
	__u8  vlan_pcp;
	__u8  vlan_frame_type;
	__u8  ecn;
	__u8  tcp_doff_min;
	__u8  tcp_doff_max;
	__u8  mpls_tc;
	__u8  mpls_bos;
	__u8  mpls_ttl_min;
	__u8  mpls_ttl_max;
	__u8  icmp_type;
	__u8  icmp_code;
	__u8  smac[6];
	__u8  smac_mask[6];
	__u8  dmac[6];
	__u8  dmac_mask[6];
	__u8  src6_val[16];
	__u8  src6_mask[16];
	__u8  dst6_val[16];
	__u8  dst6_mask[16];
	__u8  pad0[2];
};

struct lapis_acl_meters {
	__u64 rl_tat_ns;
	__u64 rl_T_ns;          /* GCRA interval (Q12 ns/B for bps, ns/pkt for pps) */
	__u64 rl_tau_ns;        /* GCRA burst tolerance (ns) */
	__u64 pad_rl[5];        /* 64-byte cache-line isolation */
	__u64 log_tat_ns;
	__u64 pad_log[7];
} __attribute__((aligned(64)));

struct lapis_acl_log_event {
	__u32 version;          /* LAPIS_SCHEMA_VERSION (matches struct lapis_ev_hdr) */
	__u32 type;             /* EV_ACL_LOG */
	__u64 ts_ns;            /* monotonic L_NOW() */
	__u32 acl_id;
	__u32 rule_idx;
	__u32 seq;
	__u32 log_id;
	__u32 ifindex;
	__u32 pkt_len;
	__u8  src[16];          /* IPv4 in [0..3], IPv6 in [0..15] */
	__u8  dst[16];
	__u16 sport;
	__u16 dport;
	__u16 ethertype;
	__u16 outer_vlan;
	__u8  l3_proto;
	__u8  l4_proto;
	__u8  action;
	__u8  dir;
	__u8  ddos_stage;
	__u8  enforced;         /* 0 = Observe, 1 = Enforce */
	__u8  frag_bits;
	__u8  tcp_flags;
	__u8  icmp_type;
	__u8  icmp_code;
	__u8  rl_exceeded;      /* 1 if rate-limit dropped an accept rule */
	__u8  pad0[5];
};

struct lapis_acl_stats {
	__u64 matched_packets;
	__u64 matched_bytes;
	__u64 rl_drops;
	__u64 last_hit_ns;
};

struct lapis_acl_ep_val {
	__u64 user_grp_mask;    /* RFC 10065 user-group bitmap */
	__u64 dev_grp_mask;     /* RFC 10065 device-group bitmap */
	__u64 exp_ns;           /* 0 = permanent, else CLOCK_BOOTTIME L_NOW() expiry */
};

struct lapis_acl_aux_key {
	__u8  slot;             /* 0 or 1 */
	__u8  kind;             /* enum lapis_acl_aux_kind */
	__u8  l3_proto;         /* LAPIS_L3_IPV4/IPV6 (0 for wildcard EP_APP / MAC) */
	__u8  l4_proto;         /* IP proto for EP_APP; icmp_type for ICMP_TC */
	__u16 port;             /* host byte order port for EP_APP; icmp_code for ICMP_TC */
	__u16 pad0;
	__u8  data[16];         /* MAC in [0..5], IPv4 in [0..3], IPv6 in [0..15] */
};

struct lapis_acl_aux_val {
	__u64 mask0;            /* MAC set mask / app_grp_mask / icmp_set_mask */
	__u64 mask1;            /* reserved secondary mask */
	__u64 exp_ns;           /* 0 = permanent, else CLOCK_BOOTTIME L_NOW() expiry */
};

struct lapis_acl_tuple_def {
	__u32 acl_id;
	__u32 tuple_id;
	__u32 field_mask;       /* LAPIS_TUPLE_F_* */
	__u32 pad0;
	__u64 src_pfx_bit;      /* single-bit canonical set mask for TSS key */
	__u64 dst_pfx_bit;
	__u64 sport_set_bit;
	__u64 dport_set_bit;
	__u64 src_user_grp_bit; /* RFC 10065 UCL O(1) TSS support */
	__u64 dst_dev_grp_bit;
	__u64 app_grp_bit;
};

struct lapis_acl_tss_key {
	__u32 acl_id;
	__u32 tuple_id;
	__u64 src_pfx_val;
	__u64 dst_pfx_val;
	__u64 sport_set_val;
	__u64 dport_set_val;
	__u64 src_user_grp_val;
	__u64 dst_dev_grp_val;
	__u64 app_grp_val;
	__u16 ethertype;
	__u16 outer_vlan;
	__u8  l3_proto;
	__u8  l4_proto;
	__u8  pad0[2];
};

struct lapis_acl_lpm_v4_key {
	__u32 prefixlen;        /* 0..32 */
	__u32 ip4;              /* network byte order */
};

struct lapis_acl_lpm_v6_key {
	__u32 prefixlen;        /* 0..128 */
	__u8  ip6[16];
};

_Static_assert(sizeof(struct lapis_acl_bind_key) == 8, "lapis_acl_bind_key 8B");
_Static_assert(sizeof(struct lapis_acl_bind) == 16, "lapis_acl_bind 16B");
_Static_assert(sizeof(struct lapis_acl_frag_key) == 44, "lapis_acl_frag_key 44B");
_Static_assert(sizeof(struct lapis_frag_val) == 40, "lapis_frag_val 40B");
_Static_assert(sizeof(struct lapis_pkt_meta) == 232, "lapis_pkt_meta 232B");
_Static_assert(sizeof(struct lapis_ace) == 256, "lapis_ace 256B");
_Static_assert(sizeof(struct lapis_ace_ext) == 168, "lapis_ace_ext 168B");
_Static_assert(sizeof(struct lapis_acl_meters) == 128 && _Alignof(struct lapis_acl_meters) == 64, "lapis_acl_meters 128B");
_Static_assert(sizeof(struct lapis_acl_log_event) == 96, "lapis_acl_log_event 96B");
_Static_assert(sizeof(struct lapis_acl_stats) == 32, "lapis_acl_stats 32B");
_Static_assert(sizeof(struct lapis_acl_ep_val) == 24, "lapis_acl_ep_val 24B");
_Static_assert(sizeof(struct lapis_acl_aux_key) == 24, "lapis_acl_aux_key 24B");
_Static_assert(sizeof(struct lapis_acl_aux_val) == 24, "lapis_acl_aux_val 24B");
_Static_assert(sizeof(struct lapis_acl_tuple_def) == 72, "lapis_acl_tuple_def 72B");
_Static_assert(sizeof(struct lapis_acl_tss_key) == 72, "lapis_acl_tss_key 72B");
_Static_assert(sizeof(struct lapis_acl_lpm_v4_key) == 8, "lapis_acl_lpm_v4_key 8B");
_Static_assert(sizeof(struct lapis_acl_lpm_v6_key) == 20, "lapis_acl_lpm_v6_key 20B");

#endif /* LAPIS_ACL_H */

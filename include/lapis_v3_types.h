#ifndef LAPIS_V3_TYPES_H
#define LAPIS_V3_TYPES_H

/* Shared ABI 12 types for LAPIS-ML v3 (Mono-GBDT, Elastic Sketch, Page-CUSUM,
 * and scale-invariant / pre-action / return-path telemetry). */

#define V3_Q14_ONE          16384U
#define V3_Q10_ONE          1024
#define V3_Q10_PARAM_MAX    (1 << 24)
#define V3_N_FEATS          14
#define V3_GBDT_MAX_TREES   32
#define V3_GBDT_MAX_NODES   15
#define V3_ES_SETS          64
#define V3_ES_WAYS          4
#define V3_ES_LAMBDA        8
#define V3_MODEL_SEL        7U

struct v3_gbdt_node {
	union {
		__u16 threshold;
		__s16 leaf_q10;
	};
	__u8 feature; /* 0..13 split feature, ML_LEAF (255) = leaf */
	__u8 left;
	__u8 right;
	__u8 pad[3];
};

struct v3_gbdt_tree {
	struct v3_gbdt_node nodes[V3_GBDT_MAX_NODES];
};

struct v3_gbdt_model {
	__u32 cls, n_trees;
	__s32 base_score_q10, tau_sus_q10, tau_atk_q10;
	__s32 cusum_indiff_q10, cusum_pos_cap, cusum_neg_cap;
	__s32 cusum_sus, cusum_atk, cusum_max;
	__s32 pad_align;
	struct v3_gbdt_tree trees[V3_GBDT_MAX_TREES];
};

struct v3_es_entry {
	__u64 key;
	__u32 pos_cnt;
	__u32 pad;
};

struct v3_es_bank {
	struct v3_es_entry ways[V3_ES_SETS * V3_ES_WAYS];
	__u32 neg[V3_ES_SETS];
};

struct v3_rev_bank {
	__u32 epoch, udp_srv_active;
	__u64 rev_synack_tx, rev_rst_tx, rev_dns_q, rev_udp_promoted, rev_total;
};

/* The capture schema is independent of the feature/model schema. */
#define V3_CAPTURE_SCHEMA 5U
#define V3_SHADOW_FEATURE_SCHEMA 2U
#define V3_ROLE_ARP_GATEWAY 1U
#define V3_SHADOW_NS_MIN 950000000ULL
#define V3_SHADOW_NS_MAX 1050000000ULL
#define V3_SHADOW_VALID_MASK ((1U << V3_N_FEATS) - 1U - (1U << 8))
#define EV_V3_CAPTURE 5U
#define V3_CAPTURE_SRC_SLOTS 64U
#define V3_UDP_ECHO_MAX 1200U
enum v3_capture_quality {
	V3_CAPTURE_LOSS = 1U << 0,
	V3_CAPTURE_BUSY = 1U << 1,
	V3_CAPTURE_MIXED = 1U << 2,
	V3_CAPTURE_WINDOW = 1U << 3,
	V3_CAPTURE_LOOKUP = 1U << 4,
	V3_CAPTURE_SOURCES = 1U << 5,
};

enum v3_shadow_status {
	V3_SHADOW_DISABLED, V3_SHADOW_SCORED, V3_SHADOW_OUTSIDE_ROLE,
	V3_SHADOW_BANK_MISMATCH, V3_SHADOW_CAPTURE, V3_SHADOW_JITTER,
	V3_SHADOW_UNKNOWN, V3_SHADOW_COUNTERS, V3_SHADOW_HISTORY,
	V3_SHADOW_NO_TRAFFIC, V3_SHADOW_SAMPLES,
};

struct v3_shadow_params {
	__u32 l3_rate;
	__u32 min_packets, min_burst_packets, min_transactions;
	__u32 base_pps, base_nonest_pps;
	__u16 base_size[8];
	__u16 base_unmatched, base_open, base_churn, base_spray, base_top8, base_burst;
};

struct v3_shadow_bank {
	__u32 observer_schema, feature_schema, role;
	__u32 outside_if, inside_if, gateway_ip, protected_ip, peer_ip;
	__u64 peer_mac;
	__u8 model_hash[32];
	struct v3_shadow_params params;
	struct v3_gbdt_model model;
};

struct v3_capture_counts {
	__u64 packets, bytes, malformed, opener, unknown, verified;
	__u64 first_ns, last_ns;
	__u64 size[8];
	__u64 synack, rst, dns_query, echo_request, echo_reply, context_errors;
	__u64 port_mask, sub_nonverified[16];
	__u64 arp_acd, arp_unbound_reply, udp_echo_outside_scope;
	__u64 unmatched, outside_scope;
};

struct v3_capture_event {
	__u32 abi, type, cls, schema;
	__u32 quality, effective_mode;
	__u64 generation, epoch, start_ns, end_ns, capture_drops;
	__u64 sources, new_sources, top8_nonverified;
	__u32 new_sources_valid, pad;
	struct v3_capture_counts ingress, reverse;
	__u32 shadow_status, shadow_mode, valid_mask, feature_schema;
	__u32 role, shadow_l3_rate;
	__u64 prev_nonest_pps;
	__u64 transactions, failed_transactions;
	__u8 model_hash[32];
	__s32 margin_q10;
	__u16 q14[16]; /* two padding slots for the common tree walker */
};

struct v3_obs {
	__u64 dt_ns;
	__u64 off_pkts, off_bytes, off_struct_ok, off_ver_pre, off_opener, off_unver_req, off_port_anom;
	__u64 uniq, new_src, unv_top1, unv_top8;
	__u64 hs_ack_matched, rev_synack_tx, rev_rst_tx, rev_dns_q;
	__u64 udp_srv_new, rev_udp_promoted, dns_bad_or_incomp, icmp_bad_err_or_unp, arp_unsol_reply;
	__u64 l3_rate, floor_pps, l4hit, drops, sketch_factor;
	__u32 szh[8];
	__u32 sub_unv[16];
	__u32 cls, dport_bits;
	__u8  udp_srv_active, valid, blind_egress, sampling_step_change;
	__u32 pad_tail;
};

struct v3_baseline_state {
	__u32 mode, since_epoch, stable, ncold;
	__s32 cusum;
	__u32 prev_srv_syn_resp, prev_hs_ack_matched;
	__u64 prev_nv_rate, base_pps, anchor_pps, base_unv_pps;
	__u16 base_szh_q14[8];
	__u16 base_unvr_q14, base_open_q14, base_churn_q14, base_upp_q14;
	__u16 base_unv_top8_q14, base_port_anom_q14, base_burst_q14, base_dport_bits_q14;
	__u32 dist_init_mask, pad_bs;
};

struct v3_feat_aux {
	__u64 pps, nv_rate, nv;
	int hs_conf;
	__u32 pad_hs;
	__u16 sz_bins[8];
	__u16 unvr_q14, open_q14, pa_q14, dbits_q14;
	__u16 churn_q14, upp_q14, top8_q14, burst_q14;
};

/* Test-only map payload. The production observer does not consume this. */
struct v3_score_fixture {
	struct v3_obs obs;
	struct v3_baseline_state baseline;
	struct v3_feat_aux aux;
	__u16 features[16];
	__s32 margin;
	__u32 pad;
};

#endif

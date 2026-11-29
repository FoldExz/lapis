#ifndef LAPIS_V3_TYPES_H
#define LAPIS_V3_TYPES_H

/* Shared ABI 12 types for LAPIS-ML v3 (Mono-GBDT, Elastic Sketch, Page-CUSUM,
 * and scale-invariant / pre-action / return-path telemetry). */

#define V3_Q14_ONE          16384U
#define V3_Q10_ONE          1024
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

#endif

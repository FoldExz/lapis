#ifndef LAPIS_V3_SHADOW_FIXTURE_H
#define LAPIS_V3_SHADOW_FIXTURE_H

/* Synthetic tree and frozen baseline for arithmetic and cost measurement. */
static const struct v3_shadow_bank v3_fixture_bank = {
	.observer_schema = V3_CAPTURE_SCHEMA, .feature_schema = V3_SHADOW_FEATURE_SCHEMA,
	.role = V3_ROLE_ARP_GATEWAY, .model_hash = {0x12},
	.params = {.l3_rate = 20, .min_packets = 1, .min_burst_packets = 1,
	           .min_transactions = 1, .base_pps = 1, .base_nonest_pps = 1,
	           .base_size = {V3_Q14_ONE}},
	.model = {
		.cls = C_ARP, .n_trees = 2, .tau_sus_q10 = 0, .tau_atk_q10 = 1024,
		.trees = {
			{.nodes = {
				{.feature = 5, .threshold = 0, .left = 1, .right = 2},
				{.feature = ML_LEAF, .leaf_q10 = -512},
				{.feature = ML_LEAF, .leaf_q10 = 1536},
			}},
			{.nodes = {
				{.feature = 0, .threshold = 8192, .left = 1, .right = 2},
				{.feature = ML_LEAF, .leaf_q10 = 0},
				{.feature = ML_LEAF, .leaf_q10 = 512},
			}},
		},
	},
};

#endif

#ifndef LAPIS_ML_H
#define LAPIS_ML_H
#include "lapis.h"
#include "lapis_prim.h"

#ifndef ML_FN
#define ML_FN static inline
#endif
#ifndef ML_Q14_FN
#define ML_Q14_FN ML_FN
#define ML_PC_Q14_CALL lapis_ml_q14
#if LAPIS_ENABLE_PROPOSAL
#define ML_PROP_Q14_CALL lapis_ml_prop_q14
#endif
#endif

/* Keep the signed ReLU inside the fixed-point loop without a call frame. */
static __inline__ __attribute__((always_inline)) __s64 lapis_ml_relu(__s64 value)
{
#ifdef __bpf__
	__s64 mask = value;
	/* LLVM otherwise turns the mask back into a branch in the neuron loop. */
	asm volatile("%0 s>>= 63" : "+r"(mask));
	return value & ~mask;
#else
	return value > 0 ? value : 0;
#endif
}

#if LAPIS_ENABLE_PROPOSAL
ML_Q14_FN __u32 lapis_ml_log_input(__u64 value)
{
	return q_log2(value);
}

ML_Q14_FN __s64 lapis_ml_prop_scale(__u64 value, __u32 clip, __u32 mean, __u32 scale)
{
	__u64 v = value < clip ? value : clip;
	__s64 prod = ((__s64)v - mean) * (scale & ((1U << 25) - 1));
	if (prod > 536854528LL) prod = 536854528LL;
	if (prod < -536870912LL) prod = -536870912LL;
	return prod >> 14;
}
#endif

/* The on-disk bank uses forward-only edges. Both evaluators reject an
 * invalid edge before accessing the next node. */
ML_FN int lapis_ml_tree(const struct lapis_ml_tree *tree, const struct feat *enc,
                       const __u64 *prop)
{
#if !LAPIS_ENABLE_PROPOSAL
	(void)prop;
	if (!enc) return -1;
#endif
	if (!tree) return -1;
	__u32 index = 0, count = tree->count;
	if (!count || count > MAX_NODES) return -1;
#pragma clang loop unroll(disable)
	for (__u32 depth = 0; depth <= ML_TREE_DEPTH; depth++) {
		if (index >= count || index >= MAX_NODES) return -1;
		const struct lapis_ml_node *n = &tree->nodes[index];
		__u32 feature = n->feature;
#if LAPIS_ENABLE_PROPOSAL
		if (feature == ML_LEAF) return n->label < (enc ? 2 : ML_PROP_CLASSES) ? n->label : -1;
		__u64 value;
		if (enc) {
			if (feature >= ML_INPUTS) return -1;
			value = enc->f[feature];
		} else {
			if (!prop || feature >= ML_PROP_INPUTS) return -1;
			value = prop[feature];
		}
#else
		if (feature == ML_LEAF) return n->label < 2 ? n->label : -1;
		if (feature >= ML_INPUTS) return -1;
		__u64 value = enc->f[feature];
#endif
		__u32 next = value <= n->threshold ? n->left : n->right;
		if (next <= index) return -1;
		index = next;
	}
	return -1;
}

/* Score is an integer margin mapped to 0..1000, with 500 the binary boundary. */
ML_Q14_FN int lapis_ml_q14(const struct lapis_q14_mlp *m, const struct feat *enc, __u32 format)
{
	if (!m || !enc) return -1;
	__s64 score = m->intercept;
	__s64 multiplier = format & ML_E13_P2 ? 1 : 256;
#pragma clang loop unroll(disable)
	for (int i = 0; i < ML_HIDDEN; i++) {
		__s64 acc = (__s64)m->bias[i] * 256;
		__s32 output = m->output[i];
		if (output < -(1 << 17) || output > (1 << 17)) return -1;
#pragma clang loop unroll(disable)
		for (int f = 0; f < ML_INPUTS; f++) {
			__s32 scale = m->scale[f], weight = m->weight[i][f];
			if (scale < 0 || scale > (1 << 24)) return -1;
			__s64 x = ((__s64)enc->f[f] * scale) >> 14;
			acc += x * weight * multiplier;
		}
		score += (lapis_ml_relu(acc >> 8) * output) >> 14;
	}
	if (score >= 32000) return 1000;
	if (score <= -32000) return 0;
	return 500 + (__s32)((score + (score > 0 ? 63 : 0)) >> 6);
}

ML_FN int lapis_ml_predict(const struct lapis_ml_bank *ml, __u32 cls, __u32 sel,
                          const struct feat *enc)
{
	if (!ml || !enc || cls >= C_N) return -1;
	const struct lapis_ml_class *m = &ml->per_class[cls];
	if (sel == 1) {
		int vote = lapis_ml_tree(&m->dt, enc, 0);
		return vote < 0 ? -1 : vote * 1000;
	}
	if (sel == 3 && m->mlp_ready == 1) return ML_PC_Q14_CALL(&m->mlp, enc, m->dt.reserved);
	__u32 count = m->rf_count;
	if (sel != 2 || !count || count > ML_RF_TREES) return -1;
	int votes = 0;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < ML_RF_TREES; i++) {
		if (i >= count) break;
		int vote = lapis_ml_tree(&m->rf[i], enc, 0);
		if (vote < 0) return -1;
		votes += vote;
	}
	return 1000U * (__u32)votes / count;
}

#if LAPIS_ENABLE_PROPOSAL
/* The wrapper also reads the timer's existing a_f array in place. Keep a
 * sized BTF pointee for the global BPF inference subprogram. */
struct __attribute__((may_alias)) lapis_prop_features { __u64 f[ML_PROP_INPUTS]; };

ML_Q14_FN int lapis_ml_prop_q14(const struct lapis_prop_mlp *m, const struct lapis_prop_features *enc,
                                __u32 format)
{
	if (!m || !enc) return -1;
	/* Scaling clamps to the signed 16-bit range. Keep that range on
	 * the stack and widen explicitly before fixed-point accumulation. */
	__s16 x[ML_PROP_INPUTS];
	__s64 hidden[ML_PROP_HIDDEN];
	__s64 multiplier = format & ML_PROP_P2 ? 1 : 256;
	__u32 output_multiplier = format & ML_PROP_P2 ? 4 : 1;
#pragma clang loop unroll(disable)
	for (int f = 0; f < ML_PROP_INPUTS; f++) {
		__u32 scale = m->scale[f];
		if (scale > (1U << 24)) return -1;
		__u64 value = enc->f[f];
		if ((format & ML_PROP_P2) && f != 7) value = lapis_ml_log_input(value);
		x[f] = lapis_ml_prop_scale(value, m->clip[f], m->mean[f], scale);
	}
#pragma clang loop unroll(disable)
	for (int i = 0; i < ML_PROP_HIDDEN; i++) {
		__s64 acc = (__s64)m->bias[i] * 256;
#pragma clang loop unroll(disable)
		for (int f = 0; f < ML_PROP_INPUTS; f++)
			acc += (__s64)x[f] * m->weight[i][f] * multiplier;
		hidden[i] = lapis_ml_relu(acc >> 8);
	}
	__s64 best = -9223372036854775807LL;
	int label = -1;
#pragma clang loop unroll(disable)
	for (int k = 0; k < ML_PROP_CLASSES; k++) {
		__s64 acc = m->intercept[k];
#pragma clang loop unroll(disable)
		for (int i = 0; i < ML_PROP_HIDDEN; i++)
			acc += (hidden[i] * m->output[k][i] * output_multiplier) >> 14;
		if (acc > best) { best = acc; label = k; }
	}
	return label;
}

ML_FN int lapis_ml_prop_predict(const struct lapis_ml_bank *ml, __u32 sel,
                               const struct lapis_prop_features *enc)
{
	if (!ml || !enc) return -1;
	if (sel == 4) return lapis_ml_tree(&ml->prop_dt, 0, enc->f);
	if (sel == 6 && ml->prop_mlp_ready == 1) return ML_PROP_Q14_CALL(&ml->prop_mlp, enc, ml->prop_dt.reserved);
	__u32 count = ml->prop_rf_count;
	if (sel != 5 || !count || count > ML_PROP_RF_TREES) return -1;
	__u64 votes = 0;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < ML_PROP_RF_TREES; i++) {
		if (i >= count) break;
		int vote = lapis_ml_tree(&ml->prop_rf[i], 0, enc->f);
		if (vote < 0 || vote >= ML_PROP_CLASSES) return -1;
		votes += 1ULL << (8 * vote);
	}
	int best = 0;
	unsigned best_count = votes & 255;
	for (int k = 1; k < ML_PROP_CLASSES; k++) {
		unsigned n = (votes >> (8 * k)) & 255;
		if (n > best_count) { best_count = n; best = k; }
	}
	return best;
}
#endif
#endif

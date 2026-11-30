#ifndef LAPIS_V3_SHADOW_H
#define LAPIS_V3_SHADOW_H

#include "lapis_v3.h"

#if LAPIS_ABI == 12
static inline __attribute__((always_inline)) int
v3_shadow_scope_matches(const struct lapis_cfg *cfg, const struct v3_shadow_bank *bank)
{
	return bank->observer_schema == V3_CAPTURE_SCHEMA &&
	       bank->feature_schema == V3_SHADOW_FEATURE_SCHEMA && bank->role == V3_ROLE_ARP_GATEWAY &&
	       cfg->outside_if == bank->outside_if && cfg->inside_if == bank->inside_if &&
	       cfg->gateway_ip == bank->gateway_ip && cfg->protected_ip == bank->protected_ip &&
	       cfg->l3_rate[C_ARP] == bank->params.l3_rate &&
	       cfg->v3_scope.arp_peer_ip == bank->peer_ip && cfg->v3_scope.arp_peer_mac == bank->peer_mac;
}

static inline __attribute__((always_inline)) __s64 v3_shadow_sign(__s64 value)
{
#ifdef __BPF__
	asm volatile("%0 s>>= 63" : "+r"(value));
	return value;
#else
	return value < 0 ? -1 : 0;
#endif
}

/* All differences used by the encoder are within signed 64-bit range. */
static inline __attribute__((always_inline)) __u64 v3_excess(__u64 value, __u64 baseline)
{
	__s64 delta = (__s64)value - (__s64)baseline;
	return delta & ~v3_shadow_sign(delta);
}

/* Largest remainder with ties resolved by bin index. Inputs are bounded
 * by u32 so shifts, sums and actual-duration rate calculations fit u64. */
#ifdef __BPF__
__noinline __u32 v3_shadow_size_tvd(const struct v3_capture_counts *counts,
                                   const struct v3_shadow_params *params, __u64 packets)
#else
static inline __u32 v3_shadow_size_tvd(const struct v3_capture_counts *counts,
                                      const struct v3_shadow_params *params, __u64 packets)
#endif
{
	if (!counts || !params || !packets) return 0;
	__s64 order[8] = {};
	__u16 bins[8] = {};
	__u32 left = V3_Q14_ONE, distance = 0;
	V3_NO_UNROLL
	for (__u32 i = 0; i < 8; i++) {
		__u64 scaled = counts->size[i] << 14;
		bins[i] = scaled / packets;
		order[i] = (scaled % packets) * 8 + (7 - i);
		left -= bins[i];
	}
	V3_NO_UNROLL
	for (__u32 i = 0; i < 8; i++) {
		__u32 rank = 0;
		V3_NO_UNROLL
		for (__u32 j = 0; j < 8; j++)
			rank += v3_shadow_sign(order[i] - order[j]) & 1;
		__s64 delta = (__s64)bins[i] + (v3_shadow_sign((__s64)rank - left) & 1) - params->base_size[i];
		__s64 sign = v3_shadow_sign(delta);
		distance += (delta ^ sign) - sign;
	}
	return distance / 2;
}

/* Reads pre-verdict observation and a frozen scoped bank only. Returns
 * whether this snapshot may seed the next epoch, even when low on samples. */
#ifdef __BPF__
__noinline int v3_shadow_encode(struct v3_capture_event *event, const struct v3_shadow_params *params,
                                  __u64 *nonest_pps)
#else
static inline int v3_shadow_encode(struct v3_capture_event *event, const struct v3_shadow_params *params,
                                     __u64 *nonest_pps)
#endif
{
	if (!event || !params || !nonest_pps) return 0;
	const struct v3_capture_counts *c = &event->ingress;
	__u64 d = event->end_ns - event->start_ns;
	__u64 p = c->packets;
	event->shadow_status = V3_SHADOW_CAPTURE;
	if (event->quality || c->context_errors) return 0;
	event->shadow_status = V3_SHADOW_JITTER;
	if (event->end_ns <= event->start_ns || d < V3_SHADOW_NS_MIN || d > V3_SHADOW_NS_MAX) return 0;
	event->shadow_status = V3_SHADOW_COUNTERS;
	if (p > 0xffffffffU || c->malformed > p || c->opener > p ||
	    c->verified > p || c->unmatched > p || c->unknown > p ||
	    p != c->malformed + c->opener + c->verified + c->unmatched + c->unknown ||
	    event->sources > p || event->new_sources > event->sources ||
	    (!!event->sources != !!p) || event->prev_nonest_pps > 0xffffffffULL * L_NS / V3_SHADOW_NS_MIN)
		return 0;
	__u64 n = p - c->verified, t = c->verified + c->unmatched;
	if (event->top8_nonverified > n || c->arp_acd > c->opener || c->arp_unbound_reply > c->unknown)
		return 0;
	__u64 sized = 0, sub_total = 0, peak = 0;
	V3_NO_UNROLL
	for (__u32 i = 0; i < 8; i++) {
		if (c->size[i] > p) return 0;
		sized += c->size[i];
	}
	V3_NO_UNROLL
	for (__u32 i = 0; i < 16; i++) {
		if (c->sub_nonverified[i] > n) return 0;
		sub_total += c->sub_nonverified[i];
		__u64 slice = c->sub_nonverified[i];
		peak ^= (peak ^ slice) & (__u64)v3_shadow_sign((__s64)peak - (__s64)slice);
	}
	if (sized != p || sub_total != n) return 0;
	event->transactions = t;
	event->failed_transactions = c->unmatched;
	event->shadow_status = V3_SHADOW_UNKNOWN;
	if (c->unknown) return 0;
	__u64 budget = (__u64)params->l3_rate * d / L_NS;
	event->shadow_status = V3_SHADOW_BANK_MISMATCH;
	if (!budget) return 0;
	__u64 rn = n * L_NS / d;
	*nonest_pps = rn;
	event->shadow_status = V3_SHADOW_NO_TRAFFIC;
	if (!p) return 1;
	event->shadow_status = V3_SHADOW_HISTORY;
	if (!event->new_sources_valid) return 1;
	event->shadow_status = V3_SHADOW_SAMPLES;
	if (p < params->min_packets || (n && n < params->min_burst_packets) ||
	    (t && t < params->min_transactions)) return 1;
	__u64 r = p * L_NS / d;
	__u64 a = v3_excess(n, budget / 8);
	__u64 prev = event->prev_nonest_pps;
	__u16 *f = event->q14;
	f[0] = v3_q14_ratio(v3_excess(r, params->base_pps), r);
	f[1] = v3_q14_ratio(v3_excess(rn, params->base_nonest_pps), rn);
	f[2] = v3_q14_ratio(a, a + budget);
	f[3] = v3_q14_ratio(c->malformed, p);
	__u64 unmatched_base = params->base_unmatched - v3_excess(params->base_unmatched, 4096);
	f[4] = v3_excess(v3_q14_ratio(c->unmatched, p), unmatched_base);
	f[5] = v3_q14_ratio(c->unmatched, t);
	f[6] = v3_excess(v3_q14_ratio(c->opener, p), params->base_open);
	f[7] = v3_shadow_size_tvd(c, params, p);
	f[8] = 0;
	f[9] = v3_excess(v3_q14_ratio(event->new_sources, event->sources), params->base_churn);
	f[10] = v3_excess(v3_q14_ratio(event->sources, p), params->base_spray);
	f[11] = v3_excess(v3_q14_ratio(event->top8_nonverified, p), params->base_top8);
	f[12] = v3_excess(v3_q14_ratio(v3_excess(16 * peak, n), 16 * peak), params->base_burst);
	f[13] = v3_q14_ratio(v3_excess(rn, prev), prev + v3_excess(rn, prev) + params->base_nonest_pps);
	event->valid_mask = V3_SHADOW_VALID_MASK;
	event->shadow_status = V3_SHADOW_SCORED;
	return 1;
}

static inline __attribute__((always_inline)) void
v3_shadow_predict(struct v3_capture_event *event, const struct v3_gbdt_model *model)
{
	event->margin_q10 = v3_gbdt_predict(model, event->q14);
	event->shadow_mode = event->margin_q10 >= model->tau_atk_q10 ? M_ATTACK :
	                     event->margin_q10 >= model->tau_sus_q10 ? M_SUSPECT : M_NORMAL;
}

#ifndef __BPF__
static inline int v3_shadow_evaluate(struct v3_capture_event *event, const struct v3_shadow_bank *bank,
                                     __u64 *nonest_pps)
{
	int valid = v3_shadow_encode(event, &bank->params, nonest_pps);
	if (event->shadow_status == V3_SHADOW_SCORED) v3_shadow_predict(event, &bank->model);
	return valid;
}
#endif
#endif
#endif

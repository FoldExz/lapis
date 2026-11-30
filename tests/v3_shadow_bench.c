#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "lapis_v3_shadow.h"
#include "lapis_ml_defaults.h"
#include "v3_shadow_fixture.h"

static __u64 timestamp_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (__u64)t.tv_sec * L_NS + t.tv_nsec;
}

static const struct v3_capture_event sample = {
	.end_ns = L_NS, .sources = 2, .new_sources = 1, .new_sources_valid = 1,
	.top8_nonverified = 2,
	.ingress = {.packets = 3, .verified = 1, .unmatched = 1, .opener = 1,
	            .size = {2, 1}, .sub_nonverified = {1, 1}},
};

static int verify(void)
{
	const __u16 expected[V3_N_FEATS] = {
		10922, 8192, 0, 0, 5461, 8192, 5461, 5461, 0, 8192, 10922, 10922, 14336, 10922,
	};
	struct v3_capture_event event = sample;
	__u64 rate = 0;
	if (!v3_shadow_evaluate(&event, &v3_fixture_bank, &rate) ||
	    event.shadow_status != V3_SHADOW_SCORED || event.valid_mask != V3_SHADOW_VALID_MASK ||
	    rate != 2 || event.transactions != 2 || event.failed_transactions != 1 ||
	    event.margin_q10 != 2048 || event.shadow_mode != M_ATTACK ||
	    memcmp(event.q14, expected, sizeof(expected))) return -1;
	event = sample;
	event.ingress.unmatched = 0;
	event.ingress.unknown = 1;
	if (v3_shadow_evaluate(&event, &v3_fixture_bank, &rate) ||
	    event.shadow_status != V3_SHADOW_UNKNOWN) return -1;
	event = sample;
	event.ingress.sub_nonverified[0] = 2;
	if (v3_shadow_evaluate(&event, &v3_fixture_bank, &rate) ||
	    event.shadow_status != V3_SHADOW_COUNTERS) return -1;
	event = sample;
	event.end_ns = V3_SHADOW_NS_MAX + 1;
	if (v3_shadow_evaluate(&event, &v3_fixture_bank, &rate) ||
	    event.shadow_status != V3_SHADOW_JITTER) return -1;
	return 0;
}

int main(void)
{
	if (verify()) {
		fputs("v3 shadow golden fixture mismatch\n", stderr);
		return 1;
	}
	const unsigned repeats = 1000000;
	const struct v3_shadow_bank *bank = &lapis_default_ml.v3_shadow;
	int fixture = !bank->role;
	if (fixture) bank = &v3_fixture_bank;
	struct v3_capture_event input = sample;
	/* Exercise the candidate at its own configured cutoffs with coherent raw
	 * counts. Each observation is one independent arithmetic input. */
	__u64 count = (__u64)bank->params.min_packets + bank->params.min_burst_packets + bank->params.min_transactions;
	if (count > 0xffffffffU / 2) return 1;
	input.ingress = (struct v3_capture_counts){
		.packets = 2 * count, .verified = count, .unmatched = count,
		.size = {count, count}, .sub_nonverified = {count},
	};
	input.top8_nonverified = count;
	__s64 sum = 0;
	__u64 start = timestamp_ns();
	for (unsigned i = 0; i < repeats; i++) {
		struct v3_capture_event event = input;
		event.prev_nonest_pps = i & 7;
		__u64 rate = 0;
		if (!v3_shadow_evaluate(&event, bank, &rate) || event.shadow_status != V3_SHADOW_SCORED)
			return 1;
		sum += event.margin_q10;
	}
	__u64 elapsed = timestamp_ns() - start;
	printf("{\"execution\":\"host\",\"role\":\"arp-gateway\",\"fixture_bank\":%s,"
	       "\"features\":%u,\"trees\":%u,\"scored\":%u,\"ns_per_window\":%.1f,\"margin_sum\":%lld}\n",
	       fixture ? "true" : "false", V3_N_FEATS, bank->model.n_trees, repeats,
	       (double)elapsed / repeats, (long long)sum);
	return 0;
}

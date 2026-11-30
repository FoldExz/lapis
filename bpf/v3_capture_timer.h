#ifndef LAPIS_V3_CAPTURE_TIMER_H
#define LAPIS_V3_CAPTURE_TIMER_H

#if LAPIS_ABI == 12
#include "lapis_v3_shadow.h"

struct v3_merge_ctx {
	struct v3_capture_event *event;
	struct v3_sources *sources;
	__u32 key, bank;
};

static __always_inline void v3_merge_bucket(struct v3_merge_ctx *ctx,
                                            struct v3_capture_counts *dst,
                                            const struct v3_capture_bucket *bucket)
{
	struct v3_capture_event *e = ctx->event;
	if (!bucket) {
		e->quality |= V3_CAPTURE_LOOKUP;
		return;
	}
	if ((!bucket->counts.packets && !bucket->counts.outside_scope) || bucket->epoch != e->epoch ||
	    bucket->start_ns != e->start_ns) return;
	if (bucket->mixed || bucket->generation != e->generation) {
		e->quality |= V3_CAPTURE_MIXED;
		return;
	}
	const struct v3_capture_counts *src = &bucket->counts;
	if (src->packets && (src->first_ns < e->start_ns || src->last_ns >= e->end_ns)) {
		e->quality |= V3_CAPTURE_WINDOW;
		return;
	}
	if (src->packets && (!dst->packets || src->first_ns < dst->first_ns)) dst->first_ns = src->first_ns;
	if (src->last_ns > dst->last_ns) dst->last_ns = src->last_ns;
	dst->packets += src->packets;
	dst->bytes += src->bytes;
	dst->malformed += src->malformed;
	dst->opener += src->opener;
	dst->unknown += src->unknown;
	dst->verified += src->verified;
	dst->context_errors += src->context_errors;
	dst->synack += src->synack;
	dst->rst += src->rst;
	dst->dns_query += src->dns_query;
	dst->echo_request += src->echo_request;
	dst->echo_reply += src->echo_reply;
	dst->arp_acd += src->arp_acd;
	dst->arp_unbound_reply += src->arp_unbound_reply;
	dst->udp_echo_outside_scope += src->udp_echo_outside_scope;
	dst->unmatched += src->unmatched;
	dst->outside_scope += src->outside_scope;
	dst->port_mask |= src->port_mask;
#pragma unroll
	for (int i = 0; i < 8; i++) dst->size[i] += src->size[i];
#pragma unroll
	for (int i = 0; i < 16; i++) dst->sub_nonverified[i] += src->sub_nonverified[i];
}

struct v3_source_merge_ctx {
	struct v3_sources *dst;
	struct v3_sources *src;
	int failed;
};

static long v3_merge_source(__u32 i, void *opaque)
{
	struct v3_source_merge_ctx *ctx = opaque;
	if (i >= V3_CAPTURE_SRC_SLOTS) return 1;
	struct v3_capture_source *entry = &ctx->src->entries[i];
	if (entry->packets && !v3_source_add(ctx->dst, entry->id, entry->packets, entry->nonverified)) {
		ctx->failed = 1;
		return 1;
	}
	return 0;
}

__noinline int v3_merge_src(struct v3_sources *dst, struct v3_capture_bucket *src)
{
	if (!dst || !src) return 0;
	struct v3_source_merge_ctx ctx = {.dst = dst, .src = &src->sources};
	long visited = bpf_loop(V3_CAPTURE_SRC_SLOTS, v3_merge_source, &ctx, 0);
	return visited == V3_CAPTURE_SRC_SLOTS && !ctx.failed;
}

static __always_inline int v3_reader_ready(__u32 cpu, __u32 dir, __u32 bank)
{
	struct v3_capture_pins *pins = bpf_map_lookup_percpu_elem(&v3_pins, &dir, cpu);
	if (!pins || L_READ_ONCE(pins->active[bank & 1])) return 0;
	L_BARRIER(pins->active[bank & 1]);
	return 1;
}

static long v3_merge_cpu(__u32 cpu, void *opaque)
{
	struct v3_merge_ctx *ctx = opaque;
	if (v3_reader_ready(cpu, 0, ctx->bank)) {
		struct v3_capture_bucket *bucket =
			bpf_map_lookup_percpu_elem(&v3_ingress, &ctx->key, cpu);
		v3_merge_bucket(ctx, &ctx->event->ingress, bucket);
		if (bucket && bucket->counts.packets && bucket->epoch == ctx->event->epoch &&
		    bucket->start_ns == ctx->event->start_ns) {
			if (bucket->source_loss) ctx->event->quality |= V3_CAPTURE_SOURCES;
			else if (!ctx->event->quality && !v3_merge_src(ctx->sources, bucket))
				ctx->event->quality |= V3_CAPTURE_SOURCES;
		}
	} else ctx->event->quality |= V3_CAPTURE_BUSY;
	if (v3_reader_ready(cpu, 1, ctx->bank)) {
		const struct v3_capture_bucket *bucket =
			bpf_map_lookup_percpu_elem(&v3_reverse, &ctx->key, cpu);
		v3_merge_bucket(ctx, &ctx->event->reverse, bucket);
	} else ctx->event->quality |= V3_CAPTURE_BUSY;
	return 0;
}

static __always_inline int v3_source_present(const struct v3_sources *sources, __u64 id)
{
#pragma unroll
	for (__u32 step = 0; step < 4; step++) {
		const struct v3_capture_source *entry = &sources->entries[v3_source_index(id, step)];
		if (!entry->packets) return 0;
		if (entry->id == id) return 1;
	}
	return 0;
}

struct v3_source_scan_ctx {
	struct v3_capture_event *event;
	struct v3_sources *sources;
	const struct v3_sources *previous;
	__u64 count;
	__u32 top[8];
};

static long v3_scan_source(__u32 i, void *opaque)
{
	struct v3_source_scan_ctx *ctx = opaque;
	if (i >= V3_CAPTURE_SRC_SLOTS) return 1;
	const struct v3_capture_source *entry = &ctx->sources->entries[i];
	if (!entry->packets) return 0;
	ctx->event->sources++;
	ctx->count += entry->packets;
	if (ctx->previous && !v3_source_present(ctx->previous, entry->id)) ctx->event->new_sources++;
	__u32 n = (__u32)entry->nonverified;
#pragma unroll
	for (int j = 0; j < 8; j++) {
		__s64 mask = v3_shadow_sign((__s64)ctx->top[j] - n);
		__u32 swap = (ctx->top[j] ^ n) & (__u32)mask;
		ctx->top[j] ^= swap;
		n ^= swap;
	}
	return 0;
}

__noinline int v3_finish_sources(struct v3_capture_event *event, struct v3_sources *sources,
                                 struct v3_source_history *history)
{
	if (!event || !sources || !history) return -1;
	if (event->quality || event->ingress.packets > 0xffffffffU) {
		if (!event->quality) event->quality |= V3_CAPTURE_SOURCES;
		history->valid = 0;
		return -1;
	}
	int comparable = history->valid && history->generation == event->generation &&
	                 history->epoch + 1 == (__u32)event->epoch && history->end_ns == event->start_ns;
	struct v3_source_scan_ctx ctx = {
		.event = event, .sources = sources, .previous = comparable ? &history->sources : 0,
	};
	long visited = bpf_loop(V3_CAPTURE_SRC_SLOTS, v3_scan_source, &ctx, 0);
	if (visited != V3_CAPTURE_SRC_SLOTS || ctx.count != event->ingress.packets) {
		event->quality |= V3_CAPTURE_SOURCES;
		history->valid = 0;
		return -1;
	}
#pragma unroll
	for (int j = 0; j < 8; j++) event->top8_nonverified += ctx.top[j];
	event->new_sources_valid = comparable;
	if (comparable) event->prev_nonest_pps = history->nonest_pps;
	/* Compare against the complete prior table before replacing any slot. */
	volatile __u64 *dst = (void *)&history->sources;
	const volatile __u64 *src = (const void *)sources;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < sizeof(*sources) / sizeof(*src); i++) dst[i] = src[i];
	history->generation = event->generation;
	history->epoch = (__u32)event->epoch;
	history->end_ns = event->end_ns;
	history->valid = 1;
	return 0;
}

static __noinline void v3_apply_shadow(struct v3_capture_timer *state,
                                       const struct lapis_gen_bundle *bundle, __u32 cls)
{
	struct v3_capture_event *event = &state->merged;
	event->shadow_status = V3_SHADOW_OUTSIDE_ROLE;
	if (cls != C_ARP) return;
	const struct v3_shadow_bank *bank = &bundle->ml.v3_shadow;
	event->role = V3_ROLE_ARP_GATEWAY;
	event->feature_schema = V3_SHADOW_FEATURE_SCHEMA;
	event->shadow_l3_rate = bundle->cfg.l3_rate[C_ARP];
	__builtin_memcpy(event->model_hash, bank->model_hash, sizeof(event->model_hash));
	struct v3_source_history *history = &state->history[C_ARP];
	if (!v3_shadow_scope_matches(&bundle->cfg, bank) || event->generation != bundle->gen_id) {
		event->shadow_status = V3_SHADOW_BANK_MISMATCH;
		history->valid = 0;
		return;
	}
	state->shadow_params = bank->params;
	history->valid = v3_shadow_encode(event, &state->shadow_params, &history->nonest_pps);
	if (event->shadow_status == V3_SHADOW_SCORED) v3_shadow_predict(event, &bank->model);
}

/* The rule callback verifies independently of the optional capture walk. */
static __noinline int v3_emit_capture(const struct lapis_gen_bundle *bundle)
{
	__u32 zero = 0;
	struct tstate *ts = ts_get();
	struct v3_capture_timer *state = bpf_map_lookup_elem(&v3_timer, &zero);
	const __u64 *loss = bpf_map_lookup_elem(&v3_loss, &zero);
	const struct epoch_s *epoch_state = bpf_map_lookup_elem(&epoch, &zero);
	if (!bundle || !ts || !state || !loss || !epoch_state) return -1;
	__u32 ncpu = bundle->cfg.ncpu;
	if (ncpu > LAPIS_MAXCPU) ncpu = LAPIS_MAXCPU;
	__u32 bank = ts->ep_old & 1;
	/* DECIDE runs after rotation. A loss sampled here can have occurred
	 * in either the retired or the newly opened window, so conservatively
	 * carry it to both. The first snapshot or one following a gap is partial. */
	__u64 current_loss = L_READ_ONCE(*loss);
	int changed = current_loss != state->loss;
	int partial = !state->started || state->generation != ts->window_gen_id ||
	              state->epoch + 1 != ts->ep_old || changed || state->loss_changed;
	state->started = 1;
	state->generation = ts->window_gen_id;
	state->epoch = ts->ep_old;
	state->loss_changed = changed;
	state->loss = current_loss;
	int ring_gap = state->capture_drops != state->previous_capture_drops;
	state->previous_capture_drops = state->capture_drops;
#pragma clang loop unroll(disable)
	for (__u32 cls = 0; cls < C_N; cls++) {
		struct v3_capture_event *merged = &state->merged;
		ZERO_ARR(merged);
		ZERO_ARR(&state->sources);
		merged->abi = LAPIS_ABI;
		merged->type = EV_V3_CAPTURE;
		merged->schema = V3_CAPTURE_SCHEMA;
		merged->cls = cls;
		merged->generation = ts->window_gen_id;
		merged->epoch = ts->ep_old;
		merged->start_ns = ts->ws_old;
		merged->end_ns = ts->we_old;
		merged->capture_drops = state->capture_drops;
		struct mode_s *mode = mode_get(ts->policy_slot, cls);
		merged->effective_mode = mode ? L_READ_ONCE(mode->mode) : ~0U;
		if (ts->we_old <= ts->ws_old || L_READ_ONCE(epoch_state->epoch) != ts->ep_old + 1) {
			merged->quality = V3_CAPTURE_WINDOW;
		} else {
			struct v3_merge_ctx ctx = {.event = merged, .sources = &state->sources,
			                           .key = bank * C_N + cls, .bank = bank};
			bpf_loop(ncpu, v3_merge_cpu, &ctx, 0);
		}
		if (partial || current_loss != L_READ_ONCE(*loss))
			merged->quality |= V3_CAPTURE_LOSS;
		if (ring_gap) state->history[cls].valid = 0;
		v3_finish_sources(merged, &state->sources, &state->history[cls]);
		if (bundle->cfg.flags & F_V3_SHADOW) v3_apply_shadow(state, bundle, cls);
		struct v3_capture_event *event = bpf_ringbuf_reserve(&v3_events, sizeof(*event), 0);
		if (!event) {
			state->capture_drops++;
			state->history[cls].valid = 0;
			continue;
		}
		__builtin_memcpy(event, merged, sizeof(*event));
		bpf_ringbuf_submit(event, 0);
	}
	return 0;
}
#endif
#endif

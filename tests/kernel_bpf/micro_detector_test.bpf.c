/* Standalone Linux 6.8 eBPF verification & BPF_PROG_TEST_RUN harness for LAPIS 0.x Per-Source LODA.
 * Isolated from bpf/lapis.bpf.c during Phase 0 Gate 0 falsification.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "lapis/ml/micro_detector.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct micro_test_io);
} micro_test_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct micro_batch64_io);
} micro_batch64_map SEC(".maps");

SEC("xdp")
int t_micro_step(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0U;
	struct micro_test_io *io = bpf_map_lookup_elem(&micro_test_map, &zero);
	if (!io)
		return XDP_ABORTED;
	if (io->reset_pop)
		micro_reset_pop(&io->pop);
	if (io->reset_src)
		micro_reset_src(&io->src);
	io->action_out = micro_persrc_step(&io->pop, &io->src, &io->obs,
	                                io->allow_pop_update, &io->diag);
	return XDP_PASS;
}

struct micro_batch_ctx {
	struct micro_batch64_io *io;
};

static long micro_batch64_cb(__u32 idx, void *data)
{
	struct micro_batch_ctx *bctx = (struct micro_batch_ctx *)data;
	if (!bctx || !bctx->io || idx >= MICRO_BATCH_N)
		return 1;
	struct micro_batch64_io *io = bctx->io;
	io->actions[idx] = micro_persrc_step(&io->pop, &io->src[idx], &io->obs[idx],
	                                  (__u8)io->allow_pop_update, NULL);
	return 0;
}

SEC("xdp")
int t_micro_batch64(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0U;
	struct micro_batch64_io *io = bpf_map_lookup_elem(&micro_batch64_map, &zero);
	if (!io)
		return XDP_ABORTED;
	struct micro_batch_ctx bctx = { .io = io };
	bpf_loop(MICRO_BATCH_N, micro_batch64_cb, &bctx, 0);
	return XDP_PASS;
}

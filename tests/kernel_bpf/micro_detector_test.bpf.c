/* Standalone Linux 6.8 eBPF verification & BPF_PROG_TEST_RUN harness for LAPIS v5 Per-Source LODA.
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
	__type(value, struct v5_test_io);
} v5_test_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct v5_batch64_io);
} v5_batch64_map SEC(".maps");

SEC("xdp")
int t_v5_step(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0U;
	struct v5_test_io *io = bpf_map_lookup_elem(&v5_test_map, &zero);
	if (!io)
		return XDP_ABORTED;
	if (io->reset_pop)
		v5_reset_pop(&io->pop);
	if (io->reset_src)
		v5_reset_src(&io->src);
	io->action_out = v5_persrc_step(&io->pop, &io->src, &io->obs,
	                                io->allow_pop_update, &io->diag);
	return XDP_PASS;
}

struct v5_batch_ctx {
	struct v5_batch64_io *io;
};

static long v5_batch64_cb(__u32 idx, void *data)
{
	struct v5_batch_ctx *bctx = (struct v5_batch_ctx *)data;
	if (!bctx || !bctx->io || idx >= V5_BATCH_N)
		return 1;
	struct v5_batch64_io *io = bctx->io;
	io->actions[idx] = v5_persrc_step(&io->pop, &io->src[idx], &io->obs[idx],
	                                  (__u8)io->allow_pop_update, NULL);
	return 0;
}

SEC("xdp")
int t_v5_batch64(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0U;
	struct v5_batch64_io *io = bpf_map_lookup_elem(&v5_batch64_map, &zero);
	if (!io)
		return XDP_ABORTED;
	struct v5_batch_ctx bctx = { .io = io };
	bpf_loop(V5_BATCH_N, v5_batch64_cb, &bctx, 0);
	return XDP_PASS;
}

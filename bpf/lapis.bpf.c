// LAPIS data plane. One object; the same program is attached to both interfaces.
#include "timer.h"

/* Independent per-action counter, the pattern of xdp-tools' xdp_stats_record_action(): a PERCPU_ARRAY slot per XDP action,
 * incremented where the program returns. It does not depend on any guard, traffic class or window accounting, so
 * rx = pass + drop + tx + aborted by construction. XDP runs in softirq, so a plain per-CPU increment is safe.
 * Do not confuse it with pb->drops (window E, "would-drop": counted in observe too) or with why_cnt (reasons). */
static __always_inline int cnt_verdict(int act)
{
	__u32 k = (__u32)act & 7;
	__u64 *v = bpf_map_lookup_elem(&verdict_cnt, &k);
	if (v) (*v)++;
	return act;
}

SEC("xdp") int lapis_in(struct xdp_md *ctx)
{
	struct lapis_cfg *c = cfg_active();
	if (!c) return cnt_verdict(XDP_PASS);
	return cnt_verdict(lapis_process(ctx, c));
}

/* Control entry point, run through BPF_PROG_TEST_RUN by the loader (no network involved).
 * data[14] = command: 1 start timer, 2 stop, 3 reset periodic state. */
SEC("xdp") int lapis_admin(struct xdp_md *ctx)
{
	const unsigned char *d = (void *)(long)ctx->data, *e = (void *)(long)ctx->data_end;
	if (d + 15 > e) return XDP_ABORTED;
	__u32 z = 0, cmd = d[14];
	struct tctl *tc = bpf_map_lookup_elem(&timer_ctl, &z);
	struct tstate *ts = ts_get();
	struct epoch_s *ep = bpf_map_lookup_elem(&epoch, &z);
	struct lapis_cfg *c = cfg_active();
	if (!tc || !ts || !ep || !c) return XDP_ABORTED;
	if (cmd == 1) {
		__u64 now = L_NOW();
		if (tc->running) return XDP_PASS;
		ts->phase = PH_ROTATE; ts->we_old = now; ts->cb_max_ns = 0;
  bpf_spin_lock(&ep->lock);
  /* Initialize only an unused instance. A restart must not retimestamp an
   * existing bank. The first long window will fail the timing check. */
  if (!ep->ws_ns) ep->ws_ns = now;
  if (!ep->epoch) ep->epoch = 1;
  bpf_spin_unlock(&ep->lock);
		if (bpf_timer_init(&tc->t, &timer_ctl, 1 /* CLOCK_MONOTONIC */)) return XDP_ABORTED;
		if (bpf_timer_set_callback(&tc->t, tick_rotate_cb)) return XDP_ABORTED;
		tc->running = 1;
		if (bpf_timer_start(&tc->t, c->window_ns, 0)) { tc->running = 0; return XDP_ABORTED; }
		return XDP_PASS;
	}
	if (cmd == 2) { tc->running = 0; bpf_timer_cancel(&tc->t); return XDP_PASS; }
	return XDP_PASS;
}

#ifdef LAPIS_TEST
/* Parser parity: the exact same lapis_parse_frame() is compiled for the host and compared. */
SEC("xdp") int t_parse(struct xdp_md *ctx)
{
	__u32 z = 0;
	struct test_io *io = bpf_map_lookup_elem(&test_io, &z);
	if (!io) return XDP_ABORTED;
	io->code = lapis_parse_xdp(ctx, &io->p);
	return XDP_PASS;
}

/* Drive one timer phase synchronously with the test clock. data[14] = phase. io->code = delay requested. */
SEC("xdp") int t_phase(struct xdp_md *ctx)
{
	const unsigned char *d = (void *)(long)ctx->data, *e = (void *)(long)ctx->data_end;
	if (d + 15 > e) return XDP_ABORTED;
	__u32 z = 0;
	struct test_io *io = bpf_map_lookup_elem(&test_io, &z);
	struct lapis_cfg *c = cfg_active();
	struct tstate *ts = ts_get();
	if (!io || !c || !ts) return XDP_ABORTED;
	io->code = (__s32)run_phase(ts, c, d[14], L_NOW());
	return XDP_PASS;
}
#endif
char LICENSE[] SEC("license") = "GPL";

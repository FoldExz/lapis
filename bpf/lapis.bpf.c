// LAPIS data plane. One object; the same program is attached to both interfaces.
#include "timer.h"
#include <linux/errno.h>
#include <linux/pkt_cls.h>

#ifndef TCX_NEXT
#define TCX_NEXT (-1)
#endif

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

SEC("xdp.frags") int lapis_in(struct xdp_md *ctx)
{
	struct bundle_view view = {};
	const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
	/* An unavailable policy is not an intentional passive configuration.
	 * Do not bypass guards on a missing or mismatched generation snapshot. */
	int action = XDP_DROP;
	if (b)
		action = b->cfg.flags & F_PASSIVE ? pass_unmetered(0, 0) : lapis_process(ctx, b, &view);
	return cnt_verdict(action);
}

static __noinline int parse_egress(struct __sk_buff *skb, struct pkt *p)
{
#ifdef __BPF__
	/* VLAN metadata describes an already stripped tag. Only in-band tags
	 * contribute to the header offsets used to pull a non-linear skb. */
	__u32 offset = 14;
	if (lapis_skb_prefix(skb, offset)) return -1;
	const unsigned char *data = (void *)(long)L_READ_ONCE(skb->data);
	const unsigned char *end = (void *)(long)L_READ_ONCE(skb->data_end);
	if (data + 14 > end) return -1;
	__u16 ether = rd16(data + 12);
#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (!lapis_vlan_ethertype(ether)) break;
		offset += 4;
		if (lapis_skb_prefix(skb, offset)) return -1;
		data = (void *)(long)L_READ_ONCE(skb->data);
		end = (void *)(long)L_READ_ONCE(skb->data_end);
		if (data + offset > end) return -1;
		ether = rd16(data + offset - 2);
	}
	if (ether != 0x0800) return 0;
	if (lapis_skb_prefix(skb, offset + 20)) return -1;
	data = (void *)(long)L_READ_ONCE(skb->data);
	end = (void *)(long)L_READ_ONCE(skb->data_end);
	const unsigned char *ip = data + offset;
	if (ip + 20 > end) return -1;
	if ((ip[0] >> 4) != 4 || (rd16(ip + 6) & 0x3fff)) return -1;
	__u32 ihl = (ip[0] & 15) * 4;
	if (ihl < 20) return -1;
	__u8 proto = ip[9];
	__u32 l4_offset = offset + ihl;
	__u32 total = rd16(ip + 2);
	if (proto != 1 && proto != 6 && proto != 17) return 0;
	if (lapis_skb_prefix(skb, l4_offset + (proto == 6 ? 20 : 8))) return -1;
	if (proto == 17) {
		data = (void *)(long)L_READ_ONCE(skb->data);
		end = (void *)(long)L_READ_ONCE(skb->data_end);
		const unsigned char *udp = data + l4_offset;
		if (udp + 8 > end) return -1;
		if (rd16(udp) == 53 || rd16(udp + 2) == 53) {
			__u32 len = rd16(udp + 4);
			if (len > 20 + DNS_QUESTION_BYTES) len = 20 + DNS_QUESTION_BYTES;
			if (len >= 20 && total >= ihl + len)
				(void)lapis_skb_prefix(skb, l4_offset + len);
		} else if ((rd16(udp) == 443 || rd16(udp + 2) == 443) && total >= ihl + 13 &&
		           rd16(udp + 4) >= 13 && rd16(udp + 4) < 1208) {
			if (lapis_skb_prefix(skb, l4_offset + 13)) return -1;
		}
	}
#endif
	const unsigned char *prefix = (void *)(long)L_READ_ONCE(skb->data);
	const unsigned char *limit = (void *)(long)L_READ_ONCE(skb->data_end);
	return lapis_parse_ipv4_prefix(prefix, limit, skb->len, p, 1, skb->gso_size != 0);
}

static __always_inline void observe_egress(struct __sk_buff *skb)
{
	struct bundle_view view = {};
	const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
	if (!b || (b->cfg.flags & F_PASSIVE) || b->cfg.topology != TOPOLOGY_HOST ||
	    skb->ifindex != b->cfg.outside_if) return;
	__u32 zero = 0;
	struct pctx *x = bpf_map_lookup_elem(&egress_scratch, &zero);
	if (!x) return;
	int parsed = parse_egress(skb, &x->p);
	if (!parsed && (b->cfg.flags & F_IPV6_GUARD_L4)) observe_ipv6(skb, x);
	if (parsed != 1 || x->p.is_arp ||
	    !host_local_v4(skb->ifindex, x->p.src, b->cfg.protected_ip))
		return;
	x->now = L_NOW();
	pk_reverse(x, &b->cfg);
}

SEC("tcx/egress") int lapis_egress(struct __sk_buff *skb)
{
	observe_egress(skb);
	return TCX_NEXT;
}

/* Legacy clsact fallback (BPF_PROG_TYPE_SCHED_CLS direct-action): returns TC_ACT_PIPE (3)
 * so lower-priority filters in the egress clsact chain continue executing.
 * TCX uses TCX_NEXT (-1) to continue its link chain. */
SEC("tc") int lapis_egress_tc(struct __sk_buff *skb)
{
	observe_egress(skb);
	return TC_ACT_PIPE;
}

static __always_inline int sockops_local_v4(const struct lapis_observer_scope *scope, __u32 ip)
{
	if (!scope || !ip) return 0;
	if (scope->ifindex)
		return host_local_v4(scope->ifindex, ip, scope->local_ip);
	return ip == scope->local_ip;
}

/* Accept both AF_INET and dual-stack IPv4-mapped AF_INET6 (RFC 4291 s.2.5.5.2). */
static __always_inline int sockops_ipv4_addrs(const struct bpf_sock_ops *ops,
                                              __u32 *local_ip, __u32 *remote_ip)
{
	__u32 fam = L_READ_ONCE(ops->family);
	if (fam == 2 /* AF_INET */) {
		*local_ip = L_READ_ONCE(ops->local_ip4);
		*remote_ip = L_READ_ONCE(ops->remote_ip4);
		L_COMPILER_BARRIER();
		return 1;
	}
	if (fam == 10 /* AF_INET6 */ &&
	    !L_READ_ONCE(ops->local_ip6[0]) && !L_READ_ONCE(ops->local_ip6[1]) &&
	    L_READ_ONCE(ops->local_ip6[2]) == bpf_htonl(0x0000FFFFU) &&
	    !L_READ_ONCE(ops->remote_ip6[0]) && !L_READ_ONCE(ops->remote_ip6[1]) &&
	    L_READ_ONCE(ops->remote_ip6[2]) == bpf_htonl(0x0000FFFFU)) {
		*local_ip = L_READ_ONCE(ops->local_ip6[3]);
		*remote_ip = L_READ_ONCE(ops->remote_ip6[3]);
		L_COMPILER_BARRIER();
		return 1;
	}
	return 0;
}

SEC("sockops") int lapis_sockops(struct bpf_sock_ops *ops)
{
	__u32 op = ops->op;
	__u32 local_ip = 0, remote_ip = 0;
	if ((op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB &&
	     op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB &&
	     op != BPF_SOCK_OPS_STATE_CB) ||
	    !sockops_ipv4_addrs(ops, &local_ip, &remote_ip))
		return 1;

	__u32 zero = 0;
	const struct lapis_observer_scope *scope = bpf_map_lookup_elem(&sockobs_scope, &zero);
	if (!scope || !scope->netns_cookie || !sockops_local_v4(scope, local_ip) ||
	    bpf_get_netns_cookie(ops) != scope->netns_cookie)
		return 1;

	if (op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {
		/* Linux 6.8 may run this before the final ACK for a Fast Open child. */
		bpf_sock_ops_cb_flags_set(ops, ops->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
		return 1;
	}
	if (op == BPF_SOCK_OPS_STATE_CB &&
	    (ops->args[0] != BPF_TCP_SYN_RECV || ops->args[1] != BPF_TCP_ESTABLISHED))
		return 1;

	__u64 *count = bpf_map_lookup_elem(&sk_established, &zero);
	if (count) __sync_fetch_and_add(count, 1);
	__u32 rport_raw = ops->remote_port;
	__u16 rport = (__u16)bpf_ntohl(rport_raw);
	if (!rport) rport = (__u16)rport_raw;
	struct hs_key sk_key = {
		.cip = remote_ip,
		.sip = local_ip,
		.cport = rport,
		.sport = (__u16)ops->local_port,
	};
	__u64 born_ns = L_BOOT();
	(void)bpf_map_update_elem(&sk_born, &sk_key, &born_ns, BPF_ANY);
	return 1;
}

static __always_inline int timer_failure(unsigned char *data, const unsigned char *end,
                                         __u32 stage, long error)
{
	struct lapis_timer_diag diag = {.stage = stage, .error = (__s32)error};
	if (data + LAPIS_TIMER_DIAG_OFFSET + sizeof(diag) <= end)
		__builtin_memcpy(data + LAPIS_TIMER_DIAG_OFFSET, &diag, sizeof(diag));
	return XDP_ABORTED;
}

/* Control entry point run through BPF_PROG_TEST_RUN. */
SEC("xdp") int lapis_admin(struct xdp_md *ctx)
{
	unsigned char *d = (void *)(long)ctx->data, *e = (void *)(long)ctx->data_end;
	if (d + 15 > e) return XDP_ABORTED;
	__u32 z = 0, cmd = d[14];
	if (cmd >= ADMIN_ARM_TX && cmd <= ADMIN_EXPIRE_TX) {
		struct lapis_admin_tx req;
		__u64 now = L_BOOT();
		if (d + LAPIS_ADMIN_TX_OFFSET + sizeof(req) > e) return XDP_ABORTED;
		__builtin_memcpy(&req, d + LAPIS_ADMIN_TX_OFFSET, sizeof(req));
		__s32 error = admin_tx(cmd, &req, now);
		__builtin_memcpy(d + LAPIS_ADMIN_TX_OFFSET, &error, sizeof(error));
		return XDP_PASS;
	}
	struct tctl *tc = bpf_map_lookup_elem(&timer_ctl, &z);
	struct tstate *ts = ts_get();
	struct epoch_s *ep = bpf_map_lookup_elem(&epoch, &z);
	if (!tc || !ts || !ep) return XDP_ABORTED;
	if (cmd == ADMIN_TIMER_START) {
		struct bundle_view view = {};
		const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
		if (!b || (b->cfg.flags & F_PASSIVE)) return XDP_ABORTED;
		__u64 now = bpf_ktime_get_ns();
		if (tc->running) return XDP_PASS;
		ts->phase = PH_ROTATE; ts->we_old = now; ts->cb_max_ns = 0;
		ts->valid = 0;
		/* Initialize only an unused instance. A restart must not retimestamp an
		 * existing bank. The first long window will fail the timing check. */
		L_RMW_ADD(ep->seq, 1);
		if (!ep->ws_ns) L_WRITE_ONCE(ep->ws_ns, now);
		if (!ep->epoch) L_WRITE_ONCE(ep->epoch, 1);
		L_RMW_ADD(ep->seq, 1);
		long rc = bpf_timer_init(&tc->t, &timer_ctl, 1 /* CLOCK_MONOTONIC */);
		/* Cancel stops the timer but leaves its initialization in the map. */
		if (rc && rc != -EBUSY) return timer_failure(d, e, TIMER_INIT, rc);
		rc = bpf_timer_set_callback(&tc->t, tick_rotate_cb);
		if (rc) return timer_failure(d, e, TIMER_CALLBACK, rc);
		tc->running = 1;
		rc = bpf_timer_start(&tc->t, b->cfg.window_ns, 0);
		if (rc) { tc->running = 0; return timer_failure(d, e, TIMER_START, rc); }
		return XDP_PASS;
	}
	if (cmd == ADMIN_TIMER_STOP) {
		tc->running = 0;
		long rc = bpf_timer_cancel(&tc->t);
		if (rc < 0) return timer_failure(d, e, TIMER_CANCEL, rc);
	}
	return XDP_PASS;
}

#ifdef LAPIS_TEST
#if LAPIS_ABI == 12
#include "lapis_v3.h"

SEC("xdp") int t_v3_score(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0;
	struct v3_score_fixture *io = bpf_map_lookup_elem(&test_v3_io, &zero);
	struct bundle_view view = {};
	const struct lapis_gen_bundle *bundle = bundle_select(L_BOOT(), &view);
	if (!io || !bundle || !bundle->ml.v3_ready || !io->obs.valid) return XDP_ABORTED;
	__u32 cls = io->obs.cls;
	if (cls >= C_N) return XDP_ABORTED;
	v3_feat_calc(&io->obs, &io->baseline, io->features, &io->aux);
	io->margin = v3_gbdt_predict(&bundle->ml.v3_gbdt[cls], io->features);
	return XDP_PASS;
}
#endif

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
	struct bundle_view view = {};
	const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
	struct tstate *ts = ts_get();
	if (!io || !b || !ts) return XDP_ABORTED;
	io->code = (__s32)run_phase(ts, b, &view, d[14], L_NOW());
	return XDP_PASS;
}

SEC("xdp") int t_model(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0;
	struct test_io *io = bpf_map_lookup_elem(&test_io, &zero);
	struct bundle_view view = {};
	const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
	if (!io || !b) return XDP_ABORTED;
	int score = lapis_ml_predict(&b->ml, io->ml_class, io->ml_selector, &io->ml_input);
	io->code = score < 0 ? score : score > 500;
	io->verdict = score;
	return XDP_PASS;
}

SEC("xdp") int t_e13_encode(struct xdp_md *ctx)
{
	__u32 zero = 0;
	struct test_io *io = bpf_map_lookup_elem(&test_io, &zero);
	struct lapis_e13_observation obs;
	if (!io) return XDP_ABORTED;
#ifdef __BPF__
	if (bpf_xdp_load_bytes(ctx, 0, &obs, sizeof(obs))) return XDP_ABORTED;
#else
	const unsigned char *data = (void *)(long)ctx->data;
	const unsigned char *end = (void *)(long)ctx->data_end;
	if (data + sizeof(obs) > end) return XDP_ABORTED;
	__builtin_memcpy(&obs, data, sizeof(obs));
#endif
	io->code = lapis_e13_encode(&io->ml_input, &obs);
	return XDP_PASS;
}

SEC("xdp") int t_v4_step(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0;
	struct v4_test_io *io = bpf_map_lookup_elem(&test_v4_io, &zero);
	if (!io) return XDP_ABORTED;
	if (io->reset_state) {
		__builtin_memset(&io->state, 0, sizeof(io->state));
		io->reset_state = 0;
	}
	io->mode_out = v4_mode_step(&io->state, &io->obs, io->engine);
	return XDP_PASS;
}
#endif
char LICENSE[] SEC("license") = "GPL";

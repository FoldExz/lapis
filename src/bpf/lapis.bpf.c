/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
// LAPIS 0.x data plane. One object; the same program is attached to both interfaces.
#include "timer.h"
#include <linux/errno.h>
#include <linux/pkt_cls.h>

#ifndef TCX_NEXT
#define TCX_NEXT (-1)
#endif
#ifndef TCX_DROP
#define TCX_DROP 2
#endif
#ifndef TCX_REDIRECT
#define TCX_REDIRECT 7
#endif
#ifndef TC_ACT_REDIRECT
#define TC_ACT_REDIRECT 7
#endif

static __always_inline int cnt_verdict(int act, enum lapis_verdict_side side)
{
	__u32 k = (__u32)act & 7;
	__u64 *v = bpf_map_lookup_elem(&verdict_stats, &k);
	if (v) (*v)++;
	k += (1U + (__u32)side) * LAPIS_VERDICT_STRIDE;
	v = bpf_map_lookup_elem(&verdict_stats, &k);
	if (v) (*v)++;
	return act;
}

SEC("xdp.frags") int lapis_in(struct xdp_md *ctx)
{
	struct bundle_view view = {};
	const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
	int action = XDP_DROP;
	enum lapis_verdict_side side = VERDICT_UNKNOWN;
	if (b) {
		__u32 ingress = L_INGRESS(ctx);
		if (ingress && ingress == b->cfg.outside_if) side = VERDICT_OUTSIDE;
		else if (ingress && b->cfg.topology == TOPOLOGY_INLINE && ingress == b->cfg.inside_if)
			side = VERDICT_INSIDE;
		action = b->cfg.flags & F_PASSIVE ? pass_unmetered(0, 0) : lapis_process(ctx, b, &view);
	}
	return cnt_verdict(action, side);
}

static __noinline int parse_egress(struct __sk_buff *skb, struct pkt *p)
{
#ifdef __BPF__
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
	__u64 l4_offset = (__u64)offset + (__u64)ihl;
	__u32 total = rd16(ip + 2);
	if (proto != 1 && proto != 6 && proto != 17) return 0;
	if (lapis_skb_prefix(skb, (__u32)l4_offset + (proto == 6 ? 20 : 8))) return -1;
	if (proto == 17) {
		data = (void *)(long)L_READ_ONCE(skb->data);
		end = (void *)(long)L_READ_ONCE(skb->data_end);
		asm volatile("" : "+r"(l4_offset));
		if (l4_offset > 82ULL) return -1;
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

static __always_inline int run_egress_acl_and_observe(struct __sk_buff *skb, int is_tcx)
{
	struct bundle_view view = {};
	const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
	int pass_rc = is_tcx ? TCX_NEXT : TC_ACT_PIPE;
	int drop_rc = is_tcx ? TCX_DROP : TC_ACT_SHOT;
	int redir_rc = is_tcx ? TCX_REDIRECT : TC_ACT_REDIRECT;
	if (!b || (b->cfg.flags & F_PASSIVE))
		return pass_rc;

	__u32 zero = 0;
	struct pctx *x = bpf_map_lookup_elem(&egress_scratch, &zero);
	if (!x)
		return pass_rc;
	__builtin_memset(&x->now, 0, offsetof(struct pctx, v6) - offsetof(struct pctx, now));

	/* Egress ACL runs BEFORE TOPOLOGY_HOST / outside_if / host_local_v4 observer filters
	 * so both TOPOLOGY_HOST and TOPOLOGY_INLINE (outside_if & inside_if) enforce egress ACL. */
	x->gen_id = b->gen_id;
	x->policy_slot = view.slot;
	__u8 enforced = !!(b->cfg.flags & F_ENFORCE);
	if (acl_bind_lookup(view.slot, LAPIS_ACL_DIR_EGRESS, LAPIS_ACL_HOOK_TC,
	                    LAPIS_ACL_STAGE_POST_DDOS, skb->ifindex) != 0) {
		int prc = acl_parse_skb_meta(skb, x);
		if (prc < 0) {
			cnt_why(C_N, W_DROP_MALFORMED);
			if (enforced)
				return drop_rc;
		} else if (prc > 0) {
			int aact = acl_eval_stage_skb(skb, x,
			                              acl_pack_stage(view.slot, LAPIS_ACL_DIR_EGRESS,
			                                             LAPIS_ACL_HOOK_TC, LAPIS_ACL_STAGE_POST_DDOS),
			                              enforced, L_NOW());
			if (aact == LAPIS_ACL_ACT_DROP || aact == LAPIS_ACL_ACT_REJECT) {
				cnt_why(C_N, W_DROP_ACL);
				if (enforced)
					return drop_rc;
			} else if (aact != LAPIS_ACL_ACT_NONE && enforced) {
				if (x->acl_res.remark_dscp != LAPIS_ACL_DSCP_NONE)
					(void)acl_remark_dscp_skb(skb, x, x->acl_res.remark_dscp);
				if (aact == LAPIS_ACL_ACT_REDIRECT) {
					__u32 tgt = x->acl_res.redirect_id & ~LAPIS_ACL_REDIRECT_INGRESS_F;
					__u64 rflags = (x->acl_res.redirect_id & LAPIS_ACL_REDIRECT_INGRESS_F) ? BPF_F_INGRESS : 0ULL;
					if (!tgt || (tgt == skb->ifindex && !rflags)) {
						cnt_why(C_N, W_DROP_ACL);
						return drop_rc;
					}
					if (bpf_redirect(tgt, rflags) == TC_ACT_REDIRECT)
						return redir_rc;
					cnt_why(C_N, W_DROP_ACL);
					return drop_rc;
				}
			}
		}
	}

	if (b->cfg.topology != TOPOLOGY_HOST || skb->ifindex != b->cfg.outside_if)
		return pass_rc;
	int parsed = parse_egress(skb, &x->p);
	if (!parsed && (b->cfg.flags & F_IPV6_GUARD_L4)) observe_ipv6(skb, x);
	if (parsed != 1 || x->p.is_arp ||
	    !host_local_v4(skb->ifindex, x->p.src, b->cfg.protected_ip))
		return pass_rc;
	x->now = L_NOW();
	pk_reverse(x, &b->cfg);
	return pass_rc;
}

SEC("tcx/egress") int lapis_egress(struct __sk_buff *skb)
{
	return run_egress_acl_and_observe(skb, 1);
}

SEC("tc") int lapis_egress_tc(struct __sk_buff *skb)
{
	return run_egress_acl_and_observe(skb, 0);
}

static __always_inline int sockops_local_v4(const struct lapis_observer_scope *scope, __u32 ip)
{
	if (!scope || !ip) return 0;
	if (scope->ifindex)
		return host_local_v4(scope->ifindex, ip, scope->local_ip);
	return ip == scope->local_ip;
}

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

	/* A01-6: Record sk_established, latency, and sk_born directly on PASSIVE_ESTABLISHED_CB
	 * (waiting for STATE_CB after PASSIVE_ESTABLISHED_CB misses SYN_RECV->ESTABLISHED). */
	if (op == BPF_SOCK_OPS_STATE_CB &&
	    (ops->args[0] != BPF_TCP_SYN_RECV || ops->args[1] != BPF_TCP_ESTABLISHED))
		return 1;

	__u64 *count = bpf_map_lookup_elem(&sk_established, &zero);
	if (count) __sync_fetch_and_add(count, 1);
	if (op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB || op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) {
		__u32 srtt = L_READ_ONCE(ops->srtt_us) >> 3;
		if (srtt > 0) lat_hist_record_us((__u64)srtt);
	}
	__u32 rport_raw = ops->remote_port;
	__u16 rport = (__u16)bpf_ntohl(rport_raw);
	if (!rport) rport = (__u16)rport_raw;
	struct hs_key sk_key = {
		.cip = remote_ip,
		.sip = local_ip,
		.cport = rport,
		.sport = (__u16)ops->local_port,
	};
	__u64 born_ns = L_NOW();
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

SEC("xdp") int lapis_admin(struct xdp_md *ctx)
{
	unsigned char *d = (void *)(long)ctx->data, *e = (void *)(long)ctx->data_end;
	if (d + 15 > e) return XDP_ABORTED;
	__u32 z = 0, cmd = d[14];
	if (cmd >= ADMIN_ARM_TX && cmd <= ADMIN_EXTEND_TX) {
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
		/* A17-2: Use consistent CLOCK_BOOTTIME domain for timer init & epoch start. */
		__u64 now = L_NOW();
		if (tc->running) return XDP_PASS;
		ts->phase = PH_ROTATE; ts->we_old = now; ts->cb_max_ns = 0;
		ts->valid = 0;
		L_RMW_ADD(ep->seq, 1);
		if (!ep->ws_ns) L_WRITE_ONCE(ep->ws_ns, now);
		if (!ep->epoch) L_WRITE_ONCE(ep->epoch, 1);
		L_RMW_ADD(ep->seq, 1);
		long rc = bpf_timer_init(&tc->t, &timer_ctl, 7 /* CLOCK_BOOTTIME */);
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
		return XDP_PASS;
	}
	/* B21: Reject unknown admin opcodes explicitly instead of returning silent XDP_PASS. */
	if (d + LAPIS_ADMIN_TX_OFFSET + sizeof(__s32) <= e) {
		__s32 err = -EOPNOTSUPP;
		__builtin_memcpy(d + LAPIS_ADMIN_TX_OFFSET, &err, sizeof(err));
		return XDP_PASS;
	}
	return XDP_ABORTED;
}

#ifdef LAPIS_TEST
SEC("xdp") int t_parse(struct xdp_md *ctx)
{
	__u32 z = 0;
	struct test_io *io = bpf_map_lookup_elem(&test_io, &z);
	if (!io) return XDP_ABORTED;
	io->code = lapis_parse_xdp(ctx, &io->p);
	return XDP_PASS;
}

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

SEC("xdp") int t_macro_step(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0;
	struct macro_test_io *io = bpf_map_lookup_elem(&test_macro_io, &zero);
	if (!io) return XDP_ABORTED;
	if (io->reset_state) {
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < sizeof(io->state) / 8U; i++)
			((volatile __u64 *)&io->state)[i] = 0;
		io->reset_state = 0;
	}
	io->mode_out = macro_mode_step(&io->state, &io->obs, io->engine);
	return XDP_PASS;
}

SEC("xdp") int t_micro_step(struct xdp_md *ctx)
{
	(void)ctx;
	__u32 zero = 0;
	struct micro_test_io *io = bpf_map_lookup_elem(&test_micro_io, &zero);
	if (!io) return XDP_ABORTED;
	if (io->reset_pop) {
		micro_reset_pop(&io->pop);
		io->reset_pop = 0;
	}
	if (io->reset_src) {
		micro_reset_src(&io->src);
		io->reset_src = 0;
	}
	io->action_out = micro_persrc_step(&io->pop, &io->src, &io->obs,
	                                io->allow_pop_update, &io->diag);
	return XDP_PASS;
}

SEC("xdp") int t_micro_tick(struct xdp_md *ctx)
{
	(void)ctx;
	struct bundle_view view = {};
	const struct lapis_gen_bundle *b = bundle_select(L_BOOT(), &view);
	struct tstate *ts = ts_get();
	if (!b || !ts) return XDP_ABORTED;
	ts->policy_slot = view.slot;
	ph_micro(ts, b, L_NOW());
	return XDP_PASS;
}
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

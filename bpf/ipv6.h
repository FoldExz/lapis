#ifndef LAPIS_BPF_IPV6_H
#define LAPIS_BPF_IPV6_H

#include "lapis_ipv6.h"

static __always_inline int local_v6(void *scope, const __u8 addr[16])
{
	if (!scope) return 0;
	struct lapis_scope_key key = {.family = SCOPE_IPV6};
	__builtin_memcpy(key.address, addr, sizeof(key.address));
	return bpf_map_lookup_elem(scope, &key) != 0;
}

static __always_inline int v6_has_evidence_key(const struct lapis_v6 *p)
{
	return p->key.proto == 6 || p->key.proto == 17 ||
	       (p->key.proto == 58 && p->icmp_type == 128 && !p->key.l4[1]);
}

/* GSO can hide encapsulation headers and the final segment length from TC.
 * Use the observed aggregate as an upper bound. The low bits of the expiry
 * store the bound in the same aligned word, with at most 65 us of rounding. */
#define V6_PTB_LENGTH_MASK 0xffffULL
#define V6_L4_STATE_GSO 2

static __always_inline int v6_unspec_or_loopback(const __u8 a[16])
{
	__u64 hi;
	__u32 mid;
	__u16 lo16;
	__builtin_memcpy(&hi, a, 8);
	__builtin_memcpy(&mid, a + 8, 4);
	__builtin_memcpy(&lo16, a + 12, 2);
	if (hi || mid || lo16 || a[14]) return 0;
	return a[15] == 0 || a[15] == 1;
}

static __always_inline int v6_solicited_node_mcast(const __u8 a[16])
{
	return a[0] == 0xff && a[1] == 0x02 && !a[2] && !a[3] && !a[4] && !a[5] &&
	       !a[6] && !a[7] && !a[8] && !a[9] && !a[10] && a[11] == 0x01 && a[12] == 0xff;
}

static __always_inline int v6_source_blocked(const __u8 src[16], __u64 now)
{
	struct v6_block_key key = {.prefix_len = 128};
	__builtin_memcpy(key.addr, src, 16);
	__u64 *exp = bpf_map_lookup_elem(&v6_blocks, &key);
	if (exp && L_READ_ONCE(*exp) > now) return 1;
	key.prefix_len = 64;
	__builtin_memset(key.addr + 8, 0, 8);
	exp = bpf_map_lookup_elem(&v6_blocks, &key);
	return exp && L_READ_ONCE(*exp) > now;
}

static __always_inline void record_v6_l4_flow(const struct lapis_v6 *p, __u64 now)
{
	struct v6_evidence_key k = {};
	__builtin_memcpy(k.src, p->key.src, 16);
	__builtin_memcpy(k.dst, p->key.dst, 16);
	k.proto = p->key.proto;
	k.gso = V6_L4_STATE_GSO;
	if (k.proto == 6 || k.proto == 17) {
		__builtin_memcpy(k.l4, p->key.l4, 4);
	} else if (k.proto == 58) {
		__builtin_memcpy(k.l4 + 4, p->key.l4 + 4, 4);
	} else {
		return;
	}
	(void)store_expiry(&ipv6_tx, &k, now + TTL_STATE_NS, now + 2 * TTL_STATE_NS);
}

static __always_inline int v6_has_l4_flow(const struct lapis_v6 *p, __u64 now)
{
	if (p->fragmented) return 0;
	struct v6_evidence_key k = {};
	__builtin_memcpy(k.src, p->key.dst, 16);
	__builtin_memcpy(k.dst, p->key.src, 16);
	k.proto = p->key.proto;
	k.gso = V6_L4_STATE_GSO;
	if (k.proto == 6) {
		if (!(p->tcp_flags & 0x10)) return 0;
		k.l4[0] = p->key.l4[2]; k.l4[1] = p->key.l4[3];
		k.l4[2] = p->key.l4[0]; k.l4[3] = p->key.l4[1];
	} else if (k.proto == 17) {
		k.l4[0] = p->key.l4[2]; k.l4[1] = p->key.l4[3];
		k.l4[2] = p->key.l4[0]; k.l4[3] = p->key.l4[1];
	} else if (k.proto == 58 && p->icmp_type == 129 && !p->key.l4[1]) {
		__builtin_memcpy(k.l4 + 4, p->key.l4 + 4, 4);
	} else {
		return 0;
	}
	struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
	return ent && L_READ_ONCE(ent->exp_ns) > now;
}

static __always_inline void record_v6_ptb(struct lapis_v6 *p, int gso, __u64 now)
{
	record_v6_l4_flow(p, now);
	__u16 payload_len = p->payload_len;
	if (payload_len <= 1280 - 40) return;
	p->key.gso = gso;
	p->key.payload_len = gso ? 0 : payload_len;
	__u64 expiry = now + 2 * TTL_STATE_NS;
	if (!gso) {
		if (store_expiry(&ipv6_tx, &p->key, now + TTL_STATE_NS, expiry))
			cnt_why(C_N, W_FAILOPEN_FULL);
		return;
	}
	expiry = (expiry & ~V6_PTB_LENGTH_MASK) | payload_len;
	struct exp_ent *entry = bpf_map_lookup_elem(&ipv6_tx, &p->key);
	if (!entry) {
		struct exp_ent value = {.exp_ns = expiry};
		long rc = bpf_map_update_elem(&ipv6_tx, &p->key, &value, BPF_NOEXIST);
		if (!rc) return;
		if (rc == -EEXIST) entry = bpf_map_lookup_elem(&ipv6_tx, &p->key);
		if (!entry) { cnt_why(C_N, W_FAILOPEN_FULL); return; }
	}
#pragma unroll
	for (unsigned i = 0; i < 3; i++) {
		__u64 previous = L_READ_ONCE(entry->exp_ns);
		__u16 previous_len = previous & V6_PTB_LENGTH_MASK;
		__u64 previous_expiry = previous & ~V6_PTB_LENGTH_MASK;
		if (previous_len > payload_len && previous_expiry > now) return;
		if (previous_len == payload_len && previous_expiry > now + TTL_STATE_NS) return;
		if (__sync_val_compare_and_swap(&entry->exp_ns, previous, expiry) == previous) return;
	}
}

static __noinline void observe_ipv6(struct __sk_buff *skb, struct pctx *x)
{
	const unsigned char *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	int offset = lapis_v6_offset(data, end);
	if (offset <= 0 || skb->len < (__u32)offset) return;
	struct lapis_v6 *p = &x->v6;
	void *scope = host_scope();
	const struct lapis_local_scope *metadata = host_scope_metadata(scope);
	if (!metadata || metadata->ifindex != skb->ifindex) return;
	if (lapis_parse_v6_prefix(data + offset, end, skb->len - offset, 0, p, skb, offset) || p->fragmented ||
	    !v6_has_evidence_key(p) || !local_v6(scope, p->key.src)) return;
	record_v6_ptb(p, skb->gso_size != 0, L_NOW());
}

static __noinline void observe_ipv6_inline(struct xdp_md *ctx, struct pctx *x)
{
	const unsigned char *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	int offset = lapis_v6_offset(data, end);
	if (offset <= 0 || data + offset > end) return;
	struct lapis_v6 *p = &x->v6;
	if (lapis_parse_v6(data + offset, end, (__u32)bpf_xdp_get_buff_len(ctx) - offset, 0, p) || p->fragmented ||
	    !v6_has_evidence_key(p)) return;
	record_v6_ptb(p, 0, L_NOW());
}

static __noinline int valid_ptb(const unsigned char *ip, const unsigned char *end,
                               struct pctx *x)
{
	const struct lapis_v6 *outer = &x->v6;
	__u64 now = x->now;
	if (outer->key.l4[1] || outer->available < 56) return 0;
	__u32 mtu = rd32(outer->key.l4 + 4);
	if (mtu < 1280) return 0;
	__u32 offset = outer->l4_offset;
	if (offset < 40 || offset > 40 + 4 * 2048) return 0;
	const unsigned char *quote = ip + offset + 8;
	if (quote + 48 > end) return 0;
	struct lapis_v6 *quoted = &x->quote;
	if (lapis_parse_v6(quote, end, outer->available - 8, 1, quoted) ||
	    quoted->fragmented || mtu >= 40U + quoted->payload_len || !v6_has_evidence_key(quoted) ||
	    __builtin_memcmp(quoted->key.src, outer->key.dst, 16)) return 0;
	/* RFC 8201 also requires evidence of the original transmitted packet. */
	quoted->key.payload_len = quoted->payload_len;
	struct exp_ent *value = bpf_map_lookup_elem(&ipv6_tx, &quoted->key);
	if (value && L_READ_ONCE(value->exp_ns) > now) return 1;
	quoted->key.gso = 1;
	quoted->key.payload_len = 0;
	value = bpf_map_lookup_elem(&ipv6_tx, &quoted->key);
	if (!value) return 0;
	__u64 evidence = L_READ_ONCE(value->exp_ns);
	return (evidence & ~V6_PTB_LENGTH_MASK) > now && quoted->payload_len <= (evidence & V6_PTB_LENGTH_MASK);
}

static __always_inline void v6_count_offered(struct pc_bank *pb, __u32 bytes)
{
	if (pb) {
		pb->v6_off_pkts++;
		pb->v6_off_bytes += bytes;
	}
}

static __always_inline int v6_deny(struct pctx *x, struct pc_bank *pb,
                                   const struct lapis_cfg *c, __u32 bytes, int why)
{
	v6_count_offered(pb, bytes);
	if (pb) pb->v6_drop_pkts++;
	cnt_why(C_N, why);
	return c->flags & F_ENFORCE ? XDP_DROP : pass_unmetered(x, c);
}

/* Keep extension parsing off the call chain that enters the budget helpers. */
static __noinline int parse_v6_ingress(const unsigned char *ip, const unsigned char *end,
                                      __u32 wire_len, struct lapis_v6 *out)
{
	return lapis_parse_v6(ip, end, wire_len, 0, out);
}

static __noinline int v6_source_budget(const struct pctx *x, const struct lapis_cfg *c)
{
	__u64 prefix, host;
	__builtin_memcpy(&prefix, x->v6.key.src, sizeof(prefix));
	__builtin_memcpy(&host, x->v6.key.src + 8, sizeof(host));
	__u32 cls = x->v6_level == LV_IPV6_CTRL || x->v6_level == LV_IPV6_PTB ? C_ICMP : C_UDP;
	__u32 lane = cls == C_ICMP ? 4 : x->ver ? 2 : 0;
	__u32 index = lane * V6_METER_SIZE +
	              (idx_src(mix64(prefix) ^ host, cls, c->seed, 48) & (V6_METER_SIZE - 1));
	const struct gcra_p *source = x->ver ? &c->l1v[cls] : &c->l1u[cls];
	__u64 *tat = lapis_meter_tat(bpf_map_lookup_elem(&v6_bud, &index));
	if (source->T_ns && (!tat || !gres(gcra_cas(tat, x->now, source->T_ns, source->tau_ns), x->ver, cls)))
		return W_DROP_L1;
	index = (lane + 1) * V6_METER_SIZE +
	        (idx_src(prefix, cls, c->seed, 48) & (V6_METER_SIZE - 1));
	const struct gcra_p *subnet = &c->l2[cls];
	tat = lapis_meter_tat(bpf_map_lookup_elem(&v6_bud, &index));
	if (subnet->T_ns && (!tat || !gres(gcra_cas(tat, x->now, subnet->T_ns, subnet->tau_ns), x->ver, cls)))
		return W_DROP_L2;
	return 0;
}

static __always_inline int guard_ipv6_body(struct pctx *x, const struct lapis_cfg *c,
                                           struct pc_bank *pb,
                                           const unsigned char *data,
                                           const unsigned char *end, unsigned offset, __u32 bytes);

static __noinline int guard_ipv6(struct xdp_md *ctx, struct pctx *x, const struct lapis_cfg *c)
{
	const unsigned char *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	int offset = lapis_v6_offset(data, end);
	if (offset <= 0) return 0;
	__u32 z = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return pass_unmetered(x, c);
	window_enter(e, x);
	lazy_reset(x->bank, x->ep, x->gen_id);
	struct pc_bank *pb = pcb_get(x->bank);
	int act = guard_ipv6_body(x, c, pb, data, end, offset, bpf_xdp_get_buff_len(ctx));
	window_leave(e, x->bank);
	return act;
}

static __always_inline int guard_ipv6_body(struct pctx *x, const struct lapis_cfg *c,
                                           struct pc_bank *pb,
                                           const unsigned char *data,
                                           const unsigned char *end, unsigned offset, __u32 bytes)
{
	const unsigned char *ip = data + offset;
	struct lapis_v6 *p = &x->v6;
	int deny_why = -1;
	int rc = parse_v6_ingress(ip, end, bytes >= offset ? bytes - offset : 0, p);
	if (rc) { deny_why = rc == -2 ? W_DROP_IPV6_EXT : W_DROP_MALFORMED; goto deny; }
	int nd = !p->nonfirst && p->icmp_type >= 133 && p->icmp_type <= 137;
	int mld = !p->nonfirst && ((p->icmp_type >= 130 && p->icmp_type <= 132) || p->icmp_type == 143);
	int multicast = p->key.dst[0] == 0xff;
	void *scope = host_scope();
	const struct lapis_local_scope *metadata = host_scope_metadata(scope);
	if (!metadata || metadata->ifindex != c->outside_if) scope = 0;
	/* RFC 4291 permits the unspecified source for DAD NS on-link.
	 * The loopback address is never valid on the wire. */
	if (v6_unspec_or_loopback(p->key.dst) || p->key.src[0] == 0xff ||
	    local_v6(scope, p->key.src) ||
	    (v6_unspec_or_loopback(p->key.src) &&
	     (p->key.src[15] || !nd || p->icmp_type != 135 ||
	      !v6_solicited_node_mcast(p->key.dst)))) {
		deny_why = W_DROP_SPOOF;
		goto deny;
	}
	int local = c->topology == TOPOLOGY_INLINE && !scope;
	if (!local) local = local_v6(scope, p->key.dst);
	if (!local && !multicast) return pass_unmetered(x, c);
	if (multicast) {
		if (p->key.proto == 6) { deny_why = W_DROP_PROTO; goto deny; } /* TCP is unicast only (RFC 9293) */
		if (!nd && !(c->flags & F_IPV6_MULTICAST)) {
			deny_why = mld ? W_DROP_ICMPT : W_DROP_PROTO;
			goto deny;
		}
	}
	x->now = L_NOW();
	if (v6_source_blocked(p->key.src, x->now)) { deny_why = W_DROP_BLOCKED; goto deny; }
	x->special = SP_IPV6;
	x->cls = C_UDP;
	x->v6_level = LV_IPV6_L4;
	if (nd || mld) {
		if (p->fragmented) { deny_why = W_DROP_FRAG; goto deny; }
		if (p->key.l4[1] || p->icmp_type == 137) { deny_why = W_DROP_ICMPT; goto deny; }
		if (nd && ((p->icmp_type == 134 && p->available < 16) ||
		           (p->icmp_type >= 135 && p->available < 24))) { deny_why = W_DROP_MALFORMED; goto deny; }
		/* RFC 4861 s.7.1 forbids multicast targets and solicited multicast NAs. */
		if (p->nd_target_multicast || (p->icmp_type == 136 && multicast && (p->key.l4[4] & 0x40))) {
			deny_why = W_DROP_ICMPT;
			goto deny;
		}
		if (nd && p->hop != 255) { deny_why = W_DROP_SPOOF; goto deny; }
		/* Router Advertisement must originate from a link-local address (RFC 4861 s.6.1.2). */
		if (p->icmp_type == 134 && (p->key.src[0] != 0xfe || (p->key.src[1] & 0xc0) != 0x80)) {
			deny_why = W_DROP_SPOOF;
			goto deny;
		}
		if (mld && (!(c->flags & F_IPV6_MULTICAST) || p->hop != 1 || p->key.src[0] != 0xfe ||
		    (p->key.src[1] & 0xc0) != 0x80)) { deny_why = W_DROP_ICMPT; goto deny; }
		x->cls = C_ICMP;
		x->v6_level = LV_IPV6_CTRL;
	} else if (!p->nonfirst && p->icmp_type == 2) {
		if (p->fragmented || !local || !valid_ptb(ip, end, x)) { deny_why = W_DROP_ICMPT; goto deny; }
		x->cls = C_ICMP;
		x->v6_level = LV_IPV6_PTB;
	} else {
		if (!p->nonfirst && p->key.proto == 6) {
			__u8 f = p->tcp_flags;
			if (!f || (f & 3) == 3 || (f & 6) == 6) { deny_why = W_DROP_FLAGS; goto deny; }
		}
		if (p->quic_undersized) { deny_why = W_DROP_GUARD; goto deny; }
		/* Later fragments can name a fragmentable extension header that
		 * is present only in the first fragment. Use the fragment budget. */
		int transport_hidden = p->nonfirst && (p->key.proto == 60 || p->key.proto == 51);
		if ((c->flags & F_DROP_UNSUP) && !transport_hidden &&
		    p->key.proto != 6 && p->key.proto != 17 && p->key.proto != 58) {
			deny_why = W_DROP_PROTO;
			goto deny;
		}
		if (p->fragmented) {
			__u32 zero = 0;
			struct tstate *ts = bpf_map_lookup_elem(&tstate, &zero);
			if (ts && ts->v6_attack) { deny_why = W_DROP_FRAG; goto deny; }
			x->v6_level = LV_IPV6_FRAG;
		} else if (v6_has_l4_flow(p, x->now)) {
			x->ver = 1;
		}
	}
	int source_reason = v6_source_budget(x, c);
	if (source_reason) { deny_why = source_reason; goto deny; }
	int reason = pk_budget(x, c);
	if (reason) { deny_why = reason; goto deny; }
	v6_count_offered(pb, bytes);
	if (pb) {
		pb->v6_pass_pkts++;
		if (x->ver) pb->v6_ver_pkts++;
	}
	cnt_why(C_N, W_PASS_BUDGET);
	return XDP_PASS;
deny:
	return v6_deny(x, pb, c, bytes, deny_why);
}

#endif

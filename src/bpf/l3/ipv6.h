/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_BPF_IPV6_H
#define LAPIS_BPF_IPV6_H

#include "lapis/net/ipv6.h"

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
#define V6_HOST_VER_GSO 3

static __always_inline int v6_addr_eq(const __u8 a[16], const __u8 b[16])
{
	__u64 a0, a1, b0, b1;
	__builtin_memcpy(&a0, a, 8);
	__builtin_memcpy(&a1, a + 8, 8);
	__builtin_memcpy(&b0, b, 8);
	__builtin_memcpy(&b1, b + 8, 8);
	return ((a0 ^ b0) | (a1 ^ b1)) == 0ULL;
}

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

struct lapis_v6_hbh_ctx {
	struct bpf_dynptr dp;
	struct pctx *x;
	__u32 base_off, pos, len;
	int alert, malformed;
};

static long lapis_v6_hbh_opt(__u32 idx, void *opaque)
{
	(void)idx;
	struct lapis_v6_hbh_ctx *ctx = opaque;
	__u32 pos = ctx->pos;
	if (pos >= ctx->len) return 1;
	if (pos >= 2048U) goto bad;
	__u32 abs_off = ctx->base_off + pos;
	const unsigned char *t1 = bpf_dynptr_slice(&ctx->dp, abs_off, ctx->x->acl_dyn_buf, 1);
	if (!t1) goto bad;
	__u8 type = t1[0];
	if (!type) {
		ctx->pos = pos + 1U;
		return 0;
	}
	if (pos + 2U > ctx->len) goto bad;
	const unsigned char *tl = bpf_dynptr_slice(&ctx->dp, abs_off, ctx->x->acl_dyn_buf, 2);
	if (!tl) goto bad;
	__u32 len = (__u32)tl[1] + 2U;
	if (len > ctx->len - pos) goto bad;
	if (type == 5U && len == 4U) {
		const unsigned char *ra = bpf_dynptr_slice(&ctx->dp, abs_off, ctx->x->acl_dyn_buf, 4);
		if (!ra) goto bad;
		if (!rd16(ra + 2))
			ctx->alert = 1;
	}
	ctx->pos = pos + len;
	return 0;
bad:
	ctx->malformed = 1;
	return 1;
}

/* RFC 8200 §4.2 / RFC 2711. Walk the HBH options via bpf_dynptr_slice so
 * non-linear xdp.frags MLD frames are validated identically to linear frames. */
L_GLOBAL int v6_mld_router_alert(struct xdp_md *ctx, __u32 offset, struct pctx *x)
{
	if (!ctx || !x || offset > 64U) return 0;
	__u32 frame_len = (__u32)bpf_xdp_get_buff_len(ctx);
	__u32 base_off = offset + 40U;
	if (base_off + 8U > frame_len) return 0;
	struct lapis_v6_hbh_ctx hbh = { .x = x, .base_off = base_off, .pos = 2U };
	if (bpf_dynptr_from_xdp(ctx, 0, &hbh.dp)) return 0;
	const unsigned char *hdr = bpf_dynptr_slice(&hbh.dp, base_off, x->acl_dyn_buf, 8);
	if (!hdr) return 0;
	__u32 len = ((__u32)hdr[1] + 1U) * 8U;
	if (base_off + len > frame_len) return 0;
	hbh.len = len;
#ifdef __BPF__
	bpf_loop(128, lapis_v6_hbh_opt, &hbh, 0);
#else
	for (__u32 oi = 0; oi < 128; oi++)
		if (lapis_v6_hbh_opt(oi, &hbh)) break;
#endif
	return !hbh.malformed && hbh.pos == len && hbh.alert;
}

static __always_inline int v6_mldv2_report_dst(const __u8 a[16])
{
	return a[0] == 0xff && a[1] == 0x02 && !a[2] && !a[3] && !a[4] && !a[5] &&
	       !a[6] && !a[7] && !a[8] && !a[9] && !a[10] && !a[11] && !a[12] && !a[13] &&
	       !a[14] && a[15] == 0x16;
}

static __always_inline int v6_source_blocked(const __u8 src[16], __u64 now)
{
	if (!(dynamic_blocks_active(now, 0) & LAPIS_GATE_V6)) return 0;
	struct lapis_ops_block_key key = { .kind = LAPIS_OPS_KIND_V6, .prefix_len = 128 };
	__builtin_memcpy(key.addr, src, 16);
	const struct lapis_ops_block_val *val = bpf_map_lookup_elem(&ops_blocks, &key);
	if (val && L_READ_ONCE(val->expires[0]) > now) return 1;
	key.prefix_len = 64;
	__builtin_memset(key.addr + 8, 0, 8);
	val = bpf_map_lookup_elem(&ops_blocks, &key);
	return val && L_READ_ONCE(val->expires[0]) > now;
}

#define V6_TCP_SEQ_MASK 0x3fffffffULL

static __always_inline int v6_tcp_seq_in_window(__u32 seq, __u32 base)
{
	__u32 delta = (seq - base) & (__u32)V6_TCP_SEQ_MASK;
	return delta <= (16U << 20) || delta >= ((1U << 30) - (16U << 20));
}

static __always_inline void record_v6_l4_flow(const struct lapis_v6 *p, __u64 now)
{
	struct v6_evidence_key k = {};
	__builtin_memcpy(k.src, p->key.src, 16);
	__builtin_memcpy(k.dst, p->key.dst, 16);
	k.proto = p->key.proto;
	k.gso = V6_L4_STATE_GSO;
	if (k.proto == 6) {
		__builtin_memcpy(k.l4, p->key.l4, 4);
		/* A01-2 & AUD-S1-RSTDRAIN: Never record ipv6_tx flow from egress TCP RST; clamp any
		 * already-live established flow to a short drain window for in-flight teardown packets. */
		if (p->tcp_flags & 0x04) {
			struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
			if (ent) {
				__u64 drain = (now + FLOW_RST_DRAIN_NS + (1ULL << 30)) & ~V6_TCP_SEQ_MASK;
#pragma unroll
				for (unsigned i = 0; i < 3; i++) {
					__u64 prev = L_READ_ONCE(ent->exp_ns);
					__u64 prev_exp = prev & ~V6_TCP_SEQ_MASK;
					if (prev_exp <= drain) return;
					if (__sync_val_compare_and_swap(&ent->exp_ns, prev,
					                                drain | (prev & V6_TCP_SEQ_MASK)) == prev)
						return;
				}
			}
			return;
		}
		__u32 seq_base = (p->tcp_flags & 0x02) ? (p->tcp_seq + 1U) : p->tcp_seq;
		__u64 expiry = ((now + 2 * TTL_STATE_NS + (1ULL << 30)) & ~V6_TCP_SEQ_MASK) |
		               ((__u64)seq_base & V6_TCP_SEQ_MASK);
		struct exp_ent val = {.exp_ns = expiry};
		long rc = bpf_map_update_elem(&ipv6_tx, &k, &val, BPF_NOEXIST);
		if (!rc) return;
		if (rc == -EEXIST) {
			struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
			if (ent) {
#pragma unroll
				for (unsigned i = 0; i < 3; i++) {
					__u64 prev = L_READ_ONCE(ent->exp_ns);
					if ((prev & ~V6_TCP_SEQ_MASK) > now + TTL_STATE_NS &&
					    ((seq_base - (__u32)prev) & (__u32)V6_TCP_SEQ_MASK) <= (1U << 20))
						return;
					if (__sync_val_compare_and_swap(&ent->exp_ns, prev, expiry) == prev)
						return;
				}
			}
		}
		return;
	} else if (k.proto == 17) {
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
		struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
		if (!ent) return 0;
		__u64 val = L_READ_ONCE(ent->exp_ns);
		if ((val & ~V6_TCP_SEQ_MASK) <= now) return 0;
		/* RFC 9293 s.3.4 & RFC 7323: bidirectional 30-bit window (+/-16 MiB) for WScale & Dup-ACKs. */
		return v6_tcp_seq_in_window(p->tcp_ack, (__u32)val);
	} else if (k.proto == 17) {
		k.l4[0] = p->key.l4[2]; k.l4[1] = p->key.l4[3];
		k.l4[2] = p->key.l4[0]; k.l4[3] = p->key.l4[1];
		struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
		return ent && L_READ_ONCE(ent->exp_ns) > now;
	} else if (k.proto == 58 && p->icmp_type == 129 && !p->key.l4[1]) {
		__builtin_memcpy(k.l4 + 4, p->key.l4 + 4, 4);
		struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
		if (!ent) return 0;
		__u64 exp = L_READ_ONCE(ent->exp_ns);
		return exp > now && __sync_val_compare_and_swap(&ent->exp_ns, exp, 0ULL) == exp;
	}
	return 0;
}

/* AUD-S31-V6HOSTVER: Cross-protocol IPv6 return-path liveness table inside existing ipv6_tx LRU
 * (zero new maps / zero ABI change). Minted ONLY from a validated IPv6 TCP ACK matching an
 * egress SYN-ACK/segment in ipv6_tx (30-bit seq/ack proof), isolating proven benign IPv6 hosts'
 * new UDP/DNS/TCP-SYN/ICMPv6-echo traffic from spoofed unverified LV_IPV6_L4 starvation. */
static __always_inline void v6_mark_host_verified(const __u8 src[16], const struct lapis_cfg *c, __u64 now)
{
	__u32 ttl_s = c->micro_ver_host_ttl_s ? c->micro_ver_host_ttl_s : c->ttl_ver_s;
	if (!ttl_s) return;
	struct v6_evidence_key k = {};
	__builtin_memcpy(k.src, src, 16);
	k.gso = V6_HOST_VER_GSO;
	__u64 ttl_ns = (__u64)ttl_s * L_NS;
	(void)store_expiry(&ipv6_tx, &k, now + (ttl_ns >> 1), now + ttl_ns);
}

static __always_inline int v6_host_verified(const __u8 src[16], __u64 now)
{
	struct v6_evidence_key k = {};
	__builtin_memcpy(k.src, src, 16);
	k.gso = V6_HOST_VER_GSO;
	struct exp_ent *ent = bpf_map_lookup_elem(&ipv6_tx, &k);
	return ent && L_READ_ONCE(ent->exp_ns) > now;
}

static __always_inline int v6_is_refl_or_dns_resp_sport(const struct lapis_v6 *p, const struct lapis_cfg *c)
{
	__u16 sport = ((__u16)p->key.l4[0] << 8) | (__u16)p->key.l4[1];
	if (sport == 53) return 1;
#pragma unroll
	for (int i = 0; i < 4; i++) {
		if (c->refl_port[i] && sport == c->refl_port[i]) return 1;
	}
	return 0;
}

static __always_inline void record_v6_ptb(struct lapis_v6 *p, int gso, __u64 now)
{
	record_v6_l4_flow(p, now);
	/* A01-2: Do not record PTB evidence for egress TCP RST. */
	if (p->key.proto == 6 && (p->tcp_flags & 0x04)) return;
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

L_GLOBAL int observe_ipv6(struct __sk_buff *skb, struct pctx *x)
{
	if (!skb || !x) return 0;
	const unsigned char *data = (void *)(long)skb->data, *end = (void *)(long)skb->data_end;
	int offset = lapis_v6_offset(data, end, skb->len, skb->gso_size != 0);
	if (offset <= 0 || offset > 64 || skb->len < (__u32)offset) return 0;
	struct lapis_v6 *p = &x->v6;
	void *scope = host_scope();
	const struct lapis_local_scope *metadata = host_scope_metadata(scope);
	if (!metadata || metadata->ifindex != skb->ifindex) return 0;
	__u64 off = (__u64)(__u32)offset;
#ifdef __BPF__
	asm volatile("" : "+r"(off));
#endif
	off &= 0x7fULL;
	if (off > 64) return 0;
#ifdef __BPF__
	asm volatile("" : "+r"(off));
#endif
	if (off == 0 || data + off > end || skb->len < (__u32)off) return 0;
	if (lapis_parse_v6_prefix(data + off, end, skb->len - (__u32)off, 0, p, skb, (int)off) || p->fragmented ||
	    !v6_has_evidence_key(p) || !local_v6(scope, p->key.src)) return 0;
	if (p->key.proto == 6 &&
	    (!p->tcp_flags || (p->tcp_flags & 0x03) == 0x03 || (p->tcp_flags & 0x06) == 0x06 ||
	     (p->tcp_flags & 0x39) == 0x29 || (p->tcp_flags & 0x05) == 0x05))
		return 0;
	record_v6_ptb(p, skb->gso_size != 0, L_NOW());
	return 0;
}

struct v6_dyn_loop_ctx {
	struct bpf_dynptr dp;
	struct pctx *x;
	__u32 frame_len;
	__u16 ip_off;
	__u16 offset;
	__u16 payload;
	__u16 opt_off;
	__u8 next;
	__u8 more;
	__s8 err;
	__u8 seen_mask;
	__u8 dest_cnt;
	__u8 flags;
	__u8 quote;
};

static long v6_dyn_ext_cb(__u32 idx, void *opaque)
{
	struct v6_dyn_loop_ctx *s = opaque;
	(void)idx;
	__u32 next = s->next;
	if (!lapis_v6_extension(next) || next == 50U)
		return 1;
	__u32 off = s->offset;
	__u32 pay = s->payload;
	if (pay < 8U || off > 40U + 6U * 2048U) {
		s->err = -1;
		return 1;
	}
	const unsigned char *ext = bpf_dynptr_slice(&s->dp, (__u32)s->ip_off + off, s->x->acl_dyn_buf, 8);
	if (!ext) {
		s->err = -1;
		return 1;
	}
	struct lapis_v6 *out = s->quote ? &s->x->quote : &s->x->v6;
	if (next == 0U) {
		out->v6_flags |= LAPIS_V6_F_HBH_SEEN;
	} else if (next == 43U) {
		if (s->seen_mask & 1U) { s->err = -1; return 1; }
		s->seen_mask |= 1U;
		if (ext[2] == 0U) { s->err = -2; return 1; } /* RFC 5095 RH0 */
	} else if (next == 51U) {
		if (s->seen_mask & 4U) { s->err = -1; return 1; }
		s->seen_mask |= 4U;
	} else if (next == 135U) {
		if (s->seen_mask & 8U) { s->err = -1; return 1; }
		s->seen_mask |= 8U;
	} else if (next == 60U) {
		if (++s->dest_cnt > 2U) { s->err = -1; return 1; }
	}
	__u32 step;
	if (next == 44U) {
		if (s->seen_mask & 2U) { s->err = -1; return 1; }
		s->seen_mask |= 2U;
		out->v6_flags |= LAPIS_V6_F_FRAG_HDR;
		__u16 fragment = rd16(ext + 2);
		__u32 start = fragment & 0xfff8U;
		__u32 frag_pay = 40U + out->payload_len - off - 8U;
		s->more = (__u8)(fragment & 1U);
		if ((s->more && (!frag_pay || (frag_pay & 7U))) || (start && !frag_pay) || start == 8U ||
		    (off - 40U) + start + frag_pay > 65535U) {
			s->err = -1;
			return 1;
		}
		if (start || s->more) {
			out->fragmented = 1;
			out->nonfirst = !!start;
		}
		step = 8U;
	} else {
		step = next == 51U ? ((__u32)ext[1] + 2U) * 4U : ((__u32)ext[1] + 1U) * 8U;
		if (next == 51U && (step < 16U || (step & 7U))) { s->err = -1; return 1; }
	}
	if (step > pay || (__u32)s->ip_off + off + step > s->frame_len) {
		s->err = -1;
		return 1;
	}
	s->next = ext[0];
	s->offset = (__u16)(off + step);
	s->payload = (__u16)(pay - step);
	if (s->next == 0U) { s->err = -1; return 1; }
	return out->nonfirst ? 1 : 0;
}

static long v6_dyn_nd_cb(__u32 idx, void *opaque)
{
	struct v6_dyn_loop_ctx *c = opaque;
	(void)idx;
	__u32 opt_off = c->opt_off;
	__u32 pay = c->payload;
	if (opt_off >= pay || opt_off > 1500U)
		return 1;
	if (opt_off + 2U > pay) {
		c->flags |= LAPIS_V6_F_ND_BAD_OPT;
		return 1;
	}
	const unsigned char *opt = bpf_dynptr_slice(&c->dp, (__u32)c->ip_off + (__u32)c->offset + opt_off,
	                                            c->x->acl_dyn_buf, 2);
	if (!opt) {
		c->flags |= LAPIS_V6_F_ND_BAD_OPT;
		return 1;
	}
	__u8 otype = opt[0];
	__u8 olen8 = opt[1];
	__u32 obytes = (__u32)olen8 * 8U;
	if (!olen8 || obytes > 512U || opt_off + obytes > pay) {
		c->flags |= LAPIS_V6_F_ND_BAD_OPT;
		return 1;
	}
	if (otype == 1U) c->flags |= LAPIS_V6_F_ND_HAS_SLLAO;
	c->opt_off = (__u16)(opt_off + obytes);
	return 0;
}

/* N06: Bounded non-linear XDP IPv6 parser using bpf_dynptr_slice + bpf_loop (xdp.frags parity). */
L_GLOBAL int parse_v6_xdp_dynptr(struct xdp_md *ctx, __u32 ip_off, __u32 wire_len,
                                 __u32 quote, struct pctx *x)
{
	if (!ctx || !x || wire_len < 40U || ip_off > 16384U) return -1;
	struct v6_dyn_loop_ctx s = {};
	if (bpf_dynptr_from_xdp(ctx, 0, &s.dp)) return -1;
	__u32 frame_len = (__u32)bpf_xdp_get_buff_len(ctx);
	if (ip_off > frame_len || wire_len > frame_len - ip_off) return -1;
	struct lapis_v6 *out = quote ? &x->quote : &x->v6;
	__builtin_memset(out, 0, sizeof(*out));
	const unsigned char *ip = bpf_dynptr_slice(&s.dp, ip_off, x->acl_dyn_buf, 40);
	if (!ip || (ip[0] >> 4) != 6) return -1;
	__u32 payload = rd16(ip + 4);
	__u8 next = ip[6];
	if ((!payload && next != 59U) || (!quote && payload > wire_len - 40U)) return -1;
	out->payload_len = payload > 65535U ? 65535U : (__u16)payload;
	if (quote && payload > wire_len - 40U) payload = wire_len - 40U;
	out->hop = ip[7];
	__builtin_memcpy(out->key.src, ip + 8, 16);
	__builtin_memcpy(out->key.dst, ip + 24, 16);

	s.x = x;
	s.frame_len = frame_len;
	s.ip_off = (__u16)ip_off;
	s.offset = 40U;
	s.payload = payload > 65535U ? 65535U : (__u16)payload;
	s.next = next;
	s.quote = quote ? 1U : 0U;
#ifdef __BPF__
	bpf_loop(6, v6_dyn_ext_cb, &s, 0);
#else
	for (__u32 i = 0; i < 6; i++)
		if (v6_dyn_ext_cb(i, &s)) break;
#endif
	if (s.err) return s.err;
	next = s.next;
	__u32 offset = s.offset;
	payload = s.payload;
	if (!out->nonfirst && next != 50U && lapis_v6_extension(next)) return -2;
	out->key.proto = next;
	out->l4_offset = (__u16)offset;
	out->available = (__u16)payload;
	if (out->nonfirst || (next != 6U && next != 17U && next != 58U)) return 0;
	if (offset > 40U + 6U * 2048U) return -1;
	__u16 udp_dport = 0, udp_len = 0;
	if (next == 6U && !quote) {
		if (payload < 20U) return -1;
		const unsigned char *l4 = bpf_dynptr_slice(&s.dp, ip_off + offset, x->acl_dyn_buf, 20);
		if (!l4) return -1;
		__u32 header_len = (l4[12] >> 4) * 4U;
		if (header_len < 20U || header_len > payload || ip_off + offset + header_len > frame_len)
			return -1;
		out->tcp_flags = l4[13];
		out->tcp_seq = rd32(l4 + 4);
		out->tcp_ack = rd32(l4 + 8);
		__builtin_memcpy(out->key.l4, l4, 4);
		__builtin_memset(out->key.l4 + 4, 0, 4);
	} else {
		if (payload < 8U) return -1;
		const unsigned char *l4 = bpf_dynptr_slice(&s.dp, ip_off + offset, x->acl_dyn_buf, 8);
		if (!l4) return -1;
		if (next == 6U) out->tcp_seq = rd32(l4 + 4);
		if (next == 17U) {
			udp_dport = rd16(l4 + 2);
			udp_len = rd16(l4 + 4);
		}
		__builtin_memcpy(out->key.l4, l4, 8);
		if (next == 6U || next == 17U) __builtin_memset(out->key.l4 + 4, 0, 4);
	}
	if (next == 17U) {
		if (udp_len < 8U || (!s.more && udp_len > 40U + out->payload_len - offset)) return -1;
		if (!quote && !out->fragmented && payload >= 13U && udp_len >= 13U && udp_len < 1208U) {
			const unsigned char *q13 = bpf_dynptr_slice(&s.dp, ip_off + offset, x->acl_dyn_buf, 13);
			if (q13 && lapis_quic_undersized_initial(q13, q13 + 13, payload, udp_dport, udp_len))
				out->quic_undersized = 1;
		}
	}
	if (next == 58U) {
		out->icmp_type = out->key.l4[0];
		out->key.l4[2] = out->key.l4[3] = 0;
		if (!quote && payload >= 24U && (out->icmp_type == 135U || out->icmp_type == 136U)) {
			const unsigned char *nd24 = bpf_dynptr_slice(&s.dp, ip_off + offset, x->acl_dyn_buf, 24);
			if (!nd24) return -1;
			out->nd_target_multicast = nd24[8] == 0xffU;
		}
		if (!quote && out->icmp_type >= 133U && out->icmp_type <= 136U) {
			s.opt_off = out->icmp_type == 133U ? 8U : (out->icmp_type == 134U ? 16U : 24U);
			s.flags = 0;
#ifdef __BPF__
			bpf_loop(16, v6_dyn_nd_cb, &s, 0);
#else
			for (__u32 oi = 0; oi < 16; oi++)
				if (v6_dyn_nd_cb(oi, &s)) break;
#endif
			out->v6_flags |= s.flags;
			if (s.opt_off < payload)
				out->v6_flags |= LAPIS_V6_F_ND_BAD_OPT;
		}
	}
	return 0;
}

L_GLOBAL int parse_v6_xdp_linear(struct xdp_md *ctx, __u32 ip_off, __u32 wire_len,
                                 __u32 quote, struct pctx *x)
{
	if (!ctx || !x) return -1;
	const unsigned char *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	__u64 off = (__u64)ip_off;
#ifdef __BPF__
	asm volatile("" : "+r"(off));
#endif
	__u64 max_off = quote ? (64ULL + 40ULL + 6ULL * 2048ULL + 8ULL) : 64ULL;
	if (off > max_off) return -1;
#ifdef __BPF__
	asm volatile("" : "+r"(off));
#endif
	if (off == 0 || data + off > end) return -1;
	if (quote && data + off + 48 > end) return -1;
	struct lapis_v6 *out = quote ? &x->quote : &x->v6;
	return lapis_parse_v6(data + off, end, wire_len, quote ? 1 : 0, out);
}

/* Unified XDP IPv6 parser: fast linear path, bounded dynptr fallback for non-linear xdp.frags. */
static __always_inline int parse_v6_xdp(struct xdp_md *ctx, __u32 ip_off, __u32 wire_len,
                                        __u32 quote, struct pctx *x)
{
	if (!ctx || !x) return -1;
	__u32 frame_len = (__u32)bpf_xdp_get_buff_len(ctx);
	const unsigned char *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if ((__u64)(end - data) < (__u64)frame_len)
		return parse_v6_xdp_dynptr(ctx, ip_off, wire_len, quote, x);
	return parse_v6_xdp_linear(ctx, ip_off, wire_len, quote, x);
}

L_GLOBAL int observe_ipv6_inline(struct xdp_md *ctx, struct pctx *x)
{
	if (!ctx || !x) return 0;
	const unsigned char *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	__u32 frame_len = (__u32)bpf_xdp_get_buff_len(ctx);
	int offset = lapis_v6_offset(data, end, frame_len, 0);
	if (offset <= 0 || offset > 64) return 0;
	__u32 off = (__u32)offset;
	if (frame_len < off) return 0;
	struct lapis_v6 *p = &x->v6;
	if (parse_v6_xdp(ctx, off, frame_len - off, 0, x) || p->fragmented ||
	    !v6_has_evidence_key(p)) return 0;
	/* PARSE-AUD-03: Reject unspec/loopback/multicast sources and illegal TCP flags on inline reverse path. */
	if (v6_unspec_or_loopback(p->key.src) || p->key.src[0] == 0xffU)
		return 0;
	if (p->key.proto == 6 &&
	    (!p->tcp_flags || (p->tcp_flags & 0x03) == 0x03 || (p->tcp_flags & 0x06) == 0x06 ||
	     (p->tcp_flags & 0x39) == 0x29 || (p->tcp_flags & 0x05) == 0x05))
		return 0;
	record_v6_ptb(p, 0, L_NOW());
	return 0;
}

static __noinline int v6_quoted_matches_flow(const struct lapis_v6 *quoted, __u64 now)
{
	struct v6_evidence_key fk = {};
	__builtin_memcpy(fk.src, quoted->key.src, 16);
	__builtin_memcpy(fk.dst, quoted->key.dst, 16);
	fk.proto = quoted->key.proto;
	fk.gso = V6_L4_STATE_GSO;
	if (fk.proto == 6 || fk.proto == 17)
		__builtin_memcpy(fk.l4, quoted->key.l4, 4);
	else if (fk.proto == 58)
		__builtin_memcpy(fk.l4 + 4, quoted->key.l4 + 4, 4);
	else
		return 0;
	struct exp_ent *fent = bpf_map_lookup_elem(&ipv6_tx, &fk);
	if (!fent) return 0;
	__u64 fval = L_READ_ONCE(fent->exp_ns);
	if (fk.proto == 6) {
		if ((fval & ~V6_TCP_SEQ_MASK) <= now) return 0;
		return v6_tcp_seq_in_window(quoted->tcp_seq, (__u32)fval);
	}
	return fval > now;
}

static __noinline int v6_ptb_tcp_seq_ok(const struct lapis_v6 *quoted, __u64 now)
{
	struct v6_evidence_key fk = {};
	__builtin_memcpy(fk.src, quoted->key.src, 16);
	__builtin_memcpy(fk.dst, quoted->key.dst, 16);
	fk.proto = 6;
	fk.gso = V6_L4_STATE_GSO;
	__builtin_memcpy(fk.l4, quoted->key.l4, 4);
	struct exp_ent *fent = bpf_map_lookup_elem(&ipv6_tx, &fk);
	if (!fent) return 1;
	__u64 fval = L_READ_ONCE(fent->exp_ns);
	return (fval & ~V6_TCP_SEQ_MASK) > now &&
	       v6_tcp_seq_in_window(quoted->tcp_seq, (__u32)fval);
}

L_GLOBAL int valid_ptb(struct xdp_md *ctx, __u32 ip_off, struct pctx *x)
{
	if (!ctx || !x) return 0;
	const struct lapis_v6 *outer = &x->v6;
	__u64 now = x->now;
	if (outer->key.l4[1] || outer->available < 56) return 0;
	__u32 mtu = rd32(outer->key.l4 + 4);
	if (mtu < 1280) return 0;
	__u32 offset = outer->l4_offset;
	if (ip_off == 0 || ip_off > 64 || offset < 40 || offset > 40 + 6 * 2048) return 0;
	struct lapis_v6 *quoted = &x->quote;
	if (parse_v6_xdp(ctx, ip_off + offset + 8U, outer->available - 8U, 1, x) ||
	    quoted->fragmented || mtu >= 40U + quoted->payload_len || !v6_has_evidence_key(quoted) ||
	    !v6_addr_eq(quoted->key.src, outer->key.dst)) return 0;
	/* RFC 8201 also requires evidence of the original transmitted packet. */
	int ptb_ok = 0;
	quoted->key.payload_len = quoted->payload_len;
	struct exp_ent *value = bpf_map_lookup_elem(&ipv6_tx, &quoted->key);
	if (value && L_READ_ONCE(value->exp_ns) > now) {
		ptb_ok = 1;
	} else {
		quoted->key.gso = 1;
		quoted->key.payload_len = 0;
		value = bpf_map_lookup_elem(&ipv6_tx, &quoted->key);
		if (value) {
			__u64 evidence = L_READ_ONCE(value->exp_ns);
			ptb_ok = (evidence & ~V6_PTB_LENGTH_MASK) > now &&
			         quoted->payload_len <= (evidence & V6_PTB_LENGTH_MASK);
		}
	}
	if (!ptb_ok) return 0;
	/* A01-3: Validate quoted TCP seq against live V6_L4_STATE_GSO flow when present. */
	if (quoted->key.proto == 6 && !v6_ptb_tcp_seq_ok(quoted, now)) return 0;
	return 1;
}

/* A12-3: Validate ICMPv6 error Types 1 (Dest Unreach), 3 (Time Exceeded), 4 (Param Problem)
 * against a live quoted egress flow in ipv6_tx (RFC 4443 / RFC 5927). */
L_GLOBAL int valid_v6_icmp_err(struct xdp_md *ctx, __u32 ip_off, struct pctx *x)
{
	if (!ctx || !x) return 0;
	const struct lapis_v6 *outer = &x->v6;
	if (outer->available < 56) return 0;
	__u32 offset = outer->l4_offset;
	if (ip_off == 0 || ip_off > 64 || offset < 40 || offset > 40 + 6 * 2048) return 0;
	struct lapis_v6 *quoted = &x->quote;
	if (parse_v6_xdp(ctx, ip_off + offset + 8U, outer->available - 8U, 1, x) ||
	    quoted->fragmented || !v6_has_evidence_key(quoted) ||
	    !v6_addr_eq(quoted->key.src, outer->key.dst))
		return 0;
	return v6_quoted_matches_flow(quoted, x->now);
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


/* A01-7 & A17-5: Map IPv6 budget class cleanly from x->cls (C_TCP / C_ICMP / C_UDP),
 * skip L2 subnet throttle for verified flows, and index meters with 128-bit keyed hashing. */
static __noinline int v6_source_budget(const struct pctx *x, const struct lapis_cfg *c)
{
	__u64 prefix, host;
	__builtin_memcpy(&prefix, x->v6.key.src, sizeof(prefix));
	__builtin_memcpy(&host, x->v6.key.src + 8, sizeof(host));
	__u32 cls = x->cls < C_N ? x->cls : C_UDP;
	int hv = x->ver || x->host_ver;
	__u32 lane = cls == C_ICMP ? 4 : hv ? 2 : 0;
	__u64 folded_pfx = (c->secret[0][0] | c->secret[0][1])
	                   ? lapis_keyed_hash64(c->secret[0][0], c->secret[0][1], prefix)
	                   : mix64(prefix);
	__u32 index = METER_OFF_V6 + lane * V6_METER_SIZE +
	              (idx_src_cfg(c, folded_pfx ^ host, cls, 48) & (V6_METER_SIZE - 1));
	__u32 zero = 0;
	int v6_atk = 0;
	if (!hv) {
		struct tstate *ts = bpf_map_lookup_elem(&tstate, &zero);
		v6_atk = ts && L_READ_ONCE(ts->v6_attack);
	}
	struct gcra_p src_g = x->ver ? c->l1v[cls] :
	                      (x->host_ver ? (cls == C_TCP ? c->l1u[C_TCP] : c->l1v[cls]) : c->l1u[cls]);
	if (v6_atk && src_g.T_ns) l3_mode_limit(&src_g, c, M_ATTACK);
	__u64 *tat = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &index));
	if (src_g.T_ns && (!tat || !gres(gcra_cas(tat, x->now, src_g.T_ns, src_g.tau_ns), hv, cls)))
		return W_DROP_L1;
	if (hv) return 0;
	index = METER_OFF_V6 + (lane + 1) * V6_METER_SIZE +
	        (idx_src_cfg(c, prefix, cls, 48) & (V6_METER_SIZE - 1));
	struct gcra_p sub_g = c->l2[cls];
	if (v6_atk && sub_g.T_ns) l3_mode_limit(&sub_g, c, M_ATTACK);
	tat = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &index));
	if (sub_g.T_ns && (!tat || !gres(gcra_cas(tat, x->now, sub_g.T_ns, sub_g.tau_ns), x->ver, cls)))
		return W_DROP_L2;
	return 0;
}

static __always_inline int guard_ipv6_body(struct xdp_md *ctx, struct pctx *x,
                                           const struct lapis_cfg *c,
                                           struct pc_bank *pb,
                                           unsigned offset, __u32 bytes);

L_GLOBAL int guard_ipv6(struct xdp_md *ctx, struct pctx *x, const struct lapis_cfg *c)
{
	if (!ctx || !x || !c) return 0;
	const unsigned char *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	__u32 frame_len = (__u32)bpf_xdp_get_buff_len(ctx);
	int offset = lapis_v6_offset(data, end, frame_len, 0);
	if (offset <= 0 || offset > 64) return 0;
	__u32 z = 0;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return pass_unmetered(x, c);
	window_enter(e, x);
	lazy_reset(x->bank, x->ep, x->gen_id);
	struct pc_bank *pb = pcb_get(x->bank);
	int act = guard_ipv6_body(ctx, x, c, pb, (unsigned)offset, frame_len);
	window_leave(e, x->bank);
	return act;
}

static __always_inline int guard_ipv6_body(struct xdp_md *ctx, struct pctx *x,
                                           const struct lapis_cfg *c,
                                           struct pc_bank *pb,
                                           unsigned offset, __u32 bytes)
{
	__u32 off = offset & 0x7fU;
	if (off == 0 || off > 64) return 0;
	struct lapis_v6 *p = &x->v6;
	int deny_why = -1;
	int rc = parse_v6_xdp(ctx, off, bytes >= off ? bytes - off : 0, 0, x);
	if (rc) { deny_why = rc == -2 ? W_DROP_IPV6_EXT : W_DROP_MALFORMED; goto deny; }
	int nd = !p->nonfirst && p->key.proto == 58 && p->icmp_type >= 133 && p->icmp_type <= 137;
	int mld = !p->nonfirst && p->key.proto == 58 && ((p->icmp_type >= 130 && p->icmp_type <= 132) || p->icmp_type == 143);
	int multicast = p->key.dst[0] == 0xff;
	void *scope = host_scope();
	const struct lapis_local_scope *metadata = host_scope_metadata(scope);
	if (!metadata || metadata->ifindex != c->outside_if) scope = 0;
	/* RFC 4291 / RFC 4861 s.4.1 / RFC 3590 s.4: unspecified :: permitted for DAD NS (135),
	 * Router Solicitation (133), and MLD Report (131/143) during DAD; loopback ::1 is never valid. */
	int unspec_ok = !p->key.src[15] &&
	                ((nd && p->icmp_type == 135 && v6_solicited_node_mcast(p->key.dst)) ||
	                 (nd && p->icmp_type == 133 && multicast) ||
	                 (mld && (p->icmp_type == 131 || p->icmp_type == 143) && multicast));
	if (v6_unspec_or_loopback(p->key.dst) || p->key.src[0] == 0xff ||
	    local_v6(scope, p->key.src) ||
	    (v6_unspec_or_loopback(p->key.src) && !unspec_ok)) {
		deny_why = W_DROP_SPOOF;
		goto deny;
	}
	int local = c->topology == TOPOLOGY_INLINE && !multicast;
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
	int link_local_nd = nd && p->key.src[0] == 0xfe && (p->key.src[1] & 0xc0) == 0x80;
	if (!link_local_nd && v6_source_blocked(p->key.src, x->now)) {
		deny_why = W_DROP_BLOCKED; goto deny;
	}
	x->special = SP_IPV6;
	/* A01-7: Map IPv6 transport class accurately (TCP->C_TCP, ICMPv6->C_ICMP, else C_UDP). */
	x->cls = p->key.proto == 6 ? C_TCP : (p->key.proto == 58 ? C_ICMP : C_UDP);
	x->v6_level = LV_IPV6_L4;
	if (nd || mld) {
		/* RFC 6980 s.5 forbids Fragment Header on ND; LAPIS applies the same policy to MLD. */
		if (p->fragmented || (p->v6_flags & LAPIS_V6_F_FRAG_HDR)) { deny_why = W_DROP_FRAG; goto deny; }
		if (p->key.l4[1] || p->icmp_type == 137) { deny_why = W_DROP_ICMPT; goto deny; }
		if (p->v6_flags & LAPIS_V6_F_ND_BAD_OPT) { deny_why = W_DROP_MALFORMED; goto deny; }
		if (nd && ((p->icmp_type == 134 && p->available < 16) ||
		           (p->icmp_type >= 135 && p->available < 24))) { deny_why = W_DROP_MALFORMED; goto deny; }
		/* RFC 4861 s.4.3: DAD NS from :: MUST NOT include Source Link-Layer Address option. */
		if ((p->icmp_type == 135 || p->icmp_type == 133) && v6_unspec_or_loopback(p->key.src) &&
		    (p->v6_flags & LAPIS_V6_F_ND_HAS_SLLAO)) { deny_why = W_DROP_SPOOF; goto deny; }
		/* RFC 4861 s.7.1 forbids multicast targets and solicited multicast NAs. */
		if (p->nd_target_multicast || (p->icmp_type == 136 && multicast && (p->key.l4[4] & 0x40))) {
			deny_why = W_DROP_ICMPT;
			goto deny;
		}
		if (nd && p->hop != 255) { deny_why = W_DROP_SPOOF; goto deny; }
		/* Router Advertisement must originate from link-local & known gateway MAC (RFC 4861 / RFC 6105). */
		if (p->icmp_type == 134) {
			if (p->key.src[0] != 0xfe || (p->key.src[1] & 0xc0) != 0x80) {
				deny_why = W_DROP_SPOOF;
				goto deny;
			}
			if (scope && metadata && mac64(metadata->gateway_mac)) {
				/* AUD-24: Read L2 src MAC via dynptr and fail-closed on non-linear/short xdp.frags. */
				struct bpf_dynptr ra_dp;
				const unsigned char *ra_eth = 0;
				if (!bpf_dynptr_from_xdp(ctx, 0, &ra_dp))
					ra_eth = bpf_dynptr_slice(&ra_dp, 0, x->acl_dyn_buf, 12);
				if (!ra_eth || mac64(ra_eth + 6) != mac64(metadata->gateway_mac)) {
					deny_why = W_DROP_SPOOF;
					goto deny;
				}
			} else if (c->topology == TOPOLOGY_INLINE && (c->flags & F_ENFORCE)) {
				/* AUD-RA-01: In inline router mode the DUT itself is the gateway (gateway_mac==0);
				 * drop untrusted ingress RAs on outside_if fail-closed per RFC 6105. */
				deny_why = W_DROP_SPOOF;
				goto deny;
			}
		}
		if (mld) {
			if ((p->v6_flags & LAPIS_V6_F_HBH_SEEN) && v6_mld_router_alert(ctx, off, x))
				p->v6_flags |= LAPIS_V6_F_ROUTER_ALERT;
			if ((p->icmp_type >= 130 && p->icmp_type <= 132 && p->available < 24) ||
			    (p->icmp_type == 143 && p->available < 8)) {
				deny_why = W_DROP_MALFORMED;
				goto deny;
			}
			int mld_src_ll = (p->key.src[0] == 0xfe && (p->key.src[1] & 0xc0) == 0x80);
			int mld_src_unspec = v6_unspec_or_loopback(p->key.src) && !p->key.src[15] &&
			                     (p->icmp_type == 131 || p->icmp_type == 143);
			if (!(c->flags & F_IPV6_MULTICAST) || p->hop != 1 || (!mld_src_ll && !mld_src_unspec) ||
			    (p->icmp_type == 143 && !v6_mldv2_report_dst(p->key.dst)) ||
			    !(p->v6_flags & LAPIS_V6_F_HBH_SEEN) || !(p->v6_flags & LAPIS_V6_F_ROUTER_ALERT)) {
				deny_why = W_DROP_ICMPT;
				goto deny;
			}
		}
		x->cls = C_ICMP;
		x->v6_level = LV_IPV6_CTRL;
	} else if (!p->nonfirst && p->key.proto == 58 && p->icmp_type == 2) {
		if (p->fragmented || (p->v6_flags & LAPIS_V6_F_FRAG_HDR) || !local || !valid_ptb(ctx, off, x)) { deny_why = W_DROP_ICMPT; goto deny; }
		x->cls = C_ICMP;
		x->v6_level = LV_IPV6_PTB;
	} else if (!p->nonfirst && p->key.proto == 58 &&
	           (p->icmp_type == 1 || p->icmp_type == 3 || p->icmp_type == 4)) {
		/* A12-3: Validate ICMPv6 Dest Unreachable / Time Exceeded / Param Problem against quoted flow. */
		if (p->fragmented || (p->v6_flags & LAPIS_V6_F_FRAG_HDR) || !local || !valid_v6_icmp_err(ctx, off, x)) { deny_why = W_DROP_ICMPT; goto deny; }
		x->cls = C_ICMP;
		x->v6_level = LV_IPV6_PTB;
		x->ver = 1;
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
			if (p->key.proto == 6)
				v6_mark_host_verified(p->key.src, c, x->now);
			else if (p->key.proto == 58 && p->icmp_type == 129)
				x->proof = PROOF_ECHO;
		} else if (((p->key.proto == 6 && (p->tcp_flags & 0x02) && !(p->tcp_flags & 0x10)) ||
		            (p->key.proto == 17 && !v6_is_refl_or_dns_resp_sport(p, c)) ||
		            (p->key.proto == 58 && p->icmp_type == 128 && !p->key.l4[1])) &&
		           v6_host_verified(p->key.src, x->now)) {
			x->host_ver = 1;
		}
	}
	/* ML-AUD-05 / AUD-S31-V6HOSTVER: Record pre-action verified IPv6 counter before budget checks
	 * so verified flows and proven IPv6 hosts are never misclassified as unverified flood volume. */
	if (pb && (x->ver || x->host_ver)) pb->v6_ver_pkts++;
	int source_reason = v6_source_budget(x, c);
	if (source_reason) { deny_why = source_reason; goto deny; }
	int reason = pk_budget(x, c);
	if (reason) { deny_why = reason; goto deny; }
	v6_count_offered(pb, bytes);
	if (pb) pb->v6_pass_pkts++;
	cnt_why(C_N, W_PASS_BUDGET);
	return XDP_PASS;
deny:
	return v6_deny(x, pb, c, bytes, deny_why);
}

#endif

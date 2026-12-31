/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* TCP forward guard, RST-cookie challenge, CPS limiter, admission, and reverse state machine. */
#ifndef LAPIS_PATH_PROTO_TCP_H
#define LAPIS_PATH_PROTO_TCP_H

#include "proto/common.h"
#include "proto/arp.h"

static __always_inline struct hs_key inbound_tcp_key(const struct pkt *p)
{
	return (struct hs_key){.cip = p->src, .sip = p->dst, .cport = p->sport, .sport = p->dport};
}

static __always_inline int is_mgmt_tuple(const struct pctx *x, const struct lapis_cfg *c)
{
	return x && c && c->mgmt.limit.T_ns && x->cls == C_TCP && !x->p.is_frag &&
	       x->p.src == c->mgmt.src && x->p.dst == c->mgmt.dst && x->p.dport == c->mgmt.port;
}

static __always_inline int mgmt_outbound_active(const struct pctx *x)
{
	struct hs_key key = inbound_tcp_key(&x->p);
	struct hs_ent *hs = bpf_map_lookup_elem(&tcp_hs, &key);
	__u64 state = hs ? L_READ_ONCE(hs->exp_ns) : 0;
	if ((state & HS_ACTIVE_BIT) && !(state & HS_TRANSIENT) && x->now < (state & ~HS_ACTIVE_BIT))
		return 1;
	struct flow_ent *flow = bpf_map_lookup_elem(&tcp_flow, &key);
	__u64 evidence = flow ? L_READ_ONCE(flow->exp_ns) : 0;
	return (evidence & FLOW_ACTIVE_BIT) && x->now < (evidence & FLOW_DEADLINE_MASK);
}

static __noinline void classify_management(struct pctx *x, const struct lapis_cfg *c)
{
	if (!is_mgmt_tuple(x, c)) return;
	__u8 flags = x->p.tcpflags;
	if ((flags & 0x17) == 0x02) {
		if (mgmt_outbound_active(x)) return;
		struct mode_s *ms = mode_get(x->policy_slot, C_TCP);
		if (x->ver || x->stale || (ms && ms->mode != M_NORMAL))
			x->mgmt = 1;
		return;
	}
	if ((flags & 0x16) != 0x10) return;
	if (x->proof == PROOF_TCP) {
		x->mgmt = 1;
		return;
	}
	struct hs_key key = inbound_tcp_key(&x->p);
	struct flow_ent *flow = bpf_map_lookup_elem(&tcp_flow, &key);
	__u64 evidence = flow ? L_READ_ONCE(flow->exp_ns) : 0;
	if ((evidence & FLOW_PASSIVE_BIT) && x->now < (evidence & FLOW_DEADLINE_MASK)) {
		x->mgmt = 1;
		x->ver = 1;
	}
}

static __noinline int g_tcp(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	__u8 f = p->tcpflags;
	struct pc_bank *pb = pcb_get(x->bank);
	if ((f & 0x12) == 0x02) {
		if (!x->ver && pb) pb->try_[C_TCP]++;
		return 0;
	}
	if ((f & 0x17) != 0x10)
		return 0;
	struct hs_key k = inbound_tcp_key(p);
	struct hs_ent *e = bpf_map_lookup_elem(&tcp_hs, &k);
	if (!e) return 0;
	__u64 exp = L_READ_ONCE(e->exp_ns);
	if ((exp & (HS_ACTIVE_BIT | HS_TRANSIENT)) || exp <= x->now)
		return 0;
	/* A15-6: Acquire barrier between exp_ns and seq/client_next + seqlock re-check on ARM64. */
	L_BARRIER(e->exp_ns);
	__u32 hs_seq = L_READ_ONCE(e->seq);
	__u32 hs_cnext = L_READ_ONCE(e->client_next);
	L_BARRIER(e->exp_ns);
	if (L_READ_ONCE(e->exp_ns) != exp)
		return 0;
	/* Exact 3WHS seq/ack verification prevents off-path blind ACK spoofing. */
	if (p->ack == hs_seq + 1U && p->seq == hs_cnext) {
		if (exp >= TTL_STATE_NS) {
			__u64 synack_ts = exp - TTL_STATE_NS;
			if (x->now >= synack_ts)
				lat_hist_record_us((x->now - synack_ts) / 1000ULL);
		}
		peek_proof(x, PROOF_TCP, exp);
		if (pb) pb->hs_ack_matched++;
	}
	return 0;
}

/* A01-1 & A12-1: RFC 5961 window & flag validation before granting x->ver = 1. */
static __noinline void host_tcp_tier1(struct xdp_md *ctx, struct pctx *x)
{
	if (!ctx || !x || x->ver || x->p.is_frag || !(x->p.tcpflags & 0x10)) return;
	const struct pkt *p = &x->p;
	struct bpf_sock_tuple tuple = {.ipv4 = {
		.saddr = p->src, .daddr = p->dst, .sport = bpf_htons(p->sport), .dport = bpf_htons(p->dport),
	}};
	struct bpf_sock *sk = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4),
	                                         (__u64)BPF_F_CURRENT_NETNS, 0);
	if (!sk) return;
	__u32 state = sk->state;
	__u8 flags = p->tcpflags & 0x17;
	int accept = 0;
	if (state == BPF_TCP_ESTABLISHED) {
		/* Reject RST|ACK (0x14) and SYN|ACK (0x12); require RFC 5961 ACK & RCV windows. */
		if ((flags & 0x16) == 0x10) {
			struct tcp_sock *tcp = bpf_skc_to_tcp_sock(sk);
			if (tcp) {
				__u32 snd_nxt = tcp->snd_nxt;
				__u32 rcv_nxt = tcp->rcv_nxt;
				__u32 wnd = tcp->rcv_wnd;
				if (wnd < 65535U) wnd = 65535U;
				int ack_ok = (__u32)(snd_nxt - p->ack) <= (16U << 20);
				int seq_ok = (__u32)(p->seq - rcv_nxt) <= wnd ||
				             (__u32)(rcv_nxt - p->seq) <= wnd;
				accept = ack_ok && seq_ok;
			}
		}
	} else if (state == BPF_TCP_SYN_SENT && flags == 0x12) {
		struct tcp_sock *tcp = bpf_skc_to_tcp_sock(sk);
		if (tcp)
			accept = (__s32)(p->ack - (tcp->snd_una + 1)) >= 0 &&
			         (__s32)(tcp->snd_nxt - p->ack) >= 0;
	} else if (state == BPF_TCP_LISTEN && flags == 0x10) {
		__u64 off = p->l3_off, ihl = p->ihl;
		if (off <= 22 && ihl <= 60) {
			asm volatile("" : "+r"(off), "+r"(ihl));
			if ((off == 14 || off == 18 || off == 22) && ihl >= 20) {
				void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
				void *ip = data + off;
				asm volatile("" : "+r"(ip));
				if (ip + 20 <= end) {
					struct tcphdr *tcp = ip + ihl;
					asm volatile("" : "+r"(tcp));
					if ((void *)(tcp + 1) <= end)
						accept = bpf_tcp_check_syncookie(sk, ip, 20, tcp, sizeof(*tcp)) == 0;
				}
			}
		}
	}
	bpf_sk_release(sk);
	if (accept) x->ver = 1;
}

static __always_inline void revoke_tcp_flow(const struct hs_key *key)
{
	struct flow_ent *flow = bpf_map_lookup_elem(&tcp_flow, key);
	if (flow) __sync_lock_test_and_set(&flow->exp_ns, 0);
}

static __always_inline int finish_handshake(struct hs_ent *entry, const struct hs_key *key, __u64 publish)
{
	if (__sync_val_compare_and_swap(&entry->exp_ns, HS_BUSY_BIT, publish) == HS_BUSY_BIT) return 1;
	revoke_tcp_flow(key);
	L_WRITE_ONCE(entry->exp_ns, 0);
	return 0;
}

static __always_inline void publish_tcp_flow(const struct hs_key *key, __u64 now, __u64 value)
{
	struct flow_ent flow = {.exp_ns = value};
	long rc = bpf_map_update_elem(&tcp_flow, key, &flow, BPF_NOEXIST);
	if (rc == -EEXIST) {
		struct flow_ent *current = bpf_map_lookup_elem(&tcp_flow, key);
		if (current) {
			__u64 old = L_READ_ONCE(current->exp_ns);
			if (!flow_live(old, now))
				__sync_val_compare_and_swap(&current->exp_ns, old, value);
		}
	} else if (rc) {
		cnt_why(C_TCP, W_FAILOPEN_FULL);
	}
}

static __noinline int admit_tcp(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	struct hs_key k = inbound_tcp_key(p);
	struct hs_ent *e = bpf_map_lookup_elem(&tcp_hs, &k);
	__u64 exp = x->proof_exp;
	if (!e || (exp & (HS_ACTIVE_BIT | HS_TRANSIENT)) || x->now >= exp ||
	    __sync_val_compare_and_swap(&e->exp_ns, exp, HS_BUSY_BIT) != exp)
		return 0;
	__u32 hs_seq = L_READ_ONCE(e->seq);
	__u32 hs_cnext = L_READ_ONCE(e->client_next);
	if (p->ack != hs_seq + 1U || p->seq != hs_cnext) {
		finish_handshake(e, &k, exp);
		return 0;
	}
	publish_tcp_flow(&k, x->now, (x->now + (__u64)c->flow_idle_s * L_NS) | FLOW_PASSIVE_BIT);
	if (!finish_handshake(e, &k, 0)) return 0;
	struct skey vk = lapis_tcp_grant_key(p->src, p->dst, p->dport);
	/* A15-8: Zero-initialize entire struct verified_ent (including pad/pad2) before map update. */
	struct verified_ent ve;
	__builtin_memset(&ve, 0, sizeof(ve));
	ve.exp_ns = x->now + (__u64)c->ttl_ver_s * L_NS;
	__builtin_memcpy(ve.mac, p->smac, 6);
	__u64 refresh_at = x->now + (((__u64)c->ttl_ver_s * L_NS) >> 1);
	int grant = store_or_refresh_grant(&verified, &vk, x->now, refresh_at, &ve);
	if (grant < 0) cnt_why(C_TCP, W_FAILOPEN_FULL);
	else if (grant) mark_mac_known(p->smac, p->src, ve.exp_ns, c->seed);
	/* W2-02: return-path proven host earns bounded cross-class verified_host entry. */
	mark_host_verified(p->src, PROOF_TCP, x->now, c->micro_ver_host_ttl_s ? c->micro_ver_host_ttl_s : c->ttl_ver_s);
	bpf_map_delete_elem(&chal_grants, &vk);
	bpf_map_delete_elem(&chal_verified, &vk);
	return 1;
}

static __always_inline __u16 csum_fold32(__u32 s)
{
	s = (s & 0xFFFF) + (s >> 16);
	s = (s & 0xFFFF) + (s >> 16);
	return (__u16)~s;
}

static __always_inline int gcra_peek(const __u64 *tat, __u64 now, __u64 tau)
{
	__u64 old = L_READ_ONCE(*tat);
	return !(old > now && old - now > tau);
}

static __noinline int challenge_classified_ok(const struct pctx *x, const struct lapis_cfg *c)
{
	const __u32 half = LAPIS_UNV_BUD / 2;
	/* AUD-S13-CHALORD: Peek per-/24 prefix bucket read-only BEFORE mutating per-IP bucket
	 * so saturated spoofed /24 floods (~166 kpps) do not poison unrelated benign IPs'
	 * per-IP buckets in METER_OFF_CHAL[0..half-1] via hash collisions (~40x lower load),
	 * while still bounding any single noisy IP inside a shared /24 before spending /24 credit. */
	__u32 prefix = x->p.src & bpf_htonl(0xFFFFFF00U);
	__u32 pfx_idx = METER_OFF_CHAL + half + (idx_src_cfg(c, prefix, C_TCP, 48) & (half - 1));
	__u64 *pfx_tat = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &pfx_idx));
	__u64 interval = c->chal.T_ns * 16;
	if (interval < L_NS / 16) interval = L_NS / 16;
	__u64 burst = 7 * interval;
	if (c->chal.T_ns && burst > c->chal.tau_ns) burst = c->chal.tau_ns;
	if (!pfx_tat || !gcra_peek(pfx_tat, x->now, burst)) return 0;
	__u32 idx = METER_OFF_CHAL + (idx_src_cfg(c, x->key.id, C_TCP, 48) & (half - 1));
	__u64 *tat = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &idx));
	if (!tat || !gres(gcra_cas(tat, x->now, L_NS / 4, L_NS / 4), 0, C_TCP)) return 0;
	return gres(gcra_cas(pfx_tat, x->now, interval, burst), 0, C_TCP);
}

L_GLOBAL int tcp_challenge_l2_ok(struct xdp_md *ctx, __u32 l3, __u32 pkt_len)
{
	if (!ctx) return 0;
	/* A19-2 & A01-8: Reject multi-frag xdp.frags buffers before bpf_xdp_adjust_tail,
	 * and never reflect broadcast/multicast DST or SRC MACs. */
	__u8 *eth0 = (void *)(long)ctx->data, *end0 = (void *)(long)ctx->data_end;
	if (eth0 + 14 > end0 || (__u32)(end0 - eth0) != pkt_len) return 0;
	if ((eth0[0] & 1) || (eth0[6] & 1)) return 0;
	/* Do not reflect MPLS-encapsulated SYNs (l3_off 18/22 can be 1-2 MPLS LSEs). */
	__u16 eth_type0 = rd16(eth0 + 12);
	if (l3 == 14) {
		return eth_type0 == 0x0800U;
	} else if (l3 == 18) {
		return eth0 + 18 <= end0 && lapis_vlan_ethertype(eth_type0) && rd16(eth0 + 16) == 0x0800U;
	} else if (l3 == 22) {
		return eth0 + 22 <= end0 && lapis_vlan_ethertype(eth_type0) &&
		       lapis_vlan_ethertype(rd16(eth0 + 16)) && rd16(eth0 + 20) == 0x0800U;
	}
	return 0;
}

L_GLOBAL int tcp_challenge(struct xdp_md *ctx, struct pctx *x, const struct lapis_cfg *c)
{
	if (!ctx || !x || !c) return 0;
	if ((c->flags & (F_ENFORCE | F_CHALLENGE)) != (F_ENFORCE | F_CHALLENGE) ||
	    !(c->secret[0][0] | c->secret[0][1])) return 0;
	struct mode_s *ms = mode_get(x->policy_slot, C_TCP);
	if (!ms || (ms->mode != M_ATTACK && !x->stale)) return 0;
	__u32 l3 = x->p.l3_off;
	if ((l3 != 14 && l3 != 18 && l3 != 22) || x->p.ihl < 20 || x->p.ihl > 60 ||
	    x->p.is_frag || x->p.ip_pl < x->p.tcp_hlen) return 0;
	if (!tcp_challenge_l2_ok(ctx, l3, x->p.len)) return 0;
	/* A12-4: Do not challenge simultaneous-open or active outbound TCP handshakes. */
	if (mgmt_outbound_active(x)) return 0;
	/* C1-P0-1: Peek global LV_CHAL read-only before mutating per-source METER_OFF_CHAL. */
	if (!slice_peek_ok(x, c, LV_CHAL, C_TCP)) return 0;
	if (!challenge_classified_ok(x, c)) return 0;
	if (!slice_ok(x, c, LV_CHAL, C_TCP)) return 0;

	__u32 ack = challenge_cookie(c, &x->p, x->now / CHAL_BUCKET_NS);
	__u32 syn_span = 1U + (__u32)(x->p.ip_pl - x->p.tcp_hlen);
	if ((__u32)(ack - (x->p.seq + 1U)) < syn_span) return 0;
	__u32 frame_len = l3 + 40 < 60 ? 60 : l3 + 40;
	int delta = (int)frame_len - (int)x->p.len;
	if (delta && bpf_xdp_adjust_tail(ctx, delta)) return 0;
	__u8 *eth = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	if (eth + 14 > end) return XDP_DROP;
	__u64 l3_64 = l3;
	asm volatile("" : "+r"(l3_64));
	if (l3_64 > 22ULL) return XDP_DROP;
	__u8 *ip = eth + l3_64;
	asm volatile("" : "+r"(ip));
	if (ip + 40 > end) return XDP_DROP;
	if (l3 == 14) {
		if (ip + 46 > end) return XDP_DROP;
		__builtin_memset(ip + 40, 0, 6);
	} else if (l3 == 18) {
		if (ip + 42 > end) return XDP_DROP;
		__builtin_memset(ip + 40, 0, 2);
	}
	__u8 *tcp = ip + 20;
	__u8 mac[6];
	__builtin_memcpy(mac, eth, 6);
	__builtin_memcpy(eth, eth + 6, 6);
	__builtin_memcpy(eth + 6, mac, 6);
	ip[0] = 0x45; ip[1] = 0; ip[2] = 0; ip[3] = 40;
	/* A12-9: Set IPv4 DF=1 (0x4000, RFC 6864) on challenge SYN-ACK. */
	ip[4] = ip[5] = 0; ip[6] = 0x40; ip[7] = 0;
	ip[8] = 64; ip[9] = 6; ip[10] = ip[11] = 0;
	__builtin_memcpy(ip + 12, &x->p.dst, 4);
	__builtin_memcpy(ip + 16, &x->p.src, 4);
	tcp[0] = (__u8)(x->p.dport >> 8); tcp[1] = (__u8)x->p.dport;
	tcp[2] = (__u8)(x->p.sport >> 8); tcp[3] = (__u8)x->p.sport;
	tcp[4] = tcp[5] = tcp[6] = tcp[7] = 0;
	tcp[8] = ack >> 24; tcp[9] = ack >> 16; tcp[10] = ack >> 8; tcp[11] = ack;
	tcp[12] = 0x50; tcp[13] = 0x12; tcp[14] = 4; tcp[15] = 0;
	tcp[16] = tcp[17] = 0; tcp[18] = tcp[19] = 0;
	__u32 sum = 0;
#pragma unroll
	for (int i = 0; i < 10; i++) sum += rd16(ip + 2 * i);
	__u16 check = csum_fold32(sum);
	ip[10] = check >> 8; ip[11] = check;
	sum = rd16(ip + 12) + rd16(ip + 14) + rd16(ip + 16) + rd16(ip + 18) + 6 + 20;
#pragma unroll
	for (int i = 0; i < 10; i++) sum += rd16(tcp + 2 * i);
	check = csum_fold32(sum);
	tcp[16] = check >> 8; tcp[17] = check;
	cnt_why(C_TCP, W_CHALLENGE_TX);
	return XDP_TX;
}

static __noinline int tcp_rst_peek(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || (c->flags & (F_ENFORCE | F_CHALLENGE)) != (F_ENFORCE | F_CHALLENGE) ||
	    !(c->secret[0][0] | c->secret[0][1]) || x->p.is_frag || x->p.tcpflags != 0x04)
		return 0;
	__u64 bucket = x->now / CHAL_BUCKET_NS;
	int matched = 0;
	if (x->p.seq == challenge_cookie_key(c->secret[0], &x->p, bucket)) {
		matched = 1;
	} else if (bucket && x->p.seq == challenge_cookie_key(c->secret[0], &x->p, bucket - 1)) {
		bucket--;
		matched = 1;
	} else if (c->secret[1][0] | c->secret[1][1]) {
		/* A17-3: Dual-secret rotation grace window using previous secret[1]. */
		if (x->p.seq == challenge_cookie_key(c->secret[1], &x->p, bucket)) {
			matched = 1;
		} else if (bucket && x->p.seq == challenge_cookie_key(c->secret[1], &x->p, bucket - 1)) {
			bucket--;
			matched = 1;
		}
	}
	if (!matched) return 0;
	/* Reject already-consumed challenge RST BEFORE spending LV_PROOF or setting x->ver = 1. */
	struct chal_replay_key replay = {.tuple = inbound_tcp_key(&x->p), .bucket = bucket};
	if (bpf_map_lookup_elem(&chal_consumed, &replay)) return 0;
	int mgmt_tuple = is_mgmt_tuple(x, c) && !mgmt_outbound_active(x);
	if (!mgmt_tuple && !slice_ok(x, c, LV_PROOF, C_TCP)) return 0;
	x->challenge_bucket = bucket;
	x->ver = 1;
	if (mgmt_tuple) x->mgmt = 1;
	return 1;
}

static __noinline void tcp_rst_admit(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return;
	struct chal_replay_key replay = {.tuple = inbound_tcp_key(&x->p), .bucket = x->challenge_bucket};
	__u8 consumed = 1;
	long rc = bpf_map_update_elem(&chal_consumed, &replay, &consumed, BPF_NOEXIST);
	if (rc) {
		if (rc != -EEXIST) cnt_why(C_TCP, W_FAILOPEN_FULL);
		return;
	}
	struct skey key = lapis_tcp_grant_key(x->p.src, x->p.dst, x->p.dport);
	__u32 ttl = c->ttl_ver_s < 30 ? c->ttl_ver_s : 30;
	/* A15-8: Zero-initialize entire struct verified_ent (including pad/pad2) before map update. */
	struct verified_ent grant;
	__builtin_memset(&grant, 0, sizeof(grant));
	grant.exp_ns = x->now + (__u64)ttl * L_NS;
	__builtin_memcpy(grant.mac, x->p.smac, 6);
	int stored = store_grant(&chal_grants, &key, x->now, &grant);
	if (stored < 0) cnt_why(C_TCP, W_FAILOPEN_FULL);
	else if (stored) cnt_why(C_TCP, W_CHALLENGE_OK);
}

static __always_inline void ver_syn_abuse(struct pctx *x, const struct lapis_cfg *c)
{
	struct pc_bank *pb = pcb_get(x->bank);
	if (pb) {
		if (pb->off_ver[C_TCP]) pb->off_ver[C_TCP]--;
		pb->off_unver[C_TCP]++;
		pb->try_[C_TCP]++;
	}
	if (!x->skip_sketch) ss_update_cfg(x->bank, C_TCP, x->key.id, c);
}

static __noinline int tcp_cps_ok(const struct pctx *x, const struct lapis_cfg *c)
{
	int rule = lapis_cps_index(c, lapis_cps_key(x->p.dst, x->p.dport));
	if (rule < 0 && x->p.dst) rule = lapis_cps_index(c, lapis_cps_key(0, x->p.dport));
	if (rule < 0 || (__u32)rule >= LAPIS_TCP_CPS_RULES) return 1;
	if (x->p.first_frag && !x->p.tcp_hlen) return 0;
	__u32 idx = METER_OFF_TCP_CPS + x->policy_slot * LAPIS_TCP_CPS_RULES + (__u32)rule;
	__u64 *tat = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &idx));
	const struct gcra_p *limit = &c->tcp_cps[rule].limit;
	return tat && gres(gcra_cas(tat, x->now, limit->T_ns, limit->tau_ns), 0, C_TCP) == 1;
}

static __always_inline void complete_active_tcp(const struct pkt *p, const struct hs_key *key,
                                                __u64 now, __u64 idle, __u32 vh_ttl)
{
	if ((p->tcpflags & 0x17) != 0x10) return;
	struct hs_ent *pending = bpf_map_lookup_elem(&tcp_hs, key);
	__u64 state = pending ? L_READ_ONCE(pending->exp_ns) : 0;
	if (!(state & HS_ACTIVE_BIT) || (state & HS_TRANSIENT) || now >= (state & ~HS_ACTIVE_BIT)) return;
	if (__sync_val_compare_and_swap(&pending->exp_ns, state, HS_BUSY_BIT) != state) return;
	__u32 first = L_READ_ONCE(pending->seq) + 1;
	if (p->seq - first > L_READ_ONCE(pending->client_next) - first) {
		finish_handshake(pending, key, state);
		return;
	}
	publish_tcp_flow(key, now, (now + idle) | FLOW_ACTIVE_BIT);
	if (!finish_handshake(pending, key, 0)) return;
	mark_host_verified(p->dst, PROOF_TCP, now, vh_ttl);
}

static __noinline void record_handshake(const struct hs_key *key, const struct hs_ent *value)
{
	struct hs_ent *entry = bpf_map_lookup_elem(&tcp_hs, key);
	if (!entry) {
		struct hs_ent initial = {.exp_ns = HS_BUSY_BIT};
		long rc = bpf_map_update_elem(&tcp_hs, key, &initial, BPF_NOEXIST);
		entry = bpf_map_lookup_elem(&tcp_hs, key);
		if (!entry) { cnt_why(C_TCP, W_FAILOPEN_FULL); return; }
		if (!rc) goto publish;
	}
	__u64 old = L_READ_ONCE(entry->exp_ns);
	if (old & HS_TRANSIENT) return;
	if ((old ^ value->exp_ns) >> 63 == 0 && old >= value->exp_ns) return;
	if (__sync_val_compare_and_swap(&entry->exp_ns, old, HS_BUSY_BIT) != old) return;
publish:
	if (value->exp_ns & HS_ACTIVE_BIT) revoke_tcp_flow(key);
	L_WRITE_ONCE(entry->seq, value->seq);
	L_WRITE_ONCE(entry->client_next, value->client_next);
	finish_handshake(entry, key, value->exp_ns);
}

static __noinline void reset_tcp(const struct hs_key *key)
{
	struct hs_ent *entry = bpf_map_lookup_elem(&tcp_hs, key);
	if (entry) {
#pragma unroll
		for (unsigned i = 0; i < 4; i++) {
			__u64 old = L_READ_ONCE(entry->exp_ns);
			__u64 reset = old & HS_BUSY_BIT ? HS_BUSY_BIT | HS_CANCEL_BIT : 0;
			if (old == reset || __sync_val_compare_and_swap(&entry->exp_ns, old, reset) == old) break;
		}
	}
	revoke_tcp_flow(key);
}

/* AUD-S1-RSTDRAIN: On egress RST, cancel any pending handshake immediately and clamp an
 * already-live established flow to a short non-refreshable drain window (FLOW_RST_DRAIN_NS)
 * so in-flight high-BDP TCP teardown packets do not trigger false drops / M_SUSPECT while
 * closed-port RSTs still never mint a flow (A01-2). */
static __noinline void drain_tcp_on_rst(const struct hs_key *key, __u64 now)
{
	struct hs_ent *entry = bpf_map_lookup_elem(&tcp_hs, key);
	if (entry) {
#pragma unroll
		for (unsigned i = 0; i < 4; i++) {
			__u64 old = L_READ_ONCE(entry->exp_ns);
			__u64 reset = old & HS_BUSY_BIT ? HS_BUSY_BIT | HS_CANCEL_BIT : 0;
			if (old == reset || __sync_val_compare_and_swap(&entry->exp_ns, old, reset) == old) break;
		}
	}
	struct flow_ent *flow = bpf_map_lookup_elem(&tcp_flow, key);
	if (!flow) return;
#pragma unroll
	for (int i = 0; i < 3; i++) {
		__u64 old = L_READ_ONCE(flow->exp_ns);
		if (!flow_live(old, now)) {
			if (old) __sync_val_compare_and_swap(&flow->exp_ns, old, 0);
			return;
		}
		__u64 deadline = old & FLOW_DEADLINE_MASK;
		if (deadline > now + FLOW_RST_DRAIN_NS)
			deadline = now + FLOW_RST_DRAIN_NS;
		__u64 closing = deadline | (old & FLOW_PROOF_MASK) | FLOW_CLOSING_BIT;
		if (old == closing || __sync_val_compare_and_swap(&flow->exp_ns, old, closing) == old)
			return;
	}
}

#endif

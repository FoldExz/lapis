/* Packet path (path A). Order is binding (spec 5, amended):
 *   parse -> scope -> classify -> OFFERED (pre-action counters, HLL, model-A counters)
 *   -> S1 sanity -> S2 blocked/verified (+ unverified telemetry) -> S3 guard -> S4 budgets -> PASS
 * Global (non-static) __noinline functions are verified once each by the kernel verifier. */
#ifndef LAPIS_PKTPATH_H
#define LAPIS_PKTPATH_H
#include "maps.h"
#include "lapis_prim.h"
#include "lapis_parse.h"

#define TTL_STATE_NS (5ULL * L_NS)      /* handshake / DNS / echo pairing lifetime */
#define ASSOC_TTL_NS (120ULL * L_NS)    /* RFC 4787 REQ-5: UDP mapping timer >= 2 minutes */

enum { DIR_FWD = 0, DIR_REV = 1 };
enum { SP_NONE = 0, SP_DONE, SP_ICMPERR };

struct pctx {
	struct pkt p;
	__u64 now, ws;
	__u32 ep, bank, cls, dir;
	__u8  ver, ver_ent, prob, special;
	__u8  dnsmatch, stale, chal, flow;  /* stale: timer stopped rotating (audit X3); chal: ver came from chal_verified only; flow: ver came from tcp_flow */
	struct skey key;
};

/* ---------------------------------------------------------------- small helpers */
static __always_inline struct lapis_cfg *cfg_active(void)
{
	__u32 z = 0, *i = bpf_map_lookup_elem(&cfg_idx, &z);
	if (!i) return 0;
	__u32 k = *i & 1;
	return bpf_map_lookup_elem(&cfg, &k);
}

static __always_inline __u64 mac64(const __u8 *m)
{
	return ((__u64)m[0] << 40) | ((__u64)m[1] << 32) | ((__u64)m[2] << 24) |
	       ((__u64)m[3] << 16) | ((__u64)m[4] << 8) | m[5];
}

static __always_inline void cnt_why(__u32 cls, __u32 why)
{
	__u32 z = 0;
	struct why_s *w = bpf_map_lookup_elem(&why_cnt, &z);
	if (!w || cls > C_N || why >= W_N)
		return;
	__u64 *dst;
	switch (cls) {
	case C_ARP:  dst = &w->c[0 * W_N]; break;
	case C_ICMP: dst = &w->c[1 * W_N]; break;
	case C_TCP:  dst = &w->c[2 * W_N]; break;
	case C_UDP:  dst = &w->c[3 * W_N]; break;
	case C_DNS:  dst = &w->c[4 * W_N]; break;
	default:     dst = &w->c[5 * W_N]; break;
	}
	dst[why]++;
}

static __always_inline struct pc_bank *pcb_get(__u32 bank)
{
	__u32 b = bank & 1;
	return bpf_map_lookup_elem(&pcb, &b);
}

static __always_inline int slice_ok(__u32 lv, __u32 cls, __u64 now)
{
	__u32 i = cls * LV_N + lv;
	if (cls >= C_N || lv >= LV_N) return 1;
	struct slice *s = bpf_map_lookup_elem(&glob_bud, &i);
	if (!s) return 1;
	__u32 seq = *(volatile __u32 *)&s->seq;
	__u64 T = *(volatile __u64 *)&s->T_ns, tau = *(volatile __u64 *)&s->tau_ns;
	asm volatile("" ::: "memory");
	if ((seq & 1) || seq != *(volatile __u32 *)&s->seq) return 0;
	if (!T) return 1;
	return gcra_local(&s->tat, now, T, tau);
}

/* GCRA result handling: 1 conform, 0 drop, -1 contention exhausted.
 * Spec 5.2: unverified -> nonconforming, verified -> fail-open; both counted. */
static __always_inline int gres(int r, int verified, __u32 cls)
{
	if (r >= 0) return r;
	cnt_why(cls, W_FAILOPEN_CAS);
	return verified ? 1 : 0;
}

/* ---------------------------------------------------------------- parse wrapper */
__noinline int lapis_parse_xdp(struct xdp_md *ctx, struct pkt *p)
{
	if (!p) return -1;
	const unsigned char *d = (void *)(long)ctx->data, *e = (void *)(long)ctx->data_end;
	return lapis_parse_frame(d, e, p);
}

/* ---------------------------------------------------------------- scope / class */
static __always_inline int in_scope(const struct pkt *p, const struct lapis_cfg *c, __u32 ing)
{
	if (ing == c->outside_if) {
		if (p->is_arp) return p->tpa == c->gateway_ip;
		return p->dst == c->protected_ip;
	}
	if (ing == c->inside_if)
		return !p->is_arp && p->src == c->protected_ip;
	return 0;
}

static __always_inline int classify(const struct pkt *p, int dir)
{
	if (p->is_arp) return C_ARP;
	if (p->is_frag) return C_UDP;     /* no L4 header: spec 6.4 */
	if (p->proto == 1) return C_ICMP;
	if (p->proto == 6) return C_TCP;
	if (p->proto == 17)
		return (dir == DIR_FWD && p->sport == 53) ? C_DNS : C_UDP;
	return -1;
}

/* ---------------------------------------------------------------- epoch bank reset */
/* Each CPU zeroes the bank it is about to write, once per epoch, and records the epoch
 * held by THAT BANK (not by the CPU). The timer reads bank (ep-1)&1 of every CPU whose
 * tag for that bank equals ep-1. Evidence of the bug in the single-cpu_ep scheme of spec 6.5:
 * tests/sim_epoch_gap.py. */
__noinline int bank_zero(__u32 bank)
{
	__u32 b = bank & 1;
	struct pc_bank *pb = bpf_map_lookup_elem(&pcb, &b);
	if (pb) {
		__u64 *w = (__u64 *)pb;
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < sizeof(*pb) / 8; i++)
			((volatile __u64 *)w)[i] = 0;
	}
	for (__u32 k = 0; k < C_N; k++) {
		__u32 hi = b * C_N + k;
		struct hll_reg *h = bpf_map_lookup_elem(&hll, &hi);
		if (!h) continue;
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < HLL_M / 8; i++)
			((volatile __u64 *)h->r)[i] = 0;
	}
	struct ss_bank *sb = bpf_map_lookup_elem(&ss, &b);
	if (sb) {
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < sizeof(*sb) / 8; i++)
			((volatile __u64 *)sb)[i] = 0;
	}
	return 0;
}

static __always_inline void lazy_reset(__u32 bank, __u32 ep)
{
	__u32 z = 0;
	struct bank_tag *t = bpf_map_lookup_elem(&btag, &z);
	if (!t) return;
	__u32 b = bank & 1;
	if (t->ep[b] == ep) return;
	bank_zero(b);
	t->ep[b] = ep;
}

/* ---------------------------------------------------------------- model-A counters */
/* ---------------------------------------------------------------- OFFERED */
__noinline int pk_offered(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return -1;
	__u32 k = x->cls;
	struct pc_bank *pb = pcb_get(x->bank);
	if (!pb || k >= C_N) return -1;
	pb->off_total++;
	pb->off_pkts[k]++;
	pb->off_bytes[k] += x->p.len;
	if (x->p.proto == 6 && (x->p.tcpflags & 0x12) == 0x02) pb->syn_cnt++;                  /* RFC 9293 SYN without ACK */
	if (x->p.proto == 17 && (x->p.sport == 53 || x->p.dport == 53)) pb->dns_cnt++;         /* RFC 1035 either direction */
	__u32 l = x->p.len, bin = l <= 64 ? 0 : l <= 128 ? 1 : l <= 256 ? 2 : l <= 512 ? 3 :
				  l <= 768 ? 4 : l <= 1024 ? 5 : l <= 1400 ? 6 : 7;
	pb->szh[k][bin]++;
	__u64 d = x->now > x->ws ? x->now - x->ws : 0;
	__u64 si = (d * c->recip_sub) >> 32;
	if (si > 15) si = 15;
	pb->sub[k][si]++;
	/* HyperLogLog over the source identity (IPv4, or MAC for ARP); class-independent hash so
	 * per-class registers can be OR-merged (max) into a valid union across classes. */
	__u64 id = k == C_ARP ? mac64(x->p.smac) : (__u64)x->p.src;
	__u64 h = mix64(id ^ ((__u64)c->seed << 32 | 0x9e3779b9U));
	__u32 hi = (x->bank & 1) * C_N + k;
	struct hll_reg *hr = bpf_map_lookup_elem(&hll, &hi);
	if (hr) {
		__u32 j = hll_idx(h) & (HLL_M - 1), rho = hll_rho(h);
		if (hr->r[j] < rho) hr->r[j] = (__u8)rho;
	}
	return 0;
}

/* ---------------------------------------------------------------- S1 sanity */
static __always_inline int bogon_src(__u32 src_be, const struct lapis_cfg *c)
{
	if ((src_be & c->outside_mask) == c->outside_net) return 0;    /* normal outside prefix */
#pragma unroll
	for (int i = 0; i < NBOGON_ALLOW; i++)
		if (c->allow_mask[i] && (src_be & c->allow_mask[i]) == c->allow_net[i])
			return 0;                                       /* lab allow-list (G1) */
	__u32 s = bpf_ntohl(src_be);
	/* RFC 6890 special-purpose + RFC 5735 multicast/reserved/broadcast */
	if ((s >> 24) == 0 || (s >> 24) == 10 || (s >> 24) == 127) return 1;
	if ((s & 0xFFC00000U) == 0x64400000U) return 1;              /* 100.64/10   */
	if ((s >> 16) == 0xA9FE || (s >> 16) == 0xC0A8) return 1;    /* 169.254/16, 192.168/16 */
	if ((s & 0xFFF00000U) == 0xAC100000U) return 1;              /* 172.16/12   */
	if ((s >> 8) == 0xC00000 || (s >> 8) == 0xC00002 || (s >> 8) == 0xC05863) return 1;
	if ((s & 0xFFFE0000U) == 0xC6120000U) return 1;              /* 198.18/15   */
	if ((s >> 8) == 0xC63364 || (s >> 8) == 0xCB0071) return 1;
	if ((s >> 28) >= 0xE) return 1;                              /* 224/4, 240/4, broadcast */
	return 0;
}

__noinline int pk_s1(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	if (x->dir == DIR_FWD) {
		if (p->is_arp) {
			if (__builtin_memcmp(p->smac, p->sha, 6)) return W_DROP_SPOOF;   /* DAI-style check */
			return 0;
		}
		if ((p->src & c->inside_mask) == c->inside_net) return W_DROP_SPOOF;
		if (bogon_src(p->src, c)) return W_DROP_BOGON;
		if (p->is_frag) return 0;
	}
	if (p->proto == 6 && !p->is_frag) {
		__u8 f = p->tcpflags;
		if (!f || (f & 3) == 3 || (f & 6) == 6) return W_DROP_FLAGS;
	}
	if (x->dir == DIR_FWD && p->proto == 1 && !p->is_frag) {
		__u8 t = p->icmptype;
		if (t != 0 && t != 3 && t != 8 && t != 11 && t != 12) return W_DROP_ICMPT;
	}
	return 0;
}

/* ---------------------------------------------------------------- Space-Saving (per CPU) */
/* Heavy-hitter candidates (spec 7.4 / Gap 2). Key = (class << 56) | id. 32 sets x 4 ways.
 * New key replaces the minimum way and inherits its count + 1 (Metwally et al., ICDT 2005):
 * replacement counts may overestimate; finite sets/candidates can lose keys.
 * Only the current CPU's memory is touched: no shared write on the hot path. */
static __always_inline void ss_update(__u32 bank, __u32 cls, __u64 id, __u32 seed)
{
	__u32 b = bank & 1;
	struct ss_bank *sb = bpf_map_lookup_elem(&ss, &b);
	if (!sb) return;
	__u64 key = ((__u64)(cls + 1) << 56) | id;
	__u32 set = (__u32)(mix64(key ^ seed) >> 40) & (SS_SETS - 1), base = set * SS_WAYS;
	__u32 minc = 0xFFFFFFFFU;
	struct ss_ent *min_e = 0;
#pragma unroll
	for (int w = 0; w < SS_WAYS; w++) {
		struct ss_ent *e = &sb->e[(base + w) & (SS_SETS * SS_WAYS - 1)];
		if (e->key == key) { e->cnt++; return; }
		if (e->cnt < minc) { minc = e->cnt; min_e = e; }
	}
	if (min_e) {
		min_e->key = key;
		min_e->cnt = minc + 1;
		min_e->err = minc; /* inherited estimate is not evidence against the new source */
	}
}

/* ---------------------------------------------------------------- S2 */
__noinline int pk_s2(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	__u64 now = x->now;
	__u32 k = x->cls;
	if (k >= C_N) return 0;
	struct pc_bank *pb = pcb_get(x->bank);
	x->key.cls = k;
	x->key.id = k == C_ARP ? mac64(p->smac) : (__u64)p->src;
	struct blocked_ent *be = bpf_map_lookup_elem(&blocked, &x->key);
	if (be) {
		if (now < be->exp_ns) {
			/* counted BEFORE the drop: pre-action feature (spec 9, note on off_unver) */
			if (pb) pb->off_unver[k]++;
			return W_DROP_BLOCKED;
		}
		if (now < be->exp_ns + (__u64)c->probation_s * L_NS) x->prob = 1;
	}
	if (k != C_ARP) {
		struct skey vk = x->key;
		if (k == C_TCP) vk.pad = p->dport;
		struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vk);
		int from_chal = 0;
		if (k == C_TCP && (!ve || now >= ve->exp_ns) &&
		    (c->flags & (F_ENFORCE | F_CHALLENGE)) == (F_ENFORCE | F_CHALLENGE)) {
			ve = bpf_map_lookup_elem(&chal_verified, &vk);
			from_chal = 1;
		}
		if (ve && now < ve->exp_ns) {
			x->ver = 1;
			x->ver_ent = 1;
			x->chal = from_chal;                /* short return-path proof, not a completed handshake */
			/* L1 verified budget lives in the entry itself */
			int r = gres(gcra_cas(&ve->tat, now, c->l1v[k].T_ns, c->l1v[k].tau_ns), 1, k);
			if (!r) return W_DROP_L1;
			/* Absolute proof lifetime: arbitrary traffic must not renew trust. */
		}
	}
	/* Established flow (ABI 7): an ACK (no SYN, no RST) on a tuple the protected host has itself confirmed is not a new connection.
	 * Per-source per-packet budgets are for NEW-connection pressure; established traffic is bounded by L1v (ver_bud) and L4 only. */
	if (!x->ver && k == C_TCP && !p->is_frag && (p->tcpflags & 0x16) == 0x10) {
		struct hs_key fk = { .cip = p->src, .sip = p->dst, .cport = p->sport, .sport = p->dport };
		struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &fk);
		if (fe && now < (L_READ_ONCE(fe->exp_ns) & FLOW_DEADLINE_MASK)) { x->ver = 1; x->ver_ent = 0; x->flow = 1; }
	}
	if (!x->ver) {
		if (pb) pb->off_unver[k]++;
		ss_update(x->bank, k, x->key.id, c->seed);
	}
	return 0;
}

/* ---------------------------------------------------------------- S3 guards */
static __always_inline void mark_mac_known(const __u8 *mac, __u64 until)
{
	__u64 m = mac64(mac);
	struct arp_ent *a = bpf_map_lookup_elem(&arp_mac, &m);
	if (a) {
		if (a->known_until < until) a->known_until = until;
		return;
	}
	struct arp_ent n = { .tat = 0, .known_until = until };
	if (bpf_map_update_elem(&arp_mac, &m, &n, BPF_ANY)) cnt_why(C_ARP, W_FAILOPEN_FULL);
}

/* TCP: passive handshake tracker. A source becomes VERIFIED only by observing the server's
 * SYN-ACK (ens20) and the client's matching ACK (RFC 9293 3.5). Nothing is allocated per SYN. */
__noinline int g_tcp(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	__u8 f = p->tcpflags;
	struct pc_bank *pb = pcb_get(x->bank);
	if ((f & 0x12) == 0x02) {                          /* SYN without ACK */
		if (!x->ver && pb) pb->try_[C_TCP]++;        /* syn_new, pre-action */
		return 0;
	}
	/* A client holding only the 30 s challenge grant (x->chal) must still be able to complete the passive
	 * handshake: RST proof is return-path evidence, the matching ACK is what earns the long-lived entry. */
	if ((f & 0x17) != 0x10)                         /* pure ACK (PSH/URG allowed) */
		return 0;
	struct hs_key k = {};
	k.cip = p->src; k.sip = p->dst; k.cport = p->sport; k.sport = p->dport;
	struct hs_ent *e = bpf_map_lookup_elem(&tcp_hs, &k);
	if (!e || x->now >= e->exp_ns || p->ack != e->seq + 1 || p->seq != e->client_next)
		return 0;
	__u64 exp = L_READ_ONCE(e->exp_ns);
	if (x->now >= exp || __sync_val_compare_and_swap(&e->exp_ns, exp, 0) != exp) return 0;
	struct skey vk = x->key; vk.pad = p->dport;
	/* A new tuple still needs a flow even if this source/service already has
	 * a grant. Do not reset that grant's deadline or its charged L1 budget. */
	if (!x->ver || x->chal) {
		struct verified_ent ve = {};
		ve.exp_ns = x->now + (__u64)c->ttl_ver_s * L_NS;
		__builtin_memcpy(ve.mac, p->smac, 6);
		if (bpf_map_update_elem(&verified, &vk, &ve, BPF_ANY)) {
			cnt_why(C_TCP, W_FAILOPEN_FULL); return 0;
		}
		struct skey vki = x->key; vki.pad = 0;
		bpf_map_update_elem(&verified, &vki, &ve, BPF_ANY);
		mark_mac_known(p->smac, ve.exp_ns);
		x->ver_ent = 0;                              /* budget this new proof packet too */
	}
	{ struct flow_ent fe = { .exp_ns = x->now + (__u64)c->flow_idle_s * L_NS };
	  if (bpf_map_update_elem(&tcp_flow, &k, &fe, BPF_ANY)) cnt_why(C_TCP, W_FAILOPEN_FULL); }
	bpf_map_delete_elem(&tcp_hs, &k);
	if (x->chal) bpf_map_delete_elem(&chal_verified, &vk);   /* superseded; frees the small challenge table */
	if (pb) pb->ok_[C_TCP]++;                          /* hs_done: passive only (G2) */
	x->ver = 1;
	x->chal = 0;
	return 0;
}

/* TCP challenge: a bounded pending table makes each proof single-use. The ACK is a
 * SipHash token for tuple, ISN, nonce and issue time. A RST supplies return-path evidence. */
static __always_inline __u16 csum_fold32(__u32 s)
{
	s = (s & 0xFFFF) + (s >> 16);
	s = (s & 0xFFFF) + (s >> 16);
	return (__u16)~s;
}

static __always_inline __u32 challenge_slot(const struct lapis_cfg *c, const struct pkt *p)
{
 const __u64 w[4] = { (__u64)p->src | ((__u64)p->dst << 32),
  (__u64)p->sport | ((__u64)p->dport << 16), 0, 0x534c4f54ULL };
 return (__u32)sip24_4w(c->secret[0][0], c->secret[0][1], w) & (CHAL_SLOTS - 1);
}
static __always_inline int challenge_tuple(const struct hs_key *a, const struct hs_key *b)
{ return a->cip == b->cip && a->sip == b->sip && a->cport == b->cport && a->sport == b->sport; }

/* Return an issued token only if the tuple has a live, unconsumed challenge.
 * Map pressure loses availability, never manufactures verified status. */
__noinline int challenge_issue(struct pctx *x, struct lapis_cfg *c, __u32 *out)
{
 if (!x || !c || !out || !(c->secret[0][0] | c->secret[0][1])) return 0;
 __u32 z = 0;
 struct tstate *ts = bpf_map_lookup_elem(&tstate, &z);
 if (!ts) return 0;
 struct hs_key k = { .cip=x->p.src, .sip=x->p.dst, .cport=x->p.sport, .sport=x->p.dport };
 __u32 slot = challenge_slot(c, &x->p);
 struct chal_ent *e = bpf_map_lookup_elem(&tcp_chal, &slot);
 if (!e) return 0;
 __u64 nonce = __sync_fetch_and_add(&ts->chal_nonce, 1) + 1;
 __u32 cookie = challenge_cookie(c, &x->p, nonce, x->now), ok = 0;
 bpf_spin_lock(&e->lock);
 if (e->used || x->now >= e->exp_ns) {
  e->exp_ns = x->now + TTL_STATE_NS; e->cookie = cookie;
  e->isn = x->p.seq; e->used = 0; e->tuple = k;
 }
 if (!e->used && e->isn == x->p.seq && challenge_tuple(&e->tuple, &k)) { *out = e->cookie; ok = 1; }
 bpf_spin_unlock(&e->lock);
 return ok;
}

static __always_inline int tcp_challenge(struct xdp_md *ctx, struct pctx *x, struct lapis_cfg *c)
{
	if (!(c->flags & F_CHALLENGE) || !(c->flags & F_ENFORCE)) return 0;
	__u32 mk = C_TCP;
	struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mk);
	if (!ms || (ms->mode != M_ATTACK && !x->stale)) return 0;   /* stale timer: detection is blind, challenge anyway */
	__u8 *b = (__u8 *)(long)ctx->data;
	if ((void *)(b + 54) > (void *)(long)ctx->data_end) return 0;
	/* plain IPv4 SYN with no payload; TCP options are removed from the generated challenge */
	if (b[12] != 0x08 || b[13] != 0x00 || b[14] != 0x45 || b[23] != 6) return 0;
	if (x->p.is_frag || x->p.ip_pl != x->p.tcp_hlen) return 0;
	if (!slice_ok(LV_CHAL, C_TCP, x->now)) return 0;          /* challenge budget spent: normal path decides */
	__u32 ack;
	if (!challenge_issue(x, c, &ack)) return 0;
	int delta = 54 - (int)((long)ctx->data_end - (long)ctx->data);
	if (delta && bpf_xdp_adjust_tail(ctx, delta)) return 0;
	b = (__u8 *)(long)ctx->data;
	if ((void *)(b + 54) > (void *)(long)ctx->data_end) return 0;
	b[16] = 0; b[17] = 40; b[18] = b[19] = b[20] = b[21] = 0; b[22] = 64;
	b[46] = 0x50; b[48] = 4; b[49] = 0; b[52] = b[53] = 0;
	__u8 t[6];
	__builtin_memcpy(t, b, 6); __builtin_memcpy(b, b + 6, 6); __builtin_memcpy(b + 6, t, 6);
	__u8 ip[4];
	__builtin_memcpy(ip, b + 26, 4); __builtin_memcpy(b + 26, b + 30, 4); __builtin_memcpy(b + 30, ip, 4);
	__u8 pt[2];
	__builtin_memcpy(pt, b + 34, 2); __builtin_memcpy(b + 34, b + 36, 2); __builtin_memcpy(b + 36, pt, 2);
	b[38] = b[39] = b[40] = b[41] = 0;                          /* our seq: 0 */
	b[42] = ack >> 24; b[43] = ack >> 16; b[44] = ack >> 8; b[45] = ack;
	b[47] = 0x12;                                               /* SYN|ACK */
	b[24] = b[25] = 0;
	__u32 s = 0;
#pragma unroll
	for (int i = 0; i < 10; i++) s += ((__u32)b[14 + 2 * i] << 8) | b[15 + 2 * i];
	__u16 ck = csum_fold32(s);
	b[24] = ck >> 8; b[25] = ck & 0xFF;
	b[50] = b[51] = 0;
	s = ((__u32)b[26] << 8 | b[27]) + ((__u32)b[28] << 8 | b[29]) + ((__u32)b[30] << 8 | b[31]) + ((__u32)b[32] << 8 | b[33])
	    + 6 + 20;
#pragma unroll
	for (int i = 0; i < 10; i++) s += ((__u32)b[34 + 2 * i] << 8) | b[35 + 2 * i];
	ck = csum_fold32(s);
	b[50] = ck >> 8; b[51] = ck & 0xFF;
	cnt_why(C_TCP, W_CHALLENGE_TX);
	return XDP_TX;
}

/* RFC 9293 SYN-SENT reset: RST only, SEQ=unacceptable ACK. This is
 * short-lived return-path evidence, not endpoint authentication or a TCP session. */
static __always_inline int tcp_rst_verify(const struct pctx *x, struct lapis_cfg *c)
{
 if ((c->flags & (F_ENFORCE | F_CHALLENGE)) != (F_ENFORCE | F_CHALLENGE) ||
     x->p.is_frag || x->p.tcpflags != 0x04) return 0;
 /* Bound online guessing and keyed-hash work independently of SYN generation. */
 if (!slice_ok(LV_PROOF, C_TCP, x->now)) return 0;
 struct hs_key hk = { .cip=x->p.src, .sip=x->p.dst, .cport=x->p.sport, .sport=x->p.dport };
 __u32 slot = challenge_slot(c, &x->p);
 struct chal_ent *e = bpf_map_lookup_elem(&tcp_chal, &slot);
 if (!e) return 0;
 int ok = 0;
 bpf_spin_lock(&e->lock);
 if (!e->used && x->now < e->exp_ns && x->p.seq == e->cookie && challenge_tuple(&e->tuple, &hk)) { e->used = 1; ok = 1; }
 bpf_spin_unlock(&e->lock);
 if (!ok) return 0;
 struct skey k = { .id=x->p.src, .cls=C_TCP, .pad=x->p.dport };
 struct verified_ent ve = {};
 __u32 ttl = c->ttl_ver_s < 30 ? c->ttl_ver_s : 30;
 ve.exp_ns = x->now + (__u64)ttl * L_NS;
 __builtin_memcpy(ve.mac, x->p.smac, 6);
 if (bpf_map_update_elem(&chal_verified, &k, &ve, BPF_ANY)) {
  cnt_why(C_TCP, W_FAILOPEN_FULL); return 1; /* consume proof without a grant */
 }
 /* A TCP proof does not authenticate the Ethernet next-hop as an ARP owner. */
 return 1;
}

/* DNS reflection guard: a response must pair with a query the protected host sent.
 * Criteria follow RFC 5452 s.9.1: server address, client address and port, ID, question.
 * Only exact, fully parsed canonical questions earn MATCH. Partial metadata is
 * UNMATCHED, even with a live tuple/ID, and remains subject to the DNSU pool. */
__noinline int g_dns(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	struct dnsq_ent *e = p->dns_ok && p->qr && p->qcomplete ? bpf_map_lookup_elem(&dns_q, &p->dns_key) : 0;
	int st = e && x->now < L_READ_ONCE(e->exp_ns);
	if (st == 1) {
		__u64 exp = e->exp_ns;
		if (x->now >= exp || __sync_val_compare_and_swap(&e->exp_ns, exp, 0) != exp) st = 0;
	}
	if (st == 1) {
		if (pb) { pb->try_[C_DNS]++; pb->ok_[C_DNS]++; }
		x->ver = 1; x->ver_ent = 0; x->dnsmatch = 1;
		return 0;
	}
	if (st == 0) {
		if (pb) pb->try_[C_DNS]++;
		if (!slice_ok(LV_DNSU, C_DNS, x->now))
			return W_DROP_DNS_UNM;
	}
	return 0;
}

/* UDP: allow-list, client mode (association), reflection ports, fragments. */
__noinline int g_udp(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	if (p->is_frag) {
		__u32 u = C_UDP, d = C_DNS;
		struct mode_s *mu = bpf_map_lookup_elem(&mode_map, &u);
		struct mode_s *md = bpf_map_lookup_elem(&mode_map, &d);
  __u32 original = p->proto == 6 ? C_TCP : p->proto == 1 ? C_ICMP : C_UDP;
  struct mode_s *mp = bpf_map_lookup_elem(&mode_map, &original);
		if ((mu && mu->mode == M_ATTACK) || (md && md->mode == M_ATTACK) || (mp && mp->mode == M_ATTACK))
			return W_DROP_FRAG;
		return 0;
	}
	struct svc_key sk = {};
	sk.ip = p->dst; sk.port = p->dport; sk.proto = 17;
	struct svc_ent *se = bpf_map_lookup_elem(&svc_policy, &sk);
	int client = 0;
	if (!se) {
		/* Unregistered destination port: with default-drop it is client mode, i.e. only a reply to a
		 * request the host itself sent may enter (RFC 4787 style endpoint-dependent filtering).
		 * Dropping before looking at the association would discard legitimate replies to ephemeral ports. */
		if (c->flags & F_UDP_DEFDROP) client = 1;
	} else if ((se->role & SVC_CLIENT) && !(se->role & SVC_SERVER)) {
		client = 1;
	}
#pragma unroll
	for (int i = 0; i < NREFL; i++)
		if (c->refl_port[i] && p->sport == c->refl_port[i]) client = 1;   /* known reflection port */
	if (!client) {
		struct skey vki = { .id = p->src, .cls = C_TCP, .pad = 0 };
		struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vki);
		if (ve && x->now < ve->exp_ns && mac64(ve->mac) == mac64(p->smac)) {
			x->ver = 1; x->ver_ent = 0;
		}
		return 0;
	}
	if (pb) pb->try_[C_UDP]++;
	struct u5_key k = {};
	k.remote = p->src; k.local = p->dst; k.rport = p->sport; k.lport = p->dport; k.proto = 17;
	struct exp_ent *e = bpf_map_lookup_elem(&udp_assoc, &k);
	if (e && x->now < e->exp_ns) {
		if (pb) pb->ok_[C_UDP]++;
		x->ver = 1; x->ver_ent = 0;
		return 0;
	}
	return W_DROP_GUARD;
}

__noinline int g_icmp(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	__u8 t = p->icmptype;
	struct pc_bank *pb = pcb_get(x->bank);
	if (t == 0) {                                       /* echo reply must pair with our request */
		if (pb) pb->try_[C_ICMP]++;
		struct echo_key k = {};
		k.remote = p->src; k.local = p->dst; k.id = p->icmpid; k.seq = p->icmpseq;
		struct exp_ent *e = bpf_map_lookup_elem(&icmp_echo, &k);
		__u64 exp = e ? e->exp_ns : 0;
		if (e && x->now < exp && __sync_val_compare_and_swap(&e->exp_ns, exp, 0) == exp) {
			if (pb) pb->ok_[C_ICMP]++;
			x->ver = 1; x->ver_ent = 0;
			return 0;
		}
		if (!slice_ok(LV_ICMPU, C_ICMP, x->now))
			return W_DROP_GUARD;
		return 0;
	}
	if (t == 3 || t == 11 || t == 12)
		x->special = SP_ICMPERR;                      /* own budget, not the unverified pool */
	else if (t == 8) {
		struct skey vki = { .id = p->src, .cls = C_TCP, .pad = 0 };
		struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vki);
		if (ve && x->now < ve->exp_ns && mac64(ve->mac) == mac64(p->smac)) {
			x->ver = 1; x->ver_ent = 0;
		}
	}
	return 0;
}

/* ARP: known MAC = a MAC that completed protocol evidence (handshake) recently.
 * One hash lookup and one GCRA, because ARP floods concentrate on a single RX queue. */
__noinline int g_arp(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	__u64 mac = x->key.id;
	struct arp_ent *ae = bpf_map_lookup_elem(&arp_mac, &mac);
	int known = ae && x->now < ae->known_until;
	if (pb) { pb->try_[C_ARP]++; if (known) pb->ok_[C_ARP]++; }
	x->special = SP_DONE;
	if (known && (p->arpop == 1 || p->arpop == 2)) {
		int r = gres(gcra_cas(&ae->tat, x->now, c->arp_known.T_ns, c->arp_known.tau_ns), 1, C_ARP);
		if (!r) return W_DROP_L1;
	} else if (!slice_ok(LV_L3, C_ARP, x->now)) {      /* unknown MACs share one pool */
		return W_DROP_L3;
	}
	if (!slice_ok(LV_L4, C_ARP, x->now)) return W_DROP_L4;
	return 0;
}

/* ---------------------------------------------------------------- S4 hierarchical budget */
static __always_inline __u32 idx_src(__u64 id, __u32 cls, __u32 seed, __u32 shift)
{
	return (__u32)(mix64(id ^ ((__u64)(cls + 1) << 56) ^ seed) >> shift);
}

__noinline int pk_budget(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	__u32 k = x->cls;
	__u64 now = x->now;
	if (k >= C_N || x->special == SP_DONE) return 0;
	if (x->special == SP_ICMPERR) {
		/* RFC 1191: type 3 code 4 (fragmentation needed) is only ever subject to the L4 ceiling */
		if (!(x->p.icmptype == 3 && x->p.icmpcode == 4) && !slice_ok(LV_ICMPE, C_ICMP, now))
			return W_DROP_L3;
		return slice_ok(LV_L4, k, now) ? 0 : W_DROP_L4;
	}
	if (x->ver) {
		if (!x->ver_ent) {                              /* per-packet verification: L1v on ver_bud */
			__u32 i = idx_src(x->key.id, k, c->seed, 50) & 16383;
			__u64 *t = bpf_map_lookup_elem(&ver_bud, &i);
			if (t && !gres(gcra_cas(t, now, c->l1v[k].T_ns, c->l1v[k].tau_ns), 1, k))
				return W_DROP_L1;
		}
	} else {
		struct gcra_p g = c->l1u[k];
		if (x->prob) g.T_ns *= 2;                       /* probation: half rate (spec 5, S2) */
		__u32 i = idx_src(x->key.id, k, c->seed, 48) & 65535;
		__u64 *t = bpf_map_lookup_elem(&unv_bud, &i);
		if (t && !gres(gcra_cas(t, now, g.T_ns, g.tau_ns), 0, k))
			return W_DROP_L1;
		__u32 pf = (x->p.is_arp ? 0 : x->p.src) & bpf_htonl(0xFFFFFF00U);   /* /24 */
		__u32 j = idx_src(pf, k, c->seed, 50) & 16383;
		__u64 *q = bpf_map_lookup_elem(&pfx_bud, &j);
		if (q && !gres(gcra_cas(q, now, c->l2[k].T_ns, c->l2[k].tau_ns), 0, k))
			return W_DROP_L2;
		if (!slice_ok(LV_L3, k, now))
			return W_DROP_L3;
	}
	if (!slice_ok(LV_L4, k, now))
		return W_DROP_L4;
	return 0;
}

/* ---------------------------------------------------------------- reverse (ens20) */
/* Packets from the protected host never face budgets. They only feed protocol evidence. */
__noinline int pk_reverse(struct pctx *x, struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	__u64 now = x->now;
	if (p->is_frag) return 0; /* never build evidence from an unreassembled fragment */
	if (p->proto == 6 && (p->tcpflags & 0x12) == 0x12) {            /* SYN-ACK from the server */
		struct hs_key k = {};
		k.cip = p->dst; k.sip = p->src; k.cport = p->dport; k.sport = p->sport;
		struct hs_ent v = { .seq = p->seq, .client_next = p->ack, .exp_ns = now + TTL_STATE_NS };
		if (bpf_map_update_elem(&tcp_hs, &k, &v, BPF_ANY)) cnt_why(C_TCP, W_FAILOPEN_FULL);
	} else if (p->proto == 6) {
		/* Flow evidence from the protected host itself. A SYN-ACK was handled above and never creates a long flow (a spoofed SYN
		 * would otherwise earn one). RST removes it; FIN shortens it; ACK refreshes a live entry; an outbound SYN (host as
		 * client) pre-registers the reply path. Refresh is rate-limited by a half-life check to avoid a map write per packet. */
		__u8 f = p->tcpflags;
		struct hs_key k = {};
		k.cip = p->dst; k.sip = p->src; k.cport = p->dport; k.sport = p->sport;
		if (f & 0x04) {
			bpf_map_delete_elem(&tcp_flow, &k);
		} else if ((f & 0x12) == 0x02) {
			struct flow_ent v = { .exp_ns = now + FLOW_NEW_NS };
			if (bpf_map_update_elem(&tcp_flow, &k, &v, BPF_ANY)) cnt_why(C_TCP, W_FAILOPEN_FULL);
		} else if (f & 0x10) {
			__u64 idle = (__u64)c->flow_idle_s * L_NS;
			struct flow_ent *e = bpf_map_lookup_elem(&tcp_flow, &k);
			/* A duplicate/challenge ACK from the host is not a completed handshake.
			 * After restart/eviction/expiry, use budgets until fresh handshake evidence. */
			if (!e || now >= (L_READ_ONCE(e->exp_ns) & FLOW_DEADLINE_MASK)) return 0;
			if (f & 0x01) {
				/* If an ACK races this FIN, retry against the refreshed deadline. */
#pragma unroll
				for (int i = 0; i < 3; i++) {
					__u64 old = L_READ_ONCE(e->exp_ns);
					__u64 deadline = old & FLOW_DEADLINE_MASK;
					if (deadline > now + FLOW_CLOSE_NS)
						deadline = now + FLOW_CLOSE_NS;
					__u64 closing = deadline | FLOW_CLOSING_BIT;
					if (__sync_val_compare_and_swap(&e->exp_ns, old, closing) == old)
						break;
				}
			} else {
				__u64 old = L_READ_ONCE(e->exp_ns);
				if (!(old & FLOW_CLOSING_BIT) && old < now + idle / 2)
					__sync_val_compare_and_swap(&e->exp_ns, old, now + idle);
			}
		}
	} else if (p->proto == 17 && p->dport == 53) {
		if (p->dns_ok && !p->qr && p->qcomplete) {
			struct dnsq_ent v = { .qfp = p->qcomplete ? p->qfp : 0, .exp_ns = now + TTL_STATE_NS };
			if (bpf_map_update_elem(&dns_q, &p->dns_key, &v, BPF_ANY)) cnt_why(C_DNS, W_FAILOPEN_FULL);
		}
	} else if (p->proto == 17) {
		/* An association is created only by a request the host originates. A packet whose source
		 * port is a registered service port is a REPLY to inbound traffic: recording it would let
		 * an attacker "pair" its own reflection-port flood by poking a service once (gap G14). */
		struct svc_key sk = {};
		sk.ip = p->src; sk.port = p->sport; sk.proto = 17;
		if (!bpf_map_lookup_elem(&svc_policy, &sk)) {
			struct u5_key k = {};
			k.remote = p->dst; k.local = p->src; k.rport = p->dport; k.lport = p->sport; k.proto = 17;
			struct exp_ent *e = bpf_map_lookup_elem(&udp_assoc, &k);
			if (!e || e->exp_ns < now + ASSOC_TTL_NS / 2) {
				struct exp_ent v = { .exp_ns = now + ASSOC_TTL_NS };
				if (bpf_map_update_elem(&udp_assoc, &k, &v, BPF_ANY)) cnt_why(C_UDP, W_FAILOPEN_FULL);
			}
		}
	} else if (p->proto == 1 && p->icmptype == 8) {
		struct echo_key k = {};
		k.remote = p->dst; k.local = p->src; k.id = p->icmpid; k.seq = p->icmpseq;
		struct exp_ent v = { .exp_ns = now + TTL_STATE_NS };
		if (bpf_map_update_elem(&icmp_echo, &k, &v, BPF_ANY)) cnt_why(C_ICMP, W_FAILOPEN_FULL);
	}
	return 0;
}

/* ---------------------------------------------------------------- verdict */
static __always_inline int verdict_drop(const struct pctx *x, const struct lapis_cfg *c, __u32 why)
{
	cnt_why(x->cls, why);
	struct pc_bank *pb = pcb_get(x->bank);
	if (pb && x->cls < C_N) {
		pb->drops[x->cls]++;
		if (why == W_DROP_L4) pb->l4hit[x->cls]++;
	}
	return (c->flags & F_ENFORCE) ? XDP_DROP : XDP_PASS;      /* observe mode counts, never drops */
}

static __always_inline int lapis_forward_guard(struct pctx *x, struct lapis_cfg *c)
{
	switch (x->cls) {
	case C_TCP:  return g_tcp(x, c);
	case C_DNS:  return g_dns(x);
	case C_UDP:  return g_udp(x, c);
	case C_ICMP: return g_icmp(x);
	case C_ARP:  return g_arp(x, c);
	}
	return 0;
}

/* Pin a coherent window before touching any bank. Rotation and registration
 * share one short critical section; a closed bank is read only after its last
 * registered writer leaves. Per-CPU storage alone cannot supply this guarantee. */
static __always_inline void window_enter(struct epoch_s *e, struct pctx *x)
{
 bpf_spin_lock(&e->lock);
 x->ep = e->epoch;
 x->ws = e->ws_ns;
 x->bank = x->ep & 1;
 e->writers[x->bank]++;
 bpf_spin_unlock(&e->lock);
}
static __always_inline void window_leave(struct epoch_s *e, __u32 bank)
{
 bank &= 1;
 bpf_spin_lock(&e->lock);
 e->writers[bank]--;
 bpf_spin_unlock(&e->lock);
}

/* Every forward exit returns to the caller, which releases its bank pin. */
static __always_inline int forward_registered(struct xdp_md *ctx, struct pctx *x,
                                              struct lapis_cfg *c)
{
	lazy_reset(x->bank, x->ep);
	pk_offered(x, c);                                   /* pre-action; includes model-A counters */
	int w = pk_s1(x, c);
	if (w) return verdict_drop(x, c, w);
	w = pk_s2(x, c);
	if (w) return verdict_drop(x, c, w);
	w = lapis_forward_guard(x, c);
	if (w) return verdict_drop(x, c, w);
	if (x->cls == C_TCP && x->p.proto == 6 && !x->p.is_frag) {
		if (tcp_rst_verify(x, c)) { cnt_why(C_TCP, W_CHALLENGE_OK); return XDP_DROP; }
		if ((x->p.tcpflags & 0x3f) == 0x02 && !x->ver) {
			int t = tcp_challenge(ctx, x, c);
			if (t) return t;
		}
	}
	w = pk_budget(x, c);
	if (w) return verdict_drop(x, c, w);
	cnt_why(x->cls, x->dnsmatch ? W_PASS_DNS_MATCH : x->flow ? W_PASS_FLOW : x->ver ? W_PASS_VERIFIED : W_PASS_BUDGET);
	return XDP_PASS;
}

static __always_inline int lapis_process(struct xdp_md *ctx, struct lapis_cfg *c)
{
	__u32 z = 0;
	struct pctx *x = bpf_map_lookup_elem(&pctx_scratch, &z);
	if (!x) return XDP_ABORTED;
	__builtin_memset(x, 0, sizeof(*x));
	int r = lapis_parse_xdp(ctx, &x->p);
	__u32 ing = L_INGRESS(ctx);
	if (r == 0) { cnt_why(C_N, W_UNSUPPORTED); return XDP_PASS; }
	if (r < 0) {                                         /* scope is unknowable for a malformed frame */
		x->cls = C_N;
		cnt_why(C_N, W_DROP_MALFORMED);
		return (ing == c->outside_if && (c->flags & F_ENFORCE)) ? XDP_DROP : XDP_PASS;
	}
	if (!in_scope(&x->p, c, ing)) { cnt_why(C_N, W_OUT_OF_SCOPE); return XDP_PASS; }
	x->dir = ing == c->inside_if ? DIR_REV : DIR_FWD;
	int cls = classify(&x->p, x->dir);
	if (cls < 0) {
		/* IPv4 protocol the protected host is not served over (GRE, ESP, SCTP, ...): default-deny in enforce, like a vendor
		 * "protocol not allowed" rule. Only toward the protected host; its own egress is never policed. Non-IPv4 EtherTypes
		 * (r == 0 above) stay pass-and-count: dropping IPv6/ND blindly could break a dual-stack lab. */
		if (x->dir == DIR_FWD && (c->flags & (F_ENFORCE | F_DROP_UNSUP)) == (F_ENFORCE | F_DROP_UNSUP)) {
			cnt_why(C_N, W_DROP_PROTO);
			return XDP_DROP;
		}
		cnt_why(C_N, W_UNSUPPORTED);
		return XDP_PASS;
	}
	x->cls = cls;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return XDP_PASS;
	x->now = L_NOW();

	if (x->dir == DIR_REV) {
		int w = pk_s1(x, c);
		if (w) {
   cnt_why(x->cls,w); /* reverse traffic is not in the forward evidence bank */
   return (c->flags & F_ENFORCE) ? XDP_DROP : XDP_PASS;
  }
		pk_reverse(x, c);
		cnt_why(x->cls, W_PASS_REVERSE);
		return XDP_PASS;
	}
	window_enter(e, x);
	x->stale = x->ep >= 2 && x->now > x->ws &&
	           x->now - x->ws > (__u64)STALE_WINDOWS * c->window_ns;
	int verdict = forward_registered(ctx, x, c);
	window_leave(e, x->bank);
 return verdict;
}
#endif

/* LAPIS v5 (ABI 15) Ingress XDP packet path. Stage order is binding:
 *   parse -> scope (W2-06 full-subnet ARP) -> classify -> OFFERED (pre-action)
 *   -> Tier 2A v5_observe_fwd (pre-action) -> S1 sanity -> S2 blocked / v5_src_policy / verified / verified_host (W2-02)
 *   -> S3 protocol guards (W2-05 split udp_pending/udp_server) -> Tier 2B v5_observe_src_fwd (verified only; 0 spoofed alloc)
 *   -> S4 budgets (W2-07 LV_IPV4_FRAG, W2-02 host_ver tier) -> S5 commit -> PASS
 */
#ifndef LAPIS_PKTPATH_H
#define LAPIS_PKTPATH_H
#include "bundle.h"
#include "lapis_prim.h"
#include "lapis_parse.h"
#include "lapis_ipv6.h"
#include <linux/tcp.h>

struct tcp_sock {
	__u32 snd_nxt;
	__u32 snd_una;
}
#ifdef __BPF__
__attribute__((preserve_access_index))
#endif
;

#define TTL_STATE_NS (5ULL * L_NS)      /* handshake / DNS / echo pairing lifetime */
#define ASSOC_TTL_NS (120ULL * L_NS)    /* RFC 4787 REQ-5: UDP mapping timer >= 2 minutes */
#define HS_BUSY_BIT (1ULL << 62)
#define HS_CANCEL_BIT (1ULL << 61)
#define HS_TRANSIENT (HS_BUSY_BIT | HS_CANCEL_BIT)

enum { UDP_FIRST, UDP_REPLIED, UDP_SECOND, UDP_SEEN };
#define UDP_PHASE_MASK 3ULL
#define UDP_DEADLINE_MASK (~(HS_ACTIVE_BIT | UDP_PHASE_MASK))

enum { DIR_FWD = 0, DIR_REV = 1 };
enum { WINDOW_UNPINNED = 2 };
enum { SP_NONE = 0, SP_DONE, SP_ICMPERR, SP_ARP, SP_IPV6 };
enum { PROOF_NONE = 0, PROOF_TCP, PROOF_DNS, PROOF_ECHO, PROOF_UDP };
#define PROOF_STRONG_MASK (1U << PROOF_TCP)

struct pctx {
	struct pkt p;
	__u64 now, ws, gen_id, rejected_gen;
	__u64 proof_exp, challenge_bucket;
	__u32 ep, bank, cls, dir, policy_slot;
	__u8  ver, ver_ent, prob, special;
	__u8  dnsmatch, stale, flow;
	__u8  proof, prior_ver, v6_level, mgmt;
	__u8  sampling, skip_sketch, dhcp, udp_server;
	__u8  host_ver, v5_ml_act, one_way, pad_v5;
	struct skey key;
	struct lapis_v6 v6, quote;
};

/* small helpers */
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

static __always_inline int flow_live(__u64 state, __u64 now)
{
	return (state & FLOW_PROOF_MASK) && now < (state & FLOW_DEADLINE_MASK);
}

static __always_inline struct pc_bank *pcb_get(__u32 bank)
{
	return bpf_map_lookup_elem(&pcb, &bank);
}

static __always_inline struct mode_s *mode_get(__u32 slot, __u32 cls)
{
	__u32 key = slot * C_N + cls;
	return bpf_map_lookup_elem(&mode_map, &key);
}

static __always_inline int gres(int r, int verified, __u32 cls)
{
	if (r >= 0) return r;
	cnt_why(cls, W_FAILOPEN_CAS);
	return verified ? 1 : 0;
}

#ifdef __BPF__
#define L_GLOBAL __noinline
#else
#define L_GLOBAL static __noinline
#endif

static __noinline int slice_ok(const struct pctx *x, const struct lapis_cfg *c, __u32 lv, __u32 cls)
{
	if (cls >= C_N || lv >= LV_N) return 1;
	__u32 i = (x->policy_slot * C_N + cls) * LV_N + lv;
	int shared = cfg_shared_budget(c, cls, lv);
	struct slice *s = shared ? bpf_map_lookup_percpu_elem(&glob_bud, &i, 0) :
	                           bpf_map_lookup_elem(&glob_bud, &i);
	if (!s) return 0;
#pragma clang loop unroll(disable)
	for (int tries = 0; tries < 3; tries++) {
		__u32 seq = L_READ_ONCE(s->seq);
		if (seq & 1) continue;
		L_BARRIER(s->seq);
		__u32 unlimited = L_READ_ONCE(s->unlimited);
		__u64 T = L_READ_ONCE(s->T_ns), tau = L_READ_ONCE(s->tau_ns);
		__u64 gen = L_READ_ONCE(s->gen_id);
		L_BARRIER(s->seq);
		if (seq != L_READ_ONCE(s->seq)) continue;
		if (x->gen_id != gen) return 0;
		if (unlimited) return 1;
		if (!T) return 0;
		if (!shared) return gcra_local(&s->tat, x->now, T, tau);
		return gres(gcra_cas(&s->tat, x->now, T, tau),
		            lv == LV_L4 || lv == LV_MGMT || x->ver, cls);
	}
	return 0;
}

/* parse wrapper */
__noinline int lapis_parse_xdp(struct xdp_md *ctx, struct pkt *p)
{
	if (!p) return -1;
	const unsigned char *d = (void *)(long)ctx->data, *e = (void *)(long)ctx->data_end;
	return lapis_parse_prefix(d, e, bpf_xdp_get_buff_len(ctx), p);
}

/* scope / class */
static __always_inline void *host_scope(void)
{
	const __u32 zero = 0;
	return bpf_map_lookup_elem(&local_scope_map, &zero);
}

static __always_inline const struct lapis_local_scope *host_scope_metadata(void *scope)
{
	const struct lapis_scope_key key = {};
	return scope ? bpf_map_lookup_elem(scope, &key) : 0;
}

static __noinline int is_gateway_mac(const struct lapis_cfg *c, __u64 mac)
{
	if (!mac || c->topology != TOPOLOGY_HOST) return 0;
	const struct lapis_local_scope *scope = host_scope_metadata(host_scope());
	return scope && scope->ifindex == c->outside_if && mac == mac64(scope->gateway_mac);
}

static __noinline int host_local_v4(__u32 ifindex, __u32 ip, __u32 configured_ip)
{
	void *scope = host_scope();
	if (!scope) return ip == configured_ip;
	const struct lapis_local_scope *metadata = host_scope_metadata(scope);
	if (!metadata || metadata->ifindex != ifindex) return 0;
	struct lapis_scope_key key = {.family = SCOPE_IPV4};
	__builtin_memcpy(key.address, &ip, sizeof(ip));
	return bpf_map_lookup_elem(scope, &key) != 0;
}

static __always_inline int dhcp_ports(const struct pkt *p)
{
	return p->proto == 17 && !p->is_frag && p->sport == 67 && p->dport == 68;
}

static __always_inline int host_dhcp_reply(const struct pkt *p, const struct lapis_cfg *c, __u32 ing)
{
	if (c->topology != TOPOLOGY_HOST || ing != c->outside_if || !p->dhcp_reply_header)
		return 0;
	__u8 octet = bpf_ntohl(p->src) >> 24;
	if (!octet || octet == 127 || octet >= 224) return 0;
	const struct lapis_local_scope *scope = host_scope_metadata(host_scope());
	return scope && scope->ifindex == ing && mac64(scope->mac) &&
	       !__builtin_memcmp(p->dhcp_chaddr, scope->mac, sizeof(p->dhcp_chaddr));
}

static __always_inline int host_strict_sockets(const struct lapis_cfg *c)
{
	if (c->topology != TOPOLOGY_HOST || !(c->flags & F_STRICT_SOCKETS)) return 0;
	const struct lapis_local_scope *scope = host_scope_metadata(host_scope());
	return scope && scope->ifindex == c->outside_if && L_BOOT() < scope->strict_until_boot_ns;
}

/* RFC 826 / RFC 5227 full-subnet & gratuitous/broadcast ARP capture on outside_if (closes W2-06). */
static __always_inline int arp_in_outside_scope(const struct pkt *p, const struct lapis_cfg *c)
{
	if (p->tpa == c->gateway_ip) return 1;
	if (c->outside_mask && (p->tpa & c->outside_mask) == (c->outside_net & c->outside_mask))
		return 1;
	if ((p->src && p->tpa == p->src) || p->tpa == ~0U || p->eth_bcast)
		return 1;
	return 0;
}

static __always_inline int in_scope(const struct pkt *p, const struct lapis_cfg *c, __u32 ing)
{
	if (ing == c->outside_if) {
		if (p->is_arp) {
			return c->topology == TOPOLOGY_HOST
			       ? (host_local_v4(ing, p->dst, c->protected_ip) || arp_in_outside_scope(p, c))
			       : arp_in_outside_scope(p, c);
		}
		if (c->topology == TOPOLOGY_HOST)
			return host_local_v4(ing, p->dst, c->protected_ip) || (p->dst == ~0U && dhcp_ports(p));
		return p->dst == c->protected_ip;
	}
	if (ing == c->inside_if)
		return !p->is_arp && p->src == c->protected_ip;
	return 0;
}

static __always_inline int classify_ipv4_l4(const struct pkt *p, int dir)
{
	if (p->proto == 1) return C_ICMP;
	if (p->proto == 6) return C_TCP;
	return (dir == DIR_FWD && p->sport == 53) ? C_DNS : C_UDP;
}

static __always_inline int classify(const struct pkt *p, int dir)
{
	if (p->is_arp) return C_ARP;
	if (p->proto != 1 && p->proto != 6 && p->proto != 17) return -1;
	return p->is_frag ? C_UDP : classify_ipv4_l4(p, dir);
}

/* epoch bank reset */
static __noinline void bank_zero(__u32 bank, __u32 cpu)
{
	__u32 b = bank & 1;
	struct pc_bank *pb = bpf_map_lookup_percpu_elem(&pcb, &b, cpu);
	if (pb) {
		__u64 *w = (__u64 *)pb;
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < sizeof(*pb) / 8; i++)
			((volatile __u64 *)w)[i] = 0;
	}
	for (__u32 k = 0; k < C_N; k++) {
		__u32 hi = b * C_N + k;
		struct hll_reg *h = bpf_map_lookup_percpu_elem(&hll, &hi, cpu);
		if (!h) continue;
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < HLL_M / 8; i++)
			((volatile __u64 *)h->r)[i] = 0;
	}
	struct ss_bank *sb = bpf_map_lookup_percpu_elem(&ss, &b, cpu);
	if (sb) {
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < sizeof(*sb) / 8; i++)
			((volatile __u64 *)sb)[i] = 0;
	}
}

static __noinline void lazy_reset(__u32 bank, __u32 ep, __u64 gen_id)
{
	if (bank >= WINDOW_UNPINNED) return;
	__u32 z = 0;
	struct bank_tag *t = bpf_map_lookup_elem(&btag, &z);
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &z);
	if (!t) return;
	__u32 b = bank & 1;
	if (t->ep[b] != ep) {
		bank_zero(b, bpf_get_smp_processor_id());
		t->ep[b] = ep;
		if (w) {
			w->bank_gen[b] = 0;
			w->mixed[b] = 0;
		}
	}
	if (w && gen_id) {
		if (!w->bank_gen[b]) w->bank_gen[b] = gen_id;
		else if (w->bank_gen[b] != gen_id) w->mixed[b] = 1;
	}
}

/* OFFERED */
static __noinline void pk_hll(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || x->cls >= C_N) return;
	__u32 k = x->cls;
	__u64 id = k == C_ARP ? mac64(x->p.smac) : (__u64)x->p.src;
	__u64 h = mix64(id ^ ((__u64)c->seed << 32 | 0x9e3779b9U));
	__u32 hi = (x->bank & 1) * C_N + k;
	struct hll_reg *hr = bpf_map_lookup_elem(&hll, &hi);
	if (!hr) return;
	__u32 j = hll_idx(h) & (HLL_M - 1), rho = hll_rho(h);
	if (hr->r[j] < rho) hr->r[j] = (__u8)rho;
}

static __noinline int pk_offered(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return -1;
	__u32 k = x->cls;
	struct pc_bank *pb = pcb_get(x->bank);
	if (!pb || k >= C_N) return -1;
	pb->off_total++;
	pb->off_pkts[k]++;
	pb->off_bytes[k] += x->p.len;
	if (k == C_TCP && !x->p.is_frag && (x->p.tcpflags & 0x12) == 0x02)
		pb->tcp_syn++;
	__u32 l = x->p.len, bin = l <= 64 ? 0 : l <= 128 ? 1 : l <= 256 ? 2 : l <= 512 ? 3 :
	                          l <= 768 ? 4 : l <= 1024 ? 5 : l <= 1400 ? 6 : 7;
	pb->szh[k][bin]++;
	__u64 d = x->now > x->ws ? x->now - x->ws : 0;
	__u64 si = (d * c->recip_sub) >> 32;
	if (si > 15) si = 15;
	pb->sub[k][si]++;
	if (c->cpu_overload_pps && c->sketch_factor > 1) {
		if (d < LAPIS_OVERLOAD_MIN_NS) d = LAPIS_OVERLOAD_MIN_NS;
		if (d > c->window_ns) d = c->window_ns;
		if (!pb->sketch_factor && pb->off_total > (__u64)c->cpu_overload_pps * d / L_NS)
			pb->sketch_factor = c->sketch_factor;
		__u32 factor = pb->sketch_factor;
		if (factor > 1) {
			x->sampling = 1;
			x->skip_sketch = !!(pb->off_total & (factor - 1));
		}
	}
	if (!x->skip_sketch) pk_hll(x, c);
	return 0;
}

/* S1 sanity */
static __always_inline int bogon_src(__u32 src_be, const struct lapis_cfg *c)
{
	if ((src_be & c->outside_mask) == c->outside_net) return 0;
#pragma unroll
	for (int i = 0; i < NBOGON_ALLOW; i++)
		if (c->allow_mask[i] && (src_be & c->allow_mask[i]) == c->allow_net[i])
			return 0;
	__u32 s = bpf_ntohl(src_be);
	if ((s >> 24) == 0 || (s >> 24) == 10 || (s >> 24) == 127) return 1;
	if ((s & 0xFFC00000U) == 0x64400000U) return 1;
	if ((s >> 16) == 0xA9FE || (s >> 16) == 0xC0A8) return 1;
	if ((s & 0xFFF00000U) == 0xAC100000U) return 1;
	if ((s >> 8) == 0xC00000 || (s >> 8) == 0xC00002 || (s >> 8) == 0xC05863) return 1;
	if ((s & 0xFFFE0000U) == 0xC6120000U) return 1;
	if ((s >> 8) == 0xC63364 || (s >> 8) == 0xCB0071) return 1;
	if ((s >> 28) >= 0xE) return 1;
	return 0;
}

static __noinline int pk_s1(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	if (x->dir == DIR_FWD) {
		if (p->is_arp) {
			if (__builtin_memcmp(p->smac, p->sha, 6)) return W_DROP_SPOOF;
			return 0;
		}
		if (c->topology == TOPOLOGY_HOST ? host_local_v4(c->outside_if, p->src, c->protected_ip) :
		    (p->src & c->inside_mask) == c->inside_net) return W_DROP_SPOOF;
		if (bogon_src(p->src, c) && !x->dhcp) return W_DROP_BOGON;
	}
	if (p->proto == 6 && (!p->is_frag || p->tcp_hlen)) {
		__u8 f = p->tcpflags;
		if (!f || (f & 3) == 3 || (f & 6) == 6) return W_DROP_FLAGS;
	}
	if (x->dir == DIR_FWD && p->proto == 1 && !p->is_frag) {
		__u8 t = p->icmptype;
		if ((t != 0 && t != 3 && t != 8 && t != 11 && t != 12) ||
		    ((t == 0 || t == 8) && p->icmpcode != 0))
			return W_DROP_ICMPT;
	}
	return 0;
}

/* Space-Saving (per CPU) */
static __always_inline void ss_update(__u32 bank, __u32 cls, __u64 id, __u32 seed)
{
	struct ss_bank *sb = bpf_map_lookup_elem(&ss, &bank);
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
		min_e->err = minc;
	}
}

/* S2 */
static __always_inline int block_source_match(struct port_block_key key, __u32 src, __u64 now)
{
	const __u64 *expires = bpf_map_lookup_elem(&ingress_blocks, &key);
	if (expires && now < *expires)
		return 1;
	key.src = src;
	expires = bpf_map_lookup_elem(&ingress_blocks, &key);
	return expires && now < *expires;
}

static __always_inline int block_port_match(struct port_block_key key, __u32 src, __u64 now)
{
	if (key.dport && block_source_match(key, src, now))
		return 1;
	key.dport = 0;
	return block_source_match(key, src, now);
}

struct prefix_match {
	__u64 now;
	__u32 src, dst;
	__u16 dport;
	__u8 proto, hit;
};

static long match_prefix(void *map, const void *key, const void *value, void *ctx)
{
	(void)map;
	const struct prefix_block_key *rule = key;
	const __u64 *expires = value;
	struct prefix_match *p = ctx;
	if (p->now >= *expires ||
	    (rule->tuple.proto != p->proto &&
	     (rule->tuple.proto != BLOCK_TCP_UDP || p->proto == BLOCK_ICMP_ECHO)) ||
	    (rule->tuple.dport && rule->tuple.dport != p->dport) ||
	    (p->src & rule->src_mask) != rule->tuple.src ||
	    (p->dst & rule->dst_mask) != rule->tuple.dst)
		return 0;
	p->hit = 1;
	return 1;
}

static __always_inline int subnet_blocked(const struct pkt *p, __u64 now)
{
	struct prefix_block_key gate = { .tuple.proto = PREFIX_BLOCK_GATE_PROTO };
	const __u64 *latest = bpf_map_lookup_elem(&ingress_prefix, &gate);
	if (!latest || now >= *latest)
		return 0;
	struct prefix_match match = {
		.now = now, .src = p->src, .dst = p->dst, .dport = p->dport, .proto = p->proto,
	};
	bpf_for_each_map_elem(&ingress_prefix, match_prefix, &match, 0);
	return match.hit;
}

static __always_inline int match_acl(const struct acl_rule *rule, __u32 src, __u32 dst,
                                     __u8 proto, __u16 dport)
{
	if ((rule->proto != proto && (rule->proto != BLOCK_TCP_UDP || proto == BLOCK_ICMP_ECHO)) ||
	    (src & rule->src_mask) != rule->src || (dst & rule->dst_mask) != rule->dst)
		return 0;
	if (!rule->nports) return 1;
	for (unsigned i = 0; i < LAPIS_ACL_INTERVALS && i < rule->nports; i++)
		if (dport >= rule->ports[i].first && dport <= rule->ports[i].last) return 1;
	return 0;
}

static long match_multi(void *map, const void *key, const void *value, void *ctx)
{
	(void)map;
	struct prefix_match *p = ctx;
	const __u64 *expires = value;
	if (p->now >= *expires || !match_acl(key, p->src, p->dst, p->proto, p->dport))
		return 0;
	p->hit = 1;
	return 1;
}

struct cfg_acl_ctx {
	const struct lapis_cfg *c;
	__u32 src, dst, count;
	__u16 dport;
	__u8 proto, hit;
};

static long match_cfg_acl_cb(__u32 i, void *opaque)
{
	struct cfg_acl_ctx *a = opaque;
	if (i >= LAPIS_ACL_MAX || i >= a->count) return 1;
	if (match_acl(&a->c->acl[i], a->src, a->dst, a->proto, a->dport)) {
		a->hit = 1;
		return 1;
	}
	return 0;
}

static __always_inline int policy_or_multi_blocked(const struct lapis_cfg *c,
                                                   const struct pkt *p, __u64 now, int dynamic)
{
	if (c->acl_count) {
		struct cfg_acl_ctx actx = {
			.c = c, .src = p->src, .dst = p->dst, .count = c->acl_count,
			.dport = p->dport, .proto = p->proto, .hit = 0,
		};
		bpf_loop(LAPIS_ACL_MAX, match_cfg_acl_cb, &actx, 0);
		if (actx.hit) return 1;
	}
	if (!dynamic) return 0;
	struct acl_rule gate = { .proto = PREFIX_BLOCK_GATE_PROTO };
	const __u64 *latest = bpf_map_lookup_elem(&ingress_multi, &gate);
	if (!latest || now >= *latest) return 0;
	struct prefix_match match = {
		.now = now, .src = p->src, .dst = p->dst, .dport = p->dport, .proto = p->proto,
	};
	bpf_for_each_map_elem(&ingress_multi, match_multi, &match, 0);
	return match.hit;
}

static __always_inline int dynamic_blocks_active(__u64 now)
{
	__u32 zero = 0;
	const __u64 *gate = bpf_map_lookup_elem(&block_gate, &zero);
	__u64 expires = gate ? L_READ_ONCE(*gate) : 0;
	return !expires || now < expires;
}

static __noinline int ingress_blocked(const struct lapis_cfg *c, const struct pkt *p, __u64 now, int dynamic)
{
	if (p->is_arp || (!dynamic && !c->acl_count) ||
	    (c->gateway_ip && (p->src == c->gateway_ip || p->dst == c->gateway_ip)))
		return 0;
	struct port_block_key key = { .dst = p->dst, .dport = p->dport, .proto = p->proto };
	if (p->proto == BLOCK_ICMP_ECHO)
		return p->icmptype == 8 && !p->icmpcode &&
		       ((dynamic && (block_source_match(key, p->src, now) || subnet_blocked(p, now))) ||
		        policy_or_multi_blocked(c, p, now, dynamic));
	if (p->proto != 6 && p->proto != 17)
		return 0;
	if (!dynamic) return policy_or_multi_blocked(c, p, now, 0);
	if (block_port_match(key, p->src, now))
		return 1;
	key.proto = BLOCK_TCP_UDP;
	return block_port_match(key, p->src, now) || subnet_blocked(p, now) ||
	       policy_or_multi_blocked(c, p, now, 1);
}

static __always_inline __u32 idx_src(__u64 id, __u32 cls, __u32 seed, __u32 shift)
{
	return (__u32)(mix64(id ^ ((__u64)(cls + 1) << 56) ^ seed) >> shift);
}

static __noinline int proof_budget(const struct pctx *x, const struct lapis_cfg *c,
                                   const struct gcra_p *limit)
{
	if (!limit->T_ns) return 1;
	__u32 i = x->policy_slot * LAPIS_VER_BUD +
	          (idx_src(x->key.id, x->cls, c->seed, LAPIS_VER_BUD_SHIFT) & (LAPIS_VER_BUD - 1));
	__u64 *tat = lapis_meter_tat(bpf_map_lookup_elem(&ver_bud, &i));
	if (!tat) return 0;
	return gres(gcra_cas(tat, x->now, limit->T_ns, limit->tau_ns), 1, x->cls);
}

static __always_inline __u64 blocked_expiry(const struct skey *key, const struct pctx *x)
{
	struct blocked_ent *be = bpf_map_lookup_elem(&blocked, key);
	if (!be) return 0;
	__u64 gen = L_READ_ONCE(be->created_gen_id);
	L_BARRIER(be->exp_ns);
	__u64 exp = L_READ_ONCE(be->exp_ns);
	L_BARRIER(be->exp_ns);
	if (gen != L_READ_ONCE(be->created_gen_id) || (x->rejected_gen && gen == x->rejected_gen))
		return 0;
	return exp;
}

L_GLOBAL int pk_s2(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	__u64 now = x->now;
	__u32 k = x->cls;
	if (k >= C_N) return 0;
	x->key.cls = k;
	x->key.id = k == C_ARP ? mac64(p->smac) : (__u64)p->src;
	int dynamic = !p->is_arp && dynamic_blocks_active(now);
	if (ingress_blocked(c, p, now, dynamic))
		return W_DROP_BLOCKED;
	__u32 manual_class = p->is_frag ? (__u32)classify_ipv4_l4(p, x->dir) : k;
	if (dynamic && manual_class >= C_ICMP && p->src != c->protected_ip && p->src != c->gateway_ip) {
		const struct manual_block *manual = bpf_map_lookup_elem(&manual_blocks, &p->src);
		if (manual && now < manual->expires[manual_class - C_ICMP])
			return W_DROP_BLOCKED;
	}
	if (k == C_ARP && is_gateway_mac(c, x->key.id)) {
		x->ver = 1;
		return 0;
	}
	if (!p->is_arp && c->gateway_ip && p->src == c->gateway_ip) return 0;

	/* Stage S2 surgical per-source policy from Tier 2B (v5-PerSrc-LODA). */
	if (!p->is_arp && c->v5_mode == V5_MODE_TWOTIER) {
		struct v5_src_policy_ent *pol = bpf_map_lookup_elem(&v5_src_policy, &p->src);
		if (pol && now < L_READ_ONCE(pol->exp_ns)) {
			__u8 act = L_READ_ONCE(pol->action);
			x->v5_ml_act = act;
			if (act == V5_ACT_BLOCK)
				return W_DROP_ML_BLOCK;
			if (act == V5_ACT_PROBATION && c->probation_rl.T_ns &&
			    !gres(gcra_cas(&pol->prob_tat, now, c->probation_rl.T_ns, c->probation_rl.tau_ns), 0, k))
				return W_DROP_ML_PROBATION;
		}
	}

	/* Flat blocked map (no ARRAY_OF_MAPS slot lookup; closes W4-04). */
	__u64 exp = blocked_expiry(&x->key, x);
	if (p->is_frag) {
		struct skey transport = x->key;
		transport.cls = p->proto == 6 ? C_TCP : C_DNS;
		__u64 transport_exp = blocked_expiry(&transport, x);
		if (transport_exp > exp) exp = transport_exp;
	}
	if (exp) {
		if (now < exp) {
			if (k == C_TCP && !p->is_frag && (p->tcpflags & 0x16) == 0x10) {
				struct hs_key fk = { .cip = p->src, .sip = p->dst, .cport = p->sport, .sport = p->dport };
				struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &fk);
				if (fe && flow_live(L_READ_ONCE(fe->exp_ns), now)) {
					x->ver = 1;
					x->ver_ent = 0;
					x->flow = 1;
					return 0;
				}
			}
			return W_DROP_BLOCKED;
		}
		if (now < exp + (__u64)c->probation_s * L_NS) x->prob = 1;
	}
	int tcp_syn = k == C_TCP && !p->is_frag && (p->tcpflags & 0x17) == 0x02;
	if (k != C_ARP && (k != C_TCP || tcp_syn)) {
		struct skey vk = x->key;
		if (k == C_TCP) vk = lapis_tcp_grant_key(p->src, p->dst, p->dport);
		struct verified_ent *ve = bpf_map_lookup_elem(&verified, &vk);
		__u64 grant = ve ? L_READ_ONCE(ve->exp_ns) : 0;
		if (tcp_syn && now >= grant &&
		    (c->flags & (F_ENFORCE | F_CHALLENGE)) == (F_ENFORCE | F_CHALLENGE)) {
			ve = bpf_map_lookup_elem(&chal_grants, &vk);
			if (!ve) ve = bpf_map_lookup_elem(&chal_verified, &vk);
			grant = ve ? L_READ_ONCE(ve->exp_ns) : 0;
		}
		if (now < grant) {
			x->ver = 1;
			x->ver_ent = 1;
		}
	}
	if (!x->ver && k == C_TCP && !p->is_frag && (p->tcpflags & 0x16) == 0x10) {
		struct hs_key fk = { .cip = p->src, .sip = p->dst, .cport = p->sport, .sport = p->dport };
		struct flow_ent *fe = bpf_map_lookup_elem(&tcp_flow, &fk);
		if (fe && flow_live(L_READ_ONCE(fe->exp_ns), now)) { x->ver = 1; x->ver_ent = 0; x->flow = 1; }
	}
	/* Cross-class verified host priority (W2-02): return-path proven host gets verified tier
	 * for benign stateless traffic during M_ATTACK instead of fighting spoofed IPs in LV_L3.
	 * Only strong cryptographic return-path proof (PROOF_TCP) qualifies. */
	if (!x->ver && !p->is_frag && (k == C_ICMP || k == C_UDP || k == C_DNS)) {
		struct verified_host_ent *vh = bpf_map_lookup_elem(&verified_host, &p->src);
		if (vh && now < L_READ_ONCE(vh->exp_ns) &&
		    (L_READ_ONCE(vh->proof_mask) & PROOF_STRONG_MASK))
			x->host_ver = 1;
	}
	return 0;
}

static __always_inline void refresh_expiry(__u64 *current, __u64 expiry)
{
#pragma unroll
	for (unsigned i = 0; i < 3; i++) {
		__u64 old = L_READ_ONCE(*current);
		if (old >= expiry || __sync_val_compare_and_swap(current, old, expiry) == old) return;
	}
}

static __always_inline void mark_host_verified(__u32 ip, __u32 proof_kind, __u64 now, __u32 ttl_s)
{
	if (!ip || !ttl_s) return;
	__u64 until = now + (__u64)ttl_s * L_NS;
	__u32 bit = 1U << (proof_kind & 7U);
	struct verified_host_ent *vh = bpf_map_lookup_elem(&verified_host, &ip);
	if (!vh) {
		struct verified_host_ent val = {.exp_ns = until, .proof_mask = bit};
		long rc = bpf_map_update_elem(&verified_host, &ip, &val, BPF_NOEXIST);
		if (!rc) return;
		if (rc == -EEXIST) vh = bpf_map_lookup_elem(&verified_host, &ip);
		if (!vh) return;
	}
	refresh_expiry(&vh->exp_ns, until);
	if (!(L_READ_ONCE(vh->proof_mask) & bit))
		__sync_fetch_and_or(&vh->proof_mask, bit);
}

static __always_inline long store_expiry(void *map, const void *key, __u64 refresh_at, __u64 deadline)
{
	struct exp_ent *entry = bpf_map_lookup_elem(map, key);
	if (!entry) {
		struct exp_ent value = {.exp_ns = deadline};
		long rc = bpf_map_update_elem(map, key, &value, BPF_NOEXIST);
		if (rc != -EEXIST) return rc;
		entry = bpf_map_lookup_elem(map, key);
		if (!entry) return -ENOENT;
	}
	if (L_READ_ONCE(entry->exp_ns) <= refresh_at) refresh_expiry(&entry->exp_ns, deadline);
	return 0;
}

static __always_inline int store_grant(void *map, const struct skey *key, __u64 now,
                                       const struct verified_ent *value)
{
	struct verified_ent *entry = bpf_map_lookup_elem(map, key);
	if (!entry) {
		long rc = bpf_map_update_elem(map, key, value, BPF_NOEXIST);
		if (rc != -EEXIST) return rc ? -1 : 1;
		entry = bpf_map_lookup_elem(map, key);
		if (!entry) return -1;
	}
	__u64 old = L_READ_ONCE(entry->exp_ns);
	return old <= now && __sync_val_compare_and_swap(&entry->exp_ns, old, value->exp_ns) == old;
}

/* S3 guards */
static __always_inline void mark_mac_known(const __u8 *mac, __u64 until)
{
	__u64 m = mac64(mac);
	struct arp_ent *entry = bpf_map_lookup_elem(&arp_mac, &m);
	if (!entry) {
		struct arp_ent value = {.grant = until, .known_until = until};
		long rc = bpf_map_update_elem(&arp_mac, &m, &value, BPF_NOEXIST);
		if (!rc) return;
		if (rc == -EEXIST) entry = bpf_map_lookup_elem(&arp_mac, &m);
		if (!entry) { cnt_why(C_ARP, W_FAILOPEN_FULL); return; }
	}
	refresh_expiry(&entry->known_until, until);
}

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

static __always_inline void peek_proof(struct pctx *x, __u8 kind, __u64 exp)
{
	x->proof = kind;
	x->proof_exp = exp;
	x->prior_ver = x->ver;
	x->ver = 1;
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
	__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0;
	if (e && !(exp & (HS_ACTIVE_BIT | HS_TRANSIENT)) && exp > x->now &&
	    p->ack == L_READ_ONCE(e->seq) + 1 && p->seq == L_READ_ONCE(e->client_next)) {
		peek_proof(x, PROOF_TCP, exp);
		if (pb) pb->hs_ack_matched++;
	}
	return 0;
}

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
		accept = (flags & 0x16) == 0x10;
	} else if (state == BPF_TCP_NEW_SYN_RECV) {
		accept = flags == 0x10;
	} else if (state == BPF_TCP_SYN_SENT && flags == 0x12) {
		struct tcp_sock *tcp = bpf_skc_to_tcp_sock(sk);
		if (tcp)
			accept = (__s32)(p->ack - (tcp->snd_una + 1)) >= 0 &&
			         (__s32)(tcp->snd_nxt - p->ack) >= 0;
	} else if (state == BPF_TCP_LISTEN && flags == 0x10) {
		__u32 off = p->l3_off, ihl = p->ihl;
		if ((off == 14 || off == 18 || off == 22) && ihl >= 20 && ihl <= 60) {
			void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
			void *ip = data + off;
			struct tcphdr *tcp = ip + ihl;
			if (ip + 20 <= end && (void *)(tcp + 1) <= end)
				accept = bpf_tcp_check_syncookie(sk, ip, 20, tcp, sizeof(*tcp)) == 0;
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
	if (p->ack != L_READ_ONCE(e->seq) + 1 || p->seq != L_READ_ONCE(e->client_next)) {
		finish_handshake(e, &k, exp);
		return 0;
	}
	publish_tcp_flow(&k, x->now, (x->now + (__u64)c->flow_idle_s * L_NS) | FLOW_PASSIVE_BIT);
	if (!finish_handshake(e, &k, 0)) return 0;
	struct skey vk = lapis_tcp_grant_key(p->src, p->dst, p->dport);
	struct verified_ent ve = {.exp_ns = x->now + (__u64)c->ttl_ver_s * L_NS};
	__builtin_memcpy(ve.mac, p->smac, 6);
	int grant = store_grant(&verified, &vk, x->now, &ve);
	if (grant < 0) cnt_why(C_TCP, W_FAILOPEN_FULL);
	else if (grant) mark_mac_known(p->smac, ve.exp_ns);
	/* W2-02: return-path proven host earns bounded cross-class verified_host entry. */
	mark_host_verified(p->src, PROOF_TCP, x->now, c->v5_ver_host_ttl_s ? c->v5_ver_host_ttl_s : c->ttl_ver_s);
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

static __noinline int challenge_classified_ok(const struct pctx *x, const struct lapis_cfg *c)
{
	const __u32 half = LAPIS_UNV_BUD / 2;
	__u32 idx = idx_src(x->key.id, C_TCP, c->seed, 48) & (half - 1);
	__u64 *tat = lapis_meter_tat(bpf_map_lookup_elem(&chal_src, &idx));
	if (!tat || !gres(gcra_cas(tat, x->now, L_NS / 4, L_NS / 4), 0, C_TCP)) return 0;
	__u32 prefix = x->p.src & bpf_htonl(0xFFFFFF00U);
	idx = half + (idx_src(prefix, C_TCP, c->seed, 48) & (half - 1));
	tat = lapis_meter_tat(bpf_map_lookup_elem(&chal_src, &idx));
	__u64 interval = c->chal.T_ns * 16;
	if (interval < L_NS / 16) interval = L_NS / 16;
	__u64 burst = 7 * interval;
	if (c->chal.T_ns && burst > c->chal.tau_ns) burst = c->chal.tau_ns;
	return tat && gres(gcra_cas(tat, x->now, interval, burst), 0, C_TCP);
}

static __noinline int tcp_challenge(struct xdp_md *ctx, struct pctx *x, const struct lapis_cfg *c)
{
	if ((c->flags & (F_ENFORCE | F_CHALLENGE)) != (F_ENFORCE | F_CHALLENGE) ||
	    !(c->secret[0][0] | c->secret[0][1])) return 0;
	struct mode_s *ms = mode_get(x->policy_slot, C_TCP);
	if (!ms || (ms->mode != M_ATTACK && !x->stale)) return 0;
	__u32 l3 = x->p.l3_off;
	if ((l3 != 14 && l3 != 18 && l3 != 22) || x->p.ihl < 20 || x->p.ihl > 60 ||
	    x->p.is_frag || x->p.ip_pl < x->p.tcp_hlen) return 0;
	if (!challenge_classified_ok(x, c)) return 0;
	if (!slice_ok(x, c, LV_CHAL, C_TCP)) return 0;

	__u32 ack = challenge_cookie(c, &x->p, x->now / CHAL_BUCKET_NS);
	__u32 syn_span = 1U + (__u32)(x->p.ip_pl - x->p.tcp_hlen);
	if ((__u32)(ack - (x->p.seq + 1U)) < syn_span) return 0;
	__u32 frame_len = l3 + 40 < 60 ? 60 : l3 + 40;
	int delta = (int)frame_len - (int)x->p.len;
	if (delta && bpf_xdp_adjust_tail(ctx, delta)) return 0;
	__u8 *eth = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	__u8 *ip = eth + l3;
	if (eth + 14 > end || ip + 40 > end) return XDP_DROP;
	if (l3 == 14) {
		if (ip + 46 > end) return XDP_DROP;
		__builtin_memset(ip + 40, 0, 6);
	}
	__u8 *tcp = ip + 20;
	__u8 mac[6];
	__builtin_memcpy(mac, eth, 6);
	__builtin_memcpy(eth, eth + 6, 6);
	__builtin_memcpy(eth + 6, mac, 6);
	ip[0] = 0x45; ip[1] = 0; ip[2] = 0; ip[3] = 40;
	ip[4] = ip[5] = ip[6] = ip[7] = 0;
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
	int mgmt_tuple = is_mgmt_tuple(x, c) && !mgmt_outbound_active(x);
	if (!mgmt_tuple && !slice_ok(x, c, LV_PROOF, C_TCP)) return 0;
	__u64 bucket = x->now / CHAL_BUCKET_NS;
	if (x->p.seq != challenge_cookie(c, &x->p, bucket)) {
		if (!bucket || x->p.seq != challenge_cookie(c, &x->p, bucket - 1)) return 0;
		bucket--;
	}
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
	struct verified_ent grant = {.exp_ns = x->now + (__u64)ttl * L_NS};
	__builtin_memcpy(grant.mac, x->p.smac, 6);
	int stored = store_grant(&chal_grants, &key, x->now, &grant);
	if (stored < 0) cnt_why(C_TCP, W_FAILOPEN_FULL);
	if (stored) cnt_why(C_TCP, W_CHALLENGE_OK);
}

static __noinline int g_dns(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	struct dnsq_ent *e = p->dns_ok && p->qr && p->qcomplete ? bpf_map_lookup_elem(&dns_q, &p->dns_key) : 0;
	if (!p->qcomplete) cnt_why(C_DNS, W_OBS_DNS_INCOMPLETE);
	__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0;
	if (pb) pb->try_[C_DNS]++;
	if (x->now < exp) peek_proof(x, PROOF_DNS, exp);
	return 0;
}

struct svc_search {
	const struct lapis_cfg *c;
	__u64 key;
	__u32 lo, hi, role;
};

static long svc_search_cb(__u32 index, void *data)
{
	struct svc_search *s = data;
	(void)index;
	if (s->lo >= s->hi) return 1;
	__u32 mid = (s->lo + s->hi) >> 1;
	if (mid >= LAPIS_MAX_SERVICES) return 1;
	mid &= LAPIS_MAX_SERVICES - 1;
	__u64 found = s->c->services[mid].key;
	if (found == s->key) {
		s->role = s->c->services[mid].role;
		return 1;
	}
	if (found < s->key) s->lo = mid + 1;
	else s->hi = mid;
	return 0;
}

static __noinline __u32 service_role(const struct lapis_cfg *c, __u64 key)
{
	if (!c) return 0;
	struct svc_search s = {.c = c, .key = key, .lo = 0, .hi = c->service_count, .role = 0};
	if (s.hi > LAPIS_MAX_SERVICES) return 0;
	bpf_loop(9, svc_search_cb, &s, 0);
	return s.role;
}

static __always_inline __u32 lookup_service(const struct lapis_cfg *c, const struct svc_key *key)
{
	__u64 exact = lapis_service_key(key);
	__u64 wildcard = exact & 0xffffff;
#ifdef LAPIS_TEST
	if (!c->service_count) {
		struct svc_ent *entry = bpf_map_lookup_elem(&svc_policy, key);
		if (entry) return entry->role;
		if (!key->ip) return 0;
		struct svc_key fallback = *key;
		fallback.ip = 0;
		entry = bpf_map_lookup_elem(&svc_policy, &fallback);
		return entry ? entry->role : 0;
	}
#endif
	if (!c->service_count) return 0;
	__u32 role = service_role(c, exact);
	if (role || exact == wildcard || c->services[0].key > 0xffffffULL) return role;
	return service_role(c, wildcard);
}

static __noinline int reflection_port(const struct lapis_cfg *c, __u16 port)
{
	const __u16 common[] = {19, 69, 123, 161, 389, 1900, 3702, 5353, 5683, 11211};
	__u32 matches = 0;
#pragma unroll
	for (unsigned i = 0; i < sizeof(common) / sizeof(common[0]); i++)
		matches |= (__u32)(port ^ common[i]) - 1;
#pragma unroll
	for (int i = 0; i < NREFL; i++)
		matches |= (__u32)(port ^ c->refl_port[i]) - 1;
	return port && (matches >> 31);
}

/* UDP: allow-list, client mode, reflection ports, fragments, split pending/active server LRU (W2-05). */
static __noinline int g_udp(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	if (p->is_frag) {
		struct mode_s *mu = mode_get(x->policy_slot, C_UDP);
		struct mode_s *md = mode_get(x->policy_slot, C_DNS);
		__u32 original = p->proto == 6 ? C_TCP : p->proto == 1 ? C_ICMP : C_UDP;
		struct mode_s *mp = mode_get(x->policy_slot, original);
		if ((mu && mu->mode == M_ATTACK) || (md && md->mode == M_ATTACK) || (mp && mp->mode == M_ATTACK))
			return W_DROP_FRAG;
		if (!p->first_frag || p->proto != 17) return 0;
	}
	if (p->quic_undersized) return W_DROP_GUARD;
	struct svc_key sk = {};
	sk.ip = p->dst; sk.port = p->dport; sk.proto = 17;
	__u32 role = lookup_service(c, &sk);
	if (role & SVC_ONE_WAY) x->one_way = 1;
	int client = 0;
	if (!role) {
		if (c->flags & F_UDP_DEFDROP) client = 1;
	} else if ((role & SVC_CLIENT) && !(role & SVC_SERVER)) {
		client = 1;
	}
	if (reflection_port(c, p->sport)) client = 1;
	if (!client) {
		if (!p->is_frag && (role & SVC_SERVER) && !reflection_port(c, p->dport)) {
			struct u5_key key = {.remote = p->src, .local = p->dst,
			                     .rport = p->sport, .lport = p->dport, .proto = 17};
			/* W2-05: check active-only udp_server table; never allocate here on ingress. */
			struct exp_ent *e = bpf_map_lookup_elem(&udp_server, &key);
			__u64 state = e ? L_READ_ONCE(e->exp_ns) : 0;
			if ((state & HS_ACTIVE_BIT) && x->now < (state & UDP_DEADLINE_MASK)) {
				x->ver = 1;
				x->udp_server = 2; /* active session */
			} else {
				x->udp_server = 1; /* pending/new -> touches udp_pending only */
			}
		}
		return 0;
	}
	if (pb && !p->is_frag) pb->try_[C_UDP]++;
	struct u5_key k = {};
	k.remote = p->src; k.local = p->dst; k.rport = p->sport; k.lport = p->dport; k.proto = 17;
	struct exp_ent *e = bpf_map_lookup_elem(&udp_assoc, &k);
	__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0;
	if (x->now < exp) {
		if (!p->is_frag) peek_proof(x, PROOF_UDP, exp);
		return 0;
	}
	return W_DROP_GUARD;
}

static __always_inline struct echo_key inbound_echo_key(const struct pkt *p)
{
	return (struct echo_key){.remote = p->src, .local = p->dst, .id = p->icmpid, .seq = p->icmpseq};
}

static __always_inline int icmp_error_matches(const struct pctx *x)
{
	const struct quoted_ipv4 *q = &x->p.quoted;
	if (q->src != x->p.dst) return 0;
	if (q->proto == 6) {
		struct hs_key key = {.cip = q->dst, .sip = q->src, .cport = q->dport, .sport = q->sport};
		struct flow_ent *flow = bpf_map_lookup_elem(&tcp_flow, &key);
		if (flow && flow_live(L_READ_ONCE(flow->exp_ns), x->now)) return 1;
		struct hs_ent *hs = bpf_map_lookup_elem(&tcp_hs, &key);
		__u64 state = hs ? L_READ_ONCE(hs->exp_ns) : 0;
		return hs && !(state & HS_TRANSIENT) && x->now < (state & ~HS_ACTIVE_BIT) &&
		       L_READ_ONCE(hs->seq) == x->p.quoted_tcp_seq && state == L_READ_ONCE(hs->exp_ns);
	}
	if (q->proto == 17) {
		struct u5_key key = {.remote = q->dst, .local = q->src, .rport = q->dport,
		                     .lport = q->sport, .proto = 17};
		struct exp_ent *udp = bpf_map_lookup_elem(&udp_quote, &key);
		return udp && x->now < L_READ_ONCE(udp->exp_ns);
	}
	if (q->proto == 1) {
		struct echo_key key = {.remote = q->dst, .local = q->src, .id = q->icmpid, .seq = q->icmpseq};
		struct exp_ent *echo = bpf_map_lookup_elem(&icmp_echo, &key);
		return echo && x->now < L_READ_ONCE(echo->exp_ns);
	}
	return 0;
}

static __noinline int g_icmp(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	__u8 t = p->icmptype;
	struct pc_bank *pb = pcb_get(x->bank);
	if (t == 0) {
		if (pb) pb->try_[C_ICMP]++;
		struct echo_key k = inbound_echo_key(p);
		struct exp_ent *e = bpf_map_lookup_elem(&icmp_echo, &k);
		__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0;
		if (x->now < exp) peek_proof(x, PROOF_ECHO, exp);
		return 0;
	}
	if (t == 3 || t == 11 || t == 12) {
		if (t == 3 && p->icmpcode == 4) {
			__u16 mtu = p->icmp_mtu;
			if (!p->quoted.df || p->quoted.total_len <= 68 ||
			    (mtu && (mtu < 68 || mtu >= p->quoted.total_len))) return W_DROP_GUARD;
		}
		if (!icmp_error_matches(x)) return W_DROP_GUARD;
		x->special = SP_ICMPERR;
	}
	return 0;
}

static __noinline int g_arp(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	__u64 mac = x->key.id;
	struct arp_ent *ae = bpf_map_lookup_elem(&arp_mac, &mac);
	if (pb) pb->try_[C_ARP]++;
	x->special = SP_ARP;
	if (ae && x->now < L_READ_ONCE(ae->known_until) && (p->arpop == 1 || p->arpop == 2)) {
		x->ver = 1;
	}
	return 0;
}

/* S4 hierarchical budget */
static __noinline int unverified_source_ok(const struct pctx *x, const struct lapis_cfg *c, __u32 k)
{
	struct gcra_p g = c->l1u[k];
	if (!g.T_ns) return 1;
	if (x->prob) g.T_ns *= 2;
	__u32 i = x->policy_slot * LAPIS_UNV_BUD + (idx_src(x->key.id, k, c->seed, 48) & (LAPIS_UNV_BUD - 1));
	__u64 *t = lapis_meter_tat(bpf_map_lookup_elem(&unv_bud, &i));
	return !t || gres(gcra_cas(t, x->now, g.T_ns, g.tau_ns), 0, k);
}

static __noinline int unverified_budget(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	__u32 k = x->cls;
	if (k >= C_N) return 0;
	if (k == C_DNS && !slice_ok(x, c, LV_DNSU, C_DNS)) return W_DROP_DNS_UNM;
	if (k == C_ICMP && x->p.icmptype == 0 && !slice_ok(x, c, LV_ICMPU, C_ICMP)) return W_DROP_GUARD;
	if (!unverified_source_ok(x, c, k)) return W_DROP_L1;
	struct gcra_p g2 = c->l2[k];
	if (g2.T_ns) {
		struct mode_s *ms = mode_get(x->policy_slot, k);
		__u32 mode = ms ? L_READ_ONCE(ms->mode) : M_NORMAL;
		if (mode == M_SUSPECT) {
			g2.T_ns <<= 2;
			g2.tau_ns >>= 1;
		} else if (mode == M_ATTACK) {
			g2.T_ns <<= 3;
			g2.tau_ns >>= 3;
		}
		__u32 prefix = x->p.src & bpf_htonl(0xFFFFFF00U);
		__u32 j = x->policy_slot * LAPIS_PFX_BUD + (idx_src(prefix, k, c->seed, 50) & (LAPIS_PFX_BUD - 1));
		__u64 *q = lapis_meter_tat(bpf_map_lookup_elem(&pfx_bud, &j));
		if (q && !gres(gcra_cas(q, x->now, g2.T_ns, g2.tau_ns), 0, k)) return W_DROP_L2;
	}
	return slice_ok(x, c, LV_L3, k) ? 0 : W_DROP_L3;
}

static __always_inline void ver_syn_abuse(struct pctx *x, const struct lapis_cfg *c)
{
	struct pc_bank *pb = pcb_get(x->bank);
	if (pb) {
		if (pb->off_ver[C_TCP]) pb->off_ver[C_TCP]--;
		pb->off_unver[C_TCP]++;
		pb->try_[C_TCP]++;
	}
	if (!x->skip_sketch) ss_update(x->bank, C_TCP, x->key.id, c->seed);
}

static __noinline int tcp_cps_ok(const struct pctx *x, const struct lapis_cfg *c)
{
	int rule = lapis_cps_index(c, lapis_cps_key(x->p.dst, x->p.dport));
	if (rule < 0 && x->p.dst) rule = lapis_cps_index(c, lapis_cps_key(0, x->p.dport));
	if (rule < 0 || (__u32)rule >= LAPIS_TCP_CPS_RULES) return 1;
	if (x->p.first_frag && !x->p.tcp_hlen) return 0;
	__u32 idx = x->policy_slot * LAPIS_TCP_CPS_RULES + (__u32)rule;
	__u64 *tat = bpf_map_lookup_elem(&tcp_cps_tat, &idx);
	const struct gcra_p *limit = &c->tcp_cps[rule].limit;
	return tat && gres(gcra_cas(tat, x->now, limit->T_ns, limit->tau_ns), 0, C_TCP) == 1;
}

L_GLOBAL int pk_budget(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	__u32 k = x->cls;
	if (k >= C_N || x->dir == DIR_REV || x->special == SP_DONE) return 0;
	if (x->special == SP_IPV6) {
		__u32 pool = x->v6_level == LV_IPV6_L4 && x->ver ? C_TCP : k;
		if (!slice_ok(x, c, x->v6_level, pool))
			return x->v6_level == LV_IPV6_FRAG ? W_DROP_FRAG : W_DROP_L4;
		return 0;
	}
	if (x->special == SP_ARP) {
		if (x->ver) {
			if (!proof_budget(x, c, &c->arp_known)) return W_DROP_L1;
		} else if (!slice_ok(x, c, LV_L3, C_ARP)) {
			return W_DROP_L3;
		}
		return slice_ok(x, c, LV_L4, C_ARP) ? 0 : W_DROP_L4;
	}
	if (x->special == SP_ICMPERR) {
		if (!unverified_source_ok(x, c, k)) return W_DROP_L1;
		if (!(x->p.icmptype == 3 && x->p.icmpcode == 4) && !slice_ok(x, c, LV_ICMPE, C_ICMP))
			return W_DROP_L3;
		return slice_ok(x, c, LV_L4, k) ? 0 : W_DROP_L4;
	}
	if (x->mgmt) return slice_ok(x, c, LV_MGMT, C_TCP) ? 0 : W_DROP_MGMT;

	/* W2-07: dedicated IPv4 fragment budget in all modes (first & non-first). */
	if (!x->p.is_arp && x->p.is_frag && !slice_ok(x, c, LV_IPV4_FRAG, C_UDP))
		return W_DROP_FRAG;

	/* W2-02: cross-class verified host priority for benign stateless classes during M_ATTACK. */
	int use_host_ver = 0;
	if (!x->ver && x->host_ver && !x->p.is_frag &&
	    (k == C_UDP || k == C_DNS || (k == C_ICMP && x->p.icmptype == 8 && x->p.icmpcode == 0))) {
		struct mode_s *ms = mode_get(x->policy_slot, k);
		if (ms && L_READ_ONCE(ms->mode) == M_ATTACK)
			use_host_ver = 1;
	}

	if (x->ver || use_host_ver) {
		int tcp_syn = k == C_TCP && x->ver_ent;
		if (tcp_syn && !unverified_source_ok(x, c, k)) {
			ver_syn_abuse(x, c);
			return W_DROP_L1;
		}
		if (!proof_budget(x, c, &c->l1v[k])) {
			if (tcp_syn) ver_syn_abuse(x, c);
			return W_DROP_L1;
		}
	} else {
		int verdict = unverified_budget(x, c);
		if (verdict) return verdict;
	}
	if (!slice_ok(x, c, LV_L4, k))
		return W_DROP_L4;
	const struct pkt *p = &x->p;
	if (c->tcp_cps_count && p->proto == 6 && (!p->is_frag || p->first_frag) &&
	    ((p->tcpflags & 0x17) == 0x02 || (p->first_frag && !p->tcp_hlen)) &&
	    !tcp_cps_ok(x, c)) return W_DROP_TCP_CPS;
	return 0;
}

/* S5 commit */
L_GLOBAL int pk_admit(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c || x->cls >= C_N) return 0;
	__u64 exp = x->proof_exp;
	int claimed = 0;
	switch (x->proof) {
	case PROOF_TCP:
		claimed = admit_tcp(x, c);
		break;
	case PROOF_DNS: {
		struct dnsq_ent *e = bpf_map_lookup_elem(&dns_q, &x->p.dns_key);
		claimed = e && exp && __sync_val_compare_and_swap(&e->exp_ns, exp, 0) == exp;
		x->dnsmatch = claimed;
		break;
	}
	case PROOF_ECHO: {
		struct echo_key key = inbound_echo_key(&x->p);
		struct exp_ent *e = bpf_map_lookup_elem(&icmp_echo, &key);
		claimed = e && exp && __sync_val_compare_and_swap(&e->exp_ns, exp, 0) == exp;
		break;
	}
	case PROOF_UDP:
		claimed = 1;
		break;
	default:
		claimed = x->special == SP_ARP && x->ver;
		break;
	}
	/* W2-05: active sessions refresh udp_server; pending traffic ONLY writes udp_pending. */
	if (x->udp_server == 2) {
		const struct pkt *p = &x->p;
		struct u5_key key = {.remote = p->src, .local = p->dst,
		                     .rport = p->sport, .lport = p->dport, .proto = 17};
		struct exp_ent *e = bpf_map_lookup_elem(&udp_server, &key);
		if (e) {
			__u64 state = L_READ_ONCE(e->exp_ns);
			__u64 deadline = state & UDP_DEADLINE_MASK;
			if ((state & HS_ACTIVE_BIT) && x->now < deadline &&
			    deadline - x->now <= ASSOC_TTL_NS / 2) {
				__u64 next = deadline | HS_ACTIVE_BIT | UDP_SEEN;
				if (next != state) __sync_val_compare_and_swap(&e->exp_ns, state, next);
			}
		}
	} else if (x->udp_server == 1) {
		const struct pkt *p = &x->p;
		struct u5_key key = {.remote = p->src, .local = p->dst,
		                     .rport = p->sport, .lport = p->dport, .proto = 17};
		struct exp_ent *e = bpf_map_lookup_elem(&udp_pending, &key);
		__u64 first = (x->now + TTL_STATE_NS) & UDP_DEADLINE_MASK;
		if (!e) {
			struct exp_ent pending = {.exp_ns = first};
			bpf_map_update_elem(&udp_pending, &key, &pending, BPF_NOEXIST);
		} else {
			__u64 state = L_READ_ONCE(e->exp_ns);
			__u64 deadline = state & UDP_DEADLINE_MASK, next = state;
			if (x->now >= deadline)
				next = first;
			else if ((state & UDP_PHASE_MASK) == UDP_REPLIED)
				next = first | UDP_SECOND;
			if (next != state) __sync_val_compare_and_swap(&e->exp_ns, state, next);
		}
	}
	if (x->proof != PROOF_NONE && !claimed) {
		x->ver = x->prior_ver;
		if (x->mgmt) {
			x->mgmt = 0;
			int w = pk_budget(x, c);
			if (w) return w;
		} else if (!x->ver) return unverified_budget(x, c);
	}
	struct pc_bank *pb = pcb_get(x->bank);
	if (pb) {
		__u32 k = x->cls;
		if (k < C_N) {
			if (claimed) pb->ok_[k]++;
			if (x->ver) pb->pass_ver[k]++;
		}
	}
	return 0;
}

/* Reverse path (protected-host egress evidence) */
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
	finish_handshake(pending, key, 0);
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

#include "v5_decide.h"

/* Packets from the protected host never face budgets. They feed protocol evidence & reply_pkts. */
L_GLOBAL int pk_reverse(struct pctx *x, const struct lapis_cfg *c)
{
	if (!x || !c) return 0;
	const struct pkt *p = &x->p;
	__u64 now = x->now;
	if (p->is_frag) return 0;
	if (c->v5_mode != V5_MODE_MACRO_ONLY)
		v5_observe_src_rev(p->dst);
	__u32 vh_ttl = c->v5_ver_host_ttl_s ? c->v5_ver_host_ttl_s : c->ttl_ver_s;
	if (p->proto == 6) {
		__u8 f = p->tcpflags;
		struct hs_key k = {};
		k.cip = p->dst; k.sip = p->src; k.cport = p->dport; k.sport = p->sport;
		if (f & 0x04) {
			reset_tcp(&k);
		} else if ((f & 0x03) == 0x02) {
			struct hs_ent v = {.seq = p->seq, .client_next = p->ack, .exp_ns = now + TTL_STATE_NS};
			if (!(f & 0x10)) {
				__u32 payload = p->ip_pl;
				if (payload == 65535) payload = p->len - p->l3_off - p->ihl;
				v.client_next = p->seq + 1 + (payload - p->tcp_hlen);
				v.exp_ns = (now + FLOW_NEW_NS) | HS_ACTIVE_BIT;
			} else {
				v5_observe_rev(1U, 0U, c->ncpu);
			}
			record_handshake(&k, &v);
		} else if (f & 0x10) {
			__u64 idle = (__u64)c->flow_idle_s * L_NS;
			struct flow_ent *e = bpf_map_lookup_elem(&tcp_flow, &k);
			if (!e || !L_READ_ONCE(e->exp_ns)) {
				complete_active_tcp(p, &k, now, idle, vh_ttl);
				return 0;
			}
			if (f & 0x01) {
#pragma unroll
				for (int i = 0; i < 3; i++) {
					__u64 old = L_READ_ONCE(e->exp_ns);
					__u64 deadline = old & FLOW_DEADLINE_MASK;
					if (!flow_live(old, now)) break;
					if (deadline > now + FLOW_CLOSE_NS)
						deadline = now + FLOW_CLOSE_NS;
					__u64 closing = deadline | (old & FLOW_PROOF_MASK) | FLOW_CLOSING_BIT;
					if (__sync_val_compare_and_swap(&e->exp_ns, old, closing) == old)
						break;
				}
			} else {
				__u64 old = L_READ_ONCE(e->exp_ns);
				__u64 deadline = old & FLOW_DEADLINE_MASK;
				if (!(old & FLOW_CLOSING_BIT) && flow_live(old, now) && deadline < now + idle / 2)
					__sync_val_compare_and_swap(&e->exp_ns, old, (now + idle) | (old & FLOW_PROOF_MASK));
			}
		}
	} else if (p->proto == 17) {
		struct u5_key key = {.remote = p->dst, .local = p->src, .rport = p->dport,
		                     .lport = p->sport, .proto = 17};
		if (store_expiry(&udp_quote, &key, now + TTL_STATE_NS, now + 2 * TTL_STATE_NS))
			cnt_why(C_UDP, W_FAILOPEN_FULL);
		if (p->dport == 53) {
			if (p->dns_ok && !p->qr && p->qcomplete) {
				struct dnsq_ent v = {.qfp = p->qfp, .exp_ns = now + TTL_STATE_NS};
				struct dnsq_ent *entry = bpf_map_lookup_elem(&dns_q, &p->dns_key);
				long rc = entry ? 0 : bpf_map_update_elem(&dns_q, &p->dns_key, &v, BPF_NOEXIST);
				if (rc)
					entry = bpf_map_lookup_elem(&dns_q, &p->dns_key);
				if (entry) refresh_expiry(&entry->exp_ns, v.exp_ns);
				else if (rc) cnt_why(C_DNS, W_FAILOPEN_FULL);
			}
			return 0;
		}
		struct svc_key sk = {};
		sk.ip = p->src; sk.port = p->sport; sk.proto = 17;
		if (lookup_service(c, &sk) & SVC_SERVER) {
			if (p->quic_undersized || reflection_port(c, p->sport) ||
			    reflection_port(c, p->dport)) return 0;
			/* W2-05: refresh active udp_server if already promoted, else advance udp_pending. */
			struct exp_ent *ae = bpf_map_lookup_elem(&udp_server, &key);
			__u64 astate = ae ? L_READ_ONCE(ae->exp_ns) : 0;
			if ((astate & HS_ACTIVE_BIT) && now < (astate & UDP_DEADLINE_MASK)) {
				if ((astate & UDP_PHASE_MASK) == UDP_SEEN) {
					__u64 next = ((now + ASSOC_TTL_NS) & UDP_DEADLINE_MASK) | HS_ACTIVE_BIT;
					__sync_val_compare_and_swap(&ae->exp_ns, astate, next);
				}
				return 0;
			}
			struct exp_ent *pe = bpf_map_lookup_elem(&udp_pending, &key);
			__u64 pstate = pe ? L_READ_ONCE(pe->exp_ns) : 0;
			if (pe && now < (pstate & UDP_DEADLINE_MASK)) {
				__u64 phase = pstate & UDP_PHASE_MASK;
				if (phase == UDP_FIRST) {
					__u64 next = ((now + TTL_STATE_NS) & UDP_DEADLINE_MASK) | UDP_REPLIED;
					if (__sync_val_compare_and_swap(&pe->exp_ns, pstate, next) == pstate)
						v5_observe_rev(0U, 1U, c->ncpu);
				} else if (phase == UDP_SECOND) {
					struct exp_ent active = {
						.exp_ns = ((now + ASSOC_TTL_NS) & UDP_DEADLINE_MASK) | HS_ACTIVE_BIT,
					};
					if (!bpf_map_update_elem(&udp_server, &key, &active, BPF_ANY))
						bpf_map_delete_elem(&udp_pending, &key);
				}
			}
		} else if (store_expiry(&udp_assoc, &key, now + ASSOC_TTL_NS / 2, now + ASSOC_TTL_NS)) {
			cnt_why(C_UDP, W_FAILOPEN_FULL);
		}
	} else if (p->proto == 1 && p->icmptype == 8 && !p->icmpcode) {
		struct echo_key k = {};
		k.remote = p->dst; k.local = p->src; k.id = p->icmpid; k.seq = p->icmpseq;
		struct exp_ent v = { .exp_ns = now + TTL_STATE_NS };
		struct exp_ent *entry = bpf_map_lookup_elem(&icmp_echo, &k);
		long rc = entry ? 0 : bpf_map_update_elem(&icmp_echo, &k, &v, BPF_NOEXIST);
		if (rc)
			entry = bpf_map_lookup_elem(&icmp_echo, &k);
		if (entry) refresh_expiry(&entry->exp_ns, v.exp_ns);
		else if (rc) cnt_why(C_ICMP, W_FAILOPEN_FULL);
	}
	return 0;
}

static __always_inline int pass_unmetered(struct pctx *x, const struct lapis_cfg *c)
{
	if (x) x->special = SP_DONE;
	return pk_budget(x, c) ? XDP_DROP : XDP_PASS;
}

static __always_inline int verdict_drop(struct pctx *x, const struct lapis_cfg *c, __u32 why)
{
	__u32 cls = why == W_DROP_TCP_CPS ? C_TCP : why == W_DROP_DNS_UNM ? C_DNS : x->cls;
	cnt_why(cls, why);
	struct pc_bank *pb = pcb_get(x->bank);
	if (pb && x->cls < C_N) {
		pb->drops[x->cls]++;
		if (why == W_DROP_L4) pb->l4hit[x->cls]++;
	}
	return (c->flags & F_ENFORCE) ? XDP_DROP : pass_unmetered(x, c);
}

static __always_inline int lapis_forward_guard(struct xdp_md *ctx, struct pctx *x, const struct lapis_cfg *c)
{
	switch (x->cls) {
	case C_TCP:
		g_tcp(x);
		if (c->topology == TOPOLOGY_HOST) host_tcp_tier1(ctx, x);
		return 0;
	case C_DNS:  return g_dns(x);
	case C_UDP:
		if (x->dhcp) return 0;
		if (x->p.proto == 17 && (!x->p.is_frag || x->p.first_frag) &&
		    host_strict_sockets(c)) {
			const struct pkt *p = &x->p;
			struct bpf_sock_tuple tuple = {.ipv4 = {.saddr = p->src, .daddr = p->dst,
			                  .sport = bpf_htons(p->sport), .dport = bpf_htons(p->dport)}};
			struct bpf_sock *sk = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
			if (!sk) return W_DROP_GUARD;
			bpf_sk_release(sk);
		}
		int why = g_udp(x, c);
		if (!why && x->p.first_frag && x->p.proto == 17 && x->p.sport == 53 &&
		    !slice_ok(x, c, LV_DNSU, C_DNS)) return W_DROP_DNS_UNM;
		return why;
	case C_ICMP: return g_icmp(x);
	case C_ARP:  return g_arp(x);
	}
	return 0;
}

static __noinline void window_enter(struct epoch_s *e, struct pctx *x)
{
	__u32 z = 0;
	x->bank = WINDOW_UNPINNED;
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &z);
	if (!w) goto unpinned;
#pragma clang loop unroll(disable)
	for (int tries = 0; tries < 8; tries++) {
		__u32 s1 = L_READ_ONCE(e->seq);
		if (s1 & 1) {
#if !defined(__BPF__) && (defined(__x86_64__) || defined(__i386__))
			__builtin_ia32_pause();
#endif
			continue;
		}
		L_BARRIER(e->seq);
		__u32 ep = L_READ_ONCE(e->epoch);
		__u64 ws = L_READ_ONCE(e->ws_ns);
		L_BARRIER(e->seq);
		__u32 s2 = L_READ_ONCE(e->seq);
		if (s1 != s2) continue;
		__u32 bank = ep & 1;
		L_RMW_ADD(w->active[bank], 1);
		if (L_READ_ONCE(e->seq) == s1 && L_READ_ONCE(e->epoch) == ep) {
			x->ep = ep;
			x->ws = ws;
			x->bank = bank;
			return;
		}
		L_RMW_ADD(w->active[bank], (__u32)-1);
	}
unpinned:
	cnt_why(C_N, W_FAILOPEN_CAS);
}

static __always_inline void window_leave(struct epoch_s *e, __u32 bank)
{
	(void)e;
	if (bank >= WINDOW_UNPINNED) return;
	__u32 z = 0;
	struct win_cpu_s *w = bpf_map_lookup_elem(&win_cpu, &z);
	if (w) L_RMW_ADD(w->active[bank & 1], (__u32)-1);
}

static __noinline void pk_offered_proof(struct pctx *x, const struct lapis_cfg *c, int sketch)
{
	__u32 k = x->cls;
	struct pc_bank *pb = pcb_get(x->bank);
	if (!pb || k >= C_N) return;
	if (x->ver) {
		pb->off_ver[k]++;
	} else {
		pb->off_unver[k]++;
		if (sketch && !x->skip_sketch) ss_update(x->bank, k, x->key.id, c->seed);
	}
}

static __always_inline int forward_registered(struct xdp_md *ctx, struct pctx *x,
                                              const struct lapis_cfg *c)
{
	lazy_reset(x->bank, x->ep, x->gen_id);
	pk_offered(x, c);
	v5_observe_fwd(x, c);
	int w = pk_s1(x, c);
	if (!w) w = pk_s2(x, c);
	if (w) {
		pk_offered_proof(x, c, 0);
		return verdict_drop(x, c, w);
	}
	w = lapis_forward_guard(ctx, x, c);
	if (!w && c->mgmt.limit.T_ns && x->cls == C_TCP) classify_management(x, c);
	pk_offered_proof(x, c, 1);
	if (w) return verdict_drop(x, c, w);

	/* Tier 2B O(1) per-source observer: ONLY runs for verified / verified_host (non-spoofed)
	 * traffic that passed S1+S2+S3 -> 0 spoofed LRU allocations (Wang et al. 2022). */
	v5_observe_src_fwd(x, c);

	int rst_proof = 0;
	if (x->cls == C_TCP && x->p.proto == 6 && !x->p.is_frag) {
		if (x->p.tcpflags == 0x04) {
			struct mode_s *mode = mode_get(x->policy_slot, C_TCP);
			__u32 since = mode ? L_READ_ONCE(mode->since_epoch) : 0;
			if (x->stale || (mode && L_READ_ONCE(mode->mode) != M_NORMAL) ||
			    (since && (__u64)(x->ep - since) * c->window_ns < 2 * CHAL_BUCKET_NS))
				rst_proof = tcp_rst_peek(x, c);
		}
		if ((x->p.tcpflags & 0x17) == 0x02 && !x->ver) {
			int t = tcp_challenge(ctx, x, c);
			if (t) return t;
		}
	}
	w = pk_budget(x, c);
	if (w) return verdict_drop(x, c, w);
	if (rst_proof) {
		tcp_rst_admit(x, c);
		return XDP_DROP;
	}
	w = pk_admit(x, c);
	if (w) return verdict_drop(x, c, w);
	cnt_why(x->cls, x->mgmt ? W_PASS_MGMT : x->cls == C_DNS ? (x->dnsmatch ? W_PASS_DNS_MATCH : W_PASS_DNS_BUDGET) :
	                x->flow ? W_PASS_FLOW : x->ver ? W_PASS_VERIFIED : W_PASS_BUDGET);
	return XDP_PASS;
}

#include "ipv6.h"

static __always_inline int lapis_process(struct xdp_md *ctx, const struct lapis_gen_bundle *b, const struct bundle_view *view)
{
	__u32 z = 0;
	const struct lapis_cfg *c = &b->cfg;
	struct pctx *x = bpf_map_lookup_elem(&pctx_scratch, &z);
	if (!x) return XDP_ABORTED;
	__builtin_memset(&x->now, 0, offsetof(struct pctx, v6) - offsetof(struct pctx, now));
	x->rejected_gen = view->rejected_gen;
	x->policy_slot = view->slot;
	x->gen_id = b->gen_id;
	int r = lapis_parse_xdp(ctx, &x->p);
	__u32 ing = L_INGRESS(ctx);
	if (r == 0) {
		if (c->flags & F_IPV6_GUARD_L4) {
			if (ing == c->outside_if) {
				int act = guard_ipv6(ctx, x, c);
				if (act) return act;
			} else if (c->topology == TOPOLOGY_INLINE && ing == c->inside_if) {
				observe_ipv6_inline(ctx, x);
			}
		}
		cnt_why(C_N, W_UNSUPPORTED);
		return pass_unmetered(x, c);
	}
	if (r < 0) {
		x->cls = C_N;
		cnt_why(C_N, W_DROP_MALFORMED);
		return (ing == c->outside_if && (c->flags & F_ENFORCE)) ? XDP_DROP : pass_unmetered(x, c);
	}
	if (x->p.dhcp_reply_header) x->dhcp = host_dhcp_reply(&x->p, c, ing);
	if (!x->dhcp && !in_scope(&x->p, c, ing)) {
		__u64 now = L_NOW();
		if (ing == c->outside_if &&
		    ingress_blocked(c, &x->p, now, dynamic_blocks_active(now))) {
			int cls = classify(&x->p, DIR_FWD);
			cnt_why(cls < 0 ? C_N : (__u32)cls, W_DROP_BLOCKED);
			return (c->flags & F_ENFORCE) ? XDP_DROP : pass_unmetered(x, c);
		}
		cnt_why(C_N, W_OUT_OF_SCOPE);
		return pass_unmetered(x, c);
	}
	x->dir = c->topology == TOPOLOGY_INLINE && ing == c->inside_if ? DIR_REV : DIR_FWD;
	int cls = classify(&x->p, x->dir);
	if (cls < 0) {
		if (x->dir == DIR_FWD && (c->flags & (F_ENFORCE | F_DROP_UNSUP)) == (F_ENFORCE | F_DROP_UNSUP)) {
			cnt_why(C_N, W_DROP_PROTO);
			return XDP_DROP;
		}
		cnt_why(C_N, W_UNSUPPORTED);
		return pass_unmetered(x, c);
	}
	x->cls = cls;
	struct epoch_s *e = bpf_map_lookup_elem(&epoch, &z);
	if (!e) return pass_unmetered(x, c);
	x->now = L_NOW();

	if (x->dir == DIR_REV) {
		int w = pk_s1(x, c);
		if (w) {
			cnt_why(x->cls, w);
			return (c->flags & F_ENFORCE) ? XDP_DROP : pass_unmetered(x, c);
		}
		if (pk_budget(x, c)) return XDP_DROP;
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

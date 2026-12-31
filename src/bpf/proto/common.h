/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Shared dataplane context, counters, scope, offered accounting, and service lookup. */
#ifndef LAPIS_PATH_COMMON_H
#define LAPIS_PATH_COMMON_H

struct tcp_sock {
	__u32 snd_nxt;
	__u32 snd_una;
	__u32 rcv_nxt;
	__u32 rcv_wnd;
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

struct lapis_acl_eval_res {
	__u32 acl_id;
	__u32 rule_idx;
	__u32 seq;
	__u32 log_id;
	__u32 redirect_id;
	__u8  action;
	__u8  remark_dscp;
	__u8  rl_mode;
	__u8  log_mode;
};

struct pctx {
	struct pkt p;
	__u64 now, ws, gen_id, rejected_gen;
	__u64 proof_exp, challenge_bucket;
	__u32 ep, bank, cls, dir, policy_slot;
	__u16 svc_role;
	__u8  svc_cached, udp_refl;
	__u8  ver, ver_ent, prob, special;
	__u8  dnsmatch, stale, flow;
	__u8  proof, prior_ver, v6_level, mgmt;
	__u8  sampling, skip_sketch, dhcp, udp_server;
	__u8  host_ver, micro_ml_act, one_way, pad_ml;
	struct skey key;
	struct lapis_v6 v6, quote;
	struct lapis_pkt_meta acl_meta;
	struct lapis_acl_eval_res acl_res;
	__u8 acl_dyn_buf[40];
	__u8 acl_reject_buf[LAPIS_ACL_REJECT_QUOTE_MAX];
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
	for (int tries = 0; tries < 32; tries++) {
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
	/* CONC-AUD-03: Never silent-drop verified/L4/mgmt traffic on transient ph_rebal seqlock contention. */
	cnt_why(cls, W_FAILOPEN_CAS);
	return (lv == LV_L4 || lv == LV_MGMT || x->ver) ? 1 : 0;
}

/* C1-P1-1: Global BPF subprog for keyed Space-Saving merge hashing (verified once, 1-insn call). */
L_GLOBAL __u64 cand_key_hash(__u64 k0, __u64 k1, __u64 key)
{
	return (k0 | k1) ? lapis_keyed_hash64(k0, k1, key) : mix64(key);
}

/* C1-P0-1: Read-only global slice peek (no CAS) to protect per-source meters from flood saturation. */
static __noinline int slice_peek_ok(const struct pctx *x, const struct lapis_cfg *c, __u32 lv, __u32 cls)
{
	if (cls >= C_N || lv >= LV_N) return 1;
	__u32 i = (x->policy_slot * C_N + cls) * LV_N + lv;
	int shared = cfg_shared_budget(c, cls, lv);
	struct slice *s = shared ? bpf_map_lookup_percpu_elem(&glob_bud, &i, 0) :
	                           bpf_map_lookup_elem(&glob_bud, &i);
	if (!s) return 0;
#pragma clang loop unroll(disable)
	for (int tries = 0; tries < 32; tries++) {
		__u32 seq = L_READ_ONCE(s->seq);
		if (seq & 1) continue;
		L_BARRIER(s->seq);
		__u32 unlimited = L_READ_ONCE(s->unlimited);
		__u64 T = L_READ_ONCE(s->T_ns), tau = L_READ_ONCE(s->tau_ns);
		__u64 gen = L_READ_ONCE(s->gen_id);
		__u64 tat = L_READ_ONCE(s->tat);
		L_BARRIER(s->seq);
		if (seq != L_READ_ONCE(s->seq)) continue;
		if (x->gen_id != gen) return 0;
		if (unlimited) return 1;
		if (!T) return 0;
		return tat <= x->now + tau;
	}
	cnt_why(cls, W_FAILOPEN_CAS);
	return (lv == LV_L4 || lv == LV_MGMT || x->ver) ? 1 : 0;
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
	__u64 smac = scope ? mac64(scope->mac) : 0ULL;
	return scope && scope->ifindex == ing && smac &&
	       mac64(p->dhcp_chaddr) == smac;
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
	if (c->gateway_ip && p->tpa == c->gateway_ip) return 1;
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

struct zero_u64_ctx { __u8 *ptr; __u32 n; };

static long zero_u64_cb(__u32 i, void *opaque)
{
	struct zero_u64_ctx *z = opaque;
	if (i >= z->n) return 1;
	__u64 zero = 0ULL;
	__builtin_memcpy(z->ptr + ((__u64)i << 3), &zero, 8U);
	L_COMPILER_BARRIER();
	return 0;
}

static __always_inline void zero_u64_words(void *ptr, __u32 words)
{
#ifdef __BPF__
	struct zero_u64_ctx z = {.ptr = (__u8 *)ptr, .n = words};
	bpf_loop(words, zero_u64_cb, &z, 0);
#else
	__u8 *p = (__u8 *)ptr;
	for (__u32 i = 0; i < words; i++) {
		__u64 zero = 0ULL;
		__builtin_memcpy(p + ((__u64)i << 3), &zero, 8U);
		L_COMPILER_BARRIER();
	}
#endif
}

/* epoch bank reset */
static __noinline void bank_zero(__u32 bank, __u32 cpu)
{
	__u32 b = bank & 1;
	struct pc_bank *pb = bpf_map_lookup_percpu_elem(&pcb, &b, cpu);
	if (pb) zero_u64_words(pb, sizeof(*pb) / 8);
	for (__u32 k = 0; k < C_N; k++) {
		__u32 hi = b * C_N + k;
		struct hll_reg *h = bpf_map_lookup_percpu_elem(&hll, &hi, cpu);
		if (h) zero_u64_words(h->r, HLL_M / 8);
	}
	struct ss_bank *sb = bpf_map_lookup_percpu_elem(&ss, &b, cpu);
	if (sb) zero_u64_words(sb, sizeof(*sb) / 8);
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
	/* A17-5: Keyed 128-bit SipHash-2-2 prevents offline seed recovery and HLL collisions. */
	__u64 k0 = c->secret[0][0] ^ ((__u64)c->seed << 32 | 0x9e3779b9U);
	__u64 k1 = c->secret[0][1] ^ 0xbf58476d1ce4e5b9ULL;
	__u64 h = lapis_keyed_hash64(k0, k1, id);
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

/* Space-Saving (per CPU) */
static __always_inline void ss_update_keyed(__u32 bank, __u32 cls, __u64 id,
                                            __u64 k0, __u64 k1)
{
	struct ss_bank *sb = bpf_map_lookup_elem(&ss, &bank);
	if (!sb) return;
	__u64 key = ((__u64)(cls + 1) << 56) | id;
	__u32 set = (__u32)(lapis_keyed_hash64(k0, k1, key) >> 40) & (SS_SETS - 1), base = set * SS_WAYS;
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

static __always_inline void ss_update_cfg(__u32 bank, __u32 cls, __u64 id, const struct lapis_cfg *c)
{
	ss_update_keyed(bank, cls, id,
	                c->secret[0][0] ^ ((__u64)c->seed << 32 | c->seed),
	                c->secret[0][1] ^ 0x94d049bb133111ebULL);
}

/* A17-5: Non-invertible keyed hash for meter/sketch bucket indexing.
 * Dataplane callers use 128-bit keyed idx_src_cfg(); idx_src() is retained for host PoC only. */
static __always_inline __u32 idx_src(__u64 id, __u32 cls, __u32 seed, __u32 shift)
{
	__u64 k0 = ((__u64)seed << 32) | ((__u64)seed ^ 0x9e3779b9U);
	__u64 k1 = 0x94d049bb133111ebULL ^ ((__u64)(cls + 1) << 56);
	return (__u32)(lapis_keyed_hash64(k0, k1, id ^ ((__u64)(cls + 1) << 56)) >> shift);
}

static __always_inline __u32 idx_src_cfg(const struct lapis_cfg *c, __u64 id, __u32 cls, __u32 shift)
{
	__u64 k0 = c->secret[0][0] ^ ((__u64)c->seed << 32 | c->seed);
	__u64 k1 = c->secret[0][1] ^ ((__u64)(cls + 1) << 56);
	return (__u32)(lapis_keyed_hash64(k0, k1, id ^ ((__u64)(cls + 1) << 56)) >> shift);
}

static __noinline int proof_budget(const struct pctx *x, const struct lapis_cfg *c,
                                   const struct gcra_p *limit)
{
	if (!limit->T_ns) return 1;
	__u32 i = METER_OFF_VER + x->policy_slot * LAPIS_VER_BUD +
	          (idx_src_cfg(c, x->key.id, x->cls, LAPIS_VER_BUD_SHIFT) & (LAPIS_VER_BUD - 1));
	__u64 *tat = lapis_meter_tat(bpf_map_lookup_elem(&meter_pool, &i));
	if (!tat) return 0;
	return gres(gcra_cas(tat, x->now, limit->T_ns, limit->tau_ns), 1, x->cls);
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

/* AUD-MQ-03: Sliding TTL refresh for active verified TCP grants (prevents 60s expiry cliff
 * mid-flood when legitimate clients continuously complete 3WHS). Returns 1 only for brand-new
 * or expired grants so caller side effects (e.g. mark_mac_known) keep exact semantics. */
static __always_inline int store_or_refresh_grant(void *map, const struct skey *key, __u64 now,
                                                  __u64 refresh_at, const struct verified_ent *value)
{
	struct verified_ent *entry = bpf_map_lookup_elem(map, key);
	if (!entry) {
		long rc = bpf_map_update_elem(map, key, value, BPF_NOEXIST);
		if (rc != -EEXIST) return rc ? -1 : 1;
		entry = bpf_map_lookup_elem(map, key);
		if (!entry) return -1;
	}
	__u64 old = L_READ_ONCE(entry->exp_ns);
	if (old <= now)
		return __sync_val_compare_and_swap(&entry->exp_ns, old, value->exp_ns) == old;
	if (old <= refresh_at)
		refresh_expiry(&entry->exp_ns, value->exp_ns);
	return 0;
}

static __always_inline void peek_proof(struct pctx *x, __u8 kind, __u64 exp)
{
	x->proof = kind;
	x->proof_exp = exp;
	x->prior_ver = x->ver;
	x->ver = 1;
}

static __always_inline int cls_ver_overload(const struct lapis_cfg *c, __u32 k)
{
	if (!c || k >= C_N) return 0;
	__u32 eng = c->macro_active_eng < MACRO_ENG_N ? c->macro_active_eng : 0U;
	__u32 idx = eng * C_N + k;
	const struct macro_cls_state *st = bpf_map_lookup_elem(&macro_state, &idx);
	return st && L_READ_ONCE(st->diag.ver_overload);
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
	if (c->service_count <= 4U) {
		__u32 wc_role = 0;
#pragma unroll
		for (__u32 i = 0; i < 4U; i++) {
			if (i < c->service_count) {
				__u64 k = c->services[i].key;
				if (k == exact) return c->services[i].role;
				if (k == wildcard) wc_role = c->services[i].role;
			}
		}
		return wc_role;
	}
	__u32 role = service_role(c, exact);
	if (role || exact == wildcard || c->services[0].key > 0xffffffULL) return role;
	return service_role(c, wildcard);
}

#endif

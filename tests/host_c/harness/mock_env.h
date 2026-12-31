/* Execute the REAL packet path and production timer callbacks with helper emulation.
 * This tests decisions, not the kernel verifier, helper ABI, or scheduling. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>
#include <sys/mman.h>
#include <pthread.h>
#include "lapis/userspace/config.h"
#define LAPIS_TEST
#include "lapis.bpf.c"
#include "frames.h"
#define T0 (100ULL * L_NS)
#define PROT ip4("192.168.20.3")
#define SRC ip4("192.168.10.100")
#define OUT_IF 11
#define IN_IF 12
static int checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
struct mock_map { const void *id; size_t ks,vs; unsigned cap,percpu,isarray; unsigned char *keys,*vals,*used; };
static struct lapis_gen_bundle *fixture_bundle(const struct lapis_cfg *cfg)
{
	return (void *)((const unsigned char *)cfg - offsetof(struct lapis_gen_bundle, cfg));
}
static struct mock_map mm[96]; static unsigned nm;
static __u64 clock_ns=T0; static __thread unsigned cpu;   /* per thread: window_stress.c runs one RX "CPU" per thread */
static __thread unsigned tx_locks, tx_locked, outer_lookups;
static int fail_update, timer_error, ring_fail;
static __u64 timer_delay;
static struct bpf_sock mock_socket;
static struct tcp_sock mock_tcp;
static __thread unsigned socket_lookups, socket_releases;
static int cookie_valid;
static int mock_scope, scope_published;
static int mock_acl_lpm_v4[LAPIS_BUNDLE_SLOTS], acl_lpm_v4_pub[LAPIS_BUNDLE_SLOTS];
static int mock_acl_lpm_v6[LAPIS_BUNDLE_SLOTS], acl_lpm_v6_pub[LAPIS_BUNDLE_SLOTS];
static int mock_acl_ep_v4[LAPIS_BUNDLE_SLOTS], acl_ep_v4_pub[LAPIS_BUNDLE_SLOTS];
static int mock_acl_ep_v6[LAPIS_BUNDLE_SLOTS], acl_ep_v6_pub[LAPIS_BUNDLE_SLOTS];
static int mock_acl_tss[LAPIS_BUNDLE_SLOTS], acl_tss_pub[LAPIS_BUNDLE_SLOTS];
static __u64 mock_netns_cookie;
static int (*scheduled)(void *, __u32 *, void *);
static struct lapis_event event_buf, last_event; static unsigned event_count;
static struct lapis_acl_log_event acl_log_buf, last_acl_log; static unsigned acl_log_count;
static int mock_rb_is_acl_log;
static void regmap(const void *id,size_t ks,size_t vs,unsigned cap,int arr,int pc)
{
 assert(nm < sizeof(mm) / sizeof(mm[0]));
 struct mock_map *m=&mm[nm++]; *m=(struct mock_map){.id=id,.ks=ks,.vs=vs,.cap=cap,.percpu=pc,.isarray=arr};
 m->keys=calloc(cap,ks);m->used=calloc(cap,1);
 size_t values = (size_t)cap * (pc ? LAPIS_MAXCPU : 1) * vs;
 assert(!posix_memalign((void **)&m->vals, _Alignof(struct slice), values));
 assert(m->keys&&m->used&&m->vals);
 memset(m->vals, 0, values);
}
static struct mock_map *getmap(const void *id) { for(unsigned i=0;i<nm;i++)if(mm[i].id==id)return &mm[i];abort(); }
static int slotof(struct mock_map *m,const void *key)
{
 if(m->isarray){unsigned k=*(const __u32 *)key;return k<m->cap?(int)k:-1;}
 for(unsigned i=0;i<m->cap;i++)if(m->used[i]&&!memcmp(key,m->keys+i*m->ks,m->ks))return i;
 return -1;
}
static void *bpf_map_lookup_percpu_elem(const void *id,const void *key,__u32 c)
{
 struct mock_map *m=getmap(id);int i=slotof(m,key);if(i<0||c>=LAPIS_MAXCPU)return NULL;
 return m->vals+((size_t)i*(m->percpu?LAPIS_MAXCPU:1)+(m->percpu?c:0))*m->vs;
}
static void *bpf_map_lookup_elem(const void *id, const void *key)
{
	assert(!tx_locked);
	if (id == &local_scope_map) return scope_published ? &mock_scope : NULL;
	if (id == &acl_lpm_v4_slots) {
		__u32 s = *(const __u32 *)key;
		return (s < LAPIS_BUNDLE_SLOTS && acl_lpm_v4_pub[s]) ? &mock_acl_lpm_v4[s] : NULL;
	}
	if (id == &acl_lpm_v6_slots) {
		__u32 s = *(const __u32 *)key;
		return (s < LAPIS_BUNDLE_SLOTS && acl_lpm_v6_pub[s]) ? &mock_acl_lpm_v6[s] : NULL;
	}
	if (id == &acl_ep_v4_slots) {
		__u32 s = *(const __u32 *)key;
		return (s < LAPIS_BUNDLE_SLOTS && acl_ep_v4_pub[s]) ? &mock_acl_ep_v4[s] : NULL;
	}
	if (id == &acl_ep_v6_slots) {
		__u32 s = *(const __u32 *)key;
		return (s < LAPIS_BUNDLE_SLOTS && acl_ep_v6_pub[s]) ? &mock_acl_ep_v6[s] : NULL;
	}
	if (id == &acl_tss_slots) {
		__u32 s = *(const __u32 *)key;
		return (s < LAPIS_BUNDLE_SLOTS && acl_tss_pub[s]) ? &mock_acl_tss[s] : NULL;
	}
	if (id == &mock_acl_lpm_v6[0] || id == &mock_acl_lpm_v6[1] ||
	    id == &mock_acl_ep_v6[0] || id == &mock_acl_ep_v6[1]) {
		struct mock_map *m = getmap(id);
		const struct lapis_acl_lpm_v6_key *q = key;
		int best = -1, best_plen = -1;
		for (unsigned i = 0; i < m->cap; i++) {
			if (!m->used[i]) continue;
			const struct lapis_acl_lpm_v6_key *ek = (const void *)(m->keys + i * m->ks);
			if (ek->prefixlen > q->prefixlen) continue;
			int match = 1;
			unsigned full = ek->prefixlen / 8U, rem = ek->prefixlen % 8U;
			if (full && memcmp(q->ip6, ek->ip6, full)) match = 0;
			if (match && rem) {
				__u8 mb = (__u8)(0xFFU << (8U - rem));
				if ((q->ip6[full] & mb) != (ek->ip6[full] & mb)) match = 0;
			}
			if (match && (int)ek->prefixlen > best_plen) {
				best_plen = (int)ek->prefixlen;
				best = (int)i;
			}
		}
		return best >= 0 ? m->vals + (size_t)best * m->vs : NULL;
	}
	if (id == &mock_acl_lpm_v4[0] || id == &mock_acl_lpm_v4[1] ||
	    id == &mock_acl_ep_v4[0] || id == &mock_acl_ep_v4[1]) {
		struct mock_map *m = getmap(id);
		const struct lapis_acl_lpm_v4_key *q = key;
		int best = -1, best_plen = -1;
		for (unsigned i = 0; i < m->cap; i++) {
			if (!m->used[i]) continue;
			const struct lapis_acl_lpm_v4_key *ek = (const void *)(m->keys + i * m->ks);
			if (ek->prefixlen > q->prefixlen) continue;
			__u32 mask = ek->prefixlen == 0 ? 0U : (ek->prefixlen >= 32 ? ~0U : htonl(~0U << (32U - ek->prefixlen)));
			if ((q->ip4 & mask) == (ek->ip4 & mask) && (int)ek->prefixlen > best_plen) {
				best_plen = (int)ek->prefixlen;
				best = (int)i;
			}
		}
		return best >= 0 ? m->vals + (size_t)best * m->vs : NULL;
	}
	if (id == &cfg_bundles) outer_lookups++;
	return bpf_map_lookup_percpu_elem(id, key, cpu);
}
static long mock_for_each_map_elem(const void *id, long (*fn)(void *, const void *, const void *, void *), void *ctx)
{
 struct mock_map *m = getmap(id);
 long visited = 0;
 for (unsigned i = 0; i < m->cap; i++) {
  if (!m->used[i]) continue;
  visited++;
  if (fn((void *)id, m->keys + i*m->ks, m->vals + i*m->vs, ctx)) break;
 }
 return visited;
}
static long mock_update(const void *id,const void *key,const void *val,__u64 flags)
{
 if(fail_update)return -1;
 struct mock_map *m=getmap(id);int i=slotof(m,key);
 if(i>=0&&flags==BPF_NOEXIST)return -EEXIST;
 if(i<0){for(unsigned j=0;j<m->cap;j++)if(!m->used[j]){i=j;break;}if(i<0)return -1;}
 memcpy(m->keys+i*m->ks,key,m->ks);m->used[i]=1;
 memcpy(m->vals+(size_t)i*(m->percpu?LAPIS_MAXCPU:1)*m->vs,val,m->vs);return 0;
}
static long bpf_map_update_elem(const void *id, const void *key, const void *val, __u64 flags)
{
 static pthread_mutex_t replay_lock = PTHREAD_MUTEX_INITIALIZER;
 if (id != &chal_consumed) return mock_update(id, key, val, flags);
 pthread_mutex_lock(&replay_lock);
 long rc = mock_update(id, key, val, flags);
 pthread_mutex_unlock(&replay_lock);
 return rc;
}
static long bpf_map_delete_elem(const void *id,const void *key)
{struct mock_map *m=getmap(id);int i=slotof(m,key);if(i<0)return -1;m->used[i]=0;return 0;}
static long bpf_loop(__u32 n,long (*fn)(__u32,void *),void *ctx,__u64 flags)
{(void)flags;for(__u32 i=0;i<n;i++)if(fn(i,ctx))return i+1;return n;}
static void *bpf_ringbuf_reserve(const void *m,__u64 n,__u64 f){
 (void)m;(void)f;
 if (ring_fail) return NULL;
 if (n == sizeof(acl_log_buf)) { mock_rb_is_acl_log = 1; return &acl_log_buf; }
 assert(n == sizeof(event_buf));
 mock_rb_is_acl_log = 0;
 return &event_buf;
}
static void bpf_ringbuf_submit(void *e,__u64 f){
 (void)f;
 if (mock_rb_is_acl_log && e == &acl_log_buf) { last_acl_log = *(struct lapis_acl_log_event *)e; acl_log_count++; return; }
 last_event = *(struct lapis_event *)e; event_count++;
}
static __u64 bpf_ktime_get_ns(void){assert(!tx_locked);return clock_ns;}
static __u64 bpf_ktime_get_boot_ns(void){assert(!tx_locked);return clock_ns;}
static long bpf_timer_init(struct bpf_timer *t,const void *m,__u64 f){(void)t;(void)m;(void)f;return 0;}
static long mock_set_callback(struct bpf_timer *t,int (*fn)(void *,__u32 *,void *)){(void)t;if(timer_error)return -1;scheduled=fn;return 0;}
static long bpf_timer_start(struct bpf_timer *t,__u64 n,__u64 f)
{
	(void)t; (void)f;
	timer_delay = n;
	return timer_error ? -1 : 0;
}
static long bpf_timer_cancel(struct bpf_timer *t){(void)t;scheduled=NULL;return 0;}
static long bpf_redirect(__u32 ifindex, __u64 flags) { (void)ifindex; (void)flags; return 7; }
static long bpf_redirect_map(const void *m, __u64 key, __u64 flags) {
	__u32 k = (__u32)key;
	return bpf_map_lookup_elem(m, &k) ? XDP_REDIRECT : (long)(flags & 3ULL);
}
static long bpf_xdp_adjust_tail(struct xdp_md *x,int d){x->data_end+=d;return 0;}
static long bpf_xdp_load_bytes(struct xdp_md *x, __u32 offset, void *buffer, __u32 len)
{
	if (x->data_end < x->data)
		return -EINVAL;
	__u32 frame_len = x->data_end - x->data;
	if (offset > frame_len || len > frame_len - offset)
		return -EINVAL;
	memcpy(buffer, (const void *)(uintptr_t)(x->data + offset), len);
	return 0;
}
static __u64 bpf_xdp_get_buff_len(struct xdp_md *x) { return x->data_end - x->data; }
static __u32 bpf_get_smp_processor_id(void) { return cpu; }
static long bpf_skb_pull_data(struct __sk_buff *skb,__u32 len){(void)skb;(void)len;return -EINVAL;}
static struct bpf_sock *bpf_skc_lookup_tcp(struct xdp_md *x, struct bpf_sock_tuple *tuple,
                                          __u32 len, __u64 netns, __u64 flags)
{
 (void)x;assert(len==sizeof(tuple->ipv4) && netns==(__u64)BPF_F_CURRENT_NETNS && !flags);
 socket_lookups++;
 return mock_socket.state ? &mock_socket : NULL;
}
static struct tcp_sock *bpf_skc_to_tcp_sock(void *sk){assert(sk==&mock_socket);return &mock_tcp;}
static struct bpf_sock *bpf_sk_lookup_udp(struct xdp_md *ctx,struct bpf_sock_tuple *tuple,__u32 len,__u64 ns,__u64 flags)
{return bpf_skc_lookup_tcp(ctx,tuple,len,ns,flags);}
static long bpf_tcp_check_syncookie(struct bpf_sock *sk, void *ip, __u32 ilen,
                                   struct tcphdr *tcp, __u32 tlen)
{
 assert(sk==&mock_socket && ip && tcp && ilen==20 && tlen==20);
 return cookie_valid ? 0 : -ENOENT;
}
static long bpf_sk_release(struct bpf_sock *sk){assert(sk==&mock_socket);socket_releases++;return 0;}
static __u64 bpf_get_netns_cookie(void *ctx){assert(ctx);return mock_netns_cookie;}
static long bpf_sock_ops_cb_flags_set(struct bpf_sock_ops *ops,int flags){ops->bpf_sock_ops_cb_flags=flags;return 0;}
static void bpf_spin_lock(struct bpf_spin_lock *l)
{
	if ((void *)l == getmap(&tx_ctrl)->vals) { assert(!tx_locked); tx_locked++; tx_locks++; }
	while (__atomic_exchange_n(&l->val, 1, __ATOMIC_ACQUIRE)) {}
}
static void bpf_spin_unlock(struct bpf_spin_lock *l)
{
	if ((void *)l == getmap(&tx_ctrl)->vals) { assert(tx_locked == 1); tx_locked--; }
	__atomic_store_n(&l->val, 0, __ATOMIC_RELEASE);
}
struct mock_dp_repr { __u64 base; __u64 len; };
static int bpf_dynptr_from_xdp(struct xdp_md *x, __u64 flags, struct bpf_dynptr *ptr)
{
	(void)flags;
	if (!x || !ptr || x->data_end < x->data) return -EINVAL;
	struct mock_dp_repr r = { .base = (__u64)x->data, .len = (__u64)(x->data_end - x->data) };
	memcpy(ptr, &r, sizeof(r));
	return 0;
}
static int bpf_dynptr_from_skb(struct __sk_buff *s, __u64 flags, struct bpf_dynptr *ptr)
{
	(void)flags;
	if (!s || !ptr || s->data_end < s->data) return -EINVAL;
	struct mock_dp_repr r = { .base = (__u64)s->data, .len = (__u64)(s->data_end - s->data) };
	memcpy(ptr, &r, sizeof(r));
	return 0;
}
static void *bpf_dynptr_slice(const struct bpf_dynptr *ptr, __u32 offset, void *buf, __u32 sz)
{
	(void)buf;
	struct mock_dp_repr r;
	memcpy(&r, ptr, sizeof(r));
	if ((__u64)offset + (__u64)sz > r.len) return NULL;
	return (void *)(uintptr_t)(r.base + offset);
}
static void *bpf_dynptr_slice_rdwr(const struct bpf_dynptr *ptr, __u32 offset, void *buf, __u32 sz)
{
	return bpf_dynptr_slice(ptr, offset, buf, sz);
}
static long bpf_dynptr_read(void *dst, __u32 len, const struct bpf_dynptr *src, __u32 offset, __u64 flags)
{
	(void)flags;
	struct mock_dp_repr r;
	memcpy(&r, src, sizeof(r));
	if ((__u64)offset + (__u64)len > r.len) return -EINVAL;
	memcpy(dst, (const void *)(uintptr_t)(r.base + offset), len);
	return 0;
}
static long bpf_dynptr_write(const struct bpf_dynptr *dst, __u32 offset, void *src, __u32 len, __u64 flags)
{
	(void)flags;
	struct mock_dp_repr r;
	memcpy(&r, dst, sizeof(r));
	if ((__u64)offset + (__u64)len > r.len) return -EINVAL;
	memcpy((void *)(uintptr_t)(r.base + offset), src, len);
	return 0;
}
#define REG(n,cap,arr,pc) regmap(&n,sizeof(*n.key),sizeof(*n.value),cap,arr,pc)
static void initmaps(void)
{
	REG(cfg_bundles, LAPIS_BUNDLE_SLOTS, 1, 0);
	REG(blocked, 128, 0, 0);
	REG(tx_ctrl,1,1,0);REG(runtime_meta,1,1,0);REG(epoch,1,1,0);REG(win_cpu,1,1,1);REG(btag,1,1,1);REG(pcb,2,1,1);REG(pctx_scratch,1,1,1);
	REG(macro_obs_bank,2*C_N,1,1);REG(macro_ss_bank,2*C_N,1,1);REG(macro_rev_bank,2,1,1);REG(macro_loss,1,1,0);
	REG(macro_state,MACRO_ENG_N*C_N,1,0);REG(macro_scratch,1,1,0);
	REG(micro_src_policy,128,0,0);REG(micro_src_obs_0,128,0,0);REG(micro_src_obs_1,128,0,0);
	REG(micro_src_cand,2,1,0);REG(micro_iat_pcpu,MICRO_IAT_PCPU_SLOTS,1,1);REG(micro_pop_state,1,1,0);REG(micro_src_state,128,0,0);
	REG(test_macro_io,1,1,0);REG(test_micro_io,1,1,0);
	regmap(&mock_scope, sizeof(struct lapis_scope_key), sizeof(struct lapis_local_scope), 128, 0, 0);
 REG(hll,2*C_N,1,1);REG(ss,2,1,1);REG(why_cnt,1,1,1);REG(verdict_stats,LAPIS_VERDICT_TOTAL_ENTRIES,1,1);REG(verified,128,0,0);REG(verified_host,128,0,0);REG(chal_verified,128,0,0);
 REG(sockobs_scope,1,1,0);REG(sk_established,1,1,1);REG(sk_born,1024,0,0);REG(lat_hist,LAPIS_LAT_BUCKETS,1,1);
 REG(egress_scratch,1,1,1);
 REG(ipv6_tx,128,0,0);
 REG(ops_blocks,256,0,0);
 REG(ops_block_ctrl,LAPIS_OPS_CTRL_SLOTS,1,0);
 REG(chal_grants,128,0,0);REG(udp_pending,128,0,0);REG(udp_server,128,0,0);
 REG(acl_bind_map,LAPIS_ACL_MAX_BINDS,0,0);
 REG(acl_bmp_pool,LAPIS_ACL_BMP_TOTAL_ENTRIES,1,0);
 REG(acl_tuples,LAPIS_BUNDLE_SLOTS*LAPIS_ACL_MAX_TUPLES,1,0);
 REG(acl_complex_rules,LAPIS_BUNDLE_SLOTS*LAPIS_ACL_MAX_COMPLEX,1,0);
 REG(acl_ext_match,LAPIS_BUNDLE_SLOTS*LAPIS_ACL_MAX_EXT,1,0);
 REG(acl_frag_cache,128,0,0);
 REG(acl_meters,LAPIS_ACL_METERS_TOTAL,1,0);
 REG(acl_stats,LAPIS_BUNDLE_SLOTS*LAPIS_ACL_MAX_RULES,1,1);
 REG(acl_aux_hash,128,0,0);
 REG(acl_devmap,LAPIS_ACL_MAX_REDIRECT,0,0);
 for (unsigned s = 0; s < LAPIS_BUNDLE_SLOTS; s++) {
  regmap(&mock_acl_lpm_v4[s], sizeof(struct lapis_acl_lpm_v4_key), sizeof(__u64), 128, 0, 0);
  regmap(&mock_acl_lpm_v6[s], sizeof(struct lapis_acl_lpm_v6_key), sizeof(__u64), 128, 0, 0);
  regmap(&mock_acl_ep_v4[s], sizeof(struct lapis_acl_lpm_v4_key), sizeof(struct lapis_acl_ep_val), 128, 0, 0);
  regmap(&mock_acl_ep_v6[s], sizeof(struct lapis_acl_lpm_v6_key), sizeof(struct lapis_acl_ep_val), 128, 0, 0);
  regmap(&mock_acl_tss[s], sizeof(struct lapis_acl_tss_key), sizeof(struct lapis_ace), 128, 0, 0);
 }
 REG(meter_pool,METER_POOL_TOTAL,1,0);REG(glob_bud,LAPIS_BUNDLE_SLOTS*C_N*LV_N,1,1);
 REG(svc_policy,128,0,0);REG(chal_consumed,128,0,0);REG(tcp_hs,128,0,0);REG(tcp_flow,128,0,0);REG(dns_q,128,0,0);
 REG(icmp_echo,128,0,0);REG(udp_assoc,128,0,0);REG(udp_quote,128,0,0);REG(arp_mac,128,0,0);REG(mode_map,LAPIS_BUNDLE_SLOTS*C_N,1,0);
 REG(tstate,1,1,0);REG(hll_cur,C_N,1,0);REG(hll_prev,C_N,1,0);REG(cand,CAND_N,1,0);
 REG(timer_ctl,1,1,0);REG(test_ctx,1,1,0);REG(test_io,1,1,0);
}
static struct lapis_cfg *reset(void)
{
 for(unsigned i=0;i<nm;i++){struct mock_map *m=&mm[i];memset(m->used,0,m->cap);memset(m->vals,0,m->cap*(m->percpu?LAPIS_MAXCPU:1)*m->vs);}
 cpu=0;clock_ns=T0;fail_update=timer_error=ring_fail=0;scheduled=NULL;event_count=0;acl_log_count=0;
 scope_published=0;
 for (unsigned s = 0; s < LAPIS_BUNDLE_SLOTS; s++) acl_lpm_v4_pub[s] = acl_lpm_v6_pub[s] = acl_ep_v4_pub[s] = acl_ep_v6_pub[s] = acl_tss_pub[s] = 0;
 __u32 z=0;
 struct lapis_gen_bundle *b = bpf_map_lookup_elem(&cfg_bundles, &z);
 b->gen_id = 1; b->schema_hash = LAPIS_SCHEMA_HASH;
 struct lapis_tx_ctrl *tx = bpf_map_lookup_elem(&tx_ctrl, &z);
 tx->state = TX_CONFIRMED; tx->active_gen_id = tx->fallback_gen_id = tx->tx_id = 1;
 tx->retired_slot = LAPIS_BUNDLE_SLOTS;
 tx_publish(tx);
 struct lapis_cfg *c = &b->cfg; cfg_defaults(c,OUT_IF,IN_IF,2); cfg_prepare_slices(c);
 struct tstate *ts = bpf_map_lookup_elem(&tstate, &z);
 ts->window_gen_id = b->gen_id;
 c->secret[0][0]=0x0706050403020100ULL;c->secret[0][1]=0x0f0e0d0c0b0a0908ULL;
 struct epoch_s *ep=bpf_map_lookup_elem(&epoch,&z);ep->epoch=1;ep->ws_ns=T0;
 for(__u32 k=0;k<C_N;k++)for(__u32 lv=0;lv<LV_N;lv++){
  __u32 ix=k*LV_N+lv;const struct gcra_p *g=cfg_slice_param(c,k,lv);
  if(!g)continue;
  for (unsigned j = 0; j < LAPIS_MAXCPU; j++) {
   struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &ix, j);
   slice_calc(s, g, 1, 1);
   s->gen_id = b->gen_id;
  }
 }
 return c;
}
static unsigned char *wire;
static int packet(struct frame *f,unsigned ing,__u64 now)
{
 __u32 z=0;struct lapis_test_ctx tc={.now_ns=now,.ingress_ifindex=ing};bpf_map_update_elem(&test_ctx,&z,&tc,0);clock_ns=now;
 memcpy(wire,f->b,f->n);struct xdp_md x={.data=(__u32)(uintptr_t)wire,.data_end=(__u32)(uintptr_t)(wire+f->n)};
 int v=lapis_in(&x);memcpy(f->b,wire,x.data_end-x.data);f->n=x.data_end-x.data;return v;
}

static __u64 why_count(unsigned cls, unsigned w);

static int egress_packet(const struct frame *f, unsigned ifindex, int legacy)
{
	memcpy(wire, f->b, f->n);
	struct __sk_buff skb = {.data = (__u32)(uintptr_t)wire, .data_end = (__u32)(uintptr_t)(wire + f->n),
	                        .len = f->n, .ifindex = ifindex};
	return legacy ? lapis_egress_tc(&skb) : lapis_egress(&skb);
}

static void attack(void){__u32 k=C_TCP;struct mode_s *m=bpf_map_lookup_elem(&mode_map,&k);m->mode=M_ATTACK;}
static __u64 why_count(unsigned cls,unsigned w){__u32 z=0;struct why_s *v=bpf_map_lookup_elem(&why_cnt,&z);return v->c[cls*W_N+w];}
static __u64 verdict_count(unsigned act){__u32 k=act;__u64 *v=bpf_map_lookup_elem(&verdict_stats,&k);return *v;}
static __u64 verdict_total(void){__u64 s=0;for(unsigned a=0;a<8;a++)s+=verdict_count(a);return s;}
static __u64 window_drops(unsigned cls){__u32 b=1;struct pc_bank *pb=bpf_map_lookup_elem(&pcb,&b);return pb->drops[cls];}

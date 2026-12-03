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
#include "lapis_cfg.h"
#include "lapis_ml_defaults.h"
#if LAPIS_ENABLE_PROPOSAL
#include "models_prop.h"
#endif
#define LAPIS_TEST
#include "../bpf/lapis.bpf.c"
#include "models.h"
#include "frames.h"
#define T0 (100ULL * L_NS)
#define PROT ip4("192.168.20.3")
#define SRC ip4("192.168.10.100")
#define OUT_IF 11
#define IN_IF 12
static int checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
struct mock_map { const void *id; size_t ks,vs; unsigned cap,percpu,isarray; unsigned char *keys,*vals,*used; };
static struct bundle_inner_map mock_inner[LAPIS_BUNDLE_SLOTS];
static struct blocked_inner mock_blocks[LAPIS_BUNDLE_SLOTS];
#if LAPIS_COMPAT_PROOF_MAP
static struct proof_bud_inner mock_proof[LAPIS_BUNDLE_SLOTS];
#endif
static struct lapis_gen_bundle *fixture_bundle(const struct lapis_cfg *cfg)
{
	return (void *)((const unsigned char *)cfg - offsetof(struct lapis_gen_bundle, cfg));
}
static struct mock_map mm[80]; static unsigned nm;
static __u64 clock_ns=T0; static __thread unsigned cpu;   /* per thread: window_stress.c runs one RX "CPU" per thread */
static __thread unsigned tx_locks, tx_locked, outer_lookups;
static int fail_update, timer_error, ring_fail;
static __u64 timer_delay;
static struct bpf_sock mock_socket;
static struct tcp_sock mock_tcp;
static __thread unsigned socket_lookups, socket_releases;
static int cookie_valid;
static int mock_scope, scope_published;
static __u64 mock_netns_cookie;
static int (*scheduled)(void *, __u32 *, void *);
static struct lapis_event event_buf, last_event; static unsigned event_count;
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
	if (id == &bundle_outer) {
		outer_lookups++;
		__u32 slot = *(const __u32 *)key;
		return slot < LAPIS_BUNDLE_SLOTS ? &mock_inner[slot] : NULL;
	}
	if (id == &blocked) {
		__u32 slot = *(const __u32 *)key;
		return slot < LAPIS_BUNDLE_SLOTS ? &mock_blocks[slot] : NULL;
	}
#if LAPIS_COMPAT_PROOF_MAP
	if (id == &proof_bud) {
		__u32 slot = *(const __u32 *)key;
		return slot < LAPIS_BUNDLE_SLOTS ? &mock_proof[slot] : NULL;
	}
#endif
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
static void *bpf_ringbuf_reserve(const void *m,__u64 n,__u64 f){(void)m;(void)f;assert(n==sizeof(event_buf));return ring_fail ? NULL : &event_buf;}
static void bpf_ringbuf_submit(void *e,__u64 f){(void)f;last_event=*(struct lapis_event *)e;event_count++;}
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
#define REG(n,cap,arr,pc) regmap(&n,sizeof(*n.key),sizeof(*n.value),cap,arr,pc)
static void initmaps(void)
{
	for (unsigned i = 0; i < LAPIS_BUNDLE_SLOTS; i++) {
		regmap(&mock_inner[i], sizeof(__u32), sizeof(struct lapis_gen_bundle), 1, 1, 0);
		regmap(&mock_blocks[i], sizeof(struct skey), sizeof(struct blocked_ent), 128, 0, 0);
#if LAPIS_COMPAT_PROOF_MAP
		regmap(&mock_proof[i], sizeof(struct proof_bud_key), sizeof(__u64), 128, 0, 0);
#endif
	}
	REG(tx_ctrl,1,1,0);REG(abi_meta,1,1,0);REG(epoch,1,1,0);REG(win_cpu,1,1,1);REG(btag,1,1,1);REG(pcb,2,1,1);REG(pctx_scratch,1,1,1);REG(ml_scratch,1,1,1);
	REG(e13_offered,2*C_N,1,1);REG(e13_timer,1,1,0);REG(e13_loss,1,1,0);
	REG(v4_obs_bank,2*C_N,1,1);REG(v4_ss_bank,2*C_N,1,1);REG(v4_rev_bank,2,1,1);REG(v4_loss,1,1,0);
	REG(v4_state,V4_ENG_N*C_N,1,0);REG(v4_ctrl,1,1,0);REG(v4_scratch,1,1,0);REG(test_v4_io,1,1,0);
	regmap(&mock_scope, sizeof(struct lapis_scope_key), sizeof(struct lapis_local_scope), 128, 0, 0);
	REG(tcp_cps_tat,LAPIS_BUNDLE_SLOTS*LAPIS_TCP_CPS_RULES,1,0);
 REG(hll,2*C_N,1,1);REG(ss,2,1,1);REG(why_cnt,1,1,1);REG(verdict_cnt,8,1,1);REG(verified,128,0,0);REG(chal_verified,128,0,0);
 REG(sockobs_scope,1,1,0);REG(sk_established,1,1,1);REG(sk_born,1024,0,0);
 REG(egress_scratch,1,1,1);
 REG(ipv6_tx,128,0,0);
 REG(ingress_blocks,LAPIS_PORT_BLOCK_MAX,0,0);
 REG(manual_blocks,128,0,0);
 REG(v6_blocks,128,0,0);
 REG(block_gate,1,1,0);
 REG(chal_grants,128,0,0);REG(chal_src,LAPIS_UNV_BUD,1,0);REG(v6_bud,6*V6_METER_SIZE,1,0);REG(udp_server,128,0,0);
 REG(ingress_prefix,LAPIS_PREFIX_BLOCK_MAX + 1,0,0);
 REG(ingress_multi,LAPIS_ACL_MAX + 1,0,0);
 REG(unv_bud,LAPIS_BUNDLE_SLOTS*LAPIS_UNV_BUD,1,0);REG(ver_bud,LAPIS_BUNDLE_SLOTS*LAPIS_VER_BUD,1,0);
 REG(pfx_bud,LAPIS_BUNDLE_SLOTS*LAPIS_PFX_BUD,1,0);REG(glob_bud,LAPIS_BUNDLE_SLOTS*C_N*LV_N,1,1);
 REG(svc_policy,128,0,0);REG(chal_consumed,128,0,0);REG(tcp_hs,128,0,0);REG(tcp_flow,128,0,0);REG(dns_q,128,0,0);
 REG(icmp_echo,128,0,0);REG(udp_assoc,128,0,0);REG(udp_quote,128,0,0);REG(arp_mac,128,0,0);REG(mode_map,LAPIS_BUNDLE_SLOTS*C_N,1,0);
 REG(tstate,1,1,0);REG(hll_cur,C_N,1,0);REG(hll_prev,C_N,1,0);REG(cand,CAND_N,1,0);
 REG(timer_ctl,1,1,0);REG(test_now,1,1,0);REG(test_if,1,1,0);REG(test_io,1,1,0);
}
static struct lapis_cfg *reset(void)
{
 for(unsigned i=0;i<nm;i++){struct mock_map *m=&mm[i];memset(m->used,0,m->cap);memset(m->vals,0,m->cap*(m->percpu?LAPIS_MAXCPU:1)*m->vs);}
 cpu=0;clock_ns=T0;fail_update=timer_error=ring_fail=0;scheduled=NULL;event_count=0;
 scope_published=0;
 __u32 z=0;
 struct lapis_gen_bundle *b = bpf_map_lookup_elem(&mock_inner[0], &z);
 b->gen_id = 1; b->schema_hash = LAPIS_SCHEMA_HASH; b->ml = lapis_default_ml;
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
 __u32 z=0;bpf_map_update_elem(&test_now,&z,&now,0);bpf_map_update_elem(&test_if,&z,&ing,0);clock_ns=now;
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

static void host_scope_v4(__u32 address, int strict)
{
	struct lapis_local_scope scope = {.ifindex = OUT_IF, .strict_until_boot_ns = strict ? ~0ULL : 0};
	memcpy(scope.mac, MAC_N2, sizeof(scope.mac));
	struct lapis_scope_key ipv4 = {.family = SCOPE_IPV4};
	memcpy(ipv4.address, &address, sizeof(address));
	memset(getmap(&mock_scope)->used, 0, getmap(&mock_scope)->cap);
	CHECK(!bpf_map_update_elem(&mock_scope, &(struct lapis_scope_key){}, &scope, BPF_ANY));
	CHECK(!bpf_map_update_elem(&mock_scope, &ipv4, &(struct lapis_local_scope){}, BPF_ANY));
	scope_published = 1;
}

static void host_egress_tests(void)
{
	struct lapis_cfg *c = reset();
	c->topology = TOPOLOGY_HOST;
	c->inside_if = 0;
	__u32 alias = ip4("192.168.20.77");
	host_scope_v4(alias, 1);
	unsigned char name[128];
	int len = wire_name(name, "lab.example");
	struct frame query, reply;
	f_dns(&query, alias, SRC, 41001, 53, 42, 0, name, len, MAC_N3);
	f_dns(&reply, SRC, alias, 53, 41001, 42, 1, name, len, MAC_N1);
	CHECK(egress_packet(&query, IN_IF, 0) == TCX_NEXT);
	CHECK(packet(&reply, OUT_IF, T0) == XDP_PASS && !why_count(C_DNS, W_PASS_DNS_MATCH));
	CHECK(egress_packet(&query, OUT_IF, 0) == TCX_NEXT);
	CHECK(packet(&reply, OUT_IF, T0 + 1) == XDP_PASS && why_count(C_DNS, W_PASS_DNS_MATCH) == 1);
	f_dns(&query, alias, SRC, 41001, 53, 43, 0, name, len, MAC_N3);
	CHECK(egress_packet(&query, OUT_IF, 1) == TC_ACT_PIPE);
	f_dns(&reply, SRC, alias, 53, 41001, 43, 1, name, len, MAC_N1);
	CHECK(packet(&reply, OUT_IF, T0 + 2) == XDP_PASS && why_count(C_DNS, W_PASS_DNS_MATCH) == 2);
	f_dns(&reply, SRC, alias, 53, 41001, 44, 1, name, len, MAC_N1);
	p16(reply.b, 44, 0x8200); /* An intact UDP reply carrying TC=1. */
	p16(reply.b, 46, 0);      /* Partial question uses the DNS unmatched pool. */
	CHECK(packet(&reply, OUT_IF, T0 + 3) == XDP_PASS && why_count(C_DNS, W_OBS_DNS_INCOMPLETE) == 1);
	CHECK(why_count(C_DNS, W_PASS_DNS_BUDGET) == 2);

	struct svc_key svc = {.port = 19000, .proto = 17};
	CHECK(!cfg_add_service(c, &svc, SVC_SERVER));
	f_udp(&reply, SRC, alias, 41000, svc.port, 8, MAC_N1);
	CHECK(packet(&reply, OUT_IF, T0 + 4) == XDP_PASS);
	c->flags |= F_STRICT_SOCKETS;
	mock_socket.state = 0;
	CHECK(packet(&reply, OUT_IF, T0 + 5) == XDP_DROP);
	mock_socket.state = BPF_TCP_ESTABLISHED;
	CHECK(packet(&reply, OUT_IF, T0 + 6) == XDP_PASS);
	f_udp(&reply, SRC, alias, 41000, svc.port, 24, MAC_N1);
	f_done(&reply, 14 + 20 + 16);
	p16(reply.b, 20, 0x2000);
	CHECK(packet(&reply, OUT_IF, T0 + 6) == XDP_PASS);
	mock_socket.state = 0;
	CHECK(packet(&reply, OUT_IF, T0 + 6) == XDP_DROP);
	f_udp(&reply, SRC, ~0U, 67, 68, 8, MAC_N1);
	CHECK(packet(&reply, OUT_IF, T0 + 7) == XDP_DROP);
	f_dhcp_reply(&reply, SRC, ~0U, MAC_N2);
	CHECK(packet(&reply, OUT_IF, T0 + 7) == XDP_PASS);
	f_dhcp_reply(&reply, ip4("10.1.2.3"), ip4("192.168.20.99"), MAC_N2);
	CHECK(packet(&reply, OUT_IF, T0 + 7) == XDP_PASS && !why_count(C_N, W_OUT_OF_SCOPE));
	f_dhcp_reply(&reply, SRC, ~0U, MAC_N3);
	CHECK(packet(&reply, OUT_IF, T0 + 7) == XDP_DROP);
	host_scope_v4(ip4("192.168.20.88"), 1);
	f_dns(&reply, SRC, alias, 53, 41001, 44, 1, name, len, MAC_N1);
	CHECK(packet(&reply, OUT_IF, T0 + 8) == XDP_PASS && why_count(C_N, W_OUT_OF_SCOPE) == 1);
}

static void tcp_grant_scope_tests(void)
{
	struct lapis_cfg *c = reset();
	c->topology = TOPOLOGY_HOST;
	c->inside_if = 0;
	__u32 alias = ip4("192.168.20.77");
	host_scope_v4(alias, 0);
	struct lapis_scope_key local = {.family = SCOPE_IPV4};
	__u32 protected = PROT;
	memcpy(local.address, &protected, sizeof(protected));
	CHECK(!bpf_map_update_elem(&mock_scope, &local,
	                           &(struct lapis_local_scope){}, BPF_ANY));

	struct frame f;
	CHECK(!bpf_map_update_elem(&test_now, &(__u32){0}, &(__u64){T0}, BPF_ANY));
	f_tcp(&f, PROT, SRC, 443, 40000, 0x12, 7000, 5001, MAC_N3);
	CHECK(egress_packet(&f, OUT_IF, 0) == TCX_NEXT);
	f_tcp(&f, SRC, PROT, 40000, 443, 0x10, 5001, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_PASS && why_count(C_TCP, W_PASS_VERIFIED) == 1);
	f_tcp(&f, SRC, PROT, 40001, 443, 0x02, 1, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_PASS && why_count(C_TCP, W_PASS_VERIFIED) == 2);
	f_tcp(&f, SRC, alias, 40001, 443, 0x02, 1, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_PASS && why_count(C_TCP, W_PASS_BUDGET) == 1);

	/* A full source-grant map must not interfere with recording a tuple. */
	reset();
	for (unsigned i = 0; i < getmap(&verified)->cap; i++) {
		struct skey key = lapis_tcp_grant_key(i + 1, PROT, 443);
		CHECK(!bpf_map_update_elem(&verified, &key, &(struct verified_ent){.exp_ns = T0 + L_NS}, BPF_ANY));
	}
	f_tcp(&f, PROT, SRC, 443, 40000, 0x12, 7000, 5001, MAC_N3);
	CHECK(packet(&f, IN_IF, T0) == XDP_PASS);
	f_tcp(&f, SRC, PROT, 40000, 443, 0x10, 5001, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_PASS && why_count(C_TCP, W_FAILOPEN_FULL) == 1);
	struct hs_key tuple = {.cip = SRC, .sip = PROT, .cport = 40000, .sport = 443};
	CHECK(bpf_map_lookup_elem(&tcp_flow, &tuple));
}

static void ipv6_guard_tests(void)
{
	struct lapis_cfg *c = reset();
	c->topology = TOPOLOGY_HOST;
	c->inside_if = 0;
	c->flags |= F_IPV6_GUARD_L4;
	struct lapis_local_scope scope = {.ifindex = OUT_IF};
	struct lapis_scope_key ipv6 = {.family = SCOPE_IPV6};
	__u8 remote[16], group[16];
	CHECK(inet_pton(AF_INET6, "2001:db8::4", ipv6.address) == 1);
	CHECK(inet_pton(AF_INET6, "fe80::1", remote) == 1);
	CHECK(inet_pton(AF_INET6, "ff02::16", group) == 1);
	CHECK(!bpf_map_update_elem(&mock_scope, &(struct lapis_scope_key){}, &scope, BPF_ANY));
	CHECK(!bpf_map_update_elem(&mock_scope, &ipv6, &scope, BPF_ANY));
	scope_published = 1;
	const __u8 *local = ipv6.address;
	struct frame f, sent;
	f_ipv6(&f, remote, local, 0, 64, 48);
	f.b[54] = 60;
	f.b[62] = 43;
	f.b[70] = 44;
	f.b[78] = 60;
	f.b[54 + 4 * 8] = 17; /* Five extension headers. */
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_N, W_DROP_IPV6_EXT) == 1);
	f_ipv6(&f, remote, local, 58, 64, 24);
	f.b[54] = 135;
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_N, W_DROP_SPOOF) == 1);
	f.b[21] = 255;
	CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
	f_ipv6(&f, remote, local, 44, 255, 32);
	f.b[54] = 58;
	f.b[62] = 135;
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_N, W_DROP_FRAG) == 1);
	f.b[62] = 128;
	CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
	f_ipv6(&f, remote, group, 58, 1, 8);
	f.b[54] = 143;
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
	c->flags |= F_IPV6_MULTICAST;
	CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
	f_ipv6(&sent, local, remote, 17, 64, 1360);
	p16(sent.b, 54, 41000);
	p16(sent.b, 56, 9000);
	CHECK(egress_packet(&sent, OUT_IF, 0) == TCX_NEXT);
	f_ipv6(&f, remote, local, 58, 64, 56);
	f.b[54] = 2;
	p32(f.b, 58, 1280);
	memcpy(f.b + 62, sent.b + 14, 48);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_PASS);
	p32(f.b, 58, 1279);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP);
	p32(f.b, 58, 1400);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP);
	p32(f.b, 58, 1280);
	p16(f.b, 62 + 4, 1376);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP);
	p16(f.b, 62 + 4, 1360);
	p16(f.b, 62 + 42, 9001);
	CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_DROP);
	/* Multicast destination must not exempt a spoofed local source address (RFC 4890 / 4862). */
	__u64 spoofs = why_count(C_N, W_DROP_SPOOF);
	f_ipv6(&f, local, group, 58, 1, 8);
	f.b[54] = 143;
	CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_DROP && why_count(C_N, W_DROP_SPOOF) == spoofs + 1);
	/* Non-link-local Router Advertisement must be rejected (RFC 4861 s.6.1.2). */
	__u8 global_src[16], all_nodes[16];
	CHECK(inet_pton(AF_INET6, "2001:db8::99", global_src) == 1);
	CHECK(inet_pton(AF_INET6, "ff02::1", all_nodes) == 1);
	f_ipv6(&f, global_src, all_nodes, 58, 255, 16);
	f.b[54] = 134;
	CHECK(packet(&f, OUT_IF, T0 + 4) == XDP_DROP && why_count(C_N, W_DROP_SPOOF) == spoofs + 2);
	/* IPv6 TCP anomaly flags (SYN+FIN) dropped, and TCP/UDP multicast blocked when disallowed. */
	__u64 flag_drops = why_count(C_N, W_DROP_FLAGS), proto_drops = why_count(C_N, W_DROP_PROTO);
	f_ipv6(&f, global_src, local, 6, 64, 20);
	f.b[54 + 12] = 5 << 4;
	f.b[54 + 13] = 0x03;
	CHECK(packet(&f, OUT_IF, T0 + 5) == XDP_DROP && why_count(C_N, W_DROP_FLAGS) == flag_drops + 1);
	f_ipv6(&f, global_src, all_nodes, 6, 64, 20);
	f.b[54 + 12] = 5 << 4;
	f.b[54 + 13] = 0x02;
	CHECK(packet(&f, OUT_IF, T0 + 6) == XDP_DROP && why_count(C_N, W_DROP_PROTO) == proto_drops + 1);
	c->flags &= ~F_IPV6_MULTICAST;
	f_ipv6(&f, remote, all_nodes, 17, 1, 8);
	CHECK(packet(&f, OUT_IF, T0 + 7) == XDP_DROP && why_count(C_N, W_DROP_PROTO) == proto_drops + 2);
	f.b[39] = 0x05; /* Site-local multicast follows the same policy. */
	p16(f.b, 58, 8);
	CHECK(packet(&f, OUT_IF, T0 + 8) == XDP_DROP && why_count(C_N, W_DROP_PROTO) == proto_drops + 3);
	c->flags |= F_IPV6_MULTICAST;
	CHECK(packet(&f, OUT_IF, T0 + 9) == XDP_PASS);

	__u64 malformed = why_count(C_N, W_DROP_MALFORMED);
	f_ipv6(&f, remote, local, 44, 64, 32);
	f.b[54] = 6;
	f.b[57] = 1; /* First fragment with 24 bytes after the Fragment header. */
	f.b[62 + 12] = 7 << 4;
	f.b[62 + 13] = 2;
	CHECK(packet(&f, OUT_IF, T0 + 10) == XDP_DROP && why_count(C_N, W_DROP_MALFORMED) == malformed + 1);
	f.b[62 + 12] = 6 << 4;
	CHECK(packet(&f, OUT_IF, T0 + 11) == XDP_PASS);
	/* First/atomic Fragment Header must not bypass TCP flags, PTB validation, or F_DROP_UNSUP. */
	f.b[62 + 13] = 0; /* NULL TCP flags on fragment */
	CHECK(packet(&f, OUT_IF, T0 + 12) == XDP_DROP && why_count(C_N, W_DROP_FLAGS) == flag_drops + 2);
	f_ipv6(&f, global_src, local, 44, 64, 64);
	f.b[54] = 58;
	f.b[62] = 2; /* forged fragmented PTB */
	p32(f.b, 66, 1280);
	memcpy(f.b + 70, sent.b + 14, 48);
	CHECK(packet(&f, OUT_IF, T0 + 13) == XDP_DROP);
	c->flags |= F_DROP_UNSUP;
	f_ipv6(&f, global_src, local, 44, 64, 16);
	f.b[54] = 47; /* GRE fragment under F_DROP_UNSUP */
	CHECK(packet(&f, OUT_IF, T0 + 14) == XDP_DROP && why_count(C_N, W_DROP_PROTO) == proto_drops + 4);
	f_ipv6(&f, remote, local, 44, 64, 17);
	f.b[54] = 17;
	p16(f.b, 56, 1);
	p16(f.b, 66, 16);
	CHECK(packet(&f, OUT_IF, T0 + 15) == XDP_DROP);
	p16(f.b, 56, 65528);
	CHECK(packet(&f, OUT_IF, T0 + 16) == XDP_DROP);
	f_ipv6(&f, remote, local, 17, 64, 8);
	p16(f.b, 58, 9);
	CHECK(packet(&f, OUT_IF, T0 + 17) == XDP_DROP);
	p16(f.b, 58, 7);
	CHECK(packet(&f, OUT_IF, T0 + 18) == XDP_DROP);
	f_ipv6(&f, remote, local, 60, 64, 24);
	f.b[62] = 17;
	p16(f.b, 74, 8);
	CHECK(packet(&f, OUT_IF, T0 + 19) == XDP_DROP && why_count(C_N, W_DROP_MALFORMED) == malformed + 6);
	__u64 icmp_drops = why_count(C_N, W_DROP_ICMPT);
	f_ipv6(&f, remote, local, 58, 255, 24);
	f.b[54] = 135;
	memcpy(f.b + 62, all_nodes, 16);
	CHECK(packet(&f, OUT_IF, T0 + 20) == XDP_DROP && why_count(C_N, W_DROP_ICMPT) == icmp_drops + 1);
	f_ipv6(&f, remote, all_nodes, 58, 255, 24);
	f.b[54] = 136;
	memcpy(f.b + 62, remote, 16);
	f.b[58] = 0x40;
	CHECK(packet(&f, OUT_IF, T0 + 21) == XDP_DROP && why_count(C_N, W_DROP_ICMPT) == icmp_drops + 2);
	f.b[58] = 0;
	CHECK(packet(&f, OUT_IF, T0 + 22) == XDP_PASS);
	memcpy(f.b + 62, all_nodes, 16);
	CHECK(packet(&f, OUT_IF, T0 + 23) == XDP_DROP && why_count(C_N, W_DROP_ICMPT) == icmp_drops + 3);
	f_ipv6(&f, all_nodes, local, 17, 64, 8);
	CHECK(packet(&f, OUT_IF, T0 + 24) == XDP_DROP && why_count(C_N, W_DROP_SPOOF) == spoofs + 3);
	const __u8 solicited_node[16] = {0xff, 2, [11] = 1, [12] = 0xff, [15] = local[15]};
	f_ipv6(&f, (const __u8[16]){}, solicited_node, 58, 255, 24);
	f.b[54] = 135;
	memcpy(f.b + 62, local, 16);
	CHECK(packet(&f, OUT_IF, T0 + 25) == XDP_PASS);

	/* IPv6 /128 and /64 blocklist, QUIC Initial (< 1200 B payload), Inline IPv6 guard, and independent v6_attack. */
	struct v6_block_key b128 = {.prefix_len = 128};
	memcpy(b128.addr, global_src, 16);
	CHECK(!bpf_map_update_elem(&v6_blocks, &b128, &(__u64){T0 + 60 * L_NS}, BPF_ANY));
	f_ipv6(&f, global_src, local, 17, 64, 16);
	p16(f.b, 54, 41000);
	p16(f.b, 56, 9000);
	CHECK(packet(&f, OUT_IF, T0 + 26) == XDP_DROP && why_count(C_N, W_DROP_BLOCKED) == 1);
	CHECK(!bpf_map_delete_elem(&v6_blocks, &b128));
	struct v6_block_key b64 = {.prefix_len = 64};
	memcpy(b64.addr, global_src, 8);
	CHECK(!bpf_map_update_elem(&v6_blocks, &b64, &(__u64){T0 + 60 * L_NS}, BPF_ANY));
	CHECK(packet(&f, OUT_IF, T0 + 27) == XDP_DROP && why_count(C_N, W_DROP_BLOCKED) == 2);
	CHECK(!bpf_map_delete_elem(&v6_blocks, &b64));

	/* Undersized QUIC Initial over IPv6 UDP/443 (< 1200 B payload) is dropped with W_DROP_GUARD. */
	__u64 v6_guards = why_count(C_N, W_DROP_GUARD);
	f_ipv6(&f, global_src, local, 17, 64, 64);
	p16(f.b, 54, 41000);
	p16(f.b, 56, 443);
	p16(f.b, 58, 64);
	f.b[62] = 0xc3;
	p32(f.b, 63, 1);
	CHECK(packet(&f, OUT_IF, T0 + 28) == XDP_DROP && why_count(C_N, W_DROP_GUARD) == v6_guards + 1);
	f.b[62] = 0xd0;
	p32(f.b, 63, 0x6b3343cfU);
	CHECK(packet(&f, OUT_IF, T0 + 29) == XDP_DROP && why_count(C_N, W_DROP_GUARD) == v6_guards + 2);
	f.b[62] = 0xc0;
	p32(f.b, 63, 0x6b3343cfU);
	CHECK(packet(&f, OUT_IF, T0 + 30) == XDP_PASS);
	/* Full-sized QUIC Initial (>= 1200 B payload -> UDP length >= 1208) passes. */
	f_ipv6(&f, global_src, local, 17, 64, 1208);
	p16(f.b, 54, 41000);
	p16(f.b, 56, 443);
	p16(f.b, 58, 1208);
	f.b[62] = 0xc3;
	p32(f.b, 63, 1);
	CHECK(packet(&f, OUT_IF, T0 + 31) == XDP_PASS);

	/* Independent IPv6 attack mode (ts->v6_attack) drops IPv6 fragments even when IPv4 is M_NORMAL. */
	struct tstate *ts = bpf_map_lookup_elem(&tstate, &(__u32){0});
	ts->v6_attack = 1;
	f_ipv6(&f, remote, local, 44, 64, 24);
	f.b[54] = 17;
	f.b[57] = 1;
	p16(f.b, 66, 16);
	CHECK(packet(&f, OUT_IF, T0 + 30) == XDP_DROP);
	ts->v6_attack = 0;

	/* TOPOLOGY_INLINE IPv6 guard and reverse-path PTB observation without local_scope_map. */
	scope_published = 0;
	c->topology = TOPOLOGY_INLINE;
	c->inside_if = IN_IF;
	f_ipv6(&sent, local, remote, 17, 64, 1360);
	p16(sent.b, 54, 42000);
	p16(sent.b, 56, 9000);
	CHECK(packet(&sent, IN_IF, T0 + 31) == XDP_PASS);
	f_ipv6(&f, remote, local, 58, 64, 56);
	f.b[54] = 2;
	p32(f.b, 58, 1280);
	memcpy(f.b + 62, sent.b + 14, 48);
	CHECK(packet(&f, OUT_IF, T0 + 32) == XDP_PASS);

	/* IPv4 QUIC Initial (< 1200 B payload on UDP/443) is dropped with W_DROP_GUARD. */
	__u64 v4_guards = why_count(C_UDP, W_DROP_GUARD);
	struct svc_key quic_svc = {.ip = PROT, .port = 443, .proto = 17};
	CHECK(!cfg_add_service(c, &quic_svc, SVC_SERVER));
	f_udp(&f, SRC, PROT, 41000, 443, 64, MAC_N1);
	f.b[42] = 0xc0;
	p32(f.b, 43, 1);
	CHECK(packet(&f, OUT_IF, T0 + 33) == XDP_DROP && why_count(C_UDP, W_DROP_GUARD) == v4_guards + 1);
	/* RFC 9369 QUIC v2 (0x6b3343cf): Initial is 0xd0 (dropped < 1208 B), while 0xc0 is Retry (not Initial). */
	f.b[42] = 0xd0;
	p32(f.b, 43, 0x6b3343cfU);
	CHECK(packet(&f, OUT_IF, T0 + 34) == XDP_DROP && why_count(C_UDP, W_DROP_GUARD) == v4_guards + 2);
	f.b[42] = 0xc0;
	p32(f.b, 43, 0x6b3343cfU);
	CHECK(packet(&f, OUT_IF, T0 + 35) == XDP_PASS);
	/* Non-QUIC UDP/443 payload starting with 0xc0 must not be falsely flagged by heuristic alone. */
	f.b[42] = 0xc0;
	p32(f.b, 43, 0x12345678U);
	CHECK(packet(&f, OUT_IF, T0 + 36) == XDP_PASS);
	f_udp(&f, SRC, PROT, 41000, 443, 1208, MAC_N1);
	f.b[42] = 0xc0;
	p32(f.b, 43, 1);
	CHECK(packet(&f, OUT_IF, T0 + 37) == XDP_PASS);
}
static void attack(void){__u32 k=C_TCP;struct mode_s *m=bpf_map_lookup_elem(&mode_map,&k);m->mode=M_ATTACK;}
static __u64 why_count(unsigned cls,unsigned w){__u32 z=0;struct why_s *v=bpf_map_lookup_elem(&why_cnt,&z);return v->c[cls*W_N+w];}
static __u64 verdict_count(unsigned act){__u32 k=act;__u64 *v=bpf_map_lookup_elem(&verdict_cnt,&k);return *v;}
static __u64 verdict_total(void){__u64 s=0;for(unsigned a=0;a<8;a++)s+=verdict_count(a);return s;}
static __u64 window_drops(unsigned cls){__u32 b=1;struct pc_bank *pb=bpf_map_lookup_elem(&pcb,&b);return pb->drops[cls];}
/* "drops" in window E is a would-drop policy decision (counted in observe too). It is NOT the number of XDP_DROP verdicts. */
static void verdict_tests(void)
{
 struct frame f;struct lapis_cfg *c;
 /* 1. enforce: a consumed RST proof is a real XDP_DROP that the window "drops" counter never sees */
 c=reset();attack();c->flags|=F_ENFORCE|F_CHALLENGE;
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)==XDP_TX);__u32 token=rd32(f.b+42);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+1)==XDP_DROP);
 CHECK(verdict_count(XDP_TX)==1&&verdict_count(XDP_DROP)==1&&verdict_total()==2);
 CHECK(why_count(C_TCP,W_CHALLENGE_TX)==1&&why_count(C_TCP,W_CHALLENGE_OK)==1);
 CHECK(window_drops(C_TCP)==0);
 /* 2. enforce: a malformed frame is a real XDP_DROP with only a reason counter, no class and no window drop */
 c=reset();c->flags|=F_ENFORCE;f_udp(&f,SRC,PROT,20000,9,18,MAC_N1);f.n=20;
 CHECK(packet(&f,OUT_IF,T0)==XDP_DROP&&verdict_count(XDP_DROP)==1&&why_count(C_N,W_DROP_MALFORMED)==1);
 for(unsigned k=0;k<C_N;k++)CHECK(window_drops(k)==0);
 /* 3. observe: the same guard decision is counted as would-drop but the packet passes */
 c=reset();c->flags&=~F_ENFORCE;c->flags|=F_UDP_DEFDROP;f_udp(&f,SRC,PROT,20000,9,18,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0)==XDP_PASS&&why_count(C_UDP,W_DROP_GUARD)==1&&window_drops(C_UDP)==1);
 CHECK(verdict_count(XDP_DROP)==0&&verdict_count(XDP_PASS)==1&&verdict_total()==1);
 /* 4. enforce: the same packet is dropped, and rx = pass + drop + tx + aborted */
 c=reset();c->flags|=F_ENFORCE|F_UDP_DEFDROP;f_udp(&f,SRC,PROT,20000,9,18,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0)==XDP_DROP&&window_drops(C_UDP)==1&&verdict_count(XDP_DROP)==1);
 for(int i=0;i<9;i++){f_udp(&f,SRC,PROT,20001+i,9,18,MAC_N1);packet(&f,OUT_IF,T0+1+i);}
 CHECK(verdict_total()==10);
}
/* Audit X3: a blind detector must not freeze in NORMAL. */
static void watchdog_tests(void)
{
 struct lapis_cfg *c=reset();__u32 z=0,k=C_TCP;struct frame f;
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);
 ts->ep_old=1;ts->valid=0;
 ph_decide(ts,fixture_bundle(c),T0);CHECK(ts->invalid_run==1&&ms->mode==M_NORMAL);
 ph_decide(ts,fixture_bundle(c),T0);CHECK(ts->invalid_run==2&&ms->mode==M_NORMAL);          /* below the threshold: unchanged */
 ph_decide(ts,fixture_bundle(c),T0);CHECK(ts->invalid_run==3&&ms->mode==M_SUSPECT);         /* blind: one level per window */
 ph_decide(ts,fixture_bundle(c),T0);CHECK(ms->mode==M_ATTACK);
 ph_decide(ts,fixture_bundle(c),T0);CHECK(ms->mode==M_ATTACK);                              /* never beyond ATTACK, no wrap */
 ts->valid=1;ph_decide(ts,fixture_bundle(c),T0);CHECK(ts->invalid_run==0&&ms->mode==M_ATTACK);   /* valid window: counter resets, hysteresis governs exit */
 /* A single invalid window in the middle of valid ones never moves the mode. */
 c=reset();ts=bpf_map_lookup_elem(&tstate,&z);ms=bpf_map_lookup_elem(&mode_map,&k);ts->ep_old=1;
 for(int i=0;i<10;i++){ts->valid=(i%2);ph_decide(ts,fixture_bundle(c),T0);}CHECK(ms->mode==M_NORMAL&&ts->invalid_run<=1);
 /* Packet path: a timer that stopped rotating makes TCP challengeable even though the mode is still NORMAL. */
 c=reset();struct epoch_s *ep=bpf_map_lookup_elem(&epoch,&z);ep->epoch=5;ep->ws_ns=T0;ms=bpf_map_lookup_elem(&mode_map,&k);CHECK(ms->mode==M_NORMAL);
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+L_NS)!=XDP_TX);               /* fresh window: no challenge */
 f_tcp(&f,SRC,PROT,40001,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+4*L_NS)!=XDP_TX);             /* still below STALE_WINDOWS */
 f_tcp(&f,SRC,PROT,40002,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+6*L_NS)==XDP_TX);             /* stale: fail-safe challenge */
 CHECK(ms->mode==M_NORMAL&&why_count(C_TCP,W_CHALLENGE_TX)==1);
 /* Not armed before the first rotation (epoch 1), and never without enforce+challenge. */
 c=reset();ep=bpf_map_lookup_elem(&epoch,&z);ep->epoch=1;ep->ws_ns=T0;
 f_tcp(&f,SRC,PROT,40003,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+60*L_NS)!=XDP_TX);
 c=reset();ep=bpf_map_lookup_elem(&epoch,&z);ep->epoch=5;ep->ws_ns=T0;c->flags&=~F_CHALLENGE;
 f_tcp(&f,SRC,PROT,40004,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+60*L_NS)!=XDP_TX);
}
static void challenge_tests(void)
{
 struct lapis_cfg *c=reset();attack();struct frame f;struct skey vk=lapis_tcp_grant_key(SRC,PROT,443);
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)==XDP_TX);
 __u32 token=rd32(f.b+42);CHECK(token!=124);CHECK(rd16(f.b+16)==40);CHECK(f.b[47]==0x12);
 /* Validate generated IP and TCP checksums, independently from rewrite helper. */
 unsigned sum=0;for(int i=14;i<34;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 sum=26;for(int i=26;i<34;i+=2)sum+=rd16(f.b+i);for(int i=34;i<54;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 CHECK(!memcmp(f.b + 54, (unsigned char[6]){}, 6));
 CHECK(why_count(C_TCP,W_CHALLENGE_TX)==1);__u32 b=1;struct pc_bank *pb=bpf_map_lookup_elem(&pcb,&b);CHECK(pb->try_[C_TCP]==1);
 f_tcp(&f,SRC,PROT,40000,443,4,token+1,0,MAC_N1);packet(&f,OUT_IF,T0+1);CHECK(!bpf_map_lookup_elem(&chal_grants,&vk));
 f_tcp(&f,SRC,PROT,40001,443,4,token,0,MAC_N1);packet(&f,OUT_IF,T0+2);CHECK(!bpf_map_lookup_elem(&chal_grants,&vk));
 f_tcp(&f,SRC,PROT,40000,443,0x14,token,0,MAC_N1);packet(&f,OUT_IF,T0+3);CHECK(!bpf_map_lookup_elem(&chal_grants,&vk));
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);c->flags&=~F_ENFORCE;CHECK(packet(&f,OUT_IF,T0+4)==XDP_PASS);CHECK(!bpf_map_lookup_elem(&chal_grants,&vk));
 c->flags|=F_ENFORCE;c->flags&=~F_CHALLENGE;packet(&f,OUT_IF,T0+5);CHECK(!bpf_map_lookup_elem(&chal_grants,&vk));
 c->flags|=F_CHALLENGE;CHECK(packet(&f,OUT_IF,T0+6)==XDP_DROP);struct verified_ent *ve=bpf_map_lookup_elem(&chal_grants,&vk);CHECK(ve&&ve->exp_ns==T0+6+30*L_NS);
 __u64 expiry=ve->exp_ns;packet(&f,OUT_IF,T0+7);CHECK(ve->exp_ns==expiry&&why_count(C_TCP,W_CHALLENGE_OK)==1);
 f_tcp(&f,SRC,PROT,40000,80,0x10,124,2,MAC_N1);packet(&f,OUT_IF,T0+8);CHECK(!why_count(C_TCP,W_PASS_VERIFIED));
 f_tcp(&f,SRC,PROT,40000,443,0x10,124,2,MAC_N1);packet(&f,OUT_IF,T0+2*L_NS);CHECK(ve->exp_ns==expiry);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);packet(&f,OUT_IF,T0+31*L_NS);CHECK(ve->exp_ns==expiry);
 /* New issuance for identical tuple and ISN changes the token. */
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+32*L_NS)==XDP_TX);CHECK(rd32(f.b+42)!=token);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);packet(&f,OUT_IF,T0+32*L_NS+1);CHECK(ve->exp_ns==expiry);
 /* Startup with zero secret cannot issue a challenge. */
 c=reset();attack();memset(c->secret,0,sizeof(c->secret));f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)!=XDP_TX);
 /* Normal option-bearing SYN is supported; 1-byte payload SYN is also challenged (A3). */
 reset();attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);f.b[46]=0xa0;f.n=74;p16(f.b,16,60);CHECK(packet(&f,OUT_IF,T0)==XDP_TX&&f.n==60&&f.b[46]==0x50);
 reset();attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);f.n=55;p16(f.b,16,41);
 CHECK(packet(&f,OUT_IF,T0)==XDP_TX&&f.n==60&&f.b[14]==0x45&&rd16(f.b+16)==40&&f.b[46]==0x50&&f.b[47]==0x12);
 sum=0;for(int i=14;i<34;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 sum=26;for(int i=26;i<34;i+=2)sum+=rd16(f.b+i);for(int i=34;i<54;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 /* RFC 9293 s.3.10.7.3 & RFC 7413: TFO SYN with 32-byte payload skips challenge only when ACK in (SND.UNA, SND.NXT]. */
 c=reset();attack();
 f_tcp(&f,SRC,PROT,40010,443,2,0,0,MAC_N1);
 struct pkt tfo_p; lapis_parse_frame(f.b,f.b+f.n,&tfo_p);
 __u32 tfo_cookie=challenge_cookie(c,&tfo_p,T0/CHAL_BUCKET_NS);
 f_tcp(&f,SRC,PROT,40010,443,2,tfo_cookie-1,0,MAC_N1);f.n=86;p16(f.b,16,72);
 CHECK(packet(&f,OUT_IF,T0)!=XDP_TX);
 f_tcp(&f,SRC,PROT,40010,443,2,tfo_cookie-33,0,MAC_N1);f.n=86;p16(f.b,16,72);
 CHECK(packet(&f,OUT_IF,T0)!=XDP_TX);
 f_tcp(&f,SRC,PROT,40010,443,2,tfo_cookie,0,MAC_N1);f.n=86;p16(f.b,16,72);
 CHECK(packet(&f,OUT_IF,T0+L_NS/4)==XDP_TX&&f.n==60&&rd32(f.b+42)==tfo_cookie);
 f_tcp(&f,SRC,PROT,40010,443,2,tfo_cookie-34,0,MAC_N1);f.n=86;p16(f.b,16,72);
 CHECK(packet(&f,OUT_IF,T0+L_NS/2)==XDP_TX&&f.n==60&&rd32(f.b+42)==tfo_cookie);
 /* IPv4 options (ihl=60) + 8-byte payload SYN cannot bypass challenge; reply strips IPv4 options cleanly. */
 reset();attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);
 memmove(f.b+74,f.b+34,20);
 memset(f.b+34,0x01,40);
 memset(f.b+94,0xaa,8);
 f.b[14]=0x4f; f.n=102; p16(f.b,16,88);
 CHECK(packet(&f,OUT_IF,T0)==XDP_TX&&f.n==60&&f.b[14]==0x45&&rd16(f.b+16)==40&&rd16(f.b+34)==443&&rd16(f.b+36)==40000);
 sum=0;for(int i=14;i<34;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 sum=26;for(int i=26;i<34;i+=2)sum+=rd16(f.b+i);for(int i=34;i<54;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 __u32 opt_tok=rd32(f.b+42);
 f_tcp(&f,SRC,PROT,40000,443,4,opt_tok,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+1)==XDP_DROP&&why_count(C_TCP,W_CHALLENGE_OK)==1);
 CHECK(bpf_map_lookup_elem(&chal_grants,&vk)!=NULL);
 reset();attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);
 memmove(f.b+16,f.b+12,f.n-12);p16(f.b,12,0x8100);p16(f.b,14,42);f.n+=4;
 CHECK(packet(&f,OUT_IF,T0)==XDP_TX && f.n==60 && rd16(f.b+12)==0x8100 &&
       rd16(f.b+14)==42 && rd16(f.b+16)==0x0800 && f.b[51]==0x12);
 /* SYN+PSH and SYN+URG cannot bypass RST-cookie challenge during M_ATTACK. */
 reset();attack();f_tcp(&f,SRC,PROT,40005,443,0x0a,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)==XDP_TX);
 reset();attack();f_tcp(&f,SRC,PROT,40006,443,0x22,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)==XDP_TX);
}
static void passive_tests(void)
{
 reset();struct frame f;struct skey vk=lapis_tcp_grant_key(SRC,PROT,80);
 f_tcp(&f,PROT,SRC,80,40000,0x12,7000,5001,MAC_N3);CHECK(packet(&f,IN_IF,T0)==XDP_PASS);
 f_tcp(&f,SRC,PROT,40000,80,0x10,5002,7001,MAC_N1);packet(&f,OUT_IF,T0+1);CHECK(!bpf_map_lookup_elem(&verified,&vk));
 f_tcp(&f,SRC,PROT,40000,80,0x10,5001,7001,MAC_N1);packet(&f,OUT_IF,T0+2);CHECK(bpf_map_lookup_elem(&verified,&vk));
 struct verified_ent *v=bpf_map_lookup_elem(&verified,&vk);CHECK(v->exp_ns==T0+2+60*L_NS);packet(&f,OUT_IF,T0+10*L_NS);CHECK(v->exp_ns==T0+2+60*L_NS);
 reset();f_tcp(&f,PROT,SRC,80,40000,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
 struct pctx x={.p={.src=SRC,.dst=PROT,.sport=40000,.dport=80,.seq=5001,.ack=7001,.tcpflags=0x10},
                .now=T0+1,.bank=1,.cls=C_TCP,.gen_id=1,.key={.id=SRC,.cls=C_TCP}};
 struct lapis_cfg *c=&((struct lapis_gen_bundle *)bpf_map_lookup_elem(&mock_inner[0],&(__u32){0}))->cfg;
 fail_update=1;
 CHECK(!g_tcp(&x) && x.proof == PROOF_TCP && !pk_budget(&x,c) && !pk_admit(&x,c));
 CHECK(!bpf_map_lookup_elem(&verified,&vk));
 struct hs_key tuple = inbound_tcp_key(&x.p);
 CHECK(!bpf_map_lookup_elem(&tcp_flow,&tuple));
 CHECK(why_count(C_TCP,W_FAILOPEN_FULL)==2);fail_update=0;
}
static void host_tcp_tests(void)
{
 struct lapis_cfg *c=reset();c->topology=TOPOLOGY_HOST;c->inside_if=0;
 struct frame f;
 socket_lookups=socket_releases=0;
 mock_socket.state=BPF_TCP_SYN_SENT;
 mock_tcp=(struct tcp_sock){.snd_una=0xffffffffU,.snd_nxt=4};
 f_tcp(&f,SRC,PROT,40000,443,0x12,99,5,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0)==XDP_PASS && !why_count(C_TCP,W_PASS_VERIFIED));
 f_tcp(&f,SRC,PROT,40000,443,0x12,99,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+1)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==1);
 mock_socket.state=BPF_TCP_TIME_WAIT;
 f_tcp(&f,SRC,PROT,40000,443,0x10,100,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+2)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==1);
 mock_socket.state=BPF_TCP_NEW_SYN_RECV;
 CHECK(packet(&f,OUT_IF,T0+3)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==2);
 mock_socket.state=BPF_TCP_LISTEN;cookie_valid=1;
 CHECK(packet(&f,OUT_IF,T0+4)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==3);
 CHECK(socket_lookups==5 && socket_releases==socket_lookups);
 struct pc_bank *pb=bpf_map_lookup_elem(&pcb,&(__u32){1});
 CHECK(pb->off_ver[C_TCP]==3 && pb->pass_ver[C_TCP]==3 && !pb->hs_ack_matched && !pb->ok_[C_TCP]);

 struct slice *l3=bpf_map_lookup_elem(&glob_bud,&(__u32){C_TCP*LV_N+LV_L3});
 struct slice *l4=bpf_map_lookup_elem(&glob_bud,&(__u32){C_TCP*LV_N+LV_L4});
 l3->tat=T0+l3->tau_ns+L_NS;
 mock_socket.state=BPF_TCP_ESTABLISHED;
 f_tcp(&f,SRC,PROT,40000,443,0x11,100,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+5)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==4);
 l4->tat=T0+l4->tau_ns+L_NS;
 CHECK(packet(&f,OUT_IF,T0+6)==XDP_DROP && why_count(C_TCP,W_DROP_L4)==1);
 l4->tat=0;
 mock_socket.state=BPF_TCP_TIME_WAIT;
 CHECK(packet(&f,OUT_IF,T0+7)==XDP_DROP && why_count(C_TCP,W_DROP_L3)==1);
 mock_socket.state=BPF_TCP_NEW_SYN_RECV;
 CHECK(packet(&f,OUT_IF,T0+8)==XDP_DROP && why_count(C_TCP,W_DROP_L3)==2);
 CHECK(socket_lookups==9 && socket_releases==socket_lookups && !pb->ok_[C_TCP]);

 __u32 peer=ip4("192.168.20.77");
 c->allow_net[1]=c->inside_net;c->allow_mask[1]=c->inside_mask;
 l4->tat=0;mock_socket.state=BPF_TCP_ESTABLISHED;
 f_tcp(&f,peer,PROT,40000,443,0x10,100,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+9)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==5);
 l4->tat=T0+l4->tau_ns+L_NS;
 CHECK(packet(&f,OUT_IF,T0+10)==XDP_DROP && why_count(C_TCP,W_DROP_L4)==2);
 c->allow_mask[1]=0;
 CHECK(packet(&f,OUT_IF,T0+11)==XDP_DROP && why_count(C_TCP,W_DROP_BOGON)==1);
 c->allow_mask[1]=c->inside_mask;c->topology=TOPOLOGY_INLINE;c->inside_if=IN_IF;
 CHECK(packet(&f,OUT_IF,T0+12)==XDP_DROP && why_count(C_TCP,W_DROP_SPOOF)==1);
 c->topology=TOPOLOGY_HOST;c->inside_if=0;
 f_tcp(&f,PROT,PROT,40000,443,0x10,100,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+13)==XDP_DROP && why_count(C_TCP,W_DROP_SPOOF)==2);
 mock_socket.state=0;cookie_valid=0;
}
static void sockops_tests(void)
{
 reset();
 __u32 zero=0;
 struct lapis_observer_scope *scope=bpf_map_lookup_elem(&sockobs_scope,&zero);
 __u64 *count=bpf_map_lookup_elem(&sk_established,&zero);
 *scope=(struct lapis_observer_scope){.netns_cookie=1,.local_ip=PROT,.ifindex=OUT_IF};
 mock_netns_cookie=2;
 struct bpf_sock_ops ops={.op=BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB,.family=2,.local_ip4=PROT,.remote_ip4=SRC,.local_port=22,.remote_port=bpf_htonl(40000)};
 CHECK(lapis_sockops(&ops)==1 && *count==0);
 mock_netns_cookie=1;
 ops.local_ip4=SRC;
 CHECK(lapis_sockops(&ops)==1 && *count==0);
 ops.local_ip4=PROT;
 CHECK(!bpf_map_update_elem(&test_now,&zero,&(__u64){T0+77},BPF_ANY));
 CHECK(lapis_sockops(&ops)==1 && *count==1);
 struct hs_key born_k={.cip=SRC,.sip=PROT,.cport=40000,.sport=22};
 __u64 *born=bpf_map_lookup_elem(&sk_born,&born_k);
 CHECK(born && *born==T0+77);
 /* Multi-IP Host scope via local_scope_map without changing sockobs_scope->local_ip */
 __u32 alias=ip4("192.168.20.77");
 host_scope_v4(alias, 0);
 ops.local_ip4=alias;
 ops.local_port=443;
 CHECK(!bpf_map_update_elem(&test_now,&zero,&(__u64){T0+88},BPF_ANY));
 CHECK(lapis_sockops(&ops)==1 && *count==2);
 struct hs_key alias_k={.cip=SRC,.sip=alias,.cport=40000,.sport=443};
 born=bpf_map_lookup_elem(&sk_born,&alias_k);
 CHECK(born && *born==T0+88);
 /* Stale sockobs_scope->local_ip absent from local_scope_map must be rejected in Host mode */
 ops.local_ip4=PROT;
 CHECK(lapis_sockops(&ops)==1 && *count==2);
 /* Mismatched interface index in local_scope_map metadata must fail closed */
 scope->ifindex=IN_IF;
 ops.local_ip4=alias;
 CHECK(lapis_sockops(&ops)==1 && *count==2);
 scope->ifindex=OUT_IF;
 /* Dual-stack IPv4-mapped IPv6 socket (::ffff:a.b.c.d) */
 struct bpf_sock_ops v6_mapped={
  .op=BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB,.family=10,.local_port=8443,.remote_port=bpf_htonl(40001),
  .local_ip6={0,0,bpf_htonl(0x0000FFFFU),alias},
  .remote_ip6={0,0,bpf_htonl(0x0000FFFFU),SRC},
 };
 CHECK(!bpf_map_update_elem(&test_now,&zero,&(__u64){T0+91},BPF_ANY));
 CHECK(lapis_sockops(&v6_mapped)==1 && *count==3);
 struct hs_key mapped_k={.cip=SRC,.sip=alias,.cport=40001,.sport=8443};
 born=bpf_map_lookup_elem(&sk_born,&mapped_k);
 CHECK(born && *born==T0+91);
 /* Pure IPv6 socket must be ignored */
 struct bpf_sock_ops v6_pure={
  .op=BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB,.family=10,.local_port=8443,.remote_port=bpf_htonl(40002),
  .local_ip6={bpf_htonl(0x20010db8U),0,0,bpf_htonl(4)},
  .remote_ip6={bpf_htonl(0x20010db8U),0,0,bpf_htonl(1)},
 };
 CHECK(lapis_sockops(&v6_pure)==1 && *count==3);
 /* Standby mode (ifindex == 0, no local_scope_map): counts PROT, rejects alias */
 scope_published=0;
 scope->ifindex=0;
 ops.local_ip4=alias;
 CHECK(lapis_sockops(&ops)==1 && *count==3);
 ops.local_ip4=PROT;
 ops.local_port=22;
 ops.op=BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
 ops.bpf_sock_ops_cb_flags=BPF_SOCK_OPS_RTT_CB_FLAG;
 CHECK(lapis_sockops(&ops)==1 && *count==3);
 CHECK(ops.bpf_sock_ops_cb_flags==(BPF_SOCK_OPS_RTT_CB_FLAG|BPF_SOCK_OPS_STATE_CB_FLAG));
 ops.op=BPF_SOCK_OPS_STATE_CB;
 ops.args[0]=BPF_TCP_SYN_RECV;
 ops.args[1]=BPF_TCP_CLOSE;
 CHECK(lapis_sockops(&ops)==1 && *count==3);
 ops.args[1]=BPF_TCP_ESTABLISHED;
 CHECK(!bpf_map_update_elem(&test_now,&zero,&(__u64){T0+99},BPF_ANY));
 CHECK(lapis_sockops(&ops)==1 && *count==4);
 born=bpf_map_lookup_elem(&sk_born,&born_k);
 CHECK(born && *born==T0+99);
}
static void class_isolation_tests(void)
{
 struct lapis_cfg *c=reset();
 c->flags&=~F_UDP_DEFDROP;
 struct frame udp,echo;
 struct skey old_tcp={.id=SRC,.cls=C_TCP};
 struct verified_ent grant={.exp_ns=T0+L_NS};
 memcpy(grant.mac,MAC_N1,sizeof(grant.mac));
 CHECK(!bpf_map_update_elem(&verified,&old_tcp,&grant,BPF_ANY));
 f_udp(&udp,SRC,PROT,40000,9000,18,MAC_N1);
 f_icmp(&echo,SRC,PROT,8,0,17,MAC_N1);
 CHECK(packet(&udp,OUT_IF,T0+1)==XDP_PASS && !why_count(C_UDP,W_PASS_VERIFIED));
 CHECK(packet(&echo,OUT_IF,T0+2)==XDP_PASS && !why_count(C_ICMP,W_PASS_VERIFIED));
 struct blocked_ent ban={.exp_ns=T0+L_NS,.created_gen_id=1};
 struct skey key={.id=SRC,.cls=C_UDP};
 CHECK(!bpf_map_update_elem(&mock_blocks[0],&key,&ban,BPF_ANY));
 key.cls=C_ICMP;
 CHECK(!bpf_map_update_elem(&mock_blocks[0],&key,&ban,BPF_ANY));
 CHECK(packet(&udp,OUT_IF,T0+3)==XDP_DROP && why_count(C_UDP,W_DROP_BLOCKED)==1);
 CHECK(packet(&echo,OUT_IF,T0+4)==XDP_DROP && why_count(C_ICMP,W_DROP_BLOCKED)==1);
}
static void challenge_prefix_tests(void)
{
	reset();
	struct frame syn;
	__u32 index = C_TCP * LV_N + LV_CHAL;
	struct slice *global = bpf_map_lookup_percpu_elem(&glob_bud, &index, 0);
	CHECK(global && global->tau_ns >= 8 * global->T_ns);
	global->tat = T0 + global->tau_ns - 8 * global->T_ns; /* Nine available challenges. */
	attack();
	for (unsigned i = 10; i < 50; i++) {
		f_tcp(&syn, ip4("192.168.10.0") | bpf_htonl(i), PROT, 40000, 443, 2, i, 0, MAC_N1);
		packet(&syn, OUT_IF, T0);
	}
	CHECK(why_count(C_TCP, W_CHALLENGE_TX) == 8);
	f_tcp(&syn, ip4("198.18.0.100"), PROT, 40000, 443, 2, 100, 0, MAC_N1);
	CHECK(packet(&syn, OUT_IF, T0) == XDP_TX);
}

static void challenge_promotion_tests(void)
{
 /* Challenge proof (RST, 30 s return-path evidence) must not hide the later passive handshake:
  * a pure ACK matching the server's SYN-ACK still promotes to the long-lived `verified` table. */
 struct lapis_cfg *c=reset();attack();struct frame f;
 struct skey vk=lapis_tcp_grant_key(SRC,PROT,443);struct hs_key hk={.cip=SRC,.sip=PROT,.cport=40000,.sport=443};
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)==XDP_TX);__u32 token=rd32(f.b+42);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+1)==XDP_DROP);
 CHECK(bpf_map_lookup_elem(&chal_grants,&vk)&&!bpf_map_lookup_elem(&verified,&vk));
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+2)==XDP_PASS);   /* retransmitted SYN passes */
 f_tcp(&f,PROT,SRC,443,40000,0x12,7000,124,MAC_N3);CHECK(packet(&f,IN_IF,T0+3)==XDP_PASS);
 CHECK(bpf_map_lookup_elem(&tcp_hs,&hk));
 /* wrong ACK number / wrong SEQ: no promotion, evidence stays pending */
 f_tcp(&f,SRC,PROT,40000,443,0x10,124,7002,MAC_N1);packet(&f,OUT_IF,T0+4);CHECK(!bpf_map_lookup_elem(&verified,&vk));CHECK(bpf_map_lookup_elem(&tcp_hs,&hk));
 f_tcp(&f,SRC,PROT,40000,443,0x10,125,7001,MAC_N1);packet(&f,OUT_IF,T0+5);CHECK(!bpf_map_lookup_elem(&verified,&vk));CHECK(bpf_map_lookup_elem(&tcp_hs,&hk));
 /* a different source port cannot use this client's pending handshake */
 f_tcp(&f,SRC,PROT,40001,443,0x10,124,7001,MAC_N1);packet(&f,OUT_IF,T0+6);CHECK(!bpf_map_lookup_elem(&verified,&vk));
 /* matching ACK promotes, consumes the handshake and releases the 30 s challenge grant */
 f_tcp(&f,SRC,PROT,40000,443,0x10,124,7001,MAC_N1);CHECK(packet(&f,OUT_IF,T0+7)==XDP_PASS);
 struct verified_ent *v=bpf_map_lookup_elem(&verified,&vk);CHECK(v&&v->exp_ns==T0+7+60*L_NS);
 struct hs_ent *claimed=bpf_map_lookup_elem(&tcp_hs,&hk);CHECK(claimed && !claimed->exp_ns);
 CHECK(!bpf_map_lookup_elem(&chal_grants,&vk));
 /* replay of the same ACK cannot extend the lifetime */
 __u64 exp=v->exp_ns;packet(&f,OUT_IF,T0+10*L_NS);CHECK(v->exp_ns==exp);
 /* ...nor mint a new grant once the entry is gone: the handshake record was single-use */
 bpf_map_delete_elem(&verified,&vk);packet(&f,OUT_IF,T0+11*L_NS);CHECK(!bpf_map_lookup_elem(&verified,&vk));
 /* long-lived connection: trust survives the 30 s challenge TTL */
 reset();attack();
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);packet(&f,OUT_IF,T0);token=rd32(f.b+42);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);packet(&f,OUT_IF,T0+1);
 f_tcp(&f,PROT,SRC,443,40000,0x12,7000,124,MAC_N3);packet(&f,IN_IF,T0+2);
 f_tcp(&f,SRC,PROT,40000,443,0x10,124,7001,MAC_N1);packet(&f,OUT_IF,T0+3);
 __u64 before=why_count(C_TCP,W_PASS_FLOW);
 f_tcp(&f,SRC,PROT,40000,443,0x18,124,7001,MAC_N1);CHECK(packet(&f,OUT_IF,T0+40*L_NS)==XDP_PASS);
 CHECK(why_count(C_TCP,W_PASS_FLOW)==before+1);
 (void)c;
}
/* ABI 7: established flows and unsupported-protocol policy. */
static void flow_tests(void)
{
 struct lapis_cfg *c=reset();struct frame f;
 struct hs_key hk={.cip=SRC,.sip=PROT,.cport=40000,.sport=22};
 /* 1. completed passive handshake creates a long-lived flow in addition to the 60 s verified grant */
 f_tcp(&f,PROT,SRC,22,40000,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
 f_tcp(&f,SRC,PROT,40000,22,0x10,5001,7001,MAC_N1);packet(&f,OUT_IF,T0+1);
 struct flow_ent *fe=bpf_map_lookup_elem(&tcp_flow,&hk);CHECK(fe&&fe->exp_ns==((T0+1+(__u64)c->flow_idle_s*L_NS)|FLOW_PASSIVE_BIT));
 /* 2. long-lived SSH: client ACK/data at 1 pps long after the verified entry expired still passes as flow (not as budget) */
 __u64 fl=why_count(C_TCP,W_PASS_FLOW);
 for(int i=0;i<200;i++){
  __u64 t=T0+(100+(__u64)i)*L_NS;
  f_tcp(&f,SRC,PROT,40000,22,0x18,5002+i,7001,MAC_N1);CHECK(packet(&f,OUT_IF,t)==XDP_PASS);
  f_tcp(&f,PROT,SRC,22,40000,0x10,7001,5003+i,MAC_N3);CHECK(packet(&f,IN_IF,t+1000)==XDP_PASS); /* host ACK refreshes only when past half life */
 }
 CHECK(why_count(C_TCP,W_PASS_FLOW)>=fl+190);CHECK(!why_count(C_TCP,W_DROP_L1)&&!why_count(C_TCP,W_DROP_L2)&&!why_count(C_TCP,W_DROP_L3)&&!why_count(C_TCP,W_DROP_L4));
 /* 3. the flow is not refreshed by client traffic: no host packet for flow_idle_s -> back to the budget path */
 reset();f_tcp(&f,PROT,SRC,22,40000,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
 f_tcp(&f,SRC,PROT,40000,22,0x10,5001,7001,MAC_N1);packet(&f,OUT_IF,T0+1);
 for(int i=0;i<50;i++){f_tcp(&f,SRC,PROT,40000,22,0x10,5002,7001,MAC_N1);packet(&f,OUT_IF,T0+(10+(__u64)i)*L_NS);}
 fe=bpf_map_lookup_elem(&tcp_flow,&hk);CHECK(fe&&fe->exp_ns==((T0+1+3600*L_NS)|FLOW_PASSIVE_BIT)); /* unchanged by client packets */
 __u64 fl2=why_count(C_TCP,W_PASS_FLOW);
 f_tcp(&f,SRC,PROT,40000,22,0x10,5002,7001,MAC_N1);packet(&f,OUT_IF,T0+3700*L_NS);CHECK(why_count(C_TCP,W_PASS_FLOW)==fl2);
 /* 4. SYN, RST or SYN|ACK with a flow tuple never rides the flow */
 reset();f_tcp(&f,PROT,SRC,22,40000,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
 f_tcp(&f,SRC,PROT,40000,22,0x10,5001,7001,MAC_N1);packet(&f,OUT_IF,T0+1);
 fl=why_count(C_TCP,W_PASS_FLOW);
 f_tcp(&f,SRC,PROT,40000,22,0x02,9000,0,MAC_N1);packet(&f,OUT_IF,T0+200*L_NS);
 f_tcp(&f,SRC,PROT,40000,22,0x14,9001,0,MAC_N1);packet(&f,OUT_IF,T0+200*L_NS+1);
 f_tcp(&f,SRC,PROT,40000,22,0x12,9002,0,MAC_N1);packet(&f,OUT_IF,T0+200*L_NS+2);
 CHECK(why_count(C_TCP,W_PASS_FLOW)==fl);
 /* a spoofed ACK with a different source port or a different source finds no flow */
 f_tcp(&f,SRC,PROT,40001,22,0x10,5002,7001,MAC_N1);packet(&f,OUT_IF,T0+200*L_NS+3);CHECK(why_count(C_TCP,W_PASS_FLOW)==fl);
 f_tcp(&f,SRC+1,PROT,40000,22,0x10,5002,7001,MAC_N1);packet(&f,OUT_IF,T0+200*L_NS+4);CHECK(why_count(C_TCP,W_PASS_FLOW)==fl);
 /* 5. A host ACK alone is not proof of a handshake (it may be a challenge ACK). */
 c=reset();struct hs_key rk={.cip=SRC,.sip=PROT,.cport=50000,.sport=22};
 CHECK(!bpf_map_lookup_elem(&tcp_flow,&rk));
 f_tcp(&f,PROT,SRC,22,50000,0x10,7001,5002,MAC_N3);CHECK(packet(&f,IN_IF,T0)==XDP_PASS);
 CHECK(!bpf_map_lookup_elem(&tcp_flow,&rk));
 f_tcp(&f,SRC,PROT,50000,22,0x10,5002,7001,MAC_N1);CHECK(packet(&f,OUT_IF,T0+L_NS)==XDP_PASS);CHECK(why_count(C_TCP,W_PASS_FLOW)==0);
 /* A completed handshake establishes the flow for the closing tests. */
 f_tcp(&f,PROT,SRC,22,50000,0x12,7000,5002,MAC_N3);packet(&f,IN_IF,T0+L_NS+1);
 f_tcp(&f,SRC,PROT,50000,22,0x10,5002,7001,MAC_N1);packet(&f,OUT_IF,T0+L_NS+2);
 struct skey fv=lapis_tcp_grant_key(SRC,PROT,22);bpf_map_delete_elem(&verified,&fv);
 /* 6. host FIN shortens, host RST removes */
 f_tcp(&f,PROT,SRC,22,50000,0x11,7001,5002,MAC_N3);packet(&f,IN_IF,T0+2*L_NS);fe=bpf_map_lookup_elem(&tcp_flow,&rk);CHECK(fe&&fe->exp_ns==((T0+2*L_NS+FLOW_CLOSE_NS)|FLOW_CLOSING_BIT|FLOW_PASSIVE_BIT));
 f_tcp(&f,PROT,SRC,22,50000,0x10,7002,5003,MAC_N3);
 packet(&f,IN_IF,T0+2*L_NS+1);
 CHECK(fe->exp_ns==((T0+2*L_NS+FLOW_CLOSE_NS)|FLOW_CLOSING_BIT|FLOW_PASSIVE_BIT));
 fl=why_count(C_TCP,W_PASS_FLOW);
 f_tcp(&f,SRC,PROT,50000,22,0x10,5003,7002,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+2*L_NS+2)==XDP_PASS && why_count(C_TCP,W_PASS_FLOW)==fl+1);
 packet(&f,OUT_IF,T0+2*L_NS+FLOW_CLOSE_NS);
 CHECK(why_count(C_TCP,W_PASS_FLOW)==fl+1);
 f_tcp(&f,PROT,SRC,22,50000,0x04,7002,0,MAC_N3);packet(&f,IN_IF,T0+33*L_NS);CHECK(!flow_live(((struct flow_ent *)bpf_map_lookup_elem(&tcp_flow,&rk))->exp_ns, T0+33*L_NS));
 /* 7. a SYN-ACK from the host never creates a long flow (a spoofed SYN would otherwise earn one) */
 reset();f_tcp(&f,PROT,SRC,22,50001,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
 struct hs_key sk={.cip=SRC,.sip=PROT,.cport=50001,.sport=22};CHECK(!bpf_map_lookup_elem(&tcp_flow,&sk));
	/* A host-originated SYN records evidence, then the local handshake ACK creates the flow. */
 reset();f_tcp(&f,PROT,SRC,50002,443,0x02,1000,0,MAC_N3);packet(&f,IN_IF,T0);
 struct hs_key ck={.cip=SRC,.sip=PROT,.cport=443,.sport=50002};
 struct hs_ent *pending=bpf_map_lookup_elem(&tcp_hs,&ck);
 CHECK(pending && pending->exp_ns == ((T0+FLOW_NEW_NS)|HS_ACTIVE_BIT));
 CHECK(!bpf_map_lookup_elem(&tcp_flow,&ck));
 f_tcp(&f,SRC,PROT,443,50002,0x10,1001,1001,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+1)==XDP_PASS && !why_count(C_TCP,W_PASS_FLOW));
 CHECK(!bpf_map_lookup_elem(&tcp_flow,&ck));
 f_tcp(&f,PROT,SRC,50002,443,0x10,1002,2001,MAC_N3);
 CHECK(packet(&f,IN_IF,T0+2)==XDP_PASS && !bpf_map_lookup_elem(&tcp_flow,&ck));
 f_tcp(&f,SRC,PROT,443,50002,0x12,2000,1001,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+3)==XDP_PASS && !bpf_map_lookup_elem(&tcp_flow,&ck));
 f_tcp(&f,PROT,SRC,50002,443,0x10,1001,2001,MAC_N3);
 CHECK(packet(&f,IN_IF,T0+4)==XDP_PASS);
 fe=bpf_map_lookup_elem(&tcp_flow,&ck);
 CHECK(fe && fe->exp_ns == ((T0+4+(__u64)c->flow_idle_s*L_NS)|FLOW_ACTIVE_BIT));
 f_tcp(&f,SRC,PROT,443,50002,0x10,2001,1001,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+5)==XDP_PASS && why_count(C_TCP,W_PASS_FLOW)==1);

 /* The sequence interval covers SYN data across TCP sequence wrap. */
 c=reset();
 f_tcp(&f,PROT,SRC,50002,443,0x02,0xfffffffcU,0,MAC_N3);
 f_done(&f, f.n + 8);
 CHECK(packet(&f,IN_IF,T0)==XDP_PASS);
 f_tcp(&f,PROT,SRC,50002,443,0x18,2,2001,MAC_N3);
 CHECK(packet(&f,IN_IF,T0+1)==XDP_PASS && bpf_map_lookup_elem(&tcp_flow,&ck));
 c=reset();
 f_tcp(&f,PROT,SRC,50002,443,0x02,1000,0,MAC_N3);
 CHECK(packet(&f,IN_IF,T0)==XDP_PASS);
 f_tcp(&f,PROT,SRC,50002,443,0x10,1001,2001,MAC_N3);
 CHECK(packet(&f,IN_IF,T0+FLOW_NEW_NS)==XDP_PASS && !bpf_map_lookup_elem(&tcp_flow,&ck));
 /* 9. unsupported IPv4 protocols toward the protected host: dropped in enforce, only counted in observe, never policed on egress */
 c=reset();int o;
 o=f_eth(&f,MAC_N2,MAC_N1,0x0800);o=f_ip(&f,o,SRC,PROT,47,0);f_done(&f,o+20);
 CHECK(packet(&f,OUT_IF,T0)==XDP_DROP&&why_count(C_N,W_DROP_PROTO)==1);
 c->flags&=~F_ENFORCE;CHECK(packet(&f,OUT_IF,T0+1)==XDP_PASS&&why_count(C_N,W_UNSUPPORTED)==1);
 c->flags|=F_ENFORCE;c->flags&=~F_DROP_UNSUP;CHECK(packet(&f,OUT_IF,T0+2)==XDP_PASS&&why_count(C_N,W_UNSUPPORTED)==2);
 c->flags|=F_DROP_UNSUP;o=f_eth(&f,MAC_N2,MAC_N3,0x0800);o=f_ip(&f,o,PROT,SRC,47,0);f_done(&f,o+20);
 CHECK(packet(&f,IN_IF,T0+3)==XDP_PASS);
}
static void udp_service_roles(void)
{
 struct frame f;
 struct svc_key service = { .ip = PROT, .port = 40000, .proto = 17 };
 const unsigned roles[] = { SVC_CLIENT, SVC_SERVER, SVC_CLIENT | SVC_SERVER };
 for (unsigned i = 0; i < sizeof(roles) / sizeof(roles[0]); i++) {
  reset();
  struct svc_ent policy = { .role = roles[i] };
  CHECK(!bpf_map_update_elem(&svc_policy, &service, &policy, BPF_ANY));
  f_udp(&f, SRC, PROT, 123, service.port, 16, MAC_N1);
  CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
  f_udp(&f, PROT, SRC, service.port, 123, 16, MAC_N3);
  CHECK(packet(&f, IN_IF, T0 + 1) == XDP_PASS);
  f_udp(&f, SRC, PROT, 123, service.port, 16, MAC_N1);
  CHECK(packet(&f, OUT_IF, T0 + 2) == (roles[i] == SVC_CLIENT ? XDP_PASS : XDP_DROP));
 }
}

static void fragment_tests(void)
{
 reset();struct frame f;struct pkt p;
 /* RFC791 MF requires a multiple of 8 payload octets. */
 f_udp(&f,SRC,PROT,123,45000,10,MAC_N1);p16(f.b,20,0x2000);CHECK(lapis_parse_frame(f.b,f.b+f.n,&p)==-1);
 /* First fragment never carries a proof, even if it embeds a full L4 header. */
 f_tcp(&f,PROT,SRC,80,40000,0x12,7000,5001,MAC_N3);f.n=58;p16(f.b,16,44);p16(f.b,20,0x2000);CHECK(packet(&f,IN_IF,T0)==XDP_PASS);
 struct hs_key hk={.cip=SRC,.sip=PROT,.cport=40000,.sport=80};CHECK(!bpf_map_lookup_elem(&tcp_hs,&hk));
 __u32 k=C_DNS;struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);ms->mode=M_ATTACK;
 f_udp(&f,SRC,PROT,53,45000,16,MAC_N1);p16(f.b,20,0x2000);CHECK(packet(&f,OUT_IF,T0)==XDP_DROP);CHECK(why_count(C_UDP,W_DROP_FRAG)==1);
 f_udp(&f,SRC,PROT,1,2,16,MAC_N1);p16(f.b,20,1);CHECK(packet(&f,OUT_IF,T0)==XDP_DROP);
 /* RFC 791: reassembled packet length (off*8 + total) > 65535 with ihl > 20 must fail parsing. */
 struct frame opt = {.n = 14 + 60 + 8};
 memcpy(opt.b, f.b, 14 + 20);
 opt.b[14] = 0x4f; /* ihl = 60 */
 p16(opt.b, 16, 68);
 p16(opt.b, 20, 8184); /* 8184*8 + 68 = 65540 > 65535, while off*8 + total - ihl = 65480 <= 65515 */
 CHECK(lapis_parse_frame(opt.b, opt.b + opt.n, &p) == -1);
 /* RFC 792: ICMP Echo Request/Reply with nonzero code rejected as W_DROP_ICMPT. */
 f_icmp(&f, SRC, PROT, 8, 1, 9, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP && why_count(C_ICMP, W_DROP_ICMPT) == 1);
 /* Unsupported IPv4 protocols (e.g. GRE=47) still drop as W_DROP_PROTO even when fragmented. */
 struct lapis_cfg *c = reset(); c->flags |= F_DROP_UNSUP;
 f_udp(&f, SRC, PROT, 123, 45000, 16, MAC_N1);
 f.b[23] = 47; /* GRE */
 p16(f.b, 20, 0x2000);
 CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_DROP && why_count(C_N, W_DROP_PROTO) == 1);
}

static void vlan_depth_tests(void)
{
 struct lapis_cfg *c = reset();
 struct frame f;
 f_icmp(&f, SRC, PROT, 8, 0, 9, MAC_N1);
 f_vlan(&f, 0x8100, 7);
 f_vlan(&f, 0x88a8, 6);
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
 f_vlan(&f, 0x88a8, 5);
 CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP && why_count(C_N, W_DROP_MALFORMED) == 1);
 CHECK(packet(&f, IN_IF, T0 + 2) == XDP_PASS);
 c->flags &= ~F_ENFORCE;
 CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_PASS && why_count(C_N, W_DROP_MALFORMED) == 3);
}

static void port_block_tests(void)
{
 struct lapis_cfg *c = reset();
 c->flags |= F_ENFORCE;
 c->flags &= ~(F_CHALLENGE | F_UDP_DEFDROP);
 struct port_block_key key = { .src = SRC, .dst = PROT, .dport = 443, .proto = 6 };
 __u64 expiry = T0 + L_NS;
 CHECK(!bpf_map_update_elem(&ingress_blocks, &key, &expiry, BPF_ANY));
 struct frame f;
 f_tcp(&f, SRC, PROT, 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_TCP, W_DROP_BLOCKED) == 1);
 f_tcp(&f, SRC, PROT, 40000, 8443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_PASS);
 f_tcp(&f, ip4("192.168.10.101"), PROT, 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_PASS);
 f_tcp(&f, SRC, ip4("192.168.20.9"), 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_PASS);
 f_udp(&f, SRC, PROT, 40000, 443, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0 + 4) == XDP_PASS);
 f_tcp(&f, PROT, SRC, 40000, 443, 2, 1, 0, MAC_N3);
 CHECK(packet(&f, IN_IF, T0 + 5) == XDP_PASS);

 /* The first fragment has the ports. A later fragment does not. */
 f_tcp(&f, SRC, PROT, 40000, 443, 2, 1, 0, MAC_N1);
 f.n = 58;
 p16(f.b, 16, 44);
 p16(f.b, 20, 0x2000);
 CHECK(packet(&f, OUT_IF, T0 + 6) == XDP_DROP && why_count(C_UDP, W_DROP_BLOCKED) == 1);
 p16(f.b, 20, 3);
 CHECK(packet(&f, OUT_IF, T0 + 7) == XDP_PASS && why_count(C_UDP, W_DROP_BLOCKED) == 1);

 /* UDP with source port 53 is classified as DNS, but matches on IP protocol. */
 key.src = 0;
 key.proto = 17;
 CHECK(!bpf_map_update_elem(&ingress_blocks, &key, &expiry, BPF_ANY));
 f_udp(&f, ip4("192.168.10.101"), PROT, 53, 443, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0 + 8) == XDP_DROP && why_count(C_DNS, W_DROP_BLOCKED) == 1);
 c->flags &= ~F_ENFORCE;
 CHECK(packet(&f, OUT_IF, T0 + 9) == XDP_PASS && why_count(C_DNS, W_DROP_BLOCKED) == 2);
 c->flags |= F_ENFORCE;
 f_tcp(&f, SRC, PROT, 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, expiry) == XDP_PASS && why_count(C_TCP, W_DROP_BLOCKED) == 1);

 /* A second destination has independent ingress rules and no adaptive drops. */
 c = reset();
 c->flags |= F_ENFORCE;
 __u32 second = ip4("192.168.30.9");
 key = (struct port_block_key){ .dst = second, .dport = 53, .proto = BLOCK_TCP_UDP };
 CHECK(!bpf_map_update_elem(&ingress_blocks, &key, &expiry, BPF_ANY));
 f_tcp(&f, SRC, second, 40000, 53, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 CHECK(packet(&f, IN_IF, T0) == XDP_PASS);
 f_udp(&f, SRC, second, 40000, 53, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 CHECK(packet(&f, OUT_IF, expiry) == XDP_PASS);
 c->flags &= ~F_ENFORCE;
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS && why_count(C_UDP, W_DROP_BLOCKED) == 2);
 c->flags |= F_ENFORCE;
 f_udp(&f, SRC, second, 40000, 5353, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
 key = (struct port_block_key){ .src = SRC, .dst = second, .proto = 17 };
 CHECK(!bpf_map_update_elem(&ingress_blocks, &key, &expiry, BPF_ANY));
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 p16(f.b, 20, 1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 f_icmp(&f, SRC, second, 8, 0, 10, MAC_N1);
 key = (struct port_block_key){ .dst = second, .proto = BLOCK_ICMP_ECHO };
 CHECK(!bpf_map_update_elem(&ingress_blocks, &key, &expiry, BPF_ANY));
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 f_done(&f, 14 + 20 + 16);
 p16(f.b, 20, 0x2000);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 p16(f.b, 20, 2);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 f_icmp(&f, SRC, second, 3, 4, 10, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
 f_done(&f, 14 + 20 + 16);
 p16(f.b, 20, 0x2000);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 f_udp(&f, SRC, second, 40000, 5353, 16, MAC_N1);
 f.b[23] = 89; /* OSPF */
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
 __u8 v6s[16], v6d[16];
 CHECK(inet_pton(AF_INET6, "2001:db8:1::1", v6s) == 1 && inet_pton(AF_INET6, "2001:db8:2::2", v6d) == 1);
 f_ipv6(&f, v6s, v6d, 17, 64, 8);
 p16(f.b, 54, 40000); p16(f.b, 56, 53);
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
 f_udp(&f, SRC, second, 40000, 53, 16, MAC_N1);
 c->gateway_ip = second;
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);

 c = reset();
 c->flags |= F_ENFORCE;
 struct prefix_block_key gate = { .tuple.proto = PREFIX_BLOCK_GATE_PROTO };
 struct prefix_block_key wide = {
  .tuple = { .src = ip4("192.168.10.0"), .dst = ip4("192.168.30.0"), .dport = 443, .proto = 6 },
  .src_mask = ip4("255.255.255.0"), .dst_mask = ip4("255.255.255.0"),
 };
 struct prefix_block_key narrow = wide;
 narrow.dst_mask = ip4("255.255.255.128");
 __u64 shorter = T0 + 1;
 CHECK(!bpf_map_update_elem(&ingress_prefix, &gate, &expiry, BPF_ANY));
 CHECK(!bpf_map_update_elem(&ingress_prefix, &narrow, &shorter, BPF_ANY));
 CHECK(!bpf_map_update_elem(&ingress_prefix, &wide, &expiry, BPF_ANY));
 f_tcp(&f, SRC, second, 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, shorter) == XDP_DROP);
 CHECK(packet(&f, IN_IF, shorter) == XDP_PASS);
 CHECK(packet(&f, OUT_IF, expiry) == XDP_PASS);
 f_tcp(&f, SRC, second, 40000, 8443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, shorter) == XDP_PASS);
 f_tcp(&f, ip4("192.168.11.100"), second, 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, shorter) == XDP_PASS);
 f_tcp(&f, SRC, ip4("192.168.31.9"), 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, shorter) == XDP_PASS);
 f_tcp(&f, SRC, second, 40000, 443, 2, 1, 0, MAC_N1);
 c->gateway_ip = second;
 CHECK(packet(&f, OUT_IF, shorter) == XDP_PASS);
 c->gateway_ip = ip4("192.168.10.2");
 c->flags &= ~F_ENFORCE;
 CHECK(packet(&f, OUT_IF, shorter) == XDP_PASS);
 CHECK(why_count(C_TCP, W_DROP_BLOCKED) == 2);

 c = reset();
 c->flags |= F_ENFORCE;
 struct acl_rule multi = {
  .dst = second, .dst_mask = ~0U, .proto = BLOCK_TCP_UDP,
  .nports = 2, .ports = {{443, 443}, {8000, 8100}},
 };
 c->acl[0] = multi;
 c->acl_count = 1;
 f_tcp(&f, SRC, second, 40000, 8100, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 CHECK(packet(&f, IN_IF, T0) == XDP_PASS);
 f_udp(&f, SRC, second, 40000, 8000, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 f_udp(&f, SRC, second, 40000, 8101, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
 c->acl_count = 0;
 struct acl_rule multi_gate = {.proto = PREFIX_BLOCK_GATE_PROTO};
 CHECK(!bpf_map_update_elem(&ingress_multi, &multi_gate, &expiry, BPF_ANY));
 CHECK(!bpf_map_update_elem(&ingress_multi, &multi, &expiry, BPF_ANY));
 f_tcp(&f, SRC, second, 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 CHECK(packet(&f, OUT_IF, expiry) == XDP_PASS);
}

static void tcp_fragment_attack(void)
{
 reset(); attack(); struct frame f;
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1); f.n=58;p16(f.b,16,44);p16(f.b,20,0x2000);
 CHECK(packet(&f,OUT_IF,T0)==XDP_DROP && why_count(C_UDP,W_DROP_FRAG)==1);
}
static void transaction_tests(void)
{
 reset();struct frame f;unsigned char nm[64];int nl=wire_name(nm,"a.example.test");
 f_dns(&f,PROT,SRC,40000,53,123,0,nm,nl,MAC_N3);packet(&f,IN_IF,T0);
 f_dns(&f,SRC,PROT,53,40000,123,1,nm,nl,MAC_N1);packet(&f,OUT_IF,T0+1);CHECK(why_count(C_DNS,W_PASS_DNS_MATCH)==1);
 packet(&f,OUT_IF,T0+2);CHECK(why_count(C_DNS,W_PASS_DNS_MATCH)==1);
 f_icmp(&f,PROT,SRC,8,0,123,MAC_N3);packet(&f,IN_IF,T0+3);
 f_icmp(&f,SRC,PROT,0,0,123,MAC_N1);p16(f.b,40,2);packet(&f,OUT_IF,T0+4);CHECK(!why_count(C_ICMP,W_PASS_VERIFIED));
 p16(f.b,40,1);packet(&f,OUT_IF,T0+5);CHECK(why_count(C_ICMP,W_PASS_VERIFIED)==1);packet(&f,OUT_IF,T0+6);CHECK(why_count(C_ICMP,W_PASS_VERIFIED)==1);
}

static void manual_fragment_tests(void)
{
	reset();
	struct frame f;
	const __u32 source = SRC;
	struct manual_block rule = {.expires[C_TCP - C_ICMP] = T0 + L_NS};
	CHECK(!bpf_map_update_elem(&manual_blocks, &source, &rule, BPF_ANY));
	f_tcp(&f, source, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	f_done(&f, 14 + 20 + 24);
	p16(f.b, 20, 0x2000);
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_UDP, W_DROP_BLOCKED) == 1);
	p16(f.b, 20, 3);
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_UDP, W_DROP_BLOCKED) == 2);
	rule = (struct manual_block){.expires[C_UDP - C_ICMP] = T0 + L_NS};
	CHECK(!bpf_map_update_elem(&manual_blocks, &source, &rule, BPF_ANY));
	CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
	f_udp(&f, source, PROT, 40000, 9000, 16, MAC_N1);
	p16(f.b, 20, 0x2000);
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_UDP, W_DROP_BLOCKED) == 3);
}

static void ipv4_pmtu_tests(void)
{
	reset();
	struct frame sent, error;
	f_udp(&sent, PROT, SRC, 40000, 9000, 64, MAC_N3);
	p16(sent.b, 20, 0x4000);
	CHECK(packet(&sent, IN_IF, T0) == XDP_PASS);
	f_icmp(&error, SRC, PROT, 3, 4, 0, MAC_N1);
	p16(error.b, 40, 0);
	memcpy(error.b + 42, sent.b + 14, 28);
	f_done(&error, 70);
	CHECK(packet(&error, OUT_IF, T0 + 1) == XDP_PASS);
	p16(error.b, 40, 67);
	CHECK(packet(&error, OUT_IF, T0 + 2) == XDP_DROP);
	p16(error.b, 40, 92);
	CHECK(packet(&error, OUT_IF, T0 + 3) == XDP_DROP);
	p16(error.b, 40, 68);
	CHECK(packet(&error, OUT_IF, T0 + 4) == XDP_PASS);
}
static void capacity_tests(void)
{
 struct lapis_cfg *c=reset();struct pctx x={.p={.src=SRC,.dst=PROT,.sport=40000,.dport=443,.seq=123},.now=T0,.gen_id=1};
 __u64 bucket=T0/CHAL_BUCKET_NS;
 x.p.seq=challenge_cookie(c,&x.p,bucket);x.p.tcpflags=4;
 x.now=T0+2*CHAL_BUCKET_NS;CHECK(!tcp_rst_peek(&x,c));
 x.now=T0+CHAL_BUCKET_NS;
 struct chal_replay_key replay={.tuple=inbound_tcp_key(&x.p),.bucket=bucket};
 __u32 ix=C_TCP*LV_N+LV_PROOF;struct slice *s=bpf_map_lookup_elem(&glob_bud,&ix);s->tat=x.now+s->tau_ns+1;
 CHECK(!tcp_rst_peek(&x,c));CHECK(!bpf_map_lookup_elem(&chal_consumed,&replay));
 s->tat=0;CHECK(tcp_rst_peek(&x,c));CHECK(!bpf_map_lookup_elem(&chal_consumed,&replay));
 tcp_rst_admit(&x,c);CHECK(bpf_map_lookup_elem(&chal_consumed,&replay));
 char why[160];c->l3_rate[0]=0xffffffffU;c->reserve_rate[0]=1;c->l4_rate[0]=200;CHECK(cfg_check(c,why,sizeof(why))<0);
 c=reset();c->inside_if=c->outside_if;CHECK(cfg_check(c,why,sizeof(why))<0);
 c=reset();CHECK(!cfg_seed_secret(c)&&(c->secret[0][0]|c->secret[0][1]));
}

static void timer_tests(void)
{
 struct lapis_cfg *c=reset();__u32 z=0,k=C_UDP,b=1,hi=b*C_N+k;
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);ts->ep_old=1;ts->valid=1;ts->dt_ns=L_NS;
 for(unsigned j=0;j<2;j++){struct bank_tag *tg=bpf_map_lookup_percpu_elem(&btag,&z,j);tg->ep[b]=1;}
 struct hll_reg *r0=bpf_map_lookup_percpu_elem(&hll,&hi,0),*r1=bpf_map_lookup_percpu_elem(&hll,&hi,1);
 r0->r[4]=3;r0->r[1023]=2;r1->r[500]=4;r1->r[1023]=6;
 CHECK(tick_hll3(ts,c,T0)==1);struct hll_reg *cur=bpf_map_lookup_elem(&hll_cur,&k);CHECK(cur->r[4]==3&&cur->r[500]==4&&cur->r[1023]==6);CHECK(ts->c[k].uniq==3&&ts->c[k].new_src==3);
 CHECK(tick_hll3(ts,c,T0)==1&&ts->c[k].new_src==0);
 struct ss_bank *sb=bpf_map_lookup_percpu_elem(&ss,&b,0);sb->e[0].key=((__u64)(C_UDP+1)<<56)|SRC;sb->e[0].cnt=100;
 tick_hh(ts,c,T0);CHECK(ts->c[k].top1==100&&ts->c[k].top8==100);
 struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);ms->mode=M_ATTACK;ts->c[k].off_unver=100;ts->c[k].uniq=100;
 tick_block(ts,c,T0);struct skey bk={.id=SRC,.cls=C_UDP};CHECK(bpf_map_lookup_elem(&mock_blocks[0],&bk));
 /* A replacement candidate with inherited mass 99 and only one real packet must not be blocked. */
 struct skey innocent={.id=SRC+1,.cls=C_UDP};
 cand_add(ts,((__u64)(C_UDP+1)<<56)|(SRC+1),100,99);
 tick_block(ts,c,T0);CHECK(!bpf_map_lookup_elem(&mock_blocks[0],&innocent));
 /* Execute the actual async callback chain, not just the synchronous dispatcher. */
 struct tctl *tc=bpf_map_lookup_elem(&timer_ctl,&z);tc->running=1;scheduled=(int (*)(void *,__u32 *,void *))tick_hll3_cb;
 for(int i=0;i<7;i++){CHECK(scheduled!=NULL);int (*fn)(void *,__u32 *,void *)=scheduled;fn(NULL,&z,tc);}
 CHECK(ts->phase==PH_ROTATE);CHECK(event_count>=C_N);
 timer_error=1;tick_rotate_cb(NULL,&z,tc);CHECK(tc->running==0);
 /* Limited zero shares stay closed, and valid low-rate slices use 64-bit timing. */
 struct gcra_p g;gcra_set(&g,5,10);struct slice sl={0};slice_calc(&sl,&g,1024,SHARE_ONE);CHECK(!sl.T_ns&&!sl.unlimited);
 gcra_set(&g,5,64);slice_calc(&sl,&g,1024,SHARE_ONE);CHECK(sl.T_ns==12800000000ULL);
 __u32 ix=C_ARP*LV_N+LV_L3;struct slice *live=bpf_map_lookup_elem(&glob_bud,&ix);*live=sl;live->gen_id=1;
 struct pctx x = {.now = T0,.gen_id=1};
 CHECK(slice_ok(&x,c,LV_L3,C_ARP));
 x.now += L_NS; CHECK(!slice_ok(&x,c,LV_L3,C_ARP));
 live->seq=1; x.now += 99 * L_NS; CHECK(!slice_ok(&x,c,LV_L3,C_ARP));
 /* All possible CPUs share one burst and can consume the next refill. */
 c=reset();c->ncpu=LAPIS_MAXCPU;gcra_set(&c->l3[C_ARP],1,1);cfg_prepare_slices(c);
 CHECK(cfg_shared_budget(c,C_ARP,LV_L3));
 live=bpf_map_lookup_elem(&glob_bud,&ix);
 *live=(struct slice){.T_ns=L_NS,.gen_id=1};
 x=(struct pctx){.now=T0,.gen_id=1};
 cpu=LAPIS_MAXCPU-1;CHECK(slice_ok(&x,c,LV_L3,C_ARP));
 for(cpu=0;cpu<LAPIS_MAXCPU;cpu++)CHECK(!slice_ok(&x,c,LV_L3,C_ARP));
 cpu=1;x.now+=L_NS;CHECK(slice_ok(&x,c,LV_L3,C_ARP));
 x.now+=L_NS;x.gen_id=2;CHECK(!slice_ok(&x,c,LV_L3,C_ARP));
 cpu=0;

 c=reset();
 struct lapis_gen_bundle *bundle=fixture_bundle(c);
 tc->running=1;
 timer_delay=0;
 bundle->schema_hash=0;
 tick_rotate_cb(NULL,&z,tc);
 CHECK(tc->running && timer_delay==GAP_NS);
 bundle->schema_hash=LAPIS_SCHEMA_HASH;
 c->flags|=F_PASSIVE;
 tick_rotate_cb(NULL,&z,tc);
 CHECK(!tc->running);

 c=reset();
 struct epoch_s *epoch_value=bpf_map_lookup_elem(&epoch,&z);
 epoch_value->epoch=2;
 ts->ep_old=1;
 struct bank_tag *tag=bpf_map_lookup_percpu_elem(&btag,&z,0);
 struct win_cpu_s *window=bpf_map_lookup_percpu_elem(&win_cpu,&z,0);
 tag->ep[1]=1;
 window->active[1]=1;
 pcb_get(1)->off_total=1;
 tick_hh(ts,c,T0);
 CHECK(tag->ep[1]==1 && pcb_get(1)->off_total==1);
 window->active[1]=0;
 tick_hh(ts,c,T0);
 CHECK(tag->ep[1]==3 && !pcb_get(1)->off_total);
}
/* Deterministic delayed-writer test: no scheduler luck or settle-time assumption. */
static void window_tests(void)
{
 struct lapis_cfg *c=reset(); __u32 z=0;
 CHECK(c->flags & F_IPV6_GUARD_L4);
 struct epoch_s *e=bpf_map_lookup_elem(&epoch,&z);
 struct win_cpu_s *w=bpf_map_lookup_percpu_elem(&win_cpu,&z,cpu);
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);
 struct pctx x={.cls=C_UDP,.now=T0,.p={.src=SRC,.len=64}};
 window_enter(e,&x);
 CHECK(x.ep==1 && x.ws==T0 && x.bank==1 && w->active[1]==1);
 CHECK(ph_rotate(ts,c,T0+L_NS)==0);
 CHECK(e->epoch==2 && e->ws_ns==T0+L_NS);
 CHECK(ph_sum(ts,c,T0+10*L_NS)==1); /* far beyond settle_ns */
 CHECK(ph_rotate(ts,c,T0+2*L_NS)==1 && e->epoch==2);
 struct tctl *tc=bpf_map_lookup_elem(&timer_ctl,&z);tc->running=1;ts->phase=PH_SUM;
 clock_ns=T0+10*L_NS;
 tick_sum_cb(NULL,&z,tc);
 CHECK(ts->phase==PH_SUM && scheduled==(int (*)(void *,__u32 *,void *))tick_sum_cb);
 lazy_reset(x.bank,x.ep,x.gen_id); CHECK(pk_offered(&x,c)==0);
 window_leave(e,x.bank);
 CHECK(w->active[1]==0 && ph_sum(ts,c,T0+10*L_NS)==0);
 CHECK(ts->off_total==1 && ts->c[C_UDP].off_pkts==1 && ts->valid);
 /* Counter equality alone was insufficient; the delayed writer must be included. */
 struct pctx y={.cls=C_UDP,.now=T0+L_NS,.p={.src=SRC,.len=64}};
 window_enter(e,&y);
 CHECK(y.ep==2 && y.ws==T0+L_NS && y.bank==0);
 lazy_reset(y.bank,y.ep,y.gen_id);pk_offered(&y,c);window_leave(e,y.bank);
 CHECK(ph_rotate(ts,c,T0+2*L_NS)==0 && ph_sum(ts,c,T0+2*L_NS)==0);
 CHECK(ts->off_total==1 && ts->valid);
 /* A one-packet mismatch is no longer hidden by the old tolerance of 16. */
 struct pc_bank *pb=pcb_get(0);pb->off_total++;
 CHECK(ph_sum(ts,c,T0+2*L_NS)==0 && !ts->valid);
 /* A writer in progress exhausts the reader's retries without pinning
  * or writing either bank. Policy evaluation still runs. */
 struct frame unresolved;
 f_udp(&unresolved,SRC,PROT,20000,9,18,MAC_N1);
 __u64 off0=pcb_get(0)->off_total, off1=pcb_get(1)->off_total;
 e->seq |= 1;
 CHECK(packet(&unresolved,OUT_IF,T0+2*L_NS)==XDP_DROP);
 CHECK(!w->active[0] && !w->active[1]);
 CHECK(pcb_get(0)->off_total==off0 && pcb_get(1)->off_total==off1);
 /* Every forward outcome must release its registration (including XDP_TX). */
 c=reset();struct frame f;
 f_udp(&f,SRC,PROT,20000,9,18,MAC_N1);packet(&f,OUT_IF,T0);
 CHECK(!w->active[0] && !w->active[1]);
 c->flags&=~F_ENFORCE;packet(&f,OUT_IF,T0+1);
 CHECK(!w->active[0] && !w->active[1]);
 c->flags|=F_ENFORCE;attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+2)==XDP_TX && !w->active[1]);
}
static void event_loss_tests(void)
{
 struct lapis_cfg *c=reset();__u32 z=0;
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);
 ts->invalid_run=FAILSAFE_INVALID_WINDOWS-1;ring_fail=1;
 ph_decide(ts,fixture_bundle(c),T0);
 CHECK(ts->ev_drops==2*C_N); /* windows AND mode transitions */
 CHECK(block_key(c,SRC,C_TCP,T0,0)==1 && ts->ev_drops==2*C_N+1);
 ts->invalid_run=0xffffffffU;ph_decide(ts,fixture_bundle(c),T0);
 CHECK(ts->invalid_run==0xffffffffU);
}

static void model_history_tests(void)
{
	struct lapis_cfg *c = reset();
	struct tstate *ts = bpf_map_lookup_elem(&tstate, &(__u32){0});
	__u32 cls = C_ICMP;
	c->model_sel[cls] = 1;
	if (!LAPIS_ENABLE_PROPOSAL) c->flags &= ~F_ENFORCE;
	struct frame f;
	f_icmp(&f, SRC, PROT, 8, 0, 1, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
	CHECK(!ph_rotate(ts, c, T0 + 3 * L_NS) && !ph_sum(ts, c, T0 + 3 * L_NS) && !ts->valid);
	CHECK(!ph_hll(ts, c, cls));
	CHECK(!decide_class(ts, fixture_bundle(c), cls, T0 + 3 * L_NS) && last_event.model_sel == 0);

	f_icmp(&f, ip4("192.168.10.101"), PROT, 8, 0, 1, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 3 * L_NS) == XDP_PASS);
	CHECK(!ph_rotate(ts, c, T0 + 4 * L_NS) && !ph_sum(ts, c, T0 + 4 * L_NS) && ts->valid);
	CHECK(!ph_hll(ts, c, cls) && !ts->c[cls].new_src);
	CHECK(!decide_class(ts, fixture_bundle(c), cls, T0 + 4 * L_NS));
	CHECK(last_event.sketch_history_invalid == 1 && last_event.model_sel == 0 &&
	      last_event.enc[14] == ML_E13_FORMAT5 && last_event.enc[15] == 0);

	f_icmp(&f, SRC, PROT, 8, 0, 1, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 4 * L_NS) == XDP_PASS);
	CHECK(!ph_rotate(ts, c, T0 + 5 * L_NS) && !ph_sum(ts, c, T0 + 5 * L_NS) && ts->valid);
	CHECK(!ph_hll(ts, c, cls) && ts->c[cls].new_src == 1);
	CHECK(!decide_class(ts, fixture_bundle(c), cls, T0 + 5 * L_NS));
	CHECK(!last_event.sketch_history_invalid && last_event.model_sel == 0 &&
	      last_event.enc[14] == ML_E13_FORMAT5 && last_event.enc[15] == 0);
}

static void format5_shadow_window_tests(void)
{
	struct mode_s paired_modes[2];
	int paired_verdicts[128];
	for (int shadow = 0; shadow <= 1; shadow++) {
		struct lapis_cfg *c = reset();
		struct lapis_gen_bundle *b = fixture_bundle(c);
		struct tstate *ts = ts_get();
		c->model_sel[C_ICMP] = 3;
		c->l3_rate[C_ICMP] = 256;
		gcra_set(&c->l3[C_ICMP], 256, 400);
		if (shadow) {
			struct lapis_q14_mlp *mlp = &b->ml.per_class[C_ICMP].mlp;
			/* Force score 1000 to exercise the telemetry-only decision. */
			memset(mlp->output, 0, sizeof(mlp->output));
			mlp->intercept = 32000;
		} else {
			memset(&b->ml, 0, sizeof(b->ml));
		}
		CHECK(!ph_rotate(ts, c, T0 + L_NS));
		for (unsigned w = 1; w <= 33; w++) {
			unsigned count = w < 32 ? 1 : w == 32 ? 127 : 128;
			struct frame f;
			for (unsigned i = 0; i < count; i++) {
				cpu = i % 2;
				/* Put both source IDs on both CPUs. */
				f_icmp(&f, (i & 2) ? ip4("192.168.10.101") : SRC, PROT, 8, 0, 1, MAC_N1);
				int verdict = packet(&f, OUT_IF, T0 + w * L_NS + i);
				if (w == 33) {
					if (!shadow) paired_verdicts[i] = verdict;
					else CHECK(verdict == paired_verdicts[i]);
				}
			}
			cpu = 0;
			__u64 end = T0 + (w + 1) * L_NS;
			CHECK(!ph_rotate(ts, c, end) && !ph_sum(ts, c, end) && ts->valid);
			CHECK(!decide_class(ts, b, C_ICMP, end));
			if (w >= 32) {
				struct mode_s *mode = mode_get(0, C_ICMP);
				CHECK(last_event.model_sel == 0);
				if (!shadow) paired_modes[w - 32] = *mode;
				else {
					CHECK(!memcmp(&paired_modes[w - 32], mode, sizeof(*mode)));
					CHECK(last_event.enc[14] == ML_E13_FORMAT5 && last_event.enc[15] == (w == 33 ? 1001 : 0));
					CHECK(last_event.enc[F_DROP] == 0);
				}
			}
		}
		if (shadow) {
			CHECK(last_event.enc[F_UNVR] == 0 && last_event.enc[F_VS] == 16384 &&
			      last_event.enc[F_TOP1] == 8192 && last_event.enc[F_TOP8] == 16384 &&
			      last_event.enc[F_AVG] == 62 && last_event.enc[F_BASE] == 14240 &&
			      last_event.enc[F_POOL] == 0);
			for (unsigned f = 0; f < ML_INPUTS; f++)
				if (ML_E13_MASKED & (1U << f)) CHECK(last_event.enc[f] == 0);
		}
	}
}

static void management_admission_tests(void)
{
	struct lapis_cfg *c = reset();
	c->mgmt = (struct lapis_mgmt){.src = SRC, .dst = PROT, .port = 22};
	gcra_set(&c->mgmt.limit, 1, 1);
	__u32 reserved_key = C_TCP * LV_N + LV_MGMT;
	struct slice *reserved = bpf_map_lookup_percpu_elem(&glob_bud, &reserved_key, 0);
	slice_calc(reserved, &c->mgmt.limit, 1, 1);
	reserved->gen_id = 1;
	__u32 ordinary_key = C_TCP * LV_N + LV_L4;
	struct slice *ordinary = bpf_map_lookup_percpu_elem(&glob_bud, &ordinary_key, 0);
	ordinary->tat = T0 + ordinary->tau_ns + L_NS;
	struct pctx x = {.p = {.src = SRC, .dst = PROT, .sport = 40000, .dport = 22, .tcpflags = 0x10},
	                 .now = T0, .gen_id = 1, .cls = C_TCP, .key = {.id = SRC, .cls = C_TCP},
	                 .proof = PROOF_TCP, .ver = 1, .proof_exp = T0 + L_NS};
	classify_management(&x, c);
	CHECK(x.mgmt && !pk_budget(&x, c));
	/* Another CPU can consume the ACK proof before this packet reaches S5. */
	CHECK(pk_admit(&x, c) == W_DROP_L4 && !x.mgmt);
	x.mgmt = 1;
	cpu = 1;
	CHECK(pk_budget(&x, c) == W_DROP_MGMT);
	cpu = 0;

	/* New operator connection during M_ATTACK with saturated L3/L4 and F_CHALLENGE enabled. */
	c = reset();
	attack();
	c->flags |= F_ENFORCE | F_CHALLENGE;
	c->mgmt = (struct lapis_mgmt){.src = SRC, .dst = PROT, .port = 22};
	gcra_set(&c->mgmt.limit, 10, 10);
	reserved = bpf_map_lookup_percpu_elem(&glob_bud, &reserved_key, 0);
	slice_calc(reserved, &c->mgmt.limit, 1, 1);
	reserved->gen_id = 1;
	__u32 l3_key = C_TCP * LV_N + LV_L3, proof_key = C_TCP * LV_N + LV_PROOF;
	struct slice *l3 = bpf_map_lookup_percpu_elem(&glob_bud, &l3_key, 0);
	struct slice *l4 = bpf_map_lookup_percpu_elem(&glob_bud, &ordinary_key, 0);
	struct slice *pr = bpf_map_lookup_percpu_elem(&glob_bud, &proof_key, 0);
	l3->tat = T0 + l3->tau_ns + 10 * L_NS;
	l4->tat = T0 + l4->tau_ns + 10 * L_NS;
	pr->tat = T0 + pr->tau_ns + 10 * L_NS;
	struct frame f;
	f_tcp(&f, SRC, PROT, 40500, 22, 0x02, 1000, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0) == XDP_TX);
	__u32 token = rd32(f.b + 42);
	f_tcp(&f, SRC, PROT, 40500, 22, 0x04, token, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP && why_count(C_TCP, W_CHALLENGE_OK) == 1);
	f_tcp(&f, SRC, PROT, 40500, 22, 0x02, 1000, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_PASS && why_count(C_TCP, W_PASS_MGMT) == 1);
	f_tcp(&f, PROT, SRC, 22, 40500, 0x12, 7000, 1001, MAC_N3);
	CHECK(packet(&f, IN_IF, T0 + 3) == XDP_PASS);
	f_tcp(&f, SRC, PROT, 40500, 22, 0x10, 1001, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 4) == XDP_PASS && why_count(C_TCP, W_PASS_MGMT) == 2);
}

static void overload_cpu_tests(void)
{
	struct lapis_cfg *c = reset();
	c->cpu_overload_pps = 100;
	c->sketch_factor = 4;
	struct frame f;
	f_icmp(&f, SRC, PROT, 8, 0, 1, MAC_N1);
	for (int i = 0; i < 7; i++) packet(&f, OUT_IF, T0 + i);
	/* 8th packet (eligible sample slot: off_total == 8, !(8 & 3)) is dropped by S2 manual block,
	 * yet pre-action pk_hll() must still record its source cardinality consistently. */
	__u32 blocked_src = ip4("192.168.10.222");
	struct manual_block mb = {};
	for (int k = 0; k < C_N - C_ICMP; k++) mb.expires[k] = T0 + 60 * L_NS;
	CHECK(!bpf_map_update_elem(&manual_blocks, &blocked_src, &mb, BPF_ANY));
	f_icmp(&f, blocked_src, PROT, 8, 0, 8, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 7) == XDP_DROP && why_count(C_ICMP, W_DROP_BLOCKED) == 1);
	__u64 h = mix64((__u64)blocked_src ^ ((__u64)c->seed << 32 | 0x9e3779b9U));
	__u32 hi = 1 * C_N + C_ICMP, j = hll_idx(h) & (HLL_M - 1), rho = hll_rho(h);
	struct hll_reg *hr = bpf_map_lookup_percpu_elem(&hll, &hi, 0);
	CHECK(hr && hr->r[j] >= rho);
	cpu = 1;
	f_icmp(&f, SRC, PROT, 8, 0, 9, MAC_N1);
	packet(&f, OUT_IF, T0 + 8);
	__u32 bank = 1;
	struct pc_bank *busy = bpf_map_lookup_percpu_elem(&pcb, &bank, 0);
	struct pc_bank *quiet = bpf_map_lookup_percpu_elem(&pcb, &bank, 1);
	CHECK(busy->sketch_factor == 4 && busy->off_total == 8);
	CHECK(!quiet->sketch_factor && quiet->off_total == 1);
	cpu = 0;
}

static void heavy_hitter_window_tests(void)
{
	struct lapis_cfg *c = reset();
	__u32 zero = 0;
	struct tstate *ts = bpf_map_lookup_elem(&tstate, &zero);
	struct blk_ctx ctx = {.ts = ts, .c = c};
	attack();
	ts->valid = 1;
	ts->sketch_factor = 4;
	ts->c[C_TCP].uniq = 10;
	c->l3_rate[C_TCP] = 1000;
	c->hh_mult = 2;
	c->hh_min_pkts[C_TCP] = 50;
	ts->dt_ns = L_NS / 10;
	CHECK(!blk_thr_cb(C_TCP, &ctx) && ctx.thr[C_TCP] == 50);
	ts->dt_ns = L_NS;
	CHECK(!blk_thr_cb(C_TCP, &ctx) && ctx.thr[C_TCP] == 200);
	ts->dt_ns = 2 * L_NS;
	CHECK(!blk_thr_cb(C_TCP, &ctx) && ctx.thr[C_TCP] == 400);
}

static void controller_evidence_tests(void)
{
	struct lapis_cfg *c = reset();
	struct tstate *ts = ts_get();
	const __u32 cls = C_TCP;
	struct mode_s *ms = mode_get(0, cls);
	struct cagg *a = &ts->c[cls];
	ts->valid = 1;
	ts->dt_ns = L_NS;
	c->escalate_windows = 3;
	a->raw[F_PPS] = c->floor_pps[cls];
	for (int window = 0; window < 9; window++) {
		unsigned evidence = window & 1 ? M_NORMAL : M_ATTACK;
		CHECK(!mode_step(ts, c, cls, evidence, evidence));
		CHECK(ms->mode == (window < 8 ? M_SUSPECT : M_ATTACK));
	}
	*ms = (struct mode_s){.baseline_pps = 100, .ncold = 5};
	a->raw[F_PPS] = 180;
	a->raw[F_UNVR] = 600;
	CHECK(!mode_step(ts, c, cls, M_NORMAL, M_NORMAL));
	CHECK(ms->baseline_pps == 100 && ms->ncold == 5);
	a->raw[F_UNVR] = 599;
	CHECK(!mode_step(ts, c, cls, M_NORMAL, M_NORMAL));
	CHECK(ms->baseline_pps == 110 && ms->ncold == 6);
	CHECK(!mode_step(ts, c, cls, M_SUSPECT, M_SUSPECT));
	CHECK(ms->baseline_pps == 110 && ms->ncold == 6);

	struct mode_s *arp = mode_get(0, C_ARP);
	ts->c[C_ARP].raw[F_POOL] = 950;
	ts->c[C_ARP].raw[F_PPS] = 19;
	CHECK(c->floor_pps[C_ARP] <= 19 && !mode_step(ts, c, C_ARP, M_NORMAL, M_NORMAL));
	CHECK(arp->mode == M_ATTACK);
	*arp = (struct mode_s){};
	ts->c[C_ARP].raw[F_PPS] = c->floor_pps[C_ARP] - 1;
	CHECK(!mode_step(ts, c, C_ARP, M_NORMAL, M_NORMAL) && arp->mode == M_NORMAL);
	a = &ts->c[C_UDP];
	a->off_pkts = 2000;
	a->raw[F_PPS] = a->off_pkts;
	a->raw[F_BASE] = 5000;
	a->raw[F_UNVR] = 20;
	a->l4hit = 1;
	ms = mode_get(0, C_UDP);
	CHECK(!mode_step(ts, c, C_UDP, M_NORMAL, M_NORMAL) && ms->mode == M_NORMAL);
	a->l4hit = 20;
	CHECK(!mode_step(ts, c, C_UDP, M_NORMAL, M_NORMAL) && ms->mode == M_ATTACK);
	a->l4hit = 0;
	ts->sketch_factor = 4;
	ms->baseline_pps = 100;
	for (unsigned window = 0; window < 11; window++) {
		unsigned raw = rule_level(c, ts, C_UDP, 0), stay = rule_level(c, ts, C_UDP, 1);
		CHECK(raw == M_NORMAL && stay == M_NORMAL && !mode_step(ts, c, C_UDP, raw, stay));
	}
	CHECK(ms->mode == M_NORMAL && ms->baseline_pps > 100);

}
struct race_arg{struct pctx x;struct lapis_cfg *c;unsigned index;int accepted;};
static void *race_worker(void *p)
{
 struct race_arg *a=p;cpu=a->index;
 if (tcp_rst_peek(&a->x, a->c) && !pk_budget(&a->x, a->c)) tcp_rst_admit(&a->x, a->c);
 a->accepted=why_count(C_TCP,W_CHALLENGE_OK);
 return NULL;
}
static void replay_race(void)
{
 struct lapis_cfg *c=reset();
 struct pctx x={.p={.src=SRC,.dst=PROT,.sport=40000,.dport=443,.tcpflags=4},.now=T0,
                .cls=C_TCP,.gen_id=1,.key={.id=SRC,.cls=C_TCP}};
 x.p.seq=challenge_cookie(c,&x.p,T0/CHAL_BUCKET_NS);
 pthread_t th[16];struct race_arg a[16];int sum=0;
 for(int i=0;i<16;i++){a[i]=(struct race_arg){.x=x,.c=c,.index=i};assert(!pthread_create(&th[i],NULL,race_worker,&a[i]));}
 for(int i=0;i<16;i++){pthread_join(th[i],NULL);sum+=a[i].accepted;}CHECK(sum==1);
}
static void model_tests(void)
{
 struct lapis_cfg *c=reset();__u32 z=0;
 if (!LAPIS_ENABLE_PROPOSAL) c->flags &= ~F_ENFORCE;
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);
 ts->valid=1;ts->dt_ns=L_NS;
 /* Format 5 abstains on the legacy observer for each configured selector. */
 for(__u32 sel=1;sel<=3;sel++){
  for(__u32 k=0;k<C_N;k++){
   c->model_sel[k]=sel;
   struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);memset(ms,0,sizeof(*ms));
   struct cagg *a=&ts->c[k];memset(a,0,sizeof(*a));
   a->off_pkts=10;a->off_unver=1;a->off_bytes=(k==C_ARP?420:640);a->try_=1;a->ok_=1;a->uniq=2;a->top1=5;a->top8=10;
   CHECK(decide_class(ts,fixture_bundle(c),k,T0)==0);
   CHECK(ms->mode == M_NORMAL && last_event.model_sel == 0);
   for (unsigned f = 0; f < 16; f++)
    CHECK(a->enc.f[f] == (f == 14 ? ML_E13_FORMAT5 : 0));
  }
 }
 /* The deterministic capacity override remains available during abstention. */
 for(__u32 sel=1;sel<=3;sel++){
  for(__u32 k=0;k<C_N;k++){
   c->model_sel[k]=sel;
   struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);memset(ms,0,sizeof(*ms));
   struct cagg *a=&ts->c[k];memset(a,0,sizeof(*a));
   a->off_pkts=16000;a->off_unver=16000;a->off_bytes=16000*64;a->try_=16000;a->ok_=0;a->uniq=8;a->new_src=8;a->top1=2000;a->top8=16000;
   CHECK(decide_class(ts,fixture_bundle(c),k,T0)==0 && ms->mode>=M_SUSPECT);
   CHECK(decide_class(ts,fixture_bundle(c),k,T0+L_NS)==0 && ms->mode==M_ATTACK);
  }
 }
}
/* Representative proposal feature windows exercise data plumbing and mode mapping. */
#if LAPIS_ENABLE_PROPOSAL
struct prop_win { const char *name; __u32 label; __u64 pk, by, syn, dns, uniq; __u64 cnt[C_N]; };
static const struct prop_win PROP_WINS[] = {
 { "normal", 0, 2472, 148320, 0,   0, 8,  { 0, 0, 2472, 0, 0 } },
 { "arp",    1,  376,  19176, 0,   0, 2,  { 376, 0, 0, 0, 0 } },
 { "icmp",   2, 1186, 325448, 0,   0, 11, { 0, 1186, 0, 0, 0 } },
 { "syn",    3, 3243, 205387, 3203, 0, 11, { 0, 0, 3243, 0, 0 } },
 { "udp",    4, 1832, 911456, 0,   0, 8,  { 0, 0, 0, 1832, 0 } },
 { "dns",    5,  410, 433164, 0, 404, 10, { 0, 0, 0, 6, 404 } },
};
static void prop_load(struct tstate *ts, const struct prop_win *w, __u64 dt)
{
 /* dt = L_NS/n: counters are n-fold smaller, so the per-second features must come out identical */
 __u64 div = L_NS / dt;
 ts->valid=1;ts->dt_ns=dt;ts->a_unique=(__u32)(w->uniq/div);ts->a_syn=w->syn/div;ts->a_dns=w->dns/div;
 int big=0;__u64 sum=0;
 for(int k=0;k<C_N;k++){
  struct cagg *a=&ts->c[k];memset(a,0,sizeof(*a));a->off_pkts=w->cnt[k]/div;
  a->off_bytes=w->cnt[k]?(w->by/div)*w->cnt[k]/w->pk:0;sum+=a->off_bytes;
  if(w->cnt[k]>w->cnt[big])big=k;
 }
 ts->c[big].off_bytes+=w->by/div-sum;   /* integer split loses a few bytes: give the exact total to the dominant class */
}
static int prop_even(const struct prop_win *w)
{
 if((w->pk|w->by|w->syn|w->dns|w->uniq)&1)return 0;
 for(int k=0;k<C_N;k++)if(w->cnt[k]&1)return 0;
 return 1;
}
static void prop_tests(void)
{
 struct lapis_cfg *c=reset();__u32 z=0;
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);
 for(__u32 sel=4;sel<=6;sel++){
  for(int k=0;k<C_N;k++)c->model_sel[k]=sel;
  for(unsigned i=0;i<sizeof(PROP_WINS)/sizeof(PROP_WINS[0]);i++){
   const struct prop_win *w=&PROP_WINS[i];
   /* 1. feature construction + verdict, at 1 s and at a 500 ms window (same per-second features) */
   for(int half=0;half<(prop_even(w)?2:1);half++){
    prop_load(ts,w,half?L_NS/2:L_NS);
    CHECK(ph_a(ts,fixture_bundle(c),T0)==0);
    CHECK(ts->a_f[0]==w->pk && ts->a_f[3]==w->syn && ts->a_f[6]==w->dns && ts->a_f[8]==w->uniq);
    CHECK(ts->a_f[2]==w->cnt[C_ARP] && ts->a_f[5]==w->cnt[C_ICMP]);
    CHECK(ts->a_f[4]==(w->cnt[C_UDP]+w->cnt[C_DNS]>w->dns ? w->cnt[C_UDP]+w->cnt[C_DNS]-w->dns : 0));
    CHECK(ts->a_pred==lapis_ml_prop_predict(&lapis_default_ml,sel,
          &(struct lapis_prop_features){.f = {w->pk,w->by,w->cnt[C_ARP],w->syn,
           ts->a_f[4],w->cnt[C_ICMP],w->dns,w->by/w->pk,w->uniq}}));
   }
   /* 2. closed loop: two consecutive windows move exactly the matching class to ATTACK, nothing else */
   for(int k=0;k<C_N;k++){struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&(__u32){k});memset(ms,0,sizeof(*ms));}
   for(int win=0;win<2;win++){prop_load(ts,w,L_NS);CHECK(ph_decide(ts,fixture_bundle(c),T0+win*L_NS)==0);}
   for(__u32 k=0;k<C_N;k++){
    struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);
    unsigned expected = M_NORMAL;
    if (ts->a_pred == (int)k + 1)
     expected = w->cnt[k] >= c->floor_pps[k] ? M_ATTACK : M_SUSPECT;
    CHECK(ms->mode==expected);
   }
  }
  /* 3. an invalid window never produces a verdict */
  prop_load(ts,&PROP_WINS[3],L_NS);ts->valid=0;ph_a(ts,fixture_bundle(c),T0);CHECK(ts->a_pred==-1);
 }
 /* 4. non-proposal selectors leave the proposal verdict unset */
 for(int k=0;k<C_N;k++)c->model_sel[k]=2;
 prop_load(ts,&PROP_WINS[3],L_NS);ph_a(ts,fixture_bundle(c),T0);CHECK(ts->a_pred==-1);
}
#endif
static void bundle_tests(void)
{
	const struct lapis_cfg *cfg = reset();
	struct lapis_gen_bundle *healthy = fixture_bundle(cfg);
	__u32 zero = 0;
	struct lapis_gen_bundle *trial = bpf_map_lookup_elem(&mock_inner[1], &zero);
	struct lapis_tx_ctrl *tx = bpf_map_lookup_elem(&tx_ctrl, &zero);
	struct tstate *ts = ts_get();
	struct bundle_view view = {};
	*trial = *healthy;
	trial->gen_id = 2;
	trial->cfg.flags &= ~F_ENFORCE;
	struct lapis_admin_tx req = {.tx_id = 2, .gen_id = 2, .slot = 1, .deadline_boot_ns = T0 + L_NS};

	tx_locks = outer_lookups = 0;
	CHECK(bundle_select(T0, &view) == healthy && view.state == TX_CONFIRMED);
	CHECK(!tx_locks && outer_lookups == 1);
	trial->schema_hash ^= 1;
	CHECK(admin_tx(ADMIN_ARM_TX, &req, T0) == -EINVAL);
	trial->schema_hash ^= 1;
	CHECK(!admin_tx(ADMIN_ARM_TX, &req, T0));
	unsigned locks = tx_locks, lookups = outer_lookups;
	CHECK(bundle_select(req.deadline_boot_ns - 1, &view) == trial && view.state == TX_PENDING);
	CHECK(tx_locks == locks && outer_lookups == lookups + 1);
	ts->valid = 1;
	run_phase(ts, trial, &view, PH_DECIDE, T0);
	CHECK(!ts->valid && ts->generation_changed && !ts->windows);
	mode_get(1, C_TCP)->mode = M_ATTACK;
	__u32 healthy_idx = C_TCP * LV_N + LV_L3;
	__u32 trial_idx = (C_N + C_TCP) * LV_N + LV_L3;
	struct slice *healthy_slice = bpf_map_lookup_elem(&glob_bud, &healthy_idx);
	struct slice *trial_slice = bpf_map_lookup_elem(&glob_bud, &trial_idx);
	healthy_slice->tat = T0;
	trial_slice->tat = T0 + 10 * L_NS;
	run_phase(ts, trial, &view, PH_REBAL, T0);
	CHECK(ts->last_rebal_gen_id == 2);
	CHECK(healthy_slice->tat == T0 && trial_slice->tat == T0 + 10 * L_NS);

	struct skey block = {.id = SRC, .cls = C_TCP};
	struct blocked_ent zombie = {.exp_ns = T0 + 10 * L_NS, .created_gen_id = trial->gen_id};
	CHECK(!bpf_map_update_elem(&mock_blocks[1], &block, &zombie, BPF_ANY));
	struct frame f;
	f_tcp(&f, SRC, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, req.deadline_boot_ns) == XDP_PASS);
	CHECK(tx->state == TX_EXPIRED && tx->fallback_gen_id == healthy->gen_id && tx_locks == locks + 1);
	lookups = outer_lookups;
	CHECK(bundle_select(req.deadline_boot_ns, &view) == healthy &&
	      view.state == TX_EXPIRED && view.rejected_gen == trial->gen_id);
	CHECK(tx_locks == locks + 1 && outer_lookups == lookups + 1);
	run_phase(ts, healthy, &view, PH_REBAL, req.deadline_boot_ns);
	CHECK(ts->policy_slot == 0 && mode_get(ts->policy_slot, C_TCP)->mode == M_NORMAL);
	CHECK(healthy_slice->tat < trial_slice->tat && healthy_slice->gen_id == healthy->gen_id);
	CHECK(admin_tx(ADMIN_CONFIRM_TX, &req, req.deadline_boot_ns) == -ESTALE);
	zombie.created_gen_id = healthy->gen_id;
	CHECK(!bpf_map_update_elem(&mock_blocks[0], &block, &zombie, BPF_ANY));
	CHECK(packet(&f, OUT_IF, req.deadline_boot_ns + 1) == XDP_DROP);
}

static void bundle_integrity_tests(void)
{
	for (unsigned fault = 0; fault < 4; fault++) {
		struct lapis_cfg *cfg = reset();
		cfg->flags |= F_ENFORCE | F_UDP_DEFDROP;
		struct lapis_gen_bundle *bundle = fixture_bundle(cfg);
		struct lapis_tx_ctrl *tx = bpf_map_lookup_elem(&tx_ctrl, &(__u32){0});
		struct frame frame;
		f_udp(&frame, SRC, PROT, 40000, 9999, 20, MAC_N1);
		CHECK(packet(&frame, OUT_IF, T0) == XDP_DROP);
		if (fault == 0) bundle->schema_hash ^= 1;
		else if (fault == 1) bundle->cfg.abi++;
		else if (fault == 2) bundle->gen_id++;
		else tx->route = 0;
		CHECK(packet(&frame, OUT_IF, T0 + 1) == XDP_DROP);
		CHECK(verdict_count(XDP_DROP) == 2 && !verdict_count(XDP_PASS));
	}
	struct lapis_cfg *cfg = reset();
	cfg->flags = F_PASSIVE;
	struct lapis_gen_bundle *bundle = fixture_bundle(cfg);
	struct lapis_tx_ctrl *tx = bpf_map_lookup_elem(&tx_ctrl, &(__u32){0});
	struct frame frame;
	f_udp(&frame, SRC, PROT, 40000, 9999, 20, MAC_N1);
	CHECK(packet(&frame, OUT_IF, T0) == XDP_PASS);
	/* First-attach expiry intentionally selects a validated passive fallback. */
	tx->state = TX_EXPIRED;
	tx->active_gen_id = 2;
	tx->route = lapis_tx_route(2, 0, TX_EXPIRED, 1);
	CHECK(packet(&frame, OUT_IF, T0 + 1) == XDP_PASS);
	bundle->gen_id++;
	CHECK(packet(&frame, OUT_IF, T0 + 2) == XDP_DROP);
	CHECK(verdict_count(XDP_DROP) == 1 && verdict_count(XDP_PASS) == 2);
}

static void bank_validation_tests(void)
{
	CHECK(!cfg_check_ml_bank(&lapis_default_ml));
	CHECK(cfg_ml_weight_valid(-32768, 1) && cfg_ml_weight_valid(32767, 1));
	CHECK(!cfg_ml_weight_valid(-32769, 1) && !cfg_ml_weight_valid(32768, 1));
	CHECK(!cfg_ml_weight_valid(4097, 0) && !cfg_ml_weight_valid(-4097, 0));
	struct lapis_cfg defaults;
	cfg_defaults(&defaults, OUT_IF, IN_IF, 1);
	for (unsigned k = 0; k < C_N; k++) CHECK(defaults.model_sel[k] == 0);
#if !LAPIS_ENABLE_PROPOSAL
	char model_error[128];
	defaults.model_sel[C_TCP] = 3;
	CHECK(cfg_check(&defaults, model_error, sizeof(model_error)) != 0);
	CHECK(cfg_safe_production_models(&defaults) && defaults.model_sel[C_TCP] == 0);
	CHECK(!cfg_check(&defaults, model_error, sizeof(model_error)));
#endif

	struct lapis_cfg host;
	char why[80];
	cfg_defaults(&host, OUT_IF, 0, 2);
	host.topology = TOPOLOGY_HOST;
	CHECK(!cfg_check(&host, why, sizeof(why)));
	host.inside_if = IN_IF;
	CHECK(cfg_check(&host, why, sizeof(why)) == -1);
	struct lapis_ml_bank malformed = {};
	struct lapis_ml_tree *tree = &malformed.per_class[0].dt;
	for (unsigned i = 0; i < 1024; i++) {
		unsigned n = i % MAX_NODES + 1;
		tree->count = n;
		for (unsigned j = 0; j < n; j++) {
			unsigned next = (j + 1) % n;
			tree->nodes[j] = (struct lapis_ml_node){.left = next, .right = next, .feature = i % ML_INPUTS};
		}
		struct feat input = {};
		CHECK(cfg_check_ml_bank(&malformed) && lapis_ml_predict(&malformed, 0, 1, &input) == -1);
	}
	*tree = (struct lapis_ml_tree){};
	malformed.per_class[0].mlp_ready = 1;
	malformed.per_class[0].mlp.output[0] = 1 << 28;
	struct feat zero = {};
	CHECK(cfg_check_ml_bank(&malformed) && lapis_ml_predict(&malformed, 0, 3, &zero) == -1);
	malformed.per_class[0].mlp.output[0] = 0;
	malformed.per_class[0].mlp.bias[0] = (1 << 24) + 1;
	CHECK(cfg_check_ml_bank(&malformed));
	malformed.per_class[0].mlp.bias[0] = 0;
	malformed.per_class[0].mlp.intercept = -(1 << 24) - 1;
	CHECK(cfg_check_ml_bank(&malformed));
#if LAPIS_ENABLE_PROPOSAL
	struct lapis_ml_bank prop_bad = lapis_default_ml;
	prop_bad.prop_mlp_ready = 1;
	prop_bad.prop_mlp.mean[0] = prop_bad.prop_mlp.clip[0] + 1;
	CHECK(cfg_check_ml_bank(&prop_bad));
	prop_bad = lapis_default_ml;
	prop_bad.prop_mlp_ready = 1;
	prop_bad.prop_mlp.bias[0] = (1 << 24) + 1;
	CHECK(cfg_check_ml_bank(&prop_bad));
#endif

	__u32 random = 717;
	for (unsigned i = 0; i < 4096; i++) {
		struct feat enc = {};
#if LAPIS_ENABLE_PROPOSAL
		struct lapis_prop_features prop;
#endif
		for (unsigned f = 0; f < ML_INPUTS; f++) {
			random = random * 1664525U + 1013904223U;
			enc.f[f] = i % 3 == 0 ? random & 32767 : i % 3 == 1 ? random % 1600 : i & 1 ? 0 : 32767;
#if LAPIS_ENABLE_PROPOSAL
			if (f < ML_PROP_INPUTS) prop.f[f] = i % 2 ? random % 2000 : random;
#endif
		}
		for (__u32 k = 0; k < C_N; k++)
			for (__u32 sel = 1; sel <= 3; sel++)
				CHECK((lapis_ml_predict(&lapis_default_ml, k, sel, &enc) > 500) == lapis_predict(k, sel, &enc));
#if LAPIS_ENABLE_PROPOSAL
		CHECK(lapis_ml_prop_predict(&lapis_default_ml, 4, &prop) == prop_dt_predict(prop.f));
		CHECK(lapis_ml_prop_predict(&lapis_default_ml, 5, &prop) == prop_rf_predict(prop.f));
		CHECK(lapis_ml_prop_predict(&lapis_default_ml, 6, &prop) == prop_mlp_predict(prop.f));
#endif
	}
}

static void ipv6_big_tcp_egress_test(void)
{
	const __u8 local[16] = {0x20, 1, 0xd, 0xb8, [15] = 4};
	const __u8 remote[16] = {0x20, 1, 0xd, 0xb8, [15] = 5};
	const __u32 payload = 70000;
	struct frame f;
	f_ipv6(&f, local, remote, 0, 64, 28);
	p16(f.b, 18, 0);
	f.b[54] = 6;
	f.b[56] = 0xc2;
	f.b[57] = 4;
	p32(f.b, 58, payload);
	f.b[62 + 12] = 5 << 4;
	f.b[62 + 13] = 0x10;
	struct lapis_v6 parsed;
	struct __sk_buff skb = {.len = 14 + 40 + payload, .gso_size = 1440};
	CHECK(!lapis_parse_v6_prefix(f.b + 14, f.b + f.n, skb.len - 14, 0, &parsed, &skb, 14));
	CHECK(parsed.key.proto == 6 && parsed.l4_offset == 48 && parsed.payload_len == 65535);
	CHECK(lapis_parse_v6(f.b + 14, f.b + f.n, skb.len - 14, 0, &parsed) == -1);
}

static void p1_protocol_regressions(void)
{
	struct frame f;
	struct lapis_cfg *c = reset();
	struct skey tcp = {.id = SRC, .cls = C_TCP};
	struct blocked_ent ban = {.exp_ns = T0 + L_NS, .created_gen_id = 1};
	CHECK(!bpf_map_update_elem(&mock_blocks[0], &tcp, &ban, BPF_ANY));
	f_tcp(&f, SRC, PROT, 40000, 443, 2, 1, 0, MAC_N1);
	f_done(&f, 14 + 20 + 24);
	p16(f.b, 20, 0x2000);
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
	p16(f.b, 20, 3);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP && why_count(C_UDP, W_DROP_BLOCKED) == 2);
	p16(f.b, 20, 1);
	CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_DROP);
	f_icmp(&f, SRC, PROT, 8, 0, 9, MAC_N1);
	p16(f.b, 20, 0x2000);
	CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_DROP);
	p16(f.b, 20, 2);
	CHECK(packet(&f, OUT_IF, T0 + 4) == XDP_DROP);
	f_udp(&f, SRC, PROT, 53, 49000, 16, MAC_N1);
	p16(f.b, 20, 0x2000);
	c->flags |= F_UDP_DEFDROP;
	CHECK(packet(&f, OUT_IF, T0 + 5) == XDP_DROP && why_count(C_UDP, W_DROP_GUARD) == 1);

	c = reset();
	c->topology = TOPOLOGY_HOST;
	c->inside_if = 0;
	host_scope_v4(PROT, 0);
	struct lapis_local_scope *scope = bpf_map_lookup_elem(&mock_scope, &(struct lapis_scope_key){});
	memcpy(scope->gateway_mac, MAC_N1, 6);
	struct skey gateway = {.id = mac64(MAC_N1), .cls = C_ARP};
	CHECK(!bpf_map_update_elem(&mock_blocks[0], &gateway, &ban, BPF_ANY));
	f_arp(&f, 1, MAC_N1, MAC_N1, c->gateway_ip, PROT);
	CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
	CHECK(!block_key(c, gateway.id, C_ARP, T0, 0));

	c = reset();
	struct svc_key service = {.ip = PROT, .port = 9000, .proto = 17};
	struct svc_ent server = {.role = SVC_SERVER};
	CHECK(!bpf_map_update_elem(&svc_policy, &service, &server, BPF_ANY));
	f_udp(&f, PROT, SRC, 9000, 40000, 16, MAC_N3);
	CHECK(packet(&f, IN_IF, T0) == XDP_PASS);
	struct u5_key flow = {.remote = SRC, .local = PROT, .rport = 40000, .lport = 9000, .proto = 17};
	CHECK(!bpf_map_lookup_elem(&udp_server, &flow));
	f_udp(&f, SRC, PROT, 40000, 9000, 16, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_PASS && !why_count(C_UDP, W_PASS_VERIFIED));
	f_udp(&f, PROT, SRC, 9000, 40000, 16, MAC_N3);
	CHECK(packet(&f, IN_IF, T0 + 2) == XDP_PASS);
	f_udp(&f, SRC, PROT, 40000, 9000, 16, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_PASS && !why_count(C_UDP, W_PASS_VERIFIED));
	f_udp(&f, PROT, SRC, 9000, 40000, 16, MAC_N3);
	CHECK(packet(&f, IN_IF, T0 + 4) == XDP_PASS);
	f_udp(&f, SRC, PROT, 40000, 9000, 16, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 90 * L_NS) == XDP_PASS);
	struct exp_ent *udp_state = bpf_map_lookup_elem(&udp_server, &flow);
	__u64 old_deadline = udp_state->exp_ns & UDP_DEADLINE_MASK;
	f_udp(&f, PROT, SRC, 9000, 40000, 16, MAC_N3);
	CHECK(packet(&f, IN_IF, T0 + 90 * L_NS + 1) == XDP_PASS);
	CHECK((udp_state->exp_ns & UDP_DEADLINE_MASK) > old_deadline);
	f_udp(&f, SRC, PROT, 40000, 9000, 16, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 121 * L_NS) == XDP_PASS && why_count(C_UDP, W_PASS_VERIFIED) == 2);
	struct skey udp = {.id = SRC, .cls = C_UDP};
	ban.exp_ns = T0 + 122 * L_NS;
	CHECK(!bpf_map_update_elem(&mock_blocks[0], &udp, &ban, BPF_ANY));
	CHECK(packet(&f, OUT_IF, T0 + 121 * L_NS + 1) == XDP_DROP);
	struct pc_bank *offered = pcb_get(1);
	CHECK(offered->off_pkts[C_UDP] == 5 && offered->off_ver[C_UDP] == 2 && offered->off_unver[C_UDP] == 3);

	c = reset();
	attack();
	for (unsigned i = 0; i < 3; i++) {
		f_tcp(&f, SRC, PROT, 40000 + i, 443 + i, 2, 1, 0, MAC_N1);
		CHECK((packet(&f, OUT_IF, T0 + i) == XDP_TX) == (i < 2));
	}
	f_tcp(&f, SRC, PROT, 41000, 443, 2, 1, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + L_NS / 4) == XDP_TX);
	struct pctx x = {.cls = C_TCP, .key = tcp, .now = T0};
	struct gcra_p one = {.T_ns = L_NS};
	CHECK(proof_budget(&x, c, &one));
	x.ver_ent = 1;
	x.p.dport = 8443;
	CHECK(!proof_budget(&x, c, &one)); /* SYN and established traffic share debt. */

	struct hs_key hs = {.cip = SRC, .sip = PROT, .cport = 40000, .sport = 443};
	struct hs_ent busy = {.exp_ns = HS_BUSY_BIT};
	CHECK(!bpf_map_update_elem(&tcp_hs, &hs, &busy, BPF_NOEXIST));
	reset_tcp(&hs);
	publish_tcp_flow(&hs, T0, (T0 + L_NS) | FLOW_PASSIVE_BIT);
	CHECK(!finish_handshake(bpf_map_lookup_elem(&tcp_hs, &hs), &hs, 0));
	CHECK(!((struct flow_ent *)bpf_map_lookup_elem(&tcp_flow, &hs))->exp_ns);
}

static void p1_ipv6_regressions(void)
{
	struct lapis_cfg *c = reset();
	c->topology = TOPOLOGY_HOST;
	c->inside_if = 0;
	c->flags |= F_IPV6_GUARD_L4 | F_ENFORCE;
	const __u8 loopback[16] = {[15] = 1};
	const __u8 unspecified[16] = {};
	const __u8 local[16] = {0x20, 1, 0xd, 0xb8, [15] = 4};
	__u8 remote[16] = {0x20, 1, 0xd, 0xb8, [15] = 5};
	const __u8 solicited[16] = {0xff, 0x02, [11] = 1, [12] = 0xff, [15] = 4};
	struct lapis_local_scope scope = {.ifindex = OUT_IF};
	struct lapis_scope_key local_key = {.family = SCOPE_IPV6};
	memcpy(local_key.address, local, 16);
	CHECK(!bpf_map_update_elem(&mock_scope, &(struct lapis_scope_key){}, &scope, BPF_ANY));
	CHECK(!bpf_map_update_elem(&mock_scope, &local_key, &scope, BPF_ANY));
	scope_published = 1;

	struct frame f;
	f_ipv6(&f, loopback, local, 17, 64, 8);
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_N, W_DROP_SPOOF) == 1);
	f_ipv6(&f, remote, loopback, 17, 64, 8);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP && why_count(C_N, W_DROP_SPOOF) == 2);
	f_ipv6(&f, unspecified, solicited, 58, 255, 24);
	f.b[54] = 135;
	CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_PASS);
	f_ipv6(&f, remote, local, 43, 64, 16);
	f.b[54] = 17;
	p16(f.b, 66, 8);
	CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_DROP && why_count(C_N, W_DROP_IPV6_EXT) == 1);

	const __u64 now = T0 + L_NS;
	c->l1u[C_UDP] = (struct gcra_p){.T_ns = L_NS};
	c->l2[C_UDP] = (struct gcra_p){.T_ns = L_NS};
	f_ipv6(&f, remote, local, 17, 64, 8);
	p16(f.b, 54, 40000); p16(f.b, 56, 9000);
	CHECK(packet(&f, OUT_IF, now) == XDP_PASS);
	CHECK(packet(&f, OUT_IF, now + 1) == XDP_DROP && why_count(C_N, W_DROP_L1) == 1);
	remote[15]++;
	memcpy(f.b + 22, remote, 16);
	CHECK(packet(&f, OUT_IF, now + 2) == XDP_DROP && why_count(C_N, W_DROP_L2) == 1);
	clock_ns = now + 2;
	struct frame sent;
	f_ipv6(&sent, local, remote, 17, 64, 8);
	p16(sent.b, 54, 9000); p16(sent.b, 56, 40000);
	CHECK(egress_packet(&sent, OUT_IF, 1) == TC_ACT_PIPE);
	__u32 unverified = C_UDP * LV_N + LV_IPV6_L4;
	struct slice *slice = bpf_map_lookup_elem(&glob_bud, &unverified);
	slice->tat = now + slice->tau_ns + L_NS;
	CHECK(packet(&f, OUT_IF, now + 3) == XDP_PASS);
	CHECK(((struct pc_bank *)bpf_map_lookup_elem(&pcb, &(__u32){1}))->v6_ver_pkts == 1);
}

static void ipv6_window_sync_tests(void)
{
	struct lapis_cfg *c = reset();
	c->topology = TOPOLOGY_HOST;
	c->inside_if = 0;
	c->flags |= F_IPV6_GUARD_L4 | F_ENFORCE;
	struct lapis_local_scope scope = {.ifindex = OUT_IF};
	struct lapis_scope_key ipv6 = {.family = SCOPE_IPV6};
	__u8 remote[16], other_dst[16];
	CHECK(inet_pton(AF_INET6, "2001:db8::4", ipv6.address) == 1);
	CHECK(inet_pton(AF_INET6, "fe80::1", remote) == 1);
	CHECK(inet_pton(AF_INET6, "2001:db8::99", other_dst) == 1);
	CHECK(!bpf_map_update_elem(&mock_scope, &(struct lapis_scope_key){}, &scope, BPF_ANY));
	CHECK(!bpf_map_update_elem(&mock_scope, &ipv6, &scope, BPF_ANY));
	scope_published = 1;

	__u32 z = 0;
	struct epoch_s *ep = bpf_map_lookup_elem(&epoch, &z);
	struct win_cpu_s *w = bpf_map_lookup_percpu_elem(&win_cpu, &z, cpu);
	CHECK(ep && ep->epoch == 1 && w);

	struct frame f;
	/* Valid IPv6 NS (hop == 255) enters and leaves win_cpu active[1] cleanly. */
	f_ipv6(&f, remote, ipv6.address, 58, 255, 24);
	f.b[54] = 135;
	CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
	CHECK(w->active[0] == 0 && w->active[1] == 0);
	CHECK(w->bank_gen[1] == 1 && !w->mixed[1]);

	/* Invalid IPv6 NS (hop == 64) drops via v6_deny on the same active bank. */
	f_ipv6(&f, remote, ipv6.address, 58, 64, 24);
	f.b[54] = 135;
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP);
	CHECK(w->active[0] == 0 && w->active[1] == 0);

	__u32 b1 = 1, b0 = 0;
	struct pc_bank *pb1 = bpf_map_lookup_percpu_elem(&pcb, &b1, cpu);
	struct pc_bank *pb0 = bpf_map_lookup_percpu_elem(&pcb, &b0, cpu);
	CHECK(pb1 && pb1->v6_off_pkts == 2 && pb1->v6_pass_pkts == 1 && pb1->v6_drop_pkts == 1);
	CHECK(pb0 && pb0->v6_off_pkts == 0 && pb0->v6_drop_pkts == 0);

	/* Out-of-scope IPv6 unicast must still release win_cpu active[1] cleanly. */
	f_ipv6(&f, remote, other_dst, 17, 64, 8);
	CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_PASS);
	CHECK(w->active[0] == 0 && w->active[1] == 0);

	/* Non-IPv6 EtherType returns early before entering window. */
	f_ipv6(&f, remote, ipv6.address, 17, 64, 8);
	p16(f.b, 12, 0x88cc);
	CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_PASS);
	CHECK(w->active[0] == 0 && w->active[1] == 0);

	/* Epoch rotation + bundle gen_id bump during IPv6 window tracks bank 0 and mixed flag. */
	ep->epoch = 2;
	f_ipv6(&f, remote, ipv6.address, 58, 64, 24);
	f.b[54] = 135;
	CHECK(packet(&f, OUT_IF, T0 + 4) == XDP_DROP);
	CHECK(w->active[0] == 0 && w->active[1] == 0);
	CHECK(w->bank_gen[0] == 1 && !w->mixed[0]);
	CHECK(pb0->v6_off_pkts == 1 && pb0->v6_drop_pkts == 1);
	CHECK(pb1->v6_off_pkts == 2 && pb1->v6_pass_pkts == 1 && pb1->v6_drop_pkts == 1);

	struct lapis_gen_bundle *b = bpf_map_lookup_elem(&mock_inner[0], &z);
	struct lapis_tx_ctrl *tx = bpf_map_lookup_elem(&tx_ctrl, &z);
	CHECK(b && tx);
	b->gen_id = 2;
	tx->active_gen_id = tx->fallback_gen_id = 2;
	tx_publish(tx);
	for (__u32 k = 0; k < C_N; k++)
		for (__u32 lv = 0; lv < LV_N; lv++) {
			__u32 ix = k * LV_N + lv;
			struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &ix, cpu);
			if (s) s->gen_id = b->gen_id;
		}
	f_ipv6(&f, remote, ipv6.address, 58, 255, 24);
	f.b[54] = 135;
	CHECK(packet(&f, OUT_IF, T0 + 5) == XDP_PASS);
	CHECK(w->active[0] == 0 && w->mixed[0] == 1);
}

static void post_auth_cgnat_tests(void)
{
	struct lapis_cfg *c = reset();
	struct frame f;
	/* 1. Established data on verified tuple keeps L1v (2000/4000), while new SYNs cap at L1u (50/100) + Space-Saving. */
	f_tcp(&f, PROT, SRC, 443, 40000, 0x12, 7000, 5001, MAC_N3);
	CHECK(packet(&f, IN_IF, T0) == XDP_PASS);
	f_tcp(&f, SRC, PROT, 40000, 443, 0x10, 5001, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_PASS);
	for (int i = 0; i < 1500; i++) {
		f_tcp(&f, SRC, PROT, 40000, 443, 0x18, 5001 + i, 7001, MAC_N1);
		CHECK(packet(&f, OUT_IF, T0 + 10) == XDP_PASS);
	}
	CHECK(!why_count(C_TCP, W_DROP_L1));
	__u32 bk = 1;
	struct pc_bank *pb = bpf_map_lookup_elem(&pcb, &bk);
	__u64 pkts0 = pb->off_pkts[C_TCP], ver0 = pb->off_ver[C_TCP], unv0 = pb->off_unver[C_TCP], try0 = pb->try_[C_TCP];
	int syn_pass = 0;
	for (int i = 0; i < 250; i++) {
		f_tcp(&f, SRC, PROT, 50000 + i, 443, 0x02, 100 + i, 0, MAC_N1);
		syn_pass += packet(&f, OUT_IF, T0 + 20) == XDP_PASS;
	}
	CHECK(syn_pass == 100 && why_count(C_TCP, W_DROP_L1) == 150);
	CHECK(pb->off_pkts[C_TCP] - pkts0 == 250 && pkts0 == ver0 + unv0);
	CHECK(pb->off_ver[C_TCP] - ver0 == 100 && pb->off_unver[C_TCP] - unv0 == 150);
	CHECK(pb->try_[C_TCP] - try0 == 150);
	struct ss_bank *sb = bpf_map_lookup_elem(&ss, &bk);
	__u64 ss_key = ((__u64)(C_TCP + 1) << 56) | SRC;
	__u64 ss_cnt = 0;
	for (int i = 0; i < SS_SETS * SS_WAYS; i++)
		if (sb->e[i].key == ss_key) ss_cnt += sb->e[i].cnt;
	CHECK(ss_cnt == 150);

	/* 2. RST-cookie grant (chal_verified) is bounded by L1u (50/100) for new SYNs. */
	reset();
	attack();
	f_tcp(&f, SRC, PROT, 40000, 443, 0x02, 123, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0) == XDP_TX);
	__u32 tok = rd32(f.b + 42);
	f_tcp(&f, SRC, PROT, 40000, 443, 0x04, tok, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_DROP);
	syn_pass = 0;
	for (int i = 0; i < 180; i++) {
		f_tcp(&f, SRC, PROT, 51000 + i, 443, 0x02, 200 + i, 0, MAC_N1);
		syn_pass += packet(&f, OUT_IF, T0 + 10) == XDP_PASS;
	}
	CHECK(syn_pass == 100 && why_count(C_TCP, W_DROP_L1) == 80);

	/* 3. RFC 6269 CGNAT: automatic heavy-hitter block stops new SYNs/RST/unestablished ACKs
	 *    while preserving host-confirmed tcp_flow tuples; manual_blocks still overrides. */
	reset();
	f_tcp(&f, PROT, SRC, 443, 40000, 0x12, 7000, 5001, MAC_N3);
	CHECK(packet(&f, IN_IF, T0) == XDP_PASS);
	f_tcp(&f, SRC, PROT, 40000, 443, 0x10, 5001, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 1) == XDP_PASS);
	struct skey blk_k = {.id = SRC, .cls = C_TCP};
	struct blocked_ent blk_v = {.exp_ns = T0 + 30 * L_NS, .created_gen_id = 1};
	CHECK(!bpf_map_update_elem(&mock_blocks[0], &blk_k, &blk_v, BPF_ANY));
	f_tcp(&f, SRC, PROT, 40001, 443, 0x02, 1, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 2) == XDP_DROP && why_count(C_TCP, W_DROP_BLOCKED) == 1);
	f_tcp(&f, SRC, PROT, 40000, 443, 0x04, 5002, 0, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 3) == XDP_DROP && why_count(C_TCP, W_DROP_BLOCKED) == 2);
	f_tcp(&f, SRC, PROT, 40009, 443, 0x10, 5002, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 4) == XDP_DROP && why_count(C_TCP, W_DROP_BLOCKED) == 3);
	f_tcp(&f, SRC, PROT, 40000, 443, 0x18, 5002, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 5) == XDP_PASS && why_count(C_TCP, W_PASS_FLOW) == 1);
	struct manual_block mb = {};
	mb.expires[C_TCP - C_ICMP] = T0 + 30 * L_NS;
	__u32 m_src = SRC;
	CHECK(!bpf_map_update_elem(&manual_blocks, &m_src, &mb, BPF_ANY));
	f_tcp(&f, SRC, PROT, 40000, 443, 0x18, 5003, 7001, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 6) == XDP_DROP && why_count(C_TCP, W_DROP_BLOCKED) == 4);

	/* 4. Mode-proportional L2 /24 scaling during M_ATTACK contains one /24 without starving others. */
	c = reset();
	c->flags &= ~F_UDP_DEFDROP;
	__u32 mk = C_UDP;
	struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mk);
	ms->mode = M_ATTACK;
	struct gcra_p g3 = c->l3[C_UDP];
	l3_mode_limit(&g3, c, M_ATTACK);
	__u32 l3_ix = C_UDP * LV_N + LV_L3;
	for (unsigned j = 0; j < LAPIS_MAXCPU; j++) {
		struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &l3_ix, j);
		slice_calc(s, &g3, 1, 1);
		s->gen_id = 1;
	}
	int udp_pass = 0;
	for (int s = 0; s < 20; s++) {
		char addr[32];
		snprintf(addr, sizeof(addr), "192.168.10.%d", 100 + s);
		for (int i = 0; i < 4; i++) {
			f_udp(&f, ip4(addr), PROT, 30000 + i, 9000, 16, MAC_N1);
			udp_pass += packet(&f, OUT_IF, T0 + 1) == XDP_PASS;
		}
	}
	CHECK(udp_pass == 32 && why_count(C_UDP, W_DROP_L2) == 48 && why_count(C_UDP, W_DROP_L3) == 0);
	int other_pass = 0;
	for (int i = 0; i < 20; i++) {
		f_udp(&f, ip4("198.18.0.50"), PROT, 31000 + i, 9000, 16, MAC_N1);
		other_pass += packet(&f, OUT_IF, T0 + 2) == XDP_PASS;
	}
	CHECK(other_pass == 20);
}

static struct lapis_ml_bank make_max_score_ml_bank(void)
{
	struct lapis_ml_bank ml = {};
	for (unsigned k = 0; k < C_N; k++) {
		struct lapis_ml_class *mc = &ml.per_class[k];
		mc->dt.count = 1;
		mc->dt.reserved = ML_E13_P2;
		mc->dt.nodes[0] = (struct lapis_ml_node){.feature = ML_LEAF, .label = 1};
		mc->rf_count = 1;
		mc->rf[0].count = 1;
		mc->rf[0].nodes[0] = (struct lapis_ml_node){.feature = ML_LEAF, .label = 1};
		mc->mlp_ready = 1;
		mc->mlp.intercept = 32000;
	}
	return ml;
}

static void ml_safety_gate_tests(void)
{
	struct lapis_ml_bank adv_ml = make_max_score_ml_bank();
	CHECK(!cfg_check_ml_bank(&adv_ml));
	struct lapis_cfg *c = reset();
	struct lapis_gen_bundle *b = fixture_bundle(c);
	b->ml = adv_ml;
	if (!LAPIS_ENABLE_PROPOSAL) c->flags &= ~F_ENFORCE;
	struct tstate *ts = ts_get();
	ts->valid = 1;
	ts->dt_ns = L_NS;

	for (__u32 sel = 1; sel <= 3; sel++) {
		/* 1. 10G TCP (98% verified): even with pred=1000, Hard Safety Gate holds M_NORMAL. */
		c->model_sel[C_TCP] = (__u8)sel;
		c->l3_rate[C_TCP] = 50000;
		struct mode_s *tcp_ms = mode_get(0, C_TCP);
		*tcp_ms = (struct mode_s){.baseline_pps = 1000000, .ncold = 20};
		for (__u32 w = 1; w <= 10; w++) {
			ts->ep_old = w;
			struct cagg *a = &ts->c[C_TCP];
			memset(a, 0, sizeof(*a));
			a->off_pkts = 1000000;
			a->off_bytes = 1000000ULL * 1400;
			a->off_unver = 20000;
			a->off_ver = 980000;
			a->try_ = 20000;
			a->ok_ = 19600;
			a->uniq = 5000;
			a->top1 = 5000;
			a->top8 = 40000;
			CHECK(!decide_class(ts, b, C_TCP, T0 + w * L_NS));
			CHECK(lapis_ml_predict(&b->ml, C_TCP, sel, &a->enc) == 1000);
			CHECK(tcp_ms->mode == M_NORMAL);
		}
		CHECK(tcp_ms->baseline_pps > 0);

		/* 2. QUIC / UDP (90% verified): even with pred=1000, capped at <= M_SUSPECT. */
		c->model_sel[C_UDP] = (__u8)sel;
		c->l3_rate[C_UDP] = 5000;
		struct mode_s *udp_ms = mode_get(0, C_UDP);
		*udp_ms = (struct mode_s){.baseline_pps = 10000, .ncold = 20};
		for (__u32 w = 1; w <= 10; w++) {
			ts->ep_old = w;
			struct cagg *a = &ts->c[C_UDP];
			memset(a, 0, sizeof(*a));
			a->off_pkts = 10000;
			a->off_bytes = 10000ULL * 1200;
			a->off_unver = 1000;
			a->off_ver = 9000;
			a->try_ = 10000;
			a->ok_ = 9000;
			a->uniq = 500;
			a->top1 = 200;
			a->top8 = 1600;
			CHECK(!decide_class(ts, b, C_UDP, T0 + w * L_NS));
			CHECK(lapis_ml_predict(&b->ml, C_UDP, sel, &a->enc) == 1000);
			CHECK(udp_ms->mode <= M_SUSPECT);
		}

		/* 3. Busy DNS (99.5% RFC 5452 match): even with pred=1000, holds M_NORMAL. */
		c->model_sel[C_DNS] = (__u8)sel;
		c->l3_rate[C_DNS] = 100;
		struct mode_s *dns_ms = mode_get(0, C_DNS);
		*dns_ms = (struct mode_s){.baseline_pps = 200, .ncold = 20};
		for (__u32 w = 1; w <= 10; w++) {
			ts->ep_old = w;
			struct cagg *a = &ts->c[C_DNS];
			memset(a, 0, sizeof(*a));
			a->off_pkts = 200;
			a->off_bytes = 200ULL * 300;
			a->off_unver = 1;
			a->off_ver = 199;
			a->try_ = 200;
			a->ok_ = 199;
			a->uniq = 4;
			a->top1 = 50;
			a->top8 = 200;
			CHECK(!decide_class(ts, b, C_DNS, T0 + w * L_NS));
			CHECK(lapis_ml_predict(&b->ml, C_DNS, sel, &a->enc) == 1000);
			CHECK(dns_ms->mode == M_NORMAL);
		}

		/* 4. Below-floor load (pps < floor_pps): capped at <= M_SUSPECT. */
		c->model_sel[C_ICMP] = (__u8)sel;
		struct mode_s *icmp_ms = mode_get(0, C_ICMP);
		*icmp_ms = (struct mode_s){};
		for (__u32 w = 1; w <= 10; w++) {
			ts->ep_old = w;
			struct cagg *a = &ts->c[C_ICMP];
			memset(a, 0, sizeof(*a));
			a->off_pkts = 10;
			a->off_bytes = 640;
			a->off_unver = 10;
			a->try_ = 10;
			a->ok_ = 0;
			a->uniq = 2;
			CHECK(!decide_class(ts, b, C_ICMP, T0 + w * L_NS));
			CHECK(lapis_ml_predict(&b->ml, C_ICMP, sel, &a->enc) == 1000);
			CHECK(icmp_ms->mode <= M_SUSPECT);
		}

		/* 5. True low-rate SYN botnet on 10G TCP and unverified UDP flood escalate to M_ATTACK. */
		c->l3_rate[C_TCP] = 100000;
		*tcp_ms = (struct mode_s){.baseline_pps = 1000000, .ncold = 20};
		for (__u32 w = 1; w <= 2; w++) {
			ts->ep_old = w;
			struct cagg *a = &ts->c[C_TCP];
			memset(a, 0, sizeof(*a));
			a->off_pkts = 1050000;
			a->off_bytes = 1050000ULL * 1000;
			a->off_unver = 70000;
			a->off_ver = 980000;
			a->try_ = 70000;
			a->ok_ = 19600;
			a->uniq = 5000;
			CHECK(!decide_class(ts, b, C_TCP, T0 + w * L_NS));
		}
		CHECK(tcp_ms->mode == M_ATTACK);

		c->l3_rate[C_UDP] = 1000;
		*udp_ms = (struct mode_s){};
		for (__u32 w = 1; w <= 2; w++) {
			ts->ep_old = w;
			struct cagg *a = &ts->c[C_UDP];
			memset(a, 0, sizeof(*a));
			a->off_pkts = 16000;
			a->off_bytes = 16000ULL * 64;
			a->off_unver = 16000;
			a->try_ = 16000;
			a->ok_ = 0;
			a->uniq = 8;
			CHECK(!decide_class(ts, b, C_UDP, T0 + w * L_NS));
		}
		CHECK(udp_ms->mode == M_ATTACK);

		/* 6. Recovery from M_ATTACK with 98% verified 10G TCP steps down cleanly even with pred=1000. */
		c->l3_rate[C_TCP] = 50000;
		*tcp_ms = (struct mode_s){.mode = M_ATTACK, .since_epoch = 1, .baseline_pps = 1000000, .ncold = 20};
		for (__u32 w = 1; w <= 10; w++) {
			ts->ep_old = 10 + w;
			struct cagg *a = &ts->c[C_TCP];
			memset(a, 0, sizeof(*a));
			a->off_pkts = 1000000;
			a->off_bytes = 1000000ULL * 1400;
			a->off_unver = 20000;
			a->off_ver = 980000;
			a->try_ = 20000;
			a->ok_ = 19600;
			CHECK(!decide_class(ts, b, C_TCP, T0 + w * L_NS));
			if (w == 5) CHECK(tcp_ms->mode == M_SUSPECT);
		}
		CHECK(tcp_ms->mode == M_NORMAL);
	}

	/* 7. Anti-flapping stability: oscillating 96% verified TCP burst causes >= 4 transitions in LAPIS-R vs 0 in ML+Gate. */
	unsigned r_transitions = 0, ml_transitions = 0;
	for (__u32 sel = 0; sel <= 3; sel++) {
		c->model_sel[C_TCP] = (__u8)sel;
		c->l3_rate[C_TCP] = 5000;
		struct mode_s *tcp_ms = mode_get(0, C_TCP);
		*tcp_ms = (struct mode_s){.baseline_pps = 1000, .ncold = 20};
		__u32 ep = 1, transitions = 0;
		for (int cycle = 0; cycle < 3; cycle++) {
			for (int step = 0; step < 6; step++) {
				__u64 pps = (step == 0) ? 2100 : 900;
				__u32 prev_mode = tcp_ms->mode;
				ts->ep_old = ep++;
				struct cagg *a = &ts->c[C_TCP];
				memset(a, 0, sizeof(*a));
				a->off_pkts = pps;
				a->off_bytes = pps * 1200;
				a->off_unver = pps * 40 / 1000;
				a->off_ver = pps - a->off_unver;
				a->try_ = a->off_unver;
				a->ok_ = a->off_unver;
				CHECK(!decide_class(ts, b, C_TCP, T0 + ep * L_NS));
				if (tcp_ms->mode != prev_mode) transitions++;
			}
		}
		if (sel == 0) r_transitions = transitions;
		else ml_transitions += transitions;
	}
	CHECK(r_transitions >= 4 && ml_transitions == 0);

	/* 8. Post-step-down dwell guard on unverified borderline traffic prevents rapid re-SUSPECT flap. */
	c->model_sel[C_TCP] = 3;
	c->l3_rate[C_TCP] = 1125;
	b->ml.per_class[C_TCP].mlp.intercept = 0; /* pred = 500 -> SUSPECT */
	struct mode_s *tcp_ms = mode_get(0, C_TCP);
	*tcp_ms = (struct mode_s){.baseline_pps = 1000, .ncold = 20};
	struct cagg *a = &ts->c[C_TCP];
	memset(a, 0, sizeof(*a));
	a->off_pkts = 1500; a->off_bytes = 1500ULL * 800; a->off_unver = 450; a->off_ver = 1050; a->try_ = 100; a->ok_ = 90;
	ts->ep_old = 1;
	CHECK(!decide_class(ts, b, C_TCP, T0 + L_NS) && tcp_ms->mode == M_SUSPECT);
	b->ml.per_class[C_TCP].mlp.intercept = -19200; /* pred = 200 -> NORMAL/stay NORMAL */
	for (__u32 w = 2; w <= 8; w++) {
		ts->ep_old = w;
		CHECK(!decide_class(ts, b, C_TCP, T0 + w * L_NS));
	}
	CHECK(tcp_ms->mode == M_NORMAL && tcp_ms->since_epoch == 8);
	b->ml.per_class[C_TCP].mlp.intercept = 0; /* pred = 500 during dwell < 3 */
	for (__u32 w = 9; w <= 10; w++) {
		ts->ep_old = w;
		CHECK(!decide_class(ts, b, C_TCP, T0 + w * L_NS));
		CHECK(tcp_ms->mode == M_NORMAL);
	}
}
#ifndef SECURITY_HOST_NO_MAIN
int main(void)
{
 initmaps();wire=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT,-1,0);assert(wire!=MAP_FAILED);
 window_tests();event_loss_tests();management_admission_tests();overload_cpu_tests();challenge_tests();challenge_prefix_tests();verdict_tests();watchdog_tests();passive_tests();host_tcp_tests();sockops_tests();host_egress_tests();ipv6_guard_tests();class_isolation_tests();challenge_promotion_tests();flow_tests();udp_service_roles();fragment_tests();port_block_tests();transaction_tests();tcp_fragment_attack();timer_tests();replay_race();capacity_tests();model_tests();
 vlan_depth_tests();heavy_hitter_window_tests();controller_evidence_tests();tcp_grant_scope_tests();model_history_tests();
 format5_shadow_window_tests();
 manual_fragment_tests();ipv4_pmtu_tests();
#if LAPIS_ENABLE_PROPOSAL
 prop_tests();
#endif
 bundle_tests();bundle_integrity_tests();bank_validation_tests();
 ipv6_window_sync_tests();ipv6_big_tcp_egress_test();
 p1_protocol_regressions();p1_ipv6_regressions();
 post_auth_cgnat_tests();
 ml_safety_gate_tests();
 printf("security_host: %d checks passed (helper emulation; NOT BPF verifier validation)\n",checks);
 munmap(wire,4096);for(unsigned i=0;i<nm;i++){free(mm[i].keys);free(mm[i].vals);free(mm[i].used);}return 0;
}
#endif

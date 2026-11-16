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
#define LAPIS_TEST
#include "../bpf/lapis.bpf.c"
#include "frames.h"
#define T0 (100ULL * L_NS)
#define PROT ip4("192.168.20.3")
#define SRC ip4("192.168.10.100")
#define OUT_IF 11
#define IN_IF 12
static int checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
struct mock_map { const void *id; size_t ks,vs; unsigned cap,percpu,isarray; unsigned char *keys,*vals,*used; };
static struct mock_map mm[48]; static unsigned nm;
static __u64 clock_ns=T0; static __thread unsigned cpu;   /* per thread: window_stress.c runs one RX "CPU" per thread */
static int fail_update, timer_error, ring_fail;
static int (*scheduled)(void *, __u32 *, void *);
static struct lapis_event event_buf, last_event; static unsigned event_count;
static void regmap(const void *id,size_t ks,size_t vs,unsigned cap,int arr,int pc)
{
 struct mock_map *m=&mm[nm++]; *m=(struct mock_map){.id=id,.ks=ks,.vs=vs,.cap=cap,.percpu=pc,.isarray=arr};
 m->keys=calloc(cap,ks);m->used=calloc(cap,1);m->vals=calloc(cap*(pc?LAPIS_MAXCPU:1),vs);
 assert(m->keys&&m->used&&m->vals);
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
static void *bpf_map_lookup_elem(const void *id,const void *key){return bpf_map_lookup_percpu_elem(id,key,cpu);}
static long bpf_map_update_elem(const void *id,const void *key,const void *val,__u64 flags)
{
 if(fail_update)return -1;
 struct mock_map *m=getmap(id);int i=slotof(m,key);
 if(i>=0&&flags==BPF_NOEXIST)return -1;
 if(i<0){for(unsigned j=0;j<m->cap;j++)if(!m->used[j]){i=j;break;}if(i<0)return -1;}
 memcpy(m->keys+i*m->ks,key,m->ks);m->used[i]=1;
 memcpy(m->vals+(size_t)i*(m->percpu?LAPIS_MAXCPU:1)*m->vs,val,m->vs);return 0;
}
static long bpf_map_delete_elem(const void *id,const void *key)
{struct mock_map *m=getmap(id);int i=slotof(m,key);if(i<0)return -1;m->used[i]=0;return 0;}
static long bpf_loop(__u32 n,long (*fn)(__u32,void *),void *ctx,__u64 flags)
{(void)flags;for(__u32 i=0;i<n;i++)if(fn(i,ctx))return i+1;return n;}
static void *bpf_ringbuf_reserve(const void *m,__u64 n,__u64 f){(void)m;(void)f;assert(n==sizeof(event_buf));return ring_fail ? NULL : &event_buf;}
static void bpf_ringbuf_submit(void *e,__u64 f){(void)f;last_event=*(struct lapis_event *)e;event_count++;}
static __u64 bpf_ktime_get_ns(void){return clock_ns;}
static long bpf_timer_init(struct bpf_timer *t,const void *m,__u64 f){(void)t;(void)m;(void)f;return 0;}
static long mock_set_callback(struct bpf_timer *t,int (*fn)(void *,__u32 *,void *)){(void)t;if(timer_error)return -1;scheduled=fn;return 0;}
static long bpf_timer_start(struct bpf_timer *t,__u64 n,__u64 f){(void)t;(void)n;(void)f;return timer_error?-1:0;}
static long bpf_timer_cancel(struct bpf_timer *t){(void)t;scheduled=NULL;return 0;}
static long bpf_xdp_adjust_tail(struct xdp_md *x,int d){x->data_end+=d;return 0;}
static void bpf_spin_lock(struct bpf_spin_lock *l){while(__atomic_exchange_n(&l->val,1,__ATOMIC_ACQUIRE)){} }
static void bpf_spin_unlock(struct bpf_spin_lock *l){__atomic_store_n(&l->val,0,__ATOMIC_RELEASE);}
#define REG(n,cap,arr,pc) regmap(&n,sizeof(*n.key),sizeof(*n.value),cap,arr,pc)
static void initmaps(void)
{
	REG(cfg,2,1,0);REG(cfg_idx,1,1,0);REG(epoch,1,1,0);REG(btag,1,1,1);REG(pcb,2,1,1);REG(pctx_scratch,1,1,1);
 REG(hll,2*C_N,1,1);REG(ss,2,1,1);REG(why_cnt,1,1,1);REG(verdict_cnt,8,1,1);REG(verified,128,0,0);REG(chal_verified,128,0,0);REG(blocked,128,0,0);
 REG(unv_bud,65536,1,0);REG(ver_bud,16384,1,0);REG(pfx_bud,16384,1,0);REG(glob_bud,C_N*LV_N,1,1);
 REG(svc_policy,128,0,0);REG(tcp_chal,CHAL_SLOTS,1,0);REG(tcp_hs,128,0,0);REG(tcp_flow,128,0,0);REG(dns_q,128,0,0);
 REG(icmp_echo,128,0,0);REG(udp_assoc,128,0,0);REG(arp_mac,128,0,0);REG(mode_map,C_N,1,0);
 REG(tstate,1,1,0);REG(hll_cur,C_N,1,0);REG(hll_prev,C_N,1,0);REG(cand,CAND_N,1,0);
 REG(timer_ctl,1,1,0);REG(test_now,1,1,0);REG(test_if,1,1,0);REG(test_io,1,1,0);
}
static struct lapis_cfg *reset(void)
{
 for(unsigned i=0;i<nm;i++){struct mock_map *m=&mm[i];memset(m->used,0,m->cap);memset(m->vals,0,m->cap*(m->percpu?LAPIS_MAXCPU:1)*m->vs);}
 cpu=0;clock_ns=T0;fail_update=timer_error=ring_fail=0;scheduled=NULL;event_count=0;
 __u32 z=0;struct lapis_cfg *c=bpf_map_lookup_elem(&cfg,&z);cfg_defaults(c,OUT_IF,IN_IF,2);
 c->secret[0][0]=0x0706050403020100ULL;c->secret[0][1]=0x0f0e0d0c0b0a0908ULL;
 struct epoch_s *ep=bpf_map_lookup_elem(&epoch,&z);ep->epoch=1;ep->ws_ns=T0;
 for(__u32 k=0;k<C_N;k++)for(__u32 lv=0;lv<LV_N;lv++){
  __u32 ix=k*LV_N+lv;const struct gcra_p *g=lv==LV_L3?&c->l3[k]:lv==LV_L4?&c->l4[k]:lv==LV_DNSU?&c->dns_unm:lv==LV_ICMPE?&c->icmp_err:lv==LV_ICMPU?&c->icmp_unpaired:&c->chal;
  for(unsigned j=0;j<2;j++)slice_calc(bpf_map_lookup_percpu_elem(&glob_bud,&ix,j),g,1,1);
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
 ph_decide(ts,c,T0);CHECK(ts->invalid_run==1&&ms->mode==M_NORMAL);
 ph_decide(ts,c,T0);CHECK(ts->invalid_run==2&&ms->mode==M_NORMAL);          /* below the threshold: unchanged */
 ph_decide(ts,c,T0);CHECK(ts->invalid_run==3&&ms->mode==M_SUSPECT);         /* blind: one level per window */
 ph_decide(ts,c,T0);CHECK(ms->mode==M_ATTACK);
 ph_decide(ts,c,T0);CHECK(ms->mode==M_ATTACK);                              /* never beyond ATTACK, no wrap */
 ts->valid=1;ph_decide(ts,c,T0);CHECK(ts->invalid_run==0&&ms->mode==M_ATTACK);   /* valid window: counter resets, hysteresis governs exit */
 /* A single invalid window in the middle of valid ones never moves the mode. */
 c=reset();ts=bpf_map_lookup_elem(&tstate,&z);ms=bpf_map_lookup_elem(&mode_map,&k);ts->ep_old=1;
 for(int i=0;i<10;i++){ts->valid=(i%2);ph_decide(ts,c,T0);}CHECK(ms->mode==M_NORMAL&&ts->invalid_run<=1);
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
 struct lapis_cfg *c=reset();attack();struct frame f;struct skey vk={.id=SRC,.cls=C_TCP,.pad=443};
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)==XDP_TX);
 __u32 token=rd32(f.b+42);CHECK(token!=124);CHECK(rd16(f.b+16)==40);CHECK(f.b[47]==0x12);
 /* Validate generated IP and TCP checksums, independently from rewrite helper. */
 unsigned sum=0;for(int i=14;i<34;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 sum=26;for(int i=26;i<34;i+=2)sum+=rd16(f.b+i);for(int i=34;i<54;i+=2)sum+=rd16(f.b+i);while(sum>>16)sum=(sum&65535)+(sum>>16);CHECK(sum==65535);
 CHECK(why_count(C_TCP,W_CHALLENGE_TX)==1);__u32 b=1;struct pc_bank *pb=bpf_map_lookup_elem(&pcb,&b);CHECK(pb->try_[C_TCP]==1);
 f_tcp(&f,SRC,PROT,40000,443,4,token+1,0,MAC_N1);packet(&f,OUT_IF,T0+1);CHECK(!bpf_map_lookup_elem(&chal_verified,&vk));
 f_tcp(&f,SRC,PROT,40001,443,4,token,0,MAC_N1);packet(&f,OUT_IF,T0+2);CHECK(!bpf_map_lookup_elem(&chal_verified,&vk));
 f_tcp(&f,SRC,PROT,40000,443,0x14,token,0,MAC_N1);packet(&f,OUT_IF,T0+3);CHECK(!bpf_map_lookup_elem(&chal_verified,&vk));
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);c->flags&=~F_ENFORCE;CHECK(packet(&f,OUT_IF,T0+4)==XDP_PASS);CHECK(!bpf_map_lookup_elem(&chal_verified,&vk));
 c->flags|=F_ENFORCE;c->flags&=~F_CHALLENGE;packet(&f,OUT_IF,T0+5);CHECK(!bpf_map_lookup_elem(&chal_verified,&vk));
 c->flags|=F_CHALLENGE;CHECK(packet(&f,OUT_IF,T0+6)==XDP_DROP);struct verified_ent *ve=bpf_map_lookup_elem(&chal_verified,&vk);CHECK(ve&&ve->exp_ns==T0+6+30*L_NS);
 __u64 expiry=ve->exp_ns;packet(&f,OUT_IF,T0+7);CHECK(ve->exp_ns==expiry&&why_count(C_TCP,W_CHALLENGE_OK)==1);
 f_tcp(&f,SRC,PROT,40000,80,0x10,124,2,MAC_N1);packet(&f,OUT_IF,T0+8);CHECK(why_count(C_TCP,W_PASS_VERIFIED)==1); /* prior replay only */
 f_tcp(&f,SRC,PROT,40000,443,0x10,124,2,MAC_N1);packet(&f,OUT_IF,T0+2*L_NS);CHECK(ve->exp_ns==expiry);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);packet(&f,OUT_IF,T0+31*L_NS);CHECK(ve->exp_ns==expiry);
 /* New issuance for identical tuple and ISN changes the token. */
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+32*L_NS)==XDP_TX);CHECK(rd32(f.b+42)!=token);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);packet(&f,OUT_IF,T0+32*L_NS+1);CHECK(ve->exp_ns==expiry);
 /* Startup with zero secret cannot issue a challenge. */
 c=reset();attack();memset(c->secret,0,sizeof(c->secret));f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)!=XDP_TX);
 /* Normal option-bearing SYN is supported; payload SYN is left to budgets. */
 reset();attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);f.b[46]=0xa0;f.n=74;p16(f.b,16,60);CHECK(packet(&f,OUT_IF,T0)==XDP_TX&&f.n==54&&f.b[46]==0x50);
 reset();attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);f.n=55;p16(f.b,16,41);CHECK(packet(&f,OUT_IF,T0)!=XDP_TX);
}
static void passive_tests(void)
{
 reset();struct frame f;struct skey vk={.id=SRC,.cls=C_TCP,.pad=80};
 f_tcp(&f,PROT,SRC,80,40000,0x12,7000,5001,MAC_N3);CHECK(packet(&f,IN_IF,T0)==XDP_PASS);
 f_tcp(&f,SRC,PROT,40000,80,0x10,5002,7001,MAC_N1);packet(&f,OUT_IF,T0+1);CHECK(!bpf_map_lookup_elem(&verified,&vk));
 f_tcp(&f,SRC,PROT,40000,80,0x10,5001,7001,MAC_N1);packet(&f,OUT_IF,T0+2);CHECK(bpf_map_lookup_elem(&verified,&vk));
 struct verified_ent *v=bpf_map_lookup_elem(&verified,&vk);CHECK(v->exp_ns==T0+2+60*L_NS);packet(&f,OUT_IF,T0+10*L_NS);CHECK(v->exp_ns==T0+2+60*L_NS);
 reset();f_tcp(&f,PROT,SRC,80,40000,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
 f_tcp(&f,SRC,PROT,40000,80,0x10,5001,7001,MAC_N1);fail_update=1;struct pctx x={.p={.src=SRC,.dst=PROT,.sport=40000,.dport=80,.seq=5001,.ack=7001,.tcpflags=0x10},.now=T0+1,.bank=1,.key={.id=SRC,.cls=C_TCP}};
 __u32 z=0;g_tcp(&x,bpf_map_lookup_elem(&cfg,&z));CHECK(!x.ver);fail_update=0;
}
static void challenge_promotion_tests(void)
{
 /* Challenge proof (RST, 30 s return-path evidence) must not hide the later passive handshake:
  * a pure ACK matching the server's SYN-ACK still promotes to the long-lived `verified` table. */
 struct lapis_cfg *c=reset();attack();struct frame f;
 struct skey vk={.id=SRC,.cls=C_TCP,.pad=443};struct hs_key hk={.cip=SRC,.sip=PROT,.cport=40000,.sport=443};
 f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0)==XDP_TX);__u32 token=rd32(f.b+42);
 f_tcp(&f,SRC,PROT,40000,443,4,token,0,MAC_N1);CHECK(packet(&f,OUT_IF,T0+1)==XDP_DROP);
 CHECK(bpf_map_lookup_elem(&chal_verified,&vk)&&!bpf_map_lookup_elem(&verified,&vk));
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
 CHECK(!bpf_map_lookup_elem(&tcp_hs,&hk));CHECK(!bpf_map_lookup_elem(&chal_verified,&vk));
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
 __u64 before=why_count(C_TCP,W_PASS_VERIFIED);
 f_tcp(&f,SRC,PROT,40000,443,0x18,124,7001,MAC_N1);CHECK(packet(&f,OUT_IF,T0+40*L_NS)==XDP_PASS);
 CHECK(why_count(C_TCP,W_PASS_VERIFIED)==before+1);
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
 struct flow_ent *fe=bpf_map_lookup_elem(&tcp_flow,&hk);CHECK(fe&&fe->exp_ns==T0+1+(__u64)c->flow_idle_s*L_NS);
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
 fe=bpf_map_lookup_elem(&tcp_flow,&hk);CHECK(fe&&fe->exp_ns==T0+1+3600*L_NS);          /* unchanged by client packets */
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
 struct skey fv={.id=SRC,.cls=C_TCP,.pad=22};bpf_map_delete_elem(&verified,&fv);
 /* 6. host FIN shortens, host RST removes */
 f_tcp(&f,PROT,SRC,22,50000,0x11,7001,5002,MAC_N3);packet(&f,IN_IF,T0+2*L_NS);fe=bpf_map_lookup_elem(&tcp_flow,&rk);CHECK(fe&&fe->exp_ns==((T0+2*L_NS+FLOW_CLOSE_NS)|FLOW_CLOSING_BIT));
 f_tcp(&f,PROT,SRC,22,50000,0x10,7002,5003,MAC_N3);
 packet(&f,IN_IF,T0+2*L_NS+1);
 CHECK(fe->exp_ns==((T0+2*L_NS+FLOW_CLOSE_NS)|FLOW_CLOSING_BIT));
 fl=why_count(C_TCP,W_PASS_FLOW);
 f_tcp(&f,SRC,PROT,50000,22,0x10,5003,7002,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+2*L_NS+2)==XDP_PASS && why_count(C_TCP,W_PASS_FLOW)==fl+1);
 packet(&f,OUT_IF,T0+2*L_NS+FLOW_CLOSE_NS);
 CHECK(why_count(C_TCP,W_PASS_FLOW)==fl+1);
 f_tcp(&f,PROT,SRC,22,50000,0x04,7002,0,MAC_N3);packet(&f,IN_IF,T0+33*L_NS);CHECK(!bpf_map_lookup_elem(&tcp_flow,&rk));
 /* 7. a SYN-ACK from the host never creates a long flow (a spoofed SYN would otherwise earn one) */
 reset();f_tcp(&f,PROT,SRC,22,50001,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
 struct hs_key sk={.cip=SRC,.sip=PROT,.cport=50001,.sport=22};CHECK(!bpf_map_lookup_elem(&tcp_flow,&sk));
 /* 8. host-originated SYN (host is the client) pre-registers a short pending flow */
 reset();f_tcp(&f,PROT,SRC,50002,443,0x02,1000,0,MAC_N3);packet(&f,IN_IF,T0);
 struct hs_key ck={.cip=SRC,.sip=PROT,.cport=443,.sport=50002};fe=bpf_map_lookup_elem(&tcp_flow,&ck);CHECK(fe&&fe->exp_ns==T0+FLOW_NEW_NS);
 /* 9. unsupported IPv4 protocols toward the protected host: dropped in enforce, only counted in observe, never policed on egress */
 c=reset();int o;
 o=f_eth(&f,MAC_N2,MAC_N1,0x0800);o=f_ip(&f,o,SRC,PROT,47,0);f_done(&f,o+20);
 CHECK(packet(&f,OUT_IF,T0)==XDP_DROP&&why_count(C_N,W_DROP_PROTO)==1);
 c->flags&=~F_ENFORCE;CHECK(packet(&f,OUT_IF,T0+1)==XDP_PASS&&why_count(C_N,W_UNSUPPORTED)==1);
 c->flags|=F_ENFORCE;c->flags&=~F_DROP_UNSUP;CHECK(packet(&f,OUT_IF,T0+2)==XDP_PASS&&why_count(C_N,W_UNSUPPORTED)==2);
 c->flags|=F_DROP_UNSUP;o=f_eth(&f,MAC_N2,MAC_N3,0x0800);o=f_ip(&f,o,PROT,SRC,47,0);f_done(&f,o+20);
 CHECK(packet(&f,IN_IF,T0+3)==XDP_PASS);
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
static void capacity_tests(void)
{
 struct lapis_cfg *c=reset();struct pctx x={.p={.src=SRC,.dst=PROT,.sport=40000,.dport=443,.seq=123},.now=T0};
 __u32 slot=challenge_slot(c,&x.p),token;
 struct chal_ent *e=bpf_map_lookup_elem(&tcp_chal,&slot);
 e->exp_ns=T0+L_NS;e->tuple.cip=SRC+1;
 CHECK(!challenge_issue(&x,c,&token)); /* occupied foreign slot must never be stolen */
 x.now=T0+L_NS;CHECK(challenge_issue(&x,c,&token));
 x.p.seq=token;x.p.tcpflags=4;x.now=T0+6*L_NS;CHECK(!tcp_rst_verify(&x,c));
 x.p.seq=123;x.now=T0+7*L_NS;CHECK(challenge_issue(&x,c,&token));
 x.p.seq=token;x.p.tcpflags=4;
 __u32 ix=C_TCP*LV_N+LV_PROOF;struct slice *s=bpf_map_lookup_elem(&glob_bud,&ix);s->tat=x.now+s->tau_ns+1;
 CHECK(!tcp_rst_verify(&x,c));CHECK(!e->used);s->tat=0;CHECK(tcp_rst_verify(&x,c));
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
 tick_block(ts,c,T0);struct skey bk={.id=SRC,.cls=C_UDP};CHECK(bpf_map_lookup_elem(&blocked,&bk));
 /* A replacement candidate with inherited mass 99 and only one real packet must not be blocked. */
 struct skey innocent={.id=SRC+1,.cls=C_UDP};
 cand_add(ts,((__u64)(C_UDP+1)<<56)|(SRC+1),100,99);
 tick_block(ts,c,T0);CHECK(!bpf_map_lookup_elem(&blocked,&innocent));
 /* Execute the actual async callback chain, not just the synchronous dispatcher. */
 struct tctl *tc=bpf_map_lookup_elem(&timer_ctl,&z);tc->running=1;scheduled=(int (*)(void *,__u32 *,void *))tick_hll3_cb;
 for(int i=0;i<7;i++){CHECK(scheduled!=NULL);int (*fn)(void *,__u32 *,void *)=scheduled;fn(NULL,&z,tc);}
 CHECK(ts->phase==PH_ROTATE);CHECK(event_count>=C_N);
 timer_error=1;tick_rotate_cb(NULL,&z,tc);CHECK(tc->running==0);
 /* 16-CPU low-rate slice must not wrap 32 bits; publication transition denies. */
 struct gcra_p g;gcra_set(&g,5,10);struct slice sl={0};slice_calc(&sl,&g,1024,SHARE_ONE);CHECK(sl.T_ns==12800000000ULL);
 __u32 ix=C_ARP*LV_N+LV_L3;struct slice *live=bpf_map_lookup_elem(&glob_bud,&ix);*live=sl;CHECK(slice_ok(LV_L3,C_ARP,T0));CHECK(!slice_ok(LV_L3,C_ARP,T0+L_NS));live->seq=1;CHECK(!slice_ok(LV_L3,C_ARP,T0+100*L_NS));
}
/* Deterministic delayed-writer test: no scheduler luck or settle-time assumption. */
static void window_tests(void)
{
 struct lapis_cfg *c=reset(); __u32 z=0;
 struct epoch_s *e=bpf_map_lookup_elem(&epoch,&z);
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);
 struct pctx x={.cls=C_UDP,.now=T0,.p={.src=SRC,.len=64}};
 window_enter(e,&x);
 CHECK(x.ep==1 && x.ws==T0 && x.bank==1 && e->writers[1]==1);
 CHECK(ph_rotate(ts,c,T0+L_NS)==0);
 CHECK(e->epoch==2 && e->ws_ns==T0+L_NS);
 CHECK(ph_sum(ts,c,T0+10*L_NS)==1); /* far beyond settle_ns */
 CHECK(ph_rotate(ts,c,T0+2*L_NS)==1 && e->epoch==2);
 struct tctl *tc=bpf_map_lookup_elem(&timer_ctl,&z);tc->running=1;ts->phase=PH_SUM;
 __u64 now=T0+10*L_NS;bpf_map_update_elem(&test_now,&z,&now,0);
 tick_sum_cb(NULL,&z,tc);
 CHECK(ts->phase==PH_SUM && scheduled==(int (*)(void *,__u32 *,void *))tick_sum_cb);
 lazy_reset(x.bank,x.ep); CHECK(pk_offered(&x,c)==0);
 window_leave(e,x.bank);
 CHECK(e->writers[1]==0 && ph_sum(ts,c,T0+10*L_NS)==0);
 CHECK(ts->off_total==1 && ts->c[C_UDP].off_pkts==1 && ts->valid);
 /* Counter equality alone was insufficient; the delayed writer must be included. */
 struct pctx y={.cls=C_UDP,.now=T0+L_NS,.p={.src=SRC,.len=64}};
 window_enter(e,&y);
 CHECK(y.ep==2 && y.ws==T0+L_NS && y.bank==0);
 lazy_reset(y.bank,y.ep);pk_offered(&y,c);window_leave(e,y.bank);
 CHECK(ph_rotate(ts,c,T0+2*L_NS)==0 && ph_sum(ts,c,T0+2*L_NS)==0);
 CHECK(ts->off_total==1 && ts->valid);
 /* A one-packet mismatch is no longer hidden by the old tolerance of 16. */
 struct pc_bank *pb=pcb_get(0);pb->off_total++;
 CHECK(ph_sum(ts,c,T0+2*L_NS)==0 && !ts->valid);
 /* Every forward outcome must release its registration (including XDP_TX). */
 c=reset();struct frame f;
 f_udp(&f,SRC,PROT,20000,9,18,MAC_N1);packet(&f,OUT_IF,T0);
 CHECK(!e->writers[0] && !e->writers[1]);
 c->flags&=~F_ENFORCE;packet(&f,OUT_IF,T0+1);
 CHECK(!e->writers[0] && !e->writers[1]);
 c->flags|=F_ENFORCE;attack();f_tcp(&f,SRC,PROT,40000,443,2,123,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+2)==XDP_TX && !e->writers[1]);
}
static void event_loss_tests(void)
{
 struct lapis_cfg *c=reset();__u32 z=0;
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);
 ts->invalid_run=FAILSAFE_INVALID_WINDOWS-1;ring_fail=1;
 ph_decide(ts,c,T0);
 CHECK(ts->ev_drops==2*C_N); /* windows AND mode transitions */
 CHECK(block_key(c,SRC,C_TCP,T0,0)==1 && ts->ev_drops==2*C_N+1);
 ts->invalid_run=0xffffffffU;ph_decide(ts,c,T0);
 CHECK(ts->invalid_run==0xffffffffU);
}
struct race_arg{struct pctx x;struct lapis_cfg *c;int accepted;};
static void *race_worker(void *p){struct race_arg *a=p;a->accepted=tcp_rst_verify(&a->x,a->c);return NULL;}
static void replay_race(void)
{
 struct lapis_cfg *c=reset();struct pctx x={.p={.src=SRC,.dst=PROT,.sport=40000,.dport=443,.seq=123},.now=T0};__u32 cookie;
 CHECK(challenge_issue(&x,c,&cookie));x.p.seq=cookie;x.p.tcpflags=4;
 pthread_t th[16];struct race_arg a[16];int sum=0;
 for(int i=0;i<16;i++){a[i]=(struct race_arg){.x=x,.c=c};assert(!pthread_create(&th[i],NULL,race_worker,&a[i]));}
 for(int i=0;i<16;i++){pthread_join(th[i],NULL);sum+=a[i].accepted;}CHECK(sum==1);
}
static void model_tests(void)
{
 struct lapis_cfg *c=reset();__u32 z=0;
 struct tstate *ts=bpf_map_lookup_elem(&tstate,&z);
 ts->valid=1;ts->dt_ns=L_NS;
 /* Clean low-rate window across all 5 classes: all 3 ML models (DT=1, RF=2, MLP=3) must predict 0 (Normal). */
 for(__u32 sel=1;sel<=3;sel++){
  for(__u32 k=0;k<C_N;k++){
   c->model_sel[k]=sel;
   struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);memset(ms,0,sizeof(*ms));
   struct cagg *a=&ts->c[k];memset(a,0,sizeof(*a));
   a->off_pkts=10;a->off_unver=1;a->off_bytes=(k==C_ARP?420:640);a->try_=1;a->ok_=1;a->uniq=2;a->top1=5;a->top8=10;
   CHECK(decide_class(ts,c,k,T0)==0 && ms->mode==M_NORMAL);
  }
 }
 /* High-rate unverified flood window across all 5 classes: all 3 ML models must reach M_ATTACK after 2 windows. */
 for(__u32 sel=1;sel<=3;sel++){
  for(__u32 k=0;k<C_N;k++){
   c->model_sel[k]=sel;
   struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);memset(ms,0,sizeof(*ms));
   struct cagg *a=&ts->c[k];memset(a,0,sizeof(*a));
   a->off_pkts=16000;a->off_unver=16000;a->off_bytes=16000*64;a->try_=16000;a->ok_=0;a->uniq=8;a->new_src=8;a->top1=2000;a->top8=16000;
   CHECK(decide_class(ts,c,k,T0)==0 && ms->mode>=M_SUSPECT);
   CHECK(decide_class(ts,c,k,T0+L_NS)==0 && ms->mode==M_ATTACK);
  }
 }
}
/* Proposal (window-wide 9-feature) models: one representative 1-second window per class taken from the campaign dataset
 * (ml_proposal/data/dataset_campaign_9feat_1s.csv), chosen so DT, RF and MLP all agree with the label. */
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
 ts->valid=1;ts->dt_ns=dt;ts->a_unique=(__u32)w->uniq;ts->a_syn=w->syn/div;ts->a_dns=w->dns/div;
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
 if((w->pk|w->by|w->syn|w->dns)&1)return 0;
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
    CHECK(ph_a(ts,c,T0)==0);
    CHECK(ts->a_f[0]==w->pk && ts->a_f[3]==w->syn && ts->a_f[6]==w->dns && ts->a_f[8]==w->uniq);
    CHECK(ts->a_f[2]==w->cnt[C_ARP] && ts->a_f[5]==w->cnt[C_ICMP]);
    CHECK(ts->a_f[4]==(w->cnt[C_UDP]+w->cnt[C_DNS]>w->dns ? w->cnt[C_UDP]+w->cnt[C_DNS]-w->dns : 0));
    CHECK(ts->a_pred==(int)w->label);
   }
   /* 2. closed loop: two consecutive windows move exactly the matching class to ATTACK, nothing else */
   for(int k=0;k<C_N;k++){struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&(__u32){k});memset(ms,0,sizeof(*ms));}
   for(int win=0;win<2;win++){prop_load(ts,w,L_NS);CHECK(ph_decide(ts,c,T0+win*L_NS)==0);}
   for(__u32 k=0;k<C_N;k++){
    struct mode_s *ms=bpf_map_lookup_elem(&mode_map,&k);
    CHECK(ms->mode==(w->label==k+1?M_ATTACK:M_NORMAL));
   }
  }
  /* 3. an invalid window never produces a verdict */
  prop_load(ts,&PROP_WINS[3],L_NS);ts->valid=0;ph_a(ts,c,T0);CHECK(ts->a_pred==-1);
 }
 /* 4. non-proposal selectors leave the proposal verdict unset */
 for(int k=0;k<C_N;k++)c->model_sel[k]=2;
 prop_load(ts,&PROP_WINS[3],L_NS);ph_a(ts,c,T0);CHECK(ts->a_pred==-1);
}
#ifndef SECURITY_HOST_NO_MAIN
int main(void)
{
 initmaps();wire=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT,-1,0);assert(wire!=MAP_FAILED);
 window_tests();event_loss_tests();challenge_tests();verdict_tests();watchdog_tests();passive_tests();challenge_promotion_tests();flow_tests();fragment_tests();transaction_tests();tcp_fragment_attack();timer_tests();replay_race();capacity_tests();model_tests();prop_tests();
 printf("security_host: %d checks passed (helper emulation; NOT BPF verifier validation)\n",checks);
 munmap(wire,4096);for(unsigned i=0;i<nm;i++){free(mm[i].keys);free(mm[i].vals);free(mm[i].used);}return 0;
}
#endif

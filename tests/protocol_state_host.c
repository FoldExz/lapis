/* Offline reproducer: execute production functions with helper emulation.
 * --baseline prints observed old behavior; default asserts the repaired contract.
 * No sockets, traffic transmission or kernel attachment. */
#define SECURITY_HOST_NO_MAIN
#include "security_host.c"
static unsigned failures, reproduced, groups;
struct dns_racer { struct pctx x; unsigned index; };
static void *dns_race_worker(void *arg)
{
 struct dns_racer *r=arg;cpu=r->index;
 const struct lapis_cfg *cfg = &((struct lapis_gen_bundle *)bpf_map_lookup_elem(&mock_inner[0], &(__u32){0}))->cfg;
 g_dns(&r->x);
 if (!pk_budget(&r->x, cfg)) pk_admit(&r->x, cfg);
 return NULL;
}
static void result(const char *name, int ok, int baseline)
{
 groups++;
 printf("%s: %s\n", name, ok ? "PASS" : "FAIL (reproduced)");
 if (!ok) reproduced++;
 if (!ok && !baseline) failures++;
}
int main(int argc, char **argv)
{
 int baseline=argc==2&&!strcmp(argv[1],"--baseline");
 initmaps();wire=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT,-1,0);assert(wire!=MAP_FAILED);
 struct frame f;struct pkt a,b;unsigned char na[200],nb[200];
 int al=wire_name(na,"y4imqtmks5wc.test"),bl=wire_name(nb,"jpe3xybq17ek.test");
 reset();f_dns(&f,PROT,SRC,40000,53,123,0,na,al,MAC_N3);
 lapis_parse_frame(f.b,f.b+f.n,&a);packet(&f,IN_IF,T0);
 f_dns(&f,SRC,PROT,53,40000,123,1,nb,bl,MAC_N1);
 lapis_parse_frame(f.b,f.b+f.n,&b);
 CHECK(a.qfp==b.qfp && a.qcomplete && b.qcomplete); /* real, distinct DNS questions */
 packet(&f,OUT_IF,T0+1);
 result("DNS hash collision must not earn MATCH",!why_count(C_DNS,W_PASS_DNS_MATCH),baseline);
 f_dns(&f,SRC,PROT,53,40000,123,1,na,al,MAC_N1);packet(&f,OUT_IF,T0+2);
 result("correct response still matches",why_count(C_DNS,W_PASS_DNS_MATCH)==1,baseline);
 packet(&f,OUT_IF,T0+3);
 result("same response replay cannot renew proof",why_count(C_DNS,W_PASS_DNS_MATCH)==1,baseline);
 reset();f_dns(&f,PROT,SRC,40000,53,123,0,na,al,MAC_N3);packet(&f,IN_IF,T0);
 f_dns(&f,SRC,PROT,53,40000,123,1,na,al,MAC_N1);packet(&f,OUT_IF,T0+TTL_STATE_NS);
 result("DNS expiry boundary is exclusive",!why_count(C_DNS,W_PASS_DNS_MATCH),baseline);
 reset();f_dns(&f,PROT,SRC,40000,53,123,0,na,al,MAC_N3);packet(&f,IN_IF,T0);
 /* An unparseable question with an otherwise matching tuple used to skip DNSU. */
 f_dns(&f,SRC,PROT,53,40000,123,1,na,al,MAC_N1);f.b[54]=0xc0;
 __u32 ix=C_DNS*LV_N+LV_DNSU;struct slice *s=bpf_map_lookup_elem(&glob_bud,&ix);s->tat=T0+s->tau_ns+1000;
 int v=packet(&f,OUT_IF,T0+1);
 result("partial question must use unmatched pool",v==XDP_DROP&&why_count(C_DNS,W_DROP_DNS_UNM)==1,baseline);
 reset();struct hs_key hk={.cip=SRC,.sip=PROT,.cport=40000,.sport=22};
 f_tcp(&f,PROT,SRC,22,40000,0x10,7001,5002,MAC_N3);packet(&f,IN_IF,T0);
 result("unsolicited host ACK must not mint flow",!bpf_map_lookup_elem(&tcp_flow,&hk),baseline);
 reset();struct flow_ent fe={.exp_ns=T0};bpf_map_update_elem(&tcp_flow,&hk,&fe,BPF_ANY);
 f_tcp(&f,PROT,SRC,22,40000,0x10,7001,5002,MAC_N3);packet(&f,IN_IF,T0+1);
 struct flow_ent *e=bpf_map_lookup_elem(&tcp_flow,&hk);
 result("expired flow must not revive from ACK",!e||(e->exp_ns&FLOW_DEADLINE_MASK)<=T0+1,baseline);
 if (!baseline) {
  struct lapis_cfg *c=reset();struct pctx x={.now=T0,.bank=1};
  f_dns(&f,PROT,SRC,40000,53,456,0,na,al,MAC_N3);lapis_parse_frame(f.b,f.b+f.n,&x.p);
  fail_update=1;pk_reverse(&x,c);fail_update=0;
  result("DNS update failure is counted",why_count(C_DNS,W_FAILOPEN_FULL)==1,0);
  f_dns(&f,SRC,PROT,53,40000,456,1,na,al,MAC_N1);packet(&f,OUT_IF,T0+1);
  result("failed DNS insertion grants no proof",!why_count(C_DNS,W_PASS_DNS_MATCH),0);
  c=reset();x.now=T0;f_tcp(&f,PROT,SRC,22,40000,0x12,7000,5001,MAC_N3);lapis_parse_frame(f.b,f.b+f.n,&x.p);
  fail_update=1;pk_reverse(&x,c);fail_update=0;
  result("handshake insertion failure is counted",why_count(C_TCP,W_FAILOPEN_FULL)==1,0);
  reset();f_dns(&f,PROT,SRC,40000,53,789,0,na,al,MAC_N3);packet(&f,IN_IF,T0);
  f_dns(&f,SRC,PROT,53,40000,789,1,na,al,MAC_N1);lapis_parse_frame(f.b,f.b+f.n,&a);
  pthread_t th[16];struct dns_racer racers[16];unsigned matches=0;
  for(unsigned i=0;i<16;i++) {racers[i]=(struct dns_racer){.x={.p=a,.now=T0+1,.bank=1,.cls=C_DNS,.gen_id=1},.index=i};CHECK(!pthread_create(&th[i],NULL,dns_race_worker,&racers[i]));}
  for(unsigned i=0;i<16;i++){pthread_join(th[i],NULL);matches+=racers[i].x.dnsmatch;}
  result("concurrent DNS replay consumes proof once",matches==1,0);cpu=0;
  /* Simulate a state eviction by removing the entry. This is NOT an LRU algorithm test. */
  reset();f_dns(&f,PROT,SRC,40000,53,790,0,na,al,MAC_N3);packet(&f,IN_IF,T0);
  f_dns(&f,SRC,PROT,53,40000,790,1,na,al,MAC_N1);lapis_parse_frame(f.b,f.b+f.n,&a);
  bpf_map_delete_elem(&dns_q,&a.dns_key);packet(&f,OUT_IF,T0+1);
  result("missing DNS state degrades to unmatched",!why_count(C_DNS,W_PASS_DNS_MATCH),0);
  /* Wrong ID, port, address, type and class never consume the real pending question. */
  for(int variant=0;variant<5;variant++) {
   reset();f_dns(&f,PROT,SRC,40000,53,900,0,na,al,MAC_N3);packet(&f,IN_IF,T0);
   f_dns(&f,variant==2?SRC+1:SRC,PROT,53,variant==1?40001:40000,variant==0?901:900,1,na,al,MAC_N1);
   if(variant==3)p16(f.b,54+al,1);
   if(variant==4)p16(f.b,54+al+2,3);
   packet(&f,OUT_IF,T0+1);CHECK(!why_count(C_DNS,W_PASS_DNS_MATCH));
   f_dns(&f,SRC,PROT,53,40000,900,1,na,al,MAC_N1);packet(&f,OUT_IF,T0+2);CHECK(why_count(C_DNS,W_PASS_DNS_MATCH)==1);
  }
  result("DNS mismatch dimensions preserve correct proof",1,0);
  c=reset();struct skey vk=lapis_tcp_grant_key(SRC,PROT,22);
  f_tcp(&f,PROT,SRC,22,40000,0x12,7000,5001,MAC_N3);packet(&f,IN_IF,T0);
  f_tcp(&f,SRC,PROT,40000,22,0x10,5001,7001,MAC_N1);packet(&f,OUT_IF,T0+1);
  struct verified_ent *ve=bpf_map_lookup_elem(&verified,&vk);CHECK(ve);__u64 original_deadline=ve->exp_ns;
  f_tcp(&f,PROT,SRC,22,40001,0x12,8000,6001,MAC_N3);packet(&f,IN_IF,T0+2);
  f_tcp(&f,SRC,PROT,40001,22,0x10,6001,8001,MAC_N1);packet(&f,OUT_IF,T0+3);
  hk.cport=40001;
  result("second valid handshake creates its own flow",bpf_map_lookup_elem(&tcp_flow,&hk)!=NULL,0);
  result("second flow does not reset source grant",ve->exp_ns==original_deadline,0);
 }
 event_loss_tests();result("all event reservation failures counted",1,baseline);
 if (!baseline) {
  ml_safety_gate_tests();
  result("ML Hard Safety Gate blocks benign 10G TCP/QUIC/DNS M_ATTACK and flapping", 1, 0);
 }
 if (baseline) printf("baseline: %u/%u defects reproduced; no fixes applied (helper emulation only)\n",reproduced,groups);
 else printf("protocol_state_host: %u groups, %u failed assertions (helper emulation only)\n",groups,failures);
 munmap(wire,4096);for(unsigned i=0;i<nm;i++){free(mm[i].keys);free(mm[i].vals);free(mm[i].used);}
 return failures?1:0;
}

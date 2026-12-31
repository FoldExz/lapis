static void put_ops_ingress(__u32 src, __u32 dst, __u16 dport, __u8 proto, __u64 expiry)
{
 struct lapis_ops_block_key k = { .kind = LAPIS_OPS_KIND_INGRESS, .proto = proto, .dport = dport };
 memcpy(k.addr, &src, 4);
 memcpy(k.addr + 4, &dst, 4);
 struct lapis_ops_block_val v = { .expires = { expiry } };
 CHECK(!bpf_map_update_elem(&ops_blocks, &k, &v, BPF_ANY));
}

static void put_ops_manual(__u32 src, const struct manual_block *mb)
{
 struct lapis_ops_block_key k = { .kind = LAPIS_OPS_KIND_MANUAL };
 memcpy(k.addr, &src, 4);
 struct lapis_ops_block_val v = {};
 memcpy(v.expires, mb->expires, sizeof(v.expires));
 CHECK(!bpf_map_update_elem(&ops_blocks, &k, &v, BPF_ANY));
}

static void port_block_tests(void)
{
 struct lapis_cfg *c = reset();
 c->flags |= F_ENFORCE;
 c->flags &= ~(F_CHALLENGE | F_UDP_DEFDROP);
 __u64 expiry = T0 + L_NS;
 put_ops_ingress(SRC, PROT, 443, 6, expiry);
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
 put_ops_ingress(0, PROT, 443, 17, expiry);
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
 put_ops_ingress(0, second, 53, BLOCK_TCP_UDP, expiry);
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
 put_ops_ingress(SRC, second, 0, 17, expiry);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 p16(f.b, 20, 1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 f_icmp(&f, SRC, second, 8, 0, 10, MAC_N1);
 put_ops_ingress(0, second, 0, BLOCK_ICMP_ECHO, expiry);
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
 __u64 shorter = T0 + 1;
 struct lapis_ops_block_ctrl bank = {
  .gate = expiry,
  .count = 2,
  .prefixes = {
   { .src = ip4("192.168.10.0"), .dst = ip4("192.168.30.0"), .src_mask = ip4("255.255.255.0"),
     .dst_mask = ip4("255.255.255.128"), .dport = 443, .proto = 6, .exp_ns = shorter },
   { .src = ip4("192.168.10.0"), .dst = ip4("192.168.30.0"), .src_mask = ip4("255.255.255.0"),
     .dst_mask = ip4("255.255.255.0"), .dport = 443, .proto = 6, .exp_ns = expiry },
  },
 };
 __u32 b0 = LAPIS_OPS_CTRL_BANK0;
 CHECK(!bpf_map_update_elem(&ops_block_ctrl, &b0, &bank, BPF_ANY));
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
 /* Sub-Gate 1A ACL replaces cfg->acl[32] & ingress_multi: install multi-range TCP/UDP rule via 2-slot ACL maps. */
 struct lapis_acl_lpm_v4_key lk = { .prefixlen = 32, .ip4 = second };
 __u64 pfx_bit = 1ULL << 0;
 CHECK(!bpf_map_update_elem(&mock_acl_lpm_v4[0], &lk, &pfx_bit, BPF_ANY));
 acl_lpm_v4_pub[0] = 1;
 __u64 port_bit = 1ULL << 0, proto_bit = 1ULL << 0;
 __u32 pk_443 = LAPIS_ACL_BMP_PORT_OFF + 443;
 CHECK(!bpf_map_update_elem(&acl_bmp_pool, &pk_443, &port_bit, BPF_ANY));
 for (__u32 p = 8000; p <= 8100; p++) {
  __u32 pk = LAPIS_ACL_BMP_PORT_OFF + p;
  CHECK(!bpf_map_update_elem(&acl_bmp_pool, &pk, &port_bit, BPF_ANY));
 }
 __u32 pr6 = LAPIS_ACL_BMP_PROTO_OFF + 6, pr17 = LAPIS_ACL_BMP_PROTO_OFF + 17;
 CHECK(!bpf_map_update_elem(&acl_bmp_pool, &pr6, &proto_bit, BPF_ANY));
 CHECK(!bpf_map_update_elem(&acl_bmp_pool, &pr17, &proto_bit, BPF_ANY));
 struct lapis_ace ace = {
  .acl_id = 1, .rule_idx = 0, .seq = 10, .ext_idx = LAPIS_ACL_EXT_NONE,
  .dst_pfx_req = pfx_bit, .dport_set_req = port_bit, .proto_set_req = proto_bit,
  .action = LAPIS_ACL_ACT_DROP, .ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS,
  .remark_dscp = LAPIS_ACL_DSCP_NONE,
  .l3_proto = LAPIS_L3_IPV4, .match_flags = LAPIS_ACE_F_L3_PROTO,
 };
 __u32 cidx = 0;
 CHECK(!bpf_map_update_elem(&acl_complex_rules, &cidx, &ace, BPF_ANY));
 struct lapis_acl_bind_key bk = {
  .slot = 0, .dir = LAPIS_ACL_DIR_INGRESS, .hook = LAPIS_ACL_HOOK_XDP,
  .stage = LAPIS_ACL_STAGE_PRE_DDOS, .ifindex = OUT_IF,
 };
 struct lapis_acl_bind bv = {
  .acl_id = 1, .complex_off = 0, .ncomplex = 1,
  .def_act = LAPIS_ACL_ACT_PERMIT_INSPECT, .frag_miss_act = LAPIS_ACL_ACT_DROP,
  .flags = LAPIS_ACL_BIND_F_ACTIVE,
 };
 CHECK(!bpf_map_update_elem(&acl_bind_map, &bk, &bv, BPF_ANY));
 f_tcp(&f, SRC, second, 40000, 8100, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 CHECK(packet(&f, IN_IF, T0) == XDP_PASS);
 f_udp(&f, SRC, second, 40000, 8000, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
 f_udp(&f, SRC, second, 40000, 8101, 16, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_PASS);
 f_tcp(&f, SRC, second, 40000, 443, 2, 1, 0, MAC_N1);
 CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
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
	put_ops_manual(source, &rule);
	f_tcp(&f, source, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	f_done(&f, 14 + 20 + 24);
	p16(f.b, 20, 0x2000);
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_UDP, W_DROP_BLOCKED) == 1);
	p16(f.b, 20, 3);
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP && why_count(C_UDP, W_DROP_BLOCKED) == 2);
	rule = (struct manual_block){.expires[C_UDP - C_ICMP] = T0 + L_NS};
	put_ops_manual(source, &rule);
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
 tick_block(ts,c,T0);struct skey bk={.id=SRC,.cls=C_UDP};CHECK(bpf_map_lookup_elem(&blocked,&bk));
 /* A replacement candidate with inherited mass 99 and only one real packet must not be blocked. */
 struct skey innocent={.id=SRC+1,.cls=C_UDP};
 cand_add(ts,((__u64)(C_UDP+1)<<56)|(SRC+1),100,99);
 tick_block(ts,c,T0);CHECK(!bpf_map_lookup_elem(&blocked,&innocent));
 /* Execute the actual async callback chain, not just the synchronous dispatcher. */
 struct tctl *tc=bpf_map_lookup_elem(&timer_ctl,&z);tc->running=1;scheduled=(int (*)(void *,__u32 *,void *))tick_hll3_cb;
 for(int i=0;i<8;i++){CHECK(scheduled!=NULL);int (*fn)(void *,__u32 *,void *)=scheduled;fn(NULL,&z,tc);}
 CHECK(ts->phase==PH_ROTATE);CHECK(event_count>=C_N);
 timer_error=1;tick_rotate_cb(NULL,&z,tc);CHECK(tc->running==0);
 /* Limited zero shares stay closed, and valid low-rate slices use 64-bit timing. */
 struct gcra_p g;gcra_set(&g,5,10);struct slice sl={0};slice_calc(&sl,&g,1024,SHARE_ONE);CHECK(sl.T_ns>0&&sl.tau_ns==0&&!sl.unlimited);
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
 CHECK(tag->ep[1]==1 && pcb_get(1)->off_total==1);
 prepare_old_bank(ts,c);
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
 CHECK(ph_rotate(ts,ncpu_of(c),T0+L_NS)==0);
 CHECK(e->epoch==2 && e->ws_ns==T0+L_NS);
 CHECK(ph_sum(ts,c,T0+10*L_NS)==1); /* far beyond settle_ns */
 CHECK(ph_rotate(ts,ncpu_of(c),T0+2*L_NS)==1 && e->epoch==2);
 struct tctl *tc=bpf_map_lookup_elem(&timer_ctl,&z);tc->running=1;ts->phase=PH_SUM;
 scheduled=(int (*)(void *,__u32 *,void *))tick_sum_cb;timer_delay=0;
 clock_ns=T0+10*L_NS;
 tick_sum_cb(NULL,&z,tc);
 CHECK(ts->phase==PH_SUM && scheduled==(int (*)(void *,__u32 *,void *))tick_sum_cb && timer_delay==GAP_NS);
 lazy_reset(x.bank,x.ep,x.gen_id); CHECK(pk_offered(&x,c)==0);
 window_leave(e,x.bank);
 CHECK(w->active[1]==0 && ph_sum(ts,c,T0+10*L_NS)==0);
 CHECK(ts->off_total==1 && ts->c[C_UDP].off_pkts==1 && ts->valid);
 /* Counter equality alone was insufficient; the delayed writer must be included. */
 struct pctx y={.cls=C_UDP,.now=T0+L_NS,.p={.src=SRC,.len=64}};
 window_enter(e,&y);
 CHECK(y.ep==2 && y.ws==T0+L_NS && y.bank==0);
 lazy_reset(y.bank,y.ep,y.gen_id);pk_offered(&y,c);window_leave(e,y.bank);
 CHECK(ph_rotate(ts,ncpu_of(c),T0+2*L_NS)==0 && ph_sum(ts,c,T0+2*L_NS)==0);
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
	put_ops_manual(blocked_src, &mb);
	f_icmp(&f, blocked_src, PROT, 8, 0, 8, MAC_N1);
	CHECK(packet(&f, OUT_IF, T0 + 7) == XDP_DROP && why_count(C_ICMP, W_DROP_BLOCKED) == 1);
	__u64 k0 = c->secret[0][0] ^ ((__u64)c->seed << 32 | 0x9e3779b9U);
	__u64 k1 = c->secret[0][1] ^ 0xbf58476d1ce4e5b9ULL;
	__u64 h = lapis_keyed_hash64(k0, k1, (__u64)blocked_src);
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
static void bundle_tests(void)
{
	const struct lapis_cfg *cfg = reset();
	struct lapis_gen_bundle *healthy = fixture_bundle(cfg);
	__u32 zero = 0, one = 1;
	struct lapis_gen_bundle *trial = bpf_map_lookup_elem(&cfg_bundles, &one);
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
	CHECK(!bpf_map_update_elem(&blocked, &block, &zombie, BPF_ANY));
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
	CHECK(!bpf_map_update_elem(&blocked, &block, &zombie, BPF_ANY));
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
		else if (fault == 1) bundle->cfg.version++;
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
	CHECK(!bpf_map_update_elem(&blocked, &tcp, &ban, BPF_ANY));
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
	CHECK(!bpf_map_update_elem(&blocked, &gateway, &ban, BPF_ANY));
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
	CHECK(!bpf_map_update_elem(&blocked, &udp, &ban, BPF_ANY));
	CHECK(packet(&f, OUT_IF, T0 + 121 * L_NS + 1) == XDP_DROP);
	struct pc_bank *offered = pcb_get(1);
	CHECK(offered->off_pkts[C_UDP] == 5 && offered->off_ver[C_UDP] == 2 && offered->off_unver[C_UDP] == 3);

	/* Prewarmed monodisperse UDP flood triggers ver_overload without tripping TCP flash crowd. */
	{
		__u32 z_mono[10] = {0, 0, 0, 0, 0, 0, 0, 2048U, 0, 0};
		__u8 vo_udp = 0, aa_udp = 0, vo_tcp = 0, aa_tcp = 0;
		(void)macro_protocol_risk_score(z_mono, MACRO_VER_POOL_THR_DEFAULT, C_UDP, &vo_udp, &aa_udp);
		(void)macro_protocol_risk_score(z_mono, MACRO_VER_POOL_THR_TCP, C_TCP, &vo_tcp, &aa_tcp);
		CHECK(vo_udp == 1U && aa_udp == 1U);
		CHECK(vo_tcp == 0U && aa_tcp == 0U);
	}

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

	/* Non-IPv6 EtherType returns early before entering window; F_DROP_UNSUP is IPv4-protocol-only. */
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

	struct lapis_gen_bundle *b = bpf_map_lookup_elem(&cfg_bundles, &z);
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
	CHECK(!bpf_map_update_elem(&blocked, &blk_k, &blk_v, BPF_ANY));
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
	put_ops_manual(m_src, &mb);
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

static void detect_config_tests(void)
{
	struct lapis_cfg defaults;
	char why[80];
	cfg_defaults(&defaults, OUT_IF, IN_IF, 1);
	CHECK(defaults.version == LAPIS_SCHEMA_VERSION && defaults.detection_mode == DETECT_MODE_TWOTIER &&
	      defaults.macro_eval_mask == (1U << MACRO_ENG_R_PLUS) &&
	      defaults.macro_active_eng == MACRO_ENG_R_PLUS &&
	      defaults.ipv4_frag.T_ns > 0 && defaults.probation_rl.T_ns > 0);
	CHECK(!cfg_check(&defaults, why, sizeof(why)));
	struct lapis_cfg host;
	cfg_defaults(&host, OUT_IF, 0, 2);
	host.topology = TOPOLOGY_HOST;
	CHECK(!cfg_check(&host, why, sizeof(why)));
	host.inside_if = IN_IF;
	CHECK(cfg_check(&host, why, sizeof(why)) == -1);
}
static void twotier_r1_r2_host_tests(void)
{
	/* R1(a): UDP_SECOND promotion sets udp_server without verified_host;
	 * matched DNS and ICMP echo replies do not populate verified_host. */
	struct lapis_cfg *c = reset();
	struct svc_key svc = {.ip = PROT, .port = 9000, .proto = 17};
	CHECK(!cfg_add_service(c, &svc, SVC_SERVER));
	struct frame req, rep;
	__u32 udp_peer = ip4("192.168.10.210");
	f_udp(&req, udp_peer, PROT, 44100, 9000, 32, MAC_N1);
	f_udp(&rep, PROT, udp_peer, 9000, 44100, 32, MAC_N3);
	CHECK(packet(&req, OUT_IF, T0) == XDP_PASS &&
	      packet(&rep, IN_IF,  T0 + 1) == XDP_PASS &&
	      packet(&req, OUT_IF, T0 + 2) == XDP_PASS &&
	      packet(&rep, IN_IF,  T0 + 3) == XDP_PASS);
	struct u5_key ukey = {.remote = udp_peer, .local = PROT, .rport = 44100, .lport = 9000, .proto = 17};
	struct exp_ent *us = bpf_map_lookup_elem(&udp_server, &ukey);
	CHECK(us && (us->exp_ns & HS_ACTIVE_BIT));
	CHECK(bpf_map_lookup_elem(&verified_host, &udp_peer) == NULL);

	__u32 dns_peer = ip4("192.168.10.211");
	unsigned char qname[64];
	int qlen = wire_name(qname, "r1host.example");
	f_dns(&req, PROT, dns_peer, 45100, 53, 0x3344, 0, qname, qlen, MAC_N3);
	f_dns(&rep, dns_peer, PROT, 53, 45100, 0x3344, 1, qname, qlen, MAC_N1);
	CHECK(packet(&req, IN_IF,  T0 + 10) == XDP_PASS &&
	      packet(&rep, OUT_IF, T0 + 11) == XDP_PASS &&
	      why_count(C_DNS, W_PASS_DNS_MATCH) == 1);
	CHECK(bpf_map_lookup_elem(&verified_host, &dns_peer) == NULL);

	__u32 icmp_peer = ip4("192.168.10.212");
	f_icmp(&req, PROT, icmp_peer, 8, 0, 55, MAC_N3);
	f_icmp(&rep, icmp_peer, PROT, 0, 0, 55, MAC_N1);
	CHECK(packet(&req, IN_IF,  T0 + 20) == XDP_PASS &&
	      packet(&rep, OUT_IF, T0 + 21) == XDP_PASS &&
	      why_count(C_ICMP, W_PASS_VERIFIED) == 1);
	CHECK(bpf_map_lookup_elem(&verified_host, &icmp_peer) == NULL);

	/* R1(b) & (c): pk_s2() requires PROOF_STRONG_MASK (PROOF_TCP); weak entries cannot set
	 * host_ver=1, bypass LV_L3 / LV_DNSU during M_ATTACK, or allocate micro_src_obs_{0,1}. */
	c = reset();
	c->detection_mode = DETECT_MODE_TWOTIER;
	CHECK(!cfg_add_service(c, &svc, SVC_SERVER));
	for (__u32 mk = C_ICMP; mk < C_N; mk++) {
		struct mode_s *ms = bpf_map_lookup_elem(&mode_map, &mk);
		CHECK(ms != NULL);
		ms->mode = M_ATTACK;
	}
	__u32 weak_udp = ip4("192.168.10.220"), weak_echo = ip4("192.168.10.221");
	__u32 weak_dns = ip4("192.168.10.222"), strong_tcp = ip4("192.168.10.230");
	__u64 exp_ns = T0 + 60ULL * L_NS;
	CHECK(!bpf_map_update_elem(&verified_host, &weak_udp,
	                           &(struct verified_host_ent){.exp_ns = exp_ns, .proof_mask = 1U << PROOF_UDP}, BPF_ANY));
	CHECK(!bpf_map_update_elem(&verified_host, &weak_echo,
	                           &(struct verified_host_ent){.exp_ns = exp_ns, .proof_mask = 1U << PROOF_ECHO}, BPF_ANY));
	CHECK(!bpf_map_update_elem(&verified_host, &weak_dns,
	                           &(struct verified_host_ent){.exp_ns = exp_ns, .proof_mask = 1U << PROOF_DNS}, BPF_ANY));
	CHECK(!bpf_map_update_elem(&verified_host, &strong_tcp,
	                           &(struct verified_host_ent){.exp_ns = exp_ns, .proof_mask = PROOF_STRONG_MASK}, BPF_ANY));

	struct pctx x_weak = {.p = {.src = weak_udp, .dst = PROT}, .now = T0 + 100, .cls = C_ICMP, .gen_id = 1};
	CHECK(!pk_s2(&x_weak, c) && x_weak.host_ver == 0);
	x_weak.p.src = weak_echo; x_weak.cls = C_UDP;
	CHECK(!pk_s2(&x_weak, c) && x_weak.host_ver == 0);
	x_weak.p.src = weak_dns; x_weak.cls = C_DNS;
	CHECK(!pk_s2(&x_weak, c) && x_weak.host_ver == 0);
	struct pctx x_strong = {.p = {.src = strong_tcp, .dst = PROT}, .now = T0 + 100, .cls = C_UDP, .gen_id = 1};
	CHECK(!pk_s2(&x_strong, c) && x_strong.host_ver == 1);

	/* Exhaust LV_L3[C_ICMP], LV_L3[C_UDP], LV_DNSU and verify weak entries drop while PROOF_TCP passes. */
	__u32 pools[3] = {C_ICMP * LV_N + LV_L3, C_UDP * LV_N + LV_L3, C_DNS * LV_N + LV_DNSU};
	for (int p = 0; p < 3; p++) {
		struct slice *s = bpf_map_lookup_percpu_elem(&glob_bud, &pools[p], cpu);
		CHECK(s != NULL);
		s->tat = T0 + s->tau_ns + 10ULL * L_NS;
	}
	f_icmp(&req, weak_udp, PROT, 8, 0, 701, MAC_N1);
	CHECK(packet(&req, OUT_IF, T0 + 200) == XDP_DROP && why_count(C_ICMP, W_DROP_L3) == 1);
	f_udp(&req, weak_echo, PROT, 52001, 9000, 32, MAC_N1);
	CHECK(packet(&req, OUT_IF, T0 + 201) == XDP_DROP && why_count(C_UDP, W_DROP_L3) == 1);
	f_dns(&req, weak_dns, PROT, 53, 53001, 0x7777, 1, qname, qlen, MAC_N1);
	CHECK(packet(&req, OUT_IF, T0 + 202) == XDP_DROP && why_count(C_DNS, W_DROP_DNS_UNM) == 1);
	CHECK(bpf_map_lookup_elem(&micro_src_obs_0, &weak_udp) == NULL &&
	      bpf_map_lookup_elem(&micro_src_obs_1, &weak_udp) == NULL &&
	      bpf_map_lookup_elem(&micro_src_obs_0, &weak_echo) == NULL &&
	      bpf_map_lookup_elem(&micro_src_obs_1, &weak_echo) == NULL &&
	      bpf_map_lookup_elem(&micro_src_obs_0, &weak_dns) == NULL &&
	      bpf_map_lookup_elem(&micro_src_obs_1, &weak_dns) == NULL);

	f_icmp(&req, strong_tcp, PROT, 8, 0, 702, MAC_N1);
	CHECK(packet(&req, OUT_IF, T0 + 203) == XDP_PASS);
	f_udp(&req, strong_tcp, PROT, 54001, 9000, 32, MAC_N1);
	CHECK(packet(&req, OUT_IF, T0 + 204) == XDP_PASS);
	f_dns(&req, strong_tcp, PROT, 53, 55001, 0x8888, 1, qname, qlen, MAC_N1);
	CHECK(packet(&req, OUT_IF, T0 + 205) == XDP_DROP);

	/* R2: C_TCP X_HS_FAIL cohort floor T >= 16 && N >= 16 */
	__u32 raw10[10] = {}, pool_tot = 0;
	__u16 sz_q14[8] = {};
	__u64 r_pps = 0;
	struct macro_obs obs_warmup = {
		.cls = C_TCP, .dt_ns = L_NS, .off_pkts = 16ULL, .off_struct_ok = 16ULL,
		.off_ver_pre = 10ULL, .rev_synack_tx = 16ULL, .hs_ack_matched = 6ULL,
		.l3_rate = 1000ULL, .floor_pps = 500ULL, .valid = 1, .szh = {16}, .sub_unv = {6},
	};
	macro_extract_shared10(&obs_warmup, raw10, sz_q14, &r_pps, &pool_tot);
	CHECK(raw10[2] == 0U);

	struct macro_obs obs_flood = obs_warmup;
	obs_flood.off_ver_pre = 0ULL;
	obs_flood.hs_ack_matched = 0ULL;
	obs_flood.sub_unv[0] = 16ULL;
	macro_extract_shared10(&obs_flood, raw10, sz_q14, &r_pps, &pool_tot);
	CHECK(raw10[2] == 16384U);
}

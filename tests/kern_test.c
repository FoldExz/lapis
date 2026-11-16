/* Kernel tests: the real verifier + BPF_PROG_TEST_RUN. Needs root. Usage: kern_test build/lapis.test.bpf.o */
#include "kt.h"
#include "lapis_prim.h"
#define T0 (100ULL * L_NS)
#define PROT ip4("192.168.20.3")
#define S(n) ip4("192.168.10." #n)
#define XDP_DROP_ 1
#define XDP_PASS_ 2
static const char *OBJ;
static const unsigned char MAC_X[6] = { 2, 9, 9, 9, 9, 9 };

static int count_map(int fd, unsigned ksz)
{
	unsigned char *k = calloc(1, ksz), *n = calloc(1, ksz); int c = 0, have = 0;
	if (!k || !n) { free(k); free(n); return -1; }
	while (!bpf_map_get_next_key(fd, have ? k : NULL, n)) { memcpy(k, n, ksz); have = 1; c++; }
	free(k); free(n);
	return c;
}

/* ---------------------------------------------------------------- parser parity */
static void t_parser(void)
{
	printf("[parser parity: kernel t_parse vs host lapis_parse_frame]\n");
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f[40]; int nf = 0;
	unsigned char nm[300], nm2[300]; int nl = wire_name(nm, "WwW.Amp.Lab.TEST");
	char longname[200]; memset(longname, 'a', 60); longname[60] = '.'; memset(longname + 61, 'b', 60); longname[121] = '.';
	memset(longname + 122, 'c', 60); longname[182] = 0; int nl2 = wire_name(nm2, longname);
	f_tcp(&f[nf++], S(100), PROT, 40000, 80, 0x02, 1, 0, MAC_N1);
	f_tcp(&f[nf++], S(100), PROT, 40000, 80, 0x12, 1, 2, MAC_N1);
	f_tcp(&f[nf++], S(100), PROT, 40000, 80, 0x00, 1, 2, MAC_N1);
	f_udp(&f[nf++], S(100), PROT, 40000, 9000, 100, MAC_N1);
	f_udp(&f[nf++], S(100), PROT, 40000, 53, 0, MAC_N1);
	f_dns(&f[nf++], S(100), PROT, 40000, 53, 77, 0, nm, nl, MAC_N1);
	f_dns(&f[nf++], ip4("198.18.0.2"), PROT, 53, 45000, 77, 1, nm, nl, MAC_N1);
	f_dns(&f[nf++], ip4("198.18.0.2"), PROT, 53, 45000, 77, 1, nm2, nl2, MAC_N1);
	f_dns(&f[nf++], ip4("198.18.0.2"), PROT, 53, 45000, 77, 1, (const unsigned char[]){ 0xC0, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0 }, 10, MAC_N1);
	f_icmp(&f[nf++], S(100), PROT, 8, 0, 7, MAC_N1);
	f_icmp(&f[nf++], S(100), PROT, 3, 4, 7, MAC_N1);
	f_arp(&f[nf++], 1, MAC_N1, MAC_N1, S(100), ip4("192.168.10.2"));
	f_arp(&f[nf++], 2, MAC_N1, MAC_X, 0, ip4("192.168.10.2"));
	f_udp(&f[nf], S(100), PROT, 1, 2, 0, MAC_N1); f[nf].b[12] = 0x86; f[nf].b[13] = 0xdd; nf++;                 /* IPv6 ethertype */
	f_udp(&f[nf], S(100), PROT, 1, 2, 10, MAC_N1); f[nf].b[14] = 0x42; nf++;                                  /* IPv4 version 4 / ihl 2 */
	f_udp(&f[nf], S(100), PROT, 1, 2, 10, MAC_N1); f[nf].b[14 + 6] = 0x00; f[nf].b[14 + 7] = 0xb9; nf++;       /* non-first fragment */
	f_udp(&f[nf], S(100), PROT, 1, 2, 10, MAC_N1); f[nf].b[14 + 6] = 0x20; nf++;                              /* first fragment (MF) */
	f_udp(&f[nf], S(100), PROT, 40000, 9000, 100, MAC_N1); f[nf].b[14 + 20 + 4] = 0xff; nf++;                 /* UDP length > IP */
	/* VLAN and QinQ */
	{
		struct frame t; f_tcp(&t, S(100), PROT, 4, 80, 2, 1, 0, MAC_N1);
		f[nf] = t; memmove(f[nf].b + 18, t.b + 14, t.n - 14); f[nf].b[12] = 0x81; f[nf].b[13] = 0; f[nf].b[14] = 0; f[nf].b[15] = 5;
		f[nf].b[16] = 0x08; f[nf].b[17] = 0; f[nf].n = t.n + 4; nf++;
		f[nf] = t; memmove(f[nf].b + 22, t.b + 14, t.n - 14); f[nf].b[12] = 0x88; f[nf].b[13] = 0xa8; f[nf].b[14] = 0; f[nf].b[15] = 6;
		f[nf].b[16] = 0x81; f[nf].b[17] = 0; f[nf].b[18] = 0; f[nf].b[19] = 7; f[nf].b[20] = 0x08; f[nf].b[21] = 0; f[nf].n = t.n + 8; nf++;
	}
	int mism = 0, tested = 0;
	for (int i = 0; i < nf; i++)
		for (int len = 14; len <= f[i].n; len++) {
			struct frame t = f[i]; t.n = len;
			struct pkt host; int hr = lapis_parse_frame(t.b, t.b + len, &host);
			run_prog(e, "t_parse", &t);
			struct test_io io; __u32 z = 0; bpf_map_lookup_elem(e->m_io, &z, &io);
			tested++;
			if (io.code != hr || (hr > 0 && memcmp(&io.p, &host, sizeof(host)))) { mism++; if (mism < 4) printf("  mismatch frame %d len %d host=%d kern=%d\n", i, len, hr, io.code); }
		}
	CHECK(mism == 0, "%d parser mismatches of %d runs", mism, tested);
	printf("  %d frame/truncation runs\n", tested);
	/* spot checks on the parsed content */
	struct pkt p; lapis_parse_frame(f[6].b, f[6].b + f[6].n, &p);
	CHECK(p.dns_ok && p.qcomplete && p.qfp && p.dnsid == 77 && p.sport == 53, "dns response parse");
	struct pkt q; lapis_parse_frame(f[5].b, f[5].b + f[5].n, &q);
	CHECK(q.qfp == p.qfp, "case-insensitive fingerprint: query 'WwW.Amp...' == response 'www.amp...'? (query used mixed case)");
	struct pkt l; lapis_parse_frame(f[7].b, f[7].b + f[7].n, &l);
	CHECK(l.dns_ok && !l.qcomplete && !l.qfp, "long qname => partial metadata, not a verdict");
	env_free(e);
}

/* ---------------------------------------------------------------- S1 */
static void t_s1(void)
{
	printf("[S1 sanity and anti-spoofing]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f; __u64 t = T0;
	f_udp(&f, ip4("192.168.20.9"), PROT, 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_UDP, W_DROP_SPOOF) == 1, "protected prefix as outside source");
	f_udp(&f, ip4("127.0.0.1"), PROT, 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_UDP, W_DROP_BOGON) == 1, "loopback source");
	f_udp(&f, ip4("10.1.2.3"), PROT, 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_UDP, W_DROP_BOGON) == 2, "RFC1918 source outside lab allow-list");
	f_udp(&f, ip4("224.0.0.9"), PROT, 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_UDP, W_DROP_BOGON) == 3, "multicast source");
	/* G1: 198.18.0.0/24 is special-purpose (RFC 6890) but the lab reflectors live there */
	f_udp(&f, ip4("198.18.0.7"), PROT, 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_UDP, W_DROP_BOGON) == 3, "G1: lab allow-list admits 198.18.0.0/24");
	f_udp(&f, ip4("198.19.0.7"), PROT, 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_, "198.19/16 is NOT in the allow-list");
	f_tcp(&f, S(100), PROT, 4000, 80, 0x00, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_TCP, W_DROP_FLAGS) == 1, "TCP NULL");
	f_tcp(&f, S(100), PROT, 4000, 80, 0x03, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_TCP, W_DROP_FLAGS) == 2, "TCP SYN+FIN");
	f_tcp(&f, S(100), PROT, 4000, 80, 0x06, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_TCP, W_DROP_FLAGS) == 3, "TCP SYN+RST");
	f_icmp(&f, S(100), PROT, 5, 0, 1, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_ICMP, W_DROP_ICMPT) == 1, "ICMP redirect from outside");
	f_arp(&f, 1, MAC_N1, MAC_X, S(100), ip4("192.168.10.2"));
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_ARP, W_DROP_SPOOF) == 1, "ARP frame MAC != SHA (DAI check)");
	f_arp(&f, 1, MAC_N1, MAC_N1, S(100), ip4("192.168.10.77"));
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_N, W_OUT_OF_SCOPE) == 1, "ARP for another host is out of scope");
	f_udp(&f, S(100), PROT, 1000, 9000, 10, MAC_N1); f.b[12] = 0x86; f.b[13] = 0xdd;
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_N, W_UNSUPPORTED) == 1, "IPv6 is counted, never labelled normal");
	f_udp(&f, S(100), PROT, 1000, 9000, 10, MAC_N1); f.n = 30;
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_N, W_DROP_MALFORMED) == 1, "truncated IPv4 dropped on ingress");
	f_udp(&f, S(100), ip4("192.168.20.99"), 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_N, W_OUT_OF_SCOPE) == 2, "other destinations untouched");
	env_free(e);
}

/* ---------------------------------------------------------------- budgets / observe */
static void t_budget(void)
{
	printf("[S4 GCRA budgets, observe mode]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f; int pass = 0;
	f_icmp(&f, S(100), PROT, 8, 0, 1, MAC_N1);
	for (int i = 0; i < 30; i++) pass += run(e, &f, OUT_IF, T0) == XDP_PASS_;
	CHECK(pass == 20 && why(e, C_ICMP, W_DROP_L1) == 10, "L1 unverified burst 20: pass=%d L1=%llu", pass, why(e, C_ICMP, W_DROP_L1));
	pass = 0;
	for (int i = 0; i < 15; i++) pass += run(e, &f, OUT_IF, T0 + L_NS) == XDP_PASS_;
	CHECK(pass == 10, "10 pps sustained: %d", pass);
	/* L2: prefix aggregate. 30 sources of one /24, each 10 packets: L1u never triggers, L2 (burst 200) does */
	struct env *e2 = env_new(OBJ, 0, 0);
	int p2 = 0;
	for (int s = 1; s <= 30; s++)
		for (int i = 0; i < 10; i++) { struct frame g; char a[32]; snprintf(a, sizeof a, "192.168.10.%d", 100 + s); f_icmp(&g, ip4(a), PROT, 8, 0, 1, MAC_N1); p2 += run(e2, &g, OUT_IF, T0) == XDP_PASS_; }
	CHECK(p2 == 200 && why(e2, C_ICMP, W_DROP_L2) == 100, "L2 per-/24: pass=%d L2=%llu", p2, why(e2, C_ICMP, W_DROP_L2));
	env_free(e2);
	/* L3 pool: 60 /24s? use many prefixes: 100 sources in different /24 (outside prefix mask only matches /24 .10.x, so use allow-list prefix) */
	/* observe mode: counters move, nothing is dropped */
	struct env *o = env_new(OBJ, 0, F_ENFORCE);
	pass = 0;
	f_icmp(&f, S(100), PROT, 8, 0, 1, MAC_N1);
	for (int i = 0; i < 30; i++) pass += run(o, &f, OUT_IF, T0) == XDP_PASS_;
	CHECK(pass == 30 && why(o, C_ICMP, W_DROP_L1) == 10, "observe: all PASS (%d) but 10 would-be L1 drops counted (%llu)", pass, why(o, C_ICMP, W_DROP_L1));
	env_free(o); env_free(e);
}

/* ---------------------------------------------------------------- TCP */
static void t_tcp(void)
{
	printf("[TCP passive handshake tracker]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	f_tcp(&f, S(100), PROT, 40000, 80, 0x02, 5000, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "SYN passes through the unverified budget");
	struct pc_bank b = pcb_sum(e, 1);
	CHECK(b.try_[C_TCP] == 1 && b.ok_[C_TCP] == 0, "syn_new counted pre-action");
	f_tcp(&f, PROT, S(100), 80, 40000, 0x12, 7000, 5001, MAC_N3);
	CHECK(run(e, &f, IN_IF, T0 + 1000) == XDP_PASS_ && count_map(e->m_hs, sizeof(struct hs_key)) == 1, "SYN-ACK from server creates exactly one tracker entry");
	CHECK(run(e, &f, IN_IF, T0 + 2000) == XDP_PASS_ && count_map(e->m_hs, sizeof(struct hs_key)) == 1, "SYN-ACK retransmit does not duplicate");
	f_tcp(&f, S(100), PROT, 40000, 80, 0x10, 5001, 7000, MAC_N1);               /* wrong ack */
	run(e, &f, OUT_IF, T0 + 3000);
	CHECK(count_map(e->m_verified, sizeof(struct skey)) == 0, "ACK with wrong number does not verify");
	f_tcp(&f, S(100), PROT, 40000, 80, 0x10, 5001, 7001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 4000) == XDP_PASS_, "matching ACK passes");
	struct skey k = { .id = S(100), .cls = C_TCP, .pad = 80 }; struct verified_ent v;
	CHECK(!bpf_map_lookup_elem(e->m_verified, &k, &v) && v.exp_ns == T0 + 4000 + (__u64)e->cfg.ttl_ver_s * L_NS, "source VERIFIED for ttl_ver");
	CHECK(!memcmp(v.mac, MAC_N1, 6), "verified entry remembers the frame MAC");
	b = pcb_sum(e, 1);
	CHECK(b.ok_[C_TCP] == 1, "hs_done is passive only");
	CHECK(count_map(e->m_hs, sizeof(struct hs_key)) == 0, "tracker entry consumed");
	__u64 m = ((__u64)MAC_N1[0] << 40) | ((__u64)MAC_N1[1] << 32) | ((__u64)MAC_N1[2] << 24) | ((__u64)MAC_N1[3] << 16) | ((__u64)MAC_N1[4] << 8) | MAC_N1[5];
	struct arp_ent ae; CHECK(!bpf_map_lookup_elem(e->m_arp, &m, &ae) && ae.known_until > T0, "MAC marked known for the ARP guard");
	/* verified sources: L1v budget (2000 pps burst 4000) not L1u (50/100), bypass L2/L3 */
	int pass = 0; f_tcp(&f, S(100), PROT, 40000, 80, 0x18, 5001, 7001, MAC_N1);
	for (int i = 0; i < 1500; i++) pass += run(e, &f, OUT_IF, T0 + 5000) == XDP_PASS_;
	CHECK(pass == 1500, "verified source keeps its capacity (%d/1500)", pass);
	CHECK(why(e, C_TCP, W_PASS_VERIFIED) >= 1500, "W_PASS_VERIFIED counted");
	/* unverified source competing: only burst 100 */
	pass = 0; f_tcp(&f, S(101), PROT, 40001, 80, 0x02, 1, 0, MAC_N1);
	for (int i = 0; i < 300; i++) pass += run(e, &f, OUT_IF, T0 + 6000) == XDP_PASS_;
	CHECK(pass == 100, "unverified SYN source limited to burst 100 (%d)", pass);
	/* verified source is not fed to Space-Saving, the unverified one is */
	struct ss_bank *sb = calloc(e->ncpu, sizeof(*sb)); __u32 bk = 1; bpf_map_lookup_elem(e->m_ss, &bk, sb);
	unsigned long long vcount = 0, ucount = 0;
	for (int c = 0; c < e->ncpu; c++) for (int i = 0; i < SS_SETS * SS_WAYS; i++) {
		if (sb[c].e[i].key == (((__u64)(C_TCP + 1) << 56) | S(100))) vcount += sb[c].e[i].cnt;
		if (sb[c].e[i].key == (((__u64)(C_TCP + 1) << 56) | S(101))) ucount += sb[c].e[i].cnt;
	}
	CHECK(ucount == 300 && vcount == 3, "Space-Saving counts only unverified offered packets, pre-budget: unv=%llu, ver=%llu (the 3 packets before verification)", ucount, vcount);
	free(sb); env_free(e);
}

/* ---------------------------------------------------------------- DNS */
static void t_dns(void)
{
	printf("[DNS reflection guard]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	unsigned char nm[300]; int nl = wire_name(nm, "a.amp.lab.test");
	__u32 refl = ip4("198.18.0.2");
	f_dns(&f, PROT, refl, 45000, 53, 0x1234, 0, nm, nl, MAC_N3);
	CHECK(run(e, &f, IN_IF, T0) == XDP_PASS_ && count_map(e->m_dnsq, sizeof(struct dnsq_key)) == 1, "outgoing query recorded");
	f_dns(&f, refl, PROT, 53, 45000, 0x1234, 1, nm, nl, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 1000) == XDP_PASS_ && why(e, C_DNS, W_PASS_DNS_MATCH) == 1, "MATCH passes");
	struct pc_bank b = pcb_sum(e, 1); CHECK(b.try_[C_DNS] == 1 && b.ok_[C_DNS] == 1, "verif counters");
	CHECK(run(e, &f, OUT_IF, T0 + 2000) == XDP_PASS_ && why(e, C_DNS, W_PASS_DNS_MATCH) == 1, "duplicate answer uses unverified budget, no repeated MATCH");
	struct env *pool = env_new(OBJ, 0, 0); /* independent capacity case, including L1 */
	f_dns(&f, refl, PROT, 53, 45000, 0x9999, 1, nm, nl, MAC_N1);
	int pass = 0; for (int i = 0; i < 60; i++) pass += run(pool, &f, OUT_IF, T0 + 3000) == XDP_PASS_;
	CHECK(pass == 40 && why(pool, C_DNS, W_DROP_DNS_UNM) == 20, "UNMATCHED limited by the dns_unm pool: pass=%d unm=%llu", pass, why(pool, C_DNS, W_DROP_DNS_UNM));
	env_free(pool);
	unsigned char other[300]; int ol = wire_name(other, "b.amp.lab.test");
	f_dns(&f, refl, PROT, 53, 45000, 0x1234, 1, other, ol, MAC_N1);
	unsigned long long before = why(e, C_DNS, W_DROP_DNS_UNM);
	run(e, &f, OUT_IF, T0 + 4000);
	CHECK(why(e, C_DNS, W_PASS_DNS_MATCH) == 1 && why(e, C_DNS, W_DROP_DNS_UNM) >= before, "same id but different question is not a MATCH");
	/* A question beyond the parser bound uses UNMATCHED, never a partial exemption. */
	char ln[200]; memset(ln, 'a', 60); ln[60] = '.'; memset(ln + 61, 'b', 60); ln[121] = '.'; memset(ln + 122, 'c', 60); ln[182] = 0;
	unsigned char lw[300]; int ll = wire_name(lw, ln);
	__u32 refl2 = ip4("198.18.0.3");
	f_dns(&f, PROT, refl2, 45001, 53, 0x2222, 0, lw, ll, MAC_N3); run(e, &f, IN_IF, T0 + 5000);
	f_dns(&f, refl2, PROT, 53, 45001, 0x2222, 1, lw, ll, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 6000) == XDP_PASS_ && why(e, C_DNS, W_PASS_DNS_MATCH) == 1, "long qname uses UNMATCHED budget, not a MATCH");
	/* G13: a long qname with NO transaction must still be UNMATCHED (spec 7.1 would make it PARTIAL = bypass) */
	struct env *g = env_new(OBJ, 0, 0);
	f_dns(&f, refl, PROT, 53, 46000, 0x7777, 1, lw, ll, MAC_N1);
	pass = 0; for (int i = 0; i < 60; i++) pass += run(g, &f, OUT_IF, T0) == XDP_PASS_;
	CHECK(pass == 40 && why(g, C_DNS, W_DROP_DNS_UNM) == 20, "G13: forged long-qname responses are UNMATCHED (pass=%d)", pass);
	env_free(g);
	/* expiry */
	f_dns(&f, refl, PROT, 53, 45000, 0x1234, 1, nm, nl, MAC_N1);
	unsigned long long m0 = why(e, C_DNS, W_PASS_DNS_MATCH);
	run(e, &f, OUT_IF, T0 + 10 * L_NS);
	CHECK(why(e, C_DNS, W_PASS_DNS_MATCH) == m0, "answer after the 5 s transaction lifetime is UNMATCHED");
	/* a non-response from sport 53 */
	f_udp(&f, refl, PROT, 53, 45000, 30, MAC_N1);
	run(e, &f, OUT_IF, T0 + 11 * L_NS);
	CHECK(why(e, C_DNS, W_PASS_DNS_MATCH) == m0, "garbage from port 53 is not a MATCH");
	env_free(e);
}

/* ---------------------------------------------------------------- UDP */
static void t_udp(void)
{
	printf("[UDP guard]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	f_udp(&f, S(100), PROT, 40000, 7777, 50, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_DROP_ && why(e, C_UDP, W_DROP_GUARD) == 1, "unregistered UDP port dropped before it costs the host an ICMP unreachable");
	f_udp(&f, S(100), PROT, 40000, 9000, 50, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "registered service passes");
	/* reflection port without association */
	f_udp(&f, S(100), PROT, 123, 9000, 50, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_DROP_ && why(e, C_UDP, W_DROP_GUARD) == 2, "source port 123 without an outgoing request is dropped");
	/* G14: poke a service once so that its reply 'pairs' the attacker's own flood */
	f_udp(&f, PROT, S(100), 9000, 123, 50, MAC_N3);
	CHECK(run(e, &f, IN_IF, T0 + 10) == XDP_PASS_, "service reply to the attacker passes (reverse path)");
	CHECK(count_map(e->m_assoc, sizeof(struct u5_key)) == 0, "G14: a reply from a registered service port creates NO association");
	f_udp(&f, S(100), PROT, 123, 9000, 50, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 20) == XDP_DROP_, "G14: reflection-port flood still dropped after the poke");
	/* genuine client request: host sends from an ephemeral port */
	f_udp(&f, PROT, ip4("198.18.0.9"), 40123, 123, 48, MAC_N3);
	run(e, &f, IN_IF, T0 + 30);
	CHECK(count_map(e->m_assoc, sizeof(struct u5_key)) == 1, "request from an ephemeral port creates an association");
	f_udp(&f, ip4("198.18.0.9"), PROT, 123, 40123, 48, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 40) == XDP_PASS_, "paired reflection-port answer passes");
	f_udp(&f, ip4("198.18.0.10"), PROT, 123, 40123, 48, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 50) == XDP_DROP_, "another server answering on the same ports is not paired");
	struct pc_bank b = pcb_sum(e, 1); CHECK(b.ok_[C_UDP] == 1 && b.try_[C_UDP] >= 4, "client-mode verification counters (%llu/%llu)", (unsigned long long)b.ok_[C_UDP], (unsigned long long)b.try_[C_UDP]);
	/* fragments */
	struct frame fr; f_eth(&fr, MAC_N2, MAC_N1, 0x0800); int o = f_ip(&fr, 14, S(100), PROT, 17, 0x00b9); (void)o; f_done(&fr, 14 + 20 + 40);
	CHECK(run(e, &fr, OUT_IF, T0 + 60) == XDP_PASS_, "non-first fragment passes while UDP/DNS are not under attack");
	struct mode_s m = { .mode = M_ATTACK }; __u32 u = C_UDP; bpf_map_update_elem(e->m_mode, &u, &m, BPF_ANY);
	CHECK(run(e, &fr, OUT_IF, T0 + 70) == XDP_DROP_ && why(e, C_UDP, W_DROP_FRAG) == 1, "non-first fragment dropped in ATTACK mode");
	env_free(e);
}

/* ---------------------------------------------------------------- ICMP */
static void t_icmp(void)
{
	printf("[ICMP guard]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	f_icmp(&f, PROT, S(100), 8, 0, 7, MAC_N3);
	run(e, &f, IN_IF, T0);
	f_icmp(&f, S(100), PROT, 0, 0, 7, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 100) == XDP_PASS_ && why(e, C_ICMP, W_PASS_VERIFIED) == 1, "paired echo reply is verified");
	f_icmp(&f, S(100), PROT, 0, 0, 8, MAC_N1);
	int pass = 0; for (int i = 0; i < 150; i++) pass += run(e, &f, OUT_IF, T0 + 200) == XDP_PASS_;
	CHECK(pass <= 100 && why(e, C_ICMP, W_DROP_GUARD) >= 50, "unpaired replies share a small pool: pass=%d", pass);
	struct env *g = env_new(OBJ, 0, 0); int p3 = 0;
	for (int i = 0; i < 250; i++) { char a[32]; snprintf(a, sizeof a, "192.168.10.%d", 1 + i % 250); f_icmp(&f, ip4(a), PROT, 11, 0, 1, MAC_N1); p3 += run(g, &f, OUT_IF, T0) == XDP_PASS_; }
	CHECK(p3 <= 200, "ICMP errors have their own budget: pass=%d", p3);
	f_icmp(&f, S(77), PROT, 3, 4, 1, MAC_N1);
	CHECK(run(g, &f, OUT_IF, T0) == XDP_PASS_, "RFC 1191: type 3 code 4 survives an exhausted error budget (only L4 applies)");
	f_icmp(&f, S(78), PROT, 3, 1, 1, MAC_N1);
	CHECK(run(g, &f, OUT_IF, T0) == XDP_DROP_, "other type 3 codes do not");
	env_free(g); env_free(e);
}

/* ---------------------------------------------------------------- ARP */
static void t_arp(void)
{
	printf("[ARP guard]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f; __u32 gw = ip4("192.168.10.2");
	/* make MAC_N1 known through a real handshake */
	f_tcp(&f, S(100), PROT, 40000, 80, 0x02, 5000, 0, MAC_N1); run(e, &f, OUT_IF, T0);
	f_tcp(&f, PROT, S(100), 80, 40000, 0x12, 7000, 5001, MAC_N3); run(e, &f, IN_IF, T0 + 1);
	f_tcp(&f, S(100), PROT, 40000, 80, 0x10, 5001, 7001, MAC_N1); run(e, &f, OUT_IF, T0 + 2);
	int pass = 0; f_arp(&f, 1, MAC_N1, MAC_N1, S(100), gw);
	for (int i = 0; i < 40; i++) pass += run(e, &f, OUT_IF, T0 + 1000) == XDP_PASS_;
	CHECK(pass == 15, "known MAC: 15 pps burst 15 (Cisco DAI default): %d", pass);
	pass = 0; f_arp(&f, 1, MAC_X, MAC_X, S(150), gw);
	for (int i = 0; i < 80; i++) pass += run(e, &f, OUT_IF, T0 + 1000) == XDP_PASS_;
	CHECK(pass == 40 && why(e, C_ARP, W_DROP_L3) == 40, "unknown MACs share the small pool (burst 40): %d", pass);
	pass = 0; f_arp(&f, 2, MAC_N1, MAC_N1, S(100), gw);                /* unsolicited replies use the pool even for a known MAC */
	for (int i = 0; i < 5; i++) pass += run(e, &f, OUT_IF, T0 + 1000) == XDP_PASS_;
	CHECK(pass == 0, "pool exhausted: unsolicited reply from known MAC does not bypass it");
	f_arp(&f, 1, MAC_N1, MAC_N1, 0, gw);
	run(e, &f, OUT_IF, T0 + 20 * L_NS);
	CHECK(why(e, C_ARP, W_DROP_SPOOF) == 0, "ARP probe (spa 0.0.0.0, RFC 5227) is budgeted, not banned");
	env_free(e);
}

/* ---------------------------------------------------------------- blocked / probation */
static void t_block(void)
{
	printf("[blocklist, probation]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	struct skey k = { .id = S(120), .cls = C_UDP }; struct blocked_ent b = { .exp_ns = T0 + 10 * L_NS, .strikes = 1, .ttl_s = 10 };
	bpf_map_update_elem(e->m_blocked, &k, &b, BPF_ANY);
	f_udp(&f, S(120), PROT, 5000, 9000, 100, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_DROP_ && why(e, C_UDP, W_DROP_BLOCKED) == 1, "BLOCKED source dropped");
	struct pc_bank pb = pcb_sum(e, 1);
	CHECK(pb.off_pkts[C_UDP] == 1 && pb.off_unver[C_UDP] == 1, "blocked packet still counted as offered and unverified (pre-action features)");
	int pass = 0; for (int i = 0; i < 200; i++) pass += run(e, &f, OUT_IF, T0 + 11 * L_NS) == XDP_PASS_;
	CHECK(pass == 20, "probation halves the unverified rate (burst 40 -> %d)", pass);
	struct env *g = env_new(OBJ, 0, 0); pass = 0;
	for (int i = 0; i < 200; i++) pass += run(g, &f, OUT_IF, T0 + 11 * L_NS) == XDP_PASS_;
	CHECK(pass == 40, "control without a block entry: %d", pass);
	env_free(g); env_free(e);
}

/* ---------------------------------------------------------------- epoch banks */
static void t_banks(void)
{
	printf("[epoch banks, lazy reset, per-bank tags (G11)]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f; f_icmp(&f, S(100), PROT, 8, 0, 1, MAC_N1);
	for (int i = 0; i < 10; i++) run(e, &f, OUT_IF, T0 + i);
	struct pc_bank b1 = pcb_sum(e, 1);
	CHECK(b1.off_total == 10 && b1.off_pkts[C_ICMP] == 10, "epoch 1 writes bank 1");
	env_epoch(e, 2, T0 + L_NS);
	for (int i = 0; i < 5; i++) run(e, &f, OUT_IF, T0 + L_NS + i);
	struct pc_bank b0 = pcb_sum(e, 0); b1 = pcb_sum(e, 1);
	CHECK(b0.off_total == 5, "epoch 2 writes bank 0 after zeroing it (%llu)", (unsigned long long)b0.off_total);
	CHECK(b1.off_total == 10, "old bank intact after this CPU already processed packets of the NEW epoch: %llu", (unsigned long long)b1.off_total);
	struct bank_tag *t = calloc(e->ncpu, sizeof(*t)); __u32 z = 0; bpf_map_lookup_elem(e->m_btag, &z, t);
	CHECK(t[0].ep[1] == 1 && t[0].ep[0] == 2, "tags say bank1=epoch1 bank0=epoch2 (a cpu_ep scheme would only say 2): %u/%u", t[0].ep[1], t[0].ep[0]);
	free(t);
	env_epoch(e, 3, T0 + 2 * L_NS);
	for (int i = 0; i < 3; i++) run(e, &f, OUT_IF, T0 + 2 * L_NS + i);
	b1 = pcb_sum(e, 1); CHECK(b1.off_total == 3, "epoch 3 reuses bank 1 from zero (%llu)", (unsigned long long)b1.off_total);
	/* conservation: sum of class counters == off_total */
	struct frame g; f_udp(&g, S(101), PROT, 4000, 9000, 20, MAC_N1); run(e, &g, OUT_IF, T0 + 2 * L_NS + 10);
	f_tcp(&g, S(102), PROT, 4000, 80, 2, 1, 0, MAC_N1); run(e, &g, OUT_IF, T0 + 2 * L_NS + 11);
	b1 = pcb_sum(e, 1); unsigned long long sum = 0; for (int k = 0; k < C_N; k++) sum += b1.off_pkts[k];
	CHECK(sum == b1.off_total, "conservation %llu == %llu", sum, (unsigned long long)b1.off_total);
	/* HLL registers received data */
	struct hll_reg *h = calloc(e->ncpu, sizeof(*h)); __u32 hk = 1 * C_N + C_ICMP; bpf_map_lookup_elem(e->m_hll, &hk, h);
	int nz = 0; for (int i = 0; i < HLL_M; i++) nz += h[0].r[i] != 0; CHECK(nz == 1, "single source sets exactly one HLL register (%d)", nz); free(h);
	env_free(e);
}

/* ---------------------------------------------------------------- gaps 1 and 2 from AI#4 */
static void t_gap2(void)
{
	printf("[gap 2: candidate keys are written only by per-CPU tables; key = (class,id)]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	/* two classes from the same IP must be tracked separately (CMS/SS/blocked use the same key) */
	f_icmp(&f, S(100), PROT, 8, 0, 1, MAC_N1); for (int i = 0; i < 7; i++) run(e, &f, OUT_IF, T0);
	f_udp(&f, S(100), PROT, 4000, 9000, 20, MAC_N1); for (int i = 0; i < 5; i++) run(e, &f, OUT_IF, T0);
	struct ss_bank *sb = calloc(e->ncpu, sizeof(*sb)); __u32 bk = 1; bpf_map_lookup_elem(e->m_ss, &bk, sb);
	unsigned long long ci = 0, cu = 0;
	for (int i = 0; i < SS_SETS * SS_WAYS; i++) {
		if (sb[0].e[i].key == (((__u64)(C_ICMP + 1) << 56) | S(100))) ci = sb[0].e[i].cnt;
		if (sb[0].e[i].key == (((__u64)(C_UDP + 1) << 56) | S(100))) cu = sb[0].e[i].cnt;
	}
	CHECK(ci == 7 && cu == 5, "(ip,class) keys are separate: icmp=%llu udp=%llu", ci, cu);
	/* Space-Saving never loses a genuine heavy hitter among 400 one-packet sources in the same window */
	struct frame g;
	for (int round = 0; round < 3; round++)
		for (int s = 0; s < 400; s++) { char a[32]; snprintf(a, sizeof a, "198.18.0.%d", 1 + s % 250); f_udp(&g, ip4(a), PROT, 6000 + s, 9000, 8, MAC_N1); run(e, &g, OUT_IF, T0 + 100 + s); if (s % 4 == 0) run(e, &f, OUT_IF, T0 + 100 + s); }
	bpf_map_lookup_elem(e->m_ss, &bk, sb);
	unsigned long long best = 0; __u64 bestk = 0;
	for (int i = 0; i < SS_SETS * SS_WAYS; i++) if (sb[0].e[i].cnt > best) { best = sb[0].e[i].cnt; bestk = sb[0].e[i].key; }
	CHECK(bestk == (((__u64)(C_UDP + 1) << 56) | S(100)) || bestk == (((__u64)(C_ICMP + 1) << 56) | S(100)), "heaviest tracked key is the real heavy source (cnt=%llu)", best);
	free(sb);
	env_free(e);
}

/* ---------------------------------------------------------------- multi-CPU rebalance (dynamic per-CPU shares) */
/* Mirrors slice_calc() in lapis_prim.h: T = T_g * 65536 / num, burst = floor(burst_g * num / 65536), tau = (burst-1) * T. */
static void rebal_case(struct env *e, int tsfd, const char *name, unsigned long long c0, unsigned long long c1)
{
	__u32 z = 0, k = C_UDP, lv = LV_L3, idx = k * LV_N + lv;
	struct tstate *ts = calloc(1, sizeof(*ts));
	bpf_map_lookup_elem(tsfd, &z, ts);
	ts->c[k].cpu_pkts[0] = c0; ts->c[k].cpu_pkts[1] = c1; ts->c[k].off_pkts = c0 + c1;
	bpf_map_update_elem(tsfd, &z, ts, BPF_ANY);
	free(ts);

	struct frame f; memset(&f, 0, sizeof(f)); f.b[14] = PH_REBAL; f.n = 64;
	run_prog(e, "t_phase", &f);

	unsigned long long base = (c0 + c1) / 2 / 4 + 1, w1 = c1 + base, sum = (c0 + base) + w1;
	unsigned floor_ = 65536 / 8;
	unsigned long long cap = 65536 - 2ULL * floor_;
	unsigned num1 = floor_ + (unsigned)(cap * w1 / sum), num0 = 65536 - num1;

	const struct gcra_p *g = &e->cfg.l3[k];
	struct slice *sl = calloc(e->ncpu, sizeof(*sl));
	bpf_map_lookup_elem(e->m_glob, &idx, sl);
	unsigned long long Tg = g->T_ns, eT[2] = { (Tg * 65536ULL + num0 - 1) / num0, (Tg * 65536ULL + num1 - 1) / num1 };
	unsigned num[2] = { num0, num1 };
	unsigned long long burst_g = gcra_burst(g), sumb = 0;
	for (int i = 0; i < 2; i++) {
		unsigned long long b = burst_g * num[i] / 65536; if (b < 1) b = 1; sumb += b;
	}
	CHECK(sl[0].T_ns == eT[0] && sl[1].T_ns == eT[1],
	      "%s: CPU shares %u/%u -> T %llu/%llu (expected %llu/%llu)", name, num0, num1, sl[0].T_ns, sl[1].T_ns, eT[0], eT[1]);
	unsigned long long et0 = (burst_g * num0 / 65536 ? burst_g * num0 / 65536 : 1) - 1, et1 = (burst_g * num1 / 65536 ? burst_g * num1 / 65536 : 1) - 1;
	CHECK(sl[0].tau_ns == et0 * eT[0] && sl[1].tau_ns == et1 * eT[1],
	      "%s: per-CPU tau matches its share", name);
	CHECK(num0 >= floor_ && num1 >= floor_, "%s: no CPU below the 1/(4n) floor (%u/%u)", name, num0, num1);
	CHECK(sumb <= burst_g + 2, "%s: summed per-CPU burst %llu does not exceed the global burst %llu", name, sumb, burst_g);
	free(sl);
}

static void t_rebal_multi(void)
{
	printf("[multi-CPU rebalance: dynamic per-CPU shares]\n");
	struct env *e = env_new(OBJ, 0, 0);
	if (e->ncpu < 2) { printf("  SKIP: needs 2+ possible CPUs (this host has %d)\n", e->ncpu); env_free(e); return; }
	e->cfg.ncpu = 2; env_cfg_write(e);
	int tsfd = mapfd(e->o, "tstate");
	rebal_case(e, tsfd, "balanced", 5000, 5000);
	rebal_case(e, tsfd, "skewed 9:1", 9000, 1000);
	rebal_case(e, tsfd, "all on CPU1", 0, 10000);
	env_free(e);
}

/* ---------------------------------------------------------------- contract of the evidence vector E (E-KONTRAK.md) */
/* Pins feat_calc(): 13 model features in enc[0..12], enc[13..15] == 0, F_DROP only in raw, TCP feature 4 constant 0 in enc,
 * "fewer than 8 attempts" = 1000, divisions by zero, and every clamp. The window is injected into tstate and PH_DECIDE is
 * driven through t_phase; expected values are recomputed on the host from the spec table, not copied from the kernel. */
struct cinp { __u64 off, unver, bytes, try_, ok_, drops, new_src; __u32 uniq, top1, top8, szh3; };
static __u64 cl64(__u64 v, __u64 hi) { return v > hi ? hi : v; }

static void contract_case(struct env *e, int tsfd, const char *name, const struct cinp *n)
{
	__u32 z = 0; __u64 now = T0;
	struct tstate *ts = calloc(1, sizeof(*ts));
	bpf_map_lookup_elem(tsfd, &z, ts);
	ts->valid = 0;                                   /* no mode transition: only the feature vector is under test */
	ts->dt_ns = L_NS;
	for (int k = 0; k < C_N; k++) {
		struct cagg *a = &ts->c[k];
		memset(a, 0, sizeof(*a));
		a->off_pkts = n->off; a->off_unver = n->unver; a->off_bytes = n->bytes;
		a->try_ = n->try_; a->ok_ = n->ok_; a->drops = n->drops; a->new_src = (__u32)n->new_src;
		a->uniq = n->uniq; a->top1 = n->top1; a->top8 = n->top8; a->szh[3] = n->szh3;
		for (int i = 0; i < 16; i++) a->sub[i] = (__u32)(n->off / 16);      /* equal sub-intervals: burst_cov = 0 */
	}
	bpf_map_update_elem(tsfd, &z, ts, BPF_ANY);
	bpf_map_update_elem(e->m_now, &z, &now, BPF_ANY);
	struct frame f; memset(&f, 0, sizeof(f)); f.b[14] = PH_DECIDE; f.n = 64;
	run_prog(e, "t_phase", &f);
	bpf_map_lookup_elem(tsfd, &z, ts);

	for (int k = 0; k < C_N; k++) {
		const struct cagg *a = &ts->c[k];
		__u64 dt = L_NS, off = n->off;
		__u64 pps = off * L_NS / dt, ppsu = n->unver * L_NS / dt, nsr = n->new_src * L_NS / dt;
		__u64 unver = off ? cl64(n->unver * 1000 / off, 1000) : 0;
		__u64 vs = n->try_ >= 8 ? cl64(n->ok_ * 1000 / n->try_, 1000) : 1000;
		__u64 top1 = off ? cl64((__u64)n->top1 * 1000 / off, 1000) : 0, top8 = off ? cl64((__u64)n->top8 * 1000 / off, 1000) : 0;
		__u64 avg = off ? cl64(n->bytes / off, 32767) : 0, szm = off ? cl64((__u64)n->szh3 * 1000 / off, 1000) : 0;
		__u64 base = e->cfg.floor_pps[k] ? e->cfg.floor_pps[k] : 1;        /* cold start: ncold < 10, floor stands in */
		__u64 ratio = cl64(pps * 1000 / base, 32767);
		__u64 pool = e->cfg.l3_rate[k] ? cl64(ppsu * 1000 / e->cfg.l3_rate[k], 32767) : 0;
		__u64 drop = off ? cl64(n->drops * 1000 / off, 32767) : 0;
		__u64 xr[NFEAT] = { [F_PPS] = pps, [F_PPSU] = ppsu, [F_UNVR] = unver, [F_VS] = vs, [F_NEWSRC] = nsr, [F_UNIQ] = n->uniq,
				    [F_TOP1] = top1, [F_TOP8] = top8, [F_AVG] = avg, [F_SZMODE] = szm, [F_BURST] = 0, [F_BASE] = ratio,
				    [F_POOL] = pool, [F_DROP] = drop };
		__u16 xe[16] = { [F_PPS] = q_log2((__u32)cl64(pps, 0xFFFFFFFFULL)), [F_PPSU] = q_log2((__u32)cl64(ppsu, 0xFFFFFFFFULL)),
				 [F_UNVR] = (__u16)unver, [F_VS] = k == C_TCP ? 0 : (__u16)vs,
				 [F_NEWSRC] = q_log2((__u32)cl64(nsr, 0xFFFFFFFFULL)), [F_UNIQ] = q_log2(n->uniq),
				 [F_TOP1] = (__u16)top1, [F_TOP8] = (__u16)top8, [F_AVG] = (__u16)avg, [F_SZMODE] = (__u16)szm,
				 [F_BURST] = 0, [F_BASE] = (__u16)ratio, [F_POOL] = (__u16)pool, [F_DROP] = 0 };
		int bad_r = -1, bad_e = -1;
		for (int i = 0; i < NFEAT && bad_r < 0; i++) if (a->raw[i] != xr[i]) bad_r = i;
		for (int i = 0; i < 16 && bad_e < 0; i++) if (a->enc.f[i] != xe[i]) bad_e = i;
		CHECK(bad_r < 0, "%s class %d: raw[%d]=%llu, contract says %llu", name, k, bad_r < 0 ? 0 : bad_r,
		      bad_r < 0 ? 0ULL : (unsigned long long)a->raw[bad_r], bad_r < 0 ? 0ULL : (unsigned long long)xr[bad_r]);
		CHECK(bad_e < 0, "%s class %d: enc[%d]=%u, contract says %u", name, k, bad_e < 0 ? 0 : bad_e,
		      bad_e < 0 ? 0U : (unsigned)a->enc.f[bad_e], bad_e < 0 ? 0U : (unsigned)xe[bad_e]);
		CHECK(a->enc.f[13] == 0 && a->enc.f[14] == 0 && a->enc.f[15] == 0, "%s class %d: enc[13..15] must be 0 (drop_ratio is not a model input)", name, k);
		if (k == C_TCP) CHECK(a->enc.f[F_VS] == 0, "%s: TCP enc[F_VS] must be 0", name);
		if (n->try_ < 8) CHECK(a->raw[F_VS] == 1000, "%s class %d: fewer than 8 attempts must give verif_success 1000, got %llu", name, k, (unsigned long long)a->raw[F_VS]);
	}
	free(ts);
}

static void t_contract(void)
{
	printf("[evidence vector E contract: 13 model features, raw vs enc]\n");
	struct env *e = env_new(OBJ, 0, 0);
	int tsfd = mapfd(e->o, "tstate");
	const struct cinp nominal = { .off = 1600, .unver = 640, .bytes = 960000, .try_ = 100, .ok_ = 60, .drops = 400, .new_src = 5,
				      .uniq = 77, .top1 = 480, .top8 = 800, .szh3 = 800 };
	struct cinp few = nominal; few.try_ = 7; few.ok_ = 0;
	struct cinp zero; memset(&zero, 0, sizeof(zero));
	struct cinp big = { .off = 1000000, .unver = 900000, .bytes = 1000000ULL * 40000, .try_ = 1000, .ok_ = 2000, .drops = 1000000ULL * 100,
			    .new_src = 700000, .uniq = 900000, .top1 = 1000000, .top8 = 2000000, .szh3 = 1000000 };
	contract_case(e, tsfd, "nominal", &nominal);
	contract_case(e, tsfd, "few attempts", &few);
	contract_case(e, tsfd, "empty window", &zero);
	contract_case(e, tsfd, "saturation", &big);
	env_free(e);
}

/* ---------------------------------------------------------------- TCP challenge (rancangan 6.3) */
static void t_challenge(void)
{
	printf("[TCP challenge: single-use SYN-ACK cookie, RST supplies return-path evidence]\n");
	struct env *e = env_new(OBJ, 0, 0);
	int m_ver = mapfd(e->o, "chal_verified");
	struct skey vk = {}; vk.cls = C_TCP; vk.id = ip4("192.168.10.50"); vk.pad = 443;
	struct verified_ent ve0;
	bpf_map_delete_elem(m_ver, &vk);

	struct frame f;
	f_tcp(&f, ip4("192.168.10.50"), PROT, 40000, 443, 0x02, 1, 0, MAC_N1);
	__u32 mk = C_TCP; struct mode_s ms; memset(&ms, 0, sizeof(ms)); ms.mode = M_ATTACK;
	int rc_mode = bpf_map_update_elem(mapfd(e->o, "mode_map"), &mk, &ms, BPF_ANY);
	struct mode_s back; memset(&back, 0, sizeof(back));
	bpf_map_lookup_elem(mapfd(e->o, "mode_map"), &mk, &back);
	CHECK(rc_mode == 0 && back.mode == M_ATTACK, "test wrote mode_map[C_TCP]=M_ATTACK (rc=%d, read back %u)", rc_mode, back.mode);
	struct mode_s after; memset(&after, 0, sizeof(after));
	bpf_map_lookup_elem(mapfd(e->o, "mode_map"), &mk, &after);
	CHECK(after.mode == M_ATTACK, "mode_map still M_ATTACK before the SYN (read %u)", after.mode);
	int r = run(e, &f, OUT_IF, T0);
	CHECK(r == 3 /* XDP_TX */, "unverified SYN under attack gets a challenge (XDP_TX), got %d", r);
	/* Read the actually issued pending token, not the obsolete tuple-only formula. */
 struct pkt parsed; lapis_parse_frame(f.b, f.b + f.n, &parsed);
 const __u64 words[4] = { (__u64)parsed.src | ((__u64)parsed.dst << 32),
  (__u64)parsed.sport | ((__u64)parsed.dport << 16), 0, 0x534c4f54ULL };
 __u32 slot = (__u32)sip24_4w(e->cfg.secret[0][0], e->cfg.secret[0][1], words) & (CHAL_SLOTS - 1);
 struct chal_ent issued = {};
 CHECK(!bpf_map_lookup_elem(mapfd(e->o, "tcp_chal"), &slot, &issued), "pending challenge readable");
 __u32 want = issued.cookie;

	struct frame bad;
	f_tcp(&bad, ip4("192.168.10.50"), PROT, 40000, 443, 0x04, want + 1, 0, MAC_N1);
	run(e, &bad, OUT_IF, T0 + 10);
	CHECK(bpf_map_lookup_elem(m_ver, &vk, &ve0) != 0, "RST with a wrong seq does not verify the source");

	struct frame good;
	f_tcp(&good, ip4("192.168.10.50"), PROT, 40000, 443, 0x04, want, 0, MAC_N1);
	r = run(e, &good, OUT_IF, T0 + 20);
	CHECK(r == 1 /* XDP_DROP */, "RST with the cookie seq is dropped, got %d", r);
	CHECK(bpf_map_lookup_elem(m_ver, &vk, &ve0) == 0, "RST with the cookie seq verifies the source");

	ms.mode = M_NORMAL; bpf_map_update_elem(mapfd(e->o, "mode_map"), &mk, &ms, BPF_ANY);
 __u64 expiry = ve0.exp_ns;
 run(e, &good, OUT_IF, T0 + 30);
 CHECK(!bpf_map_lookup_elem(m_ver, &vk, &ve0) && ve0.exp_ns == expiry && why(e,C_TCP,W_CHALLENGE_OK)==1, "proof replay never renews or revalidates");
 e->cfg.flags &= ~F_ENFORCE; env_cfg_write(e);
 CHECK(run(e,&good,OUT_IF,T0+40)==XDP_PASS_, "observe never swallows a cookie RST");
 vk.pad=80;
 CHECK(bpf_map_lookup_elem(m_ver,&vk,&ve0)!=0, "proof grants no other service");
 env_free(e);
}

/* Regression checks derived from the audit; expectations are independent of parser parity. */
static void t_security_regress(void)
{
 printf("[audit: passive sequence, fragments, full HLL and low-rate intervals]\n");
 struct env *e=env_new(OBJ,0,0); struct frame f; __u32 z=0;
 struct skey vk={.id=S(100),.cls=C_TCP,.pad=80};struct verified_ent ve;
 f_tcp(&f,PROT,S(100),80,40000,0x12,7000,5001,MAC_N3);run(e,&f,IN_IF,T0);
 f_tcp(&f,S(100),PROT,40000,80,0x10,5002,7001,MAC_N1);run(e,&f,OUT_IF,T0+1);
 CHECK(bpf_map_lookup_elem(e->m_verified,&vk,&ve)!=0,"correct ACK with wrong client SEQ must not verify");
 struct hs_key hk={.cip=S(101),.sip=PROT,.cport=40001,.sport=80};struct hs_ent hs;
 f_tcp(&f,PROT,S(101),80,40001,0x12,8000,6001,MAC_N3);f.n=58;p16(f.b,16,44);p16(f.b,20,0x2000);
 CHECK(run(e,&f,IN_IF,T0+2)==XDP_PASS_,"reverse fragment remains ordinary traffic");
 CHECK(bpf_map_lookup_elem(e->m_hs,&hk,&hs)!=0,"fragmented SYN-ACK cannot create handshake evidence");
 __u32 cls=C_TCP;struct mode_s ms={.mode=M_ATTACK};bpf_map_update_elem(e->m_mode,&cls,&ms,BPF_ANY);
 f_tcp(&f,S(101),PROT,40001,80,2,6000,0,MAC_N1);f.n=58;p16(f.b,16,44);p16(f.b,20,0x2000);
 CHECK(run(e,&f,OUT_IF,T0+3)==XDP_DROP_ && why(e,C_UDP,W_DROP_FRAG)==1,"TCP ATTACK also guards fragmented TCP");
 env_free(e);
 e=env_new(OBJ,0,0);
 f_icmp(&f,PROT,S(100),8,0,77,MAC_N3);run(e,&f,IN_IF,T0);
 f_icmp(&f,S(100),PROT,0,0,77,MAC_N1);p16(f.b,40,2);run(e,&f,OUT_IF,T0+1);
 CHECK(why(e,C_ICMP,W_PASS_VERIFIED)==0,"echo sequence mismatch is not verified");
 p16(f.b,40,1);run(e,&f,OUT_IF,T0+2);run(e,&f,OUT_IF,T0+3);
 CHECK(why(e,C_ICMP,W_PASS_VERIFIED)==1,"echo proof consumed once");
 /* Inject registers beyond the first four: old ph_hll() only merged indices 0..3. */
 __u32 hi=C_UDP+C_N,bk=1;
 struct hll_reg *hr=calloc(e->ncpu,sizeof(*hr));struct bank_tag *tags=calloc(e->ncpu,sizeof(*tags));
 hr[0].r[4]=3;hr[0].r[500]=4;hr[0].r[1023]=6;tags[0].ep[bk]=1;
 bpf_map_update_elem(e->m_hll,&hi,hr,BPF_ANY);bpf_map_update_elem(e->m_btag,&z,tags,BPF_ANY);
 int tsfd=mapfd(e->o,"tstate");struct tstate *ts=calloc(1,sizeof(*ts));ts->ep_old=1;ts->dt_ns=L_NS;
 bpf_map_update_elem(tsfd,&z,ts,BPF_ANY);
 memset(&f,0,sizeof(f));f.n=64;f.b[14]=PH_HLL3;run_prog(e,"t_phase",&f);
 bpf_map_lookup_elem(tsfd,&z,ts);
 CHECK(ts->c[C_UDP].uniq==3 && ts->c[C_UDP].new_src==3,"all HLL register positions merged (uniq=%u)",ts->c[C_UDP].uniq);
 free(hr);free(tags);free(ts);
 /* 16-way config exercises arithmetic even on a two-CPU test machine. */
 e->cfg.ncpu=16;gcra_set(&e->cfg.l3[C_ARP],1,1);env_cfg_write(e);
 f.b[14]=PH_REBAL;run_prog(e,"t_phase",&f);
 struct slice *sl=calloc(e->ncpu,sizeof(*sl));__u32 ix=C_ARP*LV_N+LV_L3;
 bpf_map_lookup_elem(e->m_glob,&ix,sl);
 CHECK(sl[0].T_ns==16000000000ULL,"one pps / 16 CPUs needs 16s, no u32 overflow (%llu)",sl[0].T_ns);
 free(sl);env_free(e);
}

static void drive_phase(struct env *e, unsigned ph, __u64 now)
{
 __u32 z=0;struct frame f={0};f.n=64;f.b[14]=ph;
 if (bpf_map_update_elem(e->m_now,&z,&now,BPF_ANY)) { perror("phase clock");exit(2); }
 run_prog(e,"t_phase",&f);
}

/* Synthetic outstanding writers exercise the production wait path. They do
 * not substitute for simultaneous RX CPUs on real hardware. */
static void t_window_sync(void)
{
 printf("[coherent windows: delayed writer, retry, exact accounting]\n");
 struct env *e=env_new(OBJ,0,0);__u32 z=0;struct frame f;
 int fd=mapfd(e->o,"tstate");struct tstate *ts=calloc(1,sizeof(*ts));
 struct epoch_s ep={.epoch=1,.ws_ns=T0,.writers={0,1}};
 CHECK(!bpf_map_update_elem(e->m_epoch,&z,&ep,BPF_ANY),"seed delayed writer fixture");
 drive_phase(e,PH_ROTATE,T0+L_NS);
 bpf_map_lookup_elem(e->m_epoch,&z,&ep);
 CHECK(ep.epoch==2 && ep.ws_ns==T0+L_NS && ep.writers[1]==1,"rotation preserves old writer and coherent metadata");
 drive_phase(e,PH_SUM,T0+10*L_NS);bpf_map_lookup_elem(fd,&z,ts);
 CHECK(ts->phase==PH_SUM,"SUM waits beyond settle_ns for the old writer");
 drive_phase(e,PH_ROTATE,T0+2*L_NS);bpf_map_lookup_elem(e->m_epoch,&z,&ep);
 CHECK(ep.epoch==2,"cannot reuse bank with a live writer");
 ep.writers[1]=0;bpf_map_update_elem(e->m_epoch,&z,&ep,BPF_ANY);
 drive_phase(e,PH_SUM,T0+10*L_NS);bpf_map_lookup_elem(fd,&z,ts);
 CHECK(ts->phase==PH_HLL0 && ts->valid,"closed empty bank becomes readable after last writer");
 f_udp(&f,S(100),PROT,20000,9,18,MAC_N1);run(e,&f,OUT_IF,T0+L_NS+1);
 bpf_map_lookup_elem(e->m_epoch,&z,&ep);
 CHECK(ep.writers[0]==0 && ep.writers[1]==0,"packet exit releases bank registration");
 drive_phase(e,PH_ROTATE,T0+2*L_NS);drive_phase(e,PH_SUM,T0+2*L_NS);
 bpf_map_lookup_elem(fd,&z,ts);
 CHECK(ts->valid && ts->off_total==1 && ts->c[C_UDP].off_pkts==1,"closed bank contains the exact forward count");
 free(ts);env_free(e);
}
static void t_watchdog(void)
{
 printf("[watchdog: invalid windows and stale timer]\n");
 struct env *e=env_new(OBJ,0,0);__u32 z=0,k=C_TCP;int fd=mapfd(e->o,"tstate");
 struct tstate *ts=calloc(1,sizeof(*ts));struct mode_s ms;struct frame f;
 ts->ep_old=1;bpf_map_update_elem(fd,&z,ts,BPF_ANY);
 for(unsigned i=1;i<=4;i++) {
  drive_phase(e,PH_DECIDE,T0);bpf_map_lookup_elem(e->m_mode,&k,&ms);
  unsigned want=i<3?M_NORMAL:i==3?M_SUSPECT:M_ATTACK;
  CHECK(ms.mode==want,"invalid window %u: mode %u expected %u",i,ms.mode,want);
 }
 bpf_map_lookup_elem(fd,&z,ts);ts->valid=1;bpf_map_update_elem(fd,&z,ts,BPF_ANY);
 drive_phase(e,PH_DECIDE,T0);bpf_map_lookup_elem(fd,&z,ts);
 CHECK(ts->invalid_run==0,"valid window resets watchdog streak");
 free(ts);env_free(e);e=env_new(OBJ,0,0);env_epoch(e,2,T0);
 f_tcp(&f,S(100),PROT,40000,443,2,123,0,MAC_N1);
 CHECK(run(e,&f,OUT_IF,T0+4*L_NS)!=XDP_TX,"fresh NORMAL does not challenge");
 f_tcp(&f,S(100),PROT,40001,443,2,123,0,MAC_N1);
 CHECK(run(e,&f,OUT_IF,T0+6*L_NS)==XDP_TX,"stale timer enables bounded TCP challenge");
 e->cfg.flags&=~F_ENFORCE;env_cfg_write(e);
 f_tcp(&f,S(100),PROT,40002,443,2,123,0,MAC_N1);
 CHECK(run(e,&f,OUT_IF,T0+7*L_NS)==XDP_PASS_,"observe remains pass-through when stale");
 env_free(e);
}


/* ABI 7: established flows and unsupported IPv4 protocols (kernel, synthetic frames). */
static void t_flow(void)
{
	printf("[ABI 7 flow tracking + protocol policy]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	struct hs_key hk = { .cip = S(100), .sip = PROT, .cport = 40000, .sport = 22 }; struct flow_ent fe;
	f_tcp(&f, PROT, S(100), 22, 40000, 0x12, 7000, 5001, MAC_N3); run(e, &f, IN_IF, T0);
	CHECK(bpf_map_lookup_elem(e->m_flow, &hk, &fe) != 0, "SYN-ACK alone creates no long flow");
	f_tcp(&f, S(100), PROT, 40000, 22, 0x10, 5001, 7001, MAC_N1); run(e, &f, OUT_IF, T0 + 1000);
	CHECK(!bpf_map_lookup_elem(e->m_flow, &hk, &fe) && fe.exp_ns == T0 + 1000 + (__u64)e->cfg.flow_idle_s * L_NS, "completed handshake creates a flow for flow_idle_s");
	unsigned long long fl = why(e, C_TCP, W_PASS_FLOW);
	f_tcp(&f, S(100), PROT, 40000, 22, 0x18, 5002, 7001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 300 * L_NS) == XDP_PASS_ && why(e, C_TCP, W_PASS_FLOW) == fl + 1, "ACK after the 60 s verified TTL rides the flow");
	f_tcp(&f, S(100), PROT, 40000, 22, 0x02, 9000, 0, MAC_N1); run(e, &f, OUT_IF, T0 + 300 * L_NS + 1000);
	f_tcp(&f, S(100), PROT, 40001, 22, 0x10, 5002, 7001, MAC_N1); run(e, &f, OUT_IF, T0 + 300 * L_NS + 2000);
	CHECK(why(e, C_TCP, W_PASS_FLOW) == fl + 1, "SYN and other-tuple ACK never ride the flow");
	f_tcp(&f, PROT, S(100), 22, 40000, 0x04, 7002, 0, MAC_N3); run(e, &f, IN_IF, T0 + 301 * L_NS);
	CHECK(bpf_map_lookup_elem(e->m_flow, &hk, &fe) != 0, "host RST removes the flow");
	f_tcp(&f, PROT, S(100), 22, 40002, 0x10, 7001, 5002, MAC_N3); run(e, &f, IN_IF, T0 + 302 * L_NS);
	struct hs_key rk = { .cip = S(100), .sip = PROT, .cport = 40002, .sport = 22 };
	CHECK(bpf_map_lookup_elem(e->m_flow, &rk, &fe) != 0, "host ACK alone cannot mint a flow");
	f_tcp(&f, PROT, S(100), 22, 40002, 0x12, 7000, 5002, MAC_N3); run(e, &f, IN_IF, T0 + 302 * L_NS);
	f_tcp(&f, S(100), PROT, 40002, 22, 0x10, 5002, 7001, MAC_N1); run(e, &f, OUT_IF, T0 + 302 * L_NS);
	f_tcp(&f, PROT, S(100), 22, 40002, 0x11, 7001, 5002, MAC_N3);
	run(e, &f, IN_IF, T0 + 302 * L_NS + 1);
	f_tcp(&f, PROT, S(100), 22, 40002, 0x10, 7002, 5003, MAC_N3);
	run(e, &f, IN_IF, T0 + 302 * L_NS + 2);
	CHECK(!bpf_map_lookup_elem(e->m_flow, &rk, &fe) &&
	      fe.exp_ns == ((T0 + 302 * L_NS + 1 + FLOW_CLOSE_NS) | FLOW_CLOSING_BIT),
	      "host ACK cannot refresh a closing flow");
	int o = f_eth(&f, MAC_N2, MAC_N1, 0x0800); o = f_ip(&f, o, S(100), PROT, 47, 0); f_done(&f, o + 20);
	CHECK(run(e, &f, OUT_IF, T0 + 303 * L_NS) == XDP_DROP_ && why(e, C_N, W_DROP_PROTO) == 1, "GRE toward the protected host is dropped in enforce");
	o = f_eth(&f, MAC_N2, MAC_N3, 0x0800); o = f_ip(&f, o, PROT, S(100), 47, 0); f_done(&f, o + 20);
	CHECK(run(e, &f, IN_IF, T0 + 304 * L_NS) == XDP_PASS_, "protected host egress is never policed");
	env_free(e);
}

static void t_audit_dns(void)
{
	printf("[ABI 8 exact DNS question, partial, replay, expiry]\n");
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	unsigned char a[64], b[64]; int al = wire_name(a, "y4imqtmks5wc.test"), bl = wire_name(b, "jpe3xybq17ek.test");
	f_dns(&f, PROT, S(100), 40000, 53, 123, 0, a, al, MAC_N3); run(e, &f, IN_IF, T0);
	f_dns(&f, S(100), PROT, 53, 40000, 123, 1, b, bl, MAC_N1); run(e, &f, OUT_IF, T0 + 1);
	CHECK(why(e, C_DNS, W_PASS_DNS_MATCH) == 0, "32-bit question hash collision cannot earn MATCH");
	f_dns(&f, S(100), PROT, 53, 40000, 123, 1, a, al, MAC_N1); run(e, &f, OUT_IF, T0 + 2);
	CHECK(why(e, C_DNS, W_PASS_DNS_MATCH) == 1, "correct question still matches after collision attempt");
	run(e, &f, OUT_IF, T0 + 3);
	CHECK(why(e, C_DNS, W_PASS_DNS_MATCH) == 1, "response proof consumed once");
	f_dns(&f, PROT, S(100), 40000, 53, 124, 0, a, al, MAC_N3); run(e, &f, IN_IF, T0);
	f_dns(&f, S(100), PROT, 53, 40000, 124, 1, a, al, MAC_N1); run(e, &f, OUT_IF, T0 + 5 * L_NS);
	CHECK(why(e, C_DNS, W_PASS_DNS_MATCH) == 1, "exact 5-second expiry is unmatched");
	f_dns(&f, PROT, S(100), 40000, 53, 125, 0, a, al, MAC_N3); run(e, &f, IN_IF, T0);
	f_dns(&f, S(100), PROT, 53, 40000, 125, 1, a, al, MAC_N1); f.b[54] = 0xc0;
	for (int i = 0; i < 60; i++) run(e, &f, OUT_IF, T0 + 1000);
	CHECK(why(e, C_DNS, W_DROP_DNS_UNM) > 0, "live tuple cannot exempt partial questions from DNSU");
	env_free(e);
}

static void t_models(void)
{
	printf("[LAPIS-M in-kernel ML models: DT (sel=1), RF (sel=2), Quantized MLP (sel=3)]\n");
	struct env *e = env_new(OBJ, 0, 0);
	int tsfd = mapfd(e->o, "tstate");
	__u32 z = 0;
	for (__u32 sel = 1; sel <= 3; sel++) {
		for (int k = 0; k < C_N; k++) e->cfg.model_sel[k] = (__u8)sel;
		env_cfg_write(e);
		/* 1. Clean baseline window across all 5 classes -> M_NORMAL */
		struct tstate *ts = calloc(1, sizeof(*ts));
		bpf_map_lookup_elem(tsfd, &z, ts);
		ts->valid = 1; ts->dt_ns = L_NS;
		for (int k = 0; k < C_N; k++) {
			__u32 mk = k; struct mode_s ms = {0}; bpf_map_update_elem(e->m_mode, &mk, &ms, BPF_ANY);
			struct cagg *a = &ts->c[k]; memset(a, 0, sizeof(*a));
			a->off_pkts = 10; a->off_unver = 1; a->off_bytes = (k == C_ARP ? 420 : 640);
			a->try_ = 1; a->ok_ = 1; a->uniq = 2; a->top1 = 5; a->top8 = 10;
		}
		bpf_map_update_elem(tsfd, &z, ts, BPF_ANY);
		drive_phase(e, PH_DECIDE, T0);
		for (int k = 0; k < C_N; k++) {
			__u32 mk = k; struct mode_s ms = {0}; bpf_map_lookup_elem(e->m_mode, &mk, &ms);
			CHECK(ms.mode == M_NORMAL, "sel=%u class=%d clean window stays M_NORMAL (got %u)", sel, k, ms.mode);
		}
		/* 2. High-rate attack window across all 5 classes -> M_SUSPECT then M_ATTACK */
		for (int w = 0; w < 2; w++) {
			bpf_map_lookup_elem(tsfd, &z, ts);
			ts->valid = 1; ts->dt_ns = L_NS;
			for (int k = 0; k < C_N; k++) {
				struct cagg *a = &ts->c[k]; memset(a, 0, sizeof(*a));
				a->off_pkts = 16000; a->off_unver = 16000; a->off_bytes = 16000 * 64;
				a->try_ = 16000; a->ok_ = 0; a->uniq = 8; a->new_src = 8; a->top1 = 2000; a->top8 = 16000;
			}
			bpf_map_update_elem(tsfd, &z, ts, BPF_ANY);
			drive_phase(e, PH_DECIDE, T0 + (w + 1) * L_NS);
		}
		for (int k = 0; k < C_N; k++) {
			__u32 mk = k; struct mode_s ms = {0}; bpf_map_lookup_elem(e->m_mode, &mk, &ms);
			CHECK(ms.mode == M_ATTACK, "sel=%u class=%d 2-window flood reaches M_ATTACK (got %u)", sel, k, ms.mode);
		}
		free(ts);
	}
	env_free(e);
}

/* Proposal models in the real kernel: one SYN-flood window must push only C_TCP to ATTACK, for DT, RF and MLP. The object
 * load itself (env_new) is the verifier run for ph_a / ph_a_uniq and the three model bodies. */
static void t_prop_models(void)
{
	printf("[LAPIS+A proposal 9-feature models: PROP-DT (sel=4), PROP-RF (sel=5), PROP-MLP (sel=6)]\n");
	struct env *e = env_new(OBJ, 0, 0);
	int tsfd = mapfd(e->o, "tstate");
	__u32 z = 0;
	for (__u32 sel = 4; sel <= 6; sel++) {
		for (int k = 0; k < C_N; k++) e->cfg.model_sel[k] = (__u8)sel;
		env_cfg_write(e);
		for (int k = 0; k < C_N; k++) { __u32 mk = k; struct mode_s ms = {0}; bpf_map_update_elem(e->m_mode, &mk, &ms, BPF_ANY); }
		struct tstate *ts = calloc(1, sizeof(*ts));
		for (int w = 0; w < 2; w++) {
			bpf_map_lookup_elem(tsfd, &z, ts);
			ts->valid = 1; ts->dt_ns = L_NS; ts->a_unique = 11; ts->a_syn = 3203; ts->a_dns = 0;
			for (int k = 0; k < C_N; k++) memset(&ts->c[k], 0, sizeof(ts->c[k]));
			ts->c[C_TCP].off_pkts = 3243; ts->c[C_TCP].off_bytes = 205387;
			bpf_map_update_elem(tsfd, &z, ts, BPF_ANY);
			drive_phase(e, PH_DECIDE, T0 + (w + 1) * L_NS);
		}
		bpf_map_lookup_elem(tsfd, &z, ts);
		CHECK(ts->a_pred == 3, "sel=%u SYN window -> verdict 3 (got %d)", sel, ts->a_pred);
		CHECK(ts->a_f[0] == 3243 && ts->a_f[3] == 3203 && ts->a_f[8] == 11, "sel=%u 9-feature vector (pk=%llu syn=%llu uniq=%llu)", sel,
		      (unsigned long long)ts->a_f[0], (unsigned long long)ts->a_f[3], (unsigned long long)ts->a_f[8]);
		for (int k = 0; k < C_N; k++) {
			__u32 mk = k; struct mode_s ms = {0}; bpf_map_lookup_elem(e->m_mode, &mk, &ms);
			CHECK(ms.mode == (k == C_TCP ? M_ATTACK : M_NORMAL), "sel=%u class=%d mode (got %u)", sel, k, ms.mode);
		}
		free(ts);
	}
	env_free(e);
}

int main(int argc, char **argv)
{
	OBJ = argc > 1 ? argv[1] : "build/lapis.test.bpf.o";
	cpu_set_t one; CPU_ZERO(&one); CPU_SET(0, &one);
	if (sched_setaffinity(0, sizeof(one), &one)) { perror("sched_setaffinity"); return 2; }
	t_parser(); t_s1(); t_budget(); t_tcp(); t_dns(); t_udp(); t_icmp(); t_arp(); t_block(); t_banks(); t_gap2(); t_rebal_multi(); t_challenge(); t_contract(); t_security_regress(); t_window_sync(); t_watchdog(); t_flow(); t_audit_dns(); t_models(); t_prop_models();
	printf("\n%d checks passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}

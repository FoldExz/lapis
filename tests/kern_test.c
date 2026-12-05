/* Kernel tests: the real verifier + BPF_PROG_TEST_RUN. Needs root. Usage: kern_test build/lapis.test.bpf.o */
#include "kt.h"
#include "lapis_prim.h"
#include "lapis_scope.h"
#include "lapis_v4.h"
#define T0 (100ULL * L_NS)
#define PROT ip4("192.168.20.3")
#define S(n) ip4("192.168.10." #n)
#define XDP_DROP_ 1
#define XDP_PASS_ 2
#include <linux/pkt_cls.h>
#include <net/if.h>
static const char *OBJ;
static cpu_set_t initial_affinity;
static const unsigned char MAC_X[6] = { 2, 9, 9, 9, 9, 9 };

static int count_map(int fd, unsigned ksz)
{
	unsigned char *k = calloc(1, ksz), *n = calloc(1, ksz); int c = 0, have = 0;
	if (!k || !n) { free(k); free(n); return -1; }
	while (!bpf_map_get_next_key(fd, have ? k : NULL, n)) { memcpy(k, n, ksz); have = 1; c++; }
	free(k); free(n);
	return c;
}

static __u32 expected_egress(struct env *e)
{
	struct bpf_program *prog = bpf_object__find_program_by_name(e->o, "lapis_egress");
	return bpf_program__autoload(prog) ? (__u32)TCX_NEXT : TC_ACT_PIPE;
}

static __u32 run_egress(struct env *e, const char *prog, const struct frame *f, __u64 now)
{
	CHECK(!bpf_map_update_elem(e->m_now, &(__u32){0}, &now, BPF_ANY), "set egress time");
	if (!strcmp(prog, "lapis_egress") && expected_egress(e) == TC_ACT_PIPE) prog = "lapis_egress_tc";
	return (__u32)run_prog(e, prog, f);
}

static __u32 run_gso_egress(struct env *e, const struct frame *f, __u64 now, __u32 segment_size)
{
	struct __sk_buff ctx = {.gso_size = segment_size, .gso_segs = 2};
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = f->b, .data_size_in = f->n,
		    .ctx_in = &ctx, .ctx_size_in = sizeof(ctx), .repeat = 1);
	const char *name = expected_egress(e) == TC_ACT_PIPE ? "lapis_egress_tc" : "lapis_egress";
	int fd = bpf_program__fd(bpf_object__find_program_by_name(e->o, name));
	CHECK(!bpf_map_update_elem(e->m_now, &(__u32){0}, &now, BPF_ANY), "set GSO egress time");
	CHECK(!bpf_prog_test_run_opts(fd, &opts), "GSO egress test run failed: %s", strerror(errno));
	return opts.retval;
}

static void t_host_hooks(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE | F_UDP_DEFDROP | F_IPV6_GUARD_L4, 0);
	/* Linux initializes SCHED_CLS test runs on loopback with the Ethernet
	 * header visible. XDP uses the injected ingress index. */
	int ifindex = (int)if_nametoindex("lo");
	CHECK(ifindex > 0, "loopback test device unavailable");
	e->cfg.topology = TOPOLOGY_HOST;
	e->cfg.outside_if = ifindex;
	e->cfg.inside_if = 0;
	env_cfg_write(e);
	env_slices(e);
	struct lapis_local_scope scope = {.ifindex = ifindex};
	memcpy(scope.mac, MAC_N2, sizeof(scope.mac));
	const __u8 remote[16] = {0xfe, 0x80, [15] = 1};
	const __u8 local[16] = {0x20, 1, 0xd, 0xb8, [15] = 4};
	int map = mapfd(e->o, "local_scope_map");
	int snapshot = lapis_scope_create();
	CHECK(snapshot >= 0, "create Host scope snapshot");
	CHECK(!lapis_scope_add(snapshot, SCOPE_IPV4, &(__u32){PROT}), "record IPv4 scope");
	const __u32 ipv4_alias = ip4("192.168.20.77");
	CHECK(!lapis_scope_add(snapshot, SCOPE_IPV4, &ipv4_alias), "record second local IPv4");
	for (__u8 i = 0; i < 33; i++) {
		__u8 alias[16] = {0x20, 1, 0xd, 0xb8, [14] = 1, [15] = i};
		CHECK(!lapis_scope_add(snapshot, SCOPE_IPV6, alias), "record IPv6 alias %u", i);
	}
	CHECK(!lapis_scope_add(snapshot, SCOPE_IPV6, local), "record IPv6 scope after aliases");
	CHECK(!lapis_scope_publish(map, snapshot, &scope), "publish frozen Host scope snapshot");
	CHECK(lapis_scope_add(snapshot, SCOPE_IPV4, &(__u32){S(1)}) == -EPERM, "scope snapshot is immutable");
	close(snapshot);
	struct frame sent, reply;
	f_udp(&sent, PROT, S(100), 41001, 19000, 20, MAC_N2);
	f_udp(&reply, S(100), PROT, 19000, 41001, 20, MAC_N1);
	CHECK(run(e, &reply, ifindex, T0) == XDP_DROP_, "Host drops a reply before egress evidence");
	CHECK(run_egress(e, "lapis_egress", &sent, T0 + 1) == expected_egress(e), "egress observer continues the hook chain");
	CHECK(run(e, &reply, ifindex, T0 + 2) == XDP_PASS_, "TCX records a UDP association");
	p16(sent.b, 34, 41002);
	p16(reply.b, 36, 41002);
	CHECK(run_egress(e, "lapis_egress_tc", &sent, T0 + 3) == TC_ACT_PIPE, "clsact continues the filter chain");
	CHECK(run(e, &reply, ifindex, T0 + 4) == XDP_PASS_, "clsact records a UDP association");

	f_tcp(&sent, PROT, S(100), 41003, 443, 0x02, 41, 0, MAC_N2);
	p16(sent.b, 16, 0);
	struct hs_key gso_tcp = {.cip = S(100), .sip = PROT, .cport = 443, .sport = 41003};
	struct hs_ent gso_pending;
	CHECK(run_egress(e, "lapis_egress", &sent, T0 + 4) == expected_egress(e) &&
	      bpf_map_lookup_elem(e->m_hs, &gso_tcp, &gso_pending) == -ENOENT,
	      "zero-length IPv4 header requires GSO metadata for egress tracking");
	CHECK(run_gso_egress(e, &sent, T0 + 4, 1440) == expected_egress(e) &&
	      !bpf_map_lookup_elem(e->m_hs, &gso_tcp, &gso_pending) && gso_pending.client_next == 42,
	      "IPv4 BIG TCP uses skb wire length for egress evidence");

	f_ipv6(&reply, remote, local, 0, 64, 48);
	reply.b[54] = 60;
	reply.b[62] = 43;
	reply.b[70] = 44;
	reply.b[78] = 60;
	reply.b[54 + 4 * 8] = 17;
	CHECK(run(e, &reply, ifindex, T0 + 5) == XDP_DROP_ && why(e, C_N, W_DROP_IPV6_EXT) == 1,
	      "extension chain above parser limit");
	f_ipv6(&reply, remote, local, 58, 255, 24);
	reply.b[54] = 135;
	CHECK(run(e, &reply, ifindex, T0 + 6) == XDP_PASS_, "valid Neighbor Solicitation");
	reply.b[21] = 64;
	CHECK(run(e, &reply, ifindex, T0 + 7) == XDP_DROP_ && why(e, C_N, W_DROP_SPOOF) == 1,
	      "ND Hop Limit must be 255");
	f_ipv6(&reply, remote, local, 44, 255, 32);
	reply.b[54] = 58;
	reply.b[62] = 135;
	CHECK(run(e, &reply, ifindex, T0 + 8) == XDP_DROP_ && why(e, C_N, W_DROP_FRAG) == 1,
	      "fragment header disallows Neighbor Discovery");
	p16(reply.b, 56, 8);
	CHECK(run(e, &reply, ifindex, T0 + 9) == XDP_PASS_, "later fragment uses the fragment budget");
	f_ipv6(&reply, remote, local, 58, 255, 40);
	reply.b[54] = 137;
	CHECK(run(e, &reply, ifindex, T0 + 10) == XDP_DROP_, "Host rejects IPv6 Redirect");

	f_ipv6(&sent, local, remote, 17, 64, 1360);
	p16(sent.b, 54, 41000);
	p16(sent.b, 56, 9000);
	CHECK(run_egress(e, "lapis_egress", &sent, T0 + 11) == expected_egress(e), "observe IPv6 UDP egress");
	f_ipv6(&reply, remote, local, 58, 64, 56);
	reply.b[54] = 2;
	p32(reply.b, 58, 1280);
	memcpy(reply.b + 62, sent.b + 14, 48);
	CHECK(run(e, &reply, ifindex, T0 + 12) == XDP_PASS_, "Packet Too Big quotes observed packet size and tuple");
	p32(reply.b, 58, 1279);
	CHECK(run(e, &reply, ifindex, T0 + 12) == XDP_DROP_, "Packet Too Big must report at least the IPv6 minimum MTU");
	p32(reply.b, 58, 1400);
	CHECK(run(e, &reply, ifindex, T0 + 12) == XDP_DROP_, "Packet Too Big must reduce the quoted packet size");
	p32(reply.b, 58, 1280);
	p16(reply.b, 62 + 4, 1376);
	CHECK(run(e, &reply, ifindex, T0 + 12) == XDP_DROP_, "Packet Too Big must quote a witnessed payload size");
	p16(reply.b, 62 + 4, 1360);
	p16(reply.b, 62 + 42, 9001);
	CHECK(run(e, &reply, ifindex, T0 + 13) == XDP_DROP_, "Packet Too Big without egress evidence is rejected");
	p16(sent.b, 56, 9001);
	CHECK(run_gso_egress(e, &sent, T0 + 13, 1300) == expected_egress(e), "observe UDP GSO egress");
	p16(reply.b, 62 + 4, 1308);
	p16(reply.b, 62 + 44, 1308);
	CHECK(run(e, &reply, ifindex, T0 + 13) == XDP_PASS_, "Packet Too Big can quote a segmented GSO packet");
	p16(reply.b, 62 + 4, 1376);
	CHECK(run(e, &reply, ifindex, T0 + 13) == XDP_DROP_, "Packet Too Big quote cannot exceed observed aggregate size");

	const __u8 group[16] = {0xff, 5, [15] = 1};
	f_ipv6(&reply, remote, group, 17, 64, 8);
	p16(reply.b, 58, 8);
	CHECK(run(e, &reply, ifindex, T0 + 14) == XDP_DROP_, "multicast guard includes scopes beyond link-local");
	e->cfg.flags |= F_IPV6_MULTICAST;
	env_cfg_write(e);
	env_slices(e);
	CHECK(run(e, &reply, ifindex, T0 + 15) == XDP_PASS_, "enabled multicast uses the IPv6 budget");

	f_ipv6(&reply, remote, local, 44, 64, 32);
	reply.b[54] = 6;
	reply.b[57] = 1;
	reply.b[62 + 12] = 7 << 4;
	reply.b[62 + 13] = 2;
	CHECK(run(e, &reply, ifindex, T0 + 16) == XDP_DROP_ && why(e, C_N, W_DROP_MALFORMED) == 1,
	      "first IPv6 fragment must fit the declared TCP header");
	reply.b[62 + 12] = 6 << 4;
	CHECK(run(e, &reply, ifindex, T0 + 17) == XDP_PASS_, "complete TCP header remains eligible for the fragment budget");
	/* Fragment Header with offset 0 (first/atomic) cannot bypass TCP flag checks, PTB, or F_DROP_UNSUP. */
	reply.b[62 + 13] = 0; /* NULL TCP flags */
	CHECK(run(e, &reply, ifindex, T0 + 18) == XDP_DROP_ && why(e, C_N, W_DROP_FLAGS) == 1,
	      "fragment header cannot bypass IPv6 TCP flag sanity");
	f_ipv6(&reply, remote, local, 44, 64, 16);
	reply.b[54] = 47; /* GRE */
	e->cfg.flags |= F_DROP_UNSUP;
	env_cfg_write(e);
	__u64 proto_before = why(e, C_N, W_DROP_PROTO);
	CHECK(run(e, &reply, ifindex, T0 + 19) == XDP_DROP_ && why(e, C_N, W_DROP_PROTO) == proto_before + 1,
	      "fragment header cannot bypass F_DROP_UNSUP");
	f_ipv6(&reply, remote, local, 44, 64, 24);
	reply.b[54] = 60; /* Destination Options, in the fragmentable part. */
	reply.b[57] = 1;
	reply.b[62] = 17;
	p16(reply.b, 74, 16);
	CHECK(run(e, &reply, ifindex, T0 + 20) == XDP_PASS_, "first fragment exposes supported UDP after Destination Options");
	f_ipv6(&reply, remote, local, 44, 64, 16);
	reply.b[54] = 60;
	p16(reply.b, 56, 16);
	CHECK(run(e, &reply, ifindex, T0 + 21) == XDP_PASS_, "later fragment with hidden transport uses the fragment budget");
	reply.b[54] = 47;
	CHECK(run(e, &reply, ifindex, T0 + 22) == XDP_DROP_, "later fragment naming unsupported GRE stays denied");
	__u64 malformed = why(e, C_N, W_DROP_MALFORMED);
	f_ipv6(&reply, remote, local, 44, 64, 17);
	reply.b[54] = 17;
	p16(reply.b, 56, 1);
	p16(reply.b, 66, 16);
	CHECK(run(e, &reply, ifindex, T0 + 22) == XDP_DROP_, "non-final fragment must be aligned to eight bytes");
	p16(reply.b, 56, 65528);
	CHECK(run(e, &reply, ifindex, T0 + 22) == XDP_DROP_, "reassembled IPv6 payload cannot exceed 65535 bytes");
	f_ipv6(&reply, remote, local, 17, 64, 8);
	p16(reply.b, 58, 9);
	CHECK(run(e, &reply, ifindex, T0 + 22) == XDP_DROP_, "IPv6 UDP length must fit the complete packet");
	p16(reply.b, 58, 7);
	CHECK(run(e, &reply, ifindex, T0 + 22) == XDP_DROP_, "IPv6 UDP length must include its header");
	f_ipv6(&reply, remote, local, 60, 64, 24);
	reply.b[62] = 17;
	p16(reply.b, 74, 8);
	CHECK(run(e, &reply, ifindex, T0 + 22) == XDP_DROP_ && why(e, C_N, W_DROP_MALFORMED) == malformed + 5,
	      "Hop-by-Hop Options must follow the IPv6 base header");

	f_tcp(&sent, PROT, S(100), 443, 40000, 0x12, 7000, 5001, MAC_N3);
	CHECK(run_egress(e, "lapis_egress", &sent, T0 + 23) == expected_egress(e), "observe SYN-ACK for one local IPv4");
	f_tcp(&reply, S(100), PROT, 40000, 443, 0x10, 5001, 7001, MAC_N1);
	CHECK(run(e, &reply, ifindex, T0 + 24) == XDP_PASS_, "matching ACK earns a grant");
	__u64 verified = why(e, C_TCP, W_PASS_VERIFIED), ordinary = why(e, C_TCP, W_PASS_BUDGET);
	f_tcp(&reply, S(100), PROT, 40001, 443, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &reply, ifindex, T0 + 25) == XDP_PASS_ && why(e, C_TCP, W_PASS_VERIFIED) == verified + 1,
	      "same local IPv4 and service receive the grant");
	f_tcp(&reply, S(100), ipv4_alias, 40001, 443, 0x02, 1, 0, MAC_N1);
	CHECK(run(e, &reply, ifindex, T0 + 26) == XDP_PASS_ && why(e, C_TCP, W_PASS_BUDGET) == ordinary + 1,
	      "another local IPv4 at the same port uses ordinary admission");

	f_dhcp_reply(&reply, ip4("10.1.1.1"), ~0U, MAC_N2);
	CHECK(run(e, &reply, ifindex, T0 + 27) == XDP_PASS_, "broadcast DHCP reply for the protected Ethernet client");
	reply.b[42 + 236] = 0;
	CHECK(run(e, &reply, ifindex, T0 + 28) == XDP_DROP_, "UDP data without the DHCP cookie takes ordinary guard checks");
	f_dhcp_reply(&reply, ip4("10.1.1.1"), ~0U, MAC_N3);
	CHECK(run(e, &reply, ifindex, T0 + 29) == XDP_DROP_, "reply for a different Ethernet client does not receive the exception");
	f_dhcp_reply(&reply, ip4("10.1.1.1"), ip4("192.168.20.99"), MAC_N2);
	ordinary = why(e, C_UDP, W_PASS_BUDGET);
	CHECK(run(e, &reply, ifindex, T0 + 30) == XDP_PASS_ && why(e, C_UDP, W_PASS_BUDGET) == ordinary + 1,
	      "unicast offer to an address not assigned yet enters the DHCP budget path");

	const __u8 all_nodes[16] = {0xff, 2, [15] = 1};
	__u64 icmp_drops = why(e, C_N, W_DROP_ICMPT);
	f_ipv6(&reply, remote, local, 60, 255, 32);
	reply.b[54] = 58;
	reply.b[62] = 135;
	memcpy(reply.b + 70, all_nodes, 16);
	CHECK(run(e, &reply, ifindex, T0 + 31) == XDP_DROP_ && why(e, C_N, W_DROP_ICMPT) == icmp_drops + 1,
	      "Neighbor Solicitation with a multicast target stays out of the control budget");
	f_ipv6(&reply, remote, all_nodes, 58, 255, 24);
	reply.b[54] = 136;
	memcpy(reply.b + 62, remote, 16);
	reply.b[58] = 0x40;
	CHECK(run(e, &reply, ifindex, T0 + 32) == XDP_DROP_ && why(e, C_N, W_DROP_ICMPT) == icmp_drops + 2,
	      "solicited Neighbor Advertisement requires a unicast destination");
	reply.b[58] = 0;
	CHECK(run(e, &reply, ifindex, T0 + 33) == XDP_PASS_, "unsolicited Neighbor Advertisement may use all-nodes multicast");
	memcpy(reply.b + 62, all_nodes, 16);
	CHECK(run(e, &reply, ifindex, T0 + 34) == XDP_DROP_ && why(e, C_N, W_DROP_ICMPT) == icmp_drops + 3,
	      "Neighbor Advertisement requires a non-multicast target");
	env_free(e);
}

/* ---------------------------------------------------------------- parser parity */
static void t_parser(void)
{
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
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_N, W_OUT_OF_SCOPE) == 0 && why(e, C_ARP, W_PASS_BUDGET) == 1,
	      "W2-06: ARP for another host in outside_net is in scope");
	__u8 v6s[16] = {0x20, 1, 0xd, 0xb8, [13] = 1, [15] = 1}, v6d[16] = {0x20, 1, 0xd, 0xb8, [13] = 2, [15] = 2};
	f_ipv6(&f, v6s, v6d, 17, 64, 8); p16(f.b, 54, 1000); p16(f.b, 56, 9000);
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_N, W_PASS_BUDGET) == 1, "IPv6 is guarded and counted by default");
	p16(f.b, 12, 0x88cc);
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_N, W_UNSUPPORTED) == 1, "non-IPv4/IPv6 EtherType is counted as unsupported");
	f_udp(&f, S(100), PROT, 1000, 9000, 10, MAC_N1); f.n = 30;
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_N, W_DROP_MALFORMED) == 1, "truncated IPv4 dropped on ingress");
	f_icmp(&f, S(100), PROT, 8, 0, 1, MAC_N1);
	f_vlan(&f, 0x8100, 7);
	f_vlan(&f, 0x88a8, 6);
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_, "QinQ remains supported");
	f_vlan(&f, 0x88a8, 5);
	CHECK(run(e, &f, OUT_IF, t) == XDP_DROP_ && why(e, C_N, W_DROP_MALFORMED) == 2,
	      "VLAN stack beyond parser depth is rejected on Outside");
	f_udp(&f, S(100), ip4("192.168.20.99"), 1000, 9000, 10, MAC_N1);
	CHECK(run(e, &f, OUT_IF, t) == XDP_PASS_ && why(e, C_N, W_OUT_OF_SCOPE) == 1, "other destinations untouched");
	env_free(e);
}

/* ---------------------------------------------------------------- budgets / observe */
static void t_budget(void)
{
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
	struct skey k = lapis_tcp_grant_key(S(100), PROT, 80); struct verified_ent v;
	CHECK(!bpf_map_lookup_elem(e->m_verified, &k, &v) && v.exp_ns == T0 + 4000 + (__u64)e->cfg.ttl_ver_s * L_NS, "source VERIFIED for ttl_ver");
	CHECK(!memcmp(v.mac, MAC_N1, 6), "verified entry remembers the frame MAC");
	b = pcb_sum(e, 1);
	CHECK(b.ok_[C_TCP] == 1, "hs_done is passive only");
	struct hs_key hs_key = {.cip = S(100), .sip = PROT, .cport = 40000, .sport = 80};
	struct hs_ent hs;
	CHECK(!bpf_map_lookup_elem(e->m_hs, &hs_key, &hs) && !hs.exp_ns, "tracker entry consumed");
	__u64 m = ((__u64)MAC_N1[0] << 40) | ((__u64)MAC_N1[1] << 32) | ((__u64)MAC_N1[2] << 24) | ((__u64)MAC_N1[3] << 16) | ((__u64)MAC_N1[4] << 8) | MAC_N1[5];
	struct arp_ent ae; CHECK(!bpf_map_lookup_elem(e->m_arp, &m, &ae) && ae.known_until > T0, "MAC marked known for the ARP guard");
	/* verified sources: L1v budget (2000 pps burst 4000) not L1u (50/100), bypass L2/L3 */
	int pass = 0; f_tcp(&f, S(100), PROT, 40000, 80, 0x18, 5001, 7001, MAC_N1);
	for (int i = 0; i < 1500; i++) pass += run(e, &f, OUT_IF, T0 + 5000) == XDP_PASS_;
	CHECK(pass == 1500, "verified source keeps its capacity (%d/1500)", pass);
	CHECK(why(e, C_TCP, W_PASS_FLOW) >= 1500, "W_PASS_FLOW counted");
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
	CHECK(ucount == 300 && vcount == 2, "Space-Saving counts only unverified offered packets, pre-budget: unv=%llu, ver=%llu (the SYN and unmatched ACK)", ucount, vcount);
	/* The initial SYN and mismatched ACK already spent two credits from
	 * the same L1u bucket before the service grant was created. */
	unsigned long long l1_before = why(e, C_TCP, W_DROP_L1);
	int syn_pass = 0;
	for (int i = 0; i < 250; i++) {
		f_tcp(&f, S(100), PROT, 50000 + i, 80, 0x02, 100 + i, 0, MAC_N1);
		syn_pass += run(e, &f, OUT_IF, T0 + 7000) == XDP_PASS_;
	}
	CHECK(syn_pass == 98 && why(e, C_TCP, W_DROP_L1) - l1_before == 152,
	      "verified SYNs spend remaining L1u credit (pass=%d L1=%llu)",
	      syn_pass, why(e, C_TCP, W_DROP_L1) - l1_before);
	memset(sb, 0, e->ncpu * sizeof(*sb));
	bpf_map_lookup_elem(e->m_ss, &bk, sb);
	vcount = 0;
	for (int c = 0; c < e->ncpu; c++) for (int i = 0; i < SS_SETS * SS_WAYS; i++)
		if (sb[c].e[i].key == (((__u64)(C_TCP + 1) << 56) | S(100))) vcount += sb[c].e[i].cnt;
	CHECK(vcount == 154, "Space-Saving includes the 152 excess SYNs and two unverified initial packets (ver=%llu)", vcount);
	free(sb); env_free(e);
}

/* ---------------------------------------------------------------- DNS */
static void t_dns(void)
{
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
	struct mode_s m = { .mode = M_ATTACK }; __u32 u = e->slot * C_N + C_UDP; bpf_map_update_elem(e->m_mode, &u, &m, BPF_ANY);
	CHECK(run(e, &fr, OUT_IF, T0 + 70) == XDP_DROP_ && why(e, C_UDP, W_DROP_FRAG) == 1, "non-first fragment dropped in ATTACK mode");
	env_free(e);
}

static void t_udp_server_admission(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct frame request, reply;
	__u32 src = S(100);
	f_udp(&request, src, PROT, 40000, 9000, 50, MAC_N1);
	f_udp(&reply, PROT, src, 9000, 40000, 50, MAC_N3);
	CHECK(run(e, &request, OUT_IF, T0) == XDP_PASS_, "registered UDP service sees the first request");
	CHECK(run(e, &reply, IN_IF, T0 + 1) == XDP_PASS_, "first reply is observed");
	CHECK(run(e, &reply, IN_IF, T0 + 2) == XDP_PASS_, "duplicate reply is observed");
	CHECK(run(e, &request, OUT_IF, T0 + 3) == XDP_PASS_, "second request passes without a grant");
	CHECK(!why(e, C_UDP, W_PASS_VERIFIED), "one UDP exchange cannot grant verification");
	CHECK(run(e, &reply, IN_IF, T0 + 4) == XDP_PASS_, "second reply completes tuple evidence");
	__u64 renewal = T0 + 90 * L_NS;
	CHECK(run(e, &request, OUT_IF, renewal) == XDP_PASS_, "active UDP session accepted before renewal");
	CHECK(run(e, &reply, IN_IF, renewal + 1) == XDP_PASS_, "server reply renews admitted activity");
	CHECK(run(e, &request, OUT_IF, T0 + 121 * L_NS) == XDP_PASS_, "UDP evidence survives original expiry");
	CHECK(why(e, C_UDP, W_PASS_VERIFIED) == 2, "renewed UDP packets count as verified");
	__u64 now = T0 + 121 * L_NS;
	struct skey key = {.id = src, .cls = C_UDP};
	struct blocked_ent ban = {.exp_ns = now + L_NS, .created_gen_id = e->gen};
	CHECK(e->policy.blocks >= 0 && !bpf_map_update_elem(e->policy.blocks, &key, &ban, BPF_ANY), "install generation block");
	CHECK(run(e, &request, OUT_IF, now + 1) == XDP_DROP_ &&
	      why(e, C_UDP, W_DROP_BLOCKED) == 1, "active UDP evidence cannot bypass a block");

	struct pc_bank counters = pcb_sum(e, 1);
	CHECK(counters.off_pkts[C_UDP] == 5 && counters.off_ver[C_UDP] == 2 &&
	      counters.off_unver[C_UDP] == 3, "post-guard UDP accounting partitions offered traffic");
	struct svc_key quic = {.ip = PROT, .port = 443, .proto = 17};
	CHECK(!cfg_add_service(&e->cfg, &quic, SVC_SERVER), "configure UDP/443 as a server");
	env_cfg_write(e);
	env_slices(e);
	int server_map = mapfd(e->o, "udp_server");
	int pend_map = mapfd(e->o, "udp_pending");
	struct u5_key probe = {.remote = S(102), .local = PROT, .rport = 49000, .lport = 443, .proto = 17};
	struct exp_ent state;
	const unsigned char initial[] = {0xc0, 0, 0, 0, 1};
	f_udp(&request, probe.remote, PROT, probe.rport, probe.lport, 50, MAC_N1);
	memcpy(request.b + 42, initial, sizeof(initial));
	CHECK(run(e, &request, OUT_IF, now + 2) == XDP_DROP_ &&
	      bpf_map_lookup_elem(pend_map, &probe, &state) == -ENOENT &&
	      bpf_map_lookup_elem(server_map, &probe, &state) == -ENOENT,
	      "undersized QUIC Initial cannot seed UDP server evidence");

	f_udp(&request, probe.remote, PROT, probe.rport, probe.lport, 50, MAC_N1);
	f_udp(&reply, PROT, probe.remote, probe.lport, probe.rport, 50, MAC_N3);
	struct exp_ent pending = {};
	CHECK(run(e, &request, OUT_IF, now + 3) == XDP_PASS_ &&
	      run(e, &reply, IN_IF, now + 4) == XDP_PASS_ &&
	      run(e, &request, OUT_IF, now + 5) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(pend_map, &probe, &pending) && !(pending.exp_ns & HS_ACTIVE_BIT) &&
	      bpf_map_lookup_elem(server_map, &probe, &state) == -ENOENT,
	      "two admitted requests and one reply leave pending evidence in udp_pending");
	memcpy(reply.b + 42, initial, sizeof(initial));
	CHECK(run(e, &reply, IN_IF, now + 6) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(pend_map, &probe, &state) && state.exp_ns == pending.exp_ns &&
	      bpf_map_lookup_elem(server_map, &probe, &state) == -ENOENT,
	      "undersized QUIC reply cannot promote pending UDP server evidence");

	const __u16 reflection[] = {19, 69, 389, 3702, 5353, 5683};
	unsigned denied = 0;
	for (unsigned i = 0; i < sizeof(reflection) / sizeof(reflection[0]); i++) {
		probe.rport = reflection[i];
		f_udp(&request, probe.remote, PROT, probe.rport, probe.lport, 50, MAC_N1);
		f_udp(&reply, PROT, probe.remote, probe.lport, probe.rport, 50, MAC_N3);
		if (run(e, &reply, IN_IF, now + 7) == XDP_PASS_ &&
		    run(e, &request, OUT_IF, now + 8) == XDP_DROP_ &&
		    bpf_map_lookup_elem(pend_map, &probe, &state) == -ENOENT &&
		    bpf_map_lookup_elem(server_map, &probe, &state) == -ENOENT)
			denied++;
	}
	CHECK(denied == sizeof(reflection) / sizeof(reflection[0]), "six reflection ports cannot earn UDP server proof");
	const char *hot[] = {"tcp_flow", "tcp_hs", "chal_grants", "chal_consumed", "udp_pending", "udp_server",
	                    "udp_assoc", "dns_q", "ipv6_tx"};
	for (unsigned i = 0; i < sizeof(hot) / sizeof(hot[0]); i++) {
		struct bpf_map_info info = {};
		__u32 len = sizeof(info);
		int fd = mapfd(e->o, hot[i]);
		CHECK(!bpf_obj_get_info_by_fd(fd, &info, &len) && (info.map_flags & BPF_F_NO_COMMON_LRU) &&
		      info.max_entries % e->ncpu == 0 && info.max_entries / e->ncpu >= 256,
		      "%s has bounded per-CPU LRU eviction", hot[i]);
	}
	env_free(e);
}

/* ---------------------------------------------------------------- ICMP */
static void f_icmp_quote(struct frame *f, __u32 router, int type, int code, const struct frame *quoted)
{
	f_icmp(f, router, PROT, type, code, 0, MAC_N1);
	if (type == 3 && code == 4) p16(f->b, 40, 0);
	memcpy(f->b + 42, quoted->b + 14, 28);
	p16(f->b, 16, 56);
	f->n = 70;
}

static void t_icmp(void)
{
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	f_icmp(&f, PROT, S(100), 8, 0, 7, MAC_N3);
	run(e, &f, IN_IF, T0);
	f_icmp(&f, S(100), PROT, 0, 0, 7, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 100) == XDP_PASS_ && why(e, C_ICMP, W_PASS_VERIFIED) == 1, "paired echo reply is verified");
	f_icmp(&f, S(100), PROT, 0, 0, 8, MAC_N1);
	int pass = 0; for (int i = 0; i < 150; i++) pass += run(e, &f, OUT_IF, T0 + 200) == XDP_PASS_;
	CHECK(pass <= 100 && why(e, C_ICMP, W_DROP_GUARD) >= 50, "unpaired replies share a small pool: pass=%d", pass);
	struct env *g = env_new(OBJ, 0, 0); int p3 = 0;
	struct frame quoted;
	f_udp(&quoted, PROT, S(100), 9000, 40000, 64, MAC_N3);
	p16(quoted.b, 20, 0x4000);
	f_icmp(&f, S(77), PROT, 3, 4, 1, MAC_N1);
	CHECK(run(g, &f, OUT_IF, T0) == XDP_DROP_, "PMTUD requires a complete quote");
	f_icmp_quote(&f, S(77), 3, 4, &quoted);
	CHECK(run(g, &f, OUT_IF, T0) == XDP_DROP_, "PMTUD requires a witnessed outbound tuple");
	CHECK(run(g, &quoted, IN_IF, T0) == XDP_PASS_, "outbound UDP supplies quote evidence");
	for (int i = 0; i < 250; i++) {
		char a[32];
		snprintf(a, sizeof a, "192.168.10.%d", 1 + i % 250);
		f_icmp_quote(&f, ip4(a), 11, 0, &quoted);
		p3 += run(g, &f, OUT_IF, T0 + 1) == XDP_PASS_;
	}
	CHECK(p3 > 0 && p3 <= 200, "matched ICMP errors have their own budget: pass=%d", p3);
	f_icmp_quote(&f, S(77), 3, 4, &quoted);
	CHECK(run(g, &f, OUT_IF, T0 + 1) == XDP_PASS_, "witnessed legacy PMTUD skips the exhausted error pool");
	p16(f.b, 40, 67);
	CHECK(run(g, &f, OUT_IF, T0 + 1) == XDP_DROP_, "nonzero MTU below the IPv4 minimum is rejected");
	p16(f.b, 40, 92);
	CHECK(run(g, &f, OUT_IF, T0 + 1) == XDP_DROP_, "MTU equal to the quoted total length is rejected");
	p16(f.b, 40, 93);
	CHECK(run(g, &f, OUT_IF, T0 + 1) == XDP_DROP_, "MTU above the quoted total length is rejected");
	p16(f.b, 40, 68);
	CHECK(run(g, &f, OUT_IF, T0 + 1) == XDP_PASS_, "IPv4 minimum MTU permits a valid reduction");
	p16(f.b, 48, 0x6000);
	CHECK(run(g, &f, OUT_IF, T0 + 1) == XDP_DROP_, "a quoted packet cannot set DF and MF together");
	p16(f.b, 48, 0x4000);
	p16(f.b, 44, 68);
	p16(f.b, 40, 0);
	CHECK(run(g, &f, OUT_IF, T0 + 1) == XDP_DROP_, "legacy PMTUD cannot require fragmentation of a minimum-sized packet");
	f_icmp_quote(&f, S(78), 3, 1, &quoted);
	CHECK(run(g, &f, OUT_IF, T0) == XDP_DROP_, "other type 3 codes do not");
	f_icmp_quote(&f, S(77), 3, 4, &quoted);
	p16(f.b, 62, 9001);
	CHECK(run(g, &f, OUT_IF, T0 + 2) == XDP_DROP_, "different quoted UDP port is rejected");

	f_icmp(&quoted, PROT, S(100), 8, 0, 32, MAC_N3);
	f_done(&quoted, 1414);
	p16(quoted.b, 20, 0x4000);
	f_icmp_quote(&f, S(79), 3, 4, &quoted);
	p16(f.b, 40, 1200);
	CHECK(run(g, &f, OUT_IF, T0 + 3) == XDP_DROP_, "Echo PMTUD requires an observed request");
	CHECK(run(g, &quoted, IN_IF, T0 + 3) == XDP_PASS_, "outbound Echo Request supplies quote evidence");
	CHECK(run(g, &f, OUT_IF, T0 + 4) == XDP_PASS_, "witnessed DF Echo Request admits PMTUD");
	p16(f.b, 68, 2);
	CHECK(run(g, &f, OUT_IF, T0 + 5) == XDP_DROP_, "different quoted Echo sequence is rejected");
	p16(f.b, 68, 1);
	p16(f.b, 48, 0);
	CHECK(run(g, &f, OUT_IF, T0 + 6) == XDP_DROP_, "PMTUD requires DF in the quoted header");
	p16(f.b, 48, 0x4000);
	CHECK(run(g, &f, OUT_IF, T0 + 5 * L_NS + 3) == XDP_DROP_, "expired Echo quote is rejected");
	f_icmp(&quoted, PROT, S(100), 8, 0, 32, MAC_N3);
	f_done(&quoted, 1414);
	p16(quoted.b, 20, 0x4000);
	CHECK(run(g, &quoted, IN_IF, T0 + 6 * L_NS) == XDP_PASS_, "Echo pairing refreshes on a new request");
	CHECK(run(g, &f, OUT_IF, T0 + 6 * L_NS + 1) == XDP_PASS_, "fresh Echo quote admits PMTUD again");
	f_icmp(&f, S(100), PROT, 0, 0, 32, MAC_N1);
	CHECK(run(g, &f, OUT_IF, T0 + 6 * L_NS + 2) == XDP_PASS_ &&
	      why(g, C_ICMP, W_PASS_VERIFIED) == 1, "PMTUD leaves the Echo Reply pairing available");

	f_tcp(&quoted, PROT, S(100), 443, 40000, 0x12, 1234, 4321, MAC_N3);
	f_done(&quoted, 1414);
	p16(quoted.b, 20, 0x4000);
	CHECK(run(g, &quoted, IN_IF, T0 + 7 * L_NS) == XDP_PASS_, "observe a pending SYN-ACK");
	f_icmp_quote(&f, S(79), 3, 4, &quoted);
	p16(f.b, 40, 1200);
	CHECK(run(g, &f, OUT_IF, T0 + 7 * L_NS + 1) == XDP_PASS_, "PMTUD quotes the witnessed SYN-ACK sequence");
	p32(f.b, 66, 1235);
	CHECK(run(g, &f, OUT_IF, T0 + 7 * L_NS + 2) == XDP_DROP_, "unmatched sequence gets no pending-handshake evidence");
	env_free(g); env_free(e);
}

static void t_admission(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct frame outbound, inbound;
	struct slice *slices = alloc_slices(e->ncpu);
	if (!slices) exit(2);
	for (unsigned cls = C_ICMP; cls <= C_DNS; cls++) {
		if (cls == C_UDP) continue;
		if (cls == C_TCP) {
			f_tcp(&outbound, PROT, S(100), 80, 40000, 0x12, 7000, 5001, MAC_N3);
			f_tcp(&inbound, S(100), PROT, 40000, 80, 0x10, 5001, 7001, MAC_N1);
		} else if (cls == C_DNS) {
			unsigned char name[40];
			int len = wire_name(name, "admission.test");
			f_dns(&outbound, PROT, S(100), 40000, 53, 120, 0, name, len, MAC_N3);
			f_dns(&inbound, S(100), PROT, 53, 40000, 120, 1, name, len, MAC_N1);
		} else {
			f_icmp(&outbound, PROT, S(100), 8, 0, 17, MAC_N3);
			f_icmp(&inbound, S(100), PROT, 0, 0, 17, MAC_N1);
		}
		CHECK(run(e, &outbound, IN_IF, T0) == XDP_PASS_, "publish protocol evidence for class %u", cls);
		__u32 key = cls * LV_N + LV_L4;
		CHECK(!bpf_map_lookup_elem(e->m_glob, &key, slices), "read L4 slice for class %u", cls);
		for (int cpu = 0; cpu < e->ncpu; cpu++) slices[cpu].tat = T0 + slices[cpu].tau_ns + L_NS;
		CHECK(!bpf_map_update_elem(e->m_glob, &key, slices, BPF_ANY), "exhaust L4 for class %u", cls);
		CHECK(run(e, &inbound, OUT_IF, T0 + 1) == XDP_DROP_ && why(e, cls, W_DROP_L4) == 1,
		      "matching proof suffers L4 rejection for class %u", cls);
		struct pc_bank counters = pcb_sum(e, 1);
		CHECK(counters.off_ver[cls] == 1 && !counters.pass_ver[cls] && !counters.ok_[cls],
		      "S4 rejection only changes offered proof for class %u", cls);
		for (int cpu = 0; cpu < e->ncpu; cpu++) slices[cpu].tat = 0;
		CHECK(!bpf_map_update_elem(e->m_glob, &key, slices, BPF_ANY) &&
		      run(e, &inbound, OUT_IF, T0 + 2) == XDP_PASS_, "retry admitted for class %u", cls);
		counters = pcb_sum(e, 1);
		CHECK(counters.off_ver[cls] == 2 && counters.pass_ver[cls] == 1 && counters.ok_[cls] == 1,
		      "S5 committed exactly one eligible proof for class %u", cls);
		if (cls == C_TCP) CHECK(counters.hs_ack_matched == 2, "TCP matched ACK metric is pre-budget");
		run(e, &inbound, OUT_IF, T0 + 3);
		CHECK(pcb_sum(e, 1).ok_[cls] == 1, "replay did not consume proof again for class %u", cls);
	}
	free(slices);
	env_free(e);
}

/* ---------------------------------------------------------------- ARP */
static void t_arp(void)
{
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
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	struct skey k = { .id = S(120), .cls = C_UDP }; struct blocked_ent b = { .exp_ns = T0 + 10 * L_NS, .strikes = 1, .ttl_s = 10 };
	CHECK(e->policy.blocks >= 0 && !bpf_map_update_elem(e->policy.blocks, &k, &b, BPF_ANY), "install an active block");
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

static void t_acl_ports(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f;
	__u32 dst = ip4("192.168.30.9");
	struct acl_rule rule = {.dst = dst, .dst_mask = ~0U, .proto = BLOCK_TCP_UDP,
	                        .nports = 2, .ports = {{443, 443}, {8000, 8100}}};
	e->cfg.acl[0] = rule;
	e->cfg.acl_count = 1;
	env_cfg_write(e);
	f_tcp(&f, S(100), dst, 40000, 8100, 2, 1, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_DROP_, "permanent block matches last port in range");
	CHECK(run(e, &f, IN_IF, T0) == XDP_PASS_, "permanent block leaves Inside ingress alone");
	f_udp(&f, S(100), dst, 40000, 8101, 16, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "port outside the range passes");
	e->cfg.acl_count = 0;
	env_cfg_write(e);
	int fd = mapfd(e->o, "ingress_multi");
	struct acl_rule gate = {.proto = PREFIX_BLOCK_GATE_PROTO};
	__u64 until = T0 + L_NS;
	CHECK(!bpf_map_update_elem(fd, &gate, &until, BPF_ANY) &&
	      !bpf_map_update_elem(fd, &rule, &until, BPF_ANY), "load one temporary rule with two intervals");
	f_udp(&f, S(100), dst, 40000, 443, 16, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_DROP_, "temporary list matches UDP port 443");
	CHECK(run(e, &f, OUT_IF, until) == XDP_PASS_, "temporary list expires at its deadline");

	e->cfg.acl[0] = (struct acl_rule){.dst = dst, .dst_mask = ~0U, .proto = BLOCK_ICMP_ECHO};
	e->cfg.acl_count = 1;
	env_cfg_write(e);
	f_icmp(&f, S(100), dst, 8, 0, 1, MAC_N1);
	f_done(&f, 14 + 20 + 16);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_DROP_, "fragmented IPv4 Echo Request is rejected");
	f.b[34] = 3;
	f.b[35] = 4;
	CHECK(run(e, &f, OUT_IF, T0) == XDP_DROP_, "fragmented IPv4 ICMP errors are rejected");
	env_free(e);
}

/* ---------------------------------------------------------------- epoch banks */
static void t_banks(void)
{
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

/* Cross-class key isolation across Space-Saving, CMS, and block tables. */
static void t_space_saving_class_isolation(void)
{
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
	__u32 z = 0, k = C_UDP, lv = LV_L3, idx = (e->slot * C_N + k) * LV_N + lv;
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
	struct slice *sl = alloc_slices(e->ncpu);
	bpf_map_lookup_elem(e->m_glob, &idx, sl);
	unsigned long long Tg = g->T_ns, eT[2] = { (Tg * 65536ULL + num0 - 1) / num0, (Tg * 65536ULL + num1 - 1) / num1 };
	unsigned num[2] = { num0, num1 };
	unsigned long long burst_g = gcra_burst(g), sumb = 0;
	for (int i = 0; i < 2; i++) {
		sumb += burst_g * num[i] / 65536;
	}
	CHECK(sl[0].T_ns == eT[0] && sl[1].T_ns == eT[1],
	      "%s: CPU shares %u/%u -> T %llu/%llu (expected %llu/%llu)", name, num0, num1, sl[0].T_ns, sl[1].T_ns, eT[0], eT[1]);
	unsigned long long et0 = (burst_g * num0 / 65536 ? burst_g * num0 / 65536 : 1) - 1, et1 = (burst_g * num1 / 65536 ? burst_g * num1 / 65536 : 1) - 1;
	CHECK(sl[0].tau_ns == et0 * eT[0] && sl[1].tau_ns == et1 * eT[1],
	      "%s: per-CPU tau matches its share", name);
	CHECK(num0 >= floor_ && num1 >= floor_, "%s: no CPU below the 1/(4n) floor (%u/%u)", name, num0, num1);
	CHECK(sumb <= burst_g, "%s: summed per-CPU burst %llu does not exceed the global burst %llu", name, sumb, burst_g);
	free(sl);
}

static void t_rebal_multi(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	if (e->ncpu < 2) { printf("  SKIP: needs 2+ possible CPUs (this host has %d)\n", e->ncpu); env_free(e); return; }
	e->cfg.ncpu = 2; env_cfg_write(e);
	int tsfd = mapfd(e->o, "tstate");
	rebal_case(e, tsfd, "balanced", 5000, 5000);
	rebal_case(e, tsfd, "skewed 9:1", 9000, 1000);
	rebal_case(e, tsfd, "all on CPU1", 0, 10000);
	__u32 idx = (e->slot * C_N + C_UDP) * LV_N + LV_L3;
	struct slice *slices = alloc_slices(e->ncpu);
	CHECK(!bpf_map_lookup_elem(e->m_glob, &idx, slices), "read per-CPU debt before meter scope change");
	slices[0].tat = T0 + 1;
	slices[1].tat = T0 + 2;
	CHECK(!bpf_map_update_elem(e->m_glob, &idx, slices, BPF_ANY), "seed unequal debt");
	struct mode_s mode = {.mode = M_ATTACK};
	__u32 mode_key = e->slot * C_N + C_UDP;
	CHECK(!bpf_map_update_elem(e->m_mode, &mode_key, &mode, BPF_ANY), "seed inherited ATTACK mode");
	gcra_set(&e->cfg.l3[C_UDP], 1000, 1);
	env_cfg_write(e);
	idx = (e->slot * C_N + C_UDP) * LV_N + LV_L3;
	CHECK(!bpf_map_lookup_elem(e->m_glob, &idx, slices) && slices[0].gen_id == e->gen &&
	      slices[0].T_ns == 4000000ULL && !slices[0].tau_ns && slices[0].tat == T0 + 2 &&
	      !slices[1].gen_id, "shared meter inherits the furthest debt and ATTACK limit before REBAL");
	gcra_set(&e->cfg.l3[C_UDP], 1000, 1500);
	env_cfg_write(e);
	idx = (e->slot * C_N + C_UDP) * LV_N + LV_L3;
	CHECK(!bpf_map_lookup_elem(e->m_glob, &idx, slices) && slices[0].gen_id == e->gen &&
	      slices[1].gen_id == e->gen && slices[0].T_ns == 8000000ULL &&
	      slices[0].tat == T0 + 2 && slices[1].tat == T0 + 2,
	      "both per-CPU meters inherit the shared debt and ATTACK limit before REBAL");
	free(slices);
	env_free(e);
}

/* ---------------------------------------------------------------- contract of the evidence vector E */
/* Pins feat_calc(): 13 model features in enc[0..12], F_DROP only in raw and TCP SYN ratio in enc,
 * "fewer than 8 attempts" = 1000, divisions by zero, and every clamp. The window is injected into tstate and PH_DECIDE is
 * driven through t_phase; expected values are recomputed on the host from the spec table, not copied from the kernel. */
struct cinp { __u64 off, unver, bytes, try_, ok_, drops, new_src, syn; __u32 uniq, top1, top8, szh3; };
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
		if (k == C_TCP) a->raw[F_VS] = n->syn;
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
		__u64 avg = off ? cl64(n->bytes / off, 32767) : 0;
		__u64 szm = off ? cl64((__u64)n->szh3 * 1000 / off, 1000) : 0;
		__u64 base = e->cfg.floor_pps[k] ? e->cfg.floor_pps[k] : 1;        /* cold start: ncold < 10, floor stands in */
		__u64 ratio = cl64(pps * 1000 / base, 0x7FFFFFFFU);
		__u64 pool = e->cfg.l3_rate[k] ? cl64(ppsu * 1000 / e->cfg.l3_rate[k], 0x7FFFFFFFU) : 0;
		__u64 drop = off ? cl64(n->drops * 1000 / off, 32767) : 0;
		__u64 xr[NFEAT] = { [F_PPS] = pps, [F_PPSU] = ppsu, [F_UNVR] = unver, [F_VS] = vs, [F_NEWSRC] = nsr, [F_UNIQ] = n->uniq,
				    [F_TOP1] = top1, [F_TOP8] = top8, [F_AVG] = avg, [F_SZMODE] = szm, [F_BURST] = 0, [F_BASE] = ratio,
				    [F_POOL] = pool, [F_DROP] = drop };
		int bad_r = -1;
		for (int i = 0; i < NFEAT && bad_r < 0; i++) if (a->raw[i] != xr[i]) bad_r = i;
		CHECK(bad_r < 0, "%s class %d: raw[%d]=%llu, contract says %llu", name, k, bad_r < 0 ? 0 : bad_r,
		      bad_r < 0 ? 0ULL : (unsigned long long)a->raw[bad_r], bad_r < 0 ? 0ULL : (unsigned long long)xr[bad_r]);
		if (n->try_ < 8) CHECK(a->raw[F_VS] == 1000, "%s class %d: fewer than 8 attempts must give verif_success 1000, got %llu", name, k, (unsigned long long)a->raw[F_VS]);
	}
	free(ts);
}

static void t_challenge_prefix(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct mode_s ms = {.mode = M_ATTACK};
	__u32 key = C_TCP;
	CHECK(!bpf_map_update_elem(e->m_mode, &key, &ms, BPF_ANY), "set TCP attack mode for quota test");
	key = C_TCP * LV_N + LV_CHAL;
	struct slice *slices = alloc_slices(e->ncpu);
	if (!slices) exit(2);
	CHECK(!bpf_map_lookup_elem(e->m_glob, &key, slices) && slices[0].tau_ns >= 8 * slices[0].T_ns,
	      "read the aggregate challenge meter");
	slices[0].tat = T0 + slices[0].tau_ns - 8 * slices[0].T_ns;
	CHECK(!bpf_map_update_elem(e->m_glob, &key, slices, BPF_ANY), "leave nine aggregate challenges");
	struct frame syn;
	unsigned answered = 0;
	for (unsigned i = 10; i < 50; i++) {
		f_tcp(&syn, ip4("192.168.10.0") | htonl(i), PROT, 40000, 443, 2, i, 0, MAC_N1);
		answered += run(e, &syn, OUT_IF, T0) == XDP_TX;
	}
	CHECK(answered == 8, "a busy prefix consumes only eight challenges, got %u", answered);
	f_tcp(&syn, ip4("198.18.0.100"), PROT, 40000, 443, 2, 100, 0, MAC_N1);
	CHECK(run(e, &syn, OUT_IF, T0) == XDP_TX, "the aggregate retains a challenge for a cold prefix");
	free(slices);
	env_free(e);
}

static void t_contract(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	int tsfd = mapfd(e->o, "tstate");
	const struct cinp nominal = { .off = 1600, .unver = 640, .bytes = 960000, .try_ = 100, .ok_ = 60, .drops = 400, .new_src = 5, .syn = 400,
				      .uniq = 77, .top1 = 480, .top8 = 800, .szh3 = 800 };
	struct cinp few = nominal; few.try_ = 7; few.ok_ = 0;
	struct cinp zero; memset(&zero, 0, sizeof(zero));
	struct cinp big = { .off = 1000000, .unver = 900000, .bytes = 1000000ULL * 40000, .try_ = 1000, .ok_ = 2000, .drops = 1000000ULL * 100,
			    .new_src = 700000, .uniq = 900000, .top1 = 1000000, .top8 = 2000000, .szh3 = 1000000 };
	contract_case(e, tsfd, "v5 nominal", &nominal);
	contract_case(e, tsfd, "v5 few attempts", &few);
	contract_case(e, tsfd, "v5 empty window", &zero);
	contract_case(e, tsfd, "v5 saturation", &big);
	env_free(e);
}

/* ---------------------------------------------------------------- TCP challenge (rancangan 6.3) */
static void t_challenge(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	int m_ver = mapfd(e->o, "chal_grants");
	struct skey vk = lapis_tcp_grant_key(ip4("192.168.10.50"), PROT, 443);
	struct verified_ent ve0;
	bpf_map_delete_elem(m_ver, &vk);

	struct frame f;
	f_tcp(&f, ip4("192.168.10.50"), PROT, 40000, 443, 0x02, 1, 0, MAC_N1);
	memmove(f.b + 16, f.b + 12, f.n - 12);
	p16(f.b, 12, 0x8100);
	p16(f.b, 14, 42);
	f.n += 4;
	__u32 mk = C_TCP; struct mode_s ms; memset(&ms, 0, sizeof(ms)); ms.mode = M_ATTACK;
	int rc_mode = bpf_map_update_elem(mapfd(e->o, "mode_map"), &mk, &ms, BPF_ANY);
	struct mode_s back; memset(&back, 0, sizeof(back));
	bpf_map_lookup_elem(mapfd(e->o, "mode_map"), &mk, &back);
	CHECK(rc_mode == 0 && back.mode == M_ATTACK, "test wrote mode_map[C_TCP]=M_ATTACK (rc=%d, read back %u)", rc_mode, back.mode);
	struct mode_s after; memset(&after, 0, sizeof(after));
	bpf_map_lookup_elem(mapfd(e->o, "mode_map"), &mk, &after);
	CHECK(after.mode == M_ATTACK, "mode_map still M_ATTACK before the SYN (read %u)", after.mode);
	int r = run(e, &f, OUT_IF, T0);
	CHECK(r == XDP_TX, "unverified 802.1Q SYN under attack gets a challenge, got %d", r);
	struct pkt parsed; lapis_parse_frame(f.b, f.b + f.n, &parsed);
	__u32 want = challenge_cookie(&e->cfg, &parsed, T0 / CHAL_BUCKET_NS);

	/* Rewrite the one-byte SYN payload and pad the resulting Ethernet frame. */
	struct frame pay_syn;
	f_tcp(&pay_syn, ip4("192.168.10.51"), PROT, 40001, 443, 0x02, 11, 0, MAC_N1);
	pay_syn.n = 55;
	p16(pay_syn.b, 16, 41);
	unsigned char out[2048];
	__u32 z0 = 0, out_if = OUT_IF;
	__u64 t_now = T0;
	bpf_map_update_elem(e->m_now, &z0, &t_now, BPF_ANY);
	bpf_map_update_elem(e->m_if, &z0, &out_if, BPF_ANY);
	LIBBPF_OPTS(bpf_test_run_opts, tp, .data_in = pay_syn.b, .data_size_in = pay_syn.n,
	            .data_out = out, .data_size_out = sizeof(out), .repeat = 1);
	CHECK(!bpf_prog_test_run_opts(e->pfd, &tp) && tp.retval == XDP_TX &&
	      tp.data_size_out == 60 && out[14] == 0x45 && rd16(out + 16) == 40,
	      "1-byte payload SYN challenged and rewritten to 60B (ret=%u len=%u)", tp.retval, tp.data_size_out);
	unsigned ip_sum = 0, tcp_sum = IPPROTO_TCP + 20;
	for (int i = 14; i < 34; i += 2) ip_sum += rd16(out + i);
	for (int i = 26; i < 34; i += 2) tcp_sum += rd16(out + i);
	for (int i = 34; i < 54; i += 2) tcp_sum += rd16(out + i);
	while (ip_sum >> 16) ip_sum = (ip_sum & 0xffff) + (ip_sum >> 16);
	while (tcp_sum >> 16) tcp_sum = (tcp_sum & 0xffff) + (tcp_sum >> 16);
	CHECK(ip_sum == 0xffff && tcp_sum == 0xffff && !memcmp(out + 54, (unsigned char[6]){}, 6),
	      "kernel XDP_TX produces valid IPv4/TCP checksums and zero Ethernet padding");

	/* A3: IPv4 options (ihl=24) + 16-byte TFO payload SYN must be challenged, strip options, and verify RST. */
	struct frame opt_syn;
	f_tcp(&opt_syn, ip4("192.168.10.52"), PROT, 40002, 443, 0x02, 22, 0, MAC_N1);
	memmove(opt_syn.b + 38, opt_syn.b + 34, 20);
	memset(opt_syn.b + 34, 0x01, 4);
	memset(opt_syn.b + 58, 0x55, 16);
	opt_syn.b[14] = 0x46;
	opt_syn.n = 74;
	p16(opt_syn.b, 16, 60);
	struct pkt opt_parsed; lapis_parse_frame(opt_syn.b, opt_syn.b + opt_syn.n, &opt_parsed);
	__u32 want52 = challenge_cookie(&e->cfg, &opt_parsed, T0 / CHAL_BUCKET_NS);
	LIBBPF_OPTS(bpf_test_run_opts, to, .data_in = opt_syn.b, .data_size_in = opt_syn.n,
	            .data_out = out, .data_size_out = sizeof(out), .repeat = 1);
	CHECK(!bpf_prog_test_run_opts(e->pfd, &to) && to.retval == XDP_TX &&
	      to.data_size_out == 60 && out[14] == 0x45 && rd16(out + 16) == 40 &&
	      rd16(out + 34) == 443 && rd16(out + 36) == 40002 && rd32(out + 42) == want52,
	      "IPv4-option + payload SYN challenged cleanly (ret=%u len=%u)", to.retval, to.data_size_out);

	struct frame bad;
	f_tcp(&bad, ip4("192.168.10.50"), PROT, 40000, 443, 0x04, want + 1, 0, MAC_N1);
	run(e, &bad, OUT_IF, T0 + 10);
	CHECK(bpf_map_lookup_elem(m_ver, &vk, &ve0) != 0, "RST with a wrong seq does not verify the source");

	struct frame good;
	f_tcp(&good, ip4("192.168.10.50"), PROT, 40000, 443, 0x04, want, 0, MAC_N1);
	struct slice *slices = alloc_slices(e->ncpu);
	if (!slices) exit(2);
	__u32 key = C_TCP * LV_N + LV_L4;
	CHECK(!bpf_map_lookup_elem(e->m_glob, &key, slices), "read TCP L4 slice");
	for (int cpu = 0; cpu < e->ncpu; cpu++) slices[cpu].tat = T0 + slices[cpu].tau_ns + L_NS;
	CHECK(!bpf_map_update_elem(e->m_glob, &key, slices, BPF_ANY), "exhaust TCP L4");
	CHECK(run(e, &good, OUT_IF, T0 + 15) == XDP_DROP_ && why(e, C_TCP, W_DROP_L4) == 1,
	      "valid RST is subject to L4");
	CHECK(bpf_map_lookup_elem(m_ver, &vk, &ve0) != 0, "rejected RST earns no grant");
	for (int cpu = 0; cpu < e->ncpu; cpu++) slices[cpu].tat = 0;
	CHECK(!bpf_map_update_elem(e->m_glob, &key, slices, BPF_ANY), "restore TCP L4");
	free(slices);
	r = run(e, &good, OUT_IF, T0 + 20);
	CHECK(r == 1 /* XDP_DROP */, "RST with the cookie seq is dropped, got %d", r);
	CHECK(bpf_map_lookup_elem(m_ver, &vk, &ve0) == 0, "RST with the cookie seq verifies the source");

	ms.mode = M_NORMAL;
	ms.since_epoch = 1;
	bpf_map_update_elem(mapfd(e->o, "mode_map"), &mk, &ms, BPF_ANY);
 __u64 expiry = ve0.exp_ns;
 run(e, &good, OUT_IF, T0 + 30);
 CHECK(!bpf_map_lookup_elem(m_ver, &vk, &ve0) && ve0.exp_ns == expiry && why(e,C_TCP,W_CHALLENGE_OK)==1, "proof replay never renews or revalidates");
 struct frame opt_rst;
 f_tcp(&opt_rst, ip4("192.168.10.52"), PROT, 40002, 443, 0x04, want52, 0, MAC_N1);
 struct skey vk52 = lapis_tcp_grant_key(ip4("192.168.10.52"), PROT, 443);
 CHECK(run(e, &opt_rst, OUT_IF, T0 + 35) == XDP_DROP_ &&
       bpf_map_lookup_elem(m_ver, &vk52, &ve0) == 0 && why(e,C_TCP,W_CHALLENGE_OK)==2,
       "RST for IPv4-option + payload challenge verifies source");
 e->cfg.flags &= ~F_ENFORCE; env_cfg_write(e);
 CHECK(run(e,&good,OUT_IF,T0+40)==XDP_PASS_, "observe never swallows a cookie RST");
 vk.pad=80;
 CHECK(bpf_map_lookup_elem(m_ver,&vk,&ve0)!=0, "proof grants no other service");
 env_free(e);
}

/* Regression checks derived from the audit; expectations are independent of parser parity. */
static void t_security_regress(void)
{
 struct env *e=env_new(OBJ,0,0); struct frame f; __u32 z=0;
 struct skey vk=lapis_tcp_grant_key(S(100),PROT,80);struct verified_ent ve;
 f_tcp(&f,PROT,S(100),80,40000,0x12,7000,5001,MAC_N3);run(e,&f,IN_IF,T0);
 f_tcp(&f,S(100),PROT,40000,80,0x10,5002,7001,MAC_N1);run(e,&f,OUT_IF,T0+1);
 CHECK(bpf_map_lookup_elem(e->m_verified,&vk,&ve)!=0,"correct ACK with wrong client SEQ must not verify");
 struct hs_key hk={.cip=S(101),.sip=PROT,.cport=40001,.sport=80};struct hs_ent hs;
 f_tcp(&f,PROT,S(101),80,40001,0x12,8000,6001,MAC_N3);f.n=58;p16(f.b,16,44);p16(f.b,20,0x2000);
 CHECK(run(e,&f,IN_IF,T0+2)==XDP_PASS_,"reverse fragment remains ordinary traffic");
 CHECK(bpf_map_lookup_elem(e->m_hs,&hk,&hs)!=0,"fragmented SYN-ACK cannot create handshake evidence");
 __u32 cls=e->slot * C_N + C_TCP;struct mode_s ms={.mode=M_ATTACK};bpf_map_update_elem(e->m_mode,&cls,&ms,BPF_ANY);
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
 ts->window_gen_id=e->gen;ts->policy_slot=e->slot;
 bpf_map_update_elem(tsfd,&z,ts,BPF_ANY);
 memset(&f,0,sizeof(f));f.n=64;f.b[14]=PH_HLL3;run_prog(e,"t_phase",&f);
 bpf_map_lookup_elem(tsfd,&z,ts);
 CHECK(ts->c[C_UDP].uniq==3 && ts->c[C_UDP].new_src==3,"all HLL register positions merged (uniq=%u)",ts->c[C_UDP].uniq);
 free(hr);free(tags);free(ts);
 /* 16-way config exercises arithmetic even on a two-CPU test machine. */
 e->cfg.ncpu=16;gcra_set(&e->cfg.l3[C_ARP],1,1);env_cfg_write(e);
 f.b[14]=PH_REBAL;run_prog(e,"t_phase",&f);
 struct slice *sl=alloc_slices(e->ncpu);__u32 ix=(e->slot * C_N+C_ARP)*LV_N+LV_L3;
 bpf_map_lookup_elem(e->m_glob,&ix,sl);
 CHECK(sl[0].T_ns==L_NS && !sl[0].tau_ns && sl[0].gen_id==e->gen,
       "one pps with burst one uses the shared meter at 1s across 16 CPUs");
 if(e->ncpu>1)CHECK(!sl[1].gen_id,"shared meter does not seed a second bucket");
 free(sl);env_free(e);
}

static __u32 drive_phase(struct env *e, unsigned ph, __u64 now)
{
 __u32 z=0;struct frame f={0};f.n=64;f.b[14]=ph;
 if (bpf_map_update_elem(e->m_now,&z,&now,BPF_ANY)) { perror("phase clock");exit(2); }
 __u32 duration;
 run_prog_timed(e,"t_phase",&f,&duration);
 return duration;
}

struct window_evidence {
	__u64 gen;
	unsigned classes, factor, cpus, losses, tcp_off, tcp_pass;
};

static int collect_window_evidence(void *context, void *data, size_t size)
{
	struct window_evidence *seen = context;
	const struct lapis_event *event = data;
	if (size != sizeof(*event) || event->type != EV_WINDOW) return 0;
	CHECK(event->window_gen_id == seen->gen && event->aux0 == seen->losses,
	      "window carries generation and event loss");
	CHECK(event->sketch_factor == seen->factor && event->sampled_cpus == seen->cpus,
	      "window carries the per-CPU sketch sampling evidence");
	CHECK(event->abi == LAPIS_ABI && event->macro_engine == V4_ENG_R_PLUS &&
	      event->v5_mode == V5_MODE_TWOTIER && event->ml_ready == 0,
	      "window reports explicit ABI 15 macro/v5 telemetry");
	if (event->cls < C_N) seen->classes |= 1U << event->cls;
	if (event->cls == C_TCP)
		CHECK(event->off_ver == seen->tcp_off && event->pass_ver == seen->tcp_pass,
		      "window preserves offered and admitted proof separately");
	return 0;
}

static void t_window_evidence(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct tstate state = {.window_gen_id = e->gen, .ep_old = 1, .ws_old = T0,
	                       .we_old = T0 + e->cfg.window_ns, .dt_ns = e->cfg.window_ns,
	                       .valid = 1, .ev_drops = 7};
	state.c[C_TCP].off_pkts = state.c[C_TCP].off_ver = 2;
	state.c[C_TCP].pass_ver = 1;
	CHECK(!bpf_map_update_elem(mapfd(e->o, "tstate"), &(__u32){0}, &state, BPF_ANY), "set completed window fixture");
	struct window_evidence seen = {.gen = e->gen, .factor = 1, .losses = 7, .tcp_off = 2, .tcp_pass = 1};
	struct ring_buffer *reader = ring_buffer__new(e->m_events, collect_window_evidence, &seen, NULL);
	CHECK(reader != NULL, "open real ring buffer");
	if (reader) {
		drive_phase(e, PH_DECIDE, state.we_old);
		CHECK(ring_buffer__consume(reader) >= C_N && seen.classes == (1U << C_N) - 1, "all class events emitted");
		ring_buffer__free(reader);
	}
	env_free(e);
}

static void t_overload(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	e->cfg.cpu_overload_pps = 100;
	e->cfg.sketch_factor = 4;
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);
	struct hll_reg expected = {};
	for (unsigned i = 1; i <= 8; i++) {
		__u32 source = htonl(ntohl(S(100)) + i - 1);
		struct frame f;
		f_icmp(&f, source, PROT, 8, 0, i, MAC_N1);
		CHECK(run(e, &f, OUT_IF, T0 + i) == XDP_PASS_, "echo request follows the ordinary budget");
		if (i == 1 || !(i & 3)) {
			__u64 h = mix64(source ^ ((__u64)e->cfg.seed << 32 | 0x9e3779b9U));
			__u32 j = hll_idx(h) & (HLL_M - 1), rho = hll_rho(h);
			if (rho > expected.r[j]) expected.r[j] = rho;
		}
	}
	CHECK(pcb_sum(e, 1).off_pkts[C_ICMP] == 8, "all packets remain in offered counts");
	struct hll_reg *regs = calloc(e->ncpu, sizeof(*regs));
	struct ss_bank *sketch = calloc(e->ncpu, sizeof(*sketch));
	if (!regs || !sketch) exit(2);
	CHECK(!bpf_map_lookup_elem(e->m_hll, &(__u32){C_N + C_ICMP}, regs) &&
	      !memcmp(&regs[0], &expected, sizeof(expected)), "HLL receives packets 1, 4 and 8");
	CHECK(!bpf_map_lookup_elem(e->m_ss, &(__u32){1}, sketch), "read Space-Saving bank");
	unsigned updates = 0;
	for (unsigned i = 0; i < SS_SETS * SS_WAYS; i++) updates += sketch[0].e[i].cnt;
	CHECK(updates == 3, "Space-Saving receives exactly three eligible packets");
	free(sketch);
	free(regs);
	__u64 end = T0 + e->cfg.window_ns;
	drive_phase(e, PH_ROTATE, end);
	drive_phase(e, PH_SUM, end + e->cfg.settle_ns);
	struct window_evidence seen = {.gen = e->gen, .factor = 4, .cpus = 1};
	struct ring_buffer *reader = ring_buffer__new(e->m_events, collect_window_evidence, &seen, NULL);
	CHECK(reader != NULL, "open real sampled window reader");
	if (reader) {
		drive_phase(e, PH_DECIDE, end + e->cfg.settle_ns);
		CHECK(ring_buffer__consume(reader) >= C_N && seen.classes == (1U << C_N) - 1, "sampled class events emitted");
		ring_buffer__free(reader);
	}
	env_free(e);
}

static void t_tcp_cps(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, F_CHALLENGE);
	CHECK(!cfg_set_tcp_cps(&e->cfg, 0, 443, 100, 30), "set wildcard TCP admission");
	CHECK(!cfg_set_tcp_cps(&e->cfg, PROT, 443, 2, 1), "set exact TCP admission");
	env_cfg_write(e);
	struct frame f;
	f_tcp(&f, S(100), PROT, 40000, 443, 2, 5000, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "configured service admits an initial SYN");
	f_tcp(&f, S(101), PROT, 40001, 443, 2, 5000, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 1) == XDP_DROP_ && why(e, C_TCP, W_DROP_TCP_CPS) == 1,
	      "exact service aggregates across sources and takes precedence over wildcard");
	CHECK(!cfg_set_tcp_cps(&e->cfg, 0, 80, 8, 4), "insert a service ahead of the existing rule");
	env_cfg_write(e);
	CHECK(run(e, &f, OUT_IF, T0 + 2) == XDP_DROP_ && why(e, C_TCP, W_DROP_TCP_CPS) == 2,
	      "staging carries service debt even when rule index changes");
	f_tcp(&f, S(101), PROT, 40001, 443, 0x10, 5000, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 3) == XDP_PASS_, "non-SYN packets do not spend the service admission budget");
	f_tcp(&f, S(101), PROT, 40001, 443, 2, 5000, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + L_NS / 2) == XDP_PASS_, "a new slot becomes available after the configured interval");

	f_done(&f, 14 + 20 + 24);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + L_NS) == XDP_PASS_, "an inspectable first SYN fragment spends a service unit");
	CHECK(run(e, &f, OUT_IF, T0 + L_NS + 1) == XDP_DROP_ && why(e, C_TCP, W_DROP_TCP_CPS) == 3,
	      "first fragment shares the existing per-service SYN meter");
	f.b[47] = 0x10;
	CHECK(run(e, &f, OUT_IF, T0 + L_NS + 2) == XDP_PASS_, "inspectable ACK fragment does not spend a SYN unit");
	f_done(&f, 14 + 20 + 8);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS) == XDP_DROP_ && why(e, C_N, W_DROP_MALFORMED) == 1,
	      "tiny first TCP fragment is rejected before the service meter");
	p16(f.b, 36, 8443);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 1) == XDP_DROP_, "tiny first TCP fragments are also rejected on unmetered services");
	env_free(e);
}

static void t_udp_fragment_admission(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE | F_UDP_DEFDROP, 0);
	const __u16 client_port = 19001;
	gcra_set(&e->cfg.dns_unm, 1, 1);
	env_cfg_write(e);
	struct frame f;
	f_udp(&f, S(100), PROT, 40000, 9000, 24, MAC_N1);
	f_done(&f, 14 + 20 + 16);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "UDP first fragment to a registered server");
	p16(f.b, 36, client_port);
	CHECK(run(e, &f, OUT_IF, T0 + 1) == XDP_DROP_ && why(e, C_UDP, W_DROP_GUARD) == 1,
	      "UDP first fragment without a service or association");

	struct frame query;
	f_udp(&query, PROT, S(100), client_port, 40000, 8, MAC_N3);
	CHECK(run(e, &query, IN_IF, T0 + 2) == XDP_PASS_, "observe reverse UDP association");
	CHECK(run(e, &f, OUT_IF, T0 + 3) == XDP_PASS_ && !why(e, C_UDP, W_PASS_VERIFIED),
	      "associated first fragment remains in the ordinary budget");
	p16(f.b, 20, 2);
	CHECK(run(e, &f, OUT_IF, T0 + 4) == XDP_PASS_, "later fragment uses ordinary fragment admission");

	f_udp(&f, S(100), PROT, 53, 9002, 24, MAC_N1);
	f_done(&f, 14 + 20 + 16);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + 5) == XDP_PASS_ && !why(e, C_DNS, W_PASS_DNS_MATCH),
	      "fragmented DNS starts in the unmatched budget");
	int verdict = run(e, &f, OUT_IF, T0 + 6);
	unsigned long long quota_drops = why(e, C_DNS, W_DROP_DNS_UNM);
	CHECK(verdict == XDP_DROP_ && quota_drops == 1,
	      "fragmented DNS shares the unmatched quota (verdict=%d quota_drops=%llu)", verdict, quota_drops);
	p16(f.b, 36, 49000);
	CHECK(run(e, &f, OUT_IF, T0 + 7) == XDP_DROP_ && why(e, C_UDP, W_DROP_GUARD) == 2,
	      "source port 53 does not bypass UDP service admission");
	env_free(e);
}

static void t_management(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	e->cfg.mgmt = (struct lapis_mgmt){.src = S(100), .dst = PROT, .port = 22};
	gcra_set(&e->cfg.mgmt.limit, 1, 1);
	env_cfg_write(e);
	env_slices(e);
	struct frame f;
	f_tcp(&f, S(100), PROT, 40000, 22, 2, 5000, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_ && !why(e, C_TCP, W_PASS_MGMT),
	      "initial SYN uses the ordinary budget");
	f_tcp(&f, PROT, S(100), 22, 40000, 0x12, 7000, 5001, MAC_N3);
	CHECK(run(e, &f, IN_IF, T0 + 1) == XDP_PASS_, "observe outbound SYN-ACK");
	__u32 key = (e->slot * C_N + C_TCP) * LV_N + LV_L4;
	struct slice *slices = alloc_slices(e->ncpu);
	if (!slices) exit(2);
	CHECK(!bpf_map_lookup_elem(e->m_glob, &key, slices), "read ordinary TCP budget");
	for (int cpu = 0; cpu < e->ncpu; cpu++) slices[cpu].tat = T0 + slices[cpu].tau_ns + 5 * L_NS;
	CHECK(!bpf_map_update_elem(e->m_glob, &key, slices, BPF_ANY), "exhaust ordinary TCP budget");
	free(slices);
	f_tcp(&f, S(100), PROT, 40000, 22, 0x10, 5001, 7001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 2) == XDP_PASS_ && why(e, C_TCP, W_PASS_MGMT) == 1,
	      "matching ACK has independent quota and commits handshake proof");
	CHECK(run(e, &f, OUT_IF, T0 + 3) == XDP_DROP_ && why(e, C_TCP, W_DROP_MGMT) == 1,
	      "management quota remains finite for the established flow");
	f_tcp(&f, S(100), PROT, 40000, 443, 0x10, 5001, 7001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 4) == XDP_DROP_ && why(e, C_TCP, W_DROP_L4) == 1,
	      "a different service on the same source uses ordinary quota");
	f_tcp(&f, PROT, S(100), 22, 41000, 2, 8000, 0, MAC_N3);
	CHECK(run(e, &f, IN_IF, T0 + 5) == XDP_PASS_, "observe pending outbound connection");
	f_tcp(&f, S(100), PROT, 41000, 22, 0x10, 5001, 8001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + L_NS + 2) == XDP_DROP_ && why(e, C_TCP, W_DROP_L4) == 2,
	      "outbound SYN state cannot spend the management reserve");
	f_tcp(&f, S(100), PROT, 40000, 22, 0x10, 5001, 7001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + L_NS + 3) == XDP_PASS_ && why(e, C_TCP, W_PASS_MGMT) == 2,
	      "verified management flow recovers when its quota refills");
	struct mode_s ms = {.mode = M_ATTACK};
	__u32 mkey = e->slot * C_N + C_TCP;
	CHECK(!bpf_map_update_elem(e->m_mode, &mkey, &ms, BPF_ANY), "enter M_ATTACK for TCP");
	f_tcp(&f, S(100), PROT, 42000, 22, 0x02, 9100, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 3 * L_NS) == XDP_PASS_ && why(e, C_TCP, W_PASS_MGMT) == 3,
	      "new management SYN establishes under LV_MGMT during M_ATTACK when L4 is saturated");
	env_free(e);
}

/* Synthetic outstanding writers exercise the production wait path. They do
 * not substitute for simultaneous RX CPUs on real hardware. */
static void t_window_sync(void)
{
 struct env *e=env_new(OBJ,F_ENFORCE,0);__u32 z=0;struct frame f;
 CHECK(e->cfg.flags & F_IPV6_GUARD_L4, "F_IPV6_GUARD_L4 is enabled by default");
 /* A5: default cfg guards IPv6 extension-header chains out of the box without manual opt-in. */
 __u8 r6[16]={0xfe,0x80,[15]=1}, l6[16]={0x20,1,0xd,0xb8,[15]=4};
 struct frame f6;
 f_ipv6(&f6, r6, l6, 0, 64, 48);
 f6.b[54]=60; f6.b[62]=43; f6.b[70]=44; f6.b[78]=60; f6.b[54+4*8]=17;
 CHECK(run(e, &f6, OUT_IF, T0) == XDP_DROP_ && why(e, C_N, W_DROP_IPV6_EXT) == 1,
       "default cfg_defaults() guards IPv6 oversized extension headers");

 int fd=mapfd(e->o,"tstate"), m_win=mapfd(e->o,"win_cpu");
 struct tstate *ts=calloc(1,sizeof(*ts));
 struct win_cpu_s *w=calloc(e->ncpu,sizeof(*w));
 struct epoch_s ep={.epoch=1,.ws_ns=T0};
 w[0].active[1]=1;
 CHECK(!bpf_map_update_elem(e->m_epoch,&z,&ep,BPF_ANY) &&
       !bpf_map_update_elem(m_win,&z,w,BPF_ANY),"seed delayed writer fixture");
 drive_phase(e,PH_ROTATE,T0+L_NS);
 bpf_map_lookup_elem(e->m_epoch,&z,&ep);
 bpf_map_lookup_elem(m_win,&z,w);
 CHECK(ep.epoch==2 && ep.ws_ns==T0+L_NS && w[0].active[1]==1,"rotation preserves old writer and coherent metadata");
 drive_phase(e,PH_SUM,T0+10*L_NS);bpf_map_lookup_elem(fd,&z,ts);
 CHECK(ts->phase==PH_SUM,"SUM waits beyond settle_ns for the old writer");
 drive_phase(e,PH_ROTATE,T0+2*L_NS);bpf_map_lookup_elem(e->m_epoch,&z,&ep);
 CHECK(ep.epoch==2,"cannot reuse bank with a live writer");
 w[0].active[1]=0;bpf_map_update_elem(m_win,&z,w,BPF_ANY);
 drive_phase(e,PH_SUM,T0+10*L_NS);bpf_map_lookup_elem(fd,&z,ts);
 CHECK(ts->phase==PH_HLL0 && ts->valid,"closed empty bank becomes readable after last writer");
 f_udp(&f,S(100),PROT,20000,9,18,MAC_N1);run(e,&f,OUT_IF,T0+L_NS+1);
 bpf_map_lookup_elem(m_win,&z,w);
 CHECK(w[0].active[0]==0 && w[0].active[1]==0,"packet exit releases bank registration");
 drive_phase(e,PH_ROTATE,T0+2*L_NS);drive_phase(e,PH_SUM,T0+2*L_NS);
 bpf_map_lookup_elem(fd,&z,ts);
 CHECK(ts->valid && ts->off_total==1 && ts->c[C_UDP].off_pkts==1,"closed bank contains the exact forward count");
 free(w);free(ts);env_free(e);
}
static void t_watchdog(void)
{
 struct env *e=env_new(OBJ,0,0);__u32 z=0,k=C_TCP;int fd=mapfd(e->o,"tstate");
 struct tstate *ts=calloc(1,sizeof(*ts));struct mode_s ms;struct frame f;
 ts->ep_old=1;ts->window_gen_id=e->gen;ts->policy_slot=e->slot;bpf_map_update_elem(fd,&z,ts,BPF_ANY);
 for(unsigned i=1;i<=4;i++) {
  drive_phase(e,PH_DECIDE,T0);__u32 mode_key = e->slot * C_N + k;bpf_map_lookup_elem(e->m_mode,&mode_key,&ms);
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
	struct env *e = env_new(OBJ, 0, 0); struct frame f;
	struct hs_key hk = { .cip = S(100), .sip = PROT, .cport = 40000, .sport = 22 }; struct flow_ent fe;
	f_tcp(&f, PROT, S(100), 22, 40000, 0x12, 7000, 5001, MAC_N3); run(e, &f, IN_IF, T0);
	CHECK(bpf_map_lookup_elem(e->m_flow, &hk, &fe) != 0, "SYN-ACK alone creates no long flow");
	f_tcp(&f, S(100), PROT, 40000, 22, 0x10, 5001, 7001, MAC_N1); run(e, &f, OUT_IF, T0 + 1000);
	CHECK(!bpf_map_lookup_elem(e->m_flow, &hk, &fe) &&
	      fe.exp_ns == ((T0 + 1000 + (__u64)e->cfg.flow_idle_s * L_NS) | FLOW_PASSIVE_BIT),
	      "completed handshake creates a flow for flow_idle_s");
	unsigned long long fl = why(e, C_TCP, W_PASS_FLOW);
	f_tcp(&f, S(100), PROT, 40000, 22, 0x18, 5002, 7001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 300 * L_NS) == XDP_PASS_ && why(e, C_TCP, W_PASS_FLOW) == fl + 1, "ACK after the 60 s verified TTL rides the flow");
	f_tcp(&f, S(100), PROT, 40000, 22, 0x02, 9000, 0, MAC_N1); run(e, &f, OUT_IF, T0 + 300 * L_NS + 1000);
	f_tcp(&f, S(100), PROT, 40001, 22, 0x10, 5002, 7001, MAC_N1); run(e, &f, OUT_IF, T0 + 300 * L_NS + 2000);
	CHECK(why(e, C_TCP, W_PASS_FLOW) == fl + 1, "SYN and other-tuple ACK never ride the flow");
	f_tcp(&f, PROT, S(100), 22, 40000, 0x04, 7002, 0, MAC_N3); run(e, &f, IN_IF, T0 + 301 * L_NS);
	CHECK(!bpf_map_lookup_elem(e->m_flow, &hk, &fe) && !fe.exp_ns, "host RST revokes the flow");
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
	      fe.exp_ns == ((T0 + 302 * L_NS + 1 + FLOW_CLOSE_NS) | FLOW_CLOSING_BIT | FLOW_PASSIVE_BIT),
	      "host ACK cannot refresh a closing flow");
	struct hs_key active = {.cip = S(100), .sip = PROT, .cport = 443, .sport = 50002};
	__u64 active_at = T0 + 303 * L_NS;
	f_tcp(&f, PROT, S(100), 50002, 443, 0x02, 1000, 0, MAC_N3);
	CHECK(run(e, &f, IN_IF, active_at) == XDP_PASS_ && bpf_map_lookup_elem(e->m_flow, &active, &fe) != 0,
	      "outbound SYN does not grant an established flow");
	fl = why(e, C_TCP, W_PASS_FLOW);
	f_tcp(&f, S(100), PROT, 443, 50002, 0x10, 1001, 1001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, active_at + 1) == XDP_PASS_ && why(e, C_TCP, W_PASS_FLOW) == fl &&
	      bpf_map_lookup_elem(e->m_flow, &active, &fe) != 0, "inbound ACK uses ordinary admission until active open completes");
	f_tcp(&f, PROT, S(100), 50002, 443, 0x10, 1002, 2001, MAC_N3);
	CHECK(run(e, &f, IN_IF, active_at + 2) == XDP_PASS_ && bpf_map_lookup_elem(e->m_flow, &active, &fe) != 0,
	      "local ACK outside the SYN sequence interval does not promote the flow");
	f_tcp(&f, S(100), PROT, 443, 50002, 0x12, 2000, 1001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, active_at + 3) == XDP_PASS_, "server reply remains eligible for admission");
	f_tcp(&f, PROT, S(100), 50002, 443, 0x10, 1001, 2001, MAC_N3);
	CHECK(run(e, &f, IN_IF, active_at + 4) == XDP_PASS_ && !bpf_map_lookup_elem(e->m_flow, &active, &fe) &&
	      fe.exp_ns == ((active_at + 4 + (__u64)e->cfg.flow_idle_s * L_NS) | FLOW_ACTIVE_BIT),
	      "matching local ACK confirms the active flow");
	f_tcp(&f, S(100), PROT, 443, 50002, 0x10, 2001, 1001, MAC_N1);
	CHECK(run(e, &f, OUT_IF, active_at + 5) == XDP_PASS_ && why(e, C_TCP, W_PASS_FLOW) == fl + 1,
	      "inbound ACK uses verified flow only after confirmation");
	int o = f_eth(&f, MAC_N2, MAC_N1, 0x0800); o = f_ip(&f, o, S(100), PROT, 47, 0); f_done(&f, o + 20);
	CHECK(run(e, &f, OUT_IF, T0 + 303 * L_NS) == XDP_DROP_ && why(e, C_N, W_DROP_PROTO) == 1, "GRE toward the protected host is dropped in enforce");
	o = f_eth(&f, MAC_N2, MAC_N3, 0x0800); o = f_ip(&f, o, PROT, S(100), 47, 0); f_done(&f, o + 20);
	CHECK(run(e, &f, IN_IF, T0 + 304 * L_NS) == XDP_PASS_, "protected host egress is never policed");
	env_free(e);
}

static void t_dns_query_matching_and_expiry(void)
{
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

static void t_timer_rearm(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct frame f = {.n = 64};
	f.b[14] = 1;
	CHECK(run_prog(e, "lapis_admin", &f) == XDP_PASS_, "first timer start succeeds");
	f.b[14] = 2;
	CHECK(run_prog(e, "lapis_admin", &f) == XDP_PASS_, "timer stop succeeds");
	f.b[14] = 1;
	CHECK(run_prog(e, "lapis_admin", &f) == XDP_PASS_, "timer restarts after stop");
	f.b[14] = 2;
	run_prog(e, "lapis_admin", &f);
	env_free(e);
}

static void t_generation(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	__u32 zero = 0, slot = 1;
	struct lapis_gen_bundle b = {};
	CHECK(!lapis_bundle_read(e->m_bundle, 0, &b), "read active bundle");
	b.gen_id = 2;
	b.schema_hash ^= 1;
	struct lapis_admin_tx req = {.tx_id = 2, .gen_id = 2, .slot = slot, .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_bundle_stage(e->m_bundle, slot, &b), "test stage wrong schema");
	struct skey healthy_key = {.id = S(101), .cls = C_TCP};
	struct blocked_ent healthy_block = {.exp_ns = T0 + 10 * L_NS, .created_gen_id = 1};
	CHECK(e->policy.blocks >= 0 && !bpf_map_update_elem(e->policy.blocks, &healthy_key, &healthy_block, BPF_ANY),
	      "seed a healthy block in flat blocked map before staging the trial");
	CHECK(!lapis_stage_policy(&e->policy, 0, slot), "stage isolated policy maps");
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req) == -EINVAL, "reject same-size schema mismatch");
	b.schema_hash = LAPIS_SCHEMA_HASH;
	b.cfg.flags &= ~(F_ENFORCE | F_CHALLENGE);
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, 0, slot, &b), "stage gen 2");
	CHECK(!lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm gen 2");
	struct mode_s candidate_mode = {.mode = M_ATTACK}, healthy_mode;
	__u32 candidate_mode_key = slot * C_N + C_TCP, healthy_mode_key = C_TCP;
	CHECK(!bpf_map_update_elem(e->m_mode, &candidate_mode_key, &candidate_mode, BPF_ANY),
	      "candidate can change its own defense mode");
	struct lapis_admin_tx busy = {.tx_id = 3, .gen_id = 2, .slot = slot, .deadline_boot_ns = T0 + 2 * L_NS};
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &busy) == -EBUSY,
	      "pending generation excludes a second ARM");
	CHECK(!lapis_bundle_read(e->m_bundle, slot, &b) && b.gen_id == 2,
	      "rejected publication preserves the active slot");

	drive_phase(e, PH_SUM, T0);
	struct tstate ts;
	int tsfd = mapfd(e->o, "tstate");
	CHECK(!bpf_map_lookup_elem(tsfd, &zero, &ts) && !ts.valid && ts.generation_changed,
	      "transition window invalidated during SUM");
	drive_phase(e, PH_REBAL, T0 + 1);
	CHECK(!bpf_map_lookup_elem(tsfd, &zero, &ts) && ts.last_rebal_gen_id == 2,
	      "REBAL published new generation");

	struct skey key = {.id = S(100), .cls = C_TCP};
	struct blocked_ent block = {.exp_ns = T0 + 10 * L_NS, .created_gen_id = 2};
	struct blocked_ent copied;
	CHECK(!bpf_map_lookup_elem(e->policy.blocks, &healthy_key, &copied) &&
	      copied.created_gen_id == 1, "flat blocked map retains healthy block with zero copy (W4-04)");
	CHECK(!bpf_map_update_elem(e->policy.blocks, &key, &block, BPF_ANY), "create trial block");
	struct frame syn;
	f_tcp(&syn, key.id, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	CHECK(run(e, &syn, OUT_IF, req.deadline_boot_ns - 1000000ULL) == XDP_PASS_,
	      "trial observe policy applies 1 ms before expiry");
	CHECK(why(e, C_TCP, W_DROP_BLOCKED) == 1, "trial block was observed");
	CHECK(run(e, &syn, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "expired trial block ignored at deadline (rejected_gen)");
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_CONFIRM_TX, &req) == -ESTALE, "late confirm rejected");
	struct lapis_tx_ctrl tx;
	CHECK(!lapis_tx_read(e->m_tx, &tx) && tx.state == TX_EXPIRED &&
	      tx.fallback_slot == 0 && tx.fallback_gen_id == 1, "automatic rollback selects healthy generation");
	drive_phase(e, PH_REBAL, req.deadline_boot_ns);
	CHECK(!bpf_map_lookup_elem(e->m_mode, &healthy_mode_key, &healthy_mode) &&
	      healthy_mode.mode == M_NORMAL, "rollback preserves the healthy defense mode");
	CHECK(!bpf_map_lookup_elem(tsfd, &zero, &ts) && ts.policy_slot == tx.fallback_slot &&
	      ts.last_rebal_gen_id == tx.fallback_gen_id, "rollback rebalances the healthy budget slot");
	f_tcp(&syn, healthy_key.id, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	CHECK(run(e, &syn, OUT_IF, req.deadline_boot_ns + 1) == XDP_DROP_, "healthy enforce block survives");

	slot = lapis_staging_slot(&tx);
	b.gen_id = 3;
	req = (struct lapis_admin_tx){.tx_id = 3, .gen_id = 3, .slot = slot, .deadline_boot_ns = T0 + 2 * L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, tx.fallback_slot, slot, &b) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm fresh transaction after expiration");
	__u64 early = req.deadline_boot_ns - 1000000ULL;
	CHECK(!bpf_map_update_elem(e->m_now, &zero, &early, BPF_ANY) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_CONFIRM_TX, &req), "confirm 1 ms before deadline");
	CHECK(!lapis_tx_read(e->m_tx, &tx) && tx.state == TX_CONFIRMED &&
	      tx.cur_slot == tx.fallback_slot && tx.fallback_gen_id == 3, "confirmed generation becomes fallback");
	CHECK(lapis_tx_command(e->admin_fd, ADMIN_EXPIRE_TX, &req) == -ESTALE, "confirmed state is terminal");

	b.gen_id = 4;
	b.cfg.flags = F_PASSIVE;
	CHECK(!lapis_bundle_publish_confirmed(e->m_bundle, e->m_tx, e->admin_fd, &e->policy, &b),
	      "establish passive fallback for first attach");
	CHECK(!lapis_tx_read(e->m_tx, &tx), "read passive generation");
	b.gen_id = 5;
	b.cfg = e->cfg;
	cfg_prepare_slices(&b.cfg);
	req = (struct lapis_admin_tx){.tx_id = 5, .gen_id = 5, .first_attach = 1,
		.slot = lapis_staging_slot(&tx), .deadline_boot_ns = T0 + 3 * L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, tx.cur_slot, req.slot, &b) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm first attach with passive fallback");
	struct frame udp;
	f_udp(&udp, S(100), PROT, 40000, 9999, 20, MAC_N1);
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_, "first-attach trial enforces");
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "first-attach expiry selects passive fallback");
	CHECK(!lapis_tx_read(e->m_tx, &tx) && tx.state == TX_EXPIRED && tx.fallback_gen_id == 4,
	      "expired first attach preserves the passive generation");
	env_free(e);
}

static void t_bundle_integrity(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE | F_UDP_DEFDROP, 0);
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle original;
	CHECK(!lapis_tx_read(e->m_tx, &tx), "read integrity test transaction");
	CHECK(!lapis_bundle_read(e->m_bundle, tx.cur_slot, &original), "read integrity test bundle");
	struct frame frame;
	f_udp(&frame, S(100), PROT, 40000, 9999, 20, MAC_N1);
	CHECK(run(e, &frame, OUT_IF, T0) == XDP_DROP_, "valid enforce policy denies unregistered UDP");
	for (unsigned fault = 0; fault < 3; fault++) {
		struct lapis_gen_bundle corrupt = original;
		if (fault == 0) corrupt.gen_id++;
		else if (fault == 1) corrupt.schema_hash ^= 1;
		else if (fault == 2) corrupt.cfg.abi++;
		CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &corrupt), "publish malformed test-only snapshot");
		CHECK(run(e, &frame, OUT_IF, T0 + fault + 1) == XDP_DROP_, "invalid bundle must not pass traffic, fault=%u", fault);
		CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &original), "restore valid bundle");
	}
	original.cfg.flags = F_PASSIVE;
	CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &original), "publish validated passive test snapshot");
	CHECK(run(e, &frame, OUT_IF, T0 + 10) == XDP_PASS_, "valid passive policy intentionally passes traffic");
	original.gen_id++;
	CHECK(!lapis_bundle_stage(e->m_bundle, tx.cur_slot, &original), "publish passive flag with mismatched generation");
	CHECK(run(e, &frame, OUT_IF, T0 + 11) == XDP_DROP_, "passive flag cannot authorize an invalid snapshot");
	env_free(e);
}

static void t_manual_block(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	__u32 ip = S(121);
	struct manual_block rule = {.expires[C_TCP - C_ICMP] = T0 + 2 * L_NS};
	int fd = mapfd(e->o, "manual_blocks");
	CHECK(!bpf_map_update_elem(fd, &ip, &rule, BPF_ANY), "publish operator TTL in the read-only-for-BPF hash");
	struct lapis_gen_bundle b = {};
	CHECK(!lapis_bundle_read(e->m_bundle, e->slot, &b), "read confirmed bundle");
	b.gen_id++;
	struct lapis_admin_tx req = {.tx_id = b.gen_id, .gen_id = b.gen_id, .slot = 1,
	                             .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, e->slot, req.slot, &b) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm with a shared operator rule");
	struct frame f;
	f_udp(&f, ip, PROT, 40000, 9000, 16, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "TCP rule does not block UDP");
	f_tcp(&f, ip, PROT, 40000, 443, 2, 7, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0 + 1) == XDP_DROP_, "operator rule applies during the trial");
	f_done(&f, 14 + 20 + 24);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + 2) == XDP_DROP_, "manual TCP rule applies to the first fragment");
	f_done(&f, 14 + 20 + 8);
	p16(f.b, 20, 3);
	CHECK(run(e, &f, OUT_IF, req.deadline_boot_ns) == XDP_DROP_, "operator rule survives automatic rollback");
	CHECK(!bpf_map_lookup_elem(fd, &ip, &rule) && rule.expires[C_TCP - C_ICMP] == T0 + 2 * L_NS,
	      "expiry is unchanged by packet traffic and the transaction");
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS) == XDP_PASS_, "rule expires at its exact deadline");
	rule = (struct manual_block){.expires[C_UDP - C_ICMP] = T0 + 4 * L_NS};
	CHECK(!bpf_map_update_elem(fd, &ip, &rule, BPF_ANY), "replace operator TCP rule with a UDP rule");
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 1) == XDP_PASS_, "manual UDP rule does not block later TCP fragments");
	f_udp(&f, ip, PROT, 40000, 9000, 16, MAC_N1);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 2) == XDP_DROP_, "manual UDP rule still blocks ordinary UDP fragments");
	rule = (struct manual_block){.expires[C_ICMP - C_ICMP] = T0 + 4 * L_NS,
	                             .expires[C_DNS - C_ICMP] = T0 + 4 * L_NS};
	CHECK(!bpf_map_update_elem(fd, &ip, &rule, BPF_ANY), "publish manual ICMP and DNS rules");
	int l4 = f_ip(&f, f_eth(&f, MAC_N2, MAC_N1, 0x0800), ip, PROT, 1, 1);
	f_done(&f, l4 + 8);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 3) == XDP_DROP_, "manual ICMP rule applies to later ICMP fragments");
	f_udp(&f, ip, PROT, 53, 9000, 16, MAC_N1);
	p16(f.b, 20, 0x2000);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 4) == XDP_DROP_, "manual DNS rule checks the first fragment's source port");
	p16(f.b, 20, 3);
	CHECK(run(e, &f, OUT_IF, T0 + 2 * L_NS + 5) == XDP_PASS_, "later UDP fragments have no DNS selector");
	env_free(e);
}

static void t_gateway_change(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	__u32 gateway = S(121);
	struct manual_block rule = {.expires[C_TCP - C_ICMP] = T0 + 3 * L_NS};
	struct port_block_key ingress = {.src = gateway, .dst = PROT, .dport = 443, .proto = 6};
	__u64 expires = T0 + 3 * L_NS;
	CHECK(!bpf_map_update_elem(mapfd(e->o, "manual_blocks"), &gateway, &rule, BPF_ANY) &&
	      !bpf_map_update_elem(mapfd(e->o, "ingress_blocks"), &ingress, &expires, BPF_ANY),
	      "seed existing blocks for the proposed gateway");
	struct skey key = {.id = gateway, .cls = C_TCP};
	struct blocked_ent ban = {.exp_ns = expires, .created_gen_id = e->gen};
	CHECK(e->policy.blocks >= 0 && !bpf_map_update_elem(e->policy.blocks, &key, &ban, BPF_ANY), "seed an automatic block too");
	struct lapis_gen_bundle trial = {};
	CHECK(!lapis_bundle_read(e->m_bundle, e->slot, &trial), "read confirmed configuration");
	trial.cfg.gateway_ip = gateway;
	trial.gen_id++;
	struct lapis_admin_tx req = {.tx_id = trial.gen_id, .gen_id = trial.gen_id, .slot = 1,
	                             .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, e->slot, req.slot, &trial) &&
	      !lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "publish the new gateway in the trial");
	struct frame f;
	f_tcp(&f, gateway, PROT, 40000, 443, 2, 42, 0, MAC_N1);
	CHECK(run(e, &f, OUT_IF, T0) == XDP_PASS_, "trial gateway is exempt from stale block entries");
	CHECK(run(e, &f, OUT_IF, req.deadline_boot_ns) == XDP_DROP_, "rollback restores the previous gateway exemption");
	env_free(e);
}

static void t_policy_debt(void)
{
	struct env *e = env_new(OBJ, 0, 0);
	struct lapis_gen_bundle trial = {};
	CHECK(!lapis_bundle_read(e->m_bundle, 0, &trial), "read the initial policy");
	trial.gen_id = 2;
	const __u32 slot = 1;
	const __u32 src = S(125);
	__u64 arp_mac_id = 0;
	for (unsigned i = 0; i < 6; i++) arp_mac_id = (arp_mac_id << 8) | MAC_N1[i];
	const __u32 prefix = src & htonl(0xffffff00U);
	__u32 arp_budget = mix64(arp_mac_id ^ ((__u64)(C_ARP + 1) << 56) ^ e->cfg.seed) >> LAPIS_VER_BUD_SHIFT;
	__u64 class_salt = ((__u64)(C_UDP + 1) << 56) ^ e->cfg.seed;
	__u32 source_key = mix64(src ^ class_salt) >> 48;
	__u32 prefix_key = mix64(prefix ^ class_salt) >> 50;
	__u64 tcp_salt = ((__u64)(C_TCP + 1) << 56) ^ e->cfg.seed;
	__u32 verified_key = mix64(src ^ tcp_salt) >> LAPIS_VER_BUD_SHIFT;
	struct {
		int fd;
		__u32 key, size;
	} arrays[] = {
		{e->policy.unverified, source_key, LAPIS_UNV_BUD},
		{e->policy.prefix, prefix_key, LAPIS_PFX_BUD},
		{e->policy.verified, verified_key, LAPIS_VER_BUD},
		{e->policy.verified, arp_budget, LAPIS_VER_BUD},
	};
	const __u64 seed_tat = T0, trial_tat = T0 + 5 * L_NS;
	const __u64 proof_expiry = T0 + 10 * L_NS;
	struct skey grant_key = lapis_tcp_grant_key(src, PROT, 80);
	struct verified_ent proof = {.exp_ns = proof_expiry};
	struct arp_ent arp = {.grant = proof_expiry, .known_until = proof_expiry};
	struct hs_key flow_key = {.cip = src, .sip = PROT, .cport = 40002, .sport = 443};
	struct flow_ent flow = {.exp_ns = proof_expiry | FLOW_PASSIVE_BIT};
	CHECK(!bpf_map_update_elem(e->m_verified, &grant_key, &proof, BPF_ANY),
	      "seed a verified grant");
	CHECK(!bpf_map_update_elem(e->m_arp, &arp_mac_id, &arp, BPF_ANY) &&
	      !bpf_map_update_elem(e->m_flow, &flow_key, &flow, BPF_ANY),
	      "seed ARP proof and a separate established flow");
	lapis_meter seed_meter = {}, trial_meter = {}, actual_meter = {};
	*lapis_meter_tat(&seed_meter) = seed_tat;
	*lapis_meter_tat(&trial_meter) = trial_tat;
	for (unsigned i = 0; i < sizeof(arrays) / sizeof(arrays[0]); i++)
		CHECK(!bpf_map_update_elem(arrays[i].fd, &arrays[i].key, &seed_meter, BPF_ANY), "seed budget array %u", i);
	CHECK(!lapis_stage_generation(e->m_bundle, &e->policy, 0, slot, &trial),
	      "stage candidate with inherited debt");
	for (unsigned i = 0; i < sizeof(arrays) / sizeof(arrays[0]); i++) {
		__u32 key = arrays[i].key + slot * arrays[i].size;
		CHECK(!bpf_map_lookup_elem(arrays[i].fd, &key, &actual_meter) &&
		      *lapis_meter_tat(&actual_meter) == seed_tat, "candidate inherits budget array %u", i);
		CHECK(!bpf_map_update_elem(arrays[i].fd, &key, &trial_meter, BPF_ANY), "charge candidate array %u", i);
	}
	struct lapis_admin_tx req = {.tx_id = 2, .gen_id = 2, .slot = slot, .deadline_boot_ns = T0 + L_NS};
	CHECK(!lapis_tx_command(e->admin_fd, ADMIN_ARM_TX, &req), "arm candidate policy");
	struct frame udp, tcp, established, request;
	f_udp(&udp, src, PROT, 40000, 9000, 20, MAC_N1);
	f_tcp(&tcp, src, PROT, 40001, 80, 2, 10, 0, MAC_N1);
	f_tcp(&established, src, PROT, flow_key.cport, flow_key.sport, 0x10, 11, 16, MAC_N1);
	f_arp(&request, 1, MAC_N1, MAC_N1, src, e->cfg.gateway_ip);
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns - 2) == XDP_DROP_ &&
	      why(e, C_UDP, W_DROP_L1) == 1, "candidate packet pays candidate source debt");
	__u32 trial_source_key = source_key + slot * LAPIS_UNV_BUD;
	CHECK(!bpf_map_update_elem(e->policy.unverified, &trial_source_key, &seed_meter, BPF_ANY) &&
	      run(e, &udp, OUT_IF, req.deadline_boot_ns - 2) == XDP_DROP_ &&
	      why(e, C_UDP, W_DROP_L2) == 1, "candidate packet pays candidate prefix debt");
	CHECK(run(e, &tcp, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_ &&
	      why(e, C_TCP, W_DROP_L1) == 1, "candidate packet pays candidate proof debt");
	CHECK(run(e, &established, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_ &&
	      why(e, C_TCP, W_DROP_L1) == 2, "candidate flow pays candidate hashed verified debt");
	CHECK(run(e, &request, OUT_IF, req.deadline_boot_ns - 1) == XDP_DROP_ &&
	      why(e, C_ARP, W_DROP_L1) == 1, "candidate ARP pays candidate proof debt");
	for (unsigned i = 0; i < sizeof(arrays) / sizeof(arrays[0]); i++)
		CHECK(!bpf_map_lookup_elem(arrays[i].fd, &arrays[i].key, &actual_meter) &&
		      *lapis_meter_tat(&actual_meter) == seed_tat, "healthy budget %u is intact", i);
	CHECK(run(e, &udp, OUT_IF, req.deadline_boot_ns) == XDP_PASS_ &&
	      run(e, &tcp, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "fallback admits traffic under its own balances");
	CHECK(run(e, &established, OUT_IF, req.deadline_boot_ns) == XDP_PASS_ &&
	      run(e, &request, OUT_IF, req.deadline_boot_ns) == XDP_PASS_, "fallback resumes established flow and ARP budgets");
	env_free(e);
}

struct v4_parity_rec {
	__u8  reset_state;
	__u8  engine;
	__u8  exp_mode;
	__u8  exp_calm;
	__u8  exp_abstained;
	__u8  pad[3];
	struct v4_obs obs;
	__u32 exp_cusum;
	__u32 exp_r_score;
	__u32 exp_a_score;
	__u32 exp_fused;
	__u32 exp_z10[10];
	struct v4_norm_state exp_norm;
	__u16 exp_seen_cur;
	__u16 exp_total_ref;
	__u32 pad2;
	__u64 exp_ref_hash;
	__u64 exp_cur_hash;
};

static __u64 v4_fnv1a64(const void *buf, size_t len)
{
	const __u8 *p = buf;
	__u64 h = 14695981039346656037ULL;
	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static __u32 v4_drive_window(struct env *e, __u64 end_ns)
{
	drive_phase(e, PH_ROTATE, end_ns);
	drive_phase(e, PH_SUM, end_ns + e->cfg.settle_ns);
	drive_phase(e, PH_HLL0 + C_TCP, end_ns + e->cfg.settle_ns + 1000ULL);
	drive_phase(e, PH_HH, end_ns + e->cfg.settle_ns + 2000ULL);
	return drive_phase(e, PH_DECIDE, end_ns + e->cfg.settle_ns + 3000ULL);
}

static void t_v4_preaction_invariance(void)
{
	struct frame pkt;
	__u32 idx_r = C_TCP, idx_h = V4_ENG_HST * C_N + C_TCP, idx_l = V4_ENG_LODA * C_N + C_TCP, zero = 0;

	/* 1. manual_blocks + blocked (pk_s2 W_DROP_BLOCKED) must not perturb v5_macro_state */
	{
		struct env *e0 = env_new(OBJ, F_ENFORCE, 0);
		struct env *e1 = env_new(OBJ, F_ENFORCE, 0);
		e0->cfg.macro_eval_mask = V4_EVAL_MASK_ALL; env_cfg_write(e0); env_slices(e0);
		e1->cfg.macro_eval_mask = V4_EVAL_MASK_ALL; env_cfg_write(e1); env_slices(e1);
		struct manual_block mb = {.expires[C_TCP - C_ICMP] = T0 + 100ULL * L_NS};
		__u32 ip10 = S(10);
		CHECK(!bpf_map_update_elem(mapfd(e1->o, "manual_blocks"), &ip10, &mb, BPF_ANY),
		      "seed manual_blocks for pre-action test");
		struct skey bk = {.id = S(11), .cls = C_TCP};
		struct blocked_ent be = {.exp_ns = T0 + 100ULL * L_NS, .created_gen_id = e1->gen};
		CHECK(e1->policy.blocks >= 0 && !bpf_map_update_elem(e1->policy.blocks, &bk, &be, BPF_ANY),
		      "seed blocked for pre-action test");

		env_epoch(e0, 1, T0);
		env_epoch(e1, 1, T0);
		__u64 t1 = T0 + L_NS + e0->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			int n10 = w == 0 ? 10 : 20, n11 = w == 0 ? 10 : 12, n12 = 4;
			for (int i = 0; i < n10; i++) {
				f_tcp(&pkt, S(10), PROT, 40000 + i, 443, 0x02, 100 + i, 0, MAC_N1);
				CHECK(run(e0, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "unblocked S(10) passes");
				CHECK(run(e1, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "manual_blocked S(10) drops");
			}
			for (int i = 0; i < n11; i++) {
				f_tcp(&pkt, S(11), PROT, 41000 + i, 443, 0x02, 200 + i, 0, MAC_N1);
				CHECK(run(e0, &pkt, OUT_IF, base + 30000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "unblocked S(11) passes");
				CHECK(run(e1, &pkt, OUT_IF, base + 30000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "blocked S(11) drops");
			}
			for (int i = 0; i < n12; i++) {
				f_tcp(&pkt, S(12), PROT, 42000 + i, 443, 0x02, 300 + i, 0, MAC_N1);
				run(e0, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL);
				run(e1, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL);
			}
			v4_drive_window(e0, base + L_NS);
			v4_drive_window(e1, base + L_NS);
		}
		struct v4_cls_state r0 = {}, r1 = {}, h0 = {}, h1 = {}, l0 = {}, l1 = {};
		int all6_eq = 1;
		for (__u32 eng = 0; eng < V4_ENG_N; eng++) {
			__u32 idx = eng * C_N + C_TCP;
			struct v4_cls_state a0 = {}, a1 = {};
			if (bpf_map_lookup_elem(e0->m_v5_macro, &idx, &a0) ||
			    bpf_map_lookup_elem(e1->m_v5_macro, &idx, &a1) ||
			    a0.abstained != 0 || memcmp(&a0, &a1, sizeof(a0)) != 0)
				all6_eq = 0;
		}
		CHECK(why(e0, C_TCP, W_DROP_BLOCKED) == 0 && why(e1, C_TCP, W_DROP_BLOCKED) == 52 &&
		      !bpf_map_lookup_elem(e0->m_v5_macro, &idx_r, &r0) &&
		      !bpf_map_lookup_elem(e1->m_v5_macro, &idx_r, &r1) &&
		      !bpf_map_lookup_elem(e0->m_v5_macro, &idx_h, &h0) &&
		      !bpf_map_lookup_elem(e1->m_v5_macro, &idx_h, &h1) &&
		      !bpf_map_lookup_elem(e0->m_v5_macro, &idx_l, &l0) &&
		      !bpf_map_lookup_elem(e1->m_v5_macro, &idx_l, &l1) &&
		      r0.abstained == 0 && r1.abstained == 0 && r0.diag.raw10[7] == 16384 &&
		      !memcmp(&r0, &r1, sizeof(r0)) && !memcmp(&h0, &h1, sizeof(h0)) &&
		      !memcmp(&l0, &l1, sizeof(l0)) && all6_eq,
		      "pre-action invariance: manual_blocks+blocked W_DROP_BLOCKED leaves all 6 v5 macro engines identical");
		env_free(e0);
		env_free(e1);
	}

	/* 2. pk_s1 malformed drop (NULL TCP flags, W_DROP_FLAGS) */
	{
		struct env *e0 = env_new(OBJ, 0, F_ENFORCE);
		struct env *e1 = env_new(OBJ, F_ENFORCE, 0);
		e0->cfg.macro_eval_mask = V4_EVAL_MASK_ALL; env_cfg_write(e0); env_slices(e0);
		e1->cfg.macro_eval_mask = V4_EVAL_MASK_ALL; env_cfg_write(e1); env_slices(e1);
		env_epoch(e0, 1, T0);
		env_epoch(e1, 1, T0);
		__u64 t1 = T0 + L_NS + e0->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			for (int i = 0; i < 20; i++) {
				f_tcp(&pkt, S(10), PROT, 43000 + i, 443, 0x00, 100 + i, 0, MAC_N1);
				CHECK(run(e0, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "observe NULL-flags passes");
				CHECK(run(e1, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enforce NULL-flags drops");
			}
			v4_drive_window(e0, base + L_NS);
			v4_drive_window(e1, base + L_NS);
		}
		struct v4_cls_state r0 = {}, r1 = {}, h0 = {}, h1 = {};
		CHECK(why(e1, C_TCP, W_DROP_FLAGS) == 40 &&
		      !bpf_map_lookup_elem(e0->m_v5_macro, &idx_r, &r0) &&
		      !bpf_map_lookup_elem(e1->m_v5_macro, &idx_r, &r1) &&
		      !bpf_map_lookup_elem(e0->m_v5_macro, &idx_h, &h0) &&
		      !bpf_map_lookup_elem(e1->m_v5_macro, &idx_h, &h1) &&
		      r0.abstained == 0 && r0.diag.raw10[0] == 16384 && r0.diag.raw10[7] == 16384 &&
		      !memcmp(&r0, &r1, sizeof(r0)) && !memcmp(&h0, &h1, sizeof(h0)),
		      "pre-action invariance: pk_s1 NULL-flags W_DROP_FLAGS preserves raw10[0]=16384 & raw10[7]=16384");
		env_free(e0);
		env_free(e1);
	}

	/* 3. S4 ver_syn_abuse (W_DROP_L1) pollutes legacy ts->c[C_TCP].top8 but NOT v5_macro_state */
	{
		struct env *e0 = env_new(OBJ, F_ENFORCE, 0);
		struct env *e1 = env_new(OBJ, F_ENFORCE, 0);
		e0->cfg.macro_eval_mask = V4_EVAL_MASK_ALL;
		gcra_set(&e0->cfg.l1u[C_TCP], 0, 0);
		gcra_set(&e0->cfg.l1v[C_TCP], 0, 0);
		env_cfg_write(e0);
		env_slices(e0);
		e1->cfg.macro_eval_mask = V4_EVAL_MASK_ALL;
		gcra_set(&e1->cfg.l1u[C_TCP], 10, 10);
		env_cfg_write(e1);
		env_slices(e1);

		struct skey vk = lapis_tcp_grant_key(S(100), PROT, 80);
		struct verified_ent ve = {.exp_ns = T0 + 100ULL * L_NS};
		CHECK(!bpf_map_update_elem(e0->m_verified, &vk, &ve, BPF_ANY) &&
		      !bpf_map_update_elem(e1->m_verified, &vk, &ve, BPF_ANY),
		      "seed verified grant for ver_syn_abuse test");

		env_epoch(e0, 1, T0);
		env_epoch(e1, 1, T0);
		__u64 t1 = T0 + L_NS + e0->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			for (int i = 0; i < 40; i++) {
				f_tcp(&pkt, S(100), PROT, 50000 + i, 80, 0x02, 100 + i, 0, MAC_N1);
				run(e0, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
				run(e1, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
			}
			v4_drive_window(e0, base + L_NS);
			v4_drive_window(e1, base + L_NS);
		}
		struct tstate ts1 = {};
		struct v4_cls_state r0 = {}, r1 = {}, h0 = {}, h1 = {};
		CHECK(why(e0, C_TCP, W_DROP_L1) == 0 && why(e1, C_TCP, W_DROP_L1) == 60 &&
		      !bpf_map_lookup_elem(mapfd(e1->o, "tstate"), &zero, &ts1) && ts1.c[C_TCP].top8 == 30 &&
		      !bpf_map_lookup_elem(e0->m_v5_macro, &idx_r, &r0) &&
		      !bpf_map_lookup_elem(e1->m_v5_macro, &idx_r, &r1) &&
		      !bpf_map_lookup_elem(e0->m_v5_macro, &idx_h, &h0) &&
		      !bpf_map_lookup_elem(e1->m_v5_macro, &idx_h, &h1) &&
		      r0.abstained == 0 && r1.abstained == 0 &&
		      r0.diag.raw10[7] == 0 && r1.diag.raw10[7] == 0 &&
		      !memcmp(&r0, &r1, sizeof(r0)) && !memcmp(&h0, &h1, sizeof(h0)),
		      "pre-action invariance: ver_syn_abuse W_DROP_L1 leaves v5_macro_state uncorrupted (legacy top8=%u)", ts1.c[C_TCP].top8);
		env_free(e0);
		env_free(e1);
	}

	/* 4. Observe-only (!(flags & F_ENFORCE)) vs F_ENFORCE + chal_grants decoupled */
	{
		struct env *e_obs = env_new(OBJ, F_CHALLENGE, F_ENFORCE);
		struct env *e_enf = env_new(OBJ, F_ENFORCE | F_CHALLENGE, 0);
		e_obs->cfg.macro_eval_mask = V4_EVAL_MASK_ALL; env_cfg_write(e_obs); env_slices(e_obs);
		e_enf->cfg.macro_eval_mask = V4_EVAL_MASK_ALL; env_cfg_write(e_enf); env_slices(e_enf);
		struct manual_block mb = {.expires[C_TCP - C_ICMP] = T0 + 100ULL * L_NS};
		__u32 ip10 = S(10);
		struct skey bk = {.id = S(11), .cls = C_TCP};
		struct blocked_ent be = {.exp_ns = T0 + 100ULL * L_NS};
		struct skey ck = lapis_tcp_grant_key(S(14), PROT, 443);
		struct verified_ent ce = {.exp_ns = T0 + 100ULL * L_NS};

		struct env *envs[2] = {e_obs, e_enf};
		for (int ei = 0; ei < 2; ei++) {
			struct env *ev = envs[ei];
			be.created_gen_id = ev->gen;
			CHECK(!bpf_map_update_elem(mapfd(ev->o, "manual_blocks"), &ip10, &mb, BPF_ANY), "seed manual_blocks");
			CHECK(ev->policy.blocks >= 0 && !bpf_map_update_elem(ev->policy.blocks, &bk, &be, BPF_ANY), "seed blocked");
			CHECK(!bpf_map_update_elem(mapfd(ev->o, "chal_grants"), &ck, &ce, BPF_ANY), "seed chal_grants");
			env_epoch(ev, 1, T0);
		}

		__u64 t1 = T0 + L_NS + e_obs->cfg.settle_ns + 4000ULL;
		for (int w = 0; w < 2; w++) {
			__u64 base = w == 0 ? T0 : t1;
			for (int i = 0; i < 15; i++) {
				f_tcp(&pkt, S(10), PROT, 40000 + i, 443, 0x02, 10 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes manual_block");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enf drops manual_block");
			}
			for (int i = 0; i < 15; i++) {
				f_tcp(&pkt, S(11), PROT, 41000 + i, 443, 0x02, 20 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 20000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes blocked");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 20000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enf drops blocked");
			}
			for (int i = 0; i < 130; i++) {
				f_tcp(&pkt, S(12), PROT, 42000 + i, 443, 0x02, 30 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 40000ULL + (__u64)i * 100ULL) == XDP_PASS_, "obs passes L1 excess");
				run(e_enf, &pkt, OUT_IF, base + 40000ULL + (__u64)i * 100ULL);
			}
			for (int i = 0; i < 5; i++) {
				f_tcp(&pkt, S(13), PROT, 43000 + i, 443, 0x00, 40 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes malformed");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 60000ULL + (__u64)i * 1000ULL) == XDP_DROP_, "enf drops malformed");
			}
			for (int i = 0; i < 10; i++) {
				f_tcp(&pkt, S(14), PROT, 44000 + i, 443, 0x02, 50 + i, 0, MAC_N1);
				CHECK(run(e_obs, &pkt, OUT_IF, base + 70000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "obs passes chal_grants src");
				CHECK(run(e_enf, &pkt, OUT_IF, base + 70000ULL + (__u64)i * 1000ULL) == XDP_PASS_, "enf passes chal_grants src");
			}
			v4_drive_window(e_obs, base + L_NS);
			v4_drive_window(e_enf, base + L_NS);
		}
		struct v4_cls_state r_obs = {}, r_enf = {}, h_obs = {}, h_enf = {};
		int all6_eq = 1;
		for (__u32 eng = 0; eng < V4_ENG_N; eng++) {
			__u32 idx = eng * C_N + C_TCP;
			struct v4_cls_state a0 = {}, a1 = {};
			if (bpf_map_lookup_elem(e_obs->m_v5_macro, &idx, &a0) ||
			    bpf_map_lookup_elem(e_enf->m_v5_macro, &idx, &a1) ||
			    a0.abstained != 0 || memcmp(&a0, &a1, sizeof(a0)) != 0)
				all6_eq = 0;
		}
		CHECK(why(e_enf, C_TCP, W_DROP_L1) > 0 &&
		      !bpf_map_lookup_elem(e_obs->m_v5_macro, &idx_r, &r_obs) &&
		      !bpf_map_lookup_elem(e_enf->m_v5_macro, &idx_r, &r_enf) &&
		      !bpf_map_lookup_elem(e_obs->m_v5_macro, &idx_h, &h_obs) &&
		      !bpf_map_lookup_elem(e_enf->m_v5_macro, &idx_h, &h_enf) &&
		      r_obs.abstained == 0 && r_enf.abstained == 0 &&
		      !memcmp(&r_obs, &r_enf, sizeof(r_obs)) &&
		      !memcmp(&h_obs, &h_enf, sizeof(h_obs)) && all6_eq,
		      "pre-action invariance: observe-only vs F_ENFORCE (+chal_grants) yields byte-identical v5_macro_state (all 6 engines)");
		env_free(e_obs);
		env_free(e_enf);
	}
}

static void t_v4_enforce_selector(void)
{
	/* Verify explicit ABI 15 macro_active_eng drives mode_map + rebaseline_seq resets state. */
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	int v4_fd = e->m_v5_macro;
	int mode_fd = mapfd(e->o, "mode_map");
	CHECK(v4_fd >= 0 && mode_fd >= 0, "v5_macro_state and mode_map present");

	/* Lower TCP l3_rate/floor_pps so a small malformed/flood burst triggers M_ATTACK cleanly. */
	e->cfg.macro_active_eng = V4_ENG_LODA;
	e->cfg.macro_eval_mask = V4_EVAL_MASK_ALL;
	e->cfg.l3_rate[C_TCP] = 20;
	e->cfg.floor_pps[C_TCP] = 10;
	env_cfg_write(e);
	env_slices(e);

	env_epoch(e, 1, T0);
	struct frame pkt;
	__u64 base = T0;
	for (int w = 0; w < 3; w++) {
		for (int i = 0; i < 120; i++) {
			f_tcp(&pkt, S(20 + (i & 7)), PROT, 40000 + i, 443, 0x00, 100 + i, 0, MAC_N1);
			run(e, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
		}
		v4_drive_window(e, base + L_NS);
		drive_phase(e, PH_REBAL, base + L_NS + e->cfg.settle_ns + 4000ULL);
		base += L_NS + e->cfg.settle_ns + 5000ULL;
	}
	__u32 mkey = e->slot * C_N + C_TCP;
	__u32 idx_loda = V4_ENG_LODA * C_N + C_TCP;
	struct mode_s ms = {};
	struct v4_cls_state st_loda = {};
	CHECK(!bpf_map_lookup_elem(mode_fd, &mkey, &ms) &&
	      !bpf_map_lookup_elem(v4_fd, &idx_loda, &st_loda) &&
	      st_loda.mode == M_ATTACK && ms.mode == M_ATTACK,
	      "ABI 15 macro_active_eng (v4A-LODA) publishes M_ATTACK to mode_map");

	/* Trigger explicit operator rebaseline_seq reset and verify state resets cleanly. */
	e->cfg.rebaseline_seq = 1;
	env_cfg_write(e);
	env_slices(e);
	for (int i = 0; i < 6; i++) {
		f_tcp(&pkt, S(30), PROT, 45000 + i, 443, 0x02, 100 + i, 0, MAC_N1);
		run(e, &pkt, OUT_IF, base + 1000ULL + (__u64)i * 1000ULL);
	}
	v4_drive_window(e, base + L_NS);
	CHECK(!bpf_map_lookup_elem(v4_fd, &idx_loda, &st_loda) &&
	      st_loda.norm.ready_wins <= 1 && st_loda.loda.total_ref <= 1,
	      "ABI 15 cfg.rebaseline_seq cleanly resets online normalizer and LODA state");
	env_free(e);
}

static void t_v4_unit(void)
{
	struct env *e = env_new(OBJ, F_ENFORCE, 0);
	int fd = mapfd(e->o, "test_v4_io");
	int v4_fd = e->m_v5_macro;
	CHECK(fd >= 0 && v4_fd >= 0, "v4 test and v5_macro_state maps present");
	__u32 zero = 0;
	struct frame f = {.n = 64};

	/* 1. Abstain gates: valid=0, x_missing>0, off_pkts<4 */
	struct v4_test_io io = {.engine = V4_ENG_HST, .reset_state = 1};
	io.obs = (struct v4_obs){.cls = C_TCP, .dt_ns = L_NS, .off_pkts = 100, .off_struct_ok = 100,
	                         .l3_rate = 1000, .floor_pps = 100, .valid = 0, .szh = {100}};
	struct v4_cls_state host_st = {};
	__u8 hm = v4_mode_step(&host_st, &io.obs, V4_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == hm && io.state.abstained == 1 &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4 abstains cleanly on valid=0");

	io.obs.valid = 1;
	io.obs.x_missing = 1;
	hm = v4_mode_step(&host_st, &io.obs, V4_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == hm && io.state.abstained == 1 &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4 abstains cleanly on x_missing>0");

	io.obs.x_missing = 0;
	io.obs.off_pkts = 3;
	hm = v4_mode_step(&host_st, &io.obs, V4_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == hm && io.state.abstained == 1 &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4 abstains cleanly on off_pkts < 4");

	/* 1b. Valid idle window decays CUSUM & recovers mode, whereas x_missing>0 freezes state;
	 *     C_ARP benign 15-pps neighbor-refresh burst stays capped at M_SUSPECT (0% ARP ATTACK FPR). */
	io.engine = V4_ENG_LODA;
	io.reset_state = 1;
	memset(&host_st, 0, sizeof(host_st));
	io.obs = (struct v4_obs){
		.cls = C_ARP, .dt_ns = L_NS, .off_pkts = 15ULL, .off_struct_ok = 15ULL,
		.off_ver_pre = 5ULL, .off_opener = 3ULL, .off_unver_req = 7ULL, .arp_unsol_reply = 7ULL,
		.l3_rate = 20ULL, .floor_pps = 15ULL, .valid = 1, .szh = {15}, .sub_unv = {10},
	};
	for (int s = 0; s < 5; s++) {
		hm = v4_mode_step(&host_st, &io.obs, V4_ENG_LODA);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      io.mode_out == hm && io.mode_out <= M_SUSPECT &&
		      !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "C_ARP 15-pps neighbor-refresh burst never escalates to M_ATTACK");
		io.reset_state = 0;
	}
	__u32 pre_idle_cusum = io.state.cusum;
	io.obs.off_pkts = 0;
	io.obs.szh[0] = 0;
	io.obs.sub_unv[0] = 0;
	for (int s = 0; s < 6; s++) {
		hm = v4_mode_step(&host_st, &io.obs, V4_ENG_LODA);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      io.mode_out == hm && !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "valid idle window step matches host C");
	}
	CHECK(pre_idle_cusum > 0 && io.state.cusum < pre_idle_cusum && io.state.mode == M_NORMAL,
	      "valid idle windows decay CUSUM and recover C_ARP from M_SUSPECT to M_NORMAL");

	/* 2. u64 overflow guard + Hard Capacity Saturation Override (all 6 engines) */
	for (__u8 eng = 0; eng < V4_ENG_N; eng++) {
		io.engine = eng;
		io.reset_state = 1;
		memset(&host_st, 0, sizeof(host_st));
		io.obs = (struct v4_obs){
			.cls = C_UDP, .dt_ns = L_NS, .off_pkts = 50000ULL, .off_struct_ok = 50000ULL,
			.off_ver_pre = 0ULL, .off_opener = 50000ULL, .l3_rate = 1000ULL, .floor_pps = 500ULL,
			.valid = 1, .szh = {50000}, .sub_unv = {50000},
		};
		hm = v4_mode_step(&host_st, &io.obs, eng);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      io.mode_out == M_ATTACK && hm == M_ATTACK &&
		      !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "v4 hard capacity saturation override matches host C (engine=%u)", eng);
	}

	io.engine = V4_ENG_HST;
	io.reset_state = 1;
	memset(&host_st, 0, sizeof(host_st));
	io.obs = (struct v4_obs){
		.cls = C_TCP, .dt_ns = L_NS, .off_pkts = 620178945462304768ULL,
		.off_struct_ok = 620178945462304768ULL, .off_ver_pre = 0ULL,
		.l3_rate = 1000ULL, .floor_pps = 500ULL, .valid = 1,
		.szh = {100}, .sub_unv = {100},
	};
	hm = v4_mode_step(&host_st, &io.obs, V4_ENG_HST);
	CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
	      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
	      !bpf_map_lookup_elem(fd, &zero, &io) &&
	      io.mode_out == M_ATTACK && hm == M_ATTACK &&
	      io.state.diag.r_pps == 620178945462304768ULL &&
	      !memcmp(&host_st, &io.state, sizeof(host_st)),
	      "v4_scale_pps avoids u64 wraparound on 620178945462304768ULL");

	/* 2b. R2: C_TCP X_HS_FAIL cohort floor (T >= 16 && N >= 16) in Host C & Kernel BPF */
	static const struct {
		__u64 off_pkts;
		__u64 off_ver_pre;
		__u64 rev_synack_tx;
		__u64 hs_ack_matched;
		__u32 exp_raw2;
		const char *desc;
	} hs_cases[] = {
		{16ULL, 10ULL, 16ULL, 6ULL, 0U,     "R2: C_TCP warmup burst N=6, T=16, ack=6 -> raw10[2]==0"},
		{16ULL,  1ULL, 16ULL, 0ULL, 0U,     "R2: C_TCP boundary N=15, T=16, ack=0 -> raw10[2]==0"},
		{16ULL,  0ULL, 15ULL, 0ULL, 0U,     "R2: C_TCP boundary N=16, T=15, ack=0 -> raw10[2]==0"},
		{16ULL,  0ULL, 16ULL, 0ULL, 16384U, "R2: C_TCP SYN flood N=16, T=16, ack=0 -> raw10[2]==16384"},
	};
	for (unsigned ci = 0; ci < sizeof(hs_cases) / sizeof(hs_cases[0]); ci++) {
		io.engine = V4_ENG_R_PLUS;
		io.reset_state = 1;
		memset(&host_st, 0, sizeof(host_st));
		io.obs = (struct v4_obs){
			.cls = C_TCP, .dt_ns = L_NS,
			.off_pkts = hs_cases[ci].off_pkts,
			.off_struct_ok = hs_cases[ci].off_pkts,
			.off_ver_pre = hs_cases[ci].off_ver_pre,
			.rev_synack_tx = hs_cases[ci].rev_synack_tx,
			.hs_ack_matched = hs_cases[ci].hs_ack_matched,
			.l3_rate = 1000ULL, .floor_pps = 500ULL, .valid = 1,
			.szh = {(__u32)hs_cases[ci].off_pkts},
			.sub_unv = {(__u32)(hs_cases[ci].off_pkts - hs_cases[ci].off_ver_pre)},
		};
		__u32 raw10[10] = {}, pool_tot = 0;
		__u16 sz_q14[8] = {};
		__u64 r_pps = 0;
		v4_extract_shared10(&io.obs, raw10, sz_q14, &r_pps, &pool_tot);
		hm = v4_mode_step(&host_st, &io.obs, V4_ENG_R_PLUS);
		CHECK(!bpf_map_update_elem(fd, &zero, &io, BPF_ANY) &&
		      run_prog(e, "t_v4_step", &f) == XDP_PASS_ &&
		      !bpf_map_lookup_elem(fd, &zero, &io) &&
		      raw10[2] == hs_cases[ci].exp_raw2 &&
		      io.state.diag.raw10[2] == hs_cases[ci].exp_raw2 &&
		      io.mode_out == hm &&
		      !memcmp(&host_st, &io.state, sizeof(host_st)),
		      "%s", hs_cases[ci].desc);
	}

	/* 3. Live dataplane pre-action observer + 6-engine ph_decide integration */
	e->cfg.macro_eval_mask = V4_EVAL_MASK_ALL;
	env_cfg_write(e);
	env_slices(e);
	env_epoch(e, 1, T0);
	struct frame pkt;
	for (int i = 0; i < 10; i++) {
		f_tcp(&pkt, S(10), PROT, 40000 + i, 443, 0x02, 100, 0, MAC_N1);
		run(e, &pkt, OUT_IF, T0 + 1000ULL + (__u64)i * 1000ULL);
	}
	drive_phase(e, PH_ROTATE, T0 + L_NS);
	drive_phase(e, PH_SUM, T0 + L_NS + e->cfg.settle_ns);
	drive_phase(e, PH_HLL0 + C_TCP, T0 + L_NS + e->cfg.settle_ns + 1000ULL);
	drive_phase(e, PH_HH, T0 + L_NS + e->cfg.settle_ns + 2000ULL);
	drive_phase(e, PH_DECIDE, T0 + L_NS + e->cfg.settle_ns + 3000ULL);

	/* Second complete window: window_complete == 1 and x_missing == 0 */
	__u64 t1 = T0 + L_NS + e->cfg.settle_ns + 4000ULL;
	for (int i = 0; i < 12; i++) {
		f_tcp(&pkt, S(11), PROT, 41000 + i, 443, 0x02, 200, 0, MAC_N1);
		run(e, &pkt, OUT_IF, t1 + 1000ULL + (__u64)i * 1000ULL);
	}
	drive_phase(e, PH_ROTATE, t1 + L_NS);
	drive_phase(e, PH_SUM, t1 + L_NS + e->cfg.settle_ns);
	drive_phase(e, PH_HLL0 + C_TCP, t1 + L_NS + e->cfg.settle_ns + 1000ULL);
	drive_phase(e, PH_HH, t1 + L_NS + e->cfg.settle_ns + 2000ULL);
	__u32 dec_ns = drive_phase(e, PH_DECIDE, t1 + L_NS + e->cfg.settle_ns + 3000ULL);
	struct v4_cls_state st_r = {}, st_h = {}, st_l = {};
	__u32 idx_r = C_TCP, idx_h = V4_ENG_HST * C_N + C_TCP, idx_l = V4_ENG_LODA * C_N + C_TCP;
	int all6_init = 1;
	for (__u32 eng = 0; eng < V4_ENG_N; eng++) {
		__u32 idx = eng * C_N + C_TCP;
		struct v4_cls_state tmp = {};
		if (bpf_map_lookup_elem(v4_fd, &idx, &tmp) || tmp.abstained != 0 || tmp.norm.initialized != 1)
			all6_init = 0;
	}
	CHECK(!bpf_map_lookup_elem(v4_fd, &idx_r, &st_r) &&
	      !bpf_map_lookup_elem(v4_fd, &idx_h, &st_h) &&
	      !bpf_map_lookup_elem(v4_fd, &idx_l, &st_l) &&
	      all6_init &&
	      st_h.hst.seen_cur == 1 && st_l.loda.seen_cur == 1 && st_r.eval_count >= 1,
	      "live dataplane populates all 6 v5_macro_state engines cleanly (PH_DECIDE=%u ns)", dec_ns);
	env_free(e);
	t_v4_preaction_invariance();
	t_v4_enforce_selector();
}

static void t_v4_parity(const char *vectors_bin)
{
	FILE *fp = fopen(vectors_bin, "rb");
	if (!fp) { perror(vectors_bin); exit(2); }
	struct env *e = env_new(OBJ, 0, 0);
	int fd = mapfd(e->o, "test_v4_io");
	if (fd < 0) { fprintf(stderr, "missing test_v4_io\n"); exit(2); }
	__u32 zero = 0;
	struct frame f = {.n = 64};
	struct v4_parity_rec rec;
	struct v4_cls_state host_st = {};
	struct v4_test_io io = {};
	unsigned long long total = 0, mism = 0, ns_sum = 0;
	unsigned long long eng_steps[V4_ENG_N] = {}, eng_ns[V4_ENG_N] = {};

	while (fread(&rec, sizeof(rec), 1, fp) == 1) {
		if (rec.reset_state) {
			memset(&host_st, 0, sizeof(host_st));
			memset(&io.state, 0, sizeof(io.state));
		}
		__u8 hm = v4_mode_step(&host_st, &rec.obs, rec.engine);
		io.obs = rec.obs;
		io.engine = rec.engine;
		io.reset_state = rec.reset_state;

		__u32 dur = 0;
		if (bpf_map_update_elem(fd, &zero, &io, BPF_ANY) ||
		    run_prog_timed(e, "t_v4_step", &f, &dur) != XDP_PASS_ ||
		    bpf_map_lookup_elem(fd, &zero, &io)) {
			fprintf(stderr, "BPF t_v4_step failed at step %llu\n", total);
			exit(2);
		}
		ns_sum += dur;
		if (rec.engine < V4_ENG_N) {
			eng_steps[rec.engine]++;
			eng_ns[rec.engine] += dur;
		}

		__u64 got_ref = v4_fnv1a64(io.state.hst.ref_mass, sizeof(io.state.hst.ref_mass));
		__u64 got_cur = v4_fnv1a64(io.state.hst.cur_mass, sizeof(io.state.hst.cur_mass));
		int bad = 0;
		if (memcmp(&host_st, &io.state, sizeof(host_st)) != 0 || hm != io.mode_out) bad |= 1;
		if (io.mode_out != rec.exp_mode || io.state.mode != rec.exp_mode ||
		    io.state.calm != rec.exp_calm || io.state.abstained != rec.exp_abstained) bad |= 2;
		if (io.state.cusum != rec.exp_cusum || io.state.diag.r_score != rec.exp_r_score ||
		    io.state.diag.a_score != rec.exp_a_score || io.state.diag.fused != rec.exp_fused) bad |= 4;
		if (memcmp(io.state.diag.z10, rec.exp_z10, sizeof(rec.exp_z10)) != 0 ||
		    memcmp(&io.state.norm, &rec.exp_norm, sizeof(rec.exp_norm)) != 0) bad |= 8;
		if (io.state.hst.seen_cur != rec.exp_seen_cur ||
		    io.state.hst.total_ref != rec.exp_total_ref ||
		    got_ref != rec.exp_ref_hash || got_cur != rec.exp_cur_hash) bad |= 16;

		if (bad) {
			mism++;
			if (mism <= 10) {
				fprintf(stderr,
					"v4 mismatch step=%llu mask=0x%x engine=%u mode(bpf=%u host=%u py=%u) "
					"r(%u/%u) a(%u/%u) f(%u/%u) cus(%u/%u)\n",
					total, bad, rec.engine, io.mode_out, hm, rec.exp_mode,
					io.state.diag.r_score, rec.exp_r_score,
					io.state.diag.a_score, rec.exp_a_score,
					io.state.diag.fused, rec.exp_fused,
					io.state.cusum, rec.exp_cusum);
			}
		}
		total++;
	}
	CHECK(feof(fp) && total > 0 && mism == 0,
	      "v4 Python/Host-C/Kernel-BPF parity (6 engines): %llu steps, %llu mismatches", total, mism);
	printf("{\"v4_parity_steps\": %llu, \"mismatches\": %llu, \"bpf_ns_per_step\": %llu, "
	       "\"per_engine_ns\": {\"r_plus\": %llu, \"dt\": %llu, \"rf\": %llu, \"mlp\": %llu, \"hst\": %llu, \"loda\": %llu}}\n",
	       total, mism, total ? ns_sum / total : 0ULL,
	       eng_steps[0] ? eng_ns[0] / eng_steps[0] : 0ULL,
	       eng_steps[1] ? eng_ns[1] / eng_steps[1] : 0ULL,
	       eng_steps[2] ? eng_ns[2] / eng_steps[2] : 0ULL,
	       eng_steps[3] ? eng_ns[3] / eng_steps[3] : 0ULL,
	       eng_steps[4] ? eng_ns[4] / eng_steps[4] : 0ULL,
	       eng_steps[5] ? eng_ns[5] / eng_steps[5] : 0ULL);
	fflush(stdout);
	fclose(fp);
	env_free(e);
}

#include "v5_kern_tests.h"

int main(int argc, char **argv)
{
	OBJ = argc > 1 ? argv[1] : "build/lapis.test.bpf.o";
	if (sched_getaffinity(0, sizeof(initial_affinity), &initial_affinity)) { perror("sched_getaffinity"); return 2; }
	cpu_set_t one; CPU_ZERO(&one); CPU_SET(0, &one);
	if (sched_setaffinity(0, sizeof(one), &one)) { perror("sched_setaffinity"); return 2; }
	puts("Running LAPIS v5 (ABI 15) kernel checks");
	fflush(stdout);
	if (argc == 4 && !strcmp(argv[2], "--v4-parity")) {
		t_v4_parity(argv[3]);
		printf("%d checks passed, %d failed\n", g_pass, g_fail);
		return g_fail ? 1 : 0;
	}
	if (argc > 2 && !strcmp(argv[2], "--v5-only")) {
		t_v5_w2_02_verified_host();
		t_v5_w2_05_udp_pending_isolation();
		t_v5_w2_06_arp_full_subnet();
		t_v5_w2_07_ipv4_frag_budget();
		t_v5_w2_08_macro_eval_mask();
		t_v5_e2e_twotier_loda();
		t_v5_r1_proof_isolation();
		printf("%d checks passed, %d failed\n", g_pass, g_fail);
		return g_fail ? 1 : 0;
	}
	if (argc > 2 && !strcmp(argv[2], "--bundle-integrity-only")) {
		t_generation();
		t_bundle_integrity();
		printf("%d checks passed, %d failed\n", g_pass, g_fail);
		return g_fail ? 1 : 0;
	}
	if (argc > 2 && !strcmp(argv[2], "--udp-fragments-only")) {
		t_udp_fragment_admission();
		printf("%d checks passed, %d failed\n", g_pass, g_fail);
		return g_fail ? 1 : 0;
	}
	t_timer_rearm();
	t_generation(); t_bundle_integrity(); t_manual_block(); t_gateway_change(); t_policy_debt(); t_admission();
	t_parser(); t_s1(); t_budget(); t_tcp(); t_dns(); t_udp(); t_udp_server_admission(); t_icmp(); t_arp(); t_block(); t_acl_ports(); t_banks(); t_space_saving_class_isolation(); t_rebal_multi(); t_challenge(); t_challenge_prefix(); t_contract(); t_security_regress(); t_window_sync(); t_watchdog(); t_flow(); t_dns_query_matching_and_expiry();
	t_host_hooks();
	t_window_evidence();
	t_overload(); t_management(); t_tcp_cps(); t_udp_fragment_admission(); t_v4_unit();
	t_v5_w2_02_verified_host();
	t_v5_w2_05_udp_pending_isolation();
	t_v5_w2_06_arp_full_subnet();
	t_v5_w2_07_ipv4_frag_budget();
	t_v5_w2_08_macro_eval_mask();
	t_v5_e2e_twotier_loda();
	t_v5_r1_proof_isolation();
	printf("%d checks passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}

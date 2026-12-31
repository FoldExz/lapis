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
	CHECK(!bpf_map_update_elem(&test_ctx, &(__u32){0}, &(struct lapis_test_ctx){.now_ns = T0}, BPF_ANY));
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
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
	f_ipv6(&f, remote, group, 0, 1, 16);
	f.b[54] = 58;
	f.b[56] = 0x1e; f.b[57] = 4; /* Router Alert bytes inside a different TLV. */
	f.b[58] = 5; f.b[59] = 2;
	f.b[62] = 143;
	CHECK(packet(&f, OUT_IF, T0) == XDP_DROP);
	f.b[56] = 5; f.b[57] = 2; f.b[58] = f.b[59] = 0;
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
	struct lapis_ops_block_key b128 = {.kind = LAPIS_OPS_KIND_V6, .prefix_len = 128};
	memcpy(b128.addr, global_src, 16);
	struct lapis_ops_block_val v6val = {.expires = {T0 + 60 * L_NS}};
	CHECK(!bpf_map_update_elem(&ops_blocks, &b128, &v6val, BPF_ANY));
	f_ipv6(&f, global_src, local, 17, 64, 16);
	p16(f.b, 54, 41000);
	p16(f.b, 56, 9000);
	CHECK(packet(&f, OUT_IF, T0 + 26) == XDP_DROP && why_count(C_N, W_DROP_BLOCKED) == 1);
	CHECK(!bpf_map_delete_elem(&ops_blocks, &b128));
	struct lapis_ops_block_key b64 = {.kind = LAPIS_OPS_KIND_V6, .prefix_len = 64};
	memcpy(b64.addr, global_src, 8);
	CHECK(!bpf_map_update_elem(&ops_blocks, &b64, &v6val, BPF_ANY));
	CHECK(packet(&f, OUT_IF, T0 + 27) == XDP_DROP && why_count(C_N, W_DROP_BLOCKED) == 2);
	CHECK(!bpf_map_delete_elem(&ops_blocks, &b64));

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

	/* AUD-S31-V6HOSTVER: Proven IPv6 host (validated TCP ACK against egress SYN-ACK) earns
	 * V6_HOST_VER_GSO priority for new UDP/TCP-SYN/ICMPv6-echo even when unverified LV_IPV6_L4
	 * is exhausted under ts->v6_attack, while spoofed hosts and reflection sports still drop. */
	{
		__u8 v6_client[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0x42};
		__u8 v6_spoof[16]  = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0xa0, 0, 0, 0, 0, 0, 0, 0, 0x01};
		struct lapis_v6 eg = {};
		memcpy(eg.key.src, local, 16);
		memcpy(eg.key.dst, v6_client, 16);
		eg.key.proto = 6;
		eg.key.l4[0] = 0; eg.key.l4[1] = 80;
		eg.key.l4[2] = 0xa0; eg.key.l4[3] = 0x01;
		eg.tcp_flags = 0x12; /* SYN-ACK */
		eg.tcp_seq = 1000U;
		record_v6_l4_flow(&eg, T0 + 32);

		/* Client completes 3WHS with matching TCP ACK -> mints V6_HOST_VER_GSO. */
		f_ipv6(&f, v6_client, local, 6, 64, 20);
		p16(f.b, 54, 0xa001); p16(f.b, 56, 80);
		p32(f.b, 58, 100U); p32(f.b, 62, 1001U);
		f.b[66] = 0x50; f.b[67] = 0x10; /* ACK */
		CHECK(packet(&f, OUT_IF, T0 + 33) == XDP_PASS);

		/* Tighten unverified (C_UDP, LV_IPV6_L4) pool to 1 pkt/s so spoofed flood exhausts it. */
		__u32 u_idx = C_UDP * LV_N + LV_IPV6_L4;
		struct gcra_p tight = {};
		gcra_set(&tight, 1, 1);
		for (unsigned j = 0; j < LAPIS_MAXCPU; j++) {
			struct slice *sl = bpf_map_lookup_percpu_elem(&glob_bud, &u_idx, j);
			if (sl) { slice_calc(sl, &tight, 1, 1); sl->tat = 0; }
		}
		int spoof_dropped = 0;
		for (unsigned i = 0; i < 6; i++) {
			v6_spoof[15] = (__u8)(1 + i);
			f_ipv6(&f, v6_spoof, local, 17, 64, 24);
			p16(f.b, 54, (__u16)(45000 + i)); p16(f.b, 56, 9999); p16(f.b, 58, 24);
			if (packet(&f, OUT_IF, T0 + 34 + i) == XDP_DROP) spoof_dropped++;
		}
		CHECK(spoof_dropped > 0);

		/* Proven client passes new UDP:9000, new TCP SYN:443, and ICMPv6 Echo Req. */
		f_ipv6(&f, v6_client, local, 17, 64, 24);
		p16(f.b, 54, 51234); p16(f.b, 56, 9000); p16(f.b, 58, 24);
		CHECK(packet(&f, OUT_IF, T0 + 45) == XDP_PASS);

		f_ipv6(&f, v6_client, local, 6, 64, 20);
		p16(f.b, 54, 51235); p16(f.b, 56, 443);
		p32(f.b, 58, 200U); p32(f.b, 62, 0U);
		f.b[66] = 0x50; f.b[67] = 0x02; /* SYN */
		CHECK(packet(&f, OUT_IF, T0 + 46) == XDP_PASS);

		/* Reflection sport=53 from proven client MUST NOT bypass exhausted unverified pool. */
		f_ipv6(&f, v6_client, local, 17, 64, 24);
		p16(f.b, 54, 53); p16(f.b, 56, 55000); p16(f.b, 58, 24);
		CHECK(packet(&f, OUT_IF, T0 + 47) == XDP_DROP);

		/* Restore (C_UDP, LV_IPV6_L4) slice to configured c->l4[C_UDP]. */
		for (unsigned j = 0; j < LAPIS_MAXCPU; j++) {
			struct slice *sl = bpf_map_lookup_percpu_elem(&glob_bud, &u_idx, j);
			if (sl) { slice_calc(sl, &c->l4[C_UDP], 1, 1); sl->tat = 0; }
		}
	}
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

	/* TOPOLOGY_INLINE IPv6 guard WITH local_scope_map populated must still guard downstream transit VIP. */
	scope_published = 1;
	__u8 transit_vip[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0x10};
	__u64 v6_pass_before = why_count(C_N, W_PASS_BUDGET);
	f_ipv6(&f, remote, transit_vip, 17, 64, 32);
	p16(f.b, 54, 44444);
	p16(f.b, 56, 55555);
	CHECK(packet(&f, OUT_IF, T0 + 32) == XDP_PASS && why_count(C_N, W_PASS_BUDGET) == v6_pass_before + 1);
	/* Anti-spoof on TOPOLOGY_INLINE still drops packets claiming router's own local IPv6 source. */
	__u64 v6_spoof_before = why_count(C_N, W_DROP_SPOOF);
	f_ipv6(&f, local, transit_vip, 17, 64, 32);
	CHECK(packet(&f, OUT_IF, T0 + 32) == XDP_DROP && why_count(C_N, W_DROP_SPOOF) == v6_spoof_before + 1);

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
 __u32 key=(1U+VERDICT_OUTSIDE)*LAPIS_VERDICT_STRIDE+XDP_DROP;
 CHECK(*(__u64 *)bpf_map_lookup_elem(&verdict_stats,&key)==10);
 c=reset();c->flags|=F_PASSIVE;
 CHECK(packet(&f,IN_IF,T0)==XDP_PASS);
 key=(1U+VERDICT_INSIDE)*LAPIS_VERDICT_STRIDE+XDP_PASS;
 CHECK(*(__u64 *)bpf_map_lookup_elem(&verdict_stats,&key)==1);
 CHECK(packet(&f,OUT_IF+IN_IF+1,T0)==XDP_PASS);
 key=(1U+VERDICT_UNKNOWN)*LAPIS_VERDICT_STRIDE+XDP_PASS;
 CHECK(*(__u64 *)bpf_map_lookup_elem(&verdict_stats,&key)==1);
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
 struct lapis_cfg *c=&((struct lapis_gen_bundle *)bpf_map_lookup_elem(&cfg_bundles,&(__u32){0}))->cfg;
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
 /* A01-1: BPF_TCP_NEW_SYN_RECV (request_sock) must NOT earn verified bypass. */
 mock_socket.state=BPF_TCP_NEW_SYN_RECV;
 CHECK(packet(&f,OUT_IF,T0+3)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==1);
 mock_socket.state=BPF_TCP_LISTEN;cookie_valid=1;
 CHECK(packet(&f,OUT_IF,T0+4)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==2);
 CHECK(socket_lookups==5 && socket_releases==socket_lookups);
 struct pc_bank *pb=bpf_map_lookup_elem(&pcb,&(__u32){1});
 CHECK(pb->off_ver[C_TCP]==2 && pb->pass_ver[C_TCP]==2 && !pb->hs_ack_matched && !pb->ok_[C_TCP]);

 struct slice *l3=bpf_map_lookup_elem(&glob_bud,&(__u32){C_TCP*LV_N+LV_L3});
 struct slice *l4=bpf_map_lookup_elem(&glob_bud,&(__u32){C_TCP*LV_N+LV_L4});
 l3->tat=T0+l3->tau_ns+L_NS;
 mock_socket.state=BPF_TCP_ESTABLISHED;
 f_tcp(&f,SRC,PROT,40000,443,0x11,100,0,MAC_N1);
 CHECK(packet(&f,OUT_IF,T0+5)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==3);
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
 CHECK(packet(&f,OUT_IF,T0+9)==XDP_PASS && why_count(C_TCP,W_PASS_VERIFIED)==4);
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
 CHECK(!bpf_map_update_elem(&test_ctx,&zero,&(struct lapis_test_ctx){.now_ns=T0+77},BPF_ANY));
 CHECK(lapis_sockops(&ops)==1 && *count==1);
 struct hs_key born_k={.cip=SRC,.sip=PROT,.cport=40000,.sport=22};
 __u64 *born=bpf_map_lookup_elem(&sk_born,&born_k);
 CHECK(born && *born==T0+77);
 /* Multi-IP Host scope via local_scope_map without changing sockobs_scope->local_ip */
 __u32 alias=ip4("192.168.20.77");
 host_scope_v4(alias, 0);
 ops.local_ip4=alias;
 ops.local_port=443;
 CHECK(!bpf_map_update_elem(&test_ctx,&zero,&(struct lapis_test_ctx){.now_ns=T0+88},BPF_ANY));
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
 CHECK(!bpf_map_update_elem(&test_ctx,&zero,&(struct lapis_test_ctx){.now_ns=T0+91},BPF_ANY));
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
 /* A01-6: PASSIVE_ESTABLISHED_CB directly records sk_established, latency, and sk_born. */
 ops.op=BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB;
 ops.bpf_sock_ops_cb_flags=BPF_SOCK_OPS_RTT_CB_FLAG;
 CHECK(lapis_sockops(&ops)==1 && *count==4);
 ops.op=BPF_SOCK_OPS_STATE_CB;
 ops.args[0]=BPF_TCP_SYN_RECV;
 ops.args[1]=BPF_TCP_CLOSE;
 CHECK(lapis_sockops(&ops)==1 && *count==4);
 ops.args[1]=BPF_TCP_ESTABLISHED;
 CHECK(!bpf_map_update_elem(&test_ctx,&zero,&(struct lapis_test_ctx){.now_ns=T0+99},BPF_ANY));
 CHECK(lapis_sockops(&ops)==1 && *count==5);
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
 CHECK(!bpf_map_update_elem(&blocked,&key,&ban,BPF_ANY));
 key.cls=C_ICMP;
 CHECK(!bpf_map_update_elem(&blocked,&key,&ban,BPF_ANY));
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
/* Established flows and unsupported-protocol policy. */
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


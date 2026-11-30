#ifndef LAPIS_V3_CAPTURE_H
#define LAPIS_V3_CAPTURE_H

#if LAPIS_ABI == 12
static __always_inline void v3_capture_loss(void)
{
	__u32 zero = 0;
	__u64 *lost = bpf_map_lookup_elem(&v3_loss, &zero);
	if (lost) L_RMW_ADD(*lost, 1);
}

static __always_inline __u32 v3_size_bin(__u32 len)
{
	return len <= 64 ? 0 : len <= 128 ? 1 : len <= 256 ? 2 : len <= 512 ? 3 :
	       len <= 768 ? 4 : len <= 1024 ? 5 : len <= 1400 ? 6 : 7;
}

static __always_inline __u32 v3_source_index(__u64 id, __u32 step)
{
	return ((__u32)mix64(id) + step) & (V3_CAPTURE_SRC_SLOTS - 1);
}

/* Bounded exact counts. A collision that cannot be represented is a coverage
 * fault rather than an estimate. There is no replacement inside a window. */
static __always_inline int v3_source_add(struct v3_sources *sources, __u64 id,
                                         __u64 packets, __u64 nonverified)
{
#pragma unroll
	for (__u32 step = 0; step < 4; step++) {
		struct v3_capture_source *entry = &sources->entries[v3_source_index(id, step)];
		if (!entry->packets || entry->id == id) {
			entry->id = id;
			entry->packets += packets;
			entry->nonverified += nonverified;
			return 1;
		}
	}
	return 0;
}

#define V3_CTX_CONSUMED (1ULL << 63)
enum { V3_MATCH = 1, V3_OPENER, V3_OUTSIDE_ECHO, V3_ARP_MISMATCH, V3_OUTSIDE_SCOPE };

/* An absent token is unknown, including after eviction. This observer uses
 * the full key for proof and treats transport identifiers only as context. */
static __always_inline int v3_context(void *map, const void *key, __u64 now, __u32 start)
{
	__u64 *slot = bpf_map_lookup_elem(map, key);
	if (start) {
		if (now >= V3_CTX_CONSUMED - TTL_STATE_NS) return -1;
		__u64 deadline = now + TTL_STATE_NS;
		if (!slot) {
			long rc = bpf_map_update_elem(map, key, &deadline, BPF_NOEXIST);
			if (!rc) return 0;
			if (rc != -EEXIST) return -1;
			slot = bpf_map_lookup_elem(map, key);
			if (!slot) return -1;
		}
		__u64 old = L_READ_ONCE(*slot);
		if (now >= (old & ~V3_CTX_CONSUMED))
			(void)__sync_val_compare_and_swap(slot, old, deadline);
		return 0;
	}
	if (!slot) return 0;
	__u64 old = L_READ_ONCE(*slot);
	if ((old & V3_CTX_CONSUMED) || old < TTL_STATE_NS ||
	    now >= old || now < old - TTL_STATE_NS) return 0;
	return __sync_val_compare_and_swap(slot, old, old | V3_CTX_CONSUMED) == old;
}

__noinline int v3_match_dns(struct pctx *x, __u32 reverse)
{
	if (!x) return -1;
	const struct pkt *p = &x->p;
	if (!p->dns_ok || !p->qcomplete || (reverse ? p->qr : !p->qr)) return 0;
	struct v3_dns_key key = {.generation = x->gen_id};
	__builtin_memcpy(&key.dns, &p->dns_key, sizeof(key.dns));
	return v3_context(&v3_dns, &key, x->now, reverse);
}

__noinline int v3_match_tcp(struct pctx *x, __u32 reverse)
{
	if (!x) return -1;
	const struct pkt *p = &x->p;
	if (!p->sport || !p->dport) return 0;
	struct v3_tcp_key key = {.generation = x->gen_id};
	if (reverse) {
		/* Exclude SYN-ACKs with payload until Fast Open is covered. */
		if ((p->tcpflags & 0x17) != 0x12 || p->ip_pl != p->tcp_hlen) return 0;
		key.client = p->dst;
		key.server = p->src;
		key.client_port = p->dport;
		key.server_port = p->sport;
		key.client_next = p->ack;
		key.server_next = p->seq + 1;
	} else {
		if ((p->tcpflags & 0x17) != 0x10) return 0;
		key.client = p->src;
		key.server = p->dst;
		key.client_port = p->sport;
		key.server_port = p->dport;
		key.client_next = p->seq;
		key.server_next = p->ack;
	}
	return v3_context(&v3_tcp_ctx, &key, x->now, reverse);
}

__noinline int v3_match_echo(struct pctx *x, __u32 reverse)
{
	if (!x) return -1;
	const struct pkt *p = &x->p;
	if (p->icmpcode || p->icmptype != (reverse ? 8 : 0)) return 0;
	struct v3_echo_key key = {
		.generation = x->gen_id,
		.client = reverse ? p->src : p->dst,
		.server = reverse ? p->dst : p->src,
		.id = p->icmpid,
		.seq = p->icmpseq,
	};
	return v3_context(&v3_echo_ctx, &key, x->now, reverse);
}

static __always_inline int v3_match_arp(const struct pkt *p, __u32 peer_ip, __u64 peer_mac)
{
	if (p->l3_off != 14) return V3_OUTSIDE_SCOPE;
	if (p->arpop != 2 || !peer_ip || p->src != peer_ip) return 0;
	if (mac64(p->sha) == peer_mac && !__builtin_memcmp(p->smac, p->sha, 6))
		return V3_MATCH;
	return V3_ARP_MISMATCH;
}

__noinline int v3_match_udp_echo(struct xdp_md *ctx, struct pctx *x,
                                __u32 reverse, __u32 port)
{
	if (!x) return -1;
	const struct pkt *p = &x->p;
	if (!port || !p->sport || !p->dport || (reverse ? p->sport : p->dport) != port ||
	    p->udplen <= 8 || p->udplen > 8 + V3_UDP_ECHO_MAX || p->udplen != p->ip_pl)
		return V3_OUTSIDE_ECHO;
	__u32 zero = 0;
	struct v3_udp_echo_key *key = bpf_map_lookup_elem(&v3_udp_echo_key, &zero);
	if (!key) return -1;
	volatile __u64 *payload_words = (void *)key->payload;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < V3_UDP_ECHO_MAX / sizeof(*payload_words); i++) payload_words[i] = 0;
	key->generation = x->gen_id;
	key->client = reverse ? p->dst : p->src;
	key->server = reverse ? p->src : p->dst;
	key->client_port = reverse ? p->dport : p->sport;
	key->server_port = (__u16)port;
	key->pad = 0;
	__u32 len = (__u32)p->udplen - 8;
	if (!len || len > V3_UDP_ECHO_MAX) return V3_OUTSIDE_ECHO;
	key->len = (__u16)len;
	__u32 offset = (__u32)p->l3_off + p->ihl + 8;
	if (bpf_xdp_load_bytes(ctx, offset, key->payload, len)) return -1;
	int match = v3_context(&v3_udp_echo_ctx, key, x->now, !reverse);
	return !reverse && !match ? V3_OPENER : match;
}

/* Do not consult admission state. Uncorrelated packets remain unknown. */
static __always_inline void v3_count_packet(struct v3_capture_counts *n, const struct pkt *p,
                                           __u64 now, int reverse, int match)
{
	if (!n->packets || now < n->first_ns) n->first_ns = now;
	if (now > n->last_ns) n->last_ns = now;
	n->packets++;
	n->bytes += p->len;
	n->size[v3_size_bin(p->len) & 7]++;
	if (p->is_arp) {
		if (match == V3_MATCH) n->verified++;
		else if (match == V3_ARP_MISMATCH) n->unmatched++;
		else if (p->arpop == 1) {
			if (__builtin_memcmp(p->smac, p->sha, 6)) n->malformed++;
			else {
				n->opener++;
				if (!p->src || p->src == p->tpa) n->arp_acd++;
			}
		}
		else {
			n->arp_unbound_reply++;
			n->unknown++;
		}
	} else if (match == V3_MATCH) {
		n->verified++;
		if (p->proto == 1) n->echo_reply++;
	} else if (match == V3_OPENER) {
		n->opener++;
	} else if (p->proto == 6) {
		__u8 flags = p->tcpflags;
		if (!flags || (flags & 3) == 3 || (flags & 6) == 6) {
			n->malformed++;
		} else if ((flags & 0x17) == 2 && p->sport && p->dport) {
			n->opener++;
		} else {
			n->unknown++;
			if (reverse && (flags & 0x17) == 0x12) n->synack++;
			if (reverse && (flags & 4)) n->rst++;
		}
	} else if (p->proto == 1) {
		if ((p->icmptype == 0 || p->icmptype == 8) && p->icmpcode) {
			n->malformed++;
		} else if (p->icmptype == 8) {
			n->opener++;
			n->echo_request++;
		} else {
			n->unknown++;
			if (p->icmptype == 0) n->echo_reply++;
		}
	} else if (p->dport == 53 && !p->qr && p->dns_ok && p->qcomplete) {
		n->opener++;
		n->dns_query++;
	} else {
		n->unknown++;
		if (match == V3_OUTSIDE_ECHO) n->udp_echo_outside_scope++;
	}
	if (match < 0) n->context_errors++;
}

__noinline int v3_record_packet(struct v3_capture_bucket *bucket, struct pkt *p,
                                 __u64 now, int dir, int match)
{
	if (!bucket || !p) return -1;
	if (match == V3_OUTSIDE_SCOPE) {
		bucket->counts.outside_scope++;
		return 0;
	}
	v3_count_packet(&bucket->counts, p, now, dir, match);
	if (!dir) {
		__u64 id = p->is_arp ? mac64(p->smac) : p->src;
		if (!bucket->source_loss && !v3_source_add(&bucket->sources, id, 1, match != V3_MATCH))
			bucket->source_loss = 1;
		if (p->proto == 6 || p->proto == 17)
			bucket->counts.port_mask |= 1ULL << (mix64(p->dport) & 63);
		if (match != V3_MATCH) {
			__u64 slice = now >= bucket->start_ns ? (now - bucket->start_ns) / (L_NS / 16) : 0;
			if (slice > 15) slice = 15;
			bucket->counts.sub_nonverified[slice & 15]++;
		}
	}
	return 0;
}

/* Verify this observer independently of the parser's variable header paths.
 * The only pointer argument is writable per-CPU packet scratch. */
__noinline int v3_capture_packet(struct xdp_md *ctx, struct pctx *x, __u64 ncpu_and_port,
                                __u32 arp_peer_ip, __u64 arp_peer_mac)
{
	__u32 zero = 0;
	struct epoch_s *epoch_state = bpf_map_lookup_elem(&epoch, &zero);
	if (!x || !epoch_state) goto lost;
	struct pkt *p = &x->p;
	if (bpf_get_smp_processor_id() >= (__u32)ncpu_and_port) {
		v3_capture_loss();
		return -1;
	}
	__u32 dir = x->dir == DIR_REV;
	__u32 cls = x->cls;
	if (p->is_frag && p->proto == 6) cls = C_TCP;
	else if (p->is_frag && p->proto == 1) cls = C_ICMP;
	else if (p->proto == 17 && (p->sport == 53 || p->dport == 53)) cls = C_DNS;
	if (cls >= C_N) return -1;
	struct v3_capture_pins *pins = bpf_map_lookup_elem(&v3_pins, &dir);
	if (!pins) goto lost;

	/* Independent pin: observation failure must not defer the rule timer. A
	 * reader runs only after rotation, when no new writer can validate this
	 * retired epoch. Same-CPU nested writers may only record loss. */
	__u32 seq = L_READ_ONCE(epoch_state->seq);
	if (seq & 1) goto lost;
	L_BARRIER(epoch_state->seq);
	__u32 epoch = L_READ_ONCE(epoch_state->epoch);
	__u64 start = L_READ_ONCE(epoch_state->ws_ns);
	__u32 bank = epoch & 1;
	L_RMW_ADD(pins->active[bank], 1);
	if (L_READ_ONCE(epoch_state->seq) != seq ||
	    L_READ_ONCE(epoch_state->epoch) != epoch ||
	    L_READ_ONCE(pins->active[bank]) != 1 || x->now < start) {
		v3_capture_loss();
		L_RMW_ADD(pins->active[bank], (__u32)-1);
		return -1;
	}
	__u32 key = bank * C_N + cls;
	struct v3_capture_bucket *bucket;
	if (dir) bucket = bpf_map_lookup_elem(&v3_reverse, &key);
	else bucket = bpf_map_lookup_elem(&v3_ingress, &key);
	if (!bucket) {
		v3_capture_loss();
		L_RMW_ADD(pins->active[bank], (__u32)-1);
		return -1;
	}
	if (bucket->epoch != epoch || bucket->start_ns != start) {
		__builtin_memset(&bucket->counts, 0, sizeof(bucket->counts));
		volatile __u64 *words = (void *)&bucket->sources;
#pragma clang loop unroll(disable)
		for (__u32 i = 0; i < sizeof(bucket->sources) / sizeof(*words); i++) words[i] = 0;
		bucket->epoch = epoch;
		bucket->start_ns = start;
		bucket->generation = x->gen_id;
		bucket->mixed = 0;
		bucket->source_loss = 0;
	}
	if (bucket->generation != x->gen_id) bucket->mixed = 1;
	int match = 0;
	if (p->is_frag) match = V3_OUTSIDE_SCOPE;
	else if (cls == C_DNS) match = v3_match_dns(x, dir);
	else if (cls == C_TCP) match = v3_match_tcp(x, dir);
	else if (cls == C_ICMP) match = v3_match_echo(x, dir);
	else if (cls == C_ARP) match = v3_match_arp(p, arp_peer_ip, arp_peer_mac);
	else if (cls == C_UDP) match = v3_match_udp_echo(ctx, x, dir, (__u32)(ncpu_and_port >> 32));
	v3_record_packet(bucket, p, x->now, dir, match);
	L_RMW_ADD(pins->active[bank], (__u32)-1);
	return 0;
lost:
	v3_capture_loss();
	return -1;
}
#endif
#endif

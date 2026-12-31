#define _GNU_SOURCE
#include <errno.h>
#include <string.h>
#include "acl_blocks.h"
#include "acl_net_util.h"
#include "acl_compiler.h"
#include "ctl_server.h"

/* The daemon is the sole writer. Collect keys before deleting to keep the
 * hash iterator on an existing key (GET_NEXT_KEY restarts on a missing key). */
static int ops_block_val_live(const struct lapis_ops_block_key *key,
                              const struct lapis_ops_block_val *val, __u64 now)
{
	if (key->kind == LAPIS_OPS_KIND_MANUAL) {
		for (int cls = 0; cls < C_N - C_ICMP; cls++)
			if (val->expires[cls] > now) return 1;
		return 0;
	}
	return val->expires[0] > now;
}

static void check_ops_blocks_watermark(void)
{
	if (ops_blocks_fd < 0) return;
	static __u64 last_check_ns;
	__u64 now = boot_ns();
	if (last_check_ns && now >= last_check_ns && (now - last_check_ns) < L_NS)
		return;
	last_check_ns = now;
	struct bpf_map_info info = {};
	__u32 ilen = sizeof(info);
	__u32 max_entries = 0;
	if (!bpf_obj_get_info_by_fd(ops_blocks_fd, &info, &ilen) && info.max_entries > 0)
		max_entries = info.max_entries;
	else
		max_entries = 65536U;
	__u32 count = 0;
	struct lapis_ops_block_key key = {}, next = {};
	int have = 0;
	while (!bpf_map_get_next_key(ops_blocks_fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		if (++count >= max_entries) break;
	}
	if (max_entries > 0 && (__u64)count * 100ULL >= (__u64)max_entries * 80ULL) {
		g_ops_blocks_high_watermark_alerts++;
		char detail[96];
		snprintf(detail, sizeof(detail), "ops_blocks=%u/%u", count, max_entries);
		audit_command("ops-blocks-watermark", "high-watermark-exceeded", detail, 0);
	}
}

void reap_ops_blocks(__u64 now)
{
	if (ops_blocks_fd < 0) return;
	struct lapis_ops_block_key expired[128], key = {}, next = {};
	unsigned count = 0;
	int have = 0;
	while (!bpf_map_get_next_key(ops_blocks_fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		struct lapis_ops_block_val val;
		if (!bpf_map_lookup_elem(ops_blocks_fd, &key, &val) &&
		    !ops_block_val_live(&key, &val, now) && count < 128)
			expired[count++] = key;
	}
	for (unsigned i = 0; i < count; i++)
		(void)bpf_map_delete_elem(ops_blocks_fd, &expired[i]);
}

int parse_block_network(const char *text, __u32 *ip, __u32 *mask)
{
	char addr[INET_ADDRSTRLEN];
	const char *slash = strchr(text, '/');
	size_t len = slash ? (size_t)(slash - text) : strlen(text);
	if (!len || len >= sizeof(addr)) return -1;
	memcpy(addr, text, len);
	addr[len] = '\0';
	if (parse_ip(addr, ip)) return -1;
	*mask = ~0U;
	if (slash) {
		const char *suffix = slash + 1;
		if (strchr(suffix, '.')) {
			if (parse_ip(suffix, mask)) return -1;
			__u32 zeros = ~ntohl(*mask);
			if (zeros & (zeros + 1U)) return -1;
		} else {
			unsigned bits = parse_positive_decimal(suffix, 32);
			if (!bits && strcmp(suffix, "0")) return -1;
			*mask = bits ? htonl(~0U << (32 - bits)) : 0;
		}
	}
	*ip &= *mask;
	return 0;
}

/* The daemon is the sole writer. Preserve the old bound on read errors. */
static void refresh_rule_deadline(int fd, const void *gate, size_t size, __u64 now)
{
	if (fd < 0) return;
	struct acl_rule key = {}, next = {};
	__u64 latest = now;
	int have = 0, rc;
	while (!(rc = bpf_map_get_next_key(fd, have ? &key : NULL, &next))) {
		memcpy(&key, &next, size);
		have = 1;
		if (!memcmp(&key, gate, size)) continue;
		__u64 expiry;
		if (bpf_map_lookup_elem(fd, &key, &expiry)) return;
		if (expiry > latest) latest = expiry;
	}
	if (rc != -ENOENT && (rc != -1 || errno != ENOENT)) return;
	if (latest > now) (void)bpf_map_update_elem(fd, gate, &latest, BPF_ANY);
	else (void)bpf_map_delete_elem(fd, gate);
}

static int prefix_ent_matches(const struct lapis_ops_prefix_ent *e, const struct prefix_block_key *rule)
{
	return e->src == rule->tuple.src && e->dst == rule->tuple.dst &&
	       e->src_mask == rule->src_mask && e->dst_mask == rule->dst_mask &&
	       e->dport == rule->tuple.dport && e->proto == rule->tuple.proto;
}

static __u64 last_prefix_flip_mono_ns;

static int ops_ctrl_publish_prefixes(const struct lapis_ops_block_ctrl *bank_data, __u64 extra_expiry)
{
	if (ops_block_ctrl_fd < 0) return -1;
	/* CONC-AUD-05: Enforce a 20 ms RCU cooldown before overwriting the inactive bank
	 * so rapid consecutive flips cannot cause 1-bit ABA against in-flight XDP readers. */
	if (last_prefix_flip_mono_ns) {
		struct timespec ts_now;
		if (!clock_gettime(CLOCK_MONOTONIC, &ts_now)) {
			__u64 now_ns = (__u64)ts_now.tv_sec * 1000000000ULL + (__u64)ts_now.tv_nsec;
			if (now_ns > last_prefix_flip_mono_ns &&
			    now_ns - last_prefix_flip_mono_ns < 20000000ULL) {
				__u64 rem = 20000000ULL - (now_ns - last_prefix_flip_mono_ns);
				struct timespec req = { .tv_sec = 0, .tv_nsec = (long)rem };
				nanosleep(&req, NULL);
			}
		}
	}
	__u32 gkey = LAPIS_OPS_CTRL_GATE;
	struct lapis_ops_block_ctrl g = {};
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &gkey, &g)) return -1;
	__u32 cur_bank = (__u32)((g.gate >> LAPIS_GATE_BANK_SHIFT) & 1U);
	__u32 next_bank = 1U - cur_bank;
	if (bpf_map_update_elem(ops_block_ctrl_fd, &next_bank, bank_data, BPF_ANY))
		return -1;
	__atomic_thread_fence(__ATOMIC_RELEASE);
	__u64 raw = g.gate;
	__u64 payload = raw & ~LAPIS_GATE_BANK_BIT;
	if (extra_expiry && payload) {
		unsigned old_mask = (unsigned)((raw >> LAPIS_GATE_MASK_SHIFT) & LAPIS_GATE_MASK_BITS);
		__u64 old_exp = old_mask ? (raw & LAPIS_GATE_EXP_MASK) : payload;
		if (!old_mask && payload > 1) old_mask = LAPIS_GATE_ALL;
		unsigned new_mask = (old_mask | LAPIS_GATE_PREFIX) & LAPIS_GATE_MASK_BITS;
		__u64 new_exp = (extra_expiry > old_exp ? extra_expiry : old_exp) & LAPIS_GATE_EXP_MASK;
		g.gate = ((__u64)next_bank << LAPIS_GATE_BANK_SHIFT) |
		         ((__u64)new_mask << LAPIS_GATE_MASK_SHIFT) | new_exp;
	} else {
		g.gate = ((__u64)next_bank << LAPIS_GATE_BANK_SHIFT) | payload;
	}
	int rc = bpf_map_update_elem(ops_block_ctrl_fd, &gkey, &g, BPF_ANY);
	if (!rc) {
		struct timespec ts_done;
		if (!clock_gettime(CLOCK_MONOTONIC, &ts_done))
			last_prefix_flip_mono_ns = (__u64)ts_done.tv_sec * 1000000000ULL + (__u64)ts_done.tv_nsec;
	}
	return rc;
}

void refresh_prefix_block_gate(__u64 now)
{
	if (ops_block_ctrl_fd < 0) return;
	__u32 gkey = LAPIS_OPS_CTRL_GATE;
	struct lapis_ops_block_ctrl g = {}, cur = {}, next = {};
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &gkey, &g)) return;
	__u32 active = (__u32)((g.gate >> LAPIS_GATE_BANK_SHIFT) & 1U);
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &active, &cur)) return;
	__u32 cnt = cur.count > LAPIS_PREFIX_BLOCK_MAX ? LAPIS_PREFIX_BLOCK_MAX : cur.count;
	__u64 latest = 0;
	for (__u32 i = 0; i < cnt; i++) {
		if (cur.prefixes[i].exp_ns <= now) continue;
		next.prefixes[next.count++] = cur.prefixes[i];
		if (cur.prefixes[i].exp_ns > latest) latest = cur.prefixes[i].exp_ns;
	}
	next.gate = latest;
	if (next.count != cur.count || next.gate != cur.gate)
		(void)ops_ctrl_publish_prefixes(&next, 0);
}

void refresh_multi_block_gate(__u64 now)
{
	struct acl_rule gate = {.proto = PREFIX_BLOCK_GATE_PROTO};
	refresh_rule_deadline(multi_blocks_fd, &gate, sizeof(gate), now);
}

static const char *block_protocol_name(__u8 proto)
{
	switch (proto) {
	case 6: return "tcp";
	case 17: return "udp";
	case BLOCK_TCP_UDP: return "tcp-udp";
	case BLOCK_ICMP_ECHO: return "icmp-echo";
	default: return "unknown";
	}
}

/* A20-2: Protect mgmt.src, mgmt flow, and confirm_probe allowlist/port from operational blocks. */
static int block_port_matches(__u16 single_dport, const struct acl_ports *ports,
                              unsigned nports, __u16 target_port)
{
	if (!target_port) return 1;
	if (ports) {
		if (nports == 0) return 1; /* any port */
		for (unsigned i = 0; i < nports && i < LAPIS_ACL_INTERVALS; i++)
			if (target_port >= ports[i].first && target_port <= ports[i].last)
				return 1;
		return 0;
	}
	return single_dport == 0 || single_dport == target_port;
}

static int block_conflicts_mgmt_or_probe(__u32 src, __u32 src_mask,
                                         __u32 dst, __u32 dst_mask,
                                         __u8 proto, __u16 single_dport,
                                         const struct acl_ports *ports, unsigned nports,
                                         const struct lapis_cfg *cfg)
{
	if (!cfg) return 0;
	const struct lapis_acl_confirm_guard *probe = acl_get_confirm_probe_guard();

	/* 1. Never allow blocking mgmt.src or any confirm_probe_allow CIDR/IP as source. */
	if (src_mask) {
		if (cfg->mgmt.src && (cfg->mgmt.src & src_mask) == src)
			return 1;
		if (probe && probe->enabled && probe->has_allowlist) {
			for (unsigned i = 0; i < probe->allow_count && i < LAPIS_ACL_CONFIRM_ALLOW_MAX; i++) {
				if (probe->allow_mask[i] &&
				    lapis_cidrs_overlap(src, src_mask, probe->allow_net[i], probe->allow_mask[i]))
					return 1;
			}
		}
	}

	/* 2. Protect active TCP management flow and confirm_probe flow (even when src is 'any'). */
	int matches_tcp = (proto == 6 || proto == BLOCK_TCP_UDP);
	if (!matches_tcp) return 0;

	if (cfg->mgmt.dst && cfg->mgmt.port && dst_mask &&
	    (cfg->mgmt.dst & dst_mask) == dst &&
	    block_port_matches(single_dport, ports, nports, cfg->mgmt.port)) {
		if (!src_mask || !cfg->mgmt.src || (cfg->mgmt.src & src_mask) == src)
			return 1;
	}

	if (probe && probe->enabled && dst_mask &&
	    block_port_matches(single_dport, ports, nports, probe->port)) {
		int dst_hits_probe = (!probe->dst_ip || (probe->dst_ip & dst_mask) == dst);
		if (dst_hits_probe) {
			if (!src_mask) return 1;
			if (probe->has_allowlist && probe->allow_count > 0) {
				for (unsigned i = 0; i < probe->allow_count && i < LAPIS_ACL_CONFIRM_ALLOW_MAX; i++) {
					if (probe->allow_mask[i] &&
					    lapis_cidrs_overlap(src, src_mask, probe->allow_net[i], probe->allow_mask[i]))
						return 1;
				}
			} else if (!cfg->mgmt.src || (cfg->mgmt.src & src_mask) == src) {
				return 1;
			}
		}
	}
	return 0;
}

static int ingress_conflicts(const struct lapis_cfg *cfg, __u32 src, __u32 src_mask,
                             __u32 dst, __u32 dst_mask, __u8 proto, __u16 port)
{
	return cfg && ((cfg->gateway_ip && (cfg->gateway_ip & dst_mask) == dst) ||
	       (src_mask && ((cfg->protected_ip && (cfg->protected_ip & src_mask) == src) ||
	                     (cfg->gateway_ip && (cfg->gateway_ip & src_mask) == src))) ||
	       block_conflicts_mgmt_or_probe(src, src_mask, dst, dst_mask, proto, port, NULL, 0, cfg));
}

int validate_live_ingress_blocks(const struct lapis_cfg *cfg, char *why, size_t why_sz)
{
	__u64 now = boot_ns();
	if (ops_blocks_fd >= 0) {
		struct lapis_ops_block_key key, next;
		int have = 0, rc;
		unsigned scanned = 0;
		while (!(rc = bpf_map_get_next_key(ops_blocks_fd, have ? &key : NULL, &next))) {
			if (++scanned > LAPIS_OPS_BLOCK_MAX) goto unavailable;
			key = next;
			have = 1;
			if (key.kind != LAPIS_OPS_KIND_INGRESS && key.kind != LAPIS_OPS_KIND_MANUAL) continue;
			struct lapis_ops_block_val val;
			if (bpf_map_lookup_elem(ops_blocks_fd, &key, &val)) goto unavailable;
			__u32 src, dst;
			memcpy(&src, key.addr, sizeof(src));
			memcpy(&dst, key.addr + 4, sizeof(dst));
			if (key.kind == LAPIS_OPS_KIND_INGRESS) {
				if (val.expires[0] > now && ingress_conflicts(cfg, src, src ? ~0U : 0U,
				                                             dst, ~0U, key.proto, key.dport))
					goto conflict;
			} else {
				int active = 0;
				for (unsigned i = 0; i < C_N - C_ICMP; i++) active |= val.expires[i] > now;
				if (active && src && (src == cfg->gateway_ip || src == cfg->protected_ip ||
				                      src == cfg->mgmt.src || src == cfg->mgmt.dst))
					goto conflict;
			}
		}
		if (errno != ENOENT) goto unavailable;
	}
	if (ops_block_ctrl_fd >= 0) {
		struct lapis_ops_block_ctrl gate, bank;
		__u32 index = LAPIS_OPS_CTRL_GATE;
		if (bpf_map_lookup_elem(ops_block_ctrl_fd, &index, &gate)) goto unavailable;
		index = (gate.gate >> LAPIS_GATE_BANK_SHIFT) & 1U;
		if (bpf_map_lookup_elem(ops_block_ctrl_fd, &index, &bank) ||
		    bank.count > LAPIS_PREFIX_BLOCK_MAX) goto unavailable;
		for (unsigned i = 0; i < bank.count; i++) {
			const struct lapis_ops_prefix_ent *ent = &bank.prefixes[i];
			if (ent->exp_ns > now && ingress_conflicts(cfg, ent->src, ent->src_mask,
			                                          ent->dst, ent->dst_mask, ent->proto, ent->dport))
				goto conflict;
		}
	}
	return 0;
conflict:
	snprintf(why, why_sz, "active operational block conflicts with proposed management, gateway, or probe access");
	return -1;
unavailable:
	snprintf(why, why_sz, "could not validate active operational blocks");
	return -1;
}

void change_ingress_block(char *args, int add)
{
	char *cursor;
	const char *src = strtok_r(args, " \t", &cursor);
	const char *proto = strtok_r(NULL, " \t", &cursor);
	const char *dst = strtok_r(NULL, " \t", &cursor);
	const char *port = strtok_r(NULL, " \t", &cursor);
	const char *ttl = add ? strtok_r(NULL, " \t", &cursor) : NULL;
	struct prefix_block_key rule = {};
	struct port_block_key key = {};
	if (!src || !proto || !dst || !port || (add && !ttl) || strtok_r(NULL, " \t", &cursor) ||
	    (strcmp(src, "any") && parse_block_network(src, &key.src, &rule.src_mask)) ||
	    (!key.src && rule.src_mask == ~0U) ||
	    parse_block_network(dst, &key.dst, &rule.dst_mask) || !rule.dst_mask) {
		ctl_reply("ERR expected IPv4 host or subnet (source may be any), protocol and port selector\n");
		return;
	}
	if (!strcmp(proto, "tcp")) key.proto = 6;
	else if (!strcmp(proto, "udp")) key.proto = 17;
	else if (!strcmp(proto, "tcp-udp")) key.proto = BLOCK_TCP_UDP;
	else if (!strcmp(proto, "icmp-echo")) key.proto = BLOCK_ICMP_ECHO;
	else { ctl_reply("ERR unsupported block protocol\n"); return; }

	int any_port = !strcmp(port, "any");
	key.dport = parse_positive_decimal(port, 65535);
	unsigned seconds = add ? parse_positive_decimal(ttl, 86400) : 0;
	if ((!any_port && !key.dport) || (key.proto == BLOCK_ICMP_ECHO && !any_port) ||
	    (add && !seconds)) {
		ctl_reply("ERR expected a supported port selector and duration 1-86400 seconds when adding\n");
		return;
	}
	int scoped = (rule.src_mask && rule.src_mask != ~0U) || rule.dst_mask != ~0U;
	rule.tuple = key;
	if (scoped) {
		if (ops_block_ctrl_fd < 0) { ctl_reply("ERR subnet block map unavailable\n"); return; }
	} else {
		if (ops_blocks_fd < 0) { ctl_reply("ERR ingress block map unavailable\n"); return; }
	}
	if (!add) {
		__u64 now = boot_ns();
		if (scoped) {
			__u32 gkey = LAPIS_OPS_CTRL_GATE;
			struct lapis_ops_block_ctrl g = {}, cur = {}, next = {};
			if (bpf_map_lookup_elem(ops_block_ctrl_fd, &gkey, &g)) {
				ctl_reply("ERR ingress block removal failed\n"); return;
			}
			__u32 active = (__u32)((g.gate >> LAPIS_GATE_BANK_SHIFT) & 1U);
			if (bpf_map_lookup_elem(ops_block_ctrl_fd, &active, &cur)) {
				ctl_reply("ERR ingress block removal failed\n"); return;
			}
			__u32 cnt = cur.count > LAPIS_PREFIX_BLOCK_MAX ? LAPIS_PREFIX_BLOCK_MAX : cur.count;
			__u64 latest = 0;
			for (__u32 i = 0; i < cnt; i++) {
				if (cur.prefixes[i].exp_ns <= now) continue;
				if (prefix_ent_matches(&cur.prefixes[i], &rule)) continue;
				next.prefixes[next.count++] = cur.prefixes[i];
				if (cur.prefixes[i].exp_ns > latest) latest = cur.prefixes[i].exp_ns;
			}
			next.gate = latest;
			if (ops_ctrl_publish_prefixes(&next, 0)) {
				ctl_reply("ERR ingress block removal failed\n"); return;
			}
		} else {
			struct lapis_ops_block_key okey = {
				.kind = LAPIS_OPS_KIND_INGRESS,
				.proto = key.proto,
				.dport = key.dport,
			};
			memcpy(okey.addr, &key.src, 4);
			memcpy(okey.addr + 4, &key.dst, 4);
			if (bpf_map_delete_elem(ops_blocks_fd, &okey) && errno != ENOENT) {
				ctl_reply("ERR ingress block removal failed\n"); return;
			}
		}
		refresh_block_gate();
		audit("unblock-ipv4", "accepted");
		ctl_reply("OK ingress block removed\n");
		return;
	}
	if (!running_cfg) {
		ctl_reply("ERR running configuration unavailable\n"); return;
	}
	unsigned dst_net = ntohl(key.dst) >> 24;
	unsigned dst_end = ntohl(key.dst | ~rule.dst_mask) >> 24;
	const struct lapis_cfg *fallback_cfg = confirm_pending ? rollback_cfg : NULL;
	if (!dst_net || (dst_net <= 127 && dst_end >= 127) || dst_end >= 224 ||
	    (running_cfg->gateway_ip && (running_cfg->gateway_ip & rule.dst_mask) == key.dst) ||
	    (fallback_cfg && fallback_cfg->gateway_ip && (fallback_cfg->gateway_ip & rule.dst_mask) == key.dst)) {
		ctl_reply("ERR choose a unicast IPv4 destination other than the configured gateway\n"); return;
	}
	if ((rule.src_mask == ~0U && rule.dst_mask == ~0U && key.src == key.dst) ||
	    (rule.src_mask && ((running_cfg->protected_ip && (running_cfg->protected_ip & rule.src_mask) == key.src) ||
	                       (running_cfg->gateway_ip && (running_cfg->gateway_ip & rule.src_mask) == key.src) ||
	                       (fallback_cfg && ((fallback_cfg->protected_ip && (fallback_cfg->protected_ip & rule.src_mask) == key.src) ||
	                                         (fallback_cfg->gateway_ip && (fallback_cfg->gateway_ip & rule.src_mask) == key.src)))))) {
		ctl_reply("ERR refusing to block protected or gateway IP as source\n"); return;
	}
	if (block_conflicts_mgmt_or_probe(key.src, rule.src_mask, key.dst, rule.dst_mask,
	                                  key.proto, key.dport, NULL, 0, running_cfg) ||
	    (fallback_cfg && block_conflicts_mgmt_or_probe(key.src, rule.src_mask, key.dst, rule.dst_mask,
	                                                   key.proto, key.dport, NULL, 0, fallback_cfg))) {
		ctl_reply("ERR refusing to block management or confirm-probe access\n"); return;
	}
	if (ingress_conflicts(candidate_cfg, key.src, rule.src_mask, key.dst, rule.dst_mask, key.proto, key.dport)) {
		ctl_reply("ERR ingress block conflicts with candidate policy\n"); return;
	}
	__u64 now = boot_ns(), expires = now + (__u64)seconds * L_NS;
	if (scoped) {
		__u32 gkey = LAPIS_OPS_CTRL_GATE;
		struct lapis_ops_block_ctrl g = {}, cur = {}, next = {};
		if (bpf_map_lookup_elem(ops_block_ctrl_fd, &gkey, &g)) {
			ctl_reply("ERR could not prepare subnet block\n"); return;
		}
		__u32 active = (__u32)((g.gate >> LAPIS_GATE_BANK_SHIFT) & 1U);
		if (bpf_map_lookup_elem(ops_block_ctrl_fd, &active, &cur)) {
			ctl_reply("ERR could not prepare subnet block\n"); return;
		}
		__u32 cnt = cur.count > LAPIS_PREFIX_BLOCK_MAX ? LAPIS_PREFIX_BLOCK_MAX : cur.count;
		int found = 0, had_old = 0;
		__u64 old_exp = 0, latest = 0;
		for (__u32 i = 0; i < cnt; i++) {
			if (cur.prefixes[i].exp_ns <= now) continue;
			struct lapis_ops_prefix_ent ent = cur.prefixes[i];
			if (prefix_ent_matches(&ent, &rule)) {
				had_old = 1;
				old_exp = ent.exp_ns;
				ent.exp_ns = expires;
				found = 1;
			}
			next.prefixes[next.count++] = ent;
			if (ent.exp_ns > latest) latest = ent.exp_ns;
		}
		if (!found) {
			if (next.count >= LAPIS_PREFIX_BLOCK_MAX) {
				ctl_reply("ERR could not add ingress block (map full or unavailable)\n"); return;
			}
			next.prefixes[next.count++] = (struct lapis_ops_prefix_ent){
				.src = rule.tuple.src, .dst = rule.tuple.dst,
				.src_mask = rule.src_mask, .dst_mask = rule.dst_mask,
				.dport = rule.tuple.dport, .proto = rule.tuple.proto,
				.exp_ns = expires,
			};
			if (expires > latest) latest = expires;
		}
		next.gate = latest;
		if (ops_ctrl_publish_prefixes(&next, expires)) {
			ctl_reply("ERR could not add ingress block (map full or unavailable)\n"); return;
		}
		if (had_old && expires < old_exp)
			refresh_block_gate();
		audit("block-ipv4", "accepted");
		ctl_reply("OK ingress block added\n");
		return;
	}
	struct lapis_ops_block_key okey = {
		.kind = LAPIS_OPS_KIND_INGRESS,
		.proto = key.proto,
		.dport = key.dport,
	};
	memcpy(okey.addr, &key.src, 4);
	memcpy(okey.addr + 4, &key.dst, 4);
	struct lapis_ops_block_val old_val = {}, val = {};
	val.expires[0] = expires;
	int had_old = !bpf_map_lookup_elem(ops_blocks_fd, &okey, &old_val) && old_val.expires[0] > now;
	if (extend_block_gate(expires, LAPIS_GATE_INGRESS)) {
		ctl_reply("ERR could not prepare subnet block\n"); return;
	}
	int rc = bpf_map_update_elem(ops_blocks_fd, &okey, &val, BPF_ANY);
	if (rc && (errno == E2BIG || errno == ENOSPC)) {
		reap_ops_blocks(now);
		rc = bpf_map_update_elem(ops_blocks_fd, &okey, &val, BPF_ANY);
	}
	if (rc) {
		if (errno == E2BIG || errno == ENOSPC) {
			g_map_full_errors++;
			audit("ops-blocks", "map-full");
		}
		refresh_block_gate();
		ctl_reply("ERR could not add ingress block (map full or unavailable)\n"); return;
	}
	check_ops_blocks_watermark();
	if (had_old && expires < old_val.expires[0])
		refresh_block_gate();
	audit("block-ipv4", "accepted");
	ctl_reply("OK ingress block added\n");
}

static void format_block_network(char *buf, size_t size, __u32 ip, __u32 mask)
{
	struct in_addr addr = { .s_addr = ip };
	if (!mask) { snprintf(buf, size, "any"); return; }
	inet_ntop(AF_INET, &addr, buf, size);
	if (mask != ~0U) {
		size_t len = strlen(buf);
		snprintf(buf + len, size - len, "/%u", (unsigned)__builtin_popcount(mask));
	}
}

int parse_acl(char *text, struct acl_rule *rule, unsigned *seconds)
{
	char *cursor;
	char *src = strtok_r(text, " \t", &cursor);
	char *proto = strtok_r(NULL, " \t", &cursor);
	char *dst = strtok_r(NULL, " \t", &cursor);
	char *ports = strtok_r(NULL, " \t", &cursor);
	char *ttl = seconds ? strtok_r(NULL, " \t", &cursor) : NULL;
	*rule = (struct acl_rule){};
	if (!src || !proto || !dst || !ports || strtok_r(NULL, " \t", &cursor)) return -1;
	if (seconds && (!ttl || !(*seconds = parse_positive_decimal(ttl, 86400)))) return -1;
	if ((strcmp(src, "any") && parse_block_network(src, &rule->src, &rule->src_mask)) ||
	    (!rule->src && rule->src_mask == ~0U) ||
	    parse_block_network(dst, &rule->dst, &rule->dst_mask) || !rule->dst_mask) return -1;
	unsigned first = ntohl(rule->dst) >> 24;
	unsigned last = ntohl(rule->dst | ~rule->dst_mask) >> 24;
	if (!first || (first <= 127 && last >= 127) || last >= 224) return -1;
	if (!strcmp(proto, "tcp")) rule->proto = 6;
	else if (!strcmp(proto, "udp")) rule->proto = 17;
	else if (!strcmp(proto, "tcp-udp")) rule->proto = BLOCK_TCP_UDP;
	else if (!strcmp(proto, "icmp-echo")) rule->proto = BLOCK_ICMP_ECHO;
	else return -1;
	if (!strcmp(ports, "any")) return 0;
	if (rule->proto == BLOCK_ICMP_ECHO) return -1;
	struct acl_ports ranges[LAPIS_ACL_INTERVALS];
	unsigned count = 0;
	char *item;
	while ((item = strsep(&ports, ","))) {
		if (count == LAPIS_ACL_INTERVALS) return -1;
		char *end = strchr(item, '-');
		if (end) *end++ = '\0';
		unsigned lo = parse_positive_decimal(item, 65535);
		unsigned hi = end ? parse_positive_decimal(end, 65535) : lo;
		if (!lo || hi < lo) return -1;
		unsigned i = count++;
		while (i && ranges[i - 1].first > lo) { ranges[i] = ranges[i - 1]; i--; }
		ranges[i] = (struct acl_ports){lo, hi};
	}
	for (unsigned i = 0; i < count; i++) {
		struct acl_ports *prev = rule->nports ? &rule->ports[rule->nports - 1] : NULL;
		if (prev && ranges[i].first <= (unsigned)prev->last + 1) {
			if (ranges[i].last > prev->last) prev->last = ranges[i].last;
		} else rule->ports[rule->nports++] = ranges[i];
	}
	return 0;
}

static void format_acl_fields(const struct acl_rule *rule, char *src, char *dst, char *ports)
{
	format_block_network(src, INET_ADDRSTRLEN + 4, rule->src, rule->src_mask);
	format_block_network(dst, INET_ADDRSTRLEN + 4, rule->dst, rule->dst_mask);
	if (!rule->nports) { strcpy(ports, "any"); return; }
	size_t used = 0;
	ports[0] = '\0';
	for (unsigned i = 0; i < rule->nports && i < LAPIS_ACL_INTERVALS; i++) {
		const struct acl_ports *r = &rule->ports[i];
		if (lapis_appendf(ports, LAPIS_ACL_PORT_TEXT, &used, NULL, "%s%u", i ? "," : "", r->first))
			break;
		if (r->first != r->last &&
		    lapis_appendf(ports, LAPIS_ACL_PORT_TEXT, &used, NULL, "-%u", r->last))
			break;
	}
}

void format_acl(const struct acl_rule *rule, char *out, size_t size)
{
	char src[INET_ADDRSTRLEN + 4], dst[INET_ADDRSTRLEN + 4], ports[LAPIS_ACL_PORT_TEXT];
	format_acl_fields(rule, src, dst, ports);
	snprintf(out, size, "%s %s %s %s", src, block_protocol_name(rule->proto), dst, ports);
}

int acl_gateway_conflict(const struct acl_rule *rule, const struct lapis_cfg *cfg)
{
	if (!rule || !cfg) return 0;
	return (cfg->gateway_ip && rule->dst_mask && (cfg->gateway_ip & rule->dst_mask) == rule->dst) ||
	       (rule->src_mask && ((cfg->gateway_ip && (cfg->gateway_ip & rule->src_mask) == rule->src) ||
	                           (cfg->protected_ip && (cfg->protected_ip & rule->src_mask) == rule->src))) ||
	       (rule->src_mask == ~0U && rule->dst_mask == ~0U && rule->src == rule->dst) ||
	       block_conflicts_mgmt_or_probe(rule->src, rule->src_mask, rule->dst, rule->dst_mask,
	                                     rule->proto, 0, rule->ports, rule->nports, cfg);
}

void change_acl(char *args, int add, int permanent)
{
	struct acl_rule rule;
	unsigned ttl;
	if (parse_acl(args, &rule, add && !permanent ? &ttl : NULL)) {
		ctl_reply("ERR expected IPv4 source, protocol, IPv4 destination and up to 8 ports or ranges (or any)\n"); return;
	}
	struct lapis_cfg *cfg = permanent ? candidate_cfg : running_cfg;
	if (add && (acl_gateway_conflict(&rule, cfg) ||
	    (!permanent && confirm_pending && rollback_cfg && acl_gateway_conflict(&rule, rollback_cfg)))) {
		ctl_reply("ERR choose addresses other than the configured gateway and avoid identical host endpoints\n"); return;
	}
	if (permanent) {
		if (!cfg) { ctl_reply("ERR candidate configuration unavailable\n"); return; }
		unsigned i = 0;
		while (i < cfg->acl_count && memcmp(&cfg->acl[i], &rule, sizeof(rule))) i++;
		if (add && i == cfg->acl_count) {
			if (i == LAPIS_ACL_MAX) { ctl_reply("ERR permanent block policy is full\n"); return; }
			cfg->acl[cfg->acl_count++] = rule;
		} else if (!add && i < cfg->acl_count) {
			cfg->acl_count--;
			memmove(&cfg->acl[i], &cfg->acl[i + 1], (cfg->acl_count - i) * sizeof(rule));
			memset(&cfg->acl[cfg->acl_count], 0, sizeof(rule));
		}
		ctl_reply("OK candidate changed\n");
		return;
	}
	int fd = multi_blocks_fd;
	if (fd < 0) { ctl_reply("ERR block multi-add/multi-del is unavailable in this build (multi_blocks map disabled); use acl rule add or block v4-add\n"); return; }
	if (!add) {
		if (bpf_map_delete_elem(fd, &rule) && errno != ENOENT) {
			ctl_reply("ERR block removal failed\n"); return;
		}
		refresh_multi_block_gate(boot_ns());
		refresh_block_gate();
		audit("unblock-multi", "accepted");
		ctl_reply("OK block removed\n");
		return;
	}
	struct acl_rule gate = {.proto = PREFIX_BLOCK_GATE_PROTO}, key, next;
	struct acl_rule expired[LAPIS_ACL_MAX];
	unsigned count = 0;
	__u64 now = boot_ns(), expires = now + (__u64)ttl * L_NS, old;
	int have = 0;
	while (!bpf_map_get_next_key(fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		if (key.proto != PREFIX_BLOCK_GATE_PROTO && count < LAPIS_ACL_MAX &&
		    !bpf_map_lookup_elem(fd, &key, &old) && old <= now) expired[count++] = key;
	}
	for (unsigned i = 0; i < count; i++) (void)bpf_map_delete_elem(fd, &expired[i]);
	__u64 old_exp = 0;
	int had_old = !bpf_map_lookup_elem(fd, &rule, &old_exp) && old_exp > now;
	if (extend_block_gate(expires, LAPIS_GATE_MULTI)) {
		ctl_reply("ERR could not prepare temporary block\n"); return;
	}
	if ((bpf_map_lookup_elem(fd, &gate, &old) || old < expires) &&
	    bpf_map_update_elem(fd, &gate, &expires, BPF_ANY)) {
		refresh_block_gate();
		ctl_reply("ERR could not prepare temporary block\n"); return;
	}
	if (bpf_map_update_elem(fd, &rule, &expires, BPF_ANY)) {
		refresh_multi_block_gate(now);
		refresh_block_gate();
		ctl_reply("ERR temporary block map full or unavailable\n"); return;
	}
	if (had_old && expires < old_exp) {
		refresh_multi_block_gate(now);
		refresh_block_gate();
	}
	audit("block-multi", "accepted");
	ctl_reply("OK block added\n");
}

size_t format_acl_row(const struct acl_rule *rule, char *out, size_t size,
                             const char *kind, unsigned long long ttl)
{
	if (!out || !size) return 0;
	char src[INET_ADDRSTRLEN + 4], dst[INET_ADDRSTRLEN + 4], ports[LAPIS_ACL_PORT_TEXT];
	format_acl_fields(rule, src, dst, ports);
	int n = snprintf(out, size, "ip=%s class=%s dst=%s ports=%s kind=%s ttl_rem_s=%llu\n",
	                 src, block_protocol_name(rule->proto), dst, ports, kind, ttl);
	if (n < 0 || (size_t)n >= size) {
		out[0] = '\0';
		return 0;
	}
	return (size_t)n;
}

int lapis_append_acl_row(const struct acl_rule *rule, char *out, size_t size,
                         size_t *used, int *truncated, const char *kind,
                         unsigned long long ttl)
{
	char src[INET_ADDRSTRLEN + 4], dst[INET_ADDRSTRLEN + 4], ports[LAPIS_ACL_PORT_TEXT];
	format_acl_fields(rule, src, dst, ports);
	return lapis_appendf(out, size, used, truncated,
	                     "ip=%s class=%s dst=%s ports=%s kind=%s ttl_rem_s=%llu\n",
	                     src, block_protocol_name(rule->proto), dst, ports, kind, ttl);
}

void format_prefix_blocks(char *out, size_t size, size_t *used,
                          int *truncated, __u64 now, __u64 deadline)
{
	if (ops_block_ctrl_fd < 0) return;
	__u32 gkey = LAPIS_OPS_CTRL_GATE;
	struct lapis_ops_block_ctrl g = {}, bank = {};
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &gkey, &g)) return;
	__u32 active = (__u32)((g.gate >> LAPIS_GATE_BANK_SHIFT) & 1U);
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &active, &bank)) return;
	__u32 cnt = bank.count > LAPIS_PREFIX_BLOCK_MAX ? LAPIS_PREFIX_BLOCK_MAX : bank.count;
	for (__u32 i = 0; i < cnt; i++) {
		if (boot_ns() >= deadline) { *truncated = 1; return; }
		const struct lapis_ops_prefix_ent *ent = &bank.prefixes[i];
		if (ent->exp_ns <= now) continue;
		char src_text[INET_ADDRSTRLEN + 4], dst_text[INET_ADDRSTRLEN + 4];
		format_block_network(src_text, sizeof(src_text), ent->src, ent->src_mask);
		format_block_network(dst_text, sizeof(dst_text), ent->dst, ent->dst_mask);
		if (lapis_appendf(out, size, used, truncated,
		                  "ip=%s class=%s dst=%s dport=%u ttl_rem_s=%llu kind=ingress\n",
		                  src_text, block_protocol_name(ent->proto), dst_text, ent->dport,
		                  (unsigned long long)((ent->exp_ns - now + L_NS - 1) / L_NS)))
			return;
	}
}

void format_ingress_blocks(char *out, size_t size, size_t *used,
                           int *truncated, __u64 now, __u64 deadline)
{
	if (ops_blocks_fd < 0) return;
	struct lapis_ops_block_key key = {}, next = {};
	int have = 0;
	while (!bpf_map_get_next_key(ops_blocks_fd, have ? &key : NULL, &next)) {
		if (boot_ns() >= deadline) { *truncated = 1; return; }
		key = next;
		have = 1;
		if (key.kind != LAPIS_OPS_KIND_INGRESS) continue;
		struct lapis_ops_block_val val;
		if (bpf_map_lookup_elem(ops_blocks_fd, &key, &val) || val.expires[0] <= now) continue;
		__u32 src = 0, dst = 0;
		memcpy(&src, key.addr, 4);
		memcpy(&dst, key.addr + 4, 4);
		char src_text[INET_ADDRSTRLEN + 4], dst_text[INET_ADDRSTRLEN + 4];
		format_block_network(src_text, sizeof(src_text), src, src ? ~0U : 0);
		format_block_network(dst_text, sizeof(dst_text), dst, ~0U);
		if (lapis_appendf(out, size, used, truncated,
		                  "ip=%s class=%s dst=%s dport=%u ttl_rem_s=%llu kind=ingress\n",
		                  src_text, block_protocol_name(key.proto), dst_text, key.dport,
		                  (unsigned long long)((val.expires[0] - now + L_NS - 1) / L_NS)))
			return;
	}
}

static int parse_ipv6_block_key(const char *text, struct v6_block_key *key)
{
	memset(key, 0, sizeof(*key));
	const char *slash = strchr(text, '/');
	char addr_text[INET6_ADDRSTRLEN];
	size_t len = slash ? (size_t)(slash - text) : strlen(text);
	if (!len || len >= sizeof(addr_text)) return -1;
	memcpy(addr_text, text, len);
	addr_text[len] = '\0';
	if (inet_pton(AF_INET6, addr_text, key->addr) != 1) return -1;
	unsigned prefix = 128;
	if (slash) {
		prefix = parse_positive_decimal(slash + 1, 128);
		if (prefix != 64 && prefix != 128) return -2;
	}
	key->prefix_len = prefix;
	if (prefix == 64) memset(key->addr + 8, 0, 8);
	int all_zero = 1;
	for (int i = 0; i < 16; i++) if (key->addr[i]) { all_zero = 0; break; }
	int loopback = (prefix == 128 && key->addr[15] == 1);
	for (int i = 0; loopback && i < 15; i++) if (key->addr[i]) loopback = 0;
	int v4mapped = (key->addr[10] == 0xff && key->addr[11] == 0xff);
	for (int i = 0; v4mapped && i < 10; i++) if (key->addr[i]) v4mapped = 0;
	if (all_zero || loopback || v4mapped || key->addr[0] == 0xff) return -3;
	return 0;
}

void change_ipv6_block(char *args, int add)
{
	if (ops_blocks_fd < 0) {
		ctl_reply("ERR IPv6 block map unavailable\n");
		return;
	}
	char *cursor;
	const char *source = strtok_r(args, " \t", &cursor);
	const char *duration = strtok_r(NULL, " \t", &cursor);
	unsigned ttl = duration ? parse_positive_decimal(duration, 86400) : (running_cfg ? running_cfg->block0_s : 60);
	struct v6_block_key v6;
	if (!source || (!add && duration) || (add && !ttl) || strtok_r(NULL, " \t", &cursor)) {
		ctl_reply(add ? "ERR block syntax: BLOCK-IPV6 IPV6[/64|/128] [TTL_S]\n"
		              : "ERR unblock syntax: UNBLOCK-IPV6 IPV6[/64|/128]\n");
		return;
	}
	int prc = parse_ipv6_block_key(source, &v6);
	if (prc == -2) { ctl_reply("ERR IPv6 block prefix must be /64 or /128\n"); return; }
	if (prc != 0) { ctl_reply("ERR choose a unicast IPv6 source address or /64 prefix\n"); return; }
	if (add && v6.addr[0] == 0xfe && (v6.addr[1] & 0xc0) == 0x80) {
		ctl_reply("ERR refusing to block IPv6 link-local sources\n"); return;
	}
	struct lapis_ops_block_key okey = {
		.kind = LAPIS_OPS_KIND_V6,
		.prefix_len = v6.prefix_len,
	};
	memcpy(okey.addr, v6.addr, 16);
	if (!add) {
		if (bpf_map_delete_elem(ops_blocks_fd, &okey) && errno != ENOENT) {
			audit("unblock-ipv6", "map-delete-failed");
			ctl_reply("ERR IPv6 block removal failed\n");
			return;
		}
		refresh_block_gate();
		audit("unblock-ipv6", "accepted");
		ctl_reply("OK IPv6 block removed\n");
		return;
	}
	__u64 now = boot_ns(), expires = now + (__u64)ttl * L_NS;
	struct lapis_ops_block_val old_val = {}, val = {};
	val.expires[0] = expires;
	int had_old = !bpf_map_lookup_elem(ops_blocks_fd, &okey, &old_val) && old_val.expires[0] > now;
	if (extend_block_gate(expires, LAPIS_GATE_V6)) {
		audit("block-ipv6", "gate-update-failed");
		ctl_reply("ERR could not add IPv6 block (map full or unavailable)\n");
		return;
	}
	int rc = bpf_map_update_elem(ops_blocks_fd, &okey, &val, BPF_ANY);
	if (rc && (errno == E2BIG || errno == ENOSPC)) {
		reap_ops_blocks(now);
		rc = bpf_map_update_elem(ops_blocks_fd, &okey, &val, BPF_ANY);
	}
	if (rc) {
		if (errno == E2BIG || errno == ENOSPC) {
			g_map_full_errors++;
			audit("ops-blocks", "map-full");
		}
		refresh_block_gate();
		audit("block-ipv6", "map-update-failed");
		ctl_reply("ERR could not add IPv6 block (map full or unavailable)\n");
		return;
	}
	check_ops_blocks_watermark();
	if (had_old && expires < old_val.expires[0])
		refresh_block_gate();
	audit("block-ipv6", "accepted");
	ctl_reply("OK IPv6 block added\n");
}

void format_ipv6_blocks(char *out, size_t size, size_t *used,
                        int *truncated, __u64 now, __u64 deadline)
{
	if (ops_blocks_fd < 0) return;
	struct lapis_ops_block_key key = {}, next = {};
	int have = 0;
	while (!bpf_map_get_next_key(ops_blocks_fd, have ? &key : NULL, &next)) {
		if (boot_ns() >= deadline) { *truncated = 1; return; }
		key = next;
		have = 1;
		if (key.kind != LAPIS_OPS_KIND_V6) continue;
		struct lapis_ops_block_val val;
		if (bpf_map_lookup_elem(ops_blocks_fd, &key, &val) || val.expires[0] <= now) continue;
		char ipbuf[INET6_ADDRSTRLEN];
		if (!inet_ntop(AF_INET6, key.addr, ipbuf, sizeof(ipbuf))) continue;
		if (lapis_appendf(out, size, used, truncated,
		                  "ipv6=%s/%u class=all ttl_rem_s=%llu kind=ipv6\n",
		                  ipbuf, (unsigned)key.prefix_len,
		                  (unsigned long long)((val.expires[0] - now + L_NS - 1) / L_NS)))
			return;
	}
}

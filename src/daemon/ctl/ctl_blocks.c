#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <stdlib.h>
#include <string.h>
#include "ctl_internal.h"

/* Clear automatic decisions (flat blocked LRU + Tier 2B v5_src_policy) on unblock.
 * A05-16: only clear per-source v5_src_policy when unblocking all classes, not a single class. */
static int remove_auto_blocks(__u32 ip, int first, int last)
{
	int rc = 0;
	if (policy_maps.blocks >= 0) {
		for (int cls = first; cls <= last; cls++) {
			struct skey key = {.id = ip, .cls = cls};
			if (bpf_map_delete_elem(policy_maps.blocks, &key) && errno != ENOENT) {
				rc = -1;
				break;
			}
		}
	}
	if (!rc && first == C_ICMP && last == C_DNS && v5_src_policy_fd >= 0) {
		if (bpf_map_delete_elem(v5_src_policy_fd, &ip) && errno != ENOENT) rc = -1;
	}
	return rc;
}

static int ip_in_prefix(__u32 ip, __u32 net, __u32 mask)
{
	return mask == 0 ? 1 : ((ip & mask) == net);
}

static int cidrs_overlap(__u32 a_net, __u32 a_mask, __u32 b_net, __u32 b_mask)
{
	__u32 common = a_mask & b_mask;
	return (a_net & common) == (b_net & common);
}

static int prefix_conflicts_probe_allowlist(__u32 net, __u32 mask)
{
	if (!confirm_probe_enabled())
		return 0;
	__u32 allow_net[LAPIS_ACL_CONFIRM_ALLOW_MAX];
	__u32 allow_mask[LAPIS_ACL_CONFIRM_ALLOW_MAX];
	int count = confirm_probe_copy_allowlist(allow_net, allow_mask, LAPIS_ACL_CONFIRM_ALLOW_MAX);
	for (int i = 0; i < count; i++) {
		if (allow_mask[i] && cidrs_overlap(net, mask, allow_net[i], allow_mask[i]))
			return 1;
	}
	return 0;
}

int ctl_ip_prefix_conflicts_mgmt_or_probe(__u32 ip, unsigned prefix, char *why, size_t why_sz)
{
	__u32 mask = prefix == 0 ? 0U : (prefix >= 32 ? ~0U : htonl(~0U << (32U - prefix)));
	__u32 net = ip & mask;
	const struct lapis_cfg *cfgs[3] = {
		running_cfg,
		candidate_cfg,
		confirm_pending ? rollback_cfg : NULL
	};
	for (size_t i = 0; i < 3; i++) {
		const struct lapis_cfg *cfg = cfgs[i];
		if (!cfg) continue;
		if (cfg->protected_ip && ip_in_prefix(cfg->protected_ip, net, mask)) {
			if (why && why_sz) snprintf(why, why_sz, "refusing to block protected IP");
			return 1;
		}
		if (cfg->gateway_ip && ip_in_prefix(cfg->gateway_ip, net, mask)) {
			if (why && why_sz) snprintf(why, why_sz, "refusing to block gateway IP");
			return 1;
		}
		if (cfg->mgmt.src && ip_in_prefix(cfg->mgmt.src, net, mask)) {
			if (why && why_sz) snprintf(why, why_sz, "refusing to block management source IP");
			return 1;
		}
		if (cfg->mgmt.dst && ip_in_prefix(cfg->mgmt.dst, net, mask)) {
			if (why && why_sz) snprintf(why, why_sz, "refusing to block management destination IP");
			return 1;
		}
	}
	__u32 probe_ip = 0;
	__u16 probe_port = 0;
	if (confirm_probe_endpoint(&probe_ip, &probe_port) && probe_ip && ip_in_prefix(probe_ip, net, mask)) {
		if (why && why_sz) snprintf(why, why_sz, "refusing to block confirmation probe endpoint");
		return 1;
	}
	if (prefix_conflicts_probe_allowlist(net, mask)) {
		if (why && why_sz) snprintf(why, why_sz, "refusing to block confirmation probe allowlist IP");
		return 1;
	}
	if (prefix == 0 && (confirm_probe_enabled() || !ctl_peer_is_admin())) {
		if (why && why_sz) snprintf(why, why_sz, "refusing 0.0.0.0/0 wildcard block");
		return 1;
	}
	return 0;
}

static int rule_matches_port(const struct acl_rule *rule, __u16 port)
{
	if (!rule->nports) return 1;
	unsigned n = rule->nports > LAPIS_ACL_INTERVALS ? LAPIS_ACL_INTERVALS : rule->nports;
	for (unsigned i = 0; i < n; i++) {
		if (port >= rule->ports[i].first && port <= rule->ports[i].last)
			return 1;
	}
	return 0;
}

int ctl_acl_rule_conflicts_mgmt_or_probe(const struct acl_rule *rule, char *why, size_t why_sz)
{
	if (!rule) return 0;
	int matches_tcp = (rule->proto == 0 || rule->proto == 6);
	const struct lapis_cfg *cfgs[3] = {
		running_cfg,
		candidate_cfg,
		confirm_pending ? rollback_cfg : NULL
	};
	for (size_t i = 0; i < 3; i++) {
		const struct lapis_cfg *cfg = cfgs[i];
		if (!cfg) continue;
		if (cfg->mgmt.src) {
			__u32 sm = rule->src_mask;
			__u32 snet = rule->src & sm;
			if (sm != 0 && ip_in_prefix(cfg->mgmt.src, snet, sm)) {
				if (why && why_sz) snprintf(why, why_sz, "refusing to block management source IP");
				return 1;
			}
			__u32 dm = rule->dst_mask;
			__u32 dnet = rule->dst & dm;
			if (ip_in_prefix(cfg->mgmt.src, snet, sm) &&
			    (!cfg->mgmt.dst || ip_in_prefix(cfg->mgmt.dst, dnet, dm)) &&
			    matches_tcp &&
			    (!cfg->mgmt.port || rule_matches_port(rule, (__u16)cfg->mgmt.port))) {
				if (why && why_sz) snprintf(why, why_sz, "refusing to block management traffic");
				return 1;
			}
		}
	}
	if (rule->src_mask && prefix_conflicts_probe_allowlist(rule->src & rule->src_mask, rule->src_mask)) {
		if (why && why_sz) snprintf(why, why_sz, "refusing to block confirmation probe allowlist IP");
		return 1;
	}
	__u32 probe_ip = 0;
	__u16 probe_port = 0;
	if (confirm_probe_endpoint(&probe_ip, &probe_port) && probe_ip) {
		__u32 dm = rule->dst_mask;
		__u32 dnet = rule->dst & dm;
		if (matches_tcp && ip_in_prefix(probe_ip, dnet, dm) &&
		    (!probe_port || rule_matches_port(rule, probe_port))) {
			if (why && why_sz) snprintf(why, why_sz, "refusing to block confirmation probe traffic");
			return 1;
		}
	}
	if (confirm_probe_enabled() && matches_tcp && rule->src_mask == 0 &&
	    (rule->dst_mask == 0 || !ctl_peer_is_admin())) {
		if (why && why_sz) snprintf(why, why_sz, "refusing broad TCP block while confirmation probe is enabled");
		return 1;
	}
	return 0;
}

static int manual_block_live(const struct lapis_ops_block_val *block, __u64 now)
{
	for (int cls = C_ICMP; cls < C_N; cls++)
		if (block->expires[cls - C_ICMP] > now) return 1;
	return 0;
}

static int change_manual_block(__u32 ip, int first, int last, __u64 now, __u64 expires)
{
	if (ops_blocks_fd < 0) return -1;
	struct lapis_ops_block_key okey = { .kind = LAPIS_OPS_KIND_MANUAL };
	memcpy(okey.addr, &ip, 4);
	struct lapis_ops_block_val entry = {};
	if (bpf_map_lookup_elem(ops_blocks_fd, &okey, &entry) && errno != ENOENT) return -1;
	int shortened = 0;
	for (int cls = first; cls <= last; cls++) {
		if (entry.expires[cls - C_ICMP] > expires) shortened = 1;
		entry.expires[cls - C_ICMP] = expires;
	}
	if (!manual_block_live(&entry, now)) {
		if (bpf_map_delete_elem(ops_blocks_fd, &okey) && errno != ENOENT) return -1;
		refresh_block_gate();
		return 0;
	}
	if (expires && extend_block_gate(expires, LAPIS_GATE_MANUAL)) return -1;
	int rc = bpf_map_update_elem(ops_blocks_fd, &okey, &entry, BPF_ANY);
	if (expires && rc && (errno == E2BIG || errno == ENOSPC)) {
		reap_ops_blocks(now);
		rc = bpf_map_update_elem(ops_blocks_fd, &okey, &entry, BPF_ANY);
	}
	if (rc) {
		int saved = errno;
		if (expires) refresh_block_gate();
		errno = saved;
		return rc;
	}
	if (!expires || shortened) refresh_block_gate();
	return 0;
}

static void format_manual_blocks(char *out, size_t size, size_t *used, int *truncated,
                                 __u64 now, __u64 deadline)
{
	if (ops_blocks_fd < 0) return;
	struct lapis_ops_block_key key = {}, next = {};
	int have = 0;
	while (!bpf_map_get_next_key(ops_blocks_fd, have ? &key : NULL, &next)) {
		if (boot_ns() >= deadline) { *truncated = 1; return; }
		key = next;
		have = 1;
		if (key.kind != LAPIS_OPS_KIND_MANUAL) continue;
		struct lapis_ops_block_val entry;
		if (bpf_map_lookup_elem(ops_blocks_fd, &key, &entry)) continue;
		__u32 ip4 = 0;
		memcpy(&ip4, key.addr, 4);
		for (int cls = C_ICMP; cls < C_N; cls++) {
			__u64 expires = entry.expires[cls - C_ICMP];
			if (expires <= now) continue;
			struct in_addr addr = {.s_addr = ip4};
			char ip[INET_ADDRSTRLEN];
			inet_ntop(AF_INET, &addr, ip, sizeof(ip));
			if (lapis_appendf(out, size, used, truncated,
			                  "ip=%s class=%s ttl_rem_s=%llu strikes=1 kind=manual\n",
			                  ip, CLSNAME[cls],
			                  (unsigned long long)((expires - now + L_NS - 1) / L_NS)))
				return;
		}
	}
}

static void source_block_command(char *args, int add)
{
	char *cursor;
	const char *source = strtok_r(args, " \t", &cursor);
	const char *name = strtok_r(NULL, " \t", &cursor);
	const char *duration = strtok_r(NULL, " \t", &cursor);
	unsigned ttl = duration ? parse_positive_decimal(duration, 86400) : running_cfg->block0_s;
	__u32 ip;
	if (!source || !name || parse_ip(source, &ip) || (!add && duration) ||
	    (add && !ttl) || strtok_r(NULL, " \t", &cursor)) {
		ctl_reply(add ? "ERR block syntax: BLOCK IP icmp|tcp|udp|dns|all [TTL_S]\n" :
		                "ERR unblock syntax: UNBLOCK IP icmp|tcp|udp|dns|all\n");
		return;
	}
	int all = !strcmp(name, "all");
	int cls = all ? C_ICMP : parse_class(name);
	if (cls < C_ICMP) { ctl_reply("ERR class must be icmp|tcp|udp|dns|all\n"); return; }
	if (add) {
		char why[256] = "";
		if (ctl_ip_prefix_conflicts_mgmt_or_probe(ip, 32, why, sizeof(why))) {
			char msg[320];
			audit("block", "rejected-protected");
			snprintf(msg, sizeof(msg), "ERR %.280s\n", why[0] ? why : "refusing to block protected or gateway IP");
			ctl_reply(msg);
			return;
		}
	}
	int last = all ? C_DNS : cls;
	__u64 now = boot_ns();
	__u64 expires = add ? now + (__u64)ttl * L_NS : 0;
	if ((!add && remove_auto_blocks(ip, cls, last)) || change_manual_block(ip, cls, last, now, expires)) {
		audit(add ? "block" : "unblock", "map-update-failed");
		ctl_reply(add ? "ERR blocked map update failed\n" : "ERR blocked map delete failed\n");
		return;
	}
	audit(add ? "block" : "unblock", "accepted");
	ctl_reply(add ? "OK blocked\n" : "OK unblocked\n");
}

int ctl_read_operational_tx(struct lapis_tx_ctrl *tx)
{
	if (generation_status(tx) || tx->state < TX_CONFIRMED || tx->state > TX_EXPIRED)
		return -1;
	/* Follow the dataplane's route even if its next packet or the daemon
	 * has yet to publish the expiration. This snapshot is read-only. */
	if (tx->state == TX_PENDING && boot_ns() >= tx->deadline_boot_ns)
		tx->state = TX_EXPIRED;
	return lapis_active_slot(tx) < LAPIS_BUNDLE_SLOTS ? 0 : -1;
}

enum block_kind { AUTO_BLOCK, MULTI_BLOCK };

static int scan_blocks(int fd, enum block_kind kind, __u64 now, __u64 rejected,
                       unsigned *total, __u64 *latest, __u64 deadline_ns)
{
	if (fd < 0) return 0;
	enum { BATCH = 128 };
	union block_key {
		struct skey automatic;
		struct acl_rule multi;
	};
	union { struct blocked_ent automatic[BATCH]; __u64 deadline[BATCH]; } values;
	_Alignas(union block_key) unsigned char keys[BATCH * sizeof(union block_key)];
	union block_key cursor = {};
	void *input = NULL;
	unsigned max_batches = LAPIS_BLOCK_MAX / BATCH + 2;
	for (unsigned batch = 0; batch < max_batches; batch++) {
		if (deadline_ns && boot_ns() >= deadline_ns) {
			errno = ETIMEDOUT;
			return -1;
		}
		__u32 count = BATCH;
		int rc = bpf_map_lookup_batch(fd, input, &cursor, keys, &values, &count, NULL);
		if (rc && errno != ENOENT) return -1;
		for (unsigned i = 0; i < count; i++) {
			__u64 exp;
			if (kind == AUTO_BLOCK) {
				if (rejected && values.automatic[i].created_gen_id == rejected) continue;
				exp = values.automatic[i].exp_ns;
			} else {
				const struct acl_rule *ar = (const struct acl_rule *)(keys + i * sizeof(struct acl_rule));
				if (ar->proto == PREFIX_BLOCK_GATE_PROTO) continue;
				exp = values.deadline[i];
			}
			if (exp > now) (*total)++;
			if (exp > *latest) *latest = exp;
		}
		if (rc) return 0; /* ENOENT can return a final partial batch. */
		input = &cursor;
	}
	return -1;
}

static int scan_ops_blocks(__u64 now, unsigned *total, __u64 *l_man, __u64 *l_ing, __u64 *l_v6, __u64 deadline_ns)
{
	if (ops_blocks_fd < 0) return 0;
	enum { BATCH = 128 };
	struct lapis_ops_block_key keys[BATCH], cursor = {};
	struct lapis_ops_block_val vals[BATCH];
	void *input = NULL;
	unsigned max_batches = LAPIS_OPS_BLOCK_MAX / BATCH + 2;
	for (unsigned batch = 0; batch < max_batches; batch++) {
		if (deadline_ns && boot_ns() >= deadline_ns) {
			errno = ETIMEDOUT;
			return -1;
		}
		__u32 count = BATCH;
		int rc = bpf_map_lookup_batch(ops_blocks_fd, input, &cursor, keys, vals, &count, NULL);
		if (rc && errno != ENOENT) return -1;
		for (unsigned i = 0; i < count; i++) {
			if (keys[i].kind == LAPIS_OPS_KIND_MANUAL) {
				for (unsigned cls = 0; cls < C_N - C_ICMP; cls++) {
					__u64 exp = vals[i].expires[cls];
					if (exp > now) (*total)++;
					if (l_man && exp > *l_man) *l_man = exp;
				}
			} else if (keys[i].kind == LAPIS_OPS_KIND_INGRESS) {
				__u64 exp = vals[i].expires[0];
				if (exp > now) (*total)++;
				if (l_ing && exp > *l_ing) *l_ing = exp;
			} else if (keys[i].kind == LAPIS_OPS_KIND_V6) {
				__u64 exp = vals[i].expires[0];
				if (exp > now) (*total)++;
				if (l_v6 && exp > *l_v6) *l_v6 = exp;
			}
		}
		if (rc) return 0;
		input = &cursor;
	}
	return -1;
}

static int scan_prefix_ctrl(__u64 now, unsigned *total, __u64 *l_pfx, __u64 *bank_bit_out)
{
	if (ops_block_ctrl_fd < 0) {
		if (bank_bit_out) *bank_bit_out = 0;
		return 0;
	}
	__u32 gkey = LAPIS_OPS_CTRL_GATE;
	struct lapis_ops_block_ctrl g = {}, bank = {};
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &gkey, &g)) return -1;
	__u64 bank_bit = g.gate & LAPIS_GATE_BANK_BIT;
	if (bank_bit_out) *bank_bit_out = bank_bit;
	__u32 active = (__u32)((bank_bit >> LAPIS_GATE_BANK_SHIFT) & 1U);
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &active, &bank)) return -1;
	__u32 cnt = bank.count > LAPIS_PREFIX_BLOCK_MAX ? LAPIS_PREFIX_BLOCK_MAX : bank.count;
	for (__u32 i = 0; i < cnt; i++) {
		__u64 exp = bank.prefixes[i].exp_ns;
		if (exp > now) (*total)++;
		if (l_pfx && exp > *l_pfx) *l_pfx = exp;
	}
	return 0;
}

/* A05-14: per-map live key counts so ops_blocks utilization does not sum all 5 block sources. */
int ctl_count_ops_blocks_entries(unsigned *entries_out)
{
	if (!entries_out) return -1;
	*entries_out = 0;
	if (ops_blocks_fd < 0) return 0;
	__u64 now = boot_ns(), deadline = now + 20ULL * 1000000ULL;
	enum { BATCH = 128 };
	struct lapis_ops_block_key keys[BATCH], cursor = {};
	struct lapis_ops_block_val vals[BATCH];
	void *input = NULL;
	unsigned max_batches = LAPIS_OPS_BLOCK_MAX / BATCH + 2;
	for (unsigned batch = 0; batch < max_batches; batch++) {
		if (boot_ns() >= deadline) { errno = ETIMEDOUT; return -1; }
		__u32 count = BATCH;
		int rc = bpf_map_lookup_batch(ops_blocks_fd, input, &cursor, keys, vals, &count, NULL);
		if (rc && errno != ENOENT) return -1;
		for (unsigned i = 0; i < count; i++) {
			if (keys[i].kind == LAPIS_OPS_KIND_MANUAL) {
				if (manual_block_live(&vals[i], now)) (*entries_out)++;
			} else if (keys[i].kind == LAPIS_OPS_KIND_INGRESS || keys[i].kind == LAPIS_OPS_KIND_V6) {
				if (vals[i].expires[0] > now) (*entries_out)++;
			}
		}
		if (rc) return 0;
		input = &cursor;
	}
	return -1;
}

int ctl_count_multi_blocks_entries(unsigned *entries_out)
{
	if (!entries_out) return -1;
	*entries_out = 0;
	if (multi_blocks_fd < 0) return 0;
	__u64 now = boot_ns(), deadline = now + 20ULL * 1000000ULL, latest = 0;
	return scan_blocks(multi_blocks_fd, MULTI_BLOCK, now, 0, entries_out, &latest, deadline);
}

int ctl_count_prefix_blocks_entries(unsigned *entries_out)
{
	if (!entries_out) return -1;
	*entries_out = 0;
	if (ops_block_ctrl_fd < 0) return 0;
	return scan_prefix_ctrl(boot_ns(), entries_out, NULL, NULL);
}

int ctl_count_auto_blocks_entries(unsigned *entries_out)
{
	if (!entries_out) return -1;
	*entries_out = 0;
	struct lapis_tx_ctrl tx;
	if (ctl_read_operational_tx(&tx) || policy_maps.blocks < 0) return -1;
	__u64 now = boot_ns(), deadline = now + 20ULL * 1000000ULL, latest = 0;
	__u64 rejected = tx.state == TX_EXPIRED ? tx.active_gen_id : 0;
	return scan_blocks(policy_maps.blocks, AUTO_BLOCK, now, rejected, entries_out, &latest, deadline);
}

static int lock_ops_maps(void);

void init_block_gate(int fd)
{
	ops_block_ctrl_fd = fd;
	int lock = pin_dir[0] ? lock_ops_maps() : -1;
	if (pin_dir[0] && lock < 0 && errno != ENOENT) return;
	__u64 now = boot_ns();
	refresh_prefix_block_gate(now);
	refresh_multi_block_gate(now);
	refresh_block_gate();
	if (lock >= 0) close(lock);
}

void refresh_block_gate(void)
{
	if (ops_block_ctrl_fd < 0) return;
	__u32 gkey = LAPIS_OPS_CTRL_GATE;
	__u64 now = boot_ns(), latest = 1;
	__u64 l_man = 0, l_ing = 0, l_pfx = 0, l_mul = 0, l_v6 = 0, bank_bit = 0;
	unsigned total = 0, mask = 0;
	/* A zero payload means unknown and keeps all checks enabled. */
	if (scan_prefix_ctrl(now, &total, &l_pfx, &bank_bit) ||
	    scan_ops_blocks(now, &total, &l_man, &l_ing, &l_v6, 0) ||
	    scan_blocks(multi_blocks_fd, MULTI_BLOCK, now, 0, &total, &l_mul, 0)) {
		latest = bank_bit;
	} else {
		if (l_man > now) { mask |= LAPIS_GATE_MANUAL; if (l_man > latest) latest = l_man; }
		if (l_ing > now) { mask |= LAPIS_GATE_INGRESS; if (l_ing > latest) latest = l_ing; }
		if (l_pfx > now) { mask |= LAPIS_GATE_PREFIX; if (l_pfx > latest) latest = l_pfx; }
		if (l_mul > now) { mask |= LAPIS_GATE_MULTI; if (l_mul > latest) latest = l_mul; }
		if (l_v6 > now)  { mask |= LAPIS_GATE_V6; if (l_v6 > latest) latest = l_v6; }
		if (mask)
			latest = bank_bit | ((__u64)mask << LAPIS_GATE_MASK_SHIFT) | (latest & LAPIS_GATE_EXP_MASK);
		else
			latest = bank_bit | 1ULL;
	}
	struct lapis_ops_block_ctrl g = { .gate = latest };
	(void)bpf_map_update_elem(ops_block_ctrl_fd, &gkey, &g, BPF_ANY);
}

int extend_block_gate(__u64 expiry, unsigned map_bit)
{
	if (ops_block_ctrl_fd < 0) return 0;
	__u32 gkey = LAPIS_OPS_CTRL_GATE;
	struct lapis_ops_block_ctrl g = {};
	if (bpf_map_lookup_elem(ops_block_ctrl_fd, &gkey, &g)) return -1;
	__u64 raw = g.gate;
	__u64 bank_bit = raw & LAPIS_GATE_BANK_BIT;
	__u64 payload = raw & ~LAPIS_GATE_BANK_BIT;
	if (!payload) return 0;
	unsigned old_mask = (unsigned)((raw >> LAPIS_GATE_MASK_SHIFT) & LAPIS_GATE_MASK_BITS);
	__u64 old_exp = old_mask ? (raw & LAPIS_GATE_EXP_MASK) : payload;
	if (!old_mask && payload > 1) old_mask = LAPIS_GATE_ALL;
	unsigned new_mask = (old_mask | (map_bit & LAPIS_GATE_MASK_BITS)) & LAPIS_GATE_MASK_BITS;
	__u64 new_exp = (expiry > old_exp ? expiry : old_exp) & LAPIS_GATE_EXP_MASK;
	__u64 next = bank_bit | ((__u64)new_mask << LAPIS_GATE_MASK_SHIFT) | new_exp;
	if (next == raw) return 0;
	g.gate = next;
	return bpf_map_update_elem(ops_block_ctrl_fd, &gkey, &g, BPF_ANY);
}

int ctl_count_blocks(unsigned *total)
{
	struct lapis_tx_ctrl tx;
	if (ctl_read_operational_tx(&tx)) return -1;
	if (policy_maps.blocks < 0) return -1;
	__u64 now = boot_ns(), deadline = now + 20ULL * 1000000ULL, latest = 0;
	__u64 rejected = tx.state == TX_EXPIRED ? tx.active_gen_id : 0;
	const struct lapis_cfg *cfg = rejected && confirm_pending ? rollback_cfg : running_cfg;
	*total = cfg ? cfg->acl_count : 0;
	int rc = scan_blocks(policy_maps.blocks, AUTO_BLOCK, now, rejected, total, &latest, deadline);
	return rc || scan_ops_blocks(now, total, NULL, NULL, NULL, deadline) ||
	       scan_prefix_ctrl(now, total, NULL, NULL) ||
	       scan_blocks(multi_blocks_fd, MULTI_BLOCK, now, 0, total, &latest, deadline);
}

void ctl_format_blocked_reply(char *why, size_t why_sz)
{
	/* Operational datastore query: active (non-expired) entries in the XDP blocked map. */
	struct lapis_tx_ctrl tx;
	if (ctl_read_operational_tx(&tx)) { ctl_reply("ERR blocked map unavailable\n"); return; }
	__u32 slot = lapis_active_slot(&tx);
	__u64 gen = tx.state == TX_EXPIRED ? tx.fallback_gen_id : tx.active_gen_id;
	struct lapis_gen_bundle bundle;
	if (lapis_bundle_read(bundle_fd, slot, &bundle) || bundle.gen_id != gen ||
	    bundle.cfg.acl_count > LAPIS_ACL_MAX) {
		ctl_reply("ERR active block policy unavailable\n"); return;
	}
	if (policy_maps.blocks < 0) { ctl_reply("ERR blocked map unavailable\n"); return; }
	__u64 now = boot_ns(), deadline = now + 5 * 1000000ULL;
	/* Reserve trailing room for "(truncated)\n" / "(none)\n" so replies never overflow or split mid-line. */
	if (!why || why_sz <= sizeof("(truncated)\n")) return;
	size_t cap = why_sz - sizeof("(truncated)\n");
	size_t used = 0;
	int truncated = 0;
	why[0] = '\0';
	(void)lapis_appendf(why, cap, &used, &truncated, "OK\n");
	format_prefix_blocks(why, cap, &used, &truncated, now, deadline);
	if (!truncated) format_ingress_blocks(why, cap, &used, &truncated, now, deadline);
	for (unsigned i = 0; i < bundle.cfg.acl_count && !truncated; i++)
		(void)lapis_append_acl_row(&bundle.cfg.acl[i], why, cap, &used, &truncated, "permanent", 0);
	struct acl_rule acl_key, acl_next;
	int have_acl = 0;
	while (multi_blocks_fd >= 0 && !truncated &&
	       !bpf_map_get_next_key(multi_blocks_fd, have_acl ? &acl_key : NULL, &acl_next)) {
		if (boot_ns() >= deadline) { truncated = 1; break; }
		acl_key = acl_next;
		have_acl = 1;
		__u64 expires;
		if (acl_key.proto == PREFIX_BLOCK_GATE_PROTO ||
		    bpf_map_lookup_elem(multi_blocks_fd, &acl_key, &expires) || expires <= now) continue;
		(void)lapis_append_acl_row(&acl_key, why, cap, &used, &truncated, "multi",
		                           (unsigned long long)((expires - now + L_NS - 1) / L_NS));
	}
	if (!truncated) format_manual_blocks(why, cap, &used, &truncated, now, deadline);
	if (!truncated) format_ipv6_blocks(why, cap, &used, &truncated, now, deadline);
	enum { BLOCK_BATCH = 128 };
	struct skey keys[BLOCK_BATCH];
	struct blocked_ent entries[BLOCK_BATCH];
	__u32 cursor = 0;
	void *input = NULL;
	for (unsigned batch = 0; !truncated; batch++) {
		if (batch >= LAPIS_BLOCK_MAX / BLOCK_BATCH + 2 || boot_ns() >= deadline) {
			truncated = 1;
			break;
		}
		__u32 count = BLOCK_BATCH;
		int rc = bpf_map_lookup_batch(policy_maps.blocks, input, &cursor, keys, entries, &count, NULL);
		if (rc && errno != ENOENT) { truncated = 1; break; }
		for (unsigned row = 0; row < count && !truncated; row++) {
			if (boot_ns() >= deadline) { truncated = 1; break; }
			struct skey key = keys[row];
			struct blocked_ent be = entries[row];
			if (tx.state == TX_EXPIRED && be.created_gen_id == tx.active_gen_id) continue;
			if (now >= be.exp_ns) continue;
			__u64 rem_s = (be.exp_ns - now + L_NS - 1) / L_NS;
			const char *cn = key.cls < C_N ? CLSNAME[key.cls] : "?";
			if (key.cls == C_ARP) {
				(void)lapis_appendf(why, cap, &used, &truncated,
					"mac=%02x:%02x:%02x:%02x:%02x:%02x class=%s ttl_rem_s=%llu strikes=%u\n",
					(unsigned)(key.id >> 40) & 255, (unsigned)(key.id >> 32) & 255,
					(unsigned)(key.id >> 24) & 255, (unsigned)(key.id >> 16) & 255,
					(unsigned)(key.id >> 8) & 255, (unsigned)key.id & 255,
					cn, (unsigned long long)rem_s, be.strikes);
			} else {
				struct in_addr addr = { .s_addr = (__u32)key.id };
				char ipbuf[INET_ADDRSTRLEN];
				inet_ntop(AF_INET, &addr, ipbuf, sizeof(ipbuf));
				(void)lapis_appendf(why, cap, &used, &truncated,
					"ip=%s class=%s ttl_rem_s=%llu strikes=%u\n",
					ipbuf, cn, (unsigned long long)rem_s, be.strikes);
			}
		}
		if (rc) break;
		input = &cursor;
	}
	if (truncated) (void)snprintf(why + used, why_sz - used, "(truncated)\n");
	else if (used == 3) (void)snprintf(why + used, why_sz - used, "(none)\n");
	ctl_reply(why);
}

static int guard_ingress_block_add(const char *args)
{
	char copy[128];
	int sn = snprintf(copy, sizeof(copy), "%s", args);
	if (sn < 0 || (size_t)sn >= sizeof(copy)) {
		ctl_reply("ERR ingress block arguments too long\n"); return 1;
	}
	char *save = NULL;
	const char *tok = strtok_r(copy, " \t", &save);
	__u32 ip = 0, mask = 0;
	if (!tok || (strcmp(tok, "any") && parse_block_network(tok, &ip, &mask))) {
		ctl_reply("ERR invalid ingress block source\n"); return 1;
	}
	if (!mask) {
		if (ctl_peer_is_admin()) return 0;
		ctl_reply("ERR root privileges required for a wildcard source\n"); return 1;
	}
	unsigned plen = (unsigned)__builtin_popcount(mask);
	char why[256] = "";
	if (ctl_ip_prefix_conflicts_mgmt_or_probe(ip, plen, why, sizeof(why))) {
		char msg[320];
		audit("block-ipv4", "rejected-protected");
		snprintf(msg, sizeof(msg), "ERR %.280s\n", why);
		ctl_reply(msg);
		return 1;
	}
	return 0;
}

static int guard_multi_block_add(const char *args)
{
	char copy[LAPIS_CTL_MAX_LINE];
	int sn = snprintf(copy, sizeof(copy), "%s", args);
	if (sn < 0 || (size_t)sn >= sizeof(copy))
		return 0;
	struct acl_rule rule = {};
	unsigned seconds = 0;
	if (parse_acl(copy, &rule, &seconds))
		return 0;
	char why[256] = "";
	if (ctl_acl_rule_conflicts_mgmt_or_probe(&rule, why, sizeof(why))) {
		char msg[320];
		audit("block-multi", "rejected-protected");
		snprintf(msg, sizeof(msg), "ERR %.280s\n", why);
		ctl_reply(msg);
		return 1;
	}
	return 0;
}

/* Use the same directory inode as restore-timed-blocks. */
static int lock_ops_maps(void)
{
	char path[PATH_MAX];
	int n = snprintf(path, sizeof(path), "%s/maps", pin_dir);
	if (n < 0 || (size_t)n >= sizeof(path)) { errno = ENAMETOOLONG; return -1; }
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return -1;
	if (flock(fd, LOCK_EX | LOCK_NB)) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

static int dispatch_locked_block(char *line)
{
	/* Runtime dynamic blocklist ACL (MikroTik address-list / Palo Alto EDL / RFC 8782 DOTS-style
	 * L7-to-XDP mitigation hook): operates directly on the operational `blocked` map without
	 * touching the configuration datastore (RFC 8342 operational state separation). */
	if (!strncmp(line, "BLOCK-IPV4 ", 11)) {
		if (!guard_ingress_block_add(line + 11))
			change_ingress_block(line + 11, 1);
		return 1;
	}
	if (!strncmp(line, "UNBLOCK-IPV4 ", 13)) { change_ingress_block(line + 13, 0); return 1; }
	if (!strncmp(line, "BLOCK-IPV6 ", 11)) { change_ipv6_block(line + 11, 1); return 1; }
	if (!strncmp(line, "UNBLOCK-IPV6 ", 13)) { change_ipv6_block(line + 13, 0); return 1; }
	if (!strncmp(line, "BLOCK-MULTI ", 12)) {
		if (!guard_multi_block_add(line + 12))
			change_acl(line + 12, 1, 0);
		return 1;
	}
	if (!strncmp(line, "UNBLOCK-MULTI ", 14)) { change_acl(line + 14, 0, 0); return 1; }
	if (!strncmp(line, "BLOCK ", 6)) { source_block_command(line + 6, 1); return 1; }
	if (!strncmp(line, "UNBLOCK ", 8)) { source_block_command(line + 8, 0); return 1; }
	return 0;
}

int ctl_dispatch_blocks(char *line)
{
	if (strncmp(line, "BLOCK ", 6) && strncmp(line, "UNBLOCK ", 8) &&
	    strncmp(line, "BLOCK-IPV4 ", 11) && strncmp(line, "UNBLOCK-IPV4 ", 13) &&
	    strncmp(line, "BLOCK-IPV6 ", 11) && strncmp(line, "UNBLOCK-IPV6 ", 13) &&
	    strncmp(line, "BLOCK-MULTI ", 12) && strncmp(line, "UNBLOCK-MULTI ", 14))
		return 0;
	int fd = pin_dir[0] ? lock_ops_maps() : -1;
	if (pin_dir[0] && fd < 0) {
		ctl_reply("ERR timed-block maps busy or unavailable\n");
		return 1;
	}
	int rc = dispatch_locked_block(line);
	if (fd >= 0) close(fd);
	return rc;
}

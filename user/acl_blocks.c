#define _GNU_SOURCE
#include <errno.h>
#include <string.h>
#include "acl_blocks.h"
#include "ctl_server.h"

/* The daemon is the sole writer. Collect keys before deleting to keep the
 * hash iterator on an existing key (GET_NEXT_KEY restarts on a missing key). */
void reap_port_blocks(int fd, __u64 now)
{
	struct prefix_block_key expired[LAPIS_PORT_BLOCK_MAX];
	struct prefix_block_key key = {}, next = {};
	unsigned count = 0;
	int have = 0;
	while (!bpf_map_get_next_key(fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		__u64 expires;
		if (key.tuple.proto != PREFIX_BLOCK_GATE_PROTO &&
		    !bpf_map_lookup_elem(fd, &key, &expires) && expires <= now &&
		    count < LAPIS_PORT_BLOCK_MAX)
			expired[count++] = key;
	}
	for (unsigned i = 0; i < count; i++)
		(void)bpf_map_delete_elem(fd, &expired[i]);
}

static int parse_block_network(const char *text, __u32 *ip, __u32 *mask)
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
	union {
		struct prefix_block_key prefix;
		struct acl_rule multi;
	} key, next;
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

void refresh_prefix_block_gate(__u64 now)
{
	struct prefix_block_key gate = {.tuple.proto = PREFIX_BLOCK_GATE_PROTO};
	refresh_rule_deadline(prefix_blocks_fd, &gate, sizeof(gate), now);
}

void refresh_multi_block_gate(__u64 now)
{
	struct acl_rule gate = {.proto = PREFIX_BLOCK_GATE_PROTO};
	refresh_rule_deadline(multi_blocks_fd, &gate, sizeof(gate), now);
}

/* Publish the upper bound before inserting a rule. A failed insert can
 * leave extra lookups until expiry, but cannot hide another active rule. */
static int publish_prefix_deadline(__u64 expires)
{
	struct prefix_block_key gate = { .tuple.proto = PREFIX_BLOCK_GATE_PROTO };
	__u64 latest;
	if (!bpf_map_lookup_elem(prefix_blocks_fd, &gate, &latest) && latest >= expires)
		return 0;
	return bpf_map_update_elem(prefix_blocks_fd, &gate, &expires, BPF_ANY);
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

void change_port_block(char *args, int add, int legacy)
{
	if (port_blocks_fd < 0 || (!legacy && !ingress_blocks_supported)) {
		ctl_reply("ERR update the daemon and XDP object to use ingress blocks\n"); return;
	}
	char *cursor;
	const char *src = strtok_r(args, " \t", &cursor);
	const char *proto = strtok_r(NULL, " \t", &cursor);
	const char *dst = strtok_r(NULL, " \t", &cursor);
	const char *port = strtok_r(NULL, " \t", &cursor);
	const char *ttl = add ? strtok_r(NULL, " \t", &cursor) : NULL;
	struct prefix_block_key rule = {};
	struct port_block_key key = {};
	if (!src || !proto || !dst || !port || (add && !ttl) || strtok_r(NULL, " \t", &cursor) ||
	    (legacy && (strchr(src, '/') || strchr(dst, '/'))) ||
	    (strcmp(src, "any") && parse_block_network(src, &key.src, &rule.src_mask)) ||
	    (!key.src && rule.src_mask == ~0U) ||
	    parse_block_network(dst, &key.dst, &rule.dst_mask) || !rule.dst_mask) {
		ctl_reply("ERR expected IPv4 host or subnet (source may be any), protocol and port selector\n");
		return;
	}
	if (!strcmp(proto, "tcp")) key.proto = 6;
	else if (!strcmp(proto, "udp")) key.proto = 17;
	else if (!legacy && !strcmp(proto, "tcp-udp")) key.proto = BLOCK_TCP_UDP;
	else if (!legacy && !strcmp(proto, "icmp-echo")) key.proto = BLOCK_ICMP_ECHO;
	else { ctl_reply("ERR unsupported block protocol\n"); return; }

	int any_port = !legacy && !strcmp(port, "any");
	key.dport = parse_positive_decimal(port, 65535);
	unsigned seconds = add ? parse_positive_decimal(ttl, 86400) : 0;
	if ((!any_port && !key.dport) || (key.proto == BLOCK_ICMP_ECHO && !any_port) ||
	    (add && !seconds)) {
		ctl_reply("ERR expected a supported port selector and duration 1–86400 seconds when adding\n");
		return;
	}
	int scoped = (rule.src_mask && rule.src_mask != ~0U) || rule.dst_mask != ~0U;
	rule.tuple = key;
	int fd = scoped ? prefix_blocks_fd : port_blocks_fd;
	if (fd < 0) { ctl_reply("ERR update the daemon and XDP object to use subnet blocks\n"); return; }
	if (!add) {
		if (bpf_map_delete_elem(fd, &rule) && errno != ENOENT) {
			ctl_reply("ERR port block removal failed\n"); return;
		}
		if (scoped) refresh_prefix_block_gate(mono_ns());
		refresh_block_gate();
		audit(legacy ? "unblock-port" : "unblock-ipv4", "accepted");
		ctl_reply("OK port block removed\n");
		return;
	}
	if (!running_cfg || (legacy && running_cfg->protected_ip != key.dst)) {
		ctl_reply("ERR destination must be the current protected IPv4 address\n"); return;
	}
	unsigned dst_net = ntohl(key.dst) >> 24;
	unsigned dst_end = ntohl(key.dst | ~rule.dst_mask) >> 24;
	const struct lapis_cfg *fallback_cfg = confirm_pending ? rollback_cfg : NULL;
	if (!legacy && (!dst_net || (dst_net <= 127 && dst_end >= 127) || dst_end >= 224 ||
	                (rule.dst_mask == ~0U && (key.dst == running_cfg->gateway_ip ||
	                 (fallback_cfg && key.dst == fallback_cfg->gateway_ip))))) {
		ctl_reply("ERR choose a unicast IPv4 destination other than the configured gateway\n"); return;
	}
	if (rule.src_mask == ~0U && ((rule.dst_mask == ~0U && key.src == key.dst) ||
	                            key.src == running_cfg->gateway_ip ||
	                            (fallback_cfg && key.src == fallback_cfg->gateway_ip))) {
		ctl_reply("ERR refusing to block protected or gateway IP as source\n"); return;
	}
	__u64 now = mono_ns(), expires = now + (__u64)seconds * L_NS;
	if (extend_block_gate(expires) || (scoped && publish_prefix_deadline(expires))) {
		ctl_reply("ERR could not prepare subnet block\n"); return;
	}
	int rc = bpf_map_update_elem(fd, &rule, &expires, BPF_ANY);
	if (rc && (errno == E2BIG || errno == ENOSPC)) {
		reap_port_blocks(fd, now);
		rc = bpf_map_update_elem(fd, &rule, &expires, BPF_ANY);
	}
	if (rc) { ctl_reply("ERR could not add port block (map full or unavailable)\n"); return; }
	audit(legacy ? "block-port" : "block-ipv4", "accepted");
	ctl_reply("OK port block added\n");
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
	return (rule->dst_mask == ~0U && rule->dst == cfg->gateway_ip) ||
	       (rule->src_mask == ~0U && (rule->src == cfg->gateway_ip ||
	       (rule->dst_mask == ~0U && rule->src == rule->dst)));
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
	if (fd < 0) { ctl_reply("ERR update the daemon and XDP object to use port lists\n"); return; }
	if (!add) {
		if (bpf_map_delete_elem(fd, &rule) && errno != ENOENT) {
			ctl_reply("ERR block removal failed\n"); return;
		}
		refresh_multi_block_gate(mono_ns());
		refresh_block_gate();
		audit("unblock-multi", "accepted");
		ctl_reply("OK block removed\n");
		return;
	}
	struct acl_rule gate = {.proto = PREFIX_BLOCK_GATE_PROTO}, key, next;
	struct acl_rule expired[LAPIS_ACL_MAX];
	unsigned count = 0;
	__u64 now = mono_ns(), expires = now + (__u64)ttl * L_NS, old;
	int have = 0;
	while (!bpf_map_get_next_key(fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		if (key.proto != PREFIX_BLOCK_GATE_PROTO && count < LAPIS_ACL_MAX &&
		    !bpf_map_lookup_elem(fd, &key, &old) && old <= now) expired[count++] = key;
	}
	for (unsigned i = 0; i < count; i++) (void)bpf_map_delete_elem(fd, &expired[i]);
	if (extend_block_gate(expires) ||
	    ((bpf_map_lookup_elem(fd, &gate, &old) || old < expires) &&
	     bpf_map_update_elem(fd, &gate, &expires, BPF_ANY))) {
		ctl_reply("ERR could not prepare temporary block\n"); return;
	}
	if (bpf_map_update_elem(fd, &rule, &expires, BPF_ANY)) {
		ctl_reply("ERR temporary block map full or unavailable\n"); return;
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

void format_port_blocks(int fd, char *out, size_t size, size_t *used,
                        int *truncated, __u64 now, __u64 deadline)
{
	struct prefix_block_key rule = {}, next = {};
	int have = 0;
	while (fd >= 0 && !bpf_map_get_next_key(fd, have ? &rule : NULL, &next)) {
		if (mono_ns() >= deadline) { *truncated = 1; return; }
		rule = next;
		have = 1;
		__u64 expires;
		struct port_block_key key = rule.tuple;
		if (key.proto == PREFIX_BLOCK_GATE_PROTO ||
		    bpf_map_lookup_elem(fd, &rule, &expires) || expires <= now) continue;
		char src_text[INET_ADDRSTRLEN + 4], dst_text[INET_ADDRSTRLEN + 4];
		format_block_network(src_text, sizeof(src_text), key.src,
		                     fd == prefix_blocks_fd ? rule.src_mask : key.src ? ~0U : 0);
		format_block_network(dst_text, sizeof(dst_text), key.dst,
		                     fd == prefix_blocks_fd ? rule.dst_mask : ~0U);
		if (lapis_appendf(out, size, used, truncated,
		                  "ip=%s class=%s dst=%s dport=%u ttl_rem_s=%llu%s\n",
		                  src_text, block_protocol_name(key.proto), dst_text, key.dport,
		                  (unsigned long long)((expires - now + L_NS - 1) / L_NS),
		                  ingress_blocks_supported ? " kind=ingress" : ""))
			return;
	}
}

static void reap_ipv6_blocks(__u64 now)
{
	if (v6_blocks_fd < 0) return;
	struct v6_block_key expired[128], key = {}, next = {};
	unsigned count = 0;
	int have = 0;
	while (!bpf_map_get_next_key(v6_blocks_fd, have ? &key : NULL, &next)) {
		key = next;
		have = 1;
		__u64 expires;
		if (!bpf_map_lookup_elem(v6_blocks_fd, &key, &expires) && expires <= now && count < 128)
			expired[count++] = key;
	}
	for (unsigned i = 0; i < count; i++)
		(void)bpf_map_delete_elem(v6_blocks_fd, &expired[i]);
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
	if (all_zero || loopback || key->addr[0] == 0xff) return -3;
	return 0;
}

void change_ipv6_block(char *args, int add)
{
	if (v6_blocks_fd < 0) {
		ctl_reply("ERR IPv6 block map unavailable\n");
		return;
	}
	char *cursor;
	const char *source = strtok_r(args, " \t", &cursor);
	const char *duration = strtok_r(NULL, " \t", &cursor);
	unsigned ttl = duration ? parse_positive_decimal(duration, 86400) : (running_cfg ? running_cfg->block0_s : 60);
	struct v6_block_key key;
	if (!source || (!add && duration) || (add && !ttl) || strtok_r(NULL, " \t", &cursor)) {
		ctl_reply(add ? "ERR block syntax: BLOCK-IPV6 IPV6[/64|/128] [TTL_S]\n"
		              : "ERR unblock syntax: UNBLOCK-IPV6 IPV6[/64|/128]\n");
		return;
	}
	int prc = parse_ipv6_block_key(source, &key);
	if (prc == -2) { ctl_reply("ERR IPv6 block prefix must be /64 or /128\n"); return; }
	if (prc != 0) { ctl_reply("ERR choose a unicast IPv6 source address or /64 prefix\n"); return; }
	if (!add) {
		if (bpf_map_delete_elem(v6_blocks_fd, &key) && errno != ENOENT) {
			audit("unblock-ipv6", "map-delete-failed");
			ctl_reply("ERR IPv6 block removal failed\n");
			return;
		}
		audit("unblock-ipv6", "accepted");
		ctl_reply("OK IPv6 block removed\n");
		return;
	}
	__u64 now = mono_ns(), expires = now + (__u64)ttl * L_NS;
	int rc = bpf_map_update_elem(v6_blocks_fd, &key, &expires, BPF_ANY);
	if (rc && (errno == E2BIG || errno == ENOSPC)) {
		reap_ipv6_blocks(now);
		rc = bpf_map_update_elem(v6_blocks_fd, &key, &expires, BPF_ANY);
	}
	if (rc) {
		audit("block-ipv6", "map-update-failed");
		ctl_reply("ERR could not add IPv6 block (map full or unavailable)\n");
		return;
	}
	audit("block-ipv6", "accepted");
	ctl_reply("OK IPv6 block added\n");
}

void format_ipv6_blocks(char *out, size_t size, size_t *used,
                        int *truncated, __u64 now, __u64 deadline)
{
	if (v6_blocks_fd < 0) return;
	struct v6_block_key key = {}, next = {};
	int have = 0;
	while (!bpf_map_get_next_key(v6_blocks_fd, have ? &key : NULL, &next)) {
		if (mono_ns() >= deadline) { *truncated = 1; return; }
		key = next;
		have = 1;
		__u64 expires;
		if (bpf_map_lookup_elem(v6_blocks_fd, &key, &expires) || expires <= now) continue;
		char ipbuf[INET6_ADDRSTRLEN];
		if (!inet_ntop(AF_INET6, key.addr, ipbuf, sizeof(ipbuf))) continue;
		if (lapis_appendf(out, size, used, truncated,
		                  "ipv6=%s/%u class=all ttl_rem_s=%llu kind=ipv6\n",
		                  ipbuf, (unsigned)key.prefix_len,
		                  (unsigned long long)((expires - now + L_NS - 1) / L_NS)))
			return;
	}
}

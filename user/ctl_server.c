#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <unistd.h>
#include "ctl_server.h"
#include "acl_blocks.h"
#include "cfg_store.h"
#include "lapis_bundle.h"
#include "netif_xdp.h"
#include "telemetry.h"
#include "async_log.h"
#include "confirm_probe.h"
#include "lapis_v4.h"
#include "lapis_v5_persrc.h"

static struct ctl_peer {
	int active, fd;
	uid_t uid;
	pid_t pid;
	double deadline;
	size_t used;
	char input[LAPIS_CTL_MAX_LINE], actor[64];
} ctl_peers[LAPIS_CONTROL_PEERS];
static const char command_whitespace[] = " \t\r\n\v\f";

static int async_commits;
static struct {
	int pending, cancelled, peer_valid, direct_mode;
	enum trial_history history;
	uid_t uid;
	pid_t pid;
	char actor[64], operation[33];
	__u32 seconds, flags;
	__u64 started_ns, draft_generation, base_generation;
	struct rev_meta meta;
	const char *error;
} commit_preparation;

static char trial_operation[33], confirmation_operation[33];
static char rollback_operation[33];
static int manual_rollback;

static void audit_associated(const char *operation, const char *action, const char *result)
{
	if (!operation[0]) return;
	char saved[33];
	memcpy(saved, ctl_operation, sizeof(saved));
	const int peer_valid = ctl_peer_valid;
	ctl_peer_valid = 0;
	memcpy(ctl_operation, operation, sizeof(ctl_operation));
	audit(action, result);
	memcpy(ctl_operation, saved, sizeof(ctl_operation));
	ctl_peer_valid = peer_valid;
}

void enable_async_commits(void) { async_commits = 1; }
int commit_preparation_pending(void) { return commit_preparation.pending; }

static const char *commit_preparation_state(void)
{
	return commit_preparation.pending ? (commit_preparation.cancelled ? "cancelling" : "writing") :
	       commit_preparation.error ? commit_preparation.error : "idle";
}

static const char *activate_commit_trial(struct lapis_admin_tx *trial, __u32 seconds, int direct_mode);

static int remote_confirmation_required(void)
{
	return g_xdp_attached && ctl_peer_valid && ctl_peer_uid != 0;
}

static int console_mode_allowed(void)
{
	return oob_mode_switch && async_commits && ctl_peer_valid && webui_uid && ctl_peer_uid == webui_uid;
}

static const char *confirmation_probe_status(void)
{
	if (!remote_confirmation_required()) return "not_required";
	if (!confirm_probe_enabled()) return "unconfigured";
	if (!confirm_pending) return "ready";
	if (!confirm_probe_active(bundle_gen)) return "unavailable";
	return confirm_probe_verified(bundle_gen) ? "verified" : "waiting";
}

void format_config_with_meta(char *out, size_t n, const struct lapis_cfg *cfg,
                             __u64 rev, __u64 parent_rev, const char *tree_id)
{
	if (!out || !n) return;
	const char *tid = (tree_id && tree_id[0]) ? tree_id : "1";
	char mgmt_src[INET_ADDRSTRLEN], mgmt_dst[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &cfg->mgmt.src, mgmt_src, sizeof(mgmt_src));
	inet_ntop(AF_INET, &cfg->mgmt.dst, mgmt_dst, sizeof(mgmt_dst));
	size_t used = 0;
	int truncated = 0;
	out[0] = '\0';
	(void)lapis_appendf(out, n, &used, &truncated,
		"OK revision=%llu generation=%llu parent_revision=%llu tree_id=%.31s abi=%u mode=%s window_ms=%llu settle_ms=%llu flags=%u "
		"ttl_ver=%u block0=%u blockmax=%u probation=%u flow_idle=%u escalate=%u hh_mult=%u "
		"overload_pps=%u sketch_factor=%u mgmt_src=%s mgmt_dst=%s mgmt_port=%u mgmt_gcra=%llu,%llu "
		"build_profile=%s v5_mode=%s macro_engine=%s blind_egress=%u rebaseline_seq=%u "
		"v5_probation_ttl=%u v5_block_ttl=%u v5_ver_host_ttl=%u\n",
		(unsigned long long)rev, (unsigned long long)candidate_generation,
		(unsigned long long)parent_rev, tid, LAPIS_ABI,
		(cfg->flags & F_ENFORCE)?"enforce":"observe",
		(unsigned long long)(cfg->window_ns/1000000ULL),
		(unsigned long long)(cfg->settle_ns/1000000ULL),
		cfg->flags,cfg->ttl_ver_s,cfg->block0_s,
		cfg->blockmax_s,cfg->probation_s,cfg->flow_idle_s,
		cfg->escalate_windows,cfg->hh_mult, cfg->cpu_overload_pps, cfg->sketch_factor,
		mgmt_src, mgmt_dst, cfg->mgmt.port, (unsigned long long)cfg->mgmt.limit.T_ns,
		(unsigned long long)cfg->mgmt.limit.tau_ns, LAPIS_BUILD_PROFILE,
		v5_mode_name(cfg->v5_mode), v5_macro_engine_name(cfg->macro_active_eng),
		(unsigned)cfg->blind_egress, cfg->rebaseline_seq,
		cfg->v5_probation_ttl_s, cfg->v5_block_ttl_s, cfg->v5_ver_host_ttl_s);
	for (int k = 0; k < C_N && !truncated; k++)
		(void)lapis_appendf(out, n, &used, &truncated,
			"class=%d floor=%u hh_min=%u l3=%u l4=%u reserve=%u "
			"l1v=%llu,%llu l1u=%llu,%llu l2=%llu,%llu l3g=%llu,%llu l4g=%llu,%llu\n",
			k,cfg->floor_pps[k],cfg->hh_min_pkts[k],
			cfg->l3_rate[k],cfg->l4_rate[k],cfg->reserve_rate[k],
			(unsigned long long)cfg->l1v[k].T_ns,(unsigned long long)cfg->l1v[k].tau_ns,
			(unsigned long long)cfg->l1u[k].T_ns,(unsigned long long)cfg->l1u[k].tau_ns,
			(unsigned long long)cfg->l2[k].T_ns,(unsigned long long)cfg->l2[k].tau_ns,
			(unsigned long long)cfg->l3[k].T_ns,(unsigned long long)cfg->l3[k].tau_ns,
			(unsigned long long)cfg->l4[k].T_ns,(unsigned long long)cfg->l4[k].tau_ns);
	static const char *const ip_names[] = {"protected", "gateway", "outside-net", "outside-mask", "inside-net", "inside-mask"};
	const __u32 addresses[] = {cfg->protected_ip, cfg->gateway_ip, cfg->outside_net, cfg->outside_mask, cfg->inside_net, cfg->inside_mask};
	for (size_t i = 0; i < sizeof(addresses) / sizeof(addresses[0]) && !truncated; i++) {
		struct in_addr address = {.s_addr = addresses[i]};
		char ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &address, ip, sizeof(ip));
		(void)lapis_appendf(out, n, &used, &truncated, "%s=%s\n", ip_names[i], ip);
	}
	for (int i = 0; i < NBOGON_ALLOW && !truncated; i++) {
		struct in_addr net = {.s_addr = cfg->allow_net[i]}, mask = {.s_addr = cfg->allow_mask[i]};
		char net_text[INET_ADDRSTRLEN], mask_text[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &net, net_text, sizeof(net_text));
		inet_ntop(AF_INET, &mask, mask_text, sizeof(mask_text));
		(void)lapis_appendf(out, n, &used, &truncated, "allow_%d=%s,%s\n", i, net_text, mask_text);
	}
	for (int i = 0; i < NREFL && !truncated; i++)
		(void)lapis_appendf(out, n, &used, &truncated, "refl_%d=%u\n", i, cfg->refl_port[i]);
	if (!truncated)
		(void)lapis_appendf(out, n, &used, &truncated, "l3_normal=%u l3_suspect=%u l3_attack=%u\n",
		                    cfg->l3_scale_pm[0], cfg->l3_scale_pm[1], cfg->l3_scale_pm[2]);
	static const char *const guards[] = {"arp-known", "dns-unmatched", "icmp-error", "icmp-unpaired", "ipv4-frag", "challenge", "probation-rl"};
	const struct gcra_p *const buckets[] = {&cfg->arp_known, &cfg->dns_unm, &cfg->icmp_err, &cfg->icmp_unpaired, &cfg->ipv4_frag, &cfg->chal, &cfg->probation_rl};
	for (size_t i = 0; i < sizeof(buckets) / sizeof(buckets[0]) && !truncated; i++)
		(void)lapis_appendf(out, n, &used, &truncated, "%s=%llu,%llu\n", guards[i],
		                    (unsigned long long)buckets[i]->T_ns, (unsigned long long)buckets[i]->tau_ns);
	for (__u32 i = 0; i < cfg->tcp_cps_count && i < LAPIS_TCP_CPS_RULES && !truncated; i++) {
		const struct lapis_tcp_cps *rule = &cfg->tcp_cps[i];
		char ip[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &rule->dst, ip, sizeof(ip));
		(void)lapis_appendf(out, n, &used, &truncated, "tcp_cps=%s,%u,%u,%u\n",
		                    ip, rule->port, rule->rate, rule->burst);
	}
	for (unsigned i = 0; i < cfg->acl_count && !truncated; i++)
		(void)lapis_append_acl_row(&cfg->acl[i], out, n, &used, &truncated, "permanent", 0);
}

void format_config(char *out, size_t n, const struct lapis_cfg *cfg)
{
	format_config_with_meta(out, n, cfg, revision, running_parent_rev, running_tree_id);
}

static int finish_confirmation(void);

static void format_services_reply(char *why, size_t why_sz, const struct ctl_svc *services)
{
	if (!why || why_sz < 2) return;
	size_t cap = why_sz - 1, used = 0;
	int found = 0, truncated = 0;
	why[0] = '\0';
	(void)lapis_appendf(why, cap, &used, &truncated, "OK");
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES && !truncated; i++) {
		if (!services[i].used) continue;
		const struct svc_key *sk = &services[i].key;
		const struct svc_ent *se = &services[i].ent;
		struct in_addr addr = { .s_addr = sk->ip };
		char ipbuf[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &addr, ipbuf, sizeof(ipbuf));
		const char *role_s = (se->role == SVC_SERVER) ? "server" :
		                     (se->role == SVC_CLIENT) ? "client" :
		                     (se->role == SVC_ONE_WAY) ? "one-way" : "both";
		if (lapis_appendf(why, cap, &used, &truncated,
		                  " ip=%s port=%u proto=%s role=%s",
		                  ipbuf, (unsigned)sk->port,
		                  sk->proto == 6 ? "tcp" : sk->proto == 17 ? "udp" : "?",
		                  role_s))
			break;
		found++;
	}
	if (!found && !truncated) (void)lapis_appendf(why, cap, &used, &truncated, " (none)");
	snprintf(why + used, why_sz - used, "\n");
}

/* Clear automatic decisions (flat blocked LRU + Tier 2B v5_src_policy) on unblock. */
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
	if (!rc && v5_src_policy_fd >= 0) {
		if (bpf_map_delete_elem(v5_src_policy_fd, &ip) && errno != ENOENT) rc = -1;
	}
	return rc;
}

static int manual_block_live(const struct manual_block *block, __u64 now)
{
	for (int cls = C_ICMP; cls < C_N; cls++)
		if (block->expires[cls - C_ICMP] > now) return 1;
	return 0;
}

static void reap_manual_blocks(__u64 now)
{
	__u32 key, next;
	int rc = bpf_map_get_next_key(manual_blocks_fd, NULL, &key);
	while (!rc) {
		struct manual_block entry;
		rc = bpf_map_get_next_key(manual_blocks_fd, &key, &next);
		if (!bpf_map_lookup_elem(manual_blocks_fd, &key, &entry) && !manual_block_live(&entry, now))
			(void)bpf_map_delete_elem(manual_blocks_fd, &key);
		if (!rc) key = next;
	}
}

static int change_manual_block(__u32 ip, int first, int last, __u64 now, __u64 expires)
{
	struct manual_block entry = {};
	if (bpf_map_lookup_elem(manual_blocks_fd, &ip, &entry) && errno != ENOENT) return -1;
	for (int cls = first; cls <= last; cls++) entry.expires[cls - C_ICMP] = expires;
	if (!manual_block_live(&entry, now)) {
		if (bpf_map_delete_elem(manual_blocks_fd, &ip) && errno != ENOENT) return -1;
		if (!expires) refresh_block_gate();
		return 0;
	}
	if (expires && extend_block_gate(expires)) return -1;
	int rc = bpf_map_update_elem(manual_blocks_fd, &ip, &entry, BPF_ANY);
	if (expires && rc && (errno == E2BIG || errno == ENOSPC)) {
		reap_manual_blocks(now);
		rc = bpf_map_update_elem(manual_blocks_fd, &ip, &entry, BPF_ANY);
	}
	if (!rc && !expires) refresh_block_gate();
	return rc;
}

static void format_manual_blocks(char *out, size_t size, size_t *used, int *truncated,
                                 __u64 now, __u64 deadline)
{
	__u32 key, next;
	int have = 0;
	while (!bpf_map_get_next_key(manual_blocks_fd, have ? &key : NULL, &next)) {
		if (mono_ns() >= deadline) { *truncated = 1; return; }
		key = next;
		have = 1;
		struct manual_block entry;
		if (bpf_map_lookup_elem(manual_blocks_fd, &key, &entry)) continue;
		for (int cls = C_ICMP; cls < C_N; cls++) {
			__u64 expires = entry.expires[cls - C_ICMP];
			if (expires <= now) continue;
			struct in_addr addr = {.s_addr = key};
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
	if (add && (ip == running_cfg->protected_ip || ip == running_cfg->gateway_ip ||
	    (confirm_pending && (ip == rollback_cfg->protected_ip || ip == rollback_cfg->gateway_ip)))) {
		audit("block", "rejected-protected");
		ctl_reply("ERR refusing to block protected or gateway IP\n"); return;
	}
	int last = all ? C_DNS : cls;
	__u64 now = mono_ns();
	__u64 expires = add ? now + (__u64)ttl * L_NS : 0;
	if ((!add && remove_auto_blocks(ip, cls, last)) || change_manual_block(ip, cls, last, now, expires)) {
		audit(add ? "block" : "unblock", "map-update-failed");
		ctl_reply(add ? "ERR blocked map update failed\n" : "ERR blocked map delete failed\n");
		return;
	}
	audit(add ? "block" : "unblock", "accepted");
	ctl_reply(add ? "OK blocked\n" : "OK unblocked\n");
}

static int read_operational_tx(struct lapis_tx_ctrl *tx)
{
	if (generation_status(tx) || tx->state < TX_CONFIRMED || tx->state > TX_EXPIRED)
		return -1;
	/* Follow the dataplane's route even if its next packet or the daemon
	 * has yet to publish the expiration. This snapshot is read-only. */
	if (tx->state == TX_PENDING && boot_ns() >= tx->deadline_boot_ns)
		tx->state = TX_EXPIRED;
	return lapis_active_slot(tx) < LAPIS_BUNDLE_SLOTS ? 0 : -1;
}

enum block_kind { AUTO_BLOCK, MANUAL_BLOCK, PORT_BLOCK, PREFIX_BLOCK, MULTI_BLOCK, IPV6_BLOCK };

static int scan_blocks(int fd, enum block_kind kind, __u64 now, __u64 rejected,
                       unsigned *total, __u64 *latest)
{
	if (fd < 0) return 0;
	enum { BATCH = 128 };
	union block_key {
		struct skey automatic;
		struct port_block_key port;
		struct prefix_block_key prefix;
		struct acl_rule multi;
		struct v6_block_key ipv6;
		__u32 manual;
	};
	static const size_t key_size[] = {
		sizeof(struct skey), sizeof(__u32), sizeof(struct port_block_key),
		sizeof(struct prefix_block_key), sizeof(struct acl_rule), sizeof(struct v6_block_key),
	};
	union { struct blocked_ent automatic[BATCH]; struct manual_block manual[BATCH]; __u64 deadline[BATCH]; } values;
	_Alignas(union block_key) unsigned char keys[BATCH * sizeof(union block_key)];
	union block_key cursor = {};
	void *input = NULL;
	unsigned max_batches = LAPIS_BLOCK_MAX / BATCH + 2;
	for (unsigned batch = 0; batch < max_batches; batch++) {
		__u32 count = BATCH;
		int rc = bpf_map_lookup_batch(fd, input, &cursor, keys, &values, &count, NULL);
		if (rc && errno != ENOENT) return -1;
		for (unsigned i = 0; i < count; i++) {
			if (kind == MANUAL_BLOCK) {
				for (unsigned cls = 0; cls < C_N - C_ICMP; cls++) {
					__u64 exp = values.manual[i].expires[cls];
					if (exp > now) (*total)++;
					if (exp > *latest) *latest = exp;
				}
				continue;
			}
			__u64 exp;
			if (kind == AUTO_BLOCK) {
				if (rejected && values.automatic[i].created_gen_id == rejected) continue;
				exp = values.automatic[i].exp_ns;
			} else {
				static const size_t proto_offset[] = {
					[PORT_BLOCK] = offsetof(struct port_block_key, proto),
					[PREFIX_BLOCK] = offsetof(struct prefix_block_key, tuple.proto),
					[MULTI_BLOCK] = offsetof(struct acl_rule, proto),
				};
				if (kind >= PORT_BLOCK && kind <= MULTI_BLOCK &&
				    keys[i * key_size[kind] + proto_offset[kind]] == PREFIX_BLOCK_GATE_PROTO) continue;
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

static int block_gate_fd = -1;

static int scan_manual_block_maps(__u64 now, unsigned *total, __u64 *latest)
{
	return scan_blocks(manual_blocks_fd, MANUAL_BLOCK, now, 0, total, latest) ||
	       scan_blocks(ingress_blocks_fd, PORT_BLOCK, now, 0, total, latest) ||
	       scan_blocks(prefix_blocks_fd, PREFIX_BLOCK, now, 0, total, latest) ||
	       scan_blocks(multi_blocks_fd, MULTI_BLOCK, now, 0, total, latest);
}

void init_block_gate(int fd)
{
	block_gate_fd = fd;
	__u64 now = mono_ns();
	refresh_prefix_block_gate(now);
	refresh_multi_block_gate(now);
	refresh_block_gate();
}

void refresh_block_gate(void)
{
	if (block_gate_fd < 0) return;
	__u32 zero = 0;
	__u64 latest = 1;
	unsigned total = 0;
	/* A zero gate means unknown and keeps all checks enabled. */
	if (scan_manual_block_maps(mono_ns(), &total, &latest)) latest = 0;
	(void)bpf_map_update_elem(block_gate_fd, &zero, &latest, BPF_ANY);
}

int extend_block_gate(__u64 expiry)
{
	if (block_gate_fd < 0) return 0;
	__u32 zero = 0;
	__u64 latest;
	if (bpf_map_lookup_elem(block_gate_fd, &zero, &latest)) return -1;
	return latest && expiry > latest ? bpf_map_update_elem(block_gate_fd, &zero, &expiry, BPF_ANY) : 0;
}

static int count_blocks(unsigned *total)
{
	struct lapis_tx_ctrl tx;
	if (read_operational_tx(&tx)) return -1;
	if (policy_maps.blocks < 0) return -1;
	__u64 now = mono_ns(), latest = 0;
	__u64 rejected = tx.state == TX_EXPIRED ? tx.active_gen_id : 0;
	const struct lapis_cfg *cfg = rejected && confirm_pending ? rollback_cfg : running_cfg;
	*total = cfg ? cfg->acl_count : 0;
	int rc = scan_blocks(policy_maps.blocks, AUTO_BLOCK, now, rejected, total, &latest);
	return rc || scan_manual_block_maps(now, total, &latest) ||
	       scan_blocks(v6_blocks_fd, IPV6_BLOCK, now, 0, total, &latest);
}

static void format_v5_status(char *why, size_t why_sz)
{
	const struct lapis_cfg *cfg = running_cfg;
	__u32 zero = 0;
	struct tstate ts = {};
	struct v5_pop_state pop = {};
	__u8 override_triggered = 0;
	if (ts_fd >= 0) (void)bpf_map_lookup_elem(ts_fd, &zero, &ts);
	if (v5_pop_fd >= 0) (void)bpf_map_lookup_elem(v5_pop_fd, &zero, &pop);
	if (v5_macro_state_fd >= 0 && cfg) {
		__u32 eng = cfg->macro_active_eng < V4_ENG_N ? cfg->macro_active_eng : V4_ENG_R_PLUS;
		for (__u32 k = 0; k < C_N; k++) {
			__u32 idx = eng * C_N + k;
			struct v4_cls_state st = {};
			if (!bpf_map_lookup_elem(v5_macro_state_fd, &idx, &st) && st.diag.override_triggered) {
				override_triggered = 1;
				break;
			}
		}
	}
	snprintf(why, why_sz,
		"OK v5_mode=%s macro_engine=%s macro_eval_mask=%u blind_egress=%u "
		"ml_ready=%u pop_ready_obs=%u pop_total_ref=%u "
		"micro_probation_cnt=%u micro_blocked_cnt=%u rebaseline_seq=%u override_triggered=%u\n",
		cfg ? v5_mode_name(cfg->v5_mode) : "macro-only",
		cfg ? v5_macro_engine_name(cfg->macro_active_eng) : "r-plus",
		cfg ? (unsigned)cfg->macro_eval_mask : 1U,
		cfg ? (unsigned)cfg->blind_egress : 0U,
		(unsigned)ts.ml_ready, pop.norm.ready_obs, (unsigned)pop.loda.total_ref,
		ts.micro_probation_cnt, ts.micro_blocked_cnt,
		cfg ? cfg->rebaseline_seq : 0U, (unsigned)override_triggered);
}

static void format_v5_sources(char *why, size_t why_sz)
{
	if (v5_src_policy_fd < 0) {
		snprintf(why, why_sz, "ERR v5_src_policy map unavailable\n");
		return;
	}
	__u64 now = mono_ns(), deadline = now + 5 * 1000000ULL;
	size_t cap = why_sz - sizeof("(truncated)\n");
	size_t used = 0;
	int truncated = 0;
	why[0] = '\0';
	(void)lapis_appendf(why, cap, &used, &truncated, "OK\n");
	__u32 key = 0, next = 0;
	int have = 0;
	while (!truncated && !bpf_map_get_next_key(v5_src_policy_fd, have ? &key : NULL, &next)) {
		if (mono_ns() >= deadline) { truncated = 1; break; }
		key = next;
		have = 1;
		struct v5_src_policy_ent ent;
		if (bpf_map_lookup_elem(v5_src_policy_fd, &key, &ent)) continue;
		if (ent.action == V5_ACT_PASS || ent.exp_ns <= now) continue;
		struct in_addr addr = {.s_addr = key};
		char ipbuf[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &addr, ipbuf, sizeof(ipbuf));
		__u64 rem_s = (ent.exp_ns - now + L_NS - 1) / L_NS;
		(void)lapis_appendf(why, cap, &used, &truncated,
			"ip=%s action=%s loda_score=%u cusum=%u ttl_rem_s=%llu\n",
			ipbuf, v5_src_action_name(ent.action),
			(unsigned)ent.last_score, ent.cusum, (unsigned long long)rem_s);
	}
	if (truncated) (void)snprintf(why + used, why_sz - used, "(truncated)\n");
	else if (used == 3) (void)snprintf(why + used, why_sz - used, "(none)\n");
}

static void ctl_dispatch(char *line)
{
	char c[512], why[LAPIS_CTL_MAX_RESPONSE];
	if (!strcmp(line, "GET storage json")) {
		format_storage_json(why, sizeof(why));
		ctl_reply(why);
		return;
	}
	if (!strcmp(line, "GET v5-status")) {
		format_v5_status(why, sizeof(why));
		ctl_reply(why);
		return;
	}
	if (!strcmp(line, "GET v5-sources")) {
		format_v5_sources(why, sizeof(why));
		ctl_reply(why);
		return;
	}
	if (!strncmp(line, "ACTOR ", 6)) {
		sanitize_actor_name(line + 6, ctl_peer_actor, sizeof(ctl_peer_actor));
		if (!ctl_peer_actor[0]) {
			ctl_reply("ERR invalid actor name\n");
			return;
		}
		ctl_reply("OK actor set\n");
		return;
	}
	if (!strncmp(line, "DELETE-REVISION ", 16)) {
		char *cursor;
		const char *rev_s = strtok_r(line + 16, command_whitespace, &cursor);
		const char *guard = strtok_r(NULL, command_whitespace, &cursor);
		const char *gen_s = strtok_r(NULL, command_whitespace, &cursor);
		__u64 rev, expected;
		if (!rev_s || !guard || strcmp(guard, "IF") || !gen_s ||
		    strtok_r(NULL, command_whitespace, &cursor) ||
		    parse_u64_decimal(rev_s, 1, UINT64_MAX, &rev) ||
		    parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected)) {
			ctl_reply("ERR expected DELETE-REVISION revision IF generation\n");
			return;
		}
		if (expected != candidate_generation) {
			ctl_reply("ERR draft or history changed; reload review\n");
			return;
		}
		if (delete_history_snapshot(rev, why, sizeof(why))) {
			audit("delete-revision", "failed");
			snprintf(c, sizeof(c), "ERR %.500s\n", why);
			ctl_reply(c);
			return;
		}
		candidate_generation++;
		snprintf(c, sizeof(c), "removed revision %llu", (unsigned long long)rev);
		audit("delete-revision", c);
		ctl_reply("OK revision deleted\n");
		return;
	}
	if (!strcmp(line, "GET config") || !strcmp(line, "GET running-config")) {
		format_config(why, sizeof(why), !strcmp(line, "GET config") ? candidate_cfg : running_cfg);
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET running")) {
		double rem = confirm_pending ? confirm_deadline - (double)boot_ns() / L_NS : 0.0;
		if (rem < 0.0) rem = 0.0;
		const char *recovery = "none";
		if (confirm_pending && confirm_deadline == 0.0) {
			struct lapis_tx_ctrl tx;
			recovery = generation_status(&tx) ? "unknown" :
			           tx.state == TX_CONFIRMED ? "saving" : "restoring";
		}
		size_t used = snprintf(why, sizeof(why),
			"OK running_revision=%llu running_parent_revision=%llu running_tree_id=%.31s "
			"candidate_base_revision=%llu mode=%s window_ms=%llu flags=%u "
			"pending_confirm=%d confirm_remaining_s=%.1f running_gen=%llu candidate_generation=%llu "
			"confirm_probe=%s confirm_recovery=%s persistence=%s persistence_age_ms=%llu "
			"commit_preparing=%d commit_preparation=%s commit_preparation_age_ms=%llu commit_generation=%llu "
			"mode_commit=1 mode_switch=%d\n",
			(unsigned long long)revision,
			(unsigned long long)running_parent_rev,
			running_tree_id[0] ? running_tree_id : "1",
			(unsigned long long)candidate_base_rev,
			(running_cfg && (running_cfg->flags & F_ENFORCE)) ? "enforce" : "observe",
			running_cfg ? (unsigned long long)(running_cfg->window_ns / 1000000ULL) : 0ULL,
			running_cfg ? running_cfg->flags : 0U,
			confirm_pending, rem, (unsigned long long)bundle_gen, (unsigned long long)candidate_generation,
			confirmation_probe_status(), recovery,
			confirmation_writer_state(), confirmation_writer_age_ms(),
			commit_preparation.pending, commit_preparation_state(),
			commit_preparation.pending ? (unsigned long long)((mono_ns() - commit_preparation.started_ns) / 1000000) : 0ULL,
			(unsigned long long)commit_preparation.draft_generation, console_mode_allowed());
		(void)used;
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET services") || !strcmp(line, "GET candidate-services")) {
		const struct ctl_svc *services = !strcmp(line, "GET services") ? running_services : candidate_services;
		format_services_reply(why, sizeof(why), services);
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET mode")) {
		/* Operational datastore query (RFC 8342 §5.3): live per-class defense mode & EWMA baseline. */
		struct lapis_tx_ctrl tx;
		if (policy_maps.mode < 0 || read_operational_tx(&tx)) {
			ctl_reply("ERR mode map unavailable\n"); return;
		}
		__u32 slot = lapis_active_slot(&tx);
		size_t used = 0;
		int mode_trunc = 0;
		why[0] = '\0';
		(void)lapis_appendf(why, sizeof(why), &used, &mode_trunc, "OK\n");
		for (__u32 k = 0; k < C_N && !mode_trunc; k++) {
			struct mode_s ms = {0};
			__u32 key = slot * C_N + k;
			if (bpf_map_lookup_elem(policy_maps.mode, &key, &ms)) continue;
			const char *mname = ms.mode < M_N ? MODENAME[ms.mode] : "UNKNOWN";
			(void)lapis_appendf(why, sizeof(why), &used, &mode_trunc,
				"class=%s mode=%s baseline_pps=%llu streak_atk=%u stable=%u since_epoch=%u\n",
				CLSNAME[k], mname, (unsigned long long)ms.baseline_pps,
				ms.streak_atk, ms.stable, ms.since_epoch);
		}
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET tcp-observer")) {
		__u32 zero = 0;
		__u64 counts[LAPIS_MAXCPU], total = 0;
		if (sk_established_fd < 0) { ctl_reply("OK active=no\n"); return; }
		if (bpf_map_lookup_elem(sk_established_fd, &zero, counts)) {
			ctl_reply("ERR TCP observer counters unavailable\n"); return;
		}
		for (int cpu = 0; cpu < g_ncpu; cpu++) total += counts[cpu];
		snprintf(why, sizeof(why), "OK active=yes sk_established_cnt=%llu\n", (unsigned long long)total);
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET confirm-probe")) {
		if (!confirm_pending || confirm_probe_format(bundle_gen, why, sizeof(why)))
			ctl_reply("ERR no pending TCP confirmation probe\n");
		else ctl_reply(why);
		return;
	}
	if (!strcmp(line, "GET identity")) {
		snprintf(why, sizeof(why), "OK instance_id=%s boot_id=%s direction_counters=%d\n",
		         daemon_instance, daemon_boot_id, verdict_side_fd >= 0);
		ctl_reply(why);
		return;
	}
	if (!strcmp(line, "GET directional-traffic")) {
		char directions[768];
		if (!g_xdp_attached || attachment_ready(why, sizeof(why), NULL) ||
		    format_directional_verdicts(directions, sizeof(directions))) {
			ctl_reply("ERR directional verdicts unavailable\n");
			return;
		}
		snprintf(why, sizeof(why), "OK {\"attachment\":\"%.9f\",\"sample_ns\":\"%llu\","
		         "\"instance_id\":\"%s\",\"directions\":%s}\n", attached_at,
		         (unsigned long long)mono_ns(), daemon_instance, directions);
		ctl_reply(why);
		return;
	}
	if (!strcmp(line, "GET traffic")) {
		__u64 totals[5];
		if (!g_xdp_attached) { ctl_reply("ERR XDP is detached\n"); return; }
		if (attachment_ready(why, sizeof(why), NULL)) {
			snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return;
		}
		if (read_verdict_totals(totals)) { ctl_reply("ERR verdict counters unavailable\n"); return; }
		snprintf(why, sizeof(why), "OK attachment=%.9f sample_ns=%llu rx=%llu pass=%llu drop=%llu\n",
		         attached_at, (unsigned long long)mono_ns(),
		         (unsigned long long)(totals[XDP_ABORTED] + totals[XDP_DROP] + totals[XDP_PASS] + totals[XDP_TX] + totals[XDP_REDIRECT]),
		         (unsigned long long)totals[XDP_PASS], (unsigned long long)totals[XDP_DROP]);
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET blocked-count")) {
		unsigned count;
		if (count_blocks(&count)) { ctl_reply("ERR blocked count unavailable\n"); return; }
		snprintf(why, sizeof(why), "OK %u\n", count);
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET blocked")) {
		/* Operational datastore query: active (non-expired) entries in the XDP blocked map. */
		struct lapis_tx_ctrl tx;
		if (read_operational_tx(&tx)) { ctl_reply("ERR blocked map unavailable\n"); return; }
		__u32 slot = lapis_active_slot(&tx);
		__u64 gen = tx.state == TX_EXPIRED ? tx.fallback_gen_id : tx.active_gen_id;
		struct lapis_gen_bundle bundle;
		if (lapis_bundle_read(bundle_fd, slot, &bundle) || bundle.gen_id != gen ||
		    bundle.cfg.acl_count > LAPIS_ACL_MAX) {
			ctl_reply("ERR active block policy unavailable\n"); return;
		}
		if (policy_maps.blocks < 0) { ctl_reply("ERR blocked map unavailable\n"); return; }
		__u64 now = mono_ns(), deadline = now + 5 * 1000000ULL;
		/* Reserve trailing room for "(truncated)\n" / "(none)\n" so replies never overflow or split mid-line. */
		size_t cap = sizeof(why) - sizeof("(truncated)\n");
		size_t used = 0;
		int truncated = 0;
		why[0] = '\0';
		(void)lapis_appendf(why, cap, &used, &truncated, "OK\n");
		format_ingress_blocks(prefix_blocks_fd, why, cap, &used, &truncated, now, deadline);
		if (!truncated) format_ingress_blocks(ingress_blocks_fd, why, cap, &used, &truncated, now, deadline);
		for (unsigned i = 0; i < bundle.cfg.acl_count && !truncated; i++)
			(void)lapis_append_acl_row(&bundle.cfg.acl[i], why, cap, &used, &truncated, "permanent", 0);
		struct acl_rule acl_key, acl_next;
		int have_acl = 0;
		while (multi_blocks_fd >= 0 && !truncated &&
		       !bpf_map_get_next_key(multi_blocks_fd, have_acl ? &acl_key : NULL, &acl_next)) {
			if (mono_ns() >= deadline) { truncated = 1; break; }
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
			if (batch >= LAPIS_BLOCK_MAX / BLOCK_BATCH + 2 || mono_ns() >= deadline) {
				truncated = 1;
				break;
			}
			__u32 count = BLOCK_BATCH;
			int rc = bpf_map_lookup_batch(policy_maps.blocks, input, &cursor, keys, entries, &count, NULL);
			if (rc && errno != ENOENT) { truncated = 1; break; }
			for (unsigned row = 0; row < count && !truncated; row++) {
				if (mono_ns() >= deadline) { truncated = 1; break; }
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
		if (truncated) (void)snprintf(why + used, sizeof(why) - used, "(truncated)\n");
		else if (used == 3) (void)snprintf(why + used, sizeof(why) - used, "(none)\n");
		ctl_reply(why); return;
	}
	if (!strcmp(line, "GET interfaces") || !strcmp(line, "GET interfaces json")) {
		/* Operational interface inventory (RFC 8343 + RFC 8342 §5.3) for GUI dropdown selection. */
		struct netif_info list[LAPIS_MAX_NETIFS];
		int count = discover_interfaces(list, LAPIS_MAX_NETIFS);
		if (count < 0) { ctl_reply("ERR interface discovery failed\n"); return; }
		if (!strcmp(line, "GET interfaces json"))
			format_interfaces_json(why, sizeof(why), list, count, 1);
		else
			format_interfaces_text(why, sizeof(why), list, count, 1);
		ctl_reply(why); return;
	}
	if (!strcmp(line, "STATUS") || !strcmp(line, "GET status")) {
		const char *health_state = "standby";
		char health_reason[128] = "none";
		unsigned present = 0;
		struct in_addr target = { .s_addr = running_cfg ? running_cfg->protected_ip : 0 };
		char target_text[INET_ADDRSTRLEN];
		inet_ntop(AF_INET, &target, target_text, sizeof(target_text));
		if (g_xdp_attached) {
			health_state = runtime_ready(health_reason, sizeof(health_reason), &present) ? "degraded" :
			               last_window_at <= attached_at ? "warming" : "ready";
			if (!strcmp(health_state, "ready")) strcpy(health_reason, "none");
			else if (!strcmp(health_state, "warming")) strcpy(health_reason, "waiting_for_valid_windows");
		} else if (attachment_ready(health_reason, sizeof(health_reason), NULL)) {
			health_state = "degraded";
		}
		for (char *p = health_reason; *p; p++)
			if (*p == ' ' || *p == '\t' || *p == '\n') *p = '_';
		snprintf(why, sizeof(why), "OK running=%s attached=%s out=%s in=%s pending_confirm=%d health=%s abi=%u "
		         "xdp_policy=%s xdp_out=%s xdp_in=%s native_fallback=%u port_blocks=%d protected=%s ingress_blocks=%d prefix_blocks=%d block_policy=%d topology=%s health_reason=%s logging=%s v5_mode=%s macro_engine=%s build_profile=%s\n",
		         running_cfg ? "yes" : "no", present ? "yes" : "no",
		         present & 1 ? g_ifnames[0] : "none",
		         present & 2 ? g_ifnames[1] : "none", confirm_pending, health_state, LAPIS_ABI,
		         g_require_native ? "native" : g_force_generic ? "generic" : "auto",
		         !(present & 1) ? "none" : g_attached_flags[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic",
		         !(present & 2) ? "none" : g_attached_flags[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic",
		         (unsigned)g_native_fallback & present, ingress_blocks_fd >= 0, target_text, ingress_blocks_fd >= 0,
		         prefix_blocks_fd >= 0, multi_blocks_fd >= 0,
		         running_cfg && running_cfg->topology == TOPOLOGY_HOST ? "host" : "inline",
		         health_reason, logging_problem() ? "degraded" : "ok",
		         running_cfg ? v5_mode_name(running_cfg->v5_mode) : "macro-only",
		         running_cfg ? v5_macro_engine_name(running_cfg->macro_active_eng) : "r-plus", LAPIS_BUILD_PROFILE);
		ctl_reply(why); return;
	}
	if (!strncmp(line, "ATTACH ", 7)) {
		if (confirm_pending) { ctl_reply("ERR confirm or rollback the pending commit first\n"); return; }
		char *cursor;
		int host = running_cfg->topology == TOPOLOGY_HOST;
		if (sk_established_fd >= 0 && !host) {
			ctl_reply("ERR TCP observer standby has its own cgroup scope\n");
			return;
		}
		const char *out_if = strtok_r(line + 7, command_whitespace, &cursor);
		const char *in_if = host ? NULL : strtok_r(NULL, command_whitespace, &cursor);
		const char *mode_name = strtok_r(NULL, command_whitespace, &cursor);
		enum attach_mode mode = ATTACH_DEFAULT;
		if (mode_name) {
			if (!strcmp(mode_name, "auto")) mode = ATTACH_AUTO;
			else if (!strcmp(mode_name, "native")) mode = ATTACH_NATIVE;
			else if (!strcmp(mode_name, "generic")) mode = ATTACH_GENERIC;
		}
		if (!out_if || strlen(out_if) >= IFNAMSIZ ||
		    (!host && (!in_if || strlen(in_if) >= IFNAMSIZ)) ||
		    (mode_name && mode == ATTACH_DEFAULT) || strtok_r(NULL, command_whitespace, &cursor)) {
			ctl_reply(host ? "ERR attach syntax: ATTACH IFACE [auto|native|generic]\n" :
			                 "ERR attach syntax: ATTACH OUTSIDE_IF INSIDE_IF [auto|native|generic]\n"); return;
		}
		if (attach_pair(out_if, in_if, mode, why, sizeof(why))) {
			audit("attach", "rejected");
			snprintf(c, sizeof(c), "ERR %.480s\n", why);
			ctl_reply(c); return;
		}
		candidate_generation++;
		sync_tcp_observer_scope();
		audit("attach", "accepted");
		snprintf(c, sizeof(c), "OK attached out=%s in=%s xdp=%s,%s native_fallback=%u\n",
		         g_ifnames[0], host ? "none" : g_ifnames[1],
		         g_attached_flags[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic",
		         host ? "none" : g_attached_flags[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic", (unsigned)g_native_fallback);
		ctl_reply(c); return;
	}
	if (!strcmp(line, "DETACH")) {
		if (confirm_pending) { ctl_reply("ERR confirm or rollback the pending commit first\n"); return; }
		if (!g_xdp_attached && !egress_cleanup_pending()) { ctl_reply("ERR not attached\n"); return; }
		int rc = detach_pair();
		candidate_generation++;
		audit("detach", rc ? "partial-error" : "accepted");
		if (g_xdp_attached) ctl_reply("ERR XDP detach incomplete; retry DETACH\n");
		else if (egress_cleanup_pending()) ctl_reply("ERR Host egress detach incomplete; retry DETACH\n");
		else ctl_reply(rc ? "ERR detach reported timer stop error (XDP detached)\n" : "OK detached\n");
		return;
	}
	if (!strcmp(line, "REVISIONS")) {
		char list[LAPIS_CTL_MAX_LINE];
		list_history(list, sizeof(list));
		ctl_reply(list); return;
	}
	if (!strcmp(line, "GET revisions json")) {
		format_history_json(why, sizeof(why));
		ctl_reply(why); return;
	}
	if (!strncmp(line, "GET revision ", 13) || !strncmp(line, "GET revision-services ", 22)) {
		int want_svcs = !strncmp(line, "GET revision-services ", 22);
		const char *arg = want_svcs ? line + 22 : line + 13;
		char rev_s[32], tail;
		__u64 want = 0;
		char path[PATH_MAX];
		static struct lapis_cfg snap;
		static struct ctl_svc snap_services[LAPIS_CTL_MAX_SERVICES];
		if (sscanf(arg, "%31s %c", rev_s, &tail) != 1 ||
		    parse_u64_decimal(rev_s, 0, UINT64_MAX, &want) ||
		    history_file(path, sizeof(path), (unsigned long long)want)) {
			ctl_reply(want_svcs ? "ERR syntax: GET revision-services REVISION\n"
			                    : "ERR syntax: GET revision REVISION\n");
			return;
		}
		snap = *running_cfg;
		snap.acl_count = 0;
		memset(snap_services, 0, sizeof(snap_services));
		__u64 file_rev = 0; int present = 0;
		struct rev_meta meta;
		if (load_config_file(path, &snap, snap_services, &file_rev, &meta, &present) || !present) {
			ctl_reply("ERR saved revision not found\n"); return;
		}
		if (want_svcs)
			format_services_reply(why, sizeof(why), snap_services);
		else
			format_config_with_meta(why, sizeof(why), &snap, want, meta.parent_rev, meta.tree_id);
		ctl_reply(why); return;
	}
	if (confirm_pending && (!strncmp(line, "SET ", 4) || !strcmp(line, "DISCARD"))) {
		ctl_reply("ERR confirm or roll back the active trial before editing\n");
		return;
	}
	if (!strncmp(line, "SET label", 9) && (!line[9] || line[9] == ' ')) {
		sanitize_rev_label(line[9] ? line + 10 : "", candidate_label, sizeof(candidate_label));
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line, "SET restore ", 12)) {
		char rev_s[32], tail;
		__u64 want = 0;
		char path[PATH_MAX];
		static struct lapis_cfg restored;
		static struct ctl_svc restored_services[LAPIS_CTL_MAX_SERVICES];
		if (sscanf(line + 12, "%31s %c", rev_s, &tail) != 1 ||
		    parse_u64_decimal(rev_s, 0, UINT64_MAX, &want) ||
		    history_file(path, sizeof(path), (unsigned long long)want)) {
			ctl_reply("ERR restore syntax: SET restore REVISION\n"); return;
		}
		restored = *running_cfg;          /* keep interfaces, secrets and runtime-only fields */
		restored.acl_count = 0;
		memset(restored_services, 0, sizeof(restored_services));
		__u64 file_rev = 0; int present = 0;
		struct rev_meta meta;
		if (load_config_file(path, &restored, restored_services, &file_rev, &meta, &present) || !present) {
			audit("restore", "unavailable");
			ctl_reply("ERR saved revision not found\n"); return;
		}
		char why_restore[256];
		if (validate_config(&restored, why_restore, sizeof(why_restore))) {
			audit("restore", "rejected");
			char msg[320]; snprintf(msg, sizeof(msg), "ERR %.300s\n", why_restore); ctl_reply(msg); return;
		}
		*candidate_cfg = restored;
		memcpy(candidate_services, restored_services, sizeof(candidate_services));
		candidate_base_rev = want;
		candidate_label[0] = '\0';
		audit("restore", "staged");
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line, "SET block add ", 14)) { change_acl(line + 14, 1, 1); return; }
	if (!strncmp(line, "SET block delete ", 17)) { change_acl(line + 17, 0, 1); return; }
	if (!strncmp(line, "SET v5-mode ", 12)) {
		__u8 mode = 0;
		if (parse_v5_mode(line + 12, &mode)) {
			ctl_reply("ERR v5-mode must be macro-only|two-tier|shadow\n"); return;
		}
		candidate_cfg->v5_mode = mode;
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line, "SET macro-engine ", 17)) {
		__u8 eng = 0;
		if (parse_v5_macro_engine(line + 17, &eng)) {
			ctl_reply("ERR macro-engine must be r-plus|hst|loda\n"); return;
		}
		candidate_cfg->macro_active_eng = eng;
		candidate_cfg->macro_eval_mask = (__u8)(1U << eng);
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strcmp(line, "SET v5-rebaseline")) {
		candidate_cfg->rebaseline_seq++;
		if (!candidate_cfg->rebaseline_seq) candidate_cfg->rebaseline_seq = 1;
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line, "SET mode ", 9)) {
		const char *value = line + 9;
		if (!strcmp(value, "enforce")) candidate_cfg->flags |= F_ENFORCE;
		else if (!strcmp(value, "observe")) candidate_cfg->flags &= ~F_ENFORCE;
		else { ctl_reply("ERR invalid mode\n"); return; }
		ctl_reply("OK candidate changed\n"); return;
	}
	char extra;
	if (!strncmp(line, "SET window-ms ", 14)) {
		char ms_s[32]; __u64 ms = 0;
		if (sscanf(line + 14, "%31s %c", ms_s, &extra) != 1 ||
		    parse_u64_decimal(ms_s, 100, 60000, &ms)) {
			ctl_reply("ERR window-ms must be 100..60000\n"); return;
		}
		candidate_cfg->window_ns = ms * 1000000ULL;
		candidate_cfg->recip_sub = (16ULL << 32) / candidate_cfg->window_ns;
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line,"SET flag ",9)) {
		char name[32], val_s[16]; __u32 value = 0;
		if (sscanf(line,"SET flag %31s %15s %c",name,val_s,&extra)!=2 ||
		    parse_u32_decimal(val_s,0,1,&value)) { ctl_reply("ERR flag syntax: SET flag NAME 0|1\n"); return; }
		if (!strcmp(name,"challenge")) candidate_cfg->flags=value?(candidate_cfg->flags|F_CHALLENGE):(candidate_cfg->flags&~F_CHALLENGE);
		else if (!strcmp(name,"udp-defdrop")) candidate_cfg->flags=value?(candidate_cfg->flags|F_UDP_DEFDROP):(candidate_cfg->flags&~F_UDP_DEFDROP);
		else if (!strcmp(name,"drop-unsup")) candidate_cfg->flags=value?(candidate_cfg->flags|F_DROP_UNSUP):(candidate_cfg->flags&~F_DROP_UNSUP);
		else if (!strcmp(name,"strict-sockets")) candidate_cfg->flags=value?(candidate_cfg->flags|F_STRICT_SOCKETS):(candidate_cfg->flags&~F_STRICT_SOCKETS);
		else if (!strcmp(name,"host-dnat")) candidate_cfg->flags=value?(candidate_cfg->flags|F_HOST_DNAT):(candidate_cfg->flags&~F_HOST_DNAT);
		else if (!strcmp(name,"ipv6-guard")) candidate_cfg->flags=value?(candidate_cfg->flags|F_IPV6_GUARD_L4):(candidate_cfg->flags&~F_IPV6_GUARD_L4);
		else if (!strcmp(name,"ipv6-multicast")) candidate_cfg->flags=value?(candidate_cfg->flags|F_IPV6_MULTICAST):(candidate_cfg->flags&~F_IPV6_MULTICAST);
		else if (!strcmp(name,"blind-egress")) candidate_cfg->blind_egress=(__u8)value;
		else { ctl_reply("ERR unknown flag\n"); return; }
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line,"SET floor ",10)) {
		char cls[16], pps_s[32]; __u32 pps = 0;
		if (sscanf(line,"SET floor %15s %31s %c",cls,pps_s,&extra)!=2 ||
		    parse_u32_decimal(pps_s,0,UINT32_MAX,&pps)) { ctl_reply("ERR floor syntax\n"); return; }
		int k=parse_class(cls); if(k<0) { ctl_reply("ERR invalid class\n"); return; }
		candidate_cfg->floor_pps[k]=pps;
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line, "SET overload ", 13)) {
		unsigned pps = 0, factor = 0;
		if (strcmp(line + 13, "off")) {
			char rate[16], sample[16];
			if (sscanf(line + 13, "%15s %15s %c", rate, sample, &extra) == 2) {
				pps = parse_positive_decimal(rate, LAPIS_OVERLOAD_MAX_PPS);
				factor = parse_positive_decimal(sample, LAPIS_SKETCH_MAX_FACTOR);
			}
			if (!pps || !factor || !cfg_overload_valid(pps, factor)) {
				ctl_reply("ERR expected SET overload PPS FACTOR or SET overload off\n"); return;
			}
		}
		candidate_cfg->cpu_overload_pps = pps;
		candidate_cfg->sketch_factor = factor;
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line, "SET management ", 15)) {
		struct lapis_mgmt mgmt = {};
		if (strcmp(line + 15, "off")) {
			char *cursor;
			const char *src = strtok_r(line + 15, command_whitespace, &cursor);
			const char *dst = strtok_r(NULL, command_whitespace, &cursor);
			const char *port = strtok_r(NULL, command_whitespace, &cursor);
			const char *rate = strtok_r(NULL, command_whitespace, &cursor);
			const char *burst = strtok_r(NULL, command_whitespace, &cursor);
			unsigned pps, packets;
			if (!src || !dst || !port || !rate || !burst || strtok_r(NULL, command_whitespace, &cursor) ||
			    parse_ip(src, &mgmt.src) || parse_ip(dst, &mgmt.dst) ||
			    !(mgmt.port = parse_positive_decimal(port, 65535)) ||
			    !(pps = parse_positive_decimal(rate, LAPIS_OVERLOAD_MAX_PPS)) ||
			    !(packets = parse_positive_decimal(burst, LAPIS_OVERLOAD_MAX_PPS))) {
				ctl_reply("ERR expected SET management SRC DST PORT PPS BURST or SET management off\n"); return;
			}
			gcra_set(&mgmt.limit, pps, packets);
		}
		candidate_cfg->mgmt = mgmt;
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line, "SET tcp-cps ", 12)) {
		char ip[INET_ADDRSTRLEN], port[8], rate[16], burst[16];
		__u32 dst, dport, cps = 0, capacity = 0;
		int fields = sscanf(line + 12, "%15s %7s %15s %15s %c", ip, port, rate, burst, &extra);
		if (fields == 4) {
			cps = parse_positive_decimal(rate, LAPIS_OVERLOAD_MAX_PPS);
			capacity = parse_positive_decimal(burst, LAPIS_OVERLOAD_MAX_PPS);
		}
		if (!((fields == 3 && !strcmp(rate, "off")) || (fields == 4 && cps && capacity)) ||
		    parse_ip(ip, &dst) || !(dport = parse_positive_decimal(port, 65535)) ||
		    cfg_set_tcp_cps(candidate_cfg, dst, dport, cps, capacity)) {
			ctl_reply("ERR expected SET tcp-cps DST PORT CPS BURST or SET tcp-cps DST PORT off\n"); return;
		}
		ctl_reply("OK candidate changed\n"); return;
	}
	if (!strncmp(line,"SET gcra ",9)) {
		char target[24], cls[16], rate_s[32], burst_s[32]; __u32 rate = 0, burst = 0;
		if (sscanf(line,"SET gcra %23s %15s %31s %31s %c",target,cls,rate_s,burst_s,&extra)==4) {
			if (parse_u32_decimal(rate_s,0,L_NS,&rate) || parse_u32_decimal(burst_s,0,UINT32_MAX,&burst)) {
				ctl_reply("ERR invalid gcra rate or burst\n"); return;
			}
			int k=parse_class(cls); if(k<0) { ctl_reply("ERR invalid class\n"); return; }
			struct gcra_p *g=NULL;
			if(!strcmp(target,"l1v")) g=&candidate_cfg->l1v[k];
			else if(!strcmp(target,"l1u")) g=&candidate_cfg->l1u[k];
			else if(!strcmp(target,"l2")) g=&candidate_cfg->l2[k];
			else if(!strcmp(target,"l3")) { g=&candidate_cfg->l3[k]; candidate_cfg->l3_rate[k]=rate; }
			else if(!strcmp(target,"l4")) { g=&candidate_cfg->l4[k]; candidate_cfg->l4_rate[k]=rate; }
			else { ctl_reply("ERR gcra target must be l1v|l1u|l2|l3|l4\n"); return; }
			gcra_set(g,rate,burst); ctl_reply("OK candidate changed\n"); return;
		}
		if (sscanf(line,"SET gcra %23s %31s %31s %c",target,rate_s,burst_s,&extra)==3) {
			if (parse_u32_decimal(rate_s,0,L_NS,&rate) || parse_u32_decimal(burst_s,0,UINT32_MAX,&burst)) {
				ctl_reply("ERR invalid gcra rate or burst\n"); return;
			}
			struct gcra_p *g=NULL;
			if(!strcmp(target,"arp-known")) g=&candidate_cfg->arp_known;
			else if(!strcmp(target,"dns-unmatched")) g=&candidate_cfg->dns_unm;
			else if(!strcmp(target,"icmp-error")) g=&candidate_cfg->icmp_err;
			else if(!strcmp(target,"icmp-unpaired")) g=&candidate_cfg->icmp_unpaired;
			else if(!strcmp(target,"ipv4-frag")) g=&candidate_cfg->ipv4_frag;
			else if(!strcmp(target,"challenge")) g=&candidate_cfg->chal;
			else if(!strcmp(target,"probation-rl")) g=&candidate_cfg->probation_rl;
			else { ctl_reply("ERR unknown gcra target\n"); return; }
			gcra_set(g,rate,burst); ctl_reply("OK candidate changed\n"); return;
		}
		ctl_reply("ERR gcra syntax\n"); return;
	}
	if (!strncmp(line,"SET reserve ",12)) {
		char cls[16], res_s[32]; __u32 reserve = 0;
		if(sscanf(line,"SET reserve %15s %31s %c",cls,res_s,&extra)!=2 ||
		   parse_u32_decimal(res_s,0,UINT32_MAX,&reserve)){ctl_reply("ERR reserve syntax\n");return;}
		int k=parse_class(cls); if(k<0){ctl_reply("ERR invalid class\n");return;}
		candidate_cfg->reserve_rate[k]=reserve;
		ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET ttl ",8)) {
		char name[24], val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET ttl %23s %31s %c",name,val_s,&extra)!=2 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR ttl syntax\n");return;}
		if(!strcmp(name,"verified")) candidate_cfg->ttl_ver_s=value;
		else if(!strcmp(name,"block-min")) candidate_cfg->block0_s=value;
		else if(!strcmp(name,"block-max")) candidate_cfg->blockmax_s=value;
		else if(!strcmp(name,"probation")) candidate_cfg->probation_s=value;
		else if(!strcmp(name,"v5-probation")) candidate_cfg->v5_probation_ttl_s=value;
		else if(!strcmp(name,"v5-block")) candidate_cfg->v5_block_ttl_s=value;
		else if(!strcmp(name,"v5-ver-host")) candidate_cfg->v5_ver_host_ttl_s=value;
		else {ctl_reply("ERR ttl name must be verified|block-min|block-max|probation|v5-probation|v5-block|v5-ver-host\n");return;}
		ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET flow-idle ",14)) {
		char val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET flow-idle %31s %c",val_s,&extra)!=1 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR flow-idle syntax\n");return;}
		candidate_cfg->flow_idle_s=value; ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET settle-ms ",14)) {
		char val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET settle-ms %31s %c",val_s,&extra)!=1 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR settle-ms syntax\n");return;}
		candidate_cfg->settle_ns=(unsigned long long)value*1000000ULL;
		ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET hh ",7)) {
		char cls[16], name[24], val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET hh %15s %23s %31s %c",cls,name,val_s,&extra)==3){
			if(parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR hh syntax\n");return;}
			if(!strcmp(cls,"mult")) { ctl_reply("ERR hh syntax\n"); return; }
			int k=parse_class(cls); if(k<0){ctl_reply("ERR invalid class\n");return;}
			if(!strcmp(name,"min")) candidate_cfg->hh_min_pkts[k]=value;
			else {ctl_reply("ERR hh field must be min\n");return;}
			ctl_reply("OK candidate changed\n");return;
		}
		if(sscanf(line,"SET hh mult %31s %c",val_s,&extra)==1 &&
		   !parse_u32_decimal(val_s,0,UINT32_MAX,&value)){candidate_cfg->hh_mult=value;ctl_reply("OK candidate changed\n");return;}
		ctl_reply("ERR hh syntax\n");return;
	}
	if (!strncmp(line,"SET escalate ",13)) {
		char val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET escalate %31s %c",val_s,&extra)!=1 ||
		   parse_u32_decimal(val_s,0,UINT32_MAX,&value)){ctl_reply("ERR escalate syntax\n");return;}
		candidate_cfg->escalate_windows=value;ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET l3-scale ",13)) {
		char level[16], val_s[32]; __u32 value = 0;
		if(sscanf(line,"SET l3-scale %15s %31s %c",level,val_s,&extra)!=2 ||
		   parse_u32_decimal(val_s,0,65535,&value)){ctl_reply("ERR l3-scale syntax\n");return;}
		int i=!strcmp(level,"normal")?0:(!strcmp(level,"suspect")?1:(!strcmp(level,"attack")?2:-1));
		if(i<0){ctl_reply("ERR l3 scale level/permille\n");return;}
		candidate_cfg->l3_scale_pm[i]=(unsigned short)value;ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET ip ",7)) {
		char name[24], text[INET_ADDRSTRLEN]; __u32 ip;
		if(sscanf(line,"SET ip %23s %15s %c",name,text,&extra)!=2||parse_ip(text,&ip)){ctl_reply("ERR ip syntax or address\n");return;}
		if(!strcmp(name,"protected")) candidate_cfg->protected_ip=ip;
		else if(!strcmp(name,"gateway")) candidate_cfg->gateway_ip=ip;
		else if(!strcmp(name,"outside-net")) candidate_cfg->outside_net=ip;
		else if(!strcmp(name,"outside-mask")) candidate_cfg->outside_mask=ip;
		else if(!strcmp(name,"inside-net")) candidate_cfg->inside_net=ip;
		else if(!strcmp(name,"inside-mask")) candidate_cfg->inside_mask=ip;
		else {ctl_reply("ERR ip name invalid\n");return;}
		ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET allow ",10)) {
		char idx_s[16], net_text[INET_ADDRSTRLEN], mask_text[INET_ADDRSTRLEN]; __u32 i = 0, net, mask;
		if(sscanf(line,"SET allow %15s %15s %15s %c",idx_s,net_text,mask_text,&extra)!=3||
		   parse_u32_decimal(idx_s,0,NBOGON_ALLOW-1,&i)||
		   parse_ip(net_text,&net)||parse_ip(mask_text,&mask)){ctl_reply("ERR allow syntax or address\n");return;}
		candidate_cfg->allow_net[i]=net;candidate_cfg->allow_mask[i]=mask;
		ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET refl-port ",13)) {
		char idx_s[16], port_s[16]; __u32 i = 0, port = 0;
		if(sscanf(line,"SET refl-port %15s %15s %c",idx_s,port_s,&extra)!=2||
		   parse_u32_decimal(idx_s,0,NREFL-1,&i)||
		   parse_u32_decimal(port_s,0,65535,&port)){ctl_reply("ERR refl-port syntax\n");return;}
		candidate_cfg->refl_port[i]=port;ctl_reply("OK candidate changed\n");return;
	}
	if (!strncmp(line,"SET service ",12)) {
		char action[8], ip_text[INET_ADDRSTRLEN], port_s[16], proto_text[16], role_text[16];
		__u32 port = 0, ip;
		int nf = sscanf(line, "SET service %7s %15s %15s %15s %15s %c", action, ip_text, port_s, proto_text, role_text, &extra);
		if (nf < 4 || nf > 5 || parse_u32_decimal(port_s, 0, 65535, &port) || parse_ip(ip_text, &ip)) {
			ctl_reply("ERR service syntax: add IP PORT tcp|udp server|client|both | delete IP PORT tcp|udp\n");
			return;
		}
		unsigned proto = !strcmp(proto_text, "tcp") ? 6 : (!strcmp(proto_text, "udp") ? 17 : 0);
		if (!proto) { ctl_reply("ERR service protocol must be tcp|udp\n"); return; }
		struct svc_key key = { .ip = ip, .port = (unsigned short)port, .proto = (unsigned char)proto };
		if (!strcmp(action, "add")) {
			if (nf != 5) { ctl_reply("ERR service add requires role (server|client|both|one-way)\n"); return; }
			unsigned role = !strcmp(role_text, "server") ? SVC_SERVER :
			                (!strcmp(role_text, "client") ? SVC_CLIENT :
			                (!strcmp(role_text, "both") ? (SVC_SERVER | SVC_CLIENT) :
			                (!strcmp(role_text, "one-way") ? SVC_ONE_WAY : 0)));
			if (!role) { ctl_reply("ERR service role must be server|client|both|one-way\n"); return; }
			if (set_service(candidate_services, &key, role)) { ctl_reply("ERR too many services\n"); return; }
			ctl_reply("OK candidate changed\n"); return;
		}
		if (!strcmp(action, "delete") && nf == 4) {
			if (delete_service(candidate_services, &key)) { ctl_reply("ERR service not in candidate\n"); return; }
			ctl_reply("OK candidate changed\n"); return;
		}
		ctl_reply(!strcmp(action, "delete") ? "ERR service delete takes no role\n"
		                                    : "ERR service action must be add|delete\n");
		return;
	}
	/* Runtime dynamic blocklist ACL (MikroTik address-list / Palo Alto EDL / RFC 8782 DOTS-style
	 * L7-to-XDP mitigation hook): operates directly on the operational `blocked` map without
	 * touching the configuration datastore (RFC 8342 operational state separation). */
	if (!strncmp(line, "BLOCK-IPV4 ", 11)) { change_ingress_block(line + 11, 1); return; }
	if (!strncmp(line, "UNBLOCK-IPV4 ", 13)) { change_ingress_block(line + 13, 0); return; }
	if (!strncmp(line, "BLOCK-IPV6 ", 11)) { change_ipv6_block(line + 11, 1); return; }
	if (!strncmp(line, "UNBLOCK-IPV6 ", 13)) { change_ipv6_block(line + 13, 0); return; }
	if (!strncmp(line, "BLOCK-MULTI ", 12)) { change_acl(line + 12, 1, 0); return; }
	if (!strncmp(line, "UNBLOCK-MULTI ", 14)) { change_acl(line + 14, 0, 0); return; }
	if (!strncmp(line, "BLOCK ", 6)) {
		source_block_command(line + 6, 1); return;
	}
	if (!strncmp(line, "UNBLOCK ", 8)) {
		source_block_command(line + 8, 0); return;
	}
	if (!strcmp(line, "DISCARD")) {
		/* RFC 6241 §8.3.4.2 <discard-changes>: revert uncommitted candidate to running. */
		*candidate_cfg = *running_cfg;
		memcpy(candidate_services, running_services, sizeof(candidate_services));
		candidate_base_rev = revision;
		candidate_label[0] = '\0';
		candidate_generation++;
		audit("discard", "accepted");
		ctl_reply("OK candidate discarded\n"); return;
	}
	if (!strcmp(line, "VALIDATE") || !strncmp(line, "VALIDATE ", 9)) {
		const int guarded = line[8] != '\0';
		if (guarded) {
			char generation[32], tail;
			__u64 expected;
			if (sscanf(line + 9, "IF %31s %c", generation, &tail) != 1 ||
			    parse_u64_decimal(generation, 0, UINT64_MAX, &expected)) {
				ctl_reply("ERR expected VALIDATE IF generation\n"); return;
			}
			if (expected != candidate_generation) {
				audit("validate", "candidate-changed");
				ctl_reply("ERR candidate_changed\n"); return;
			}
		}
		if (validate_config(candidate_cfg, why, sizeof(why))) {
			audit("validate", "rejected"); snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c);
		} else {
			audit("validate", "accepted");
			if (guarded) {
				snprintf(c, sizeof(c), "OK valid generation=%llu\n", (unsigned long long)candidate_generation);
				ctl_reply(c);
			} else ctl_reply("OK valid\n");
		}
		return;
	}
	if (!strcmp(line, "COMMIT") || !strncmp(line, "COMMIT ", 7)) {
		int mode_only = !strncmp(line, "COMMIT MODE ", 12);
		int enforce = 0, direct_mode = 0;
		char *lbl_pos = strstr(line, " LABEL ");
		char req_label[LAPIS_LABEL_MAX] = "";
		if (lbl_pos) {
			sanitize_rev_label(lbl_pos + 7, req_label, sizeof(req_label));
			*lbl_pos = '\0';
		}
		__u32 seconds = 0;
		__u64 expected = 0;
		char sec_s[32], gen_s[32], tail;
		int conditional = 0, valid_syntax = 0;
		if (mode_only) {
			char mode_arg[8];
			const char *requested = line + 12;
			if (sscanf(requested, "%7s IF %31s %c", mode_arg, gen_s, &tail) == 2) {
				direct_mode = conditional = 1;
				requested = mode_arg;
				if (!console_mode_allowed() || !ctl_operation[0]) {
					ctl_reply("ERR direct mode switching requires the authorized out-of-band console\n"); return;
				}
				if (parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected)) {
					ctl_reply("ERR invalid mode switch generation\n"); return;
				}
			}
			enforce = !strcmp(requested, "enforce");
			if (lbl_pos || (!enforce && strcmp(requested, "observe"))) {
				ctl_reply("ERR expected COMMIT MODE observe|enforce [IF generation]\n"); return;
			}
			if (!g_xdp_attached) {
				ctl_reply("ERR Attach an XDP interface in Network → XDP Attachment first.\n"); return;
			}
			valid_syntax = 1;
			seconds = 15;
		} else if (!strcmp(line, "COMMIT")) {
			valid_syntax = 1;
		} else if (sscanf(line, "COMMIT %31s IF %31s %c", sec_s, gen_s, &tail) == 2) {
			conditional = 1;
			valid_syntax = !parse_u32_decimal(sec_s, 0, UINT32_MAX, &seconds) &&
			               !parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected);
		} else if (sscanf(line, "COMMIT %31s %c", sec_s, &tail) == 1) {
			valid_syntax = !parse_u32_decimal(sec_s, 0, UINT32_MAX, &seconds);
		}
		if (!valid_syntax) { ctl_reply("ERR expected COMMIT [seconds [IF generation]] [LABEL text]\n"); return; }
		if (conditional && expected != candidate_generation) { ctl_reply("ERR draft changed; reload review\n"); return; }
		if (confirm_pending) { ctl_reply("ERR confirm or rollback the pending commit first\n"); return; }
		if (!direct_mode && remote_confirmation_required() && !confirm_probe_enabled()) {
			ctl_reply("ERR configure the TCP confirmation probe or commit from the local root CLI\n"); return;
		}
		struct lapis_cfg mode_cfg;
		const struct lapis_cfg *proposed = candidate_cfg;
		if (mode_only) {
			if (candidate_policy_dirty()) {
				ctl_reply("ERR Staged changes exist in Commit. Apply or discard them first.\n"); return;
			}
			if (!!(running_cfg->flags & F_ENFORCE) == enforce) {
				ctl_reply("OK unchanged\n"); return;
			}
			mode_cfg = *running_cfg;
			if (enforce) mode_cfg.flags |= F_ENFORCE;
			else mode_cfg.flags &= ~F_ENFORCE;
			proposed = &mode_cfg;
		}
		if (seconds == 0) seconds = LAPIS_CTL_DEFAULT_CONFIRM_S;
		if (seconds > 3600) { ctl_reply("ERR confirmation timeout must be <= 3600\n"); return; }
		if (validate_config(proposed, why, sizeof(why))) {
			audit("commit", "rejected"); snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return;
		}
		if (g_xdp_attached && runtime_ready(why, sizeof(why), NULL)) {
			audit("commit", "runtime-degraded"); snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return;
		}
		*rollback_cfg = *running_cfg;
		memcpy(rollback_services, running_services, sizeof(rollback_services));
		rollback_rev = revision;
		rollback_gen = bundle_gen;
		rollback_parent_rev = running_parent_rev;
		snprintf(rollback_tree_id, sizeof(rollback_tree_id), "%s",
		         running_tree_id[0] ? running_tree_id : "1");
		snprintf(rollback_label, sizeof(rollback_label), "%s", running_label);
		const char *label = req_label[0] ? req_label : candidate_label;

		/* A mode switch publishes a new bundle under the existing policy revision. */
		trial_history = mode_only ? HISTORY_SKIP : HISTORY_SAVE;
		int pure_checkout = (!mode_only && candidate_base_rev && candidate_base_rev != revision &&
		                     !label[0] &&
		                     cfg_matches_saved_rev(candidate_base_rev, candidate_cfg, candidate_services));
		if (pure_checkout) {
			char tpath[PATH_MAX];
			struct rev_meta target_meta;
			memset(&target_meta, 0, sizeof(target_meta));
			static struct lapis_cfg tmp_cfg;
			static struct ctl_svc tmp_svcs[LAPIS_CTL_MAX_SERVICES];
			tmp_cfg = *candidate_cfg;
			tmp_cfg.acl_count = 0;
			memset(tmp_svcs, 0, sizeof(tmp_svcs));
			__u64 f_rev = 0; int present = 0;
			if (!history_file(tpath, sizeof(tpath), (unsigned long long)candidate_base_rev) &&
			    !load_config_file(tpath, &tmp_cfg, tmp_svcs, &f_rev, &target_meta, &present) && present) {
				revision = candidate_base_rev;
				running_parent_rev = target_meta.parent_rev;
				snprintf(running_tree_id, sizeof(running_tree_id), "%.31s", target_meta.tree_id);
				snprintf(running_label, sizeof(running_label), "%s", target_meta.label);
				trial_history = HISTORY_ENSURE;
			} else {
				pure_checkout = 0;
			}
		}
		if (!pure_checkout && !mode_only) {
			__u64 next_rev = next_history_rev(rollback_rev + 1);
			if (next_rev <= rollback_rev) {
				audit("commit", "cannot allocate a history revision");
				ctl_reply("ERR cannot allocate a history revision\n");
				return;
			}
			if (!async_commits && config_path[0] && !history_has_snapshot(rollback_rev)) {
				struct rev_meta rmeta = {
					.rev = rollback_rev,
					.parent_rev = rollback_parent_rev, .bundle_gen = rollback_gen,
				};
				snprintf(rmeta.tree_id, sizeof(rmeta.tree_id), "%s", rollback_tree_id);
				snprintf(rmeta.label, sizeof(rmeta.label), "%s", rollback_label);
				(void)save_history_snapshot(rollback_cfg, rollback_services, rollback_rev, &rmeta);
			}
			__u64 parent_rev = candidate_base_rev ? candidate_base_rev : rollback_rev;
			char parent_tree[LAPIS_TREE_ID_MAX];
			snprintf(parent_tree, sizeof(parent_tree), "%s", rollback_tree_id);
			if (parent_rev != rollback_rev && config_path[0]) {
				char ppath[PATH_MAX];
				struct rev_meta pmeta;
				memset(&pmeta, 0, sizeof(pmeta));
				static struct lapis_cfg tmp_cfg;
				static struct ctl_svc tmp_svcs[LAPIS_CTL_MAX_SERVICES];
				tmp_cfg = *running_cfg;
				tmp_cfg.acl_count = 0;
				memset(tmp_svcs, 0, sizeof(tmp_svcs));
				__u64 f_rev = 0; int present = 0;
				if (!history_file(ppath, sizeof(ppath), (unsigned long long)parent_rev) &&
				    !load_config_file(ppath, &tmp_cfg, tmp_svcs, &f_rev, &pmeta, &present) && present) {
					snprintf(parent_tree, sizeof(parent_tree), "%.31s", pmeta.tree_id);
				} else {
					parent_rev = rollback_rev;
				}
			}
			struct rev_meta entries[LAPIS_HISTORY_MAX];
			int n_hist = load_history_entries(entries, LAPIS_HISTORY_MAX);
			char new_tree[LAPIS_TREE_ID_MAX];
			compute_next_tree_id(entries, n_hist, parent_tree, parent_rev, new_tree, sizeof(new_tree));
			revision = next_rev;
			running_parent_rev = parent_rev;
			snprintf(running_tree_id, sizeof(running_tree_id), "%.31s", new_tree);
			snprintf(running_label, sizeof(running_label), "%s", label);
		}
		struct rev_meta meta = {.rev = revision, .parent_rev = running_parent_rev};
		snprintf(meta.tree_id, sizeof(meta.tree_id), "%s", running_tree_id);
		snprintf(meta.label, sizeof(meta.label), "%s", running_label);
		if (async_commits) {
			enum trial_history history = trial_history;
			/* Metadata above describes the proposed revision. Keep GET running
			 * truthful while the worker prepares its recoverable journal. */
			revision = rollback_rev;
			running_parent_rev = rollback_parent_rev;
			snprintf(running_tree_id, sizeof(running_tree_id), "%s", rollback_tree_id);
			snprintf(running_label, sizeof(running_label), "%s", rollback_label);
			trial_history = HISTORY_SAVE;
			commit_preparation.error = NULL;
			if (begin_commit_generation(proposed, &meta, history)) {
				commit_preparation.error = "failed";
				audit("commit", "preparation-start-failed");
				ctl_reply("ERR commit preparation could not start\n"); return;
			}
			commit_preparation.pending = 1;
			commit_preparation.cancelled = 0;
			commit_preparation.direct_mode = direct_mode;
			commit_preparation.history = history;
			commit_preparation.flags = proposed->flags;
			commit_preparation.meta = meta;
			commit_preparation.seconds = seconds;
			commit_preparation.started_ns = mono_ns();
			commit_preparation.draft_generation = ++candidate_generation;
			commit_preparation.base_generation = bundle_gen;
			commit_preparation.peer_valid = ctl_peer_valid;
			commit_preparation.uid = ctl_peer_uid;
			commit_preparation.pid = ctl_peer_pid;
			snprintf(commit_preparation.actor, sizeof(commit_preparation.actor), "%s", ctl_peer_actor);
			snprintf(commit_preparation.operation, sizeof(commit_preparation.operation), "%s", ctl_operation);
			audit("commit", "preparing");
			if (mode_only) {
				snprintf(c, sizeof(c), "OK preparing-commit generation=%llu\n",
				         (unsigned long long)(candidate_generation + 1));
				ctl_reply(c);
			} else ctl_reply("OK preparing-commit\n");
			return;
		}
		struct lapis_admin_tx trial;
		const char *failure = NULL;
		if (stage_generation(proposed, candidate_services, &meta, &trial)) {
			failure = "bundle staging failed";
		} else {
			failure = activate_commit_trial(&trial, seconds, 0);
		}
		if (failure) {
			revision = rollback_rev;
			running_parent_rev = rollback_parent_rev;
			snprintf(running_tree_id, sizeof(running_tree_id), "%s", rollback_tree_id);
			snprintf(running_label, sizeof(running_label), "%s", rollback_label);
			trial_history = HISTORY_SAVE;
			audit("commit", failure);
			snprintf(c, sizeof(c), "ERR %s\n", failure);
			ctl_reply(c);
			return;
		}
		bundle_gen = trial.gen_id;
		memcpy(trial_operation, ctl_operation, sizeof(trial_operation));
		confirmation_operation[0] = 0;
		*running_cfg = *proposed;
		if (mode_only) candidate_cfg->flags = proposed->flags;
		memcpy(running_services, candidate_services, sizeof(running_services));
		sync_tcp_observer_scope();
		candidate_base_rev = revision;
		candidate_label[0] = '\0';
		candidate_generation++;
		confirm_deadline = (double)trial.deadline_boot_ns / L_NS;
		confirm_pending = 1;
		audit("commit", "accepted");
		if (mode_only) {
			snprintf(c, sizeof(c), "OK committed-confirmed generation=%llu\n",
			         (unsigned long long)candidate_generation);
			ctl_reply(c);
		} else ctl_reply("OK committed-confirmed\n");
		return;
	}
	if (!strcmp(line, "CANCEL-COMMIT")) {
		if (!commit_preparation.pending) { ctl_reply("ERR no commit preparation pending\n"); return; }
		commit_preparation.cancelled = 1;
		audit("commit", "cancellation-requested");
		ctl_reply("OK commit cancellation requested\n"); return;
	}
	if (!strcmp(line, "CONFIRM")) {
		if (!confirm_pending) { ctl_reply("ERR no pending confirmed commit\n"); return; }
		struct lapis_tx_ctrl tx;
		struct lapis_admin_tx req = {.tx_id = bundle_gen};
		if (generation_status(&tx) || tx.tx_id != req.tx_id) {
			ctl_reply("ERR transaction status unavailable\n"); return;
		}
		if (tx.state == TX_PENDING && attachment_ready(why, sizeof(why), NULL)) {
			snprintf(c, sizeof(c), "ERR %.500s\n", why); ctl_reply(c); return;
		}
		if (tx.state == TX_PENDING && remote_confirmation_required() && !confirm_probe_verified(tx.tx_id)) {
			ctl_reply("ERR a fresh TCP confirmation probe is required\n");
			return;
		}
		if (tx.state != TX_CONFIRMED) {
			int rc = generation_command(ADMIN_CONFIRM_TX, &req);
			if (rc) {
				if (rc == -ESTALE) (void)sync_pending_trial();
				ctl_reply(rc == -ESTALE ? "ERR no pending confirmed commit\n" : "ERR confirmation failed\n");
				return;
			}
		}
		if (!confirmation_operation[0]) memcpy(confirmation_operation, ctl_operation, sizeof(confirmation_operation));
		int saved = finish_confirmation();
		if (saved < 0) {
			audit("confirm", "persist-failed");
			ctl_reply(ctl_operation[0] ? "OK confirmed persistence=pending\n" :
			          "ERR kernel confirmed; persistence pending\n");
			return;
		}
		audit("confirm", saved ? "saving" : "accepted");
		ctl_reply(saved ? "OK confirmed persistence=pending\n" : "OK confirmed\n"); return;
	}
	if (!strcmp(line, "ROLLBACK")) {
		if (manual_rollback) { ctl_reply("ERR rollback recovery already in progress\n"); return; }
		if (!confirm_pending) { ctl_reply("ERR no pending confirmed commit\n"); return; }
		struct lapis_admin_tx req = {.tx_id = bundle_gen};
		int rc = generation_command(ADMIN_EXPIRE_TX, &req);
		if (rc && rc != -ESTALE) { ctl_reply("ERR rollback activation failed\n"); return; }
		struct lapis_tx_ctrl tx;
		int expired = !rc;
		if (!expired && !generation_status(&tx))
			expired = tx.tx_id == req.tx_id && tx.state == TX_EXPIRED && tx.fallback_gen_id == rollback_gen;
		if (expired && !manual_rollback) {
			manual_rollback = 1;
			memcpy(rollback_operation, ctl_operation, sizeof(rollback_operation));
		}
		if (sync_pending_trial()) {
			if (!expired) { ctl_reply("ERR rollback status unavailable\n"); return; }
			audit("rollback", "restoring");
			ctl_reply(ctl_operation[0] ? "OK rolled-back recovery=pending\n" :
			          "ERR rollback service map update failed\n");
			return;
		}
		if (bundle_gen == req.tx_id) { ctl_reply("ERR commit already confirmed\n"); return; }
		ctl_reply("OK rolled back\n"); return;
	}
	ctl_reply("ERR unknown command\n");
}

static const char *activate_commit_trial(struct lapis_admin_tx *trial, __u32 seconds, int direct_mode)
{
	char why[512];
	if (reconcile_services(candidate_services)) {
		restore_running_services(); return "service map update failed";
	}
	if (attachment_ready(why, sizeof(why), NULL)) {
		restore_running_services(); return "XDP attachment pair unavailable";
	}
	trial->deadline_boot_ns = boot_ns() + (__u64)seconds * L_NS;
	if (generation_command(ADMIN_ARM_TX, trial)) {
		restore_running_services(); return "bundle activation failed";
	}
	/* W4-05: arm confirmation probe with the candidate's management source IP
	 * (running_cfg is not updated until after activate_commit_trial succeeds). */
	if (!direct_mode && g_xdp_attached && confirm_probe_start(trial->tx_id, trial->deadline_boot_ns, g_ifs[0], candidate_cfg->mgmt.src)) {
		int rc = generation_command(ADMIN_EXPIRE_TX, trial);
		if (rc && rc != -ESTALE) control_fault = 1;
		restore_running_services(); return "TCP confirmation probe could not start (check listener and operator allowlist)";
	}
	return NULL;
}

static void audit_commit_completion(const char *result)
{
	int saved_valid = ctl_peer_valid;
	uid_t saved_uid = ctl_peer_uid;
	pid_t saved_pid = ctl_peer_pid;
	char saved_actor[64], saved_operation[33];
	memcpy(saved_operation, ctl_operation, sizeof(saved_operation));
	snprintf(saved_actor, sizeof(saved_actor), "%s", ctl_peer_actor);
	ctl_peer_valid = commit_preparation.peer_valid;
	ctl_peer_uid = commit_preparation.uid;
	ctl_peer_pid = commit_preparation.pid;
	snprintf(ctl_peer_actor, sizeof(ctl_peer_actor), "%s", commit_preparation.actor);
	memcpy(ctl_operation, commit_preparation.operation, sizeof(ctl_operation));
	audit("commit", result);
	memcpy(ctl_operation, saved_operation, sizeof(ctl_operation));
	ctl_peer_valid = saved_valid;
	ctl_peer_uid = saved_uid;
	ctl_peer_pid = saved_pid;
	snprintf(ctl_peer_actor, sizeof(ctl_peer_actor), "%s", saved_actor);
}

void sync_pending_commit(void)
{
	if (!commit_preparation.pending) return;
	if (mono_ns() - commit_preparation.started_ns >= 60 * L_NS) {
		commit_preparation.cancelled = 1;
		commit_preparation.error = "timeout";
	}
	int rc = poll_commit_generation();
	if (rc == 1) return;
	commit_preparation.pending = 0;
	if (commit_preparation.cancelled) {
		if (!commit_preparation.error) commit_preparation.error = "cancelled";
		audit_commit_completion(commit_preparation.error); return;
	}
	char why[512];
	struct lapis_admin_tx trial;
	const char *failure = rc ? "journal-write-failed" : NULL;
	if (!failure && (candidate_generation != commit_preparation.draft_generation ||
	    bundle_gen != commit_preparation.base_generation || confirm_pending)) failure = "stale";
	if (!failure && (!logger_audit_ready() || (g_xdp_attached && runtime_ready(why, sizeof(why), NULL))))
		failure = "runtime-unavailable";
	if (!failure && publish_commit_generation(&commit_preparation.meta, &trial)) failure = "staging-failed";
	if (!failure) failure = activate_commit_trial(&trial, commit_preparation.seconds, commit_preparation.direct_mode);
	if (failure) {
		commit_preparation.error = "failed";
		audit_commit_completion(failure); return;
	}
	const struct rev_meta *meta = &commit_preparation.meta;
	revision = meta->rev;
	running_parent_rev = meta->parent_rev;
	snprintf(running_tree_id, sizeof(running_tree_id), "%s", meta->tree_id);
	snprintf(running_label, sizeof(running_label), "%s", meta->label);
	trial_history = commit_preparation.history;
	bundle_gen = trial.gen_id;
	memcpy(trial_operation, commit_preparation.operation, sizeof(trial_operation));
	confirmation_operation[0] = 0;
	if (trial_history == HISTORY_SKIP) candidate_cfg->flags = commit_preparation.flags;
	*running_cfg = *candidate_cfg;
	memcpy(running_services, candidate_services, sizeof(running_services));
	sync_tcp_observer_scope();
	candidate_base_rev = revision;
	candidate_label[0] = '\0';
	candidate_generation++;
	confirm_deadline = (double)trial.deadline_boot_ns / L_NS;
	confirm_pending = 1;
	commit_preparation.error = NULL;
	if (commit_preparation.direct_mode) {
		struct lapis_admin_tx req = {.tx_id = bundle_gen};
		if (generation_command(ADMIN_CONFIRM_TX, &req)) {
			commit_preparation.error = "failed";
			int rc = generation_command(ADMIN_EXPIRE_TX, &req);
			if ((!rc || rc == -ESTALE) && !sync_pending_trial()) {
				audit_commit_completion("mode-confirmation-failed");
				return;
			}
			control_fault = 1;
			audit_commit_completion("mode-recovery-failed");
			return;
		}
	}
	audit_commit_completion("accepted");
	if (commit_preparation.direct_mode) (void)finish_confirmation();
}

static int finish_confirmation(void)
{
	/* The terminal kernel decision has no confirmation timeout. */
	confirm_deadline = 0;
	confirm_probe_stop();
	int saved = persist_confirmed_generation(trial_history);
	if (saved) return saved;
	confirm_pending = 0;
	trial_history = HISTORY_SAVE;
	candidate_base_rev = revision;
	candidate_generation++;
	audit_associated(trial_operation, "commit", "saved");
	audit_associated(confirmation_operation, "confirm", "saved");
	trial_operation[0] = confirmation_operation[0] = 0;
	return 0;
}

int sync_pending_trial(void)
{
	if (!confirm_pending) return 0;
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx) || tx.tx_id != bundle_gen) return -1;
	if (tx.state == TX_CONFIRMED) return finish_confirmation() < 0 ? -1 : 0;
	if (tx.state == TX_PENDING) {
		if (boot_ns() < tx.deadline_boot_ns) return 0;
		struct lapis_admin_tx req = {.tx_id = tx.tx_id};
		int rc = generation_command(ADMIN_EXPIRE_TX, &req);
		if ((rc && rc != -ESTALE) || generation_status(&tx)) return -1;
		if (tx.state == TX_CONFIRMED) return finish_confirmation() < 0 ? -1 : 0;
	}
	if (tx.state != TX_EXPIRED || tx.fallback_gen_id != rollback_gen) return -1;
	confirm_deadline = 0;
	confirm_probe_stop();
	if (reconcile_services(rollback_services)) return -1;
	*running_cfg = *rollback_cfg; *candidate_cfg = *rollback_cfg;
	memcpy(candidate_services, rollback_services, sizeof(candidate_services));
	memcpy(running_services, rollback_services, sizeof(running_services));
	sync_tcp_observer_scope();
	revision = rollback_rev;
	running_parent_rev = rollback_parent_rev;
	bundle_gen = rollback_gen;
	candidate_base_rev = rollback_rev;
	snprintf(running_tree_id, sizeof(running_tree_id), "%s", rollback_tree_id[0] ? rollback_tree_id : "1");
	snprintf(running_label, sizeof(running_label), "%s", rollback_label);
	candidate_label[0] = '\0';
	trial_history = HISTORY_SAVE;
	confirm_pending = 0;
	candidate_generation++;
	if (manual_rollback) {
		if (rollback_operation[0]) audit_associated(rollback_operation, "rollback", "restored");
		else audit("rollback", "restored");
	} else audit("auto-rollback", "accepted");
	manual_rollback = 0;
	rollback_operation[0] = 0;
	audit_associated(trial_operation, "commit", "rolled-back");
	trial_operation[0] = confirmation_operation[0] = 0;
	return 0;
}

/* Stage a whole form in one daemon command. The main loop cannot process
 * another request until the batch is accepted or the draft is restored. */
static void ctl_command_body(char *line);

static int operation_hex(const char *token)
{
	return strlen(token) == 32 && strspn(token, "0123456789abcdef") == 32;
}

void ctl_command(char *line)
{
	if (!strncmp(line, "@actor=", 7)) {
		char *sp = strchr(line + 7, ' ');
		if (!sp || !sp[1]) {
			ctl_reply("ERR invalid actor prefix\n");
			return;
		}
		*sp = '\0';
		sanitize_actor_name(line + 7, ctl_peer_actor, sizeof(ctl_peer_actor));
		if (!ctl_peer_actor[0]) {
			ctl_reply("ERR invalid actor prefix\n");
			return;
		}
		line = sp + 1;
		while (*line == ' ') line++;
	}
	if (!strncmp(line, "WITH ", 5)) {
		char *rest = line + 5;
		const char *instance = strsep(&rest, " ");
		const char *operation = rest ? strsep(&rest, " ") : "";
		if (!rest || !*rest || !operation_hex(instance) || !operation_hex(operation)) {
			ctl_reply("ERR bad operation envelope\n");
			return;
		}
		if (strcmp(instance, daemon_instance)) {
			ctl_reply("ERR daemon instance changed\n");
			return;
		}
		if (*rest == '@' || !strncmp(rest, "WITH ", 5) || !strncmp(rest, "ACTOR ", 6)) {
			ctl_reply("ERR unsupported operation envelope\n");
			return;
		}
		memcpy(ctl_operation, operation, sizeof(ctl_operation));
		ctl_command_body(rest);
		ctl_operation[0] = 0;
		return;
	}
	ctl_command_body(line);
}

static void ctl_command_body(char *line)
{
	if (ctl_peer_valid && ctl_peer_uid != 0 && !strcmp(line, "DETACH")) {
		audit("control-access", "denied");
		ctl_reply("ERR root privileges required\n");
		return;
	}
	/* Cancellation must win over a ready worker whose result was not yet
	 * activated. Other requests may collect completion before dispatch. */
	if (strncmp(line, "CANCEL-COMMIT", 13)) sync_pending_commit();
	if (commit_preparation.pending && (!strncmp(line, "SET ", 4) || !strncmp(line, "STAGE ", 6) ||
	    !strncmp(line, "COMMIT", 6) || !strncmp(line, "ATTACH", 6) || !strcmp(line, "DETACH") ||
	    !strncmp(line, "DELETE-REVISION ", 16) || !strncmp(line, "DISCARD", 7))) {
		ctl_reply("ERR commit preparation pending; cancel or wait\n"); return;
	}
	if (confirmation_writer_pending()) (void)sync_pending_trial();
	if (confirmation_writer_pending() && (!strncmp(line, "SET ", 4) || !strncmp(line, "STAGE ", 6) ||
	    !strncmp(line, "COMMIT", 6) || !strncmp(line, "ATTACH ", 7) ||
	    !strncmp(line, "DELETE-REVISION ", 16) || !strncmp(line, "DISCARD", 7))) {
		ctl_reply("ERR configuration persistence pending; reload after saving\n");
		return;
	}
	/* Keep recovery and read-only inspection available when disk I/O stalls.
	 * New policy changes require audit capacity, with eight records reserved
	 * for lifecycle and emergency operations. */
	if (!logger_audit_ready() && ( !strncmp(line, "SET ", 4) || !strncmp(line, "STAGE ", 6) ||
	    !strncmp(line, "COMMIT", 6) ||
	    !strncmp(line, "ATTACH ", 7) || !strncmp(line, "DELETE-REVISION ", 16) ||
	    (!strcmp(line, "VALIDATE") || !strncmp(line, "VALIDATE ", 9)))) {
		ctl_reply("ERR audit logging unavailable; policy change deferred\n");
		return;
	}
	int batch = !strncmp(line, "STAGE ", 6);
	if (!batch && strncmp(line, "SET ", 4)) {
		char verb[16], gen_s[32], tail;
		__u64 expected = 0;
		if (sscanf(line, "%15s IF %31s %c", verb, gen_s, &tail) == 2 &&
		    (!strcmp(verb, "CONFIRM") || !strcmp(verb, "ROLLBACK") || !strcmp(verb, "DISCARD") || !strcmp(verb, "CANCEL-COMMIT"))) {
			if (parse_u64_decimal(gen_s, 0, UINT64_MAX, &expected) || expected != candidate_generation) {
				ctl_reply("ERR draft or trial changed; reload review\n"); return;
			}
			ctl_dispatch(verb);
			return;
		}
		ctl_dispatch(line);
		return;
	}
	char *commands = line;
	if (batch) {
		const char *sp = strchr(line + 6, ' ');
		size_t glen = sp ? (size_t)(sp - (line + 6)) : 0;
		char gen_s[32];
		__u64 generation = 0;
		if (!sp || !sp[1] || !glen || glen >= sizeof(gen_s)) {
			ctl_reply("ERR expected STAGE generation commands\n"); return;
		}
		memcpy(gen_s, line + 6, glen);
		gen_s[glen] = '\0';
		if (parse_u64_decimal(gen_s, 0, UINT64_MAX, &generation)) {
			ctl_reply("ERR expected STAGE generation commands\n"); return;
		}
		if (generation != candidate_generation) {
			ctl_reply("ERR draft changed; reload the current values\n"); return;
		}
		commands = (char *)(sp + 1);
	}
	struct lapis_cfg previous = *candidate_cfg;
	struct ctl_svc previous_services[LAPIS_CTL_MAX_SERVICES];
	__u64 prev_base_rev = candidate_base_rev;
	char prev_label[LAPIS_LABEL_MAX] = "";
	if (batch) {
		memcpy(previous_services, candidate_services, sizeof(previous_services));
		snprintf(prev_label, sizeof(prev_label), "%s", candidate_label);
	}
	char reply[LAPIS_CTL_MAX_LINE];
	char *cmd;
	while ((cmd = batch ? strsep(&commands, "|") : commands)) {
		captured_reply = reply;
		if (!strncmp(cmd, "SET ", 4)) ctl_dispatch(cmd);
		else ctl_reply("ERR only SET commands can be staged\n");
		captured_reply = NULL;
		if (strncmp(reply, "OK ", 3)) {
			if (batch) {
				*candidate_cfg = previous;
				memcpy(candidate_services, previous_services, sizeof(previous_services));
				candidate_base_rev = prev_base_rev;
				snprintf(candidate_label, sizeof(candidate_label), "%s", prev_label);
			}
			ctl_reply(reply);
			return;
		}
		if (!batch) break;
	}
	if (batch) {
		char why[LAPIS_CTL_MAX_LINE];
		if (validate_config(candidate_cfg, why, sizeof(why))) {
			*candidate_cfg = previous;
			memcpy(candidate_services, previous_services, sizeof(candidate_services));
			candidate_base_rev = prev_base_rev;
			snprintf(candidate_label, sizeof(candidate_label), "%s", prev_label);
			snprintf(reply, sizeof(reply), "ERR %.500s\n", why);
			ctl_reply(reply);
			return;
		}
	}
	candidate_generation++;
	if (batch)
		snprintf(reply, sizeof(reply), "OK generation=%llu\n", (unsigned long long)candidate_generation);
	ctl_reply(reply);
}

static int same_inode(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

void control_close(void)
{
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++) {
		if (ctl_peers[i].active) close(ctl_peers[i].fd);
		ctl_peers[i].active = 0;
	}
	if (ctl_fd >= 0) {
		struct stat current;
		if (!lstat(ctl_socket_path, &current) && same_inode(&current, &ctl_socket_stat))
			unlink(ctl_socket_path);
		close(ctl_fd);
		ctl_fd = -1;
	}
	if (ctl_lock_fd >= 0) {
		close(ctl_lock_fd);
		ctl_lock_fd = -1;
	}
}

int control_claim(void)
{
	if (ensure_parent_dir(ctl_socket_path, 0755)) return -1;
	/* Keep the lock file across restarts so concurrent starts lock the same inode. */
	char lock_path[sizeof(ctl_socket_path) + sizeof(".lock")];
	snprintf(lock_path, sizeof(lock_path), "%s.lock", ctl_socket_path);
	ctl_lock_fd = open(lock_path, O_CREAT | O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
	if (ctl_lock_fd < 0) return -1;
	struct stat lock_stat;
	if (fstat(ctl_lock_fd, &lock_stat)) return -1;
	if (!S_ISREG(lock_stat.st_mode) || lock_stat.st_uid != geteuid()) {
		errno = EACCES;
		return -1;
	}
	if (flock(ctl_lock_fd, LOCK_EX | LOCK_NB)) {
		if (errno == EWOULDBLOCK) errno = EADDRINUSE;
		return -1;
	}

	struct stat old;
	if (lstat(ctl_socket_path, &old)) return errno == ENOENT ? 0 : -1;
	if (!S_ISSOCK(old.st_mode) || old.st_uid != geteuid()) {
		errno = EEXIST;
		return -1;
	}
	/* An older daemon may be listening without a lock file. */
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	strcpy(addr.sun_path, ctl_socket_path);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) return -1;
	int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	int saved = rc == 0 ? EADDRINUSE : errno;
	close(fd);
	if (saved == ENOENT) return 0;
	if (saved != ECONNREFUSED) {
		errno = saved == EAGAIN ? EADDRINUSE : saved;
		return -1;
	}
	struct stat current;
	if (lstat(ctl_socket_path, &current)) return errno == ENOENT ? 0 : -1;
	if (!same_inode(&old, &current)) {
		errno = EADDRINUSE;
		return -1;
	}
	return unlink(ctl_socket_path);
}

int control_open(void)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	strcpy(addr.sun_path, ctl_socket_path);
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0) return -1;
	/* Set umask before bind so the socket inode is created with 0600 immediately,
	 * closing the TOCTOU window between bind() and chmod().  Restore afterwards.
	 * Reference: POSIX.1-2017 §sys/stat.h umask(), Saltzer & Schroeder 1975 §TOCTOU. */
	mode_t old_umask = umask(0177);
	int bind_rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
	int saved = errno;
	umask(old_umask);
	if (bind_rc) {
		close(fd);
		errno = saved;
		return -1;
	}
	struct stat bound;
	if (lstat(ctl_socket_path, &bound)) {
		saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	if ((webui_uid && (chown(ctl_socket_path, 0, webui_gid) || chmod(ctl_socket_path, 0660))) ||
	    listen(fd, LAPIS_CONTROL_PEERS * 2)) {
		saved = errno;
		struct stat current;
		if (!lstat(ctl_socket_path, &current) && same_inode(&current, &bound))
			unlink(ctl_socket_path);
		close(fd);
		errno = saved;
		return -1;
	}
	if (ctl_fd >= 0) close(ctl_fd);
	ctl_fd = fd;
	ctl_socket_stat = bound;
	return 0;
}

void ctl_close_client(void)
{
	if (ctl_client >= 0) close(ctl_client);
	ctl_client = -1;
	ctl_peer_valid = 0;
	ctl_peer_actor[0] = '\0';
}

nfds_t control_poll_fds(struct pollfd *fds)
{
	nfds_t count = 0;
	if (ctl_fd >= 0) fds[count++] = (struct pollfd){.fd = ctl_fd, .events = POLLIN};
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++)
		if (ctl_peers[i].active)
			fds[count++] = (struct pollfd){.fd = ctl_peers[i].fd, .events = POLLIN};
	return count;
}

static void accept_control_peers(double now)
{
	for (unsigned i = 0; ctl_fd >= 0 && i < LAPIS_CONTROL_PEERS; i++) {
		int fd = accept4(ctl_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
		if (fd < 0) return;
		struct ucred creds = {};
		socklen_t length = sizeof(creds);
		if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &creds, &length) ||
		    (creds.uid != 0 && creds.uid != webui_uid)) {
			ctl_peer_uid = creds.uid;
			ctl_peer_pid = creds.pid;
			ctl_peer_valid = 1;
			audit("control-access", "denied");
			ctl_peer_valid = 0;
			close(fd);
			continue;
		}
		/* Keep two slots available for root even when the WebUI is busy. */
		unsigned slots = creds.uid ? LAPIS_CONTROL_PEERS - 2 : LAPIS_CONTROL_PEERS;
		while (slots > 0 && ctl_peers[slots - 1].active) slots--;
		if (!slots) {
			close(fd);
			continue;
		}
		ctl_peers[slots - 1] = (struct ctl_peer){
			.active = 1, .fd = fd, .uid = creds.uid, .pid = creds.pid,
			.deadline = now + LAPIS_CTL_CLIENT_IDLE_S,
		};
	}
}

static char *control_line(struct ctl_peer *peer)
{
	return memchr(peer->input, '\n', peer->used);
}

int control_buffered(void)
{
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++)
		if (ctl_peers[i].active && control_line(&ctl_peers[i])) return 1;
	return 0;
}

static void dispatch_peer(struct ctl_peer *peer, char *newline, const char *error)
{
	ctl_client = peer->fd;
	ctl_peer_uid = peer->uid;
	ctl_peer_pid = peer->pid;
	ctl_peer_valid = 1;
	memcpy(ctl_peer_actor, peer->actor, sizeof(peer->actor));
	if (error) {
		if (mono() >= peer->deadline) audit("control-client", "idle-timeout");
		ctl_reply(error);
		ctl_close_client();
	} else {
		size_t length = (size_t)(newline - peer->input);
		*newline = '\0';
		ctl_command(peer->input);
		peer->used -= length + 1;
		memmove(peer->input, newline + 1, peer->used);
		peer->deadline = mono() + LAPIS_CTL_CLIENT_IDLE_S;
	}
	peer->active = ctl_client >= 0;
	memcpy(peer->actor, ctl_peer_actor, sizeof(peer->actor));
	ctl_client = -1;
	ctl_peer_valid = 0;
	ctl_peer_actor[0] = '\0';
}

static int recovery_command(const struct ctl_peer *peer, const char *newline)
{
	const char *line = peer->input;
	if (newline - line >= 7 && !memcmp(line, "@actor=", 7)) {
		line = memchr(line, ' ', newline - line);
		if (!line) return 0;
		while (line < newline && *line == ' ') line++;
	}
	if (newline - line > 71 && !memcmp(line, "WITH ", 5) && line[37] == ' ' && line[70] == ' ')
		line += 71;
	const char *prefixes[] = {"CONFIRM", "ROLLBACK", "CANCEL-COMMIT"};
	for (unsigned i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
		size_t n = strlen(prefixes[i]);
		if ((size_t)(newline - line) >= n && !memcmp(line, prefixes[i], n) &&
		    (line + n == newline || line[n] == ' ')) return 1;
	}
	return 0;
}

void control_poll(void)
{
	double now = mono();
	accept_control_peers(now);
	for (unsigned i = 0; i < LAPIS_CONTROL_PEERS; i++) {
		struct ctl_peer *peer = &ctl_peers[i];
		if (!peer->active) continue;
		if (now >= peer->deadline) {
			dispatch_peer(peer, NULL, "ERR idle timeout\n");
			continue;
		}
		if (control_line(peer)) continue;
		ssize_t n = recv(peer->fd, peer->input + peer->used, sizeof(peer->input) - peer->used, MSG_DONTWAIT);
		if (n > 0) peer->used += n;
		else if (!n || (errno != EAGAIN && errno != EINTR)) {
			close(peer->fd);
			peer->active = 0;
			continue;
		}
		if (peer->used == sizeof(peer->input) && !control_line(peer))
			dispatch_peer(peer, NULL, "ERR command too long\n");
	}

	/* Dispatch at most one line per peer, with recovery requests first. */
	unsigned served = 0;
	for (int priority = 1; priority >= 0 && !control_fault; priority--) {
		for (unsigned i = 0; i < LAPIS_CONTROL_PEERS && !control_fault; i++) {
			struct ctl_peer *peer = &ctl_peers[i];
			if (!peer->active || (served & (1U << i))) continue;
			char *line = control_line(peer);
			if (!line || recovery_command(peer, line) != priority) continue;
			const char *error = memchr(peer->input, '\0', line - peer->input) ? "ERR invalid command framing\n" : NULL;
			dispatch_peer(peer, line, error);
			served |= 1U << i;
		}
	}
}

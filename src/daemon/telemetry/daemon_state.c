#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "ctl_server.h"
#include "daemon_state.h"
#include "telemetry.h"
#include "lapis/userspace/bundle.h"
#include "lapis/ml/macro_detector.h"
#include "lapis/ml/micro_detector.h"

volatile sig_atomic_t stop_req;
volatile sig_atomic_t reopen_req;
void on_sig(int s) { (void)s; stop_req = 1; }
void on_hup(int s) { (void)s; reopen_req = 1; }
__u64 mono_ns(void) { struct timespec t = {0}; clock_gettime(CLOCK_MONOTONIC, &t); return (__u64)t.tv_sec * L_NS + (__u64)t.tv_nsec; }
__u64 boot_ns(void) { struct timespec t = {0}; clock_gettime(CLOCK_BOOTTIME, &t); return (__u64)t.tv_sec * L_NS + (__u64)t.tv_nsec; }
double mono(void) { return (double)mono_ns() / 1e9; }

const char *CLSNAME[C_N] = { "arp", "icmp", "tcp", "udp", "dns" };
const char *MODENAME[M_N] = { "NORMAL", "SUSPECT", "ATTACK" };
FILE *log_file;
char log_path[PATH_MAX];
unsigned long long n_window_events, n_invalid, n_blocks, n_modes, n_v5_src;
double last_window_at;
int verdict_fd = -1, why_fd = -1, g_ncpu;
int console_logs;
int oob_mode_switch;
char daemon_instance[33], daemon_boot_id[37], ctl_operation[33];

__u64 realtime_ms(void)
{
	struct timespec stamp;
	if (clock_gettime(CLOCK_REALTIME, &stamp)) return 0;
	return (__u64)stamp.tv_sec * 1000 + (__u64)stamp.tv_nsec / 1000000;
}

/* Each record can be interpreted even after its stream's start marker rotates out. */
void log_frame_context(FILE *stream)
{
	fprintf(stream, ",\"wall_ms\":%llu,\"mono_ns\":\"%llu\",\"instance_id\":\"%s\","
	        "\"boot_id\":\"%s\",\"attachment\":\"%.9f\",\"running_gen\":\"%llu\"",
	        (unsigned long long)realtime_ms(), (unsigned long long)mono_ns(),
	        daemon_instance, daemon_boot_id, g_xdp_attached ? attached_at : 0.0,
	        (unsigned long long)bundle_gen);
}
int sk_established_fd = -1;
int lat_hist_fd = -1;
int sockobs_scope_fd = -1;
__u64 sockobs_netns_cookie;
unsigned long long verdict_errors, prev_act[5];
int ctl_fd = -1, ctl_client = -1;
int ctl_lock_fd = -1;
struct stat ctl_socket_stat;
uid_t ctl_peer_uid;
pid_t ctl_peer_pid;
int ctl_peer_valid;
enum ctl_auth_tier ctl_peer_tier = CTL_TIER_NONE;
char ctl_peer_actor[64];
__u64 g_last_switch_mono_ns;
__u64 g_map_full_errors;
__u64 g_ops_blocks_high_watermark_alerts;
__u64 g_counter_epoch = 1;
__u64 g_counter_reset_mono_ns;
int g_strict_offload_active;
char ctl_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
char config_path[PATH_MAX], audit_path[PATH_MAX];
char pin_dir[PATH_MAX];
struct lapis_cfg *running_cfg;
struct lapis_cfg *candidate_cfg;
struct lapis_cfg *rollback_cfg;
__u64 bundle_gen, rollback_gen;
double confirm_deadline, attached_at;
int confirm_pending;
int bundle_fd = -1, tx_fd = -1, meta_fd = -1;
int ts_fd = -1;
int local_scope_fd = -1;
int svc_fd = -1;
int v5_pop_fd = -1, v5_src_policy_fd = -1, v5_src_state_fd = -1, v5_macro_state_fd = -1;
struct lapis_policy_maps policy_maps = {
	.blocks = -1, .meter_pool = -1,
	.mode = -1, .budgets = -1,
};
struct lapis_acl_map_fds acl_map_fds = {
	.bind_fd = -1, .bmp_fd = -1, .lpm_v4_slots_fd = -1, .lpm_v6_slots_fd = -1,
	.tuples_fd = -1, .tss_slots_fd = -1, .complex_fd = -1, .stats_fd = -1,
	.ext_fd = -1, .frag_fd = -1, .meters_fd = -1,
	.ep_v4_slots_fd = -1, .ep_v6_slots_fd = -1, .aux_fd = -1, .devmap_fd = -1,
};
pthread_mutex_t acl_sched_lock = PTHREAD_MUTEX_INITIALIZER;
__u64 acl_active_sched_mask;
pthread_mutex_t acl_ep_lock = PTHREAD_MUTEX_INITIALIZER;
struct lapis_acl_ep4_ent acl_dyn_ep4[LAPIS_ACL_DYN_EP_MAX];
__u32 acl_dyn_ep4_count;
struct lapis_acl_policy running_acl_policy, candidate_acl_policy, rollback_acl_policy;
struct lapis_acl_rule_origin running_acl_origins[LAPIS_ACL_MAX_RULES];
__u32 running_acl_rule_count;
struct lapis_acl_rule_origin rollback_acl_origins[LAPIS_ACL_MAX_RULES];
__u32 rollback_acl_rule_count;
struct lapis_acl_rule_origin staged_acl_origins[LAPIS_ACL_MAX_RULES];
__u32 staged_acl_rule_count;
int ops_blocks_fd = -1;
int ops_block_ctrl_fd = -1;
int multi_blocks_fd = -1;
struct bpf_program *g_in_prog, *g_adm_prog;
int g_require_native;
int g_force_generic;

unsigned native_rejected_ifindex[2];
int g_xdp_attached;
int g_native_fallback;
unsigned g_ifs[2], g_attached_flags[2];
int g_link_fds[2] = { -1, -1 };
char g_ifnames[2][IFNAMSIZ];
__u64 revision = 1, candidate_generation;
__u64 running_parent_rev, candidate_base_rev = 1;
__u64 rollback_rev = 1, rollback_parent_rev;
char running_tree_id[LAPIS_TREE_ID_MAX] = "1", rollback_tree_id[LAPIS_TREE_ID_MAX] = "1";
char running_label[LAPIS_LABEL_MAX], candidate_label[LAPIS_LABEL_MAX], rollback_label[LAPIS_LABEL_MAX];
enum trial_history trial_history;
int control_fault;
uid_t webui_uid;
gid_t webui_gid;
char *captured_reply;
FILE *audit_file;

struct ctl_svc running_services[LAPIS_CTL_MAX_SERVICES];
struct ctl_svc candidate_services[LAPIS_CTL_MAX_SERVICES];
struct ctl_svc rollback_services[LAPIS_CTL_MAX_SERVICES];

void sync_tcp_observer_scope(void)
{
	if (sockobs_scope_fd < 0 || !sockobs_netns_cookie || !running_cfg) return;
	__u32 zero = 0;
	struct lapis_observer_scope scope = {
		.netns_cookie = sockobs_netns_cookie,
		.local_ip = running_cfg->protected_ip,
		.ifindex = running_cfg->topology == TOPOLOGY_HOST ? running_cfg->outside_if : 0,
	};
	(void)bpf_map_update_elem(sockobs_scope_fd, &zero, &scope, BPF_ANY);
}

void sanitize_actor_name(const char *raw, char *out, size_t out_sz)
{
	if (!out || !out_sz) return;
	out[0] = '\0';
	if (!raw) return;
	size_t j = 0;
	for (size_t i = 0; raw[i] && j + 1 < out_sz; i++) {
		unsigned char ch = (unsigned char)raw[i];
		if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		    (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' || ch == '@')
			out[j++] = (char)ch;
	}
	out[j] = '\0';
}

/* Record control-plane and lifecycle events with the actual actor UID/PID from SO_PEERCRED
 * when handling a client command, or the daemon's own UID/PID for internal events (NIST SP 800-92).
 * When an authenticated WebUI/proxy operator identity is attached, include "actor" in the audit record. */
const char *ctl_auth_tier_name(enum ctl_auth_tier tier)
{
	switch (tier) {
	case CTL_TIER_RO:    return "RO";
	case CTL_TIER_OPS:   return "OPS";
	case CTL_TIER_ADMIN: return "ADMIN";
	default:             return "NONE";
	}
}

static void format_utc_rfc3339(char out[32])
{
	struct timespec ts = {};
	struct tm tm = {};
	clock_gettime(CLOCK_REALTIME, &ts);
	if (!gmtime_r(&ts.tv_sec, &tm) || !strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm))
		snprintf(out, 32, "1970-01-01T00:00:00Z");
}

static int sensitive_key_match(const char *s, int *redact_rest)
{
	static const struct {
		const char *prefix;
		int rest_of_cmd;
	} keys[] = {
		{ "mgmt_src=", 0 },
		{ "mgmt_dst=", 0 },
		{ "mgmt_port=", 0 },
		{ "mgmt_gcra=", 0 },
		{ "management ", 1 },
		{ "token=", 0 },
		{ "secret=", 0 },
		{ "password=", 0 },
		{ "bearer=", 0 },
	};
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		size_t len = strlen(keys[i].prefix);
		if (!strncasecmp(s, keys[i].prefix, len)) {
			if (redact_rest) *redact_rest = keys[i].rest_of_cmd;
			return (int)len;
		}
	}
	if (redact_rest) *redact_rest = 0;
	return 0;
}

void audit_redact_text(const char *in, char *out, size_t out_sz)
{
	if (!out || !out_sz) return;
	out[0] = '\0';
	if (!in) return;
	size_t j = 0;
	for (size_t i = 0; in[i] && j + 1 < out_sz; ) {
		int redact_rest = 0;
		int klen = sensitive_key_match(in + i, &redact_rest);
		if (klen > 0) {
			for (int k = 0; k < klen && j + 1 < out_sz; k++) {
				char ch = in[i + (size_t)k];
				if (ch == '"' || ch == '\\') continue;
				out[j++] = ch;
			}
			i += (size_t)klen;
			if (redact_rest) {
				while (in[i] && in[i] != ';' && in[i] != '\n' && in[i] != '\r')
					i++;
			} else {
				while (in[i] && in[i] != ' ' && in[i] != '\t' && in[i] != ',' &&
				       in[i] != ';' && in[i] != '\n' && in[i] != '\r')
					i++;
			}
			const char *rep = "[REDACTED]";
			for (size_t r = 0; rep[r] && j + 1 < out_sz; r++)
				out[j++] = rep[r];
			continue;
		}
		unsigned char ch = (unsigned char)in[i++];
		if (ch < 0x20 || ch == 0x7f || ch == '"' || ch == '\\')
			out[j++] = '_';
		else
			out[j++] = (char)ch;
	}
	out[j] = '\0';
}

void audit_command(const char *action, const char *result, const char *detail, int sensitive)
{
	if (!telemetry_begin_record(audit_file)) return;
	char ts_utc[32];
	format_utc_rfc3339(ts_utc);
	char safe_action[96], safe_result[256], safe_detail[256];
	audit_redact_text(action ? action : "unknown", safe_action, sizeof(safe_action));
	if (sensitive) {
		audit_redact_text(result ? result : "accepted", safe_result, sizeof(safe_result));
		snprintf(safe_detail, sizeof(safe_detail), "[REDACTED]");
	} else {
		audit_redact_text(result ? result : "", safe_result, sizeof(safe_result));
		audit_redact_text(detail ? detail : "", safe_detail, sizeof(safe_detail));
	}
	unsigned long uid = ctl_peer_valid ? (unsigned long)ctl_peer_uid : (unsigned long)getuid();
	long pid = ctl_peer_valid ? (long)ctl_peer_pid : (long)getpid();
	const char *channel = (ctl_operation[0] || (ctl_peer_valid && webui_uid && ctl_peer_uid == webui_uid))
		? "api" : "cli";
	const char *tier = ctl_peer_valid ? ctl_auth_tier_name(ctl_peer_tier) : "ADMIN";
	fprintf(audit_file, "{\"t\":%.3f,\"ts_utc\":\"%s\",\"action\":\"%s\",\"result\":\"%s\","
	        "\"uid\":%lu,\"pid\":%ld,\"channel\":\"%s\",\"tier\":\"%s\"",
	        mono(), ts_utc, safe_action, safe_result, uid, pid, channel, tier);
	if (ctl_peer_valid && ctl_peer_actor[0]) fprintf(audit_file, ",\"actor\":\"%s\"", ctl_peer_actor);
	if (ctl_operation[0]) fprintf(audit_file, ",\"operation_id\":\"%s\"", ctl_operation);
	if (detail || sensitive) fprintf(audit_file, ",\"detail\":\"%s\",\"redacted\":%s",
	                                 safe_detail, sensitive ? "true" : "false");
	log_frame_context(audit_file);
	fputs("}\n", audit_file);
	telemetry_flush(audit_file);
}

void audit(const char *action, const char *result)
{
	audit_command(action, result, NULL, 0);
}

/* Ensure the immediate parent directory of a runtime file (socket/config/audit) exists.
 * Allows default paths under /run/lapis to work seamlessly even when started outside systemd. */
int ensure_parent_dir(const char *path, mode_t mode)
{
	if (!path) { errno = EINVAL; return -1; }
	const char *slash = strrchr(path, '/');
	if (!slash || slash == path) return 0;
	char dir[PATH_MAX];
	size_t len = (size_t)(slash - path);
	if (len >= sizeof(dir)) { errno = ENAMETOOLONG; return -1; }
	memcpy(dir, path, len);
	dir[len] = '\0';
	if (mkdir(dir, mode)) {
		if (errno != EEXIST) return -1;
		struct stat st;
		if (stat(dir, &st)) return -1;
		if (!S_ISDIR(st.st_mode)) {
			errno = ENOTDIR;
			return -1;
		}
	}
	return 0;
}

/* Flush parent directory metadata after rename(2) so atomic config replacement is durable
 * across sudden power loss (Linux rename(2)/fsync(2); Pillai et al., OSDI 2014). */
int fsync_parent_dir(const char *path)
{
	if (!path) { errno = EINVAL; return -1; }
	const char *slash = strrchr(path, '/');
	char dir[PATH_MAX];
	if (!slash) {
		snprintf(dir, sizeof(dir), ".");
	} else if (slash == path) {
		snprintf(dir, sizeof(dir), "/");
	} else {
		size_t len = (size_t)(slash - path);
		if (len >= sizeof(dir)) { errno = ENAMETOOLONG; return -1; }
		memcpy(dir, path, len);
		dir[len] = '\0';
	}
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0) return -1;
	int rc = fsync(dfd);
	int saved = errno;
	if (close(dfd) && !rc) { rc = -1; saved = errno; }
	if (rc) errno = saved;
	return rc;
}

void ctl_reply(const char *s)
{
	if (!s) return;
	if (captured_reply) {
		snprintf(captured_reply, LAPIS_CTL_MAX_LINE, "%s", s);
		return;
	}
	if (ctl_operation[0]) audit("operation", !strncmp(s, "OK", 2) ? "accepted" : "rejected");
	if (ctl_client < 0) return;
	size_t len = strlen(s), off = 0;
	__u64 deadline_ns = mono_ns() + 500ULL * 1000000ULL;
	while (off < len) {
		ssize_t n = send(ctl_client, s + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n > 0) {
			off += (size_t)n;
			continue;
		}
		if (n == 0) break;
		if (errno == EINTR) continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			__u64 now = mono_ns();
			if (now >= deadline_ns) break;
			__u64 rem_ns = deadline_ns - now;
			int timeout_ms = (int)((rem_ns + 999999ULL) / 1000000ULL);
			if (timeout_ms < 1) timeout_ms = 1;
			struct pollfd pfd = { .fd = ctl_client, .events = POLLOUT, .revents = 0 };
			int prc = poll(&pfd, 1, timeout_ms);
			if (prc < 0) {
				if (errno == EINTR) continue;
				break;
			}
			if (prc == 0) break;
			if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
			continue;
		}
		break;
	}
	if (off < len) ctl_close_client();
}

const char *v5_mode_name(__u8 mode)
{
	switch (mode) {
	case V5_MODE_MACRO_ONLY: return "macro-only";
	case V5_MODE_TWOTIER:    return "two-tier";
	case V5_MODE_SHADOW:     return "shadow";
	default:                 return "unknown";
	}
}

int parse_v5_mode(const char *s, __u8 *out)
{
	if (!s || !out) return -1;
	if (!strcmp(s, "macro-only")) { *out = V5_MODE_MACRO_ONLY; return 0; }
	if (!strcmp(s, "two-tier"))   { *out = V5_MODE_TWOTIER; return 0; }
	if (!strcmp(s, "shadow"))     { *out = V5_MODE_SHADOW; return 0; }
	return -1;
}

const char *v5_macro_engine_name(__u8 eng)
{
	switch (eng) {
	case V4_ENG_R_PLUS: return "r-plus";
	case V4_ENG_DT:     return "dt";
	case V4_ENG_RF:     return "rf";
	case V4_ENG_MLP:    return "mlp";
	case V4_ENG_HST:    return "hst";
	case V4_ENG_LODA:   return "loda";
	default:            return "unknown";
	}
}

int parse_v5_macro_engine_ex(const char *s, __u8 *out, int allow_supervised)
{
	if (!s || !out) return -1;
	if (!strcmp(s, "rule") || !strcmp(s, "rule-based") ||
	    !strcmp(s, "r-plus") || !strcmp(s, "lapis-r-plus")) { *out = V4_ENG_R_PLUS; return 0; }
	if (!strcmp(s, "hst") || !strcmp(s, "v4a-hst"))         { *out = V4_ENG_HST; return 0; }
	if (!strcmp(s, "loda") || !strcmp(s, "v4a-loda"))       { *out = V4_ENG_LODA; return 0; }
	if (allow_supervised) {
		if (!strcmp(s, "dt"))  { *out = V4_ENG_DT; return 0; }
		if (!strcmp(s, "rf"))  { *out = V4_ENG_RF; return 0; }
		if (!strcmp(s, "mlp")) { *out = V4_ENG_MLP; return 0; }
	}
	return -1;
}

int parse_v5_macro_engine(const char *s, __u8 *out)
{
	return parse_v5_macro_engine_ex(s, out, 0);
}

const char *v5_src_action_name(__u8 act)
{
	switch (act) {
	case V5_ACT_PASS:      return "pass";
	case V5_ACT_PROBATION: return "probation";
	case V5_ACT_BLOCK:     return "block";
	default:               return "unknown";
	}
}

int parse_class(const char *s)
{
	if (!s) return -1;
	if (!strcmp(s,"arp")||!strcmp(s,"0")) return C_ARP;
	if (!strcmp(s,"icmp")||!strcmp(s,"1")) return C_ICMP;
	if (!strcmp(s,"tcp")||!strcmp(s,"2")) return C_TCP;
	if (!strcmp(s,"udp")||!strcmp(s,"3")) return C_UDP;
	if (!strcmp(s,"dns")||!strcmp(s,"4")) return C_DNS;
	return -1;
}

int parse_ip(const char *s, __u32 *out)
{
	if (!s || !out) return -1;
	struct in_addr a;
	if (inet_pton(AF_INET,s,&a)!=1) return -1;
	*out=a.s_addr;
	return 0;
}

unsigned parse_positive_decimal(const char *text, unsigned max)
{
	if (!text || !*text || text[strspn(text, "0123456789")]) return 0;
	errno = 0;
	unsigned long n = strtoul(text, NULL, 10);
	return !errno && n <= max ? (unsigned)n : 0;
}

int parse_u64_decimal(const char *text, __u64 min, __u64 max, __u64 *out)
{
	if (!text || !*text || text[strspn(text, "0123456789")]) return -1;
	errno = 0;
	unsigned long long v = strtoull(text, NULL, 10);
	if (errno || v < min || v > max) return -1;
	if (out) *out = (__u64)v;
	return 0;
}

int parse_u32_decimal(const char *text, __u32 min, __u32 max, __u32 *out)
{
	__u64 v = 0;
	if (parse_u64_decimal(text, min, max, &v)) return -1;
	if (out) *out = (__u32)v;
	return 0;
}

int parse_s32_decimal(const char *text, __s32 min, __s32 max, __s32 *out)
{
	if (!text || !*text) return -1;
	const char *digits = text[0] == '-' ? text + 1 : text;
	if (!*digits || digits[strspn(digits, "0123456789")]) return -1;
	errno = 0;
	long long v = strtoll(text, NULL, 10);
	if (errno || v < min || v > max) return -1;
	if (out) *out = (__s32)v;
	return 0;
}

int lapis_appendf(char *out, size_t size, size_t *used, int *truncated, const char *fmt, ...)
{
	if (!out || !size || !used) return -1;
	if (*used >= size) {
		*used = size - 1;
		out[*used] = '\0';
		if (truncated) *truncated = 1;
		return -1;
	}
	size_t avail = size - *used;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(out + *used, avail, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= avail) {
		out[*used] = '\0';
		if (truncated) *truncated = 1;
		return -1;
	}
	*used += (size_t)n;
	return 0;
}



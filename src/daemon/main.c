/* LAPIS daemon: attach XDP (inline two-interface, --host single-interface with TC egress and
 * optional cgroup sock_ops TCP observer, or --standby), run the periodic bpf_timer and in-kernel ML
 * pipeline, stream ringbuf telemetry/audit logs, serve the lapisctl candidate/confirm/rollback socket,
 * and detach cleanly on SIGINT/SIGTERM. See print_usage() or README.md for CLI flags. */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/if_link.h>
#include <math.h>
#include <poll.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <sys/utsname.h>
#include <unistd.h>
#include "daemon_state.h"
#include "cfg_store.h"
#include "storage_paths.h"
#include "lapis/userspace/bundle.h"
#include "netif_xdp.h"
#include "acl_compiler.h"
#include "acl_policy_json.h"
#include "acl_dynamic.h"
#include "telemetry.h"
#include "latency_probe.h"
#include "ctl_server.h"
#include "egress.h"
#include "lapis/userspace/loader.h"
#include "lapis/ml/macro_detector.h"
#include "lapis/ml/micro_detector.h"

/* A17-2: consistent CLOCK_BOOTTIME seconds helper for event-loop timers and confirm_deadline. */
static double boot_s(void)
{
	return (double)boot_ns() / (double)L_NS;
}

/* A04-14: JSON string escaper for interface names in startup telemetry record. */
static void json_escape_field(char *dst, size_t n, const char *s)
{
	if (!dst || !n) return;
	size_t j = 0;
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p && j + 1 < n; p++) {
		unsigned char ch = *p;
		if (ch == '"' || ch == '\\') {
			if (j + 2 >= n) break;
			dst[j++] = '\\';
			dst[j++] = (char)ch;
		} else if (ch < 0x20) {
			if (j + 6 >= n) break;
			snprintf(dst + j, n - j, "\\u%04x", ch);
			j += 6;
		} else {
			dst[j++] = (char)ch;
		}
	}
	dst[j] = '\0';
}

static void read_start_boot_id(char id[37])
{
	id[0] = 0;
	int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) return;
	char raw[38];
	ssize_t n;
	do n = read(fd, raw, sizeof(raw)); while (n < 0 && errno == EINTR);
	close(fd);
	if (n != 37 || raw[36] != '\n') return;
	for (unsigned i = 0; i < 36; i++) {
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (raw[i] != '-') return;
		} else if (!((raw[i] >= '0' && raw[i] <= '9') || (raw[i] >= 'a' && raw[i] <= 'f'))) return;
	}
	memcpy(id, raw, 36);
	id[36] = 0;
}
#include "local_scope.h"
#include "confirm_probe.h"

/* libbpf 1.3 uses the bounded callback fallback. */
extern int ring_buffer__consume_n(struct ring_buffer *rb, size_t n) __attribute__((weak));
enum { EVENT_BATCH = 64, SHUTDOWN_DRAIN_MAX_BATCHES = 256 };

static int bounded_event(void *ctx, void *data, size_t len)
{
	unsigned *remaining = ctx;
	int rc = on_event(NULL, data, len);
	if (rc || ring_buffer__consume_n) return rc;
	return --*remaining ? 0 : -EAGAIN;
}

/* D15: Zero-dependency systemd sd_notify(READY=1) datagram over NOTIFY_SOCKET. */
static void notify_systemd_ready(void)
{
	const char *sock_path = getenv("NOTIFY_SOCKET");
	if (!sock_path || !sock_path[0]) return;
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	size_t slen = strlen(sock_path);
	if (slen >= sizeof(addr.sun_path)) return;
	memcpy(addr.sun_path, sock_path, slen);
	socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen);
	if (sock_path[0] == '@') addr.sun_path[0] = '\0';
	else alen += 1;
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return;
	static const char msg[] = "READY=1\n";
	(void)sendto(fd, msg, sizeof(msg) - 1, MSG_NOSIGNAL, (struct sockaddr *)&addr, alen);
	close(fd);
}

/* D06/D15/B25: Refuse automatic daemon start while lapis_deploy.sh rollback recovery is active. */
static int check_rollback_recovery_guard(void)
{
	const char *allow = getenv("LAPIS_ROLLBACK_ALLOW_START");
	if (allow && !strcmp(allow, "1")) return 0;
	const char *marker_env = getenv("LAPIS_ROLLBACK_MARKER");
	char marker[PATH_MAX];
	if (marker_env && marker_env[0]) {
		int n = snprintf(marker, sizeof(marker), "%s", marker_env);
		if (n < 0 || (size_t)n >= sizeof(marker)) {
			fprintf(stderr, "rollback recovery marker path truncated; refusing daemon start\n");
			return -1;
		}
	} else if (config_path[0]) {
		int n = snprintf(marker, sizeof(marker), "%s.rollback-recovery", config_path);
		if (n < 0 || (size_t)n >= sizeof(marker)) {
			fprintf(stderr, "rollback recovery marker path truncated; refusing daemon start\n");
			return -1;
		}
	} else {
		return 0;
	}
	struct stat st;
	if (!lstat(marker, &st)) {
		fprintf(stderr, "rollback recovery marker present (%s); complete lapis_deploy.sh rollback before starting daemon\n", marker);
		return -1;
	}
	if (errno != ENOENT) {
		fprintf(stderr, "cannot inspect rollback recovery marker (%s): %s; refusing daemon start\n",
		        marker, strerror(errno));
		return -1;
	}
	return 0;
}

static void print_usage(const char *prog)
{
	fprintf(stderr,
		"usage:\n"
		"  %s --list-ifs [--json]\n"
		"  %s OBJ --standby LOG [OPTIONS...]\n"
		"  %s OBJ OUT_IF IN_IF LOG [OPTIONS...]\n"
		"  %s OBJ --host IFACE LOG [OPTIONS...]\n"
		"  %s --cleanup-tc LEASE\n"
		"options: [--replace-log | --append-log] [--enforce] [--require-native] [--generic] [--seconds N]\n"
		"         [--detection-mode macro-only|two-tier|shadow] [--macro-engine r-plus|hst|loda] [--blind-egress] [--window-ms MS]\n"
		"         [--allow-supervised-engines (benchmark opt-in for dt|rf|mlp with macro-only|two-tier)]\n"
		"         [--control-socket PATH] [--control-user USER] [--control-group GROUP] [--telemetry-group GROUP] [--audit-group GROUP]\n"
		"         [--config PATH] [--audit PATH] [--console-logs] [--pin-dir PATH]\n"
		"         [--oob-mode-switch (trusted out-of-band WebUI only)]\n"
		"         [--tc-clsact] [--tc-lease PATH] [--confirm-probe IPV4:PORT] [--confirm-probe-allow IPV4[/PREFIX]]\n"
		"         [--tcp-observer-cgroup PATH (standby or host)]\n",
		prog, prog, prog, prog, prog);
}

static int apply_startup_topology(struct lapis_cfg *cfg, int standby, int host, unsigned out, unsigned in)
{
	unsigned topology = host ? TOPOLOGY_HOST : TOPOLOGY_INLINE;
	if (standby || (cfg->topology == topology && cfg->outside_if &&
	                (host || cfg->inside_if))) return 0;
	cfg->topology = topology;
	cfg->outside_if = out;
	cfg->inside_if = in;
	return 1;
}

static int apply_startup_flags(struct lapis_cfg *cfg, int enforce, __u64 window_ms,
                               int detection_mode_set, __u8 detection_mode,
                               int macro_eng_set, __u8 macro_eng,
                               int blind_egress)
{
	int changed = enforce && !(cfg->flags & F_ENFORCE);
	if (enforce) cfg->flags |= F_ENFORCE;
	if (window_ms && cfg->window_ns != window_ms * 1000000ULL) {
		cfg->window_ns = window_ms * 1000000ULL;
		cfg->recip_sub = (16ULL << 32) / cfg->window_ns;
		changed = 1;
	}
	if (detection_mode_set && cfg->detection_mode != detection_mode) {
		cfg->detection_mode = detection_mode;
		changed = 1;
	}
	if (macro_eng_set && cfg->macro_active_eng != macro_eng) {
		cfg->macro_active_eng = macro_eng;
		changed = 1;
	}
	/* W4-01: evaluate ONLY the active macro engine (never MACRO_EVAL_MASK_ALL). */
	__u8 want_mask = (__u8)(1U << (cfg->macro_active_eng < MACRO_ENG_N ? cfg->macro_active_eng : MACRO_ENG_R_PLUS));
	if (cfg->macro_eval_mask != want_mask) {
		cfg->macro_eval_mask = want_mask;
		changed = 1;
	}
	if (blind_egress && !cfg->blind_egress) {
		cfg->blind_egress = 1;
		changed = 1;
	}
	return changed;
}

static int attach_tcp_observer(struct bpf_object *obj, const char *path, __u32 address)
{
	struct bpf_program *prog = bpf_object__find_program_by_name(obj, "lapis_sockops");
	int scope_fd = bpf_object__find_map_fd_by_name(obj, "sockobs_scope");
	int count_fd = bpf_object__find_map_fd_by_name(obj, "sk_established");
	if (!prog || scope_fd < 0 || count_fd < 0 || !address) {
		errno = EINVAL;
		return -1;
	}
	struct lapis_observer_scope scope = {
		.local_ip = address,
		.ifindex = running_cfg && running_cfg->topology == TOPOLOGY_HOST ? running_cfg->outside_if : 0,
	};
	socklen_t size = sizeof(scope.netns_cookie);
	int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sock < 0) return -1;
	int rc = getsockopt(sock, SOL_SOCKET, SO_NETNS_COOKIE, &scope.netns_cookie, &size);
	int saved = errno;
	close(sock);
	if (rc) { errno = saved; return -1; }
	if (size != sizeof(scope.netns_cookie) || !scope.netns_cookie) { errno = EINVAL; return -1; }
	__u32 zero = 0;
	if (bpf_map_update_elem(scope_fd, &zero, &scope, BPF_ANY)) return -1;

	int cgroup = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (cgroup < 0) return -1;
	int link = bpf_link_create(bpf_program__fd(prog), cgroup, BPF_CGROUP_SOCK_OPS, NULL);
	saved = errno;
	close(cgroup);
	if (link < 0) { errno = saved; return -1; }
	sockobs_scope_fd = scope_fd;
	sockobs_netns_cookie = scope.netns_cookie;
	sk_established_fd = count_fd;
	return link;
}

int main(int argc, char **argv)
{
	(void)signal(SIGPIPE, SIG_IGN);
	if (argc == 3 && !strcmp(argv[1], "--cleanup-tc")) {
		/* A04-8: clean both slot 0 (<LEASE>) and inline slot 1 (<LEASE>.in). */
		int rc = egress_clean_lease(argv[2]);
		char in_lease[PATH_MAX];
		int rc_in = 0;
		if (snprintf(in_lease, sizeof(in_lease), "%s.in", argv[2]) >= (int)sizeof(in_lease))
			rc_in = -ENAMETOOLONG;
		else
			rc_in = egress_clean_lease(in_lease);
		if (rc) fprintf(stderr, "cannot clean TC lease %s: %s\n", argv[2], strerror(-rc));
		if (rc_in) fprintf(stderr, "cannot clean TC lease %s: %s\n", in_lease, strerror(-rc_in));
		return (rc || rc_in) ? 2 : 0;
	}
	/* Standalone interface discovery CLI (for GUI setup wizard / operator pre-flight). */
	if (argc >= 2 && !strcmp(argv[1], "--list-ifs")) {
		int as_json = (argc >= 3 && !strcmp(argv[2], "--json"));
		if (argc > 3 || (argc == 3 && !as_json)) { print_usage(argv[0]); return 2; }
		struct netif_info list[LAPIS_MAX_NETIFS];
		int count = discover_interfaces(list, LAPIS_MAX_NETIFS);
		if (count < 0) { perror("getifaddrs"); return 1; }
		char out[LAPIS_CTL_MAX_RESPONSE];
		if (as_json) format_interfaces_json(out, sizeof(out), list, count, 0);
		else format_interfaces_text(out, sizeof(out), list, count, 0);
		fputs(out, stdout);
		return 0;
	}

	int standby = (argc >= 4 && !strcmp(argv[2], "--standby"));
	int host = (argc >= 5 && !strcmp(argv[2], "--host"));
	int opt_start = standby ? 4 : 5;
	if ((standby && argc < 4) || (!standby && argc < 5)) { print_usage(argv[0]); return 2; }
	unsigned char nonce[16];
	if (getentropy(nonce, sizeof(nonce))) { perror("daemon instance ID"); return 2; }
	for (unsigned i = 0; i < sizeof(nonce); i++)
		snprintf(daemon_instance + i * 2, 3, "%02x", (unsigned)nonce[i]);
	read_start_boot_id(daemon_boot_id);
	g_counter_reset_mono_ns = mono_ns();
	const char *obj_arg = argv[1];
	const char *out_arg = standby ? NULL : host ? argv[3] : argv[2];
	const char *in_arg  = standby || host ? NULL : argv[3];
	const char *log_arg = standby ? argv[3] : argv[4];
	const char *observer_cgroup = NULL;
	const char *tc_lease = LAPIS_TC_LEASE;
	const char *probe = NULL;
	const char *probe_allows[16] = {};
	unsigned n_probe_allows = 0;
	int force_clsact = 0;

	int enforce = 0, require_native = 0, force_generic = 0, replace_log = 0, blind_egress = 0;
	int detection_mode_set = 0, macro_eng_set = 0;
	int allow_supervised = 0, saw_supervised_engine = 0, supervised_engine = 0;
	__u8 detection_mode = DETECT_MODE_TWOTIER, macro_eng = MACRO_ENG_R_PLUS;
	double seconds = 0; __u64 window_ms = 0;
	snprintf(ctl_socket_path, sizeof(ctl_socket_path), "%s", LAPIS_CTL_DEFAULT_SOCKET);
	snprintf(config_path, sizeof(config_path), "%s", LAPIS_CTL_DEFAULT_CONFIG);
	snprintf(audit_path, sizeof(audit_path), "%s", LAPIS_CTL_DEFAULT_AUDIT);
	pin_dir[0] = '\0';
	for (int i = opt_start; i < argc; i++) {
		if (!strcmp(argv[i], "--replace-log") || !strcmp(argv[i], "--append-log")) {
			int choice = !strcmp(argv[i], "--append-log") ? -1 : 1;
			if (replace_log && replace_log != choice) {
				fprintf(stderr, "--replace-log and --append-log cannot be combined\n"); return 2;
			}
			replace_log = choice;
		}
		else if (!strcmp(argv[i], "--console-logs")) console_logs = 1;
		else if (!strcmp(argv[i], "--oob-mode-switch")) oob_mode_switch = 1;
		else if (!strcmp(argv[i], "--enforce")) enforce = 1;
		else if (!strcmp(argv[i], "--require-native")) require_native = 1;
		else if (!strcmp(argv[i], "--generic")) force_generic = 1;
		else if (!strcmp(argv[i], "--allow-supervised-engines")) allow_supervised = 1;
		else if (!strcmp(argv[i], "--tc-clsact")) force_clsact = 1;
		else if (!strcmp(argv[i], "--tc-lease") && i + 1 < argc) tc_lease = argv[++i];
		else if (!strcmp(argv[i], "--confirm-probe") && i + 1 < argc) probe = argv[++i];
		else if (!strcmp(argv[i], "--confirm-probe-allow") && i + 1 < argc) {
			if (n_probe_allows >= 16) { fprintf(stderr, "too many --confirm-probe-allow entries\n"); return 2; }
			probe_allows[n_probe_allows++] = argv[++i];
		}
		else if ((standby || host) && !strcmp(argv[i], "--tcp-observer-cgroup") && i + 1 < argc)
			observer_cgroup = argv[++i];
		else if ((!strcmp(argv[i], "--detection-mode") || !strcmp(argv[i], "--v5-mode")) && i + 1 < argc) {
			if (parse_detection_mode(argv[++i], &detection_mode)) {
				fprintf(stderr, "invalid --detection-mode (expected macro-only|two-tier|shadow)\n");
				return 2;
			}
			detection_mode_set = 1;
		}
		else if (!strcmp(argv[i], "--macro-engine") && i + 1 < argc) {
			const char *engine = argv[++i];
			supervised_engine = parse_macro_engine(engine, &macro_eng) != 0;
			if (supervised_engine && parse_macro_engine_ex(engine, &macro_eng, 1)) {
				fprintf(stderr, "invalid --macro-engine (expected r-plus|hst|loda)\n");
				return 2;
			}
			saw_supervised_engine |= supervised_engine;
			macro_eng_set = 1;
		}
		else if (!strcmp(argv[i], "--blind-egress")) blind_egress = 1;
		else if (!strcmp(argv[i], "--window-ms") && i + 1 < argc) {
			char *end; errno = 0; unsigned long long w = strtoull(argv[++i], &end, 10);
			if (errno || *end || w < 100 || w > 60000) { fprintf(stderr, "invalid --window-ms (expected 100..60000)\n"); return 2; }
			window_ms = (__u64)w;
		}
		else if (!strcmp(argv[i], "--seconds") && i + 1 < argc) {
			char *end; errno = 0; seconds = strtod(argv[++i], &end);
			if (errno || *end || !isfinite(seconds) || seconds <= 0) { fprintf(stderr, "invalid --seconds\n"); return 2; }
		} else if (!strcmp(argv[i], "--control-socket") && i + 1 < argc) {
			if (snprintf(ctl_socket_path, sizeof(ctl_socket_path), "%s", argv[++i]) >= (int)sizeof(ctl_socket_path)) { fprintf(stderr, "control socket path too long\n"); return 2; }
		} else if (!strcmp(argv[i], "--control-user") && i + 1 < argc) {
			struct passwd *pw = getpwnam(argv[++i]);
			if (!pw || !pw->pw_uid || !pw->pw_gid) { fprintf(stderr, "invalid unprivileged control user\n"); return 2; }
			webui_uid = pw->pw_uid;
			webui_gid = pw->pw_gid;
		} else if (!strcmp(argv[i], "--control-group") && i + 1 < argc) {
			struct group *gr = getgrnam(argv[++i]);
			if (!gr || !gr->gr_gid) { fprintf(stderr, "invalid unprivileged control group\n"); return 2; }
			ctl_socket_gid = gr->gr_gid;
			ctl_socket_gid_set = 1;
		} else if (!strcmp(argv[i], "--telemetry-group") && i + 1 < argc) {
			struct group *gr = getgrnam(argv[++i]);
			if (!gr || !gr->gr_gid) { fprintf(stderr, "invalid unprivileged telemetry group\n"); return 2; }
			telemetry_log_gid = gr->gr_gid;
			telemetry_log_gid_set = 1;
		} else if (!strcmp(argv[i], "--audit-group") && i + 1 < argc) {
			struct group *gr = getgrnam(argv[++i]);
			if (!gr || !gr->gr_gid) { fprintf(stderr, "invalid unprivileged audit group\n"); return 2; }
			audit_log_gid = gr->gr_gid;
			audit_log_gid_set = 1;
		} else if (!strcmp(argv[i], "--config") && i + 1 < argc) {
			if (snprintf(config_path, sizeof(config_path), "%s", argv[++i]) >= (int)sizeof(config_path)) { fprintf(stderr, "config path too long\n"); return 2; }
		} else if (!strcmp(argv[i], "--audit") && i + 1 < argc) {
			if (snprintf(audit_path, sizeof(audit_path), "%s", argv[++i]) >= (int)sizeof(audit_path)) { fprintf(stderr, "audit path too long\n"); return 2; }
		} else if (!strcmp(argv[i], "--pin-dir") && i + 1 < argc) {
			const char *path = argv[++i];
			if (!strcmp(path, "/sys/fs/bpf/lapis")) path = LAPIS_PIN_DIR;
			if (snprintf(pin_dir, sizeof(pin_dir), "%s", path) >= (int)sizeof(pin_dir)) { fprintf(stderr, "pin dir path too long\n"); return 2; }
		} else { fprintf(stderr, "unknown/incomplete option: %s\n", argv[i]); return 2; }
	}
	if (require_native && force_generic) {
		fprintf(stderr, "--require-native and --generic are mutually exclusive\n");
		return 2;
	}
	if (saw_supervised_engine && !allow_supervised) {
		fprintf(stderr, "invalid --macro-engine (expected r-plus|hst|loda)\n");
		return 2;
	}
	if (supervised_engine && detection_mode_set && detection_mode == DETECT_MODE_SHADOW) {
		fprintf(stderr, "supervised --macro-engine requires macro-only or two-tier detection mode\n");
		return 2;
	}
	if (oob_mode_switch && !webui_uid) {
		fprintf(stderr, "--oob-mode-switch requires a dedicated --control-user\n");
		return 2;
	}
	char path_error[256];
	if (validate_storage_paths(obj_arg, log_arg, tc_lease, path_error, sizeof(path_error))) {
		fprintf(stderr, "%s\n", path_error);
		return 2;
	}
	if (check_rollback_recovery_guard()) return 2;
	unsigned ifo = 0, ifi = 0;
	if (confirm_probe_configure(probe)) {
		fprintf(stderr, "expected --confirm-probe IPV4:PORT and optional --confirm-probe-allow IPV4[/PREFIX]\n");
		return 2;
	}
	for (unsigned a = 0; a < n_probe_allows; a++) {
		if (confirm_probe_allow(probe_allows[a])) {
			fprintf(stderr, "expected --confirm-probe IPV4:PORT and optional --confirm-probe-allow IPV4[/PREFIX]\n");
			return 2;
		}
	}
	if (confirm_probe_is_loopback()) {
		fprintf(stderr, "--confirm-probe cannot use a loopback address; specify an IPv4 address on the protected ingress interface\n");
		return 2;
	}
	int guard_rc = ctl_sync_confirm_probe_guard();
	if (guard_rc < 0) {
		fprintf(stderr, "failed to initialize confirm-probe ACL guard: %s\n", strerror(-guard_rc));
		return 2;
	}
	if (!standby) {
		ifo = if_nametoindex(out_arg); ifi = in_arg ? if_nametoindex(in_arg) : 0;
		if (!ifo || (!host && (!ifi || ifo == ifi))) { fprintf(stderr, "unknown or identical interfaces\n"); return 2; }
		char why[256];
		if (iface_check_ethernet(out_arg, why, sizeof(why)) || (in_arg && iface_check_ethernet(in_arg, why, sizeof(why)))) {
			fprintf(stderr, "%s\n", why);
			return 2;
		}
	}
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	struct bpf_object *o = bpf_object__open_file(obj_arg, NULL);
	if (libbpf_get_error(o)) { fprintf(stderr, "open failed\n"); return 2; }
	if (!lapis_object_profile_matches(o)) {
		fprintf(stderr, "incompatible BPF object; expected LAPIS profile %s\n", LAPIS_BUILD_PROFILE);
		bpf_object__close(o);
		return 2;
	}
	if (atexit(control_close)) {
		fprintf(stderr, "cannot register control socket cleanup\n");
		return 2;
	}
	if (control_claim()) {
		fprintf(stderr, "control socket %s: %s\n", ctl_socket_path, strerror(errno));
		return 2;
	}
	int config_lock = -1;
	const char *const protected_paths[] = {log_arg, audit_path, tc_lease, obj_arg};
	if (config_path[0] && (config_lock = claim_config_store(protected_paths,
	                         sizeof(protected_paths) / sizeof(*protected_paths))) < 0) {
		fprintf(stderr, "cannot claim configuration store: %s\n", strerror(errno));
		return 2;
	}
	if (open_event_log(log_arg, standby, replace_log)) {
		if (errno == EEXIST && !standby)
			fprintf(stderr, "log exists; use --replace-log or choose a new log path: %s\n", log_arg);
		else
			perror("log");
		return 2;
	}

	int pin_lock = -1;
	if (pin_dir[0] && (pin_lock = claim_pin_dir(pin_dir)) < 0) {
		fprintf(stderr, "cannot claim pin directory: %s\n", pin_dir);
		return 2;
	}
	if (pin_dir[0] && !standby) {
		char links[PATH_MAX];
		struct stat st;
		const char *foreign = host ? "inline_links/outside" : "links/xdp";
		if (snprintf(links, sizeof(links), "%s/%s", pin_dir, foreign) >= (int)sizeof(links) ||
		    !lstat(links, &st) || errno != ENOENT) {
			fprintf(stderr, "recover pinned %s links before changing topology\n", host ? "Inline" : "Host");
			return 2;
		}
	}
	enum attach_mode requested_mode = require_native ? ATTACH_NATIVE : force_generic ? ATTACH_GENERIC : ATTACH_DEFAULT;
	if (lapis_configure_tcx(o, force_clsact)) { bpf_object__close(o); return 2; }
	if (!force_clsact) {
		struct bpf_program *eg_tcx_pre = bpf_object__find_program_by_name(o, "lapis_egress");
		struct bpf_program *eg_tc_pre = bpf_object__find_program_by_name(o, "lapis_egress_tc");
		if (eg_tcx_pre && eg_tc_pre && bpf_program__autoload(eg_tcx_pre)) {
			if (bpf_program__set_autoload(eg_tc_pre, false)) { bpf_object__close(o); return 2; }
		}
	}
	set_bpf_obj_path(obj_arg);
	egress_configure(o, tc_lease, force_clsact);
	if (reuse_pinned_maps(o)) { fprintf(stderr, "cannot reuse pinned LAPIS maps\n"); bpf_object__close(o); return 2; }
	if (!force_clsact && pin_dir[0] && !getenv("LAPIS_TEST_RECOVERY_FAULT")) {
		int warm_rc = try_warm_adopt_prepare(o, obj_arg, out_arg, in_arg, host,
		                                     requested_mode, observer_cgroup != NULL);
		if (warm_rc < 0) {
			fprintf(stderr, "warm-adoption failed after mutating BPF object; aborting startup\n");
			warm_adopt_release();
			bpf_object__close(o);
			return 2;
		}
	}
	if (bpf_object__load(o)) { fprintf(stderr, "load failed\n"); warm_adopt_release(); bpf_object__close(o); return 2; }
	struct bpf_program *in_p = bpf_object__find_program_by_name(o, "lapis_in");
	struct bpf_program *adm = bpf_object__find_program_by_name(o, "lapis_admin");
	struct bpf_program *eg_tcx = bpf_object__find_program_by_name(o, "lapis_egress");
	struct bpf_program *eg_tc = bpf_object__find_program_by_name(o, "lapis_egress_tc");
	int has_egress_prog = (eg_tcx && bpf_program__fd(eg_tcx) >= 0) ||
	                      (eg_tc && bpf_program__fd(eg_tc) >= 0) ||
	                      egress_has_adopted_prog();
	if (host && !has_egress_prog) blind_egress = 1; /* W2-10: host without egress hook */
	struct bpf_map *m_bundle = bpf_object__find_map_by_name(o, "cfg_bundles");
	struct bpf_map *m_tx = bpf_object__find_map_by_name(o, "tx_ctrl");
	struct bpf_map *m_meta = bpf_object__find_map_by_name(o, "runtime_meta");
	struct bpf_map *m_glob = bpf_object__find_map_by_name(o, "glob_bud");
	struct bpf_map *m_scope = bpf_object__find_map_by_name(o, "local_scope_map");
	struct bpf_map *m_ts = bpf_object__find_map_by_name(o, "tstate");
	struct bpf_map *m_ev = bpf_object__find_map_by_name(o, "events");
	struct bpf_map *m_svc = bpf_object__find_map_by_name(o, "svc_policy");
	struct bpf_map *m_blk = bpf_object__find_map_by_name(o, "blocked");
	struct bpf_map *m_ops_blk = bpf_object__find_map_by_name(o, "ops_blocks");
	struct bpf_map *m_ops_ctrl = bpf_object__find_map_by_name(o, "ops_block_ctrl");
	struct bpf_map *m_mpool = bpf_object__find_map_by_name(o, "meter_pool");
	struct bpf_map *m_mode = bpf_object__find_map_by_name(o, "mode_map");
	struct bpf_map *m_micro_pop = bpf_object__find_map_by_name(o, "micro_pop_state");
	struct bpf_map *m_micro_pol = bpf_object__find_map_by_name(o, "micro_src_policy");
	struct bpf_map *m_micro_st = bpf_object__find_map_by_name(o, "micro_src_state");
	struct bpf_map *m_macro_state = bpf_object__find_map_by_name(o, "macro_state");
	if (!in_p || !adm || !m_bundle || !m_tx || !m_meta || !m_glob || !m_ts || !m_ev || !m_svc || !m_blk || !m_mode ||
	    !m_scope || !m_ops_blk || !m_ops_ctrl || !m_mpool ||
	    !m_micro_pop || !m_micro_pol || !m_micro_st || !m_macro_state ||
	    acl_map_fds_init_from_obj(&acl_map_fds, o) ||
	    bpf_map__value_size(m_bundle) != sizeof(struct lapis_gen_bundle) ||
	    bpf_map__value_size(m_tx) != sizeof(struct lapis_tx_ctrl) ||
	    bpf_map__value_size(m_glob) != sizeof(struct slice) || bpf_map__value_size(m_mpool) != sizeof(lapis_meter)) {
		fprintf(stderr, "incompatible LAPIS schema v%u object or configuration map; use the matching build\n",
		        LAPIS_SCHEMA_VERSION);
		bpf_object__close(o); return 2;
	}
	g_in_prog = in_p; g_adm_prog = adm; g_require_native = require_native; g_force_generic = force_generic;

	/* A19-1: compute nr_cpu_ids (max_possible_cpu_id + 1) instead of popcount. */
	int ncpu = lapis_nr_cpu_ids();
	if (ncpu < 1 || ncpu > LAPIS_MAXCPU) { fprintf(stderr, "unsupported CPU count %d\n", ncpu); bpf_object__close(o); return 2; }
	g_ncpu = ncpu;
	struct bpf_map *m_verd = bpf_object__find_map_by_name(o, "verdict_stats"), *m_why = bpf_object__find_map_by_name(o, "why_cnt");
	if (!m_verd || !m_why) { fprintf(stderr, "missing verdict_stats or why_cnt map (rebuild the object)\n"); bpf_object__close(o); return 2; }
	verdict_fd = bpf_map__fd(m_verd); why_fd = bpf_map__fd(m_why);
	struct bpf_map *m_lat = bpf_object__find_map_by_name(o, "lat_hist");
	if (m_lat) lat_hist_fd = bpf_map__fd(m_lat);
	/* Configuration precedence: compiled defaults (observe) < persisted config file < explicit CLI flags. */
	struct lapis_cfg c, candidate, previous;
	cfg_defaults(&c, ifo, ifi, (unsigned)ncpu);
	c.topology = host ? TOPOLOGY_HOST : TOPOLOGY_INLINE;
	c.flags &= ~F_ENFORCE;
	memset(running_services, 0, sizeof(running_services));
	memset(candidate_services, 0, sizeof(candidate_services));
	memset(rollback_services, 0, sizeof(rollback_services));
	int config_present = 0;
	struct rev_meta loaded_meta;
	memset(&loaded_meta, 0, sizeof(loaded_meta));
	if (load_config_with_meta(&c, &loaded_meta, &config_present)) { fprintf(stderr, "invalid or unreadable config: %s\n", config_path); bpf_object__close(o); return 2; }
	if (supervised_engine && !detection_mode_set && c.detection_mode == DETECT_MODE_SHADOW) {
		fprintf(stderr, "supervised --macro-engine requires macro-only or two-tier detection mode\n");
		bpf_object__close(o);
		return 2;
	}
	/* Sub-Gate 2.4 + D01/D02: load generation-bound ACL policy JSON before stage_generation_policy(). */
	{
		char acl_err[256] = "";
		int acl_present = 0;
		acl_policy_init(&running_acl_policy);
		if (config_path[0]) {
			if (cfg_load_bound_acl_policy(config_path, config_present ? &loaded_meta : NULL,
			                              &running_acl_policy, &acl_present, acl_err, sizeof(acl_err))) {
				fprintf(stderr, "invalid or mismatched ACL policy for %s: %s\n", config_path, acl_err);
				bpf_object__close(o); return 2;
			}
		}
		candidate_acl_policy = running_acl_policy;
		rollback_acl_policy = running_acl_policy;
	}
	char cfg_err[256];
	(void)apply_startup_topology(&c, standby, host, ifo, ifi);
	if (validate_config(&c, cfg_err, sizeof(cfg_err))) { fprintf(stderr, "invalid config: %s\n", cfg_err); bpf_object__close(o); return 2; }
	(void)apply_startup_flags(&c, enforce, window_ms, detection_mode_set, detection_mode, macro_eng_set, macro_eng, blind_egress);
	if (validate_config(&c, cfg_err, sizeof(cfg_err))) { fprintf(stderr, "invalid startup override: %s\n", cfg_err); bpf_object__close(o); return 2; }
	if (cfg_seed_secret(&c)) { perror("getrandom challenge key"); bpf_object__close(o); return 2; }
	candidate = c; previous = c; running_cfg = &c; candidate_cfg = &candidate; rollback_cfg = &previous;
	bundle_fd = bpf_map__fd(m_bundle); tx_fd = bpf_map__fd(m_tx); meta_fd = bpf_map__fd(m_meta);
	svc_fd = bpf_map__fd(m_svc);
	ts_fd = bpf_map__fd(m_ts);
	local_scope_fd = bpf_map__fd(m_scope);
	micro_pop_fd = bpf_map__fd(m_micro_pop);
	micro_src_policy_fd = bpf_map__fd(m_micro_pol);
	micro_src_state_fd = bpf_map__fd(m_micro_st);
	macro_state_fd = bpf_map__fd(m_macro_state);
	policy_maps = (struct lapis_policy_maps){
		.blocks = bpf_map__fd(m_blk),
		.meter_pool = bpf_map__fd(m_mpool),
		.mode = bpf_map__fd(m_mode), .budgets = bpf_map__fd(m_glob), .ncpu = (unsigned)ncpu,
	};
	ops_blocks_fd = bpf_map__fd(m_ops_blk);
	multi_blocks_fd = -1;
	init_block_gate(bpf_map__fd(m_ops_ctrl));
	__u16 udp_ports[16];
	int n_udp = cfg_default_udp_ports(udp_ports, 16);
	if (!config_present) {
		for (int i = 0; i < n_udp; i++) {
			struct svc_key sk = { .ip = c.protected_ip, .port = udp_ports[i], .proto = 17 };
			set_service(candidate_services, &sk, SVC_SERVER);
		}
	}
	memcpy(running_services, candidate_services, sizeof(running_services));
	if (!standby) {
		int rc = validate_pinned_pair_binding(out_arg, in_arg, requested_mode);
		if (rc) {
			fprintf(stderr, "cannot validate pinned interface binding: %s\n", strerror(-rc));
			bpf_object__close(o); return 2;
		}
	}
	/* D03: Compute UTC schedule mask in memory ONLY before init_generation() so failed warm
	 * recovery never mutates pinned acl_bmp_pool schedules on the retained generation. */
	acl_dynamic_eval_mask_only(&running_acl_policy);
	if (init_generation(&c, running_services)) {
		fprintf(stderr, "cannot initialize or recover LAPIS generation\n");
		bpf_object__close(o); return 2;
	}
	/* D01/D03: Sync schedules to BPF and seed missing cold history ONLY after init_generation() succeeds. */
	if (acl_dynamic_sync_schedules(&running_acl_policy, &acl_map_fds)) {
		fprintf(stderr, "cannot synchronize ACL schedules after generation recovery\n");
		bpf_object__close(o); return 2;
	}
	if (config_present && config_path[0] && !history_has_valid_snapshot(revision)) {
		struct rev_meta seed_meta = cfg_running_meta();
		if (save_history_snapshot(&c, running_services, revision, &seed_meta))
			fprintf(stderr, "warning: could not record revision history next to %s\n", config_path);
	}
	candidate = previous = c;
	if (reconcile_services(running_services) || pin_object(o)) {
		fprintf(stderr, "cannot reconcile services or pin LAPIS object\n"); bpf_object__close(o); return 2;
	}
	/* D05: Open fallible service prerequisites (audit log & control socket) BEFORE adopting or
	 * attaching links, and track adopted_links so a late startup error never detaches adopted pins. */
	int audit_opened = 0, control_opened = 0, adopted_links = 0;
	if (open_audit_log()) {
		fprintf(stderr, "audit open failed: %s: %s\n", audit_path, strerror(errno));
		bpf_object__close(o); return 2;
	}
	audit_opened = 1;
	if (control_open()) {
		perror("control socket");
		fclose(audit_file);
		audit_file = NULL;
		bpf_object__close(o); return 2;
	}
	control_opened = 1;

	/* Adopt the retained links before publishing flags that could supersede
	 * an expired first-attach transaction and its passive fallback. */
	int observer_link = -1;
	int recovered = recover_startup_attachment(out_arg, in_arg, requested_mode);
	if (recovered < 0) {
		fprintf(stderr, "cannot recover pinned startup links: %s\n", strerror(-recovered));
		goto startup_fail;
	}
	adopted_links = (recovered > 0);
	if (host && g_xdp_attached && egress_check(g_ifs[0]) != 0)
		blind_egress = 1;
	candidate = c;
	int topology_changed = apply_startup_topology(&candidate, standby, host, ifo, ifi);
	int flags_changed = apply_startup_flags(&candidate, enforce, window_ms,
	                                        detection_mode_set, detection_mode, macro_eng_set, macro_eng, blind_egress);
	if (flags_changed || topology_changed) {
		if (validate_config(&candidate, cfg_err, sizeof(cfg_err))) {
			fprintf(stderr, "invalid startup override on recovered generation: %s\n", cfg_err);
			goto startup_fail;
		}
		if (commit_startup_override(&candidate)) {
			fprintf(stderr, "cannot publish or persist startup override\n");
			goto startup_fail;
		}
	}
	candidate = previous = c;
	memcpy(candidate_services, running_services, sizeof(candidate_services));
	memcpy(rollback_services, running_services, sizeof(rollback_services));
	candidate_generation = mono_ns();
	if (observer_cgroup) {
		observer_link = attach_tcp_observer(o, observer_cgroup, running_cfg->protected_ip);
		if (observer_link < 0) {
			perror("attach TCP observer");
			goto startup_fail;
		}
	}

	/* POSIX sigaction(2) without SA_RESTART so SIGINT/SIGTERM/SIGHUP interrupt poll() immediately. */
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sig;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGINT, &sa, NULL);
	(void)sigaction(SIGTERM, &sa, NULL);
	sa.sa_handler = on_hup;
	(void)sigaction(SIGHUP, &sa, NULL);
	sa.sa_handler = SIG_IGN;
	(void)sigaction(SIGXFSZ, &sa, NULL);
	(void)sigaction(SIGPIPE, &sa, NULL);

	if (!standby && !g_xdp_attached) {
		if (attach_pair(out_arg, in_arg, ATTACH_DEFAULT, cfg_err, sizeof(cfg_err))) {
			fprintf(stderr, "%s\n", cfg_err);
			goto startup_fail;
		}
	}

	if (start_async_logs()) {
		perror("log worker");
		if (control_opened) { control_close(); control_opened = 0; }
		if (audit_opened && audit_file) { fclose(audit_file); audit_file = NULL; audit_opened = 0; }
		if (log_file) { fclose(log_file); log_file = NULL; }
		goto startup_fail;
	}
	audit_opened = 0; /* Now owned by async_log workers */
	enable_async_confirmation();
	enable_async_commits();
	maintain_logs();
	audit("start", g_xdp_attached ? "accepted" : "standby");


	if (telemetry_begin_record(log_file)) {
		if (g_xdp_attached) {
			char qout[IFNAMSIZ * 6 + 1], qin[IFNAMSIZ * 6 + 1];
			json_escape_field(qout, sizeof(qout), g_ifnames[0]);
			json_escape_field(qin, sizeof(qin), g_ifnames[1]);
			fprintf(log_file, "{\"version\":%u,\"t\":%.3f,\"ev\":\"start\",\"boot_id\":\"%s\",\"instance_id\":\"%s\","
			              "\"running_gen\":\"%llu\",\"attachment\":\"%.9f\",\"adopted\":%s,"
			              "\"out\":\"%s\",\"in\":\"%s\",\"enforce\":%d,\"cpus\":%d,"
			              "\"counter_scope\":\"attachment_all_ingress\",\"xdp\":[\"%s\",\"%s\"],"
			              "\"v5_mode\":\"%s\",\"macro_engine\":\"%s\",\"blind_egress\":%u}\n",
			        LAPIS_SCHEMA_VERSION, mono(), daemon_boot_id, daemon_instance,
			        (unsigned long long)bundle_gen, attached_at, adopted_links ? "true" : "false",
			        qout, qin, !!(running_cfg->flags & F_ENFORCE), ncpu,
			        g_attached_flags[0] == XDP_FLAGS_DRV_MODE ? "native" : "generic", !g_ifs[1] ? "none" : (g_attached_flags[1] == XDP_FLAGS_DRV_MODE ? "native" : "generic"),
			        detection_mode_name(running_cfg->detection_mode), macro_engine_name(running_cfg->macro_active_eng), (unsigned)running_cfg->blind_egress);
		} else {
			fprintf(log_file, "{\"version\":%u,\"t\":%.3f,\"ev\":\"start\",\"boot_id\":\"%s\",\"standby\":true,\"enforce\":%d,\"cpus\":%d,"
			              "\"v5_mode\":\"%s\",\"macro_engine\":\"%s\",\"blind_egress\":%u}\n",
			        LAPIS_SCHEMA_VERSION, mono(), daemon_boot_id, !!(running_cfg->flags & F_ENFORCE), ncpu,
			        detection_mode_name(running_cfg->detection_mode), macro_engine_name(running_cfg->macro_active_eng), (unsigned)running_cfg->blind_egress);
		}
		telemetry_flush(log_file);
	}

	/* W4-03: explicitly initialize events_remaining before ringbuf registration & drain. */
	unsigned events_remaining = EVENT_BATCH;
	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(m_ev), bounded_event, &events_remaining, NULL);
	if (!rb) {
		fprintf(stderr, "ring buffer failed\n");
		control_close();
		int log_failed = stop_async_logs(2000);
		if (observer_link >= 0) close(observer_link);
		/* D05: Preserve adopted pinned links if late startup fails; detach only fresh attachments. */
		if (!adopted_links) (void)detach_pair();
		if (pin_lock >= 0) close(pin_lock);
		if (config_lock >= 0) close(config_lock);
		acl_map_fds_close(&acl_map_fds);
		warm_adopt_release();
		bpf_object__close(o);
		if (log_failed) _Exit(2);
		return 2;
	}
	int rb_fd = ring_buffer__epoll_fd(rb);
	latency_probe_restore_persisted();
	notify_systemd_ready();
	if (!g_xdp_attached)
		fprintf(stderr, "LAPIS ready in standby. Control socket: %s. Log: %s\n", ctl_socket_path, log_path);
	int runtime_error = 0;
	/* A17-2: use CLOCK_BOOTTIME (boot_s()) consistently across the main loop & confirm_deadline. */
	double t0 = boot_s(), last_health = t0;
	double next_socket_check = t0 + 1.0;
	double next_trial_sync = 0;
	while (!stop_req) {
		if (reopen_req) {
			reopen_req = 0;
			reopen_logs();
		}
		maintain_logs();
		double now = boot_s();
		if (now >= next_socket_check) {
			struct stat current;
			if (lstat(ctl_socket_path, &current) && errno == ENOENT) {
				if (control_open()) {
					fprintf(stderr, "cannot restore control socket %s: %s\n", ctl_socket_path, strerror(errno));
				} else {
					audit("control-socket", "restored");
					fprintf(stderr, "Restored control socket %s\n", ctl_socket_path);
				}
			}
			next_socket_check = now + 1.0;
		}
		double wait_s = 0.2;
		if (control_buffered()) wait_s = 0;
		if (confirm_pending && confirm_deadline > 0 && now >= next_trial_sync) {
			double rem = confirm_deadline - now;
			if (rem < wait_s) wait_s = rem > 0.0 ? rem : 0.0;
		}
		if (seconds > 0) {
			double rem = (t0 + seconds) - now;
			if (rem < wait_s) wait_s = rem > 0.0 ? rem : 0.0;
		}
		int timeout_ms = (int)(wait_s * 1000.0);
		if (timeout_ms < 1 && wait_s > 0.0) timeout_ms = 1;
		struct pollfd pfds[2 + LAPIS_CONTROL_POLL_MAX + LAPIS_CONFIRM_POLL_MAX];
		nfds_t nfds = 0;
		pfds[nfds++] = (struct pollfd){ .fd = rb_fd, .events = POLLIN };
		nfds += control_poll_fds(pfds + nfds);
		int scope_index = -1, scope_monitor = local_scope_poll_fd();
		if (scope_monitor >= 0) {
			scope_index = nfds;
			pfds[nfds++] = (struct pollfd){ .fd = scope_monitor, .events = POLLIN };
		}
		nfds_t probe_index = nfds;
		nfds_t probe_fds = confirm_probe_poll_fds(pfds + probe_index);
		nfds += probe_fds;
		int prc = poll(pfds, nfds, confirm_probe_timeout_ms(timeout_ms));
		if (prc < 0) {
			if (errno == EINTR) continue;
			runtime_error = 1; break;
		}
		if (pfds[0].revents & POLLIN) {
			events_remaining = EVENT_BATCH;
			int crc = ring_buffer__consume_n ? ring_buffer__consume_n(rb, EVENT_BATCH) : ring_buffer__consume(rb);
			if (crc < 0 && crc != -EINTR && crc != -EAGAIN) { runtime_error = 1; break; }
		}
		local_scope_tick(scope_index >= 0 && (pfds[scope_index].revents & (POLLIN | POLLERR)));
		confirm_probe_poll(pfds + probe_index, probe_fds);
		control_poll();
		acl_dynamic_tick();
		if (control_fault) { runtime_error = 1; break; }
		ctl_peer_valid = 0;
		sync_pending_commit();
		double post_now = boot_s();
		if (confirm_pending && post_now >= next_trial_sync) {
			if (sync_pending_trial()) {
				audit("transaction", "reconciliation-failed");
				next_trial_sync = post_now + 1.0;
			} else {
				next_trial_sync = 0;
			}
		}
		if (!confirm_pending) next_trial_sync = 0;
		if (seconds > 0 && post_now - t0 >= seconds) break;
		if (g_xdp_attached && post_now - last_health >= 5.0) {
			health(m_ts, !!(running_cfg->flags & F_ENFORCE), 0, running_cfg->window_ns / 1e9);
			last_health = post_now;
		}
	}
	/* Stop the producer before consuming its final queued events. The open
	 * window remains explicitly excluded; it is not a complete training sample. */
	confirm_probe_stop();
	(void)ctl_sync_confirm_probe_guard();
	unsigned pre_detach_if0 = g_xdp_attached ? g_ifs[0] : 0;
	unsigned pre_detach_if1 = g_xdp_attached ? g_ifs[1] : 0;
	double pre_detach_att = g_xdp_attached ? attached_at : 0.0;
	if ((g_xdp_attached || egress_cleanup_pending()) && detach_pair()) {
		runtime_error = 1;
		if (g_xdp_attached) (void)run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
	}
	if (observer_link >= 0) close(observer_link);
	/* A04-11: bound shutdown ringbuf drain by batch count and 2s deadline to prevent hang. */
	{
		__u64 drain_deadline = boot_ns() + 2ULL * L_NS;
		for (unsigned iter = 0; iter < SHUTDOWN_DRAIN_MAX_BATCHES; iter++) {
			if (boot_ns() >= drain_deadline) break;
			events_remaining = EVENT_BATCH;
			int rc = ring_buffer__poll(rb, 0);
			if (rc == -EINTR || rc == -EAGAIN) continue;
			if (rc < 0) { runtime_error = 1; break; }
			if (rc == 0) break;
		}
	}
	latency_probe_stop();
	emit_verdict_ex(0, pre_detach_if0, pre_detach_if1, pre_detach_att); /* final cumulative sample; epoch 0 means shutdown */
	health(m_ts, !!(running_cfg->flags & F_ENFORCE), 0, running_cfg->window_ns / 1e9);
	ring_buffer__free(rb);
	ctl_close_client();
	control_close();
	audit("stop", runtime_error ? "error" : "accepted");
	int commit_failed = stop_commit_writer(2000);
	int cleanup_failed = stop_cleanup_worker(2000);
	int config_failed = stop_confirmation_writer(2000) || commit_failed || cleanup_failed;
	if (config_failed) runtime_error = 1;
	if (telemetry_begin_record(log_file)) {
		fprintf(log_file, "{\"t\":%.3f,\"ev\":\"stop\",\"window_events\":%llu,\"invalid\":%llu,\"blocks\":%llu,\"v5_src_events\":%llu,\"verdict_read_errors\":%llu,\"runtime_error\":%d,\"active_tail_excluded\":true}\n", mono(), n_window_events, n_invalid, n_blocks, n_micro_src, verdict_errors, runtime_error);
		telemetry_flush(log_file);
	}
	int dyn_failed = acl_dynamic_shutdown(2000);
	if (dyn_failed) runtime_error = 1;
	int log_failed = stop_async_logs(2000);
	if (log_failed) runtime_error = 1;
	/* A timed-out worker may still hold the captured map and storage FDs. */
	if (log_failed || config_failed || dyn_failed) _Exit(1);
	if (pin_lock >= 0) close(pin_lock);
	if (config_lock >= 0) close(config_lock);
	acl_map_fds_close(&acl_map_fds);
	warm_adopt_release();
	bpf_object__close(o);
	return runtime_error ? 1 : 0;

startup_fail:
	/* A04-3/D05: Clean up fresh XDP/TC egress attachments and observer link on startup error,
	 * but NEVER unpin/detach already-adopted links if a late service setup step failed. */
	if (control_opened) control_close();
	if (audit_opened && audit_file) { fclose(audit_file); audit_file = NULL; }
	if (observer_link >= 0) close(observer_link);
	if (!adopted_links && (g_xdp_attached || egress_cleanup_pending())) {
		if (detach_pair() && g_xdp_attached)
			(void)run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
	}
	if (pin_lock >= 0) close(pin_lock);
	if (config_lock >= 0) close(config_lock);
	acl_map_fds_close(&acl_map_fds);
	warm_adopt_release();
	bpf_object__close(o);
	return 2;
}

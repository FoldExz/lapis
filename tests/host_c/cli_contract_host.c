/* Mock-free End-to-End CLI-to-Daemon wire contract server harness.
 * Links directly against $(DAEMON_OBJS) and serves a real AF_UNIX control
 * socket via control_open() + control_poll() -> ctl_command(). Only low-level
 * libbpf map syscalls are stubbed in-memory. The privileged mode installs a
 * real multi_blocks_fd and exercises distinct kernel-authenticated peers. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "daemon_state.h"
#include "acl_blocks.h"
#include "cfg_store.h"
#include "ctl_server.h"
#include "netif_xdp.h"
#include "telemetry.h"
#include "async_log.h"
#include "lapis/userspace/bundle.h"

static volatile sig_atomic_t stop_requested = 0;

static void on_stop_signal(int sig)
{
	(void)sig;
	stop_requested = 1;
}

/* ---- Minimal in-memory libbpf syscall stubs (no command-layer mocks) ---- */
enum {
	STUB_BUNDLE_FD = 10000,
	STUB_TX_FD,
	STUB_META_FD,
	STUB_SVC_FD,
	STUB_MODE_FD,
	STUB_BUDGET_FD,
	STUB_METER_FD,
	STUB_BLOCKS_FD,
	STUB_OPS_BLOCKS_FD,
	STUB_OPS_CTRL_FD,
	STUB_TS_FD,
	STUB_VERDICT_FD,
	STUB_MICRO_SRC_FD,
	STUB_ACL_EP4_FD,
	STUB_ACL_SCHED_FD,
	STUB_ADM_PROG_FD,
};

static int stub_adm_prog_sentinel;

int __real_bpf_map_lookup_elem(int fd, const void *key, void *value);
int __real_bpf_map_lookup_elem_flags(int fd, const void *key, void *value, __u64 flags);
int __real_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags);
int __real_bpf_map_delete_elem(int fd, const void *key);
int __real_bpf_map_get_next_key(int fd, const void *key, void *next_key);
int __real_bpf_obj_get_info_by_fd(int fd, void *info, __u32 *len);
int __real_bpf_map_create(enum bpf_map_type type, const char *name, __u32 ks, __u32 vs,
                         __u32 max, const struct bpf_map_create_opts *opts);
int __real_bpf_map_lookup_batch(int fd, void *in_batch, void *out_batch, void *keys,
                               void *values, __u32 *count, const struct bpf_map_batch_opts *opts);
int __real_bpf_map_update_batch(int fd, const void *keys, const void *values, __u32 *count,
                               const struct bpf_map_batch_opts *opts);

int __wrap_bpf_program__fd(const struct bpf_program *prog)
{
	return prog ? STUB_ADM_PROG_FD : -1;
}

static struct lapis_gen_bundle stub_bundles[LAPIS_BUNDLE_SLOTS];
static struct lapis_tx_ctrl stub_tx;
static struct lapis_runtime_meta stub_meta;
static struct mode_s stub_modes[LAPIS_BUNDLE_SLOTS * C_N];
static struct tstate stub_ts;
static struct lapis_ops_block_ctrl stub_ops_ctrl[LAPIS_OPS_CTRL_SLOTS];

int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	if (fd >= 0 && fd == multi_blocks_fd)
		return __real_bpf_map_lookup_elem(fd, key, value);
	if (fd == STUB_TX_FD) {
		memcpy(value, &stub_tx, sizeof(stub_tx));
		return 0;
	}
	if (fd == STUB_META_FD) {
		memcpy(value, &stub_meta, sizeof(stub_meta));
		return 0;
	}
	if (fd == STUB_BUNDLE_FD) {
		__u32 k = *(const __u32 *)key;
		if (k >= LAPIS_BUNDLE_SLOTS) { errno = EINVAL; return -1; }
		memcpy(value, &stub_bundles[k], sizeof(stub_bundles[k]));
		return 0;
	}
	if (fd == STUB_MODE_FD) {
		__u32 k = *(const __u32 *)key;
		if (k >= LAPIS_BUNDLE_SLOTS * C_N) { errno = EINVAL; return -1; }
		memcpy(value, &stub_modes[k], sizeof(stub_modes[k]));
		return 0;
	}
	if (fd == STUB_TS_FD) {
		memcpy(value, &stub_ts, sizeof(stub_ts));
		return 0;
	}
	if (fd == STUB_OPS_CTRL_FD) {
		__u32 k = *(const __u32 *)key;
		if (k >= LAPIS_OPS_CTRL_SLOTS) { errno = EINVAL; return -1; }
		memcpy(value, &stub_ops_ctrl[k], sizeof(stub_ops_ctrl[k]));
		return 0;
	}
	if (fd == STUB_VERDICT_FD) {
		memset(value, 0, (size_t)g_ncpu * sizeof(__u64));
		return 0;
	}
	if (fd == STUB_BUDGET_FD) {
		memset(value, 0, (size_t)g_ncpu * sizeof(struct slice));
		return 0;
	}
	if (fd == policy_maps.meter_pool) {
		memset(value, 0, sizeof(lapis_meter));
		return 0;
	}
	errno = ENOENT;
	return -1;
}

int __wrap_bpf_map_lookup_elem_flags(int fd, const void *key, void *value, __u64 flags)
{
	if (fd >= 0 && fd == multi_blocks_fd)
		return __real_bpf_map_lookup_elem_flags(fd, key, value, flags);
	return __wrap_bpf_map_lookup_elem(fd, key, value);
}

int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	if (fd >= 0 && fd == multi_blocks_fd)
		return __real_bpf_map_update_elem(fd, key, value, flags);
	if (fd == STUB_TX_FD) {
		memcpy(&stub_tx, value, sizeof(stub_tx));
		return 0;
	}
	if (fd == STUB_META_FD) {
		memcpy(&stub_meta, value, sizeof(stub_meta));
		return 0;
	}
	if (fd == STUB_BUNDLE_FD) {
		__u32 k = *(const __u32 *)key;
		if (k >= LAPIS_BUNDLE_SLOTS) { errno = EINVAL; return -1; }
		memcpy(&stub_bundles[k], value, sizeof(stub_bundles[k]));
		return 0;
	}
	if (fd == STUB_MODE_FD) {
		__u32 k = *(const __u32 *)key;
		if (k >= LAPIS_BUNDLE_SLOTS * C_N) { errno = EINVAL; return -1; }
		memcpy(&stub_modes[k], value, sizeof(stub_modes[k]));
		return 0;
	}
	if (fd == STUB_OPS_CTRL_FD) {
		__u32 k = *(const __u32 *)key;
		if (k >= LAPIS_OPS_CTRL_SLOTS) { errno = EINVAL; return -1; }
		memcpy(&stub_ops_ctrl[k], value, sizeof(stub_ops_ctrl[k]));
		return 0;
	}
	return 0;
}

int __wrap_bpf_map_delete_elem(int fd, const void *key)
{
	if (fd >= 0 && fd == multi_blocks_fd)
		return __real_bpf_map_delete_elem(fd, key);
	return 0;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next_key)
{
	if (fd >= 0 && fd == multi_blocks_fd)
		return __real_bpf_map_get_next_key(fd, key, next_key);
	errno = ENOENT;
	return -1;
}

int __wrap_bpf_map_lookup_batch(int fd, void *in_batch, void *out_batch, void *keys,
                                void *values, __u32 *count, const struct bpf_map_batch_opts *opts)
{
	if (fd >= 0 && fd == multi_blocks_fd)
		return __real_bpf_map_lookup_batch(fd, in_batch, out_batch, keys, values, count, opts);
	if (count) *count = 0;
	errno = ENOENT;
	return -ENOENT;
}

int __wrap_bpf_map_update_batch(int fd, const void *keys, const void *values, __u32 *count,
                                const struct bpf_map_batch_opts *opts)
{
	if (fd >= 0 && fd == multi_blocks_fd)
		return __real_bpf_map_update_batch(fd, keys, values, count, opts);
	return 0;
}

int __wrap_bpf_map_create(enum bpf_map_type type, const char *name, __u32 ks, __u32 vs,
                          __u32 max, const struct bpf_map_create_opts *opts)
{
	(void)type; (void)name; (void)ks; (void)vs; (void)max; (void)opts;
	errno = ENOTSUP;
	return -ENOTSUP;
}

int __wrap_bpf_map_freeze(int fd)
{
	(void)fd;
	return 0;
}

int __wrap_bpf_obj_get_info_by_fd(int bpf_fd, void *info, __u32 *info_len)
{
	if (bpf_fd >= 0 && bpf_fd == multi_blocks_fd)
		return __real_bpf_obj_get_info_by_fd(bpf_fd, info, info_len);
	errno = ENOENT;
	return -1;
}

int __wrap_bpf_prog_test_run_opts(int prog_fd, struct bpf_test_run_opts *opts)
{
	(void)prog_fd;
	if (!opts || !opts->data_in) return -EINVAL;
	const unsigned char *in = opts->data_in;
	if (in[14] == ADMIN_TIMER_START || in[14] == ADMIN_TIMER_STOP) {
		opts->retval = XDP_PASS;
		return 0;
	}
	struct lapis_admin_tx req;
	memcpy(&req, in + LAPIS_ADMIN_TX_OFFSET, sizeof(req));
	__s32 result = 0;
	if (stub_tx.state == TX_PENDING && boot_ns() >= stub_tx.deadline_boot_ns)
		stub_tx.state = TX_EXPIRED;
	if (in[14] == ADMIN_ARM_TX) {
		if (req.slot >= LAPIS_BUNDLE_SLOTS || stub_tx.state == TX_PENDING) {
			result = -EBUSY;
		} else {
			stub_tx.cur_slot = req.slot;
			stub_tx.active_gen_id = req.gen_id;
			stub_tx.deadline_boot_ns = req.deadline_boot_ns;
			stub_tx.state = TX_PENDING;
			stub_tx.first_attach = req.first_attach;
			stub_tx.tx_id = req.tx_id;
		}
	} else if (stub_tx.state != TX_PENDING || stub_tx.tx_id != req.tx_id) {
		result = -ESTALE;
	} else if (in[14] == ADMIN_CONFIRM_TX) {
		stub_tx.retired_slot = stub_tx.fallback_slot;
		stub_tx.fallback_slot = stub_tx.cur_slot;
		stub_tx.fallback_gen_id = stub_tx.active_gen_id;
		stub_tx.state = TX_CONFIRMED;
		stub_tx.first_attach = 0;
	} else if (in[14] == ADMIN_EXTEND_TX) {
		if (req.deadline_boot_ns <= boot_ns())
			result = -EINVAL;
		else if (req.gen_id != stub_tx.deadline_boot_ns)
			result = -ESTALE;
		else
			stub_tx.deadline_boot_ns = req.deadline_boot_ns;
	} else if (in[14] == ADMIN_EXPIRE_TX) {
		stub_tx.state = TX_EXPIRED;
	} else {
		result = -EINVAL;
	}
	int expired = stub_tx.state == TX_EXPIRED;
	stub_tx.route = lapis_tx_route(stub_tx.active_gen_id,
	                expired ? stub_tx.fallback_slot : stub_tx.cur_slot,
	                stub_tx.state, stub_tx.first_attach);
	if (opts->data_out)
		memcpy((unsigned char *)opts->data_out + LAPIS_ADMIN_TX_OFFSET, &result, sizeof(result));
	opts->retval = XDP_PASS;
	return 0;
}

int __wrap_bpf_xdp_detach(int ifindex, __u32 flags, const struct bpf_xdp_attach_opts *opts)
{
	(void)ifindex; (void)flags; (void)opts;
	return 0;
}

int __wrap_bpf_xdp_query_id(int ifindex, int flags, __u32 *prog_id)
{
	(void)ifindex; (void)flags;
	if (prog_id) *prog_id = 0;
	return 0;
}

/* Fixture-local group names keep the test independent of system NSS setup.
 * The daemon obtains peer UID, GID and PID from the actual socket. */
int __real_getgrnam_r(const char *name, struct group *group, char *buf,
                     size_t size, struct group **result);
int __wrap_getgrnam_r(const char *name, struct group *group, char *buf,
                     size_t size, struct group **result)
{
	gid_t gid;
	if (!strcmp(name, "lapis-admin"))
		gid = geteuid() == 0 ? 61003 : getegid();
	else if (!strcmp(name, "lapis-ops"))
		gid = 61002;
	else if (!strcmp(name, "lapis-ro"))
		gid = 61001;
	else
		return __real_getgrnam_r(name, group, buf, size, result);
	*group = (struct group){ .gr_gid = gid };
	*result = group;
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s <control_socket_path> <state_dir>\n", argv[0]);
		return 2;
	}
	signal(SIGTERM, on_stop_signal);
	signal(SIGINT, on_stop_signal);
	signal(SIGPIPE, SIG_IGN);

	snprintf(ctl_socket_path, sizeof(ctl_socket_path), "%s", argv[1]);
	snprintf(config_path, sizeof(config_path), "%s/config", argv[2]);
	snprintf(audit_path, sizeof(audit_path), "%s/audit.jsonl", argv[2]);
	snprintf(log_path, sizeof(log_path), "%s/events.jsonl", argv[2]);

	struct lapis_cfg running, candidate, rollback;
	cfg_defaults(&running, 11, 12, 2);
	candidate = rollback = running;
	running_cfg = &running;
	candidate_cfg = &candidate;
	rollback_cfg = &rollback;

	acl_policy_init(&running_acl_policy);
	acl_policy_init(&candidate_acl_policy);
	acl_policy_init(&rollback_acl_policy);

	g_ncpu = 2;
	svc_fd = STUB_SVC_FD;
	bundle_fd = STUB_BUNDLE_FD;
	tx_fd = STUB_TX_FD;
	meta_fd = STUB_META_FD;
	ts_fd = STUB_TS_FD;
	verdict_fd = STUB_VERDICT_FD;
	micro_src_policy_fd = STUB_MICRO_SRC_FD;
	ops_blocks_fd = STUB_OPS_BLOCKS_FD;
	ops_block_ctrl_fd = STUB_OPS_CTRL_FD;
	struct bpf_map_info multi_info = {};
	if (getenv("LAPIS_CLI_CONTRACT_PRIVILEGED")) {
		__u32 info_len = sizeof(multi_info);
		multi_blocks_fd = __real_bpf_map_create(BPF_MAP_TYPE_HASH, "multi_contract",
		                       sizeof(struct acl_rule), sizeof(__u64), LAPIS_ACL_MAX + 1, NULL);
		if (multi_blocks_fd < 0 ||
		    __real_bpf_obj_get_info_by_fd(multi_blocks_fd, &multi_info, &info_len)) {
			perror("cli_contract_host: install multi_blocks_fd");
			return 1;
		}
	}
	char meter_path[512];
	snprintf(meter_path, sizeof(meter_path), "%s/meter_pool.bin", argv[2]);
	int meter_fd = open(meter_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (meter_fd < 0 || ftruncate(meter_fd, (off_t)((size_t)METER_POOL_TOTAL * sizeof(lapis_meter))) != 0) {
		fprintf(stderr, "cli_contract_host: meter_pool backing file failed: %s\n", strerror(errno));
		return 1;
	}
	policy_maps = (struct lapis_policy_maps){
		.blocks = STUB_BLOCKS_FD,
		.meter_pool = meter_fd,
		.mode = STUB_MODE_FD,
		.budgets = STUB_BUDGET_FD,
		.ncpu = 2,
	};
	g_adm_prog = (struct bpf_program *)&stub_adm_prog_sentinel;
	acl_map_fds_reset(&acl_map_fds);
	acl_map_fds.aux_fd = STUB_ACL_SCHED_FD;

	if (init_generation(running_cfg, running_services) != 0) {
		fprintf(stderr, "cli_contract_host: init_generation failed\n");
		return 1;
	}
	if (open_audit_log() != 0) {
		fprintf(stderr, "cli_contract_host: open_audit_log failed\n");
		return 1;
	}
	if (control_open() != 0) {
		fprintf(stderr, "cli_contract_host: control_open(%s) failed: %s\n", ctl_socket_path, strerror(errno));
		return 1;
	}

	/* Let every fixture UID reach the production RBAC gate on this private socket. */
	if (multi_info.id && chmod(ctl_socket_path, 0666)) {
		perror("cli_contract_host: chmod control socket");
		return 1;
	}
	printf("READY %u\n", multi_info.id);
	fflush(stdout);

	while (!stop_requested) {
		struct pollfd fds[LAPIS_CONTROL_POLL_MAX];
		nfds_t n = control_poll_fds(fds);
		int rc = poll(fds, n, 50);
		if (rc < 0 && errno != EINTR) break;
		control_poll();
	}

	control_close();
	if (audit_file) { fclose(audit_file); audit_file = NULL; }
	close(meter_fd);
	if (multi_blocks_fd >= 0) close(multi_blocks_fd);
	return 0;
}

/* Exercise the daemon's actual command and service reconciliation paths with an
 * in-memory map. Kernel loading and NIC attachment are covered separately. */
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <zlib.h>

#include "daemon_state.h"
#include "acl_blocks.h"
#include "acl_dynamic.h"
#include "acl_policy_json.h"
#include "cfg_store.h"
#include "netif_xdp.h"
#include "telemetry.h"
#include "async_log.h"
#include "ctl_server.h"
#include "confirm_probe.h"
#include "latency_probe.h"
#include "local_scope.h"
#include "lapis/ml/micro_detector.h"
#include "lapis/userspace/bundle.h"

static struct ctl_svc mock_services[LAPIS_CTL_MAX_SERVICES];
static struct {
	struct acl_rule multi;
	__u64 expires;
} mock_multi[3];
static struct {
	struct lapis_ops_block_key key;
	struct lapis_ops_block_val val;
	int used;
} mock_ops_ingress[2], mock_ops_manual[2], mock_ops_v6[4];
static struct lapis_ops_block_ctrl mock_ops_ctrl[LAPIS_OPS_CTRL_SLOTS];
static int fail_update_after = -1;
static int store_sync_error, cleanup_clobbers_errno;
int __real_fsync(int fd);
int __real_unlink(const char *path);
int __real_unlinkat(int dirfd, const char *path, int flags);
int __wrap_fsync(int fd)
{
	if (store_sync_error) { errno = store_sync_error; return -1; }
	return __real_fsync(fd);
}
int __wrap_unlink(const char *path)
{
	int rc = __real_unlink(path);
	/* Successful cleanup is allowed to change errno. */
	if (cleanup_clobbers_errno) errno = ENOENT;
	return rc;
}
int __wrap_unlinkat(int dirfd, const char *path, int flags)
{
	int rc = __real_unlinkat(dirfd, path, flags);
	if (cleanup_clobbers_errno) errno = ENOENT;
	return rc;
}

enum { MOCK_BUNDLE_FD = 10000, MOCK_GEN_FD = 10010, MOCK_BLOCK_FD = 10100, MOCK_PROOF_FD = 10200 };
enum { MOCK_OBSERVER_FD = 10300, MOCK_TS_FD, MOCK_VERDICT_FD, MOCK_WHY_FD, MOCK_OPS_BLOCKS_FD, MOCK_OPS_CTRL_FD, MOCK_LINK_FD, MOCK_MICRO_SRC_POL_FD = 10320 };
enum { MOCK_MICRO_SRC_ROWS = 12 };
static struct {
	__u32 ip;
	struct micro_src_policy_ent ent;
	int used;
} mock_micro_srcs[MOCK_MICRO_SRC_ROWS];
static int expire_probe_during_extend;
enum { MOCK_XDP_ID = 42 };
static struct tstate mock_ts;
static int verdict_lookup_error;
static unsigned timer_stop_calls;
static struct {
	__u32 id;
	unsigned calls;
	int detach_error;
	int query_error;
	__u32 link_ifindex;
	__u32 link_prog_id;
} mock_xdp[2];
static int mock_egress_error[2];

static int ops_find(const struct lapis_ops_block_key *k, int *kind_idx_out)
{
	if (k->kind == LAPIS_OPS_KIND_MANUAL) {
		for (int i = 0; i < 2; i++)
			if (mock_ops_manual[i].used && !memcmp(&mock_ops_manual[i].key, k, sizeof(*k))) {
				if (kind_idx_out) *kind_idx_out = i;
				return i;
			}
		return -1;
	}
	if (k->kind == LAPIS_OPS_KIND_INGRESS) {
		for (int i = 0; i < 2; i++)
			if (mock_ops_ingress[i].used && !memcmp(&mock_ops_ingress[i].key, k, sizeof(*k))) {
				if (kind_idx_out) *kind_idx_out = i;
				return 2 + i;
			}
		return -1;
	}
	if (k->kind == LAPIS_OPS_KIND_V6) {
		for (int i = 0; i < 4; i++)
			if (mock_ops_v6[i].used && !memcmp(&mock_ops_v6[i].key, k, sizeof(*k))) {
				if (kind_idx_out) *kind_idx_out = i;
				return 4 + i;
			}
		return -1;
	}
	return -1;
}

static int manual_row_ip(__u32 ip)
{
	struct lapis_ops_block_key k = { .kind = LAPIS_OPS_KIND_MANUAL };
	memcpy(k.addr, &ip, 4);
	int idx = -1;
	return ops_find(&k, &idx) >= 0 ? idx : -1;
}
enum { BLOCK_ROWS = 8 };
struct mock_block_row { struct skey key; struct blocked_ent value; };
static struct mock_block_row mock_blocks[BLOCK_ROWS];
static struct lapis_tx_ctrl mock_tx;
static pthread_mutex_t mock_tx_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int hold_block_copy, block_copy_entered;
static struct lapis_runtime_meta mock_meta;
static struct lapis_gen_bundle mock_slots[LAPIS_BUNDLE_SLOTS];
static struct mode_s mock_modes[LAPIS_BUNDLE_SLOTS * C_N];
static struct slice mock_budgets[LAPIS_BUNDLE_SLOTS * C_N * LV_N][2];
static int fail_timer_start;
static int fail_pin_after = -1;
static int fail_probe_ack;
static unsigned failed_probe_acks;

ssize_t __real_send(int fd, const void *buf, size_t n, int flags);

ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags)
{
	if (fail_probe_ack && n == 3 && !memcmp(buf, "OK\n", 3)) {
		failed_probe_acks++;
		errno = EPIPE;
		return -1;
	}
	return __real_send(fd, buf, n, flags);
}

static int mock_pin_file(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	return fd < 0 ? -1 : close(fd);
}

int __wrap_bpf_obj_pin(int fd, const char *path)
{
	(void)fd;
	if (fail_pin_after == 0) { errno = EIO; return -1; }
	if (fail_pin_after > 0) fail_pin_after--;
	return mock_pin_file(path);
}

int __wrap_bpf_program__pin(struct bpf_program *prog, const char *path)
{
	assert(strcmp(bpf_program__name(prog), "lapis_admin"));
	assert(strcmp(bpf_program__name(prog), "lapis_sockops"));
	return mock_pin_file(path);
}

int __wrap_bpf_program__fd(const struct bpf_program *prog)
{
	(void)prog;
	return MOCK_GEN_FD;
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

int __wrap_bpf_map_get_fd_by_id(__u32 id)
{
	(void)id;
	errno = ENOENT;
	return -ENOENT;
}

static struct mock_block_row *block_rows(int fd)
{
	return (fd >= 0 && fd == policy_maps.blocks) ? mock_blocks : NULL;
}

static int find_block_row(const struct mock_block_row *rows, const struct skey *key)
{
	for (int i = 0; i < BLOCK_ROWS; i++)
		if (rows[i].value.exp_ns && !memcmp(&rows[i].key, key, sizeof(*key))) return i;
	return -1;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next);
int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value);

int __wrap_bpf_map_lookup_batch(int fd, void *in, void *out, void *keys, void *values,
                                 __u32 *count, const struct bpf_map_batch_opts *opts)
{
	assert(!in && !opts && *count >= BLOCK_ROWS);
	struct mock_block_row *rows = block_rows(fd);
	*count = 0;
	if (rows) {
		if (atomic_load(&hold_block_copy)) {
			atomic_store(&block_copy_entered, 1);
			while (atomic_load(&hold_block_copy)) usleep(1000);
		}
		for (int i = 0; i < BLOCK_ROWS; i++) {
			if (!rows[i].value.exp_ns) continue;
			((struct skey *)keys)[*count] = rows[i].key;
			((struct blocked_ent *)values)[(*count)++] = rows[i].value;
		}
	} else {
		size_t key_size;
		size_t value_size = sizeof(__u64);
		if (fd == MOCK_OPS_BLOCKS_FD) {
			key_size = sizeof(struct lapis_ops_block_key);
			value_size = sizeof(struct lapis_ops_block_val);
		} else {
			assert(fd == multi_blocks_fd);
			key_size = sizeof(struct acl_rule);
		}
		for (;;) {
			void *next = (char *)keys + (*count * key_size);
			const void *prev = *count ? (char *)next - key_size : NULL;
			if (__wrap_bpf_map_get_next_key(fd, prev, next)) break;
			assert(!__wrap_bpf_map_lookup_elem(fd, next, (char *)values + (*count * value_size)));
			(*count)++;
		}
	}
	*(__u32 *)out = BLOCK_ROWS;
	errno = ENOENT;
	return -ENOENT;
}

int __wrap_bpf_map_update_batch(int fd, const void *keys, const void *values, __u32 *count,
                                 const struct bpf_map_batch_opts *opts)
{
	(void)fd; (void)keys; (void)values; (void)count; (void)opts;
	errno = ENOTSUP;
	return -ENOTSUP;
}

int __wrap_bpf_obj_get_info_by_fd(int fd, void *info, __u32 *len)
{
	if (fd >= MOCK_LINK_FD && fd < MOCK_LINK_FD + 2) {
		assert(*len >= sizeof(struct bpf_link_info));
		*(struct bpf_link_info *)info = (struct bpf_link_info){
			.type = BPF_LINK_TYPE_XDP, .xdp.ifindex = mock_xdp[fd - MOCK_LINK_FD].link_ifindex,
			.prog_id = mock_xdp[fd - MOCK_LINK_FD].link_prog_id,
		};
		return 0;
	}
	if (fd == MOCK_GEN_FD) {
		assert(*len >= sizeof(struct bpf_prog_info));
		*(struct bpf_prog_info *)info = (struct bpf_prog_info){.id = MOCK_XDP_ID};
		return 0;
	}
	if (block_rows(fd)) {
		*(struct bpf_map_info *)info = (struct bpf_map_info){
			.type = BPF_MAP_TYPE_LRU_HASH, .key_size = sizeof(struct skey),
			.value_size = sizeof(struct blocked_ent), .max_entries = LAPIS_BLOCK_MAX,
		};
		return 0;
	}
	if (fd == MOCK_OPS_BLOCKS_FD) {
		assert(*len >= sizeof(struct bpf_map_info));
		*(struct bpf_map_info *)info = (struct bpf_map_info){
			.type = BPF_MAP_TYPE_HASH, .key_size = sizeof(struct lapis_ops_block_key),
			.value_size = sizeof(struct lapis_ops_block_val), .max_entries = 65536,
		};
		return 0;
	}
	assert(fd == bundle_fd);
	assert(*len >= sizeof(struct bpf_map_info));
	*(struct bpf_map_info *)info = (struct bpf_map_info){
		.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(__u32),
		.value_size = sizeof(struct lapis_gen_bundle),
		.max_entries = LAPIS_BUNDLE_SLOTS,
	};
	return 0;
}

int __wrap_bpf_map_lookup_elem_flags(int fd, const void *key, void *value, __u64 flags)
{
	assert(fd == tx_fd && !*(const __u32 *)key && flags == BPF_F_LOCK);
	pthread_mutex_lock(&mock_tx_lock);
	*(struct lapis_tx_ctrl *)value = mock_tx;
	pthread_mutex_unlock(&mock_tx_lock);
	return 0;
}

int __wrap_bpf_prog_test_run_opts(int fd, struct bpf_test_run_opts *opts)
{
	assert(fd == MOCK_GEN_FD);
	const unsigned char *in = opts->data_in;
	if (in[14] == ADMIN_TIMER_START) {
		assert(mock_tx.state == TX_CONFIRMED || mock_tx.state == TX_PENDING);
		assert(!(mock_slots[lapis_active_slot(&mock_tx)].cfg.flags & F_PASSIVE));
		if (fail_timer_start) return -EIO;
		opts->retval = XDP_PASS;
		return 0;
	}
	if (in[14] == ADMIN_TIMER_STOP) {
		timer_stop_calls++;
		opts->retval = XDP_PASS;
		return 0;
	}
	struct lapis_admin_tx req;
	memcpy(&req, in + LAPIS_ADMIN_TX_OFFSET, sizeof(req));
	__s32 result = 0;
	if (mock_tx.state == TX_PENDING && boot_ns() >= mock_tx.deadline_boot_ns)
		mock_tx.state = TX_EXPIRED;
	if (in[14] == ADMIN_ARM_TX) {
		assert(req.slot < LAPIS_BUNDLE_SLOTS &&
		       (!mock_tx.state || req.slot != lapis_active_slot(&mock_tx)) &&
		       mock_slots[req.slot].gen_id == req.gen_id);
		assert(mock_tx.state != TX_PENDING && req.deadline_boot_ns > boot_ns());
		if (req.first_attach)
			assert((mock_slots[mock_tx.fallback_slot].cfg.flags & (F_PASSIVE | F_ENFORCE)) == F_PASSIVE);
		mock_tx.cur_slot = req.slot;
		mock_tx.active_gen_id = req.gen_id;
		mock_tx.deadline_boot_ns = req.deadline_boot_ns;
		mock_tx.state = TX_PENDING;
		mock_tx.first_attach = req.first_attach;
		mock_tx.tx_id = req.tx_id;
	} else if (mock_tx.state != TX_PENDING || mock_tx.tx_id != req.tx_id) {
		result = -ESTALE;
	} else if (in[14] == ADMIN_CONFIRM_TX) {
		mock_tx.retired_slot = mock_tx.fallback_slot;
		mock_tx.fallback_slot = mock_tx.cur_slot;
		mock_tx.fallback_gen_id = mock_tx.active_gen_id;
		mock_tx.state = TX_CONFIRMED;
		mock_tx.first_attach = 0;
	} else if (in[14] == ADMIN_EXTEND_TX) {
		if (req.deadline_boot_ns <= boot_ns())
			result = -EINVAL;
		else if (req.gen_id != mock_tx.deadline_boot_ns)
			result = -ESTALE;
		else {
			mock_tx.deadline_boot_ns = req.deadline_boot_ns;
			if (expire_probe_during_extend) {
				expire_probe_during_extend = 0;
				confirm_probe_stop();
			}
		}
	} else {
		assert(in[14] == ADMIN_EXPIRE_TX);
		mock_tx.state = TX_EXPIRED;
	}
	int expired = mock_tx.state == TX_EXPIRED;
	mock_tx.route = lapis_tx_route(mock_tx.active_gen_id,
	                expired ? mock_tx.fallback_slot : mock_tx.cur_slot, mock_tx.state, mock_tx.first_attach);
	memcpy((unsigned char *)opts->data_out + LAPIS_ADMIN_TX_OFFSET, &result, sizeof(result));
	opts->retval = XDP_PASS;
	return 0;
}

int __wrap_bpf_xdp_detach(int ifindex, __u32 flags, const struct bpf_xdp_attach_opts *opts)
{
	assert(ifindex == 11 || ifindex == 12);
	assert(flags == XDP_FLAGS_SKB_MODE && opts->old_prog_fd == MOCK_GEN_FD);
	int index = ifindex - 11;
	mock_xdp[index].calls++;
	if (mock_xdp[index].detach_error) return mock_xdp[index].detach_error;
	if (mock_xdp[index].id != MOCK_XDP_ID) return -EEXIST;
	mock_xdp[index].id = 0;
	return 0;
}

int __wrap_bpf_xdp_query_id(int ifindex, int flags, __u32 *id)
{
	assert((ifindex == 11 || ifindex == 12) && flags == XDP_FLAGS_SKB_MODE);
	if (mock_xdp[ifindex - 11].query_error) return mock_xdp[ifindex - 11].query_error;
	*id = mock_xdp[ifindex - 11].id;
	return 0;
}

int __wrap_egress_check_slot(unsigned slot, unsigned ifindex)
{
	if (g_xdp_attached && slot < 2 && g_ifs[slot] == ifindex)
		return mock_egress_error[slot];
	return -ENOENT;
}

static int multi_slot(const void *key)
{
	for (int i = 0; i < 3; i++)
		if (mock_multi[i].expires && !memcmp(key, &mock_multi[i].multi, sizeof(struct acl_rule))) return i;
	return -1;
}

int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	if (fd == MOCK_MICRO_SRC_POL_FD) {
		__u32 ip = *(const __u32 *)key;
		for (int i = 0; i < MOCK_MICRO_SRC_ROWS; i++) {
			if (mock_micro_srcs[i].used && mock_micro_srcs[i].ip == ip) {
				*(struct micro_src_policy_ent *)value = mock_micro_srcs[i].ent;
				return 0;
			}
		}
		errno = ENOENT;
		return -ENOENT;
	}
	if (fd == MOCK_OPS_BLOCKS_FD) {
		int idx = -1;
		int slot = ops_find(key, &idx);
		if (slot < 0) { errno = ENOENT; return -ENOENT; }
		const struct lapis_ops_block_key *k = key;
		if (k->kind == LAPIS_OPS_KIND_MANUAL) *(struct lapis_ops_block_val *)value = mock_ops_manual[idx].val;
		else if (k->kind == LAPIS_OPS_KIND_INGRESS) *(struct lapis_ops_block_val *)value = mock_ops_ingress[idx].val;
		else *(struct lapis_ops_block_val *)value = mock_ops_v6[idx].val;
		return 0;
	}
	if (fd == MOCK_OPS_CTRL_FD) {
		__u32 idx = *(const __u32 *)key;
		assert(idx < LAPIS_OPS_CTRL_SLOTS);
		*(struct lapis_ops_block_ctrl *)value = mock_ops_ctrl[idx];
		return 0;
	}
	if (fd == MOCK_TS_FD) {
		assert(!*(const __u32 *)key);
		*(struct tstate *)value = mock_ts;
		return 0;
	}
	if (fd == MOCK_VERDICT_FD) {
		if (verdict_lookup_error) return -EIO;
		memset(value, 0, g_ncpu * sizeof(__u64));
		return 0;
	}
	if (fd == MOCK_WHY_FD) {
		memset(value, 0, g_ncpu * sizeof(struct why_s));
		return 0;
	}
	if (fd == MOCK_OBSERVER_FD) {
		assert(!*(__u32 const *)key && g_ncpu == 2);
		__u64 *counts = value;
		counts[0] = 3;
		counts[1] = 7;
		return 0;
	}
	struct mock_block_row *rows = block_rows(fd);
	if (rows) {
		int row = find_block_row(rows, key);
		if (row < 0) { errno = ENOENT; return -ENOENT; }
		*(struct blocked_ent *)value = rows[row].value;
		return 0;
	}
	if (fd == policy_maps.mode) {
		*(struct mode_s *)value = mock_modes[*(const __u32 *)key];
		return 0;
	}
	if (fd == policy_maps.budgets) {
		memcpy(value, mock_budgets[*(const __u32 *)key], sizeof(mock_budgets[0]));
		return 0;
	}
	if (fd == meta_fd) { *(struct lapis_runtime_meta *)value = mock_meta; return 0; }
	if (fd == bundle_fd) {
		__u32 i = *(const __u32 *)key;
		assert(i < LAPIS_BUNDLE_SLOTS);
		*(struct lapis_gen_bundle *)value = mock_slots[i];
		return 0;
	}
	assert(fd == multi_blocks_fd);
	int slot = multi_slot(key);
	if (slot >= 0) {
		*(__u64 *)value = mock_multi[slot].expires;
		return 0;
	}
	errno = ENOENT;
	return -1;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next)
{
	if (fd == MOCK_OPS_BLOCKS_FD) {
		int start = key ? ops_find(key, NULL) + 1 : 0;
		for (int slot = start; slot < 8; slot++) {
			if (slot < 2) {
				if (!mock_ops_manual[slot].used) continue;
				*(struct lapis_ops_block_key *)next = mock_ops_manual[slot].key;
				return 0;
			} else if (slot < 4) {
				if (!mock_ops_ingress[slot - 2].used) continue;
				*(struct lapis_ops_block_key *)next = mock_ops_ingress[slot - 2].key;
				return 0;
			} else {
				if (!mock_ops_v6[slot - 4].used) continue;
				*(struct lapis_ops_block_key *)next = mock_ops_v6[slot - 4].key;
				return 0;
			}
		}
		errno = ENOENT;
		return -ENOENT;
	}
	if (fd == multi_blocks_fd) {
		int prev = key ? multi_slot(key) : -1;
		for (int i = prev + 1; i < 3; i++) {
			if (!mock_multi[i].expires) continue;
			memcpy(next, &mock_multi[i].multi, sizeof(struct acl_rule));
			return 0;
		}
		errno = ENOENT;
		return -1;
	}
	if (fd == MOCK_MICRO_SRC_POL_FD) {
		int start = 0;
		if (key) {
			__u32 kip = *(const __u32 *)key;
			int found = -1;
			for (int i = 0; i < MOCK_MICRO_SRC_ROWS; i++)
				if (mock_micro_srcs[i].used && mock_micro_srcs[i].ip == kip) { found = i; break; }
			start = found >= 0 ? found + 1 : 0;
		}
		for (int i = start; i < MOCK_MICRO_SRC_ROWS; i++) {
			if (!mock_micro_srcs[i].used) continue;
			*(__u32 *)next = mock_micro_srcs[i].ip;
			return 0;
		}
		errno = ENOENT;
		return -ENOENT;
	}
	struct mock_block_row *rows = block_rows(fd);
	if (rows) {
		int prev = key ? find_block_row(rows, key) : -1;
		for (int i = prev + 1; i < BLOCK_ROWS; i++) {
			if (!rows[i].value.exp_ns) continue;
			*(struct skey *)next = rows[i].key;
			return 0;
		}
		errno = ENOENT;
		return -ENOENT;
	}
	assert(fd == svc_fd);
	struct ctl_svc *current = key ? find_service(mock_services, key) : NULL;
	int start = current ? (int)(current - mock_services) + 1 : 0;
	for (int i = start; i < LAPIS_CTL_MAX_SERVICES; i++) {
		if (!mock_services[i].used) continue;
		memcpy(next, &mock_services[i].key, sizeof(struct svc_key));
		return 0;
	}
	errno = ENOENT;
	return -1;
}

int __wrap_bpf_map_delete_elem(int fd, const void *key)
{
	if (fd == MOCK_OPS_BLOCKS_FD) {
		int idx = -1;
		if (ops_find(key, &idx) < 0) { errno = ENOENT; return -ENOENT; }
		const struct lapis_ops_block_key *k = key;
		if (k->kind == LAPIS_OPS_KIND_MANUAL) mock_ops_manual[idx].used = 0;
		else if (k->kind == LAPIS_OPS_KIND_INGRESS) mock_ops_ingress[idx].used = 0;
		else mock_ops_v6[idx].used = 0;
		return 0;
	}
	struct mock_block_row *rows = block_rows(fd);
	if (rows) {
		int row = find_block_row(rows, key);
		if (row < 0) { errno = ENOENT; return -ENOENT; }
		rows[row].value.exp_ns = 0;
		return 0;
	}
	if (fd == multi_blocks_fd) {
		int slot = multi_slot(key);
		if (slot >= 0) { mock_multi[slot].expires = 0; return 0; }
		errno = ENOENT;
		return -1;
	}
	assert(fd == svc_fd);
	if (!delete_service(mock_services, key)) return 0;
	errno = ENOENT;
	return -1;
}

int __wrap_bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
	if (fd == MOCK_OPS_BLOCKS_FD) {
		const struct lapis_ops_block_key *k = key;
		int idx = -1;
		ops_find(k, &idx);
		if (k->kind == LAPIS_OPS_KIND_MANUAL) {
			if (idx < 0) for (int i = 0; i < 2; i++) if (!mock_ops_manual[i].used) { idx = i; break; }
			if (idx < 0) { errno = E2BIG; return -E2BIG; }
			mock_ops_manual[idx].key = *k;
			mock_ops_manual[idx].val = *(const struct lapis_ops_block_val *)value;
			mock_ops_manual[idx].used = 1;
			return 0;
		}
		if (k->kind == LAPIS_OPS_KIND_INGRESS) {
			if (idx < 0) for (int i = 0; i < 2; i++) if (!mock_ops_ingress[i].used) { idx = i; break; }
			if (idx < 0) { errno = E2BIG; return -E2BIG; }
			mock_ops_ingress[idx].key = *k;
			mock_ops_ingress[idx].val = *(const struct lapis_ops_block_val *)value;
			mock_ops_ingress[idx].used = 1;
			return 0;
		}
		if (k->kind == LAPIS_OPS_KIND_V6) {
			if (idx < 0) for (int i = 0; i < 4; i++) if (!mock_ops_v6[i].used) { idx = i; break; }
			if (idx < 0) { errno = E2BIG; return -E2BIG; }
			mock_ops_v6[idx].key = *k;
			mock_ops_v6[idx].val = *(const struct lapis_ops_block_val *)value;
			mock_ops_v6[idx].used = 1;
			return 0;
		}
		errno = EINVAL;
		return -EINVAL;
	}
	if (fd == MOCK_OPS_CTRL_FD) {
		__u32 idx = *(const __u32 *)key;
		assert(idx < LAPIS_OPS_CTRL_SLOTS);
		mock_ops_ctrl[idx] = *(const struct lapis_ops_block_ctrl *)value;
		return 0;
	}
	struct mock_block_row *rows = block_rows(fd);
	if (rows) {
		int row = find_block_row(rows, key);
		if (row < 0)
			for (int i = 0; i < BLOCK_ROWS; i++)
				if (!rows[i].value.exp_ns) { row = i; break; }
		assert(row >= 0);
		rows[row] = (struct mock_block_row){.key = *(const struct skey *)key,
		                                    .value = *(const struct blocked_ent *)value};
		return 0;
	}
	if (fd == policy_maps.mode) {
		mock_modes[*(const __u32 *)key] = *(const struct mode_s *)value;
		return 0;
	}
	if (fd == policy_maps.budgets) {
		memcpy(mock_budgets[*(const __u32 *)key], value, sizeof(mock_budgets[0]));
		return 0;
	}
	if (fd == bundle_fd) {
		__u32 i = *(const __u32 *)key;
		assert(i < LAPIS_BUNDLE_SLOTS);
		if (atomic_load(&hold_block_copy)) {
			atomic_store(&block_copy_entered, 1);
			while (atomic_load(&hold_block_copy)) usleep(1000);
		}
		mock_slots[i] = *(const struct lapis_gen_bundle *)value;
		return 0;
	}
	if (fd == tx_fd) { assert(flags == BPF_F_LOCK); mock_tx = *(const struct lapis_tx_ctrl *)value; return 0; }
	if (fd == meta_fd) { mock_meta = *(const struct lapis_runtime_meta *)value; return 0; }
	if (fd == multi_blocks_fd) {
		int slot = multi_slot(key);
		if (slot < 0)
			for (int i = 0; i < 3; i++)
				if (!mock_multi[i].expires) { slot = i; break; }
		if (slot < 0) { errno = E2BIG; return -1; }
		memcpy(&mock_multi[slot].multi, key, sizeof(struct acl_rule));
		mock_multi[slot].expires = *(const __u64 *)value;
		return 0;
	}
	if (fd != svc_fd) return 0;
	if (fail_update_after == 0) {
		fail_update_after = -1;
		errno = EIO;
		return -1;
	}
	if (fail_update_after > 0) fail_update_after--;
	const struct svc_ent *entry = value;
	return set_service(mock_services, key, entry->role);
}

static char last_reply[LAPIS_CTL_MAX_RESPONSE];

static void command_response(const char *request, const char *expected, const char *unexpected)
{
	char line[LAPIS_CTL_MAX_LINE], response[LAPIS_CTL_MAX_RESPONSE];
	int sockets[2];
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
	snprintf(line, sizeof(line), "%s", request);
	ctl_client = sockets[0];
	ctl_command(line);
	close(ctl_client);
	ctl_client = -1;
	ssize_t len = read(sockets[1], response, sizeof(response) - 1);
	if (len <= 0) { fprintf(stderr, "%s returned no response\n", request); exit(1); }
	response[len] = '\0';
	memcpy(last_reply, response, (size_t)len + 1);
	close(sockets[1]);
	if (!strstr(response, expected)) {
		fprintf(stderr, "%s returned %s; expected %s\n", request, response, expected);
		exit(1);
	}
	if (unexpected && strstr(response, unexpected)) {
		fprintf(stderr, "%s returned stale content: %s\n", request, response);
		exit(1);
	}
}

static void command(const char *request, const char *expected)
{
	command_response(request, expected, NULL);
}

static void window_event(__u64 epoch, __u64 start, __u32 cls, int valid)
{
	struct lapis_event event = {
		.version = LAPIS_SCHEMA_VERSION, .type = EV_WINDOW, .cls = cls, .valid = valid,
		.epoch = epoch, .start_ns = start,
	};
	assert(!on_event(NULL, &event, sizeof(event)));
}

static void mock_legacy_pair(void);

static void log_inode_test(void)
{
	char dir[] = "/tmp/lapis-log-test.XXXXXX";
	assert(mkdtemp(dir));
	char events[PATH_MAX], linked[PATH_MAX], rotated[PATH_MAX];
	snprintf(events, sizeof(events), "%s/events.jsonl", dir);
	snprintf(linked, sizeof(linked), "%s/linked.jsonl", dir);
	snprintf(rotated, sizeof(rotated), "%s/rotated.jsonl", dir);
	char saved_log[sizeof(log_path)], saved_audit[sizeof(audit_path)];
	memcpy(saved_log, log_path, sizeof(saved_log));
	memcpy(saved_audit, audit_path, sizeof(saved_audit));
	FILE *original_log = log_file, *original_audit = audit_file;

	assert(!open_event_log(events, 0, 0));
	assert(fputs("event\n", log_file) >= 0 && !fclose(log_file));
	log_file = NULL;
	assert(!link(events, linked));
	assert(open_event_log(events, 0, 1) && !log_file);
	struct stat info;
	assert(!stat(events, &info) && info.st_size == 6);
	assert(!unlink(linked));
	assert(!open_event_log(events, 0, 1));
	assert(!stat(events, &info) && !info.st_size);

	FILE *current = log_file;
	assert(!rename(events, rotated) && !mkfifo(events, 0600));
	snprintf(audit_path, sizeof(audit_path), "%s/audit.jsonl", dir);
	assert(!mkfifo(audit_path, 0600));
	audit_file = NULL;
	assert(open_audit_log());
	reopen_logs();
	assert(log_file == current && !audit_file && fputs("retained\n", log_file) >= 0);
	assert(!unlink(events) && !unlink(audit_path));
	reopen_logs();
	assert(log_file && audit_file);
	assert(!fclose(log_file) && !fclose(audit_file));
	assert(!unlink(events) && !unlink(rotated) && !unlink(audit_path) && !rmdir(dir));

	log_file = original_log;
	audit_file = original_audit;
	memcpy(log_path, saved_log, sizeof(log_path));
	memcpy(audit_path, saved_audit, sizeof(audit_path));
}

static void storage_logging_test(void)
{
	char directory[] = "/tmp/lapis-storage-test.XXXXXX";
	assert(mkdtemp(directory));
	char saved_log[sizeof(log_path)], saved_audit[sizeof(audit_path)], saved_config[sizeof(config_path)];
	memcpy(saved_log, log_path, sizeof(saved_log));
	memcpy(saved_audit, audit_path, sizeof(saved_audit));
	memcpy(saved_config, config_path, sizeof(saved_config));
	FILE *saved_event_stream = log_file, *saved_audit_stream = audit_file;
	snprintf(log_path, sizeof(log_path), "%s/events.jsonl", directory);
	snprintf(audit_path, sizeof(audit_path), "%s/audit.jsonl", directory);
	snprintf(config_path, sizeof(config_path), "%s/config", directory);
	log_file = audit_file = NULL;
	assert(!open_event_log(log_path, 0, -1) && !open_audit_log());
	fputs("original\n", log_file);
	telemetry_flush(log_file);
	assert(!fclose(log_file));
	log_file = NULL;
	assert(!open_event_log(log_path, 0, -1));
	struct stat info;
	assert(!fstat(fileno(log_file), &info) && info.st_size == 9);
	assert(telemetry_begin_record(log_file));
	telemetry_flush(log_file);
	assert(!fstat(fileno(log_file), &info) && info.st_size == 10);
	char report[4096];
	format_storage_json(report, sizeof(report));
	assert(strstr(report, "\"available_bytes\":") && !strstr(report, directory));
	assert(!strstr(report, "\"state\":\"error\""));

	assert(!ftruncate(fileno(log_file), 50ULL << 20));
	assert(fseeko(log_file, 0, SEEK_END) == 0);
	fputs("rotation\n", log_file);
	telemetry_flush(log_file);
	assert(!fstat(fileno(log_file), &info) && info.st_size == 0);
	format_storage_json(report, sizeof(report));
	assert(strstr(report, "\"rotations\":1"));
	char archive[PATH_MAX];
	snprintf(archive, sizeof(archive), "%s/events.jsonl.lapis-1", directory);
	assert(!stat(archive, &info) && info.st_size > (50LL << 20));
	assert(!fclose(audit_file));
	audit_file = NULL;
	snprintf(audit_path, sizeof(audit_path), "%s", archive);
	assert(open_audit_log() && !audit_file);
	snprintf(audit_path, sizeof(audit_path), "%s/audit.jsonl", directory);
	assert(!open_audit_log());

	char obstacle[PATH_MAX];
	snprintf(obstacle, sizeof(obstacle), "%s/events.jsonl.lapis-4", directory);
	assert(!mkdir(obstacle, 0700));
	assert(!ftruncate(fileno(log_file), 50ULL << 20));
	assert(!fseeko(log_file, 0, SEEK_END));
	fputs("rotation failure\n", log_file);
	telemetry_flush(log_file);
	assert(logging_problem());
	assert(!fstat(fileno(log_file), &info));
	off_t before_skip = info.st_size;
	assert(!telemetry_begin_record(log_file));
	assert(!fstat(fileno(log_file), &info) && info.st_size == before_skip);
	assert(!rmdir(obstacle));
	maintain_logs();
	assert(!logging_problem());
	assert(!fstat(fileno(log_file), &info) && info.st_size == 0);
	format_storage_json(report, sizeof(report));
	assert(strstr(report, "\"dropped_records\":1"));

	assert(!fclose(log_file));
	log_file = fopen("/dev/full", "w");
	assert(log_file);
	fputs("lost record\n", log_file);
	telemetry_flush(log_file);
	assert(logging_problem());
	format_storage_json(report, sizeof(report));
	assert(strstr(report, "\"state\":\"error\"") && strstr(report, "\"write_errors\":1"));
	reopen_logs();
	assert(!logging_problem());
	fputs("recovered\n", log_file);
	telemetry_flush(log_file);
	format_storage_json(report, sizeof(report));
	assert(strstr(report, "\"write_errors\":1"));

	assert(!fclose(audit_file));
	audit_file = NULL;
	snprintf(audit_path, sizeof(audit_path), "%s", log_path);
	assert(open_audit_log() && !audit_file);
	char link_path[PATH_MAX];
	snprintf(link_path, sizeof(link_path), "%s/link", directory);
	assert(!link(log_path, link_path));
	assert(open_audit_log() && !audit_file);
	assert(!unlink(link_path));
	assert(!fclose(log_file));
	log_file = NULL;
	assert(!unlink(log_path) && !unlink(archive));
	snprintf(archive, sizeof(archive), "%s/events.jsonl.lapis-2", directory);
	assert(!unlink(archive));
	snprintf(audit_path, sizeof(audit_path), "%s/audit.jsonl", directory);
	assert(!unlink(audit_path) && !rmdir(directory));
	log_file = saved_event_stream;
	audit_file = saved_audit_stream;
	memcpy(log_path, saved_log, sizeof(saved_log));
	memcpy(audit_path, saved_audit, sizeof(saved_audit));
	memcpy(config_path, saved_config, sizeof(saved_config));
}

static void config_record_type_test(void)
{
	char dir[] = "/tmp/lapis-config-test.XXXXXX";
	assert(mkdtemp(dir));
	char regular[PATH_MAX], lock[PATH_MAX], model[PATH_MAX];
	char saved[sizeof(config_path)];
	memcpy(saved, config_path, sizeof(saved));
	snprintf(config_path, sizeof(config_path), "%s/config", dir);
	snprintf(regular, sizeof(regular), "%s/regular", dir);
	snprintf(lock, sizeof(lock), "%s/config.lock", dir);
	snprintf(model, sizeof(model), "%s/config.staging-17.ml", dir);
	struct lapis_cfg cfg;
	cfg_defaults(&cfg, 11, 12, 2);
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES] = {};
	__u64 rev = 0;
	int present = 0;

	assert(!mkfifo(config_path, 0600));
	assert(load_config_file(config_path, &cfg, services, &rev, NULL, &present) && !present);
	assert(!unlink(config_path));
	assert(!save_config_to(regular, &cfg, services, 23, NULL));
	for (unsigned i = 0; i < 4; i++) {
		const int errors[] = {EIO, ENOSPC, EDQUOT, EROFS};
		store_sync_error = errors[i];
		cleanup_clobbers_errno = 1;
		assert(save_config_to(regular, &cfg, services, 24, NULL) == -1);
		assert(errno == errors[i]);
		store_sync_error = cleanup_clobbers_errno = 0;
		assert(!load_config_file(regular, &cfg, services, &rev, NULL, &present));
		assert(present && rev == 23);
	}
	present = 0;
	assert(!symlink(regular, config_path));
	assert(load_config_file(config_path, &cfg, services, &rev, NULL, &present) && !present);
	assert(!unlink(config_path));
	assert(!rename(regular, config_path));
	assert(!load_config_file(config_path, &cfg, services, &rev, NULL, &present) && present && rev == 23);

	char history[PATH_MAX], snapshot[PATH_MAX], stale[PATH_MAX];
	assert(!history_dir(history, sizeof(history)) && !mkdir(history, 0700));
	assert(!history_file(snapshot, sizeof(snapshot), 23) && !symlink(config_path, snapshot));
	assert(!history_file(stale, sizeof(stale), 80) && !mkfifo(stale, 0600));
	struct rev_meta entry = {};
	assert(!history_has_snapshot(23) && !load_history_entries(&entry, 1));
	assert(next_history_rev(24) == 24);
	/* Hardening contract (A07-4/A13-8): save_config_to_with_acl rejects pre-existing symlinks (ELOOP) and FIFOs (EINVAL). */
	assert(save_history_snapshot(&cfg, services, 23, NULL) == -1 && errno == ELOOP && !history_has_snapshot(23));
	assert(save_history_snapshot(&cfg, services, 80, NULL) == -1 && errno == EINVAL);
	assert(!unlink(snapshot));
	assert(!save_history_snapshot(&cfg, services, 23, NULL) && history_has_snapshot(23));
	assert(load_history_entries(&entry, 1) == 1 && entry.rev == 23);
	FILE *corrupt = fopen(snapshot, "r+b");
	assert(corrupt && fputc('x', corrupt) == 'x' && !fclose(corrupt));
	assert(!load_history_entries(&entry, 1));
	assert(!unlink(snapshot) && !unlink(stale) && !rmdir(history));

	assert(!mkfifo(lock, 0600) && claim_config_store(NULL, 0) < 0 && errno == EINVAL);
	(void)model;
	assert(!unlink(lock) && !unlink(config_path) && !rmdir(dir));
	memcpy(config_path, saved, sizeof(saved));
}

static void history_retention_test(void)
{
	char dir[] = "/tmp/lapis-history-test.XXXXXX";
	assert(mkdtemp(dir));
	char saved[sizeof(config_path)], history[PATH_MAX], path[PATH_MAX];
	memcpy(saved, config_path, sizeof(saved));
	snprintf(config_path, sizeof(config_path), "%s/config", dir);
	assert(!history_dir(history, sizeof(history)) && !mkdir(history, 0700));

	const __u64 last_imported_rev = 300, saved_revision = revision;
	for (__u64 rev = 1; rev <= last_imported_rev; rev++) {
		assert(!history_file(path, sizeof(path), rev));
		FILE *imported = fopen(path, "wx");
		assert(imported && fprintf(imported, "version=%u\nmode=observe\nwindow_ms=1000\nrevision=%llu\n",
		                           LAPIS_SCHEMA_VERSION, (unsigned long long)rev) > 0 && !fclose(imported));
	}
	struct rev_meta latest = {};
	assert(load_history_entries(&latest, 1) == 0); /* A13-8: unframed legacy rejected by default */
	cfg_set_allow_legacy_config(1);
	assert(load_history_entries(&latest, 1) == 1 && latest.rev == last_imported_rev);
	cfg_set_allow_legacy_config(0);
	__u64 next_rev = next_history_rev(1);
	assert(next_rev == last_imported_rev + 1);

	struct lapis_cfg cfg;
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES] = {};
	cfg_defaults(&cfg, 11, 12, 2);
	revision = 1;
	assert(!save_history_snapshot(&cfg, services, next_rev, NULL));
	const __u64 saved_base = candidate_base_rev, saved_generation = candidate_generation;
	struct lapis_tx_ctrl saved_tx = mock_tx;
	const int saved_pending = confirm_pending;
	candidate_base_rev = 299;
	candidate_generation = 400;
	mock_tx.state = TX_CONFIRMED;
	confirm_pending = 0;
	command("DELETE-REVISION 300 IF 399", "ERR draft or history changed");
	command("DELETE-REVISION 1 IF 400", "ERR The running revision");
	command("DELETE-REVISION 299 IF 400", "ERR The running revision");
	command("DELETE-REVISION 301 IF 400", "ERR The running revision");
	assert(history_has_snapshot(1) && history_has_snapshot(299) && history_has_snapshot(301));
	mock_tx.state = TX_PENDING;
	command("DELETE-REVISION 300 IF 400", "ERR Finish the pending trial");
	assert(history_has_snapshot(300));
	mock_tx.state = TX_CONFIRMED;
	command("DELETE-REVISION 300 IF 400", "OK revision deleted");
	assert(candidate_generation == 401 && candidate_base_rev == 299 && revision == 1);
	assert(next_history_rev(1) == next_rev + 1);
	command("DELETE-REVISION 300 IF 401", "ERR Revision snapshot is missing");
	candidate_base_rev = saved_base;
	candidate_generation = saved_generation;
	mock_tx = saved_tx;
	confirm_pending = saved_pending;
	for (__u64 rev = 1; rev <= next_rev; rev++) {
		int keep = rev == revision || (rev != 300 && rev > next_rev - LAPIS_HISTORY_MAX);
		assert(history_has_snapshot(rev) == keep);
		if (keep) assert(!history_file(path, sizeof(path), rev) && !unlink(path));
	}
	revision = saved_revision;
	assert(!rmdir(history));
	assert(!mock_pin_file(history) && !next_history_rev(1));
	assert(!unlink(history) && !rmdir(dir));
	memcpy(config_path, saved, sizeof(saved));
}

static void telemetry_recovery_test(void)
{
	ts_fd = MOCK_TS_FD;
	mock_ts = (struct tstate){.ev_drops = 10};
	log_file = tmpfile();
	assert(log_file);
	mock_legacy_pair();
	attached_at = mono();
	window_grace_at = attached_at;
	reset_telemetry_health();
	char why[128];
	assert(!runtime_ready(why, sizeof(why), NULL));
	/* Warm adoption keeps historical attached_at while refreshing window_grace_at. */
	attached_at = mono() - 60.0;
	window_grace_at = mono();
	assert(!runtime_ready(why, sizeof(why), NULL));
	attached_at = window_grace_at;

	__u64 partial_start = mono_ns();
	mock_ts.ev_drops++;
	command("COMMIT 60", "ERR ring buffer events lost");
	for (__u32 cls = 0; cls < C_N; cls++) window_event(1, partial_start, cls, 1);
	command("STATUS", "health=degraded");

	__u64 invalid_start = mono_ns();
	for (__u32 cls = 0; cls < C_N; cls++) window_event(2, invalid_start, cls, 0);
	command("STATUS", "health=degraded");
	__u64 clean_start = mono_ns();
	for (__u32 cls = 0; cls < C_N - 1; cls++) window_event(3, clean_start, cls, 1);
	command("STATUS", "health=degraded");
	window_event(3, clean_start, C_N - 1, 1);
	command("STATUS", "health=ready");
	command("COMMIT 60", "OK committed-confirmed");
	command("ROLLBACK", "OK rolled back");
	assert(mock_ts.ev_drops == 11);

	verdict_fd = MOCK_VERDICT_FD;
	why_fd = MOCK_WHY_FD;
	verdict_lookup_error = 1;
	emit_verdict(3);
	assert(runtime_ready(why, sizeof(why), NULL) && !strcmp(why, "verdict counters unavailable"));
	verdict_lookup_error = 0;
	emit_verdict(4);
	assert(!runtime_ready(why, sizeof(why), NULL) && verdict_errors == 1);
	verdict_fd = why_fd = -1;

	mock_ts.ev_drops++;
	assert(runtime_ready(why, sizeof(why), NULL) && !strcmp(why, "ring buffer events lost"));
	reset_telemetry_health();
	assert(!runtime_ready(why, sizeof(why), NULL));
	command("COMMIT 60", "OK committed-confirmed");
	mock_xdp[1].query_error = -EIO;
	command("STATUS", "health=degraded");
	command("CONFIRM", "ERR cannot verify XDP attachments");
	assert(mock_tx.state == TX_PENDING);
	command("ROLLBACK", "OK rolled back");
	mock_xdp[1].query_error = -ENODEV;
	command("STATUS", "attached=yes out=mock0 in=none");
	command("GET traffic", "ERR XDP attachment pair incomplete");
	command("COMMIT 60", "ERR XDP attachment pair incomplete");
	mock_xdp[1].query_error = 0;
	g_link_fds[0] = MOCK_LINK_FD;
	g_link_fds[1] = MOCK_LINK_FD + 1;
	mock_xdp[0].link_ifindex = 11;
	mock_xdp[1].link_ifindex = 12;
	mock_xdp[0].link_prog_id = mock_xdp[1].link_prog_id = MOCK_XDP_ID;
	assert(!runtime_ready(why, sizeof(why), NULL));
	command("COMMIT 60", "OK committed-confirmed");
	mock_xdp[1].link_prog_id = MOCK_XDP_ID + 1;
	command("CONFIRM", "ERR XDP attachment pair incomplete");
	assert(mock_tx.state == TX_PENDING);
	command("ROLLBACK", "OK rolled back");
	mock_xdp[1].link_prog_id = MOCK_XDP_ID;
	mock_xdp[1].link_ifindex = 0;
	command("STATUS", "attached=yes out=mock0 in=none");
	command("STATUS", "health=degraded");
	mock_xdp[0].link_ifindex = 0;
	command("STATUS", "attached=no out=none in=none");
	g_link_fds[0] = g_link_fds[1] = -1;
	g_xdp_attached = 0;
	ts_fd = -1;
	assert(!fclose(log_file));
	log_file = NULL;
}

static void mock_legacy_pair(void)
{
	g_xdp_attached = 1;
	for (unsigned j = 0; j < 2; j++) {
		g_ifs[j] = 11 + j;
		g_attached_flags[j] = XDP_FLAGS_SKB_MODE;
		snprintf(g_ifnames[j], sizeof(g_ifnames[j]), "mock%u", j);
		mock_xdp[j].id = MOCK_XDP_ID;
		mock_egress_error[j] = 0;
	}
}

static void partial_detach_test(void)
{
	mock_legacy_pair();
	mock_xdp[0].detach_error = -EIO;
	command("DETACH", "ERR XDP detach incomplete");
	command("STATUS", "attached=yes out=mock0 in=none");
	command("STATUS", "health=degraded");
	command("COMMIT 60", "ERR XDP detach incomplete");
	assert(g_ifs[0] == 11 && !g_ifs[1] && !timer_stop_calls);
	assert(mock_xdp[0].id == MOCK_XDP_ID && !mock_xdp[1].id);
	mock_xdp[0].detach_error = 0;
	command("DETACH", "OK detached");
	command("STATUS", "attached=no out=none in=none");
	assert(mock_xdp[0].calls == 2 && mock_xdp[1].calls == 1 && timer_stop_calls == 1);

	mock_legacy_pair();
	mock_xdp[0].id = MOCK_XDP_ID + 1;
	command("DETACH", "OK detached");
	assert(mock_xdp[0].id == MOCK_XDP_ID + 1 && !mock_xdp[1].id && timer_stop_calls == 2);
}

static void remove_pin_files(const char *dir, const char *name)
{
	char path[PATH_MAX];
	assert(snprintf(path, sizeof(path), "%s/%s", dir, name) < (int)sizeof(path));
	DIR *files = opendir(path);
	assert(files);
	int fd = dirfd(files);
	struct dirent *entry;
	while ((entry = readdir(files))) {
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
		assert(!unlinkat(fd, entry->d_name, 0));
	}
	assert(!closedir(files) && !rmdir(path));
}

static void pin_publication_test(const char *object)
{
	char dir[] = "/tmp/lapis-pins-test.XXXXXX";
	assert(mkdtemp(dir));
	snprintf(pin_dir, sizeof(pin_dir), "%s", dir);
	assert(verify_bpffs_magic(dir) != 0);
	g_allow_non_bpffs_for_test = 1;
	assert(!ensure_pin_dir(dir));
	struct bpf_object *obj = bpf_object__open_file(object, NULL);
	assert(obj && !libbpf_get_error(obj));
	assert(lapis_object_profile_matches(obj));
	struct bpf_map *flow = bpf_object__find_map_by_name(obj, "tcp_flow");
	assert(flow && bpf_map__map_flags(flow) == BPF_F_NO_COMMON_LRU);
	unsigned cpus = libbpf_num_possible_cpus();
	struct bpf_map_info legacy = {.type = BPF_MAP_TYPE_LRU_HASH,
		.key_size = sizeof(struct hs_key), .value_size = sizeof(struct flow_ent),
		.max_entries = bpf_map__max_entries(flow)};
	assert(!pinned_map_matches(flow, &legacy));
	struct bpf_map_info sharded = legacy;
	sharded.map_flags = BPF_F_NO_COMMON_LRU;
	sharded.max_entries = (legacy.max_entries + cpus - 1) / cpus * cpus;
	assert(pinned_map_matches(flow, &sharded));
	sharded.map_flags |= BPF_F_RDONLY_PROG;
	assert(!pinned_map_matches(flow, &sharded));
	struct bpf_map *devm = bpf_object__find_map_by_name(obj, "acl_devmap");
	if (devm) {
		struct bpf_map_info dm_info = {
			.type = BPF_MAP_TYPE_DEVMAP_HASH,
			.key_size = sizeof(__u32),
			.value_size = sizeof(__u32),
			.max_entries = LAPIS_ACL_MAX_REDIRECT,
			.map_flags = BPF_F_RDONLY_PROG,
		};
		assert(pinned_map_matches(devm, &dm_info));
		dm_info.map_flags = 0;
		assert(!pinned_map_matches(devm, &dm_info));
	}
	char published[sizeof(dir) + sizeof("/maps/runtime_meta")];
	assert(snprintf(published, sizeof(published), "%s/maps/runtime_meta", dir) < (int)sizeof(published));
	fail_pin_after = 2;
	assert(pin_object(obj) && errno == EIO);
	assert(access(published, F_OK) && errno == ENOENT);
	char staging[sizeof(dir) + sizeof("/maps_staging/cfg_bundles")];
	assert(snprintf(staging, sizeof(staging), "%s/maps_staging", dir) < (int)sizeof(staging));
	assert(!mkdir(staging, 0700));
	assert(snprintf(staging, sizeof(staging), "%s/maps_staging/cfg_bundles", dir) < (int)sizeof(staging));
	assert(!mock_pin_file(staging));
	fail_pin_after = -1;
	assert(!pin_object(obj) && !access(published, F_OK));
	assert(access(staging, F_OK) && errno == ENOENT);
	bpf_object__close(obj);
	remove_pin_files(dir, "maps");
	remove_pin_files(dir, "progs");
	assert(!rmdir(dir));
	g_allow_non_bpffs_for_test = 0;
	pin_dir[0] = '\0';
}

static int mock_budget_fd(size_t entries)
{
	int fd = memfd_create("lapis-test-debt", MFD_CLOEXEC);
	assert(fd >= 0 && !ftruncate(fd, entries * sizeof(lapis_meter)));
	return fd;
}

static void probe_tick(void)
{
	struct pollfd fds[LAPIS_CONFIRM_POLL_MAX];
	nfds_t count = confirm_probe_poll_fds(fds);
	assert(poll(fds, count, 50) >= 0);
	confirm_probe_poll(fds, count);
}

static int probe_connect(const struct sockaddr_in *addr, const char *source)
{
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = ip4(source)};
	assert(fd >= 0 && !bind(fd, (struct sockaddr *)&local, sizeof(local)) &&
	       !connect(fd, (const struct sockaddr *)addr, sizeof(*addr)));
	return fd;
}

static void tcp_probe_test(void)
{
	assert(confirm_probe_configure("0.0.0.0:9876") == -EINVAL);
	assert(confirm_probe_configure("0.1.2.3:9876") == -EINVAL);
	assert(confirm_probe_configure("224.0.0.1:9876") == -EINVAL);
	assert(confirm_probe_configure("255.255.255.255:9876") == -EINVAL);
	assert(!confirm_probe_enabled() && !confirm_probe_is_loopback());
	assert(!confirm_probe_configure("192.0.2.10:9876"));
	assert(confirm_probe_enabled() && !confirm_probe_is_loopback());
	assert(!confirm_probe_configure("127.0.0.1:0"));
	assert(confirm_probe_enabled() && confirm_probe_is_loopback());
	assert(confirm_probe_configure("224.0.0.1:9876") == -EINVAL);
	assert(confirm_probe_is_loopback()); /* Failed reconfigure must preserve prior state. */
	assert(confirm_probe_allow("0.0.0.0/0") == -EINVAL);
	assert(!confirm_probe_allow("127.0.0.0/29"));
	__u32 allow_net[LAPIS_CONFIRM_PEERS], allow_mask[LAPIS_CONFIRM_PEERS];
	assert(confirm_probe_copy_allowlist(allow_net, allow_mask, 0) == -ENOSPC);
	assert(confirm_probe_copy_allowlist(allow_net, allow_mask, LAPIS_CONFIRM_PEERS) == 1);
	assert(allow_net[0] == ip4("127.0.0.0") && allow_mask[0] == htonl(0xFFFFFFF8U));
	char reply[160], token[33], previous[33];
	unsigned port;
	unsigned long long tx;
	int verified;
	struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = ip4("127.0.0.1")};
	/* Loopback endpoint bound to an ingress ifindex cannot accept loopback SYNs. */
	assert(confirm_probe_start(76, boot_ns() + 10 * L_NS, 1, 0) == -EINVAL);
	assert(!confirm_probe_active(76) && confirm_probe_format(76, reply, sizeof(reply)) == -ENOENT);
	assert(!confirm_probe_start(77, boot_ns() + 10 * L_NS, 0, 0));
	assert(confirm_probe_active(77) && !confirm_probe_verified(77) && !confirm_probe_active(78));
	assert(!confirm_probe_format(77, reply, sizeof(reply)));
	assert(sscanf(reply, "OK tx_id=%llu address=127.0.0.1 port=%u token=%32s verified=%d",
	              &tx, &port, previous, &verified) == 4 && tx == 77 && !verified);
	addr.sin_port = htons(port);
	int old = probe_connect(&addr, "127.0.0.1");
	probe_tick(); /* Keep a real connection open across transactions. */
	assert(!confirm_probe_start(78, boot_ns() + 10 * L_NS, 0, 0));
	assert(!confirm_probe_format(78, reply, sizeof(reply)));
	assert(sscanf(reply, "OK tx_id=%llu address=127.0.0.1 port=%u token=%32s verified=%d",
	              &tx, &port, token, &verified) == 4 && tx == 78 && !verified);
	assert(strcmp(previous, token) && !confirm_probe_verified(77) && !confirm_probe_verified(78));
	close(old);
	addr.sin_port = htons(port);
	int idle[] = {probe_connect(&addr, "127.0.0.2"), probe_connect(&addr, "127.0.0.3"),
	              probe_connect(&addr, "127.0.0.4"), probe_connect(&addr, "127.0.0.5")};
	int duplicate = probe_connect(&addr, "127.0.0.2");
	int denied = probe_connect(&addr, "127.0.0.9");
	probe_tick();
	struct pollfd watched[LAPIS_CONFIRM_POLL_MAX];
	assert(confirm_probe_poll_fds(watched) == 5); /* Four distinct peers plus listener. */
	assert(confirm_probe_timeout_ms(1000) <= 250);
	char ignored;
	assert(recv(duplicate, &ignored, 1, MSG_DONTWAIT) == 0);
	assert(recv(denied, &ignored, 1, MSG_DONTWAIT) == 0);
	close(duplicate);
	close(denied);
	for (int step = 0; step < 3; step++) {
		int client = probe_connect(&addr, "127.0.0.1");
		probe_tick();
		const char *value = step ? token : previous;
		assert(send(client, value, 32, MSG_NOSIGNAL) == 32);
		probe_tick();
		assert(!confirm_probe_verified(78));
		fail_probe_ack = step == 1;
		assert(send(client, "\n", 1, MSG_NOSIGNAL) == 1);
		probe_tick();
		fail_probe_ack = 0;
		assert(confirm_probe_verified(78) == (step == 2));
		assert(failed_probe_acks == (unsigned)(step >= 1));
		if (step == 2) {
			char ack[3];
			assert(recv(client, ack, sizeof(ack), MSG_WAITALL) == sizeof(ack) && !memcmp(ack, "OK\n", sizeof(ack)));
		}
		close(client);
	}
	for (unsigned i = 0; i < sizeof(idle) / sizeof(idle[0]); i++) close(idle[i]);
	assert(!confirm_probe_start(79, boot_ns() + 10 * L_NS, 0, 0));
	assert(!confirm_probe_format(79, reply, sizeof(reply)));
	assert(sscanf(reply, "OK tx_id=%llu address=127.0.0.1 port=%u", &tx, &port) == 2);
	addr.sin_port = htons(port);
	int expired = probe_connect(&addr, "127.0.0.2");
	probe_tick();
	assert(confirm_probe_poll_fds(watched) == 2);
	usleep(260000);
	probe_tick();
	assert(confirm_probe_poll_fds(watched) == 1); /* Absolute deadline expired. */
	close(expired);
	confirm_probe_stop();
	assert(!confirm_probe_active(79) && !confirm_probe_verified(79) &&
	       confirm_probe_format(79, reply, sizeof(reply)));
}

static int control_fixture_listener(struct sockaddr_un *addr, const char *tag, socklen_t *length)
{
	*addr = (struct sockaddr_un){.sun_family = AF_UNIX};
	int n = snprintf(addr->sun_path + 1, sizeof(addr->sun_path) - 1, "lapis-%s-%ld", tag, (long)getpid());
	assert(n > 0 && (size_t)n < sizeof(addr->sun_path) - 1);
	*length = offsetof(struct sockaddr_un, sun_path) + 1 + n;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	assert(fd >= 0 && !bind(fd, (struct sockaddr *)addr, *length) && !listen(fd, LAPIS_CONTROL_PEERS));
	return fd;
}

static int control_fixture_peer(const struct sockaddr_un *addr, socklen_t length)
{
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	assert(fd >= 0 && !connect(fd, (const struct sockaddr *)addr, length));
	return fd;
}

static void control_peer_framing_test(void)
{
	struct sockaddr_un addr;
	socklen_t length;
	ctl_fd = control_fixture_listener(&addr, "peers", &length);
	webui_uid = geteuid();
	int idle[4];
	for (unsigned i = 0; i < sizeof(idle) / sizeof(idle[0]); i++) {
		idle[i] = control_fixture_peer(&addr, length);
		assert(write(idle[i], "COM", 3) == 3);
	}
	control_poll();
	int peer = control_fixture_peer(&addr, length);
	assert(write(peer, "STATUS\n", 7) == 7);
	control_poll();
	char response[512] = {};
	assert(recv(peer, response, sizeof(response) - 1, MSG_DONTWAIT) > 0);
	assert(strstr(response, "OK running=yes") && !ctl_peer_valid);
	if (geteuid()) {
		const char *restricted[] = {"@actor=webui DETACH\n", "SET management off\n"};
		for (unsigned i = 0; i < sizeof(restricted) / sizeof(restricted[0]); i++) {
			assert(write(peer, restricted[i], strlen(restricted[i])) == (ssize_t)strlen(restricted[i]));
			control_poll();
			memset(response, 0, sizeof(response));
			assert(recv(peer, response, sizeof(response) - 1, MSG_DONTWAIT) > 0);
			assert(!strcmp(response, "ERR root privileges required\n"));
		}
		g_xdp_attached = 1;
		assert(write(idle[0], "MIT 60\n", 7) == 7);
		control_poll();
		memset(response, 0, sizeof(response));
		assert(recv(idle[0], response, sizeof(response) - 1, MSG_DONTWAIT) > 0);
		assert(strstr(response, "configure the TCP confirmation probe"));
		g_xdp_attached = 0;
	}
	close(peer);
	for (unsigned i = 0; i < sizeof(idle) / sizeof(idle[0]); i++) close(idle[i]);
	control_close();
	webui_uid = 0;
}

static void control_stream_test(void)
{
	struct sockaddr_un addr;
	socklen_t length;
	ctl_fd = control_fixture_listener(&addr, "stream", &length);
	webui_uid = geteuid();
	int peer = control_fixture_peer(&addr, length);
	assert(write(peer, "STAT", 4) == 4);
	control_poll();
	char response[512] = {};
	assert(recv(peer, response, sizeof(response) - 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);

	char input[LAPIS_CTL_MAX_LINE];
	memset(input, ' ', sizeof(input));
	memcpy(input, "US\n", 3);
	input[sizeof(input) - 1] = '\n';
	assert(write(peer, input, sizeof(input)) == sizeof(input));
	control_poll();
	assert(recv(peer, response, sizeof(response) - 1, MSG_DONTWAIT) > 0);
	assert(strstr(response, "OK running=yes") && !strstr(response, "ERR unknown command"));
	control_poll();
	memset(response, 0, sizeof(response));
	assert(recv(peer, response, sizeof(response) - 1, MSG_DONTWAIT) > 0);
	assert(strstr(response, "ERR unknown command"));
	assert(write(peer, "STATUS\nSTATUS\n", 14) == 14);
	control_poll();
	assert(control_buffered());
	assert(recv(peer, response, sizeof(response), MSG_DONTWAIT) > 0);
	control_poll();
	assert(!control_buffered());
	assert(recv(peer, response, sizeof(response), MSG_DONTWAIT) > 0);
	close(peer);
	control_close();
	webui_uid = 0;
}

static void local_scope_event_test(void)
{
	const struct lapis_local_scope scope = {.ifindex = 11, .gateway = htonl(0xc0000201)};
	struct {
		struct nlmsghdr header;
		struct ndmsg neighbor;
		struct rtattr attr;
		__u32 address;
	} event = {
		.header = {.nlmsg_len = sizeof(event), .nlmsg_type = RTM_NEWNEIGH},
		.neighbor = {.ndm_family = AF_INET, .ndm_ifindex = 11},
		.attr = {.rta_type = NDA_DST, .rta_len = RTA_LENGTH(sizeof(__u32))},
		.address = scope.gateway,
	};
	assert(local_scope_event_matches(&event.header, &scope));
	event.address = htonl(0xc0000202);
	assert(!local_scope_event_matches(&event.header, &scope));
	event.address = scope.gateway;
	event.neighbor.ndm_ifindex++;
	assert(!local_scope_event_matches(&event.header, &scope));
	event.neighbor.ndm_ifindex--;
	event.header.nlmsg_type = RTM_DELNEIGH;
	assert(local_scope_event_matches(&event.header, &scope));
	event.header.nlmsg_len = NLMSG_HDRLEN;
	assert(!local_scope_event_matches(&event.header, &scope));
}

static void unknown_audit_storage(unsigned id, struct logger_storage *storage)
{
	(void)id;
	memset(storage, 0, sizeof(*storage));
}

static void error_audit_storage(unsigned id, struct logger_storage *storage)
{
	memset(storage, 0, sizeof(*storage));
	storage->known = 1;
	storage->state = (id == 1) ? 3U : 0U;
}

static void audit_worker_maintenance(unsigned id, int reopen) { (void)id; (void)reopen; }
static int audit_worker_close(unsigned id) { (void)id; return 0; }
static int audit_worker_record(unsigned sink, const char *data, size_t len)
{
	(void)sink;
	(void)data;
	(void)len;
	return 0;
}

static void confirm_with_unavailable_logger(void)
{
	const struct logger_ops err_ops = {
		.sample = error_audit_storage, .maintenance = audit_worker_maintenance,
		.close = audit_worker_close, .record = audit_worker_record,
	};
	assert(!logger_start(&err_ops) && !logger_audit_ready() && !logger_audit_confirm_ready());
	command("CONFIRM", "ERR audit logging unavailable");
	assert(!logger_stop(2000));

	const struct logger_ops ops = {
		.sample = unknown_audit_storage, .maintenance = audit_worker_maintenance,
		.close = audit_worker_close, .record = audit_worker_record,
	};
	assert(!logger_start(&ops) && !logger_audit_ready());
	command("CONFIRM", "OK confirmed");
	assert(!logger_stop(2000));
}

static void control_backpressure_test(void)
{
	int pair[2];
	assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair));
	ctl_client = pair[0];
	int buffer = 4096;
	assert(!setsockopt(ctl_client, SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)));
	char pending[4096] = {};
	while (send(ctl_client, pending, sizeof(pending), MSG_DONTWAIT) > 0) {}
	assert(errno == EAGAIN || errno == EWOULDBLOCK);
	ctl_reply("OK pending\n");
	assert(ctl_client == -1 && !ctl_peer_valid);
	close(pair[1]);
}

static void gcra_config_test(void)
{
	struct lapis_cfg cfg;
	char why[160];
	cfg_defaults(&cfg, 11, 12, 2);
	assert(!validate_config(&cfg, why, sizeof(why)));
	struct gcra_p saved = cfg.l4[C_TCP];
	cfg.l4[C_TCP].T_ns = L_NS;
	assert(validate_config(&cfg, why, sizeof(why)) && strstr(why, "inconsistent"));
	cfg.l4[C_TCP] = saved;
	cfg.l3[C_TCP].T_ns--;
	assert(validate_config(&cfg, why, sizeof(why)) && strstr(why, "inconsistent"));
	cfg.l3_rate[C_TCP] = 1003;
	gcra_set(&cfg.l3[C_TCP], 1003, 2000);
	assert(!validate_config(&cfg, why, sizeof(why)));
	struct gcra_p saved_l3 = cfg.l3[C_TCP];
	cfg.l3_rate[C_TCP] = 0;
	assert(validate_config(&cfg, why, sizeof(why)) && strstr(why, "L3 rate must be positive"));
	gcra_set(&cfg.l3[C_TCP], 0, 0);
	cfg.reserve_rate[C_TCP] = 0;
	assert(validate_config(&cfg, why, sizeof(why)) && strstr(why, "L3 rate must be positive"));
	cfg.l3_rate[C_TCP] = 1003;
	cfg.l3[C_TCP] = saved_l3;
	assert(!validate_config(&cfg, why, sizeof(why)));
	/* Distinct nominal rates can encode the same 10 ns interval. */
	cfg.l3_rate[C_TCP] = 92000000;
	cfg.l4_rate[C_TCP] = 99000000;
	cfg.reserve_rate[C_TCP] = 5000000;
	gcra_set(&cfg.l3[C_TCP], cfg.l3_rate[C_TCP], 10);
	gcra_set(&cfg.l4[C_TCP], cfg.l4_rate[C_TCP], 10);
	assert(validate_config(&cfg, why, sizeof(why)) && strstr(why, "insufficient reserve"));
}

static void overload_management_config_test(void)
{
	cfg_defaults(candidate_cfg, 11, 12, 2);
	command("SET overload 100000 3", "ERR expected");
	command("SET overload 100000 8", "OK candidate changed");
	command("SET management 192.168.10.100 192.168.20.3 22 100 20", "OK candidate changed");
	__u64 generation = candidate_generation;
	command("SET management 192.168.100.100192.168.20.3 22 100 20", "ERR expected SET management");
	assert(candidate_generation == generation && candidate_cfg->mgmt.src == ip4("192.168.10.100"));
	command("SET tcp-cps 192.168.20.3 443 25 5", "OK candidate changed");
	command("SET tcp-cps 192.168.20.3 443 0 5", "ERR expected");
	command("VALIDATE", "OK valid");
	command("GET config", "overload_pps=100000 sketch_factor=8 mgmt_src=192.168.10.100 mgmt_dst=192.168.20.3 mgmt_port=22");
	command("GET config", "tcp_cps=192.168.20.3,443,25,5");
	char dir[] = "/tmp/lapis-overload-config.XXXXXX", path[PATH_MAX];
	assert(mkdtemp(dir) && snprintf(path, sizeof(path), "%s/config", dir) < (int)sizeof(path));
	assert(!save_config_to(path, candidate_cfg, candidate_services, 1, NULL));
	struct lapis_cfg restored;
	cfg_defaults(&restored, 11, 12, 2);
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES] = {};
	__u64 rev = 0;
	int present = 0;
	assert(!load_config_file(path, &restored, services, &rev, NULL, &present) && present);
	assert(restored.cpu_overload_pps == 100000 && restored.sketch_factor == 8 &&
	       !memcmp(&restored.mgmt, &candidate_cfg->mgmt, sizeof(restored.mgmt)));
	assert(restored.tcp_cps_count == 1 &&
	       !memcmp(restored.tcp_cps, candidate_cfg->tcp_cps, sizeof(restored.tcp_cps)));
	FILE *legacy = fopen(path, "w");
	assert(legacy && fprintf(legacy, "version=%u\nmode=observe\nwindow_ms=1000\nrevision=1\n", LAPIS_SCHEMA_VERSION) >= 0 && !fclose(legacy));
	assert(load_config_file(path, &restored, services, &rev, NULL, &present)); /* A13-8 default deny */
	cfg_set_allow_legacy_config(1);
	assert(!load_config_file(path, &restored, services, &rev, NULL, &present));
	cfg_set_allow_legacy_config(0);
	assert(!restored.cpu_overload_pps && !restored.sketch_factor && !restored.mgmt.limit.T_ns && !restored.mgmt.port &&
	       !restored.tcp_cps_count);
	command("SET overload off", "OK candidate changed");
	command("SET management off", "OK candidate changed");
	command("SET tcp-cps 192.168.20.3 443 off", "OK candidate changed");
	assert(!candidate_cfg->cpu_overload_pps && !candidate_cfg->mgmt.limit.T_ns);
	assert(!unlink(path) && !rmdir(dir));
}

static void config_numeric_records_test(void)
{
	char path[] = "/tmp/lapis-config-numeric.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0 && !close(fd));
	struct lapis_cfg cfg, before;
	cfg_defaults(&cfg, 11, 12, 2);
	cfg.flags |= F_ENFORCE | F_UDP_DEFDROP;
	memcpy(&before, &cfg, sizeof(cfg));
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES] = {};
	__u64 rev = 7;
	struct rev_meta meta = {.rev = 7, .bundle_gen = 6};
	int present = 0;
	const char *invalid[] = {
		"udp_defdrop=0junk\n", "challenge=\n", "drop_unsup\n", "block0_s=4294967306\n",
		"  udp_defdrop \t=0junk\n", "udp defdrop=0\n",
		"l3_scale=66536,500,250\n", "settle_ms=18446744073710\n", "model_=0\n",
		"l1u_2=-1,0\n", "l3_2=1,2,3\n", "rule_2=2147483648,-1,-1,-1,-1,-1\n",
		"management=4294967296,0,0,0,0\n", "overload=4294967296,0\n",
		"svc_2=0,65537,6,1\n", "tcp_cps=0,443,25,5junk\n", "revision=31junk\n",
	};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++) {
		FILE *file = fopen(path, "w");
		assert(file && fputs("mode=observe\nrevision=31\nsvc_0=0,443,6,1\n", file) >= 0 &&
		       fputs(invalid[i], file) >= 0 && !fclose(file));
		assert(load_config_file(path, &cfg, services, &rev, &meta, &present));
		assert(!memcmp(&cfg, &before, sizeof(cfg)) && !services[0].used && !present &&
		       rev == 7 && meta.rev == 7 && meta.bundle_gen == 6);
	}
	FILE *file = fopen(path, "w");
	const char binary[] = "mode=observe\nudp_defdrop=0\0ignored\n";
	assert(file && fwrite(binary, 1, sizeof(binary) - 1, file) == sizeof(binary) - 1 && !fclose(file));
	assert(load_config_file(path, &cfg, services, &rev, &meta, &present));
	file = fopen(path, "w");
	assert(file && fprintf(file, "udp_defdrop=0%0*d\n", LAPIS_CTL_MAX_LINE, 0) > 0 && !fclose(file));
	assert(load_config_file(path, &cfg, services, &rev, &meta, &present));
	assert(!memcmp(&cfg, &before, sizeof(cfg)) && !present);
	file = fopen(path, "w");
	assert(file && fprintf(file, "version=%u\r\nwindow_ms=1000\r\n # Legacy profile\r\nrevision=31\r\n"
	                       "future_field=opaque\r\n mode =observe\r\nsvc_0=0,443,6,1\r\n", LAPIS_SCHEMA_VERSION) > 0 && !fclose(file));
	assert(load_config_file(path, &cfg, services, &rev, &meta, &present)); /* A13-8 default deny */
	cfg_set_allow_legacy_config(1);
	assert(!load_config_file(path, &cfg, services, &rev, &meta, &present) && present && rev == 31);
	cfg_set_allow_legacy_config(0);
	assert(!(cfg.flags & F_ENFORCE) && (cfg.flags & F_UDP_DEFDROP) &&
	       services[0].used && services[0].key.port == 443);
	assert(!unlink(path));
}

static void config_integrity_test(void)
{
	char path[] = "/tmp/lapis-config-integrity.XXXXXX";
	int fd = mkstemp(path);
	assert(fd >= 0 && !close(fd));
	struct lapis_cfg cfg, before;
	cfg_defaults(&cfg, 11, 12, 2);
	cfg.flags |= F_ENFORCE;
	before = cfg;
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES] = {};
	assert(!save_config_to(path, &cfg, services, 19, NULL));
	FILE *file = fopen(path, "rb");
	assert(file && !fseek(file, 0, SEEK_END));
	long len = ftell(file);
	assert(len > 100 && !fseek(file, 0, SEEK_SET));
	char *bytes = malloc((size_t)len + 1);
	assert(bytes && fread(bytes, 1, (size_t)len, file) == (size_t)len && !fclose(file));
	bytes[len] = 0;
	__u64 rev = 3;
	struct rev_meta meta = {.rev = 3};
	int present = 0;
	/* Every line-aligned prefix used to look syntactically valid. */
	unsigned rejected = 0;
	for (long n = 0; n < len; n++) {
		if (n && bytes[n - 1] != '\n') continue;
		file = fopen(path, "wb");
		assert(file && fwrite(bytes, 1, (size_t)n, file) == (size_t)n && !fclose(file));
		assert(load_config_file(path, &cfg, services, &rev, &meta, &present));
		assert(!memcmp(&cfg, &before, sizeof(cfg)) && rev == 3 && meta.rev == 3 && !present);
		rejected++;
	}
	assert(rejected > 50);
	/* A valid mode change is corruption too, until the checksum is updated. */
	char *mode = strstr(bytes, "mode=enforce");
	assert(mode);
	memcpy(mode + 5, "observe", 7);
	for (unsigned variant = 0; variant < 3; variant++) {
		if (variant == 1) bytes[0] = 'x'; /* Damaged header cannot downgrade. */
		if (variant == 2) bytes[0] = 's';
		file = fopen(path, "wb");
		assert(file && fwrite(bytes, 1, (size_t)len, file) == (size_t)len);
		if (variant == 2) assert(fputc('\n', file) == '\n');
		assert(!fclose(file));
		assert(load_config_file(path, &cfg, services, &rev, &meta, &present));
	}
	char *trailer = strstr(bytes, "record_crc32=");
	assert(trailer);
	uLong crc = crc32(crc32(0L, Z_NULL, 0), (const Bytef *)bytes, (uInt)(trailer - bytes));
	assert(snprintf(trailer, (size_t)(bytes + len + 1 - trailer), "record_crc32=%08x\n", (unsigned)crc) > 0);
	file = fopen(path, "wb");
	assert(file && fwrite(bytes, 1, (size_t)len, file) == (size_t)len && !fclose(file));
	assert(!load_config_file(path, &cfg, services, &rev, &meta, &present) && present && rev == 19 &&
	       !(cfg.flags & F_ENFORCE));
	const char *incomplete[] = {"", "# empty\n", "version=10\n", "version=10\nmode=observe\nrevision=3\n",
	                          "version=10\nmode=enforce\nmode=observe\nwindow_ms=1000\nrevision=3\n"};
	for (unsigned i = 0; i < sizeof(incomplete) / sizeof(*incomplete); i++) {
		file = fopen(path, "wb");
		assert(file && fputs(incomplete[i], file) >= 0 && !fclose(file));
		assert(load_config_file(path, &cfg, services, &rev, &meta, &present));
	}
	fd = open(path, O_WRONLY);
	assert(fd >= 0 && !ftruncate(fd, 1024 * 1024 + 1) && !close(fd));
	assert(load_config_file(path, &cfg, services, &rev, &meta, &present));
	free(bytes);
	assert(!unlink(path));
	printf("Config integrity: %u truncated records rejected\n", rejected);
}

static void control_bounds_and_validation_test(void)
{
	cfg_defaults(candidate_cfg, 11, 12, 2);
	candidate_generation = 200;
	candidate_base_rev = 7;
	snprintf(candidate_label, sizeof(candidate_label), "%s", "orig");

	/* Reject negative wrap-around and trailing tokens in SET/COMMIT/STAGE. */
	command("SET floor tcp -1", "ERR floor syntax");
	command("SET floor tcp -4294967286", "ERR floor syntax");
	command("SET gcra l1v tcp -4294967295 10", "ERR invalid gcra");
	command("SET ttl block-min -4294967286", "ERR ttl syntax");
	command("SET flag challenge 1 extra", "ERR flag syntax");
	command("SET ip protected 192.168.20.3 extra", "ERR ip syntax");
	command("COMMIT -4294967286", "ERR expected COMMIT");
	command("COMMIT 30 IF -1", "ERR expected COMMIT");
	command("STAGE -1 SET mode observe", "ERR expected STAGE");
	command("SET macro-engine hst", "OK candidate changed");
	assert(candidate_cfg->macro_active_eng == MACRO_ENG_HST);

	/* STAGE validation failure must roll back label and base_rev too. */
	char bad_stage[256];
	snprintf(bad_stage, sizeof(bad_stage), "STAGE %llu SET label temp|SET l3-scale normal 0",
	         (unsigned long long)candidate_generation);
	command(bad_stage, "ERR");
	assert(!strcmp(candidate_label, "orig") && candidate_base_rev == 7);

	/* Bounded formatters must never overflow or underflow small caller buffers. */
	struct { char pre[16]; char buf[64]; char post[16]; } guard;
	memset(guard.pre, 0x5a, sizeof(guard.pre));
	memset(guard.post, 0xa5, sizeof(guard.post));
	format_config_with_meta(guard.buf, sizeof(guard.buf), candidate_cfg, 1, 0, "1");
	for (size_t i = 0; i < sizeof(guard.pre); i++) assert(guard.pre[i] == 0x5a);
	for (size_t i = 0; i < sizeof(guard.post); i++) assert((unsigned char)guard.post[i] == 0xa5);
	struct netif_info netifs[3];
	memset(netifs, 0, sizeof(netifs));
	for (int i = 0; i < 3; i++) {
		snprintf(netifs[i].name, sizeof(netifs[i].name), "eth%d", i);
		netifs[i].ifindex = (unsigned)(i + 1);
		snprintf(netifs[i].operstate, sizeof(netifs[i].operstate), "up");
		snprintf(netifs[i].driver, sizeof(netifs[i].driver), "virtio_net");
	}
	size_t tn = format_interfaces_text(guard.buf, sizeof(guard.buf), netifs, 3, 1);
	size_t jn = format_interfaces_json(guard.buf, sizeof(guard.buf), netifs, 3, 1);
	assert(tn < sizeof(guard.buf) && jn < sizeof(guard.buf));
	for (size_t i = 0; i < sizeof(guard.post); i++) assert((unsigned char)guard.post[i] == 0xa5);

	/* Reject non-canonical network host bits that silently break bogon/anti-spoof matching. */
	command("SET ip outside-net 192.168.10.1", "OK candidate changed");
	command("VALIDATE", "ERR outside/inside network address has host bits");
	command("SET ip outside-net 192.168.10.0", "OK candidate changed");
	command("SET allow 1 203.0.113.5 255.255.255.0", "OK candidate changed");
	command("VALIDATE", "ERR allowlist entry 1 has host bits");
	command("SET allow 1 203.0.113.0 255.255.255.0", "OK candidate changed");
	command("VALIDATE", "OK valid");
}

static void config_temp_cleanup_test(void)
{
	char saved_path[sizeof(config_path)];
	memcpy(saved_path, config_path, sizeof(saved_path));
	char dir[] = "/tmp/lapis-temp-cleanup.XXXXXX";
	assert(mkdtemp(dir));
	assert(snprintf(config_path, sizeof(config_path), "%s/config", dir) < (int)sizeof(config_path));
	char history[PATH_MAX], path[PATH_MAX], link_path[PATH_MAX];
	assert(!history_dir(history, sizeof(history)) && !mkdir(history, 0700));
	const char *files[] = {"config.tmp.ABC123", "config.tmp.ABC1234", "other.tmp.ABC123", "original",
	                       "config.history/rev-3.conf.tmp.ABC123", "config.history/rev-3.conf",
	                       "config.history/rev-0.conf.tmp.ABC123", "config.history/rev-3.conf.tmp.ABC1234",
	                       "config.tmp.LOG123", "config.history/rev-4.conf.tmp.AUD123"};
	for (unsigned i = 0; i < sizeof(files) / sizeof(*files); i++) {
		assert(snprintf(path, sizeof(path), "%s/%s", dir, files[i]) < (int)sizeof(path));
		int file = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
		assert(file >= 0 && !close(file));
	}
	assert(snprintf(path, sizeof(path), "%s/original", dir) < (int)sizeof(path));
	assert(snprintf(link_path, sizeof(link_path), "%s/config.tmp.LINK12", dir) < (int)sizeof(link_path));
	assert(!link(path, link_path));
	assert(snprintf(link_path, sizeof(link_path), "%s/config.tmp.SYML12", dir) < (int)sizeof(link_path));
	assert(!symlink(path, link_path));
	assert(snprintf(path, sizeof(path), "%s/config.tmp.OWNER1", dir) < (int)sizeof(path));
	int other = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	assert(other >= 0);
	if (!geteuid()) assert(!fchown(other, 1, (gid_t)-1));
	assert(!close(other));
	char event_path[PATH_MAX], event_alias[PATH_MAX], protected_audit[PATH_MAX];
	assert(snprintf(event_path, sizeof(event_path), "%s/config.tmp.LOG123", dir) < (int)sizeof(event_path));
	assert(snprintf(protected_audit, sizeof(protected_audit), "%s/config.history/rev-4.conf.tmp.AUD123", dir) < (int)sizeof(protected_audit));
	assert(snprintf(event_alias, sizeof(event_alias), "%s/event-path-link", dir) < (int)sizeof(event_alias));
	assert(!symlink(event_path, event_alias));
	const char *const protected[] = {event_alias, protected_audit};
	int lock = claim_config_store(protected, 2);
	assert(lock >= 0);
	for (unsigned i = 0; i < sizeof(files) / sizeof(*files); i++) {
		assert(snprintf(path, sizeof(path), "%s/%s", dir, files[i]) < (int)sizeof(path));
		assert((access(path, F_OK) == 0) == (i != 0 && i != 4));
	}
	assert(snprintf(path, sizeof(path), "%s/config.tmp.LINK12", dir) < (int)sizeof(path));
	assert(!access(path, F_OK));
	assert(snprintf(path, sizeof(path), "%s/config.tmp.SYML12", dir) < (int)sizeof(path));
	struct stat st;
	assert(!lstat(path, &st) && S_ISLNK(st.st_mode));
	assert(snprintf(path, sizeof(path), "%s/config.tmp.OWNER1", dir) < (int)sizeof(path));
	assert((access(path, F_OK) == 0) == (geteuid() == 0));
	assert(snprintf(path, sizeof(path), "%s/config.tmp.LIVE12", dir) < (int)sizeof(path));
	int live = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	assert(live >= 0 && !close(live));
	assert(claim_config_store(protected, 2) < 0 && !access(path, F_OK));
	close(lock);
	lock = claim_config_store(protected, 2);
	assert(lock >= 0 && access(path, F_OK) && errno == ENOENT);
	close(lock);
	/* A history symlink is not traversed by cleanup. */
	char external[] = "/tmp/lapis-temp-external.XXXXXX";
	assert(mkdtemp(external));
	assert(snprintf(path, sizeof(path), "%s/rev-3.conf.tmp.ABC123", external) < (int)sizeof(path));
	int target = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	assert(target >= 0 && !close(target));
	for (unsigned i = 4; i < sizeof(files) / sizeof(*files); i++) {
		assert(snprintf(link_path, sizeof(link_path), "%s/%s", dir, files[i]) < (int)sizeof(link_path));
		if (i != 4) assert(!unlink(link_path));
	}
	assert(!rmdir(history) && !symlink(external, history));
	lock = claim_config_store(NULL, 0);
	assert(lock >= 0 && !access(path, F_OK));
	close(lock);
	assert(!unlink(history) && !unlink(path) && !rmdir(external));
	DIR *parent = opendir(dir);
	assert(parent);
	struct dirent *entry;
	while ((entry = readdir(parent))) {
		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
		assert(!unlinkat(dirfd(parent), entry->d_name, 0));
	}
	assert(!closedir(parent) && !rmdir(dir));
	memcpy(config_path, saved_path, sizeof(config_path));
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--temp-cleanup-only")) {
		config_temp_cleanup_test();
		puts("Configuration temporary cleanup checks passed");
		return 0;
	}
	if (argc == 2 && !strcmp(argv[1], "--confirm-probe-only")) {
		tcp_probe_test();
		puts("confirm-probe checks passed");
		return 0;
	}
	char reason[96];
	assert(iface_check_ethernet("lo", reason, sizeof(reason)) && strstr(reason, "loopback"));
	gcra_config_test();
	pin_publication_test(argc > 1 ? argv[1] : "build/lapis.bpf.o");
	struct lapis_cfg running, candidate, rollback;
	cfg_defaults(&running, 11, 12, 2);
	candidate = rollback = running;
	running_cfg = &running;
	candidate_cfg = &candidate;
	rollback_cfg = &rollback;
	command("SET macro-engine hst", "OK candidate changed");
	assert(candidate.macro_active_eng == MACRO_ENG_HST);
	command("SET macro-engine invalid", "ERR macro-engine");
	command("SET macro-engine r-plus", "OK candidate changed");
	assert(candidate.macro_active_eng == MACRO_ENG_R_PLUS);
	command("GET config", "build_profile=" LAPIS_BUILD_PROFILE);
	svc_fd = 10;
	ops_blocks_fd = MOCK_OPS_BLOCKS_FD;
	ops_block_ctrl_fd = -1;
	policy_maps = (struct lapis_policy_maps){
		.blocks = 20, .meter_pool = mock_budget_fd(METER_POOL_TOTAL),
		.mode = 18, .budgets = 19, .ncpu = 2,
	};
	bundle_fd = 15; tx_fd = 16; meta_fd = 17;
	g_ncpu = 2;
	assert(!init_generation(running_cfg, running_services));
	assert(pinned_meta_matches(&mock_meta));
	struct lapis_runtime_meta wrong = mock_meta;
	wrong.schema_hash ^= 1;
	assert(!pinned_meta_matches(&wrong));
	wrong = mock_meta;
	wrong.map_flags_mask ^= BPF_F_RDONLY_PROG;
	assert(!pinned_meta_matches(&wrong));
	telemetry_recovery_test();
	partial_detach_test();
	candidate_generation = 100;

	struct svc_key old = {.ip = running.protected_ip, .port = 9000, .proto = 17};
	struct svc_key stale = {.ip = running.protected_ip, .port = 9001, .proto = 17};
	struct svc_key added = {.ip = running.protected_ip, .port = 9002, .proto = 17};
	assert(!set_service(running_services, &old, SVC_SERVER));
	assert(!set_service(candidate_services, &old, SVC_SERVER));
	assert(!set_service(mock_services, &stale, SVC_SERVER));
	assert(!reconcile_services(running_services));
	assert(!has_service(mock_services, &stale) && has_service(mock_services, &old));

	command("GET config", "protected=192.168.20.3");
	command("GET tcp-observer", "OK active=no");
	sk_established_fd = MOCK_OBSERVER_FD;
	command("GET tcp-observer", "OK active=yes sk_established_cnt=10");
	command("ATTACH testout testin", "ERR TCP observer standby");
	sk_established_fd = -1;
	command("ATTACH abcdefghijklmnotestin", "ERR attach syntax");
	running.topology = TOPOLOGY_HOST;
	command("ATTACH abcdefghijklmnogeneric", "ERR attach syntax");
	running.topology = TOPOLOGY_INLINE;
	assert(!g_xdp_attached && candidate_generation == 100);
	command("STATUS", "port_blocks=1 protected=192.168.20.3");
	command("BLOCK-IPV4 192.168.10.2 tcp 192.168.20.3 443 60", "ERR refusing");
	command("BLOCK-IPV4 any tcp 192.168.20.3 4430060", "ERR expected");
	command("BLOCK-IPV4 any udp 192.168.20.3 8443 60", "OK ingress block added");
	command("BLOCK-IPV4 192.168.10.100 tcp 192.168.20.3 443 60", "OK ingress block added");
	command("GET blocked", "ip=any class=udp dst=192.168.20.3 dport=8443");
	command("GET blocked-count", "OK 2\n");
	command("BLOCK-IPV4 any tcp 192.168.20.3 53 60", "ERR could not add");
	mock_ops_ingress[0].val.expires[0] = 1;
	command("BLOCK-IPV4 any tcp 192.168.20.3 53 60", "OK ingress block added");
	command("UNBLOCK-IPV4 any udp 192.168.20.3 8443", "OK ingress block removed");
	command("GET blocked", "ip=any class=tcp dst=192.168.20.3 dport=53");
	command("UNBLOCK-IPV4 any tcp 192.168.20.3 53", "OK ingress block removed");
	command("UNBLOCK-IPV4 192.168.10.100 tcp 192.168.20.3 443", "OK ingress block removed");
	command("GET blocked", "(none)");
	command("GET blocked-count", "OK 0\n");
	command("BLOCK 203.0.113.129 all 60", "OK blocked");
	command("BLOCK 203.0.113.129 tcp typo", "ERR block syntax");
	command("BLOCK 203.0.113.129 tcp 30 extra", "ERR block syntax");
	command("UNBLOCK 203.0.113.129 tcp extra", "ERR unblock syntax");
	__u32 manual_ip = ip4("203.0.113.129");
	int manual = manual_row_ip(manual_ip);
	assert(manual >= 0);
	__u64 expires = mock_ops_manual[manual].val.expires[C_TCP - C_ICMP];
	for (int cls = C_ICMP; cls < C_N; cls++)
		assert(mock_ops_manual[manual].val.expires[cls - C_ICMP] == expires);
	command("UNBLOCK 203.0.113.129 tcp", "OK unblocked");
	assert(!mock_ops_manual[manual].val.expires[C_TCP - C_ICMP]);
	command("BLOCK 203.0.113.130 tcp 60", "OK blocked");
	command("BLOCK 203.0.113.131 tcp 60", "ERR blocked map update failed");
	for (int cls = C_ICMP; cls < C_N; cls++) mock_ops_manual[manual].val.expires[cls - C_ICMP] = 1;
	command("BLOCK 203.0.113.131 tcp 60", "OK blocked");
	assert(manual_row_ip(manual_ip) < 0);
	command("UNBLOCK 203.0.113.130 all", "OK unblocked");
	command("UNBLOCK 203.0.113.131 all", "OK unblocked");
	command("BLOCK-IPV6 2001:db8::dead:beef 60", "OK IPv6 block added");
	command("BLOCK-IPV6 2001:db8:1234:5678::1/64 120", "OK IPv6 block added");
	command("BLOCK-IPV6 2001:db8::1/48 60", "ERR IPv6 block prefix must be /64 or /128");
	command("BLOCK-IPV6 ::1 60", "ERR choose a unicast IPv6 source");
	command("GET blocked", "ipv6=2001:db8::dead:beef/128 class=all");
	command("GET blocked", "ipv6=2001:db8:1234:5678::/64 class=all");
	command("UNBLOCK-IPV6 2001:db8::dead:beef", "OK IPv6 block removed");
	command("UNBLOCK-IPV6 2001:db8:1234:5678::/64", "OK IPv6 block removed");
	command("GET blocked", "(none)");
	candidate_generation = 100;
	ops_blocks_fd = -1;
	command("BLOCK-IPV4 any tcp-udp 192.168.30.9 53 60", "ERR ingress block map unavailable");
	ops_blocks_fd = MOCK_OPS_BLOCKS_FD;
	command("STATUS", "ingress_blocks=1");
	command("BLOCK-IPV4 any tcp-udp 192.168.30.9 53 60", "OK ingress block added");
	command("BLOCK-IPV4 192.168.10.100 icmp-echo 192.168.30.9 53 60", "ERR expected");
	command("BLOCK-IPV4 192.168.10.100 icmp-echo 192.168.30.9 any 60", "OK ingress block added");
	command("BLOCK-IPV4 any tcp 192.168.10.2 any 60", "ERR choose");
	command("BLOCK-IPV4 any ospf 192.168.30.9 any 60", "ERR unsupported");
	command("GET blocked", "ip=any class=tcp-udp dst=192.168.30.9 dport=53");
	command("GET blocked", "kind=ingress");
	command("UNBLOCK-IPV4 any tcp-udp 192.168.30.9 53", "OK ingress block removed");
	command("UNBLOCK-IPV4 192.168.10.100 icmp-echo 192.168.30.9 any", "OK ingress block removed");
	command("GET blocked", "(none)");
	command("BLOCK-IPV4 any tcp 192.168.30.0/24 443 60", "ERR subnet block map unavailable");
	init_block_gate(MOCK_OPS_CTRL_FD);
	command("STATUS", "prefix_blocks=1");
	command("BLOCK-IPV4 203.0.113.11/255.255.255.0 tcp 192.168.30.9/24 443 60", "OK");
	command("GET blocked", "ip=203.0.113.0/24 class=tcp dst=192.168.30.0/24 dport=443");
	command("BLOCK-IPV4 any tcp 192.168.30.0/0 443 60", "ERR");
	command("BLOCK-IPV4 any tcp 192.168.30.0/0.0.0.255 443 60", "ERR");
	command("BLOCK-IPV4 any tcp 126.0.0.0/7 443 60", "ERR choose");
	command("BLOCK-IPV4 203.0.113.0/24 tcp 192.168.30.0/24 444 3600", "OK");
	__u64 gw1 = mock_ops_ctrl[LAPIS_OPS_CTRL_GATE].gate;
	__u32 b1 = (__u32)((gw1 >> LAPIS_GATE_BANK_SHIFT) & 1U);
	__u64 latest = mock_ops_ctrl[b1].gate;
	assert(latest > 0 && (((gw1 >> LAPIS_GATE_MASK_SHIFT) & LAPIS_GATE_MASK_BITS) & LAPIS_GATE_PREFIX));
	command("UNBLOCK-IPV4 203.0.113.0/24 tcp 192.168.30.0/24 444", "OK");
	__u64 gw2 = mock_ops_ctrl[LAPIS_OPS_CTRL_GATE].gate;
	__u32 b2 = (__u32)((gw2 >> LAPIS_GATE_BANK_SHIFT) & 1U);
	__u64 reduced = mock_ops_ctrl[b2].gate;
	assert(b2 == (1U - b1) && reduced > 0 && reduced < latest);
	command("UNBLOCK-IPV4 203.0.113.0/24 tcp 192.168.30.0/255.255.255.0 443", "OK");
	__u64 gw3 = mock_ops_ctrl[LAPIS_OPS_CTRL_GATE].gate;
	__u32 b3 = (__u32)((gw3 >> LAPIS_GATE_BANK_SHIFT) & 1U);
	assert(mock_ops_ctrl[b3].count == 0 && mock_ops_ctrl[b3].gate == 0);
	assert(((gw3 >> LAPIS_GATE_MASK_SHIFT) & LAPIS_GATE_MASK_BITS) == 0 && (gw3 & LAPIS_GATE_EXP_MASK) == 1ULL);
	multi_blocks_fd = 14;
	command("BLOCK-MULTI 203.0.113.0/24 tcp 192.168.30.0/24 443,445 60", "OK block added");
	struct acl_rule multi_gate = {.proto = PREFIX_BLOCK_GATE_PROTO};
	assert(!__wrap_bpf_map_lookup_elem(multi_blocks_fd, &multi_gate, &latest));
	command("UNBLOCK-MULTI 203.0.113.0/24 tcp 192.168.30.0/24 443,445", "OK block removed");
	assert(__wrap_bpf_map_lookup_elem(multi_blocks_fd, &multi_gate, &latest) && errno == ENOENT);
	command("GET blocked", "(none)");
	command("STAGE 100 SET mode observe|SET missing bad", "ERR unknown command");
	assert(candidate.flags == running.flags && candidate_generation == 100);
	command("STAGE 100 SET reserve tcp 100000000", "ERR");
	assert(candidate.reserve_rate[C_TCP] == running.reserve_rate[C_TCP]);
	command("STAGE 100 SET service add 192.168.20.3 9002 udp client|SET service delete 192.168.20.3 9000 udp", "OK generation=101");
	command("GET candidate-services", "port=9002 proto=udp role=client");
	command("COMMIT 60 IF 100", "ERR draft changed");
	char padded_commit[512];
	snprintf(padded_commit, sizeof(padded_commit), "COMMIT 60%300sIF 100", "");
	command(padded_commit, "ERR draft changed");
	snprintf(padded_commit, sizeof(padded_commit), "COMMIT 60%300sIF 100 LABEL stale draft", "");
	command(padded_commit, "ERR draft changed");
	assert(!confirm_pending && candidate_generation == 101);

	/* Fail after one new entry is installed. Recovery must remove that entry,
	 * even though it's absent from the daemon's old running-service array. */
	assert(!set_service(candidate_services, &stale, SVC_SERVER));
	fail_update_after = 1;
	command("COMMIT 60 IF 101", "ERR service map update failed");
	assert(!control_fault && !confirm_pending && has_service(mock_services, &old));
	assert(!has_service(mock_services, &added) && !has_service(mock_services, &stale));
	command("BLOCK 203.0.113.121 tcp 60", "OK blocked");
	__u32 healthy_slot = lapis_active_slot(&mock_tx);
	__u32 healthy_idx = (healthy_slot * C_N + C_TCP) * LV_N + LV_L3;
	mock_modes[healthy_slot * C_N + C_TCP].mode = M_ATTACK;
	mock_budgets[healthy_idx][0].tat = 123;
	mock_budgets[healthy_idx][1].tat = 456;
	command("COMMIT 60 IF 101", "OK committed-confirmed");
	__u32 trial_idx = (mock_tx.cur_slot * C_N + C_TCP) * LV_N + LV_L3;
	assert(mock_modes[mock_tx.cur_slot * C_N + C_TCP].mode == M_ATTACK);
	for (unsigned cpu = 0; cpu < 2; cpu++) {
		const struct slice *s = &mock_budgets[trial_idx][cpu];
		assert(s->gen_id == mock_tx.active_gen_id && s->T_ns == 8000000ULL);
		assert(s->tau_ns == 61 * s->T_ns && s->tat == mock_budgets[healthy_idx][cpu].tat);
	}
	command("GET blocked", "ip=203.0.113.121 class=tcp");
	command("UNBLOCK 203.0.113.121 tcp", "OK unblocked");
	command("BLOCK 203.0.113.122 udp 60", "OK blocked");
	command("SET mode observe", "ERR confirm");
	command("ROLLBACK IF 101", "ERR draft or trial changed");
	command("ROLLBACK IF 102", "OK rolled back");
	assert(has_service(mock_services, &old) && !has_service(mock_services, &added));
	command("GET blocked", "ip=203.0.113.122 class=udp");
	command("UNBLOCK 203.0.113.122 udp", "OK unblocked");
	command("GET blocked", "(none)");

	/* An explicitly empty service list must be distinguishable from absence. */
	char dir[] = "/tmp/lapis-config-test.XXXXXX";
	assert(mkdtemp(dir));
	char path[PATH_MAX];
	assert(snprintf(path, sizeof(path), "%s/config", dir) < (int)sizeof(path));
	snprintf(config_path, sizeof(config_path), "%s", path);
	memset(&mock_tx, 0, sizeof(mock_tx));
	memset(mock_slots, 0, sizeof(mock_slots));
	bundle_gen = 0;
	assert(!init_generation(running_cfg, running_services));
	char exhausted_history[PATH_MAX];
	assert(!save_history_snapshot(running_cfg, running_services, UINT64_MAX, NULL));
	assert(!history_file(exhausted_history, sizeof(exhausted_history), UINT64_MAX));
	__u64 original_revision = revision;
	assert(!next_history_rev(1));
	command("COMMIT 60", "ERR cannot allocate a history revision");
	assert(revision == original_revision && !confirm_pending && history_has_snapshot(UINT64_MAX));
	assert(!unlink(exhausted_history));
	int store_lock = claim_config_store(NULL, 0);
	assert(store_lock >= 0 && claim_config_store(NULL, 0) < 0 && errno == EWOULDBLOCK);
	char orphan[PATH_MAX], temporary[PATH_MAX], other[PATH_MAX];
	assert(snprintf(orphan, sizeof(orphan), "%s.staging-1.conf", path) < (int)sizeof(orphan));
	assert(snprintf(temporary, sizeof(temporary), "%s.staging-1.conf.tmp.Abc123", path) < (int)sizeof(temporary));
	assert(snprintf(other, sizeof(other), "%s.staging-1.conf.keep", path) < (int)sizeof(other));
	assert(!mock_pin_file(orphan) && !mock_pin_file(temporary) && !mock_pin_file(other));
	struct ctl_svc empty[LAPIS_CTL_MAX_SERVICES] = {};
	command("STAGE 103 SET block add any tcp 192.168.30.9/24 8443,80,8000-8100,8050-8200|SET missing bad", "ERR");
	assert(!candidate.acl_count && !running.acl_count);
	command("SET block add any tcp 192.168.30.9/24 65536", "ERR");
	command("SET block add any tcp 192.168.30.9/24 8443,80,8000-8100,8050-8200", "OK");
	command("GET config", "dst=192.168.30.0/24 ports=80,8000-8200,8443 kind=permanent");
	assert(!running.acl_count);
	command("COMMIT 60", "OK committed-confirmed");
	assert(access(orphan, F_OK) && access(temporary, F_OK) && !access(other, F_OK));
	assert(!unlink(other));
	assert(running.acl_count == 1);
	command("ROLLBACK", "OK rolled back");
	assert(!running.acl_count);
	command("SET block add any tcp 192.168.30.9/24 8443,80,8000-8200", "OK");
	command("COMMIT 60", "OK committed-confirmed");
	command("CONFIRM", "OK confirmed");
	const struct acl_rule committed = running.acl[0];
	command("SET block delete any tcp 192.168.30.0/24 80,8000-8200,8443", "OK");
	assert(!candidate.acl_count && running.acl_count == 1);
	cfg_defaults(candidate_cfg, 11, 12, 2);
	assert(!save_config(running_cfg, empty));
	memset(candidate_services, 0, sizeof(candidate_services));
	int present = 0;
	assert(!load_config(candidate_cfg, &present) && present);
	assert(candidate.acl_count == 1 && !memcmp(&committed, &candidate.acl[0], sizeof(committed)));
	assert(!reconcile_services(candidate_services) && !has_service(mock_services, &old));

	/* Multi-revision rollback history: each confirmed revision is archived and restorable. */
	unsigned long long rev_prev = (unsigned long long)revision;
	command("SET window-ms 2500", "OK candidate changed");
	command("COMMIT 60", "OK committed-confirmed");
	confirm_with_unavailable_logger();
	char expect_revs[64];
	snprintf(expect_revs, sizeof(expect_revs), "OK revisions=%llu:", (unsigned long long)revision);
	command("REVISIONS", expect_revs);
	snprintf(expect_revs, sizeof(expect_revs), ",%llu:", rev_prev);
	command("REVISIONS", expect_revs);
	char restore_cmd[64];
	snprintf(restore_cmd, sizeof(restore_cmd), "SET restore %llu", rev_prev);
	command(restore_cmd, "OK candidate changed");
	assert(candidate.window_ns == 1000ULL * 1000000ULL);
	assert(running.window_ns == 2500ULL * 1000000ULL);
	command("DISCARD", "OK candidate discarded");
	assert(candidate.window_ns == 2500ULL * 1000000ULL);
	char failed_stage[128];
	snprintf(failed_stage, sizeof(failed_stage), "STAGE %llu SET restore %llu|invalid",
	         (unsigned long long)candidate_generation, rev_prev);
	command(failed_stage, "ERR only SET commands");
	assert(candidate.window_ns == 2500ULL * 1000000ULL);
	snprintf(restore_cmd, sizeof(restore_cmd), "STAGE %llu SET restore %llu",
	         (unsigned long long)candidate_generation, rev_prev);
	command(restore_cmd, "OK generation=");
	assert(candidate.window_ns == 1000ULL * 1000000ULL);

	/* Commit tree branching, continuation, inspection, pure checkout, and rollback lineage. */
	unsigned long long rev_main2 = (unsigned long long)revision; /* currently 2 */
	/* Branch from root (rev_prev): restore rev_prev, modify window, commit with label -> tree_id = 1a (if rev_prev tree_id is 1) or <rev_prev>a */
	command("SET window-ms 1800", "OK candidate changed");
	command("COMMIT 60 LABEL Branch off root", "OK committed-confirmed");
	command("CONFIRM", "OK confirmed");
	unsigned long long rev_branch1 = (unsigned long long)revision;
	assert(rev_branch1 > rev_main2);
	command("GET revisions json", "\"label\":\"Branch off root\"");
	command("GET revisions json", "\"tree_id\":\"");

	/* Branch from rev_main2 (which already has/doesn't have children) or extend branch */
	command("SET window-ms 1900", "OK candidate changed");
	command("COMMIT 60 LABEL Continue branch", "OK committed-confirmed");
	command("CONFIRM", "OK confirmed");
	unsigned long long rev_branch1_step2 = (unsigned long long)revision;
	assert(rev_branch1_step2 > rev_branch1);
	command("GET revisions json", ".2\"");

	/* Inspect historical snapshot and its services */
	char get_rev_cmd[64];
	snprintf(get_rev_cmd, sizeof(get_rev_cmd), "GET revision %llu", rev_branch1);
	command(get_rev_cmd, "window_ms=1800");
	snprintf(get_rev_cmd, sizeof(get_rev_cmd), "GET revision-services %llu", rev_branch1);
	command(get_rev_cmd, "OK");

	/* Pure checkout of an existing revision without modification must move Running without creating a duplicate node. */
	snprintf(restore_cmd, sizeof(restore_cmd), "SET restore %llu", rev_main2);
	command(restore_cmd, "OK candidate changed");
	command("COMMIT 60", "OK committed-confirmed");
	command("CONFIRM", "OK confirmed");
	assert(revision == rev_main2);
	command("GET running", "running_revision=");

	/* Rollback must restore pre-trial revision and tree lineage cleanly. */
	command("SET window-ms 3100", "OK candidate changed");
	command("COMMIT 60 LABEL Will rollback", "OK committed-confirmed");
	assert(revision != rev_main2);
	command("ROLLBACK", "OK rolled back");
	assert(revision == rev_main2);

	command("SET window-ms 3200", "OK candidate changed");
	command("SET block add any tcp 192.168.31.0/24 9443", "OK");
	command("COMMIT 60", "OK committed-confirmed");
	const __u32 candidate_mode = mock_tx.cur_slot * C_N + C_TCP;
	const __u32 rollback_mode = mock_tx.fallback_slot * C_N + C_TCP;
	mock_modes[candidate_mode].mode = M_SUSPECT;
	mock_modes[rollback_mode].mode = M_NORMAL;
	command("GET blocked", "dst=192.168.31.0/24");
	command("GET mode", "class=tcp mode=SUSPECT");
	mock_tx.deadline_boot_ns = 1;
	command_response("GET blocked", "dst=192.168.30.0/24", "dst=192.168.31.0/24");
	command("GET mode", "class=tcp mode=NORMAL");
	assert(mock_tx.state == TX_PENDING && confirm_pending);
	struct lapis_admin_tx expire = {.tx_id = mock_tx.tx_id};
	assert(generation_command(ADMIN_EXPIRE_TX, &expire) == -ESTALE && mock_tx.state == TX_EXPIRED);
	command_response("GET blocked", "dst=192.168.30.0/24", "dst=192.168.31.0/24");
	command("CONFIRM", "ERR no pending confirmed commit");
	assert(mock_tx.state == TX_EXPIRED && revision == rev_main2);
	assert(mock_slots[mock_tx.fallback_slot].gen_id == bundle_gen);

	/* Recover a transaction that reached CONFIRMED in the kernel before the
	 * daemon replaced the running pointer or wrote the history node. */
	command("SET window-ms 3300", "OK candidate changed");
	command("COMMIT 60 LABEL Recovered", "OK committed-confirmed");
	__u64 confirmed_gen = bundle_gen;
	__u64 confirmed_rev = revision;
	struct lapis_admin_tx req = {.tx_id = confirmed_gen};
	assert(!generation_command(ADMIN_CONFIRM_TX, &req));
	present = 0;
	assert(!load_config(&running, &present) && present && bundle_gen != confirmed_gen);
	assert(!init_generation(&running, running_services));
	assert(bundle_gen == confirmed_gen && revision == confirmed_rev &&
	       running.window_ns == 3300ULL * 1000000 && !strcmp(running_label, "Recovered"));

	/* A full or failed history destination must not leave the confirmed
	 * running pointer on the earlier policy or revive its deadline. */
	confirm_pending = 0;
	command("SET window-ms 3400", "OK candidate changed");
	command("COMMIT 60", "OK committed-confirmed");
	char failed_snapshot[PATH_MAX];
	assert(!history_file(failed_snapshot, sizeof(failed_snapshot), revision));
	assert(!mkdir(failed_snapshot, 0700));
	command("CONFIRM", "ERR kernel confirmed; persistence pending");
	assert(mock_tx.state == TX_CONFIRMED && confirm_pending && confirm_deadline == 0);
	command("GET running", "confirm_recovery=saving");
	struct lapis_cfg on_disk = {};
	struct rev_meta disk_meta;
	__u64 disk_rev = 0;
	present = 0;
	assert(!load_config_file(config_path, &on_disk, empty, &disk_rev, &disk_meta, &present));
	assert(present && disk_meta.bundle_gen == bundle_gen && on_disk.window_ns == 3400ULL * 1000000);
	assert(!rmdir(failed_snapshot));
	assert(!sync_pending_trial() && !confirm_pending && !access(failed_snapshot, F_OK));

	/* Asynchronous completion must not publish a stale generation or report
	 * saved while the history write failed. Only the main thread touches BPF. */
	enable_async_confirmation();
	command("SET window-ms 3600", "OK candidate changed");
	command("COMMIT 60", "OK committed-confirmed");
	__u64 previous_meta = mock_meta.active_gen_id;
	command("CONFIRM", "OK confirmed persistence=pending");
	assert(confirm_pending && confirm_deadline == 0 && mock_tx.state == TX_CONFIRMED);
	__u64 until = mono_ns() + 5 * L_NS;
	while (!strcmp(confirmation_writer_state(), "writing") && mono_ns() < until) usleep(1000);
	__u64 txid = mock_tx.tx_id;
	pthread_mutex_lock(&mock_tx_lock);
	mock_tx.tx_id++;
	pthread_mutex_unlock(&mock_tx_lock);
	int async_rc;
	do { async_rc = persist_confirmed_generation(1); if (async_rc == 1) usleep(1000); }
	while (async_rc == 1 && mono_ns() < until);
	assert(async_rc == -1 && errno == ESTALE && mock_meta.active_gen_id == previous_meta);
	mock_tx.tx_id = txid;
	until = mono_ns() + 5 * L_NS;
	while (confirm_pending && mono_ns() < until) { assert(!sync_pending_trial()); usleep(1000); }
	assert(!confirm_pending && mock_meta.active_gen_id == bundle_gen);

	command("SET window-ms 3700", "OK candidate changed");
	command("COMMIT 60", "OK committed-confirmed");
	assert(!history_file(failed_snapshot, sizeof(failed_snapshot), revision));
	assert(!mkdir(failed_snapshot, 0700));
	command("CONFIRM", "OK confirmed persistence=pending");
	until = mono_ns() + 5 * L_NS;
	while (!strcmp(confirmation_writer_state(), "writing") && mono_ns() < until) usleep(1000);
	command("GET running", "persistence=retrying");
	command("SET mode observe", "ERR configuration persistence pending");
	assert(mock_tx.state == TX_CONFIRMED && confirm_pending && confirm_deadline == 0);
	assert(!rmdir(failed_snapshot));
	while (confirm_pending && mono_ns() < until) { (void)sync_pending_trial(); usleep(1000); }
	assert(!confirm_pending && !access(failed_snapshot, F_OK));
	command("SET window-ms 3800", "OK candidate changed");
	command("COMMIT 60", "OK committed-confirmed");
	previous_meta = mock_meta.active_gen_id;
	command("CONFIRM", "OK confirmed persistence=pending");
	assert(mock_meta.active_gen_id == previous_meta && bundle_gen != previous_meta);
	assert(!stop_confirmation_writer(2000) && mock_meta.active_gen_id == bundle_gen);
	assert(!sync_pending_trial() && !confirm_pending);

	struct lapis_cfg startup = running;
	startup.flags |= F_ENFORCE;
	startup.window_ns = 3500ULL * 1000000;
	startup.recip_sub = (16ULL << 32) / startup.window_ns;
	startup.macro_active_eng = MACRO_ENG_HST;
	startup.macro_eval_mask = (1U << MACRO_ENG_HST);
	__u64 before_startup = revision;
	assert(!commit_startup_override(&startup));
	assert(revision > before_startup && running_parent_rev == before_startup);
	assert(mock_meta.active_gen_id == bundle_gen && mock_tx.state == TX_CONFIRMED);
	assert(running.window_ns == startup.window_ns && (running.flags & F_ENFORCE) &&
	       mock_slots[mock_tx.cur_slot].cfg.macro_active_eng == startup.macro_active_eng);

	/* Direct startup can already contain the requested pair. It still needs a
	 * first-attach transaction with a passive fallback and recoverable intent. */
	struct lapis_cfg attachment = running;
	struct lapis_admin_tx attach;
	assert(!arm_attachment(&attachment, &attach));
	assert(attach.tx_id && attach.first_attach && mock_tx.state == TX_PENDING && mock_tx.first_attach);
	__u64 passive_gen = mock_tx.fallback_gen_id;
	assert(passive_gen == bundle_gen && (mock_slots[mock_tx.cur_slot].cfg.flags & F_ENFORCE));
	present = 0;
	assert(!load_config(&running, &present) && present && bundle_gen != passive_gen);
	assert(!init_generation(&running, running_services));
	assert(mock_tx.state == TX_EXPIRED && bundle_gen == passive_gen &&
	       (running.flags & (F_ENFORCE | F_PASSIVE)) == F_ENFORCE);
	assert(!arm_attachment(&attachment, &attach) && mock_tx.fallback_gen_id == passive_gen);
	assert(!confirm_attachment(&attach));
	assert(mock_tx.state == TX_CONFIRMED && !mock_tx.first_attach &&
	       mock_tx.fallback_gen_id == attach.gen_id && bundle_gen == attach.gen_id);
	assert(!persist_generation(0));
	/* Repeated attempts that never reach ARM must keep only the latest
	 * attempt and the records needed to recover confirmed policy. */
	struct rev_meta orphan_meta = {.rev = revision + 1};
	struct lapis_admin_tx unpublished = {};
	for (int i = 0; i < 6; i++) {
		__u64 previous = unpublished.gen_id;
		assert(!stage_generation(running_cfg, running_services, &orphan_meta, &unpublished));
		if (!previous) continue;
		assert(snprintf(orphan, sizeof(orphan), "%s.staging-%llu.conf", path,
		                (unsigned long long)previous) < (int)sizeof(orphan));
		assert(access(orphan, F_OK) && errno == ENOENT);
	}
	/* Record syntax accepted on restore. */
	char retained_snapshot[PATH_MAX];
	__u64 referenced_gen = unpublished.gen_id;
	__u64 retained_rev = next_history_rev(revision + 1);
	assert(!history_file(retained_snapshot, sizeof(retained_snapshot), retained_rev));
	FILE *retained_file = fopen(retained_snapshot, "wx");
	assert(retained_file);
	assert(fprintf(retained_file, "version=%u\r\nmode=enforce\r\nwindow_ms=1000\r\nrevision=%llu\r\n \tbundle_gen_id \t=0%llu\r\n",
	               LAPIS_SCHEMA_VERSION, (unsigned long long)retained_rev, (unsigned long long)referenced_gen) > 0);
	assert(!fclose(retained_file));
	struct lapis_cfg retained_cfg = *running_cfg;
	struct rev_meta retained_meta;
	__u64 loaded_rev = 0;
	present = 0;
	assert(load_config_file(retained_snapshot, &retained_cfg, empty, &loaded_rev, &retained_meta, &present)); /* A13-8 default deny */
	cfg_set_allow_legacy_config(1);
	assert(!load_config_file(retained_snapshot, &retained_cfg, empty, &loaded_rev, &retained_meta, &present));
	assert(present && loaded_rev == retained_rev && retained_meta.bundle_gen == referenced_gen);
	assert(!stage_generation(running_cfg, running_services, &orphan_meta, &unpublished));
	cfg_set_allow_legacy_config(0);

	/* A queued commit keeps the running metadata/policy until its durable
	 * journal is ready. Cancellation cannot activate the proposed policy. */
	enable_async_commits();
	*candidate_cfg = *running_cfg;
	memcpy(candidate_services, running_services, sizeof(candidate_services));
	candidate_base_rev = revision;
	__u64 async_base = bundle_gen, async_rev = revision;
	command("SET window-ms 3800", "OK candidate changed");
	command("COMMIT 60", "OK preparing-commit");
	assert(!confirm_pending && bundle_gen == async_base && revision == async_rev);
	char cancel_request[96];
	snprintf(cancel_request, sizeof(cancel_request), "CANCEL-COMMIT IF %llu",
	         (unsigned long long)(candidate_generation - 1));
	command(cancel_request, "ERR draft or trial changed");
	snprintf(cancel_request, sizeof(cancel_request), "CANCEL-COMMIT IF %llu",
	         (unsigned long long)candidate_generation);
	command(cancel_request, "OK commit cancellation requested");
	until = mono_ns() + 5 * L_NS;
	while (commit_preparation_pending() && mono_ns() < until) { sync_pending_commit(); usleep(1000); }
	assert(!commit_preparation_pending());
	command("GET running", "commit_preparation=cancelled");
	assert(!confirm_pending && bundle_gen == async_base && revision == async_rev);

	atomic_store(&hold_block_copy, 1);
	command("COMMIT 60", "OK preparing-commit");
	until = mono_ns() + 5 * L_NS;
	while (!atomic_load(&block_copy_entered) && mono_ns() < until) usleep(1000);
	assert(atomic_load(&block_copy_entered));
	command("GET running", "commit_preparation=writing");
	assert(!confirm_pending && bundle_gen == async_base);
	atomic_store(&hold_block_copy, 0);
	until = mono_ns() + 5 * L_NS;
	while (!confirm_pending && mono_ns() < until) { sync_pending_commit(); usleep(1000); }
	assert(confirm_pending && bundle_gen != async_base && running_cfg->window_ns == 3800ULL * 1000000);
	assert(mock_tx.state == TX_PENDING && mock_tx.deadline_boot_ns > boot_ns() + 55 * L_NS);
	command("CONFIRM", "OK confirmed");
	async_base = bundle_gen;
	async_rev = revision;

	/* Fase 1A: COMMIT PERSIST / CONFIRM PERSIST + legacy COMMIT / CONFIRM compatibility */
	{
		command("SET settle-ms 200", "OK candidate changed");
		command("COMMIT 60 PERSIST pid-101", "OK preparing-commit persist_id=pid-101");
		until = mono_ns() + 5 * L_NS;
		while (commit_preparation_pending() && mono_ns() < until) { sync_pending_commit(); usleep(1000); }
		assert(!commit_preparation_pending() && confirm_pending);
		command("GET running", "persist_id=pid-101");
		command("CONFIRM", "ERR persist-id required");
		command("CONFIRM persist-id=wrong", "ERR persist-id mismatch");
		command("CONFIRM PERSIST pid-101", "OK confirmed");
		while (confirm_pending && mono_ns() < until) { (void)sync_pending_trial(); usleep(1000); }
		assert(!confirm_pending);
		command("GET running", "persist_id=none");

		command("SET settle-ms 300", "OK candidate changed");
		command("COMMIT 60", "OK preparing-commit\n");
		until = mono_ns() + 5 * L_NS;
		while (commit_preparation_pending() && mono_ns() < until) { sync_pending_commit(); usleep(1000); }
		assert(!commit_preparation_pending() && confirm_pending);
		command("CONFIRM", "OK confirmed");
		while (confirm_pending && mono_ns() < until) { (void)sync_pending_trial(); usleep(1000); }
		assert(!confirm_pending);
		async_base = bundle_gen;
		async_rev = revision;
	}

	/* A different kernel transaction invalidates completion. */
	command("COMMIT 60", "OK preparing-commit");
	__u64 before_txid = mock_tx.tx_id;
	pthread_mutex_lock(&mock_tx_lock);
	mock_tx.tx_id++;
	pthread_mutex_unlock(&mock_tx_lock);
	until = mono_ns() + 5 * L_NS;
	while (commit_preparation_pending() && mono_ns() < until) { sync_pending_commit(); usleep(1000); }
	assert(!commit_preparation_pending());
	command("GET running", "commit_preparation=failed");
	assert(!confirm_pending && bundle_gen == async_base && revision == async_rev);
	mock_tx.tx_id = before_txid;

	/* A changed fallback slot with the same generation IDs is also stale. */
	command("COMMIT 60", "OK preparing-commit");
	__u32 before_fallback_slot = mock_tx.fallback_slot;
	pthread_mutex_lock(&mock_tx_lock);
	mock_tx.fallback_slot = (before_fallback_slot + 1) % LAPIS_BUNDLE_SLOTS;
	pthread_mutex_unlock(&mock_tx_lock);
	until = mono_ns() + 5 * L_NS;
	while (commit_preparation_pending() && mono_ns() < until) { sync_pending_commit(); usleep(1000); }
	assert(!commit_preparation_pending());
	command("GET running", "commit_preparation=failed");
	assert(!confirm_pending && bundle_gen == async_base && revision == async_rev);
	mock_tx.fallback_slot = before_fallback_slot;
	assert(!stop_commit_writer(2000));

	char hdir[PATH_MAX];
	if (!history_dir(hdir, sizeof(hdir))) {
		DIR *hd = opendir(hdir);
		if (hd) {
			struct dirent *de;
			while ((de = readdir(hd))) {
				if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
				char fpath[PATH_MAX];
				if (snprintf(fpath, sizeof(fpath), "%s/%s", hdir, de->d_name) < (int)sizeof(fpath))
					unlink(fpath);
			}
			closedir(hd);
			rmdir(hdir);
		}
	}

	assert(!unlink(path));
	present = 0;
	assert(!load_config(candidate_cfg, &present) && !present);
	DIR *journals = opendir(dir);
	assert(journals);
	struct dirent *entry;
	while ((entry = readdir(journals))) {
		if (strncmp(entry->d_name, "config.staging-", 15)) continue;
		char journal[PATH_MAX];
		assert(snprintf(journal, sizeof(journal), "%s/%s", dir, entry->d_name) < (int)sizeof(journal));
		assert(!unlink(journal));
	}
	closedir(journals);
	close(store_lock);
	char lock_path[PATH_MAX];
	assert(snprintf(lock_path, sizeof(lock_path), "%s.lock", path) < (int)sizeof(lock_path));
	assert(!unlink(lock_path));
	assert(!rmdir(dir));

	/* Customized per-class l1v_/l1u_ must persist across save/load (off-by-one strncmp regression). */
	{
		char cdir[] = "/tmp/lapis-l1-test.XXXXXX";
		assert(mkdtemp(cdir));
		char cpath[PATH_MAX];
		assert(snprintf(cpath, sizeof(cpath), "%s/config", cdir) < (int)sizeof(cpath));
		struct lapis_cfg orig = running;
		gcra_set(&orig.l1v[C_TCP], 4321, 8642);
		gcra_set(&orig.l1u[C_DNS], 77, 154);
		assert(!save_config_to(cpath, &orig, empty, 1, NULL));
		struct lapis_cfg loaded;
		cfg_defaults(&loaded, 11, 12, 2);
		__u64 lrev = 0;
		int lpresent = 0;
		assert(!load_config_file(cpath, &loaded, empty, &lrev, NULL, &lpresent) && lpresent);
		assert(loaded.l1v[C_TCP].T_ns == orig.l1v[C_TCP].T_ns && loaded.l1v[C_TCP].tau_ns == orig.l1v[C_TCP].tau_ns);
		assert(loaded.l1u[C_DNS].T_ns == orig.l1u[C_DNS].T_ns && loaded.l1u[C_DNS].tau_ns == orig.l1u[C_DNS].tau_ns);
		assert(!unlink(cpath) && !rmdir(cdir));
	}

	/* JSON interface formatter must escape quotes, backslashes, and control chars. */
	{
		struct netif_info bad_if = {
			.name = "eth\"\\0", .ifindex = 7, .operstate = "UP", .mtu = 1500,
			.mac = "02:00:00:00:00:01", .ipv4 = "10.0.0.2", .prefix_len = 24,
			.driver = "veth\n1", .native_support = NATIVE_SUPPORTED,
		};
		char jbuf[512];
		assert(format_interfaces_json(jbuf, sizeof(jbuf), &bad_if, 1, 0) > 0);
		assert(strstr(jbuf, "\"name\":\"eth\\\"\\\\0\""));
		assert(strstr(jbuf, "\"driver\":\"veth\\u000a1\""));
	}

	/* Keep the passive fallback until the recovered generation has a timer. */
	{
		char hdir2[] = "/tmp/lapis-hostrec-test.XXXXXX";
		assert(mkdtemp(hdir2));
		assert(snprintf(config_path, sizeof(config_path), "%s/config", hdir2) < (int)sizeof(config_path));
		memset(&mock_tx, 0, sizeof(mock_tx));
		memset(mock_slots, 0, sizeof(mock_slots));
		bundle_gen = 0;
		cfg_defaults(running_cfg, 11, 0, 2);
		running_cfg->topology = TOPOLOGY_HOST;
		assert(!init_generation(running_cfg, running_services));
		struct lapis_cfg att = *running_cfg;
		struct lapis_admin_tx tx = {};
		assert(!arm_attachment(&att, &tx));
		mock_tx.deadline_boot_ns = 1;
		assert(!init_generation(running_cfg, running_services));
		assert(mock_slots[lapis_active_slot(&mock_tx)].cfg.flags & F_PASSIVE);
		const __u64 passive_gen = bundle_gen;
		fail_timer_start = 1;
		assert(activate_recovered_host_bundle(11) == -EIO);
		assert(mock_tx.state == TX_EXPIRED && bundle_gen == passive_gen &&
		       mock_tx.fallback_gen_id == passive_gen &&
		       (mock_slots[lapis_active_slot(&mock_tx)].cfg.flags & F_PASSIVE));
		fail_timer_start = 0;
		assert(!activate_recovered_host_bundle(11));
		assert(mock_tx.state == TX_CONFIRMED && bundle_gen > passive_gen &&
		       !(mock_slots[lapis_active_slot(&mock_tx)].cfg.flags & F_PASSIVE));
		char hd2[PATH_MAX];
		if (!history_dir(hd2, sizeof(hd2))) {
			DIR *hdd = opendir(hd2);
			if (hdd) {
				struct dirent *hde;
				while ((hde = readdir(hdd))) {
					if (!strcmp(hde->d_name, ".") || !strcmp(hde->d_name, "..")) continue;
					char hp[PATH_MAX];
					if (snprintf(hp, sizeof(hp), "%s/%s", hd2, hde->d_name) < (int)sizeof(hp))
						assert(!unlink(hp));
				}
				closedir(hdd);
				assert(!rmdir(hd2));
			}
		}
		DIR *d2 = opendir(hdir2);
		assert(d2);
		struct dirent *de2;
		while ((de2 = readdir(d2))) {
			if (!strcmp(de2->d_name, ".") || !strcmp(de2->d_name, "..")) continue;
			char fp[PATH_MAX];
			assert(snprintf(fp, sizeof(fp), "%s/%s", hdir2, de2->d_name) < (int)sizeof(fp));
			assert(!unlink(fp));
		}
		closedir(d2);
		assert(!rmdir(hdir2));
		config_path[0] = '\0';
		cfg_defaults(running_cfg, 11, 12, 2);
	}

	/* Temporary multi-port ACL during pending trial must reject rollback_cfg->gateway_ip. */
	{
		struct lapis_cfg rbk = running;
		assert(inet_pton(AF_INET, "203.0.113.250", &rbk.gateway_ip) == 1);
		rollback_cfg = &rbk;
		confirm_pending = 1;
		command("BLOCK-MULTI any tcp 203.0.113.250 80 60", "ERR choose addresses other than the configured gateway");
		confirm_pending = 0;
		rollback_cfg = &rollback;
	}

	close(policy_maps.meter_pool);
	overload_management_config_test();
	control_peer_framing_test();
	control_stream_test();
	local_scope_event_test();
	control_backpressure_test();
	tcp_probe_test();
	log_inode_test();
	config_record_type_test();
	history_retention_test();
	storage_logging_test();
	config_numeric_records_test();
	config_integrity_test();
	config_temp_cleanup_test();
	control_bounds_and_validation_test();

	/* @actor audit propagation regression test. */
	{
		command("@actor=alice@example.com DISCARD", "OK candidate discarded");
		assert(strcmp(ctl_peer_actor, "alice@example.com") == 0);
		ctl_peer_actor[0] = '\0';
	}

	/* Sub-Gate 2.1: EV_ACL_LOG (96 B) dispatch via telemetry.c::on_event() */
	{
		char logbuf[4096] = "";
		FILE *saved_log = log_file;
		log_file = fmemopen(logbuf, sizeof(logbuf), "w+");
		assert(log_file != NULL);
		struct lapis_acl_log_event ae = {};
		ae.version = LAPIS_SCHEMA_VERSION;
		ae.type = EV_ACL_LOG;
		ae.ts_ns = 123456789ULL;
		ae.acl_id = 7;
		ae.rule_idx = 3;
		ae.seq = 10;
		ae.log_id = 0xCAFE;
		ae.ifindex = 11;
		ae.pkt_len = 84;
		ae.l3_proto = LAPIS_L3_IPV4;
		ae.l4_proto = 6;
		ae.action = LAPIS_ACL_ACT_DROP;
		ae.dir = LAPIS_ACL_DIR_INGRESS;
		ae.ddos_stage = LAPIS_ACL_STAGE_PRE_DDOS;
		ae.enforced = 0;
		ae.rl_exceeded = 1;
		assert(inet_pton(AF_INET, "198.51.100.9", ae.src) == 1);
		assert(inet_pton(AF_INET, "192.0.2.1", ae.dst) == 1);
		ae.sport = 45000;
		ae.dport = 443;
		assert(on_event(NULL, &ae, sizeof(ae)) == 0);
		fflush(log_file);
		fclose(log_file);
		log_file = saved_log;
		assert(strstr(logbuf, "\"ev\":\"acl_log\"") != NULL);
		assert(strstr(logbuf, "\"src\":\"198.51.100.9\"") != NULL);
		assert(strstr(logbuf, "\"enforced\":0") != NULL);
		assert(strstr(logbuf, "\"rl_exceeded\":1") != NULL);
	}

	/* Sub-Gate 2.4 & Audit R1 regressions: paginated stats, policy JSON, RBAC, overnight schedule, confirm_pending live CoA */
	{
		command("GET acl-stats offset=0 limit=16", "OK slot=");
		command("GET acl-policy json", "OK {\"version\":1");
		command("GET acl-policy file=/tmp/bad.json", "ERR ACL JSON path rejects /tmp");
		command("GET acl-policy file=/var/lib/lapis/config.conf", "ERR ACL JSON path must end with .json");
		command("SET acl policy-json /tmp/bad.json", "ERR ACL JSON path rejects /tmp");
		command("SET acl ep-session add 10.20.30.40/32 ugrp=notnum", "ERR invalid ugrp mask");
		command("SET acl ep-session add 10.20.30.40/32 ugrp=0x4 dgrp=0x2 ttl=60", "OK ep-session updated");
		command("SET acl ep-session del 10.20.30.40/32", "OK ep-session evicted");

		/* R1-H: live RADIUS CoA (SET acl ep-session) MUST work during confirm_pending (TX_PENDING). */
		confirm_pending = 1;
		command("SET acl ep-session add 10.20.30.41/32 ugrp=0x8 ttl=60", "OK ep-session updated");
		command("SET acl ep-session del 10.20.30.41/32", "OK ep-session evicted");
		command("SET acl clear", "ERR confirm or roll back the active trial before editing");
		confirm_pending = 0;

		/* R1-F: non-root peer rejected on GET acl-policy file= and SET acl policy-json */
		ctl_peer_valid = 1; ctl_peer_uid = 1000;
		command("GET acl-policy file=/run/lapis/dump.json", "ERR root privileges required");
		command("SET acl policy-json /run/lapis/stage.json", "ERR root privileges required");
		ctl_peer_valid = 0; ctl_peer_uid = 0;

		/* R1-C: candidate_policy_dirty() detects candidate_acl_policy changes */
		command("DISCARD", "OK candidate discarded");
		assert(!candidate_policy_dirty());
		command("SET acl rule add seq=10 dir=ingress stage=pre if=global act=drop proto=udp dport=9999", "OK candidate changed");
		assert(candidate_policy_dirty());
		command("DISCARD", "OK candidate discarded");
		assert(!candidate_policy_dirty());

		/* R1-I: overnight schedule wrap (Fri 22:00 - 02:00 UTC) uses previous day for [00:00..02:00) */
		struct lapis_acl_policy *spol = calloc(1, sizeof(*spol));
		assert(spol != NULL);
		acl_policy_init(spol);
		spol->schedules[2] = (struct lapis_acl_sched_def){
			.used = 1, .days_mask = (1U << 5) /* Friday */,
			.start_hour = 22, .start_min = 0, .end_hour = 2, .end_min = 0, .name = "fri-maint"
		};
		/* 2026-01-02 is a Friday (tm_wday=5): */
		struct tm t_fri_early = { .tm_year = 126, .tm_mon = 0, .tm_mday = 2, .tm_hour = 1, .tm_min = 0 };
		struct tm t_fri_late  = { .tm_year = 126, .tm_mon = 0, .tm_mday = 2, .tm_hour = 23, .tm_min = 0 };
		struct tm t_sat_early = { .tm_year = 126, .tm_mon = 0, .tm_mday = 3, .tm_hour = 1, .tm_min = 0 };
		struct tm t_sat_after = { .tm_year = 126, .tm_mon = 0, .tm_mday = 3, .tm_hour = 2, .tm_min = 30 };
		assert(acl_eval_schedules_utc(spol, timegm(&t_fri_early)) == 0ULL);
		assert(acl_eval_schedules_utc(spol, timegm(&t_fri_late))  == (1ULL << 2));
		assert(acl_eval_schedules_utc(spol, timegm(&t_sat_early)) == (1ULL << 2));
		assert(acl_eval_schedules_utc(spol, timegm(&t_sat_after)) == 0ULL);
		free(spol);

		/* Audit R2 CP-P0-3: STAGE batch failure MUST roll back candidate_acl_policy cleanly! */
		command("DISCARD", "OK candidate discarded");
		assert(!candidate_policy_dirty());
		char stage_fail[256];
		snprintf(stage_fail, sizeof(stage_fail),
		         "STAGE %llu SET acl rule add seq=10 dir=ingress stage=pre if=global act=drop proto=udp dport=9998|SET invalid-key 1",
		         (unsigned long long)candidate_generation);
		command(stage_fail, "ERR ");
		assert(!candidate_policy_dirty());

		/* Audit R2 CP-P0-4: Live runtime ACL commands MUST NOT bump candidate_generation and MUST be rejected in STAGE! */
		__u64 gen_before = candidate_generation;
		command("SET acl ep-session add 10.20.30.42/32 ugrp=0x2 ttl=60", "OK ep-session updated");
		assert(candidate_generation == gen_before);
		command("SET acl sched-mask 0x3", "OK sched-mask updated");
		assert(candidate_generation == gen_before);
		command("SET acl sched-mask -1", "ERR invalid sched-mask");
		command("SET acl ep-session add 10.20.30.42/32 ugrp=-1", "ERR invalid ugrp mask");
		command("SET acl ep-session del 10.20.30.42/32", "OK ep-session evicted");
		char stage_rt[160];
		snprintf(stage_rt, sizeof(stage_rt),
		         "STAGE %llu SET acl ep-session add 10.20.30.42/32 ugrp=0x1",
		         (unsigned long long)candidate_generation);
		command(stage_rt, "ERR live runtime ACL commands cannot be staged");

		/* Fase 1A: Cat-2 macro-engine error alignment, audit() on ep-session/sched-mask,
		 * wire parity commands, LOCK/UNLOCK (--discard-dirty), PERSIST COMMIT/CONFIRM,
		 * GET candidate-acl-policy, GET acl-analyze, GET acl-logs (4096 ring + drop counter), GET diff. */
		command("SET macro-engine bogus", "r-plus|hst|loda");
		{
			char audit_buf[4096] = "";
			FILE *saved_audit = audit_file;
			audit_file = fmemopen(audit_buf, sizeof(audit_buf), "w+");
			assert(audit_file != NULL);
			command("SET acl ep-session add 10.20.30.43/32 ugrp=0x1 ttl=60", "OK ep-session updated");
			command("SET acl ep-session revoke 10.20.30.43/32", "OK ep-session revoked");
			command("SET acl sched-mask 0x5", "OK sched-mask updated");
			fflush(audit_file);
			fclose(audit_file);
			audit_file = saved_audit;
			assert(strstr(audit_buf, "\"action\":\"acl-ep-session\"") != NULL);
			assert(strstr(audit_buf, "\"action\":\"acl-sched-mask\"") != NULL);
		}

		/* Wire parity: incremental sets, aux, fqdn guardrail, schedule, attach, frag-miss, parse-err, ep4/ep6 */
		command("DISCARD", "OK candidate discarded");
		command("SET acl set pfx4 add 0 198.51.100.0/24", "OK candidate changed");
		command("SET acl aux mac-set add 1 00:11:22:33:44:55", "OK candidate changed");
		command("SET acl fqdn add 127.0.0.1 pfx-set=1", "ERR ");
		command("SET acl schedule set 1 days=0x7f start=00:00 end=24:00 tz=UTC", "OK candidate changed");
		command("SET acl rule add acl=1 seq=25 dir=ingress stage=pre if=global act=drop src-pfx-set=0 log=ringbuf", "OK candidate changed");
		command("SET acl rule add acl=1 seq=25 dir=ingress stage=pre if=global act=drop log=ringbuf log-rate=10", "ERR log-rate: unsupported in dataplane");
		command("SET acl rule add acl=1 seq=25 dir=ingress stage=pre if=global act=drop log=ringbuf log-sample=10", "ERR log-sample: unsupported in dataplane");
		command("SET acl rule add acl=1 seq=26 dir=ingress stage=pre if=global act=drop src-pfx-set=5", "OK candidate changed");
		command("SET acl frag-miss-action ingress pre global drop", "OK candidate changed");
		command("SET acl parse-err-action ingress pre global drop", "ERR parse-err-action: unsupported in dataplane");
		command("SET acl attach set dir=ingress hook=xdp stage=pre if=global acls=1,77", "OK candidate changed");
		command("SET acl ep4 add 203.0.113.5/32 ugrp=0x1", "OK candidate changed");
		command("SET acl ep6 add 2001:db8::5/128 ugrp=0x1", "OK candidate changed");
		command("GET candidate-acl-policy json", "OK {\"version\":1");
		command("GET acl-policy effective json", "OK {\"running_revision\":");
		command("GET acl-analyze candidate", "ref_empty_set");
		command("GET diff", "\"dirty\":true");
		command("GET diff", "\"dirty\":true"); /* exercise cache hit */

		/* LOCK when dirty must be rejected; DISCARD then LOCK; actor conflict & UNLOCK --discard-dirty */
		command("@actor=alice LOCK ttl=60", "ERR candidate has uncommitted changes");
		command("DISCARD", "OK candidate discarded");
		command("@actor=alice LOCK ttl=60", "OK locked owner=alice");
		command("GET running", "candidate_locked=1");
		command("@actor=bob SET settle-ms 1500", "ERR candidate locked by alice");
		command("@actor=bob LOCK", "ERR candidate already locked by alice");
		command("@actor=alice SET settle-ms 1500", "OK candidate changed");
		command("@actor=alice UNLOCK", "ERR candidate has uncommitted changes");
		command("@actor=alice UNLOCK --discard-dirty", "OK unlocked candidate=discarded");
		ctl_peer_actor[0] = '\0';
		assert(!candidate_policy_dirty());
		command("GET running", "candidate_locked=0");
		command("GET diff", "\"dirty\":false");

		/* GET acl-logs after_seq=...: 4096-entry ring buffer + overflow drop counter & gap_detected */
		{
			acl_log_ring_reset();
			FILE *saved_log = log_file;
			log_file = NULL;
			struct lapis_acl_log_event ae = {};
			ae.version = LAPIS_SCHEMA_VERSION;
			ae.type = EV_ACL_LOG;
			ae.l3_proto = LAPIS_L3_IPV4;
			ae.l4_proto = 6;
			ae.action = LAPIS_ACL_ACT_DROP;
			assert(inet_pton(AF_INET, "198.51.100.1", ae.src) == 1);
			assert(inet_pton(AF_INET, "192.0.2.2", ae.dst) == 1);
			for (__u32 k = 1; k <= 4100; k++) {
				ae.seq = k;
				ae.log_id = k;
				assert(on_event(NULL, &ae, sizeof(ae)) == 0);
			}
			log_file = saved_log;
			command("GET acl-logs after_seq=1 limit=2", "\"gap_detected\":true");
			command("GET acl-logs after_seq=1 limit=513", "ERR ");
			command("GET acl-logs after_seq=4098 limit=5", "\"next_seq\":\"4100\"");
			command("GET acl-logs after_seq=4098 limit=5", "\"acl_log_dropped\":\"4\"");
		}

		/* A05 / D18: Golden dataplane schema offsetof / sizeof / enum numeric contract checks */
		{
			assert(LAPIS_SCHEMA_VERSION == 1U);
			assert(sizeof(struct skey) == 16U);
			assert(offsetof(struct skey, id) == 0U && offsetof(struct skey, cls) == 8U && offsetof(struct skey, pad) == 12U);
			assert(sizeof(struct verified_ent) == 24U);
			assert(offsetof(struct verified_ent, exp_ns) == 0U && offsetof(struct verified_ent, mac) == 8U && offsetof(struct verified_ent, flags) == 16U);
			assert(sizeof(struct micro_src_policy_ent) == 24U);
			assert(offsetof(struct micro_src_policy_ent, exp_ns) == 0U && offsetof(struct micro_src_policy_ent, prob_tat) == 8U &&
			       offsetof(struct micro_src_policy_ent, cusum) == 16U && offsetof(struct micro_src_policy_ent, last_score) == 20U &&
			       offsetof(struct micro_src_policy_ent, action) == 22U && offsetof(struct micro_src_policy_ent, pad) == 23U);
			assert(sizeof(struct lapis_admin_tx) == 32U);
			assert(offsetof(struct lapis_admin_tx, tx_id) == 0U && offsetof(struct lapis_admin_tx, gen_id) == 8U &&
			       offsetof(struct lapis_admin_tx, deadline_boot_ns) == 16U && offsetof(struct lapis_admin_tx, slot) == 24U);
			assert(sizeof(struct why_s) == (C_N + 1) * W_N * sizeof(__u64));
			assert(C_ARP == 0 && C_ICMP == 1 && C_TCP == 2 && C_UDP == 3 && C_DNS == 4 && C_N == 5);
			assert(ADMIN_TIMER_START == 1 && ADMIN_TIMER_STOP == 2 && ADMIN_ARM_TX == 3 &&
			       ADMIN_CONFIRM_TX == 4 && ADMIN_EXPIRE_TX == 5 && ADMIN_EXTEND_TX == 6);
			assert(MICRO_PUB_ENFORCED == 0 && MICRO_PUB_SHADOW == 1 && MICRO_PUB_UNCHANGED == 2 && MICRO_PUB_FAILED == 3);
		}

		/* A01 + B07 + N07: Atomic deadline-only follow-up COMMIT, paged ACL policy, and TX_EXPIRED effective view */
		{
			policy_maps.meter_pool = mock_budget_fd(METER_POOL_TOTAL);
			command("SET acl rule add acl=1 seq=50 dir=ingress stage=pre if=global act=drop", "OK candidate changed");
			command("COMMIT 30 PERSIST a01-tok", "OK preparing-commit persist_id=a01-tok");
			__u64 a01_until = mono_ns() + 5 * L_NS;
			while (!confirm_pending && mono_ns() < a01_until) { sync_pending_commit(); usleep(1000); }
			assert(confirm_pending);
			__u64 orig_gen = bundle_gen;
			__u64 orig_dl = mock_tx.deadline_boot_ns;
			/* Clean candidate follow-up extends deadline atomically in-place without changing gen_id */
			command("COMMIT 120 persist-id=a01-tok", "OK confirmed-commit-extended timeout=120 persist_id=a01-tok");
			assert(bundle_gen == orig_gen);
			assert(mock_tx.state == TX_PENDING && mock_tx.deadline_boot_ns > orig_dl);
			/* Follow-up with label/policy change must be rejected cleanly */
			command("COMMIT 90 persist-id=a01-tok LABEL new-label", "ERR follow-up COMMIT extends the active trial deadline only");
			/* B07: Opt-in paginated ACL policy & effective views */
			command("GET acl-policy json cursor=0 limit=64", "\"snapshot_gen\":");
			command("GET candidate-acl-policy json cursor=0 limit=64", "\"snapshot_gen\":");
			command("GET acl-policy effective json cursor=0 limit=1", "\"total_rules\":");
			/* N07 + B24: Expired trial in kernel must make GET acl-policy effective json AND
			 * GET acl-policy json (inline + paged) report rollback_acl_policy / rollback_gen. */
			mock_tx.deadline_boot_ns = boot_ns() - 1;
			char expect_rb[96];
			snprintf(expect_rb, sizeof(expect_rb), "\"running_gen\":\"%llu\"", (unsigned long long)rollback_gen);
			command("GET acl-policy effective json", expect_rb);
			char expect_rb_snap[96];
			snprintf(expect_rb_snap, sizeof(expect_rb_snap), "\"snapshot_gen\":\"%llu\"", (unsigned long long)rollback_gen);
			command("GET acl-policy json cursor=0 limit=64", expect_rb_snap);
			/* Mid-pagination snapshot_gen change (restoring trial deadline) must fail cleanly */
			mock_tx.deadline_boot_ns = boot_ns() + 60 * L_NS;
			command("GET acl-policy json cursor=64 limit=64", "ERR snapshot_gen changed; restart pagination from cursor=0");
			/* Inline GET acl-policy json while expired must NOT expose the expired trial seq=50 rule */
			mock_tx.deadline_boot_ns = boot_ns() - 1;
			command_response("GET acl-policy json", "OK {\"version\":1", "\"seq\":50");
			/* Reconcile expired trial back to clean state */
			assert(sync_pending_trial() == 0);
			assert(!confirm_pending);

			/* B24: Deterministic multi-page ACL JSON reassembly across wall-clock ticks */
			{
				char reassembled[LAPIS_ACL_JSON_MAX_BYTES];
				size_t rlen = 0;
				__u32 cur = 0;
				int pages = 0;
				for (;;) {
					char reqcmd[96];
					snprintf(reqcmd, sizeof(reqcmd), "GET acl-policy json cursor=%u limit=64", cur);
					command(reqcmd, "OK {\"snapshot_gen\":");
					const char *ch = strstr(last_reply, "\"chunk\":\"");
					assert(ch);
					ch += 9;
					while (*ch && *ch != '"') {
						if (*ch == '\\' && ch[1]) {
							ch++;
							char d = *ch == 'n' ? '\n' : *ch == 'r' ? '\r' : *ch == 't' ? '\t' : *ch;
							assert(rlen + 1 < sizeof(reassembled));
							reassembled[rlen++] = d;
						} else {
							assert(rlen + 1 < sizeof(reassembled));
							reassembled[rlen++] = *ch;
						}
						ch++;
					}
					pages++;
					if (strstr(last_reply, "\"complete\":true")) break;
					const char *nc = strstr(last_reply, "\"next_cursor\":");
					assert(nc);
					cur = (__u32)strtoul(nc + 14, NULL, 10);
					assert(pages < 64);
					usleep(3000); /* allow saved_wall_ns to advance between pages */
				}
				reassembled[rlen] = '\0';
				assert(pages >= 2);
				struct lapis_acl_policy parsed_pol;
				char perr[128] = "";
				assert(acl_policy_from_json(reassembled, rlen, &parsed_pol, perr, sizeof(perr)) == 0);
			}

			/* B07: Cursor-based IP pagination for GET v5-sources / ddos-sources */
			{
				int saved_micro_fd = micro_src_policy_fd;
				memset(mock_micro_srcs, 0, sizeof(mock_micro_srcs));
				__u64 now_micro = boot_ns();
				/* 7 active + 2 inactive/expired interleaved across 9 slots */
				for (int i = 0; i < 9; i++) {
					char ipstr[32];
					snprintf(ipstr, sizeof(ipstr), "198.18.10.%d", 10 + i);
					struct in_addr a;
					assert(inet_pton(AF_INET, ipstr, &a) == 1);
					mock_micro_srcs[i].used = 1;
					mock_micro_srcs[i].ip = a.s_addr;
					mock_micro_srcs[i].ent.last_score = (__u16)(600 + i);
					mock_micro_srcs[i].ent.cusum = (__u32)(900 + i);
					mock_micro_srcs[i].ent.pad = 1;
					if (i == 2) {
						mock_micro_srcs[i].ent.action = MICRO_ACT_PASS;
						mock_micro_srcs[i].ent.exp_ns = now_micro + 60 * L_NS;
					} else if (i == 5) {
						mock_micro_srcs[i].ent.action = MICRO_ACT_BLOCK;
						mock_micro_srcs[i].ent.exp_ns = now_micro - 1;
					} else {
						mock_micro_srcs[i].ent.action = (i & 1) ? MICRO_ACT_PROBATION : MICRO_ACT_BLOCK;
						mock_micro_srcs[i].ent.exp_ns = now_micro + 60 * L_NS;
					}
				}
				micro_src_policy_fd = MOCK_MICRO_SRC_POL_FD;
				command("GET v5-sources cursor=not-an-ip", "ERR usage: GET v5-sources");
				command("GET v5-sources limit=0", "ERR usage: GET v5-sources");
				command("GET v5-sources limit=9999", "ERR usage: GET v5-sources");
				command("GET v5-sources bogus=1", "ERR usage: GET v5-sources");
				unsigned seen_mask = 0;
				int total_seen = 0, pcount = 0;
				char cursor_tok[64] = "";
				for (;;) {
					char reqcmd[128];
					if (cursor_tok[0])
						snprintf(reqcmd, sizeof(reqcmd), "GET v5-sources cursor=%s limit=3", cursor_tok);
					else
						snprintf(reqcmd, sizeof(reqcmd), "GET v5-sources limit=3");
					command_response(reqcmd, "OK\n", "(truncated)");
					const char *p = last_reply;
					while ((p = strstr(p, "ip=198.18.10.")) != NULL) {
						int last = atoi(p + 13) - 10;
						assert(last >= 0 && last < 9 && last != 2 && last != 5);
						assert(!(seen_mask & (1U << last)));
						seen_mask |= (1U << last);
						total_seen++;
						p += 13;
					}
					pcount++;
					const char *nc = strstr(last_reply, "next_cursor=");
					assert(nc);
					nc += 12;
					if (!strncmp(nc, "none", 4)) break;
					size_t cl = strcspn(nc, "\r\n");
					assert(cl > 0 && cl < sizeof(cursor_tok));
					memcpy(cursor_tok, nc, cl);
					cursor_tok[cl] = '\0';
					assert(pcount < 16);
				}
				assert(total_seen == 7 && pcount == 3);
				micro_src_policy_fd = saved_micro_fd;
			}

			/* B21: confirm_probe_set_deadline() failure during follow-up COMMIT expires trial cleanly */
			{
				assert(confirm_probe_configure("127.0.0.1:0") == 0);
				int saved_attach = g_xdp_attached;
				int saved_ts_fd = ts_fd;
				int saved_lfd0 = g_link_fds[0], saved_lfd1 = g_link_fds[1];
				unsigned saved_if0 = g_ifs[0], saved_if1 = g_ifs[1];
				__u32 saved_af0 = g_attached_flags[0], saved_af1 = g_attached_flags[1];
				command("SET acl rule add acl=1 seq=55 dir=ingress stage=pre if=global act=drop", "OK candidate changed");
				command("COMMIT 30 PERSIST b21-tok", "OK preparing-commit persist_id=b21-tok");
				__u64 b21_until = mono_ns() + 5 * L_NS;
				while (!confirm_pending && mono_ns() < b21_until) { sync_pending_commit(); usleep(1000); }
				assert(confirm_pending);
				assert(confirm_probe_start(bundle_gen, mock_tx.deadline_boot_ns, 0, 0) == 0);
				assert(confirm_probe_active(bundle_gen));
				mock_legacy_pair();
				ts_fd = MOCK_TS_FD;
				g_link_fds[0] = MOCK_LINK_FD;
				g_link_fds[1] = MOCK_LINK_FD + 1;
				mock_xdp[0].link_ifindex = 11;
				mock_xdp[1].link_ifindex = 12;
				mock_xdp[0].link_prog_id = mock_xdp[1].link_prog_id = MOCK_XDP_ID;
				expire_probe_during_extend = 1;
				command("COMMIT 60 persist-id=b21-tok", "ERR confirmation probe expired during deadline extend; trial rolled back");
				assert(!confirm_pending && mock_tx.state == TX_EXPIRED);
				ts_fd = saved_ts_fd;
				g_link_fds[0] = saved_lfd0;
				g_link_fds[1] = saved_lfd1;
				g_ifs[0] = saved_if0;
				g_ifs[1] = saved_if1;
				g_attached_flags[0] = saved_af0;
				g_attached_flags[1] = saved_af1;
				g_xdp_attached = saved_attach;
				confirm_probe_stop();
			}

			/* B19: Concurrent cleanup_worker vs begin_commit_generation never deletes active staging files */
			{
				char b19dir[] = "/tmp/lapis-b19-test.XXXXXX";
				assert(mkdtemp(b19dir));
				char saved_cfg_path[PATH_MAX];
				memcpy(saved_cfg_path, config_path, sizeof(saved_cfg_path));
				assert(snprintf(config_path, sizeof(config_path), "%s/config", b19dir) < (int)sizeof(config_path));
				assert(save_config(running_cfg, running_services) == 0);
				struct lapis_tx_ctrl stale_tx = mock_tx;
				stale_tx.active_gen_id = bundle_gen;
				stale_tx.fallback_gen_id = bundle_gen;
				stale_tx.state = TX_CONFIRMED;
				for (int iter = 0; iter < 10; iter++) {
					cfg_clean_generation_records_async(&stale_tx);
					struct rev_meta m19 = {.rev = revision + 1 + (__u64)iter, .parent_rev = revision};
					snprintf(m19.tree_id, sizeof(m19.tree_id), "1");
					assert(begin_commit_generation(candidate_cfg, &m19, HISTORY_SAVE) == 0);
					cfg_clean_generation_records_async(&stale_tx);
					int pr = 1;
					__u64 w_until = mono_ns() + 5 * L_NS;
					while (pr == 1 && mono_ns() < w_until) {
						pr = poll_commit_generation();
						if (pr == 1) usleep(500);
					}
					assert(pr == 0);
					struct rev_meta pub_m = {};
					struct lapis_admin_tx pub_req = {};
					assert(publish_commit_generation(&pub_m, &pub_req) == 0);
					/* Fire stale async cleanup BEFORE ADMIN_ARM_TX; protected_staging_gen must keep file alive! */
					cfg_clean_generation_records_async(&stale_tx);
					usleep(2000);
					char stg_path[PATH_MAX];
					assert(snprintf(stg_path, sizeof(stg_path), "%s.staging-%llu.conf",
					                config_path, (unsigned long long)pub_m.bundle_gen) < (int)sizeof(stg_path));
					struct stat sst;
					assert(stat(stg_path, &sst) == 0);
				}
				assert(stop_cleanup_worker(2000) == 0);
				memcpy(config_path, saved_cfg_path, sizeof(config_path));
				/* Clean up temp dir files */
				DIR *bd = opendir(b19dir);
				if (bd) {
					struct dirent *de;
					while ((de = readdir(bd)) != NULL) {
						if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
						char fp[PATH_MAX];
						snprintf(fp, sizeof(fp), "%s/%s", b19dir, de->d_name);
						struct stat dst;
						if (!stat(fp, &dst) && S_ISDIR(dst.st_mode)) {
							DIR *sd = opendir(fp);
							if (sd) {
								struct dirent *sde;
								while ((sde = readdir(sd)) != NULL) {
									if (!strcmp(sde->d_name, ".") || !strcmp(sde->d_name, "..")) continue;
									(void)unlinkat(dirfd(sd), sde->d_name, 0);
								}
								closedir(sd);
							}
							(void)rmdir(fp);
						} else {
							(void)unlink(fp);
						}
					}
					closedir(bd);
				}
				assert(rmdir(b19dir) == 0);
			}

			close(policy_maps.meter_pool);
			policy_maps.meter_pool = -1;
		}

		/* D01 / D02: Content-addressed config+ACL binding & strict ACL JSON version validation */
		{
			struct lapis_acl_policy p_bad;
			char jerr[128] = "";
			assert(acl_policy_from_json("{}", 2, &p_bad, jerr, sizeof(jerr)) == -EINVAL);
			const char *wrong_ver = "{\"version\":99,\"acls\":[]}";
			assert(acl_policy_from_json(wrong_ver, strlen(wrong_ver), &p_bad, jerr, sizeof(jerr)) == -EINVAL);
			const char *unk_key = "{\"version\":1,\"unknown_top\":123,\"acls\":[]}";
			assert(acl_policy_from_json(unk_key, strlen(unk_key), &p_bad, jerr, sizeof(jerr)) == -EINVAL);
			/* Save a config+ACL generation, verify SHA-256 binding detects swapped/tampered ACL */
			char d01dir[] = "/tmp/lapis-d01-test.XXXXXX";
			assert(mkdtemp(d01dir));
			struct lapis_cfg bcfg;
			struct ctl_svc bsvcs[LAPIS_CTL_MAX_SERVICES] = {};
			cfg_defaults(&bcfg, 11, 12, 2);
			struct lapis_acl_policy bpol;
			acl_policy_init(&bpol);
			char rspec[] = "acl=1 seq=10 dir=ingress stage=pre if=global act=drop";
			assert(acl_policy_add_rule_cli(&bpol, rspec, NULL, jerr, sizeof(jerr)) == 0);
			char bpath[PATH_MAX - 64];
			assert(snprintf(bpath, sizeof(bpath), "%s/config", d01dir) < (int)sizeof(bpath));
			struct rev_meta bmeta = {.rev = 7, .bundle_gen = 777};
			snprintf(bmeta.tree_id, sizeof(bmeta.tree_id), "1a.2");
			assert(save_config_to_with_acl(bpath, &bcfg, bsvcs, &bpol, 7, &bmeta) == 0);
			struct rev_meta rmeta = {};
			__u64 rrev = 0;
			int rpres = 0;
			assert(load_config_file(bpath, &bcfg, bsvcs, &rrev, &rmeta, &rpres) == 0 && rpres == 1);
			assert(rmeta.acl_bound == 1 && rmeta.acl_present == 1 && rmeta.acl_bytes > 0 && strlen(rmeta.acl_sha256) == 64);
			assert(strcmp(rmeta.tree_id, "1a.2") == 0);
			struct lapis_acl_policy loaded_pol;
			int acl_pres = 0;
			assert(cfg_load_bound_acl_policy(bpath, &rmeta, &loaded_pol, &acl_pres, jerr, sizeof(jerr)) == 0 && acl_pres == 1);
			/* Tamper with both digest blob and mirror -> must fail closed */
			char dig_path[PATH_MAX], mir_path[PATH_MAX];
			assert(snprintf(dig_path, sizeof(dig_path), "%s.acl.%.16s.json", bpath, rmeta.acl_sha256) < (int)sizeof(dig_path));
			assert(snprintf(mir_path, sizeof(mir_path), "%s.acl.json", bpath) < (int)sizeof(mir_path));
			assert(unlink(dig_path) == 0);
			FILE *mf = fopen(mir_path, "w");
			assert(mf && fputs("{\"version\":1,\"acls\":[]}", mf) >= 0 && !fclose(mf));
			assert(cfg_load_bound_acl_policy(bpath, &rmeta, &loaded_pol, &acl_pres, jerr, sizeof(jerr)) < 0);
			(void)unlink(mir_path);
			(void)unlink(bpath);
			assert(rmdir(d01dir) == 0);
		}

		/* B25: latency_probe_configure must revert/preserve in-memory state when .probe persist fails */
		{
			char saved_cfg[PATH_MAX];
			memcpy(saved_cfg, config_path, sizeof(saved_cfg));
			char pdir[] = "/tmp/lapis-b25-probe.XXXXXX";
			assert(mkdtemp(pdir));
			assert(snprintf(config_path, sizeof(config_path), "%s/config", pdir) < (int)sizeof(config_path));
			char why[160] = "", st[160] = "";
			/* Persist failure on initial enable must revert enabled=0 and default timings */
			store_sync_error = EIO;
			assert(latency_probe_configure(1, 2000, 500, why, sizeof(why)) < 0);
			latency_probe_format_status(st, sizeof(st));
			assert(strstr(st, "active_probe=disabled") && strstr(st, "interval_ms=5000") && strstr(st, "timeout_ms=1500"));
			char pfile[PATH_MAX];
			assert(snprintf(pfile, sizeof(pfile), "%s.probe", config_path) < (int)sizeof(pfile));
			assert(access(pfile, F_OK) != 0 && errno == ENOENT);
			/* Successful enable writes .probe and updates in-memory state */
			store_sync_error = 0;
			assert(latency_probe_configure(1, 2000, 500, why, sizeof(why)) == 0);
			latency_probe_format_status(st, sizeof(st));
			assert(strstr(st, "active_probe=enabled") && strstr(st, "interval_ms=2000") && strstr(st, "timeout_ms=500"));
			assert(access(pfile, F_OK) == 0);
			/* Persist failure on reconfigure keeps prior enabled state & timings */
			store_sync_error = EIO;
			assert(latency_probe_configure(1, 3000, 700, why, sizeof(why)) < 0);
			latency_probe_format_status(st, sizeof(st));
			assert(strstr(st, "active_probe=enabled") && strstr(st, "interval_ms=2000") && strstr(st, "timeout_ms=500"));
			/* Persist failure on disable leaves active probe running in memory */
			assert(latency_probe_configure(0, 0, 0, why, sizeof(why)) < 0);
			latency_probe_format_status(st, sizeof(st));
			assert(strstr(st, "active_probe=enabled") && strstr(st, "interval_ms=2000") && strstr(st, "timeout_ms=500"));
			/* Clean disable succeeds and stops probe worker */
			store_sync_error = 0;
			assert(latency_probe_configure(0, 0, 0, why, sizeof(why)) == 0);
			latency_probe_format_status(st, sizeof(st));
			assert(strstr(st, "active_probe=disabled"));
			(void)unlink(pfile);
			assert(rmdir(pdir) == 0);
			memcpy(config_path, saved_cfg, sizeof(config_path));
		}

		/* Batch-2 P0 warm-adoption: SHA-256 identity gate + post-mutation abort (-1) */
		{
			char saved_pin[PATH_MAX];
			int saved_allow = g_allow_non_bpffs_for_test;
			memcpy(saved_pin, pin_dir, sizeof(saved_pin));
			g_allow_non_bpffs_for_test = 1;
			char wdir[] = "/tmp/lapis-warm-sha.XXXXXX";
			assert(mkdtemp(wdir));
			assert(snprintf(pin_dir, sizeof(pin_dir), "%s", wdir) < (int)sizeof(pin_dir));

			char obj_a[PATH_MAX], obj_b[PATH_MAX], sha_file[PATH_MAX];
			assert(snprintf(obj_a, sizeof(obj_a), "%s/obj_a.bpf.o", wdir) < (int)sizeof(obj_a));
			assert(snprintf(obj_b, sizeof(obj_b), "%s/obj_b.bpf.o", wdir) < (int)sizeof(obj_b));
			assert(snprintf(sha_file, sizeof(sha_file), "%s/bpf_obj_sha256", wdir) < (int)sizeof(sha_file));
			FILE *fa = fopen(obj_a, "wb");
			assert(fa && fwrite("LAPIS_OBJ_V1_BYTECODE", 1, 21, fa) == 21 && !fclose(fa));
			FILE *fb = fopen(obj_b, "wb");
			assert(fb && fwrite("LAPIS_OBJ_V2_BYTECODE", 1, 21, fb) == 21 && !fclose(fb));

			/* Missing stamp -> verify fails closed (0) */
			assert(verify_pinned_obj_sha256(obj_a) == 0);
			/* Pin obj_a -> verify matches obj_a (1), rejects same-ABI upgraded obj_b (0) */
			assert(pin_obj_sha256(obj_a) == 0);
			assert(verify_pinned_obj_sha256(obj_a) == 1);
			assert(verify_pinned_obj_sha256(obj_b) == 0);
			/* Updating stamp to obj_b atomically replaces digest */
			assert(pin_obj_sha256(obj_b) == 0);
			assert(verify_pinned_obj_sha256(obj_b) == 1);
			assert(verify_pinned_obj_sha256(obj_a) == 0);

			/* Real lapis.bpf.o hash matches deterministic 64-hex output */
			char real_sha[65] = "";
			assert(lapis_obj_sha256_file(argv[1], real_sha) == 0 && strlen(real_sha) == 64);
			assert(pin_obj_sha256(argv[1]) == 0 && verify_pinned_obj_sha256(argv[1]) == 1);

			/* Post-mutation error inside warm_adopt_apply_mutations MUST return -1 and close remaining fds */
			struct bpf_object *wobj = bpf_object__open_file(argv[1], NULL);
			assert(wobj && !libbpf_get_error(wobj));
			struct bpf_map *m_ev = bpf_object__find_map_by_name(wobj, "events");
			assert(m_ev != NULL);
			int pfd[2];
			assert(pipe(pfd) == 0);
			struct bpf_map *bad_maps[2] = { m_ev, m_ev };
			int bad_fds[2] = { -1, pfd[0] };
			assert(warm_adopt_apply_mutations(wobj, bad_maps, bad_fds, 2, 0) == -1);
			assert(bad_fds[1] == -1);
			assert(close(pfd[0]) == -1 && errno == EBADF);
			close(pfd[1]);
			bpf_object__close(wobj);

			(void)unlink(sha_file);
			(void)unlink(obj_a);
			(void)unlink(obj_b);
			assert(rmdir(wdir) == 0);
			memcpy(pin_dir, saved_pin, sizeof(pin_dir));
			g_allow_non_bpffs_for_test = saved_allow;
		}
	}

	puts("Control plane host regression passed");
}

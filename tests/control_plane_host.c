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

#include "../user/daemon_state.h"
#include "../user/acl_blocks.h"
#include "../user/cfg_store.h"
#include "../user/netif_xdp.h"
#include "../user/telemetry.h"
#include "../user/async_log.h"
#include "../user/ctl_server.h"
#include "../user/confirm_probe.h"
#include "../user/local_scope.h"
#include "lapis_bundle.h"
#include "lapis_ml_defaults.h"

static struct ctl_svc mock_services[LAPIS_CTL_MAX_SERVICES];
static struct {
	union { struct prefix_block_key prefix; struct acl_rule multi; } key;
	__u64 expires;
} mock_ports[8];
static int fail_update_after = -1;
static int store_sync_error, cleanup_clobbers_errno;
int __real_fsync(int fd);
int __real_unlink(const char *path);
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

enum { MOCK_BUNDLE_FD = 10000, MOCK_GEN_FD = 10010, MOCK_BLOCK_FD = 10100, MOCK_PROOF_FD = 10200 };
enum { MOCK_OBSERVER_FD = 10300, MOCK_TS_FD, MOCK_VERDICT_FD, MOCK_WHY_FD, MOCK_MANUAL_FD, MOCK_V6_FD, MOCK_LINK_FD };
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
static struct {
	__u32 ip;
	int used;
	struct manual_block value;
} mock_manual[2];

static struct {
	struct v6_block_key key;
	int used;
	__u64 expires;
} mock_v6[4];

static int v6_row(const void *key)
{
	for (unsigned i = 0; i < sizeof(mock_v6) / sizeof(*mock_v6); i++)
		if (mock_v6[i].used && !memcmp(&mock_v6[i].key, key, sizeof(struct v6_block_key))) return (int)i;
	return -1;
}

static int manual_row(const void *key)
{
	for (unsigned i = 0; i < sizeof(mock_manual) / sizeof(*mock_manual); i++)
		if (mock_manual[i].used && mock_manual[i].ip == *(const __u32 *)key) return (int)i;
	return -1;
}
enum { BLOCK_ROWS = 8 };
struct mock_block_row { struct skey key; struct blocked_ent value; };
static struct mock_block_row mock_blocks[LAPIS_BUNDLE_SLOTS][BLOCK_ROWS], mock_block_stage[BLOCK_ROWS];
static int have_blocks[LAPIS_BUNDLE_SLOTS], have_proof[LAPIS_BUNDLE_SLOTS];
static struct lapis_tx_ctrl mock_tx;
static pthread_mutex_t mock_tx_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int hold_block_copy, block_copy_entered;
static struct lapis_abi_meta mock_meta;
static struct lapis_gen_bundle mock_slots[LAPIS_BUNDLE_SLOTS], mock_inner;
static struct mode_s mock_modes[LAPIS_BUNDLE_SLOTS * C_N];
static struct slice mock_budgets[LAPIS_BUNDLE_SLOTS * C_N * LV_N][2];
static int mock_frozen;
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
	if (type == BPF_MAP_TYPE_LRU_HASH) {
		assert(!strcmp(name, "lapis_policy"));
		if (ks == sizeof(struct skey)) {
			assert(vs == sizeof(struct blocked_ent) && max == LAPIS_BLOCK_MAX && opts &&
			       !(opts->map_flags & ~BPF_F_NO_COMMON_LRU));
			memset(mock_block_stage, 0, sizeof(mock_block_stage));
			return MOCK_BLOCK_FD;
		}
		assert(ks == sizeof(struct proof_bud_key) && vs == sizeof(__u64) && max == LAPIS_PROOF_BUD_MAX && !opts);
		return MOCK_PROOF_FD;
	}
	assert(type == BPF_MAP_TYPE_ARRAY && !strcmp(name, "lapis_bundle") &&
	       ks == sizeof(__u32) && vs == sizeof(mock_inner) && max == 1 &&
	       opts->map_flags == LAPIS_INNER_FLAGS);
	memset(&mock_inner, 0, sizeof(mock_inner));
	mock_frozen = 0;
	return MOCK_BUNDLE_FD;
}

int __wrap_bpf_map_freeze(int fd)
{
	assert(fd == MOCK_BUNDLE_FD && mock_inner.gen_id && !mock_frozen);
	mock_frozen = 1;
	return 0;
}

int __wrap_bpf_map_get_fd_by_id(__u32 id)
{
	if (id >= MOCK_BLOCK_FD) return (int)id;
	assert(id && id <= LAPIS_BUNDLE_SLOTS);
	return MOCK_GEN_FD + (int)id;
}

static struct mock_block_row *block_rows(int fd)
{
	return fd > MOCK_BLOCK_FD && fd <= MOCK_BLOCK_FD + LAPIS_BUNDLE_SLOTS
	       ? mock_blocks[fd - MOCK_BLOCK_FD - 1] : NULL;
}

static int find_block_row(const struct mock_block_row *rows, const struct skey *key)
{
	for (int i = 0; i < BLOCK_ROWS; i++)
		if (rows[i].value.exp_ns && !memcmp(&rows[i].key, key, sizeof(*key))) return i;
	return -1;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next);
int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value);
static size_t port_key_size(int fd);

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
		assert(fd <= MOCK_PROOF_FD || fd > MOCK_PROOF_FD + LAPIS_BUNDLE_SLOTS);
		size_t key_size;
		size_t value_size = sizeof(__u64);
		if (fd == MOCK_MANUAL_FD) {
			key_size = sizeof(__u32);
			value_size = sizeof(struct manual_block);
		} else if (fd == MOCK_V6_FD) {
			key_size = sizeof(struct v6_block_key);
		} else {
			assert(fd == port_blocks_fd || fd == prefix_blocks_fd || fd == multi_blocks_fd);
			key_size = port_key_size(fd);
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
	assert(fd == MOCK_BLOCK_FD && !opts && *count <= BLOCK_ROWS);
	for (__u32 i = 0; i < *count; i++)
		mock_block_stage[i] = (struct mock_block_row){
			.key = ((const struct skey *)keys)[i], .value = ((const struct blocked_ent *)values)[i],
		};
	return 0;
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
	assert(fd > MOCK_GEN_FD && fd <= MOCK_GEN_FD + LAPIS_BUNDLE_SLOTS);
	assert(*len >= sizeof(struct bpf_map_info));
	*(struct bpf_map_info *)info = (struct bpf_map_info){
		.type = BPF_MAP_TYPE_ARRAY, .key_size = sizeof(__u32), .value_size = sizeof(mock_inner),
		.max_entries = 1, .map_flags = LAPIS_INNER_FLAGS,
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
		assert(req.slot < LAPIS_BUNDLE_SLOTS && req.slot != mock_tx.cur_slot &&
		       req.slot != mock_tx.fallback_slot && mock_slots[req.slot].gen_id == req.gen_id);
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

static size_t port_key_size(int fd)
{
	if (fd == multi_blocks_fd) return sizeof(struct acl_rule);
	return fd == prefix_blocks_fd ? sizeof(struct prefix_block_key) : sizeof(struct port_block_key);
}

static int port_first(int fd)
{
	return fd == multi_blocks_fd ? 5 : fd == prefix_blocks_fd ? 2 : 0;
}

static int port_end(int fd)
{
	return fd == multi_blocks_fd ? 8 : fd == prefix_blocks_fd ? 5 : 2;
}

static int port_slot(int fd, const void *key)
{
	for (int i = port_first(fd); i < port_end(fd); i++)
		if (mock_ports[i].expires && !memcmp(key, &mock_ports[i].key, port_key_size(fd))) return i;
	return -1;
}

int __wrap_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
	if (fd == MOCK_V6_FD) {
		int row = v6_row(key);
		if (row < 0) { errno = ENOENT; return -ENOENT; }
		*(__u64 *)value = mock_v6[row].expires;
		return 0;
	}
	if (fd == MOCK_MANUAL_FD) {
		int row = manual_row(key);
		if (row < 0) { errno = ENOENT; return -ENOENT; }
		*(struct manual_block *)value = mock_manual[row].value;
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
	if (fd == policy_maps.blocks || fd == policy_maps.proof) {
		__u32 slot = *(const __u32 *)key;
		assert(slot < LAPIS_BUNDLE_SLOTS);
		int blocks = fd == policy_maps.blocks;
		if (!(blocks ? have_blocks[slot] : have_proof[slot])) { errno = ENOENT; return -ENOENT; }
		*(__u32 *)value = (blocks ? MOCK_BLOCK_FD : MOCK_PROOF_FD) + 1 + slot;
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
	if (fd == meta_fd) { *(struct lapis_abi_meta *)value = mock_meta; return 0; }
	if (fd == bundle_fd) {
		__u32 i = *(const __u32 *)key;
		assert(i < LAPIS_BUNDLE_SLOTS);
		if (!mock_slots[i].gen_id) { errno = ENOENT; return -ENOENT; }
		*(__u32 *)value = i + 1;
		return 0;
	}
	if (fd > MOCK_GEN_FD && fd <= MOCK_GEN_FD + LAPIS_BUNDLE_SLOTS) {
		*(struct lapis_gen_bundle *)value = mock_slots[fd - MOCK_GEN_FD - 1];
		return 0;
	}
	assert(fd == port_blocks_fd || fd == prefix_blocks_fd || fd == multi_blocks_fd);
	int slot = port_slot(fd, key);
	if (slot >= 0) {
		*(__u64 *)value = mock_ports[slot].expires;
		return 0;
	}
	errno = ENOENT;
	return -1;
}

int __wrap_bpf_map_get_next_key(int fd, const void *key, void *next)
{
	if (fd == MOCK_V6_FD) {
		for (int i = key ? v6_row(key) + 1 : 0; i < 4; i++) {
			if (!mock_v6[i].used) continue;
			*(struct v6_block_key *)next = mock_v6[i].key;
			return 0;
		}
		errno = ENOENT;
		return -ENOENT;
	}
	if (fd == MOCK_MANUAL_FD) {
		for (int i = key ? manual_row(key) + 1 : 0; i < 2; i++) {
			if (!mock_manual[i].used) continue;
			*(__u32 *)next = mock_manual[i].ip;
			return 0;
		}
		errno = ENOENT;
		return -ENOENT;
	}
	if (fd == port_blocks_fd || fd == prefix_blocks_fd || fd == multi_blocks_fd) {
		int first = port_first(fd);
		int prev = key ? port_slot(fd, key) : -1;
		int start = prev >= 0 ? prev + 1 : first;
		for (int i = start; i < port_end(fd); i++) {
			if (!mock_ports[i].expires) continue;
			memcpy(next, &mock_ports[i].key, port_key_size(fd));
			return 0;
		}
		errno = ENOENT;
		return -1;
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
	if (fd == MOCK_V6_FD) {
		int row = v6_row(key);
		if (row < 0) { errno = ENOENT; return -ENOENT; }
		mock_v6[row].used = 0;
		return 0;
	}
	if (fd == MOCK_MANUAL_FD) {
		int row = manual_row(key);
		if (row < 0) { errno = ENOENT; return -ENOENT; }
		mock_manual[row].used = 0;
		return 0;
	}
	struct mock_block_row *rows = block_rows(fd);
	if (rows) {
		int row = find_block_row(rows, key);
		if (row < 0) { errno = ENOENT; return -ENOENT; }
		rows[row].value.exp_ns = 0;
		return 0;
	}
	if (fd == port_blocks_fd || fd == prefix_blocks_fd || fd == multi_blocks_fd) {
		int slot = port_slot(fd, key);
		if (slot >= 0) { mock_ports[slot].expires = 0; return 0; }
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
	if (fd == MOCK_V6_FD) {
		int row = v6_row(key);
		if (row < 0)
			for (int i = 0; i < 4; i++) if (!mock_v6[i].used) { row = i; break; }
		if (row < 0) { errno = E2BIG; return -E2BIG; }
		mock_v6[row].key = *(const struct v6_block_key *)key;
		mock_v6[row].used = 1;
		mock_v6[row].expires = *(const __u64 *)value;
		return 0;
	}
	if (fd == MOCK_MANUAL_FD) {
		int row = manual_row(key);
		if (row < 0)
			for (int i = 0; i < 2; i++) if (!mock_manual[i].used) { row = i; break; }
		if (row < 0) { errno = E2BIG; return -E2BIG; }
		mock_manual[row].ip = *(const __u32 *)key;
		mock_manual[row].used = 1;
		mock_manual[row].value = *(const struct manual_block *)value;
		return 0;
	}
	if (fd == policy_maps.blocks || fd == policy_maps.proof) {
		__u32 slot = *(const __u32 *)key;
		assert(slot < LAPIS_BUNDLE_SLOTS);
		if (fd == policy_maps.blocks) {
			assert(*(const int *)value == MOCK_BLOCK_FD);
			memcpy(mock_blocks[slot], mock_block_stage, sizeof(mock_block_stage));
			have_blocks[slot] = 1;
		} else {
			assert(*(const int *)value == MOCK_PROOF_FD);
			have_proof[slot] = 1;
		}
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
	if (fd == MOCK_BUNDLE_FD) {
		if (mock_frozen) { errno = EPERM; return -EPERM; }
		mock_inner = *(const struct lapis_gen_bundle *)value;
		return 0;
	}
	if (fd == bundle_fd) {
		__u32 i = *(const __u32 *)key;
		assert(mock_frozen && *(const int *)value == MOCK_BUNDLE_FD && i < LAPIS_BUNDLE_SLOTS);
		mock_slots[i] = mock_inner;
		return 0;
	}
	if (fd == tx_fd) { assert(flags == BPF_F_LOCK); mock_tx = *(const struct lapis_tx_ctrl *)value; return 0; }
	if (fd == meta_fd) { mock_meta = *(const struct lapis_abi_meta *)value; return 0; }
	if (fd == port_blocks_fd || fd == prefix_blocks_fd || fd == multi_blocks_fd) {
		int slot = port_slot(fd, key);
		if (slot < 0)
			for (int i = port_first(fd); i < port_end(fd); i++)
				if (!mock_ports[i].expires) { slot = i; break; }
		if (slot < 0) { errno = E2BIG; return -1; }
		memcpy(&mock_ports[slot].key, key, port_key_size(fd));
		mock_ports[slot].expires = *(const __u64 *)value;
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
		.abi = LAPIS_ABI, .type = EV_WINDOW, .cls = cls, .valid = valid,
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
	assert(!save_history_snapshot(&cfg, services, 23, NULL) && history_has_snapshot(23));
	assert(load_history_entries(&entry, 1) == 1 && entry.rev == 23);
	FILE *corrupt = fopen(snapshot, "r+b");
	assert(corrupt && fputc('x', corrupt) == 'x' && !fclose(corrupt));
	assert(!load_history_entries(&entry, 1));
	assert(!unlink(snapshot) && !unlink(stale) && !rmdir(history));

	assert(!mkfifo(lock, 0600) && claim_config_store(NULL, 0) < 0 && errno == EINVAL);
	assert(!mkfifo(model, 0600) && check_model_revision(17));
	assert(!unlink(model) && !unlink(lock) && !unlink(config_path) && !rmdir(dir));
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
		                           LAPIS_ABI, (unsigned long long)rev) > 0 && !fclose(imported));
	}
	struct rev_meta latest = {};
	assert(load_history_entries(&latest, 1) == 1 && latest.rev == last_imported_rev);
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
	reset_telemetry_health();
	char why[128];
	assert(!runtime_ready(why, sizeof(why), NULL));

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
	assert(pinned_map_matches(flow, &legacy));
	struct bpf_map_info sharded = legacy;
	sharded.map_flags = BPF_F_NO_COMMON_LRU;
	sharded.max_entries = (legacy.max_entries + cpus - 1) / cpus * cpus;
	assert(pinned_map_matches(flow, &sharded));
	sharded.map_flags |= BPF_F_RDONLY_PROG;
	assert(!pinned_map_matches(flow, &sharded));
	char published[sizeof(dir) + sizeof("/maps/abi_meta")];
	assert(snprintf(published, sizeof(published), "%s/maps/abi_meta", dir) < (int)sizeof(published));
	fail_pin_after = 2;
	assert(pin_object(obj) && errno == EIO);
	assert(access(published, F_OK) && errno == ENOENT);
	char staging[sizeof(dir) + sizeof("/maps_staging/bundle_outer")];
	assert(snprintf(staging, sizeof(staging), "%s/maps_staging", dir) < (int)sizeof(staging));
	assert(!mkdir(staging, 0700));
	assert(snprintf(staging, sizeof(staging), "%s/maps_staging/bundle_outer", dir) < (int)sizeof(staging));
	assert(!mock_pin_file(staging));
	fail_pin_after = -1;
	assert(!pin_object(obj) && !access(published, F_OK));
	assert(access(staging, F_OK) && errno == ENOENT);
	bpf_object__close(obj);
	remove_pin_files(dir, "maps");
	remove_pin_files(dir, "progs");
	assert(!rmdir(dir));
	pin_dir[0] = '\0';
}

static int mock_budget_fd(size_t entries)
{
	int fd = memfd_create("lapis-test-debt", MFD_CLOEXEC);
	assert(fd >= 0 && !ftruncate(fd, LAPIS_BUNDLE_SLOTS * entries * sizeof(lapis_meter)));
	return fd;
}

static void model_record_compatibility_test(void)
{
	char dir[] = "/tmp/lapis-model-record.XXXXXX";
	assert(mkdtemp(dir));
	assert(snprintf(config_path, sizeof(config_path), "%s/config", dir) < (int)sizeof(config_path));
	char record[sizeof(dir) + sizeof("/config.staging-17.ml")];
	assert(snprintf(record, sizeof(record), "%s/config.staging-17.ml", dir) < (int)sizeof(record));
	FILE *file = fopen(record, "wb");
	const __u64 profile_header[] = {LAPIS_MODEL_RECORD_SCHEMA, 17};
	assert(file && fwrite(profile_header, sizeof(profile_header), 1, file) == 1);
	assert(fwrite(&lapis_default_ml, sizeof(lapis_default_ml), 1, file) == 1 && !fclose(file));
	assert(!check_model_revision(17));
	file = fopen(record, "r+b");
	const __u64 other_header[] = {LAPIS_ENABLE_PROPOSAL ? 0x1b16416c5cbdbc1dULL : 0xce3e2dc913575422ULL, 17};
	assert(file && fwrite(other_header, sizeof(other_header), 1, file) == 1 && !fclose(file));
	assert(check_model_revision(17));
	file = fopen(record, "r+b");
	assert(file && fwrite(profile_header, sizeof(profile_header), 1, file) == 1 && !fclose(file));
	file = fopen(record, "ab");
	assert(file && fputc(0, file) == 0 && !fclose(file));
	assert(check_model_revision(17));
	assert(!unlink(record) && !rmdir(dir));
	config_path[0] = '\0';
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
		const char *restricted[] = {"@actor=webui DETACH\n", "IMPORT-ML /nonexistent/model.json\n"};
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
	cfg.l3_rate[C_TCP] = 0;
	assert(validate_config(&cfg, why, sizeof(why)) && strstr(why, "inconsistent"));
	gcra_set(&cfg.l3[C_TCP], 0, 0);
	assert(validate_config(&cfg, why, sizeof(why)) && strstr(why, "insufficient reserve"));
	cfg.reserve_rate[C_TCP] = 0;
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
	assert(legacy && fprintf(legacy, "version=%u\nmode=observe\nwindow_ms=1000\nrevision=1\n", LAPIS_ABI) >= 0 && !fclose(legacy));
	assert(!load_config_file(path, &restored, services, &rev, NULL, &present));
	assert(!restored.cpu_overload_pps && !restored.sketch_factor && !restored.mgmt.limit.T_ns && !restored.mgmt.port &&
	       !restored.tcp_cps_count);
	legacy = fopen(path, "w");
	assert(legacy && fprintf(legacy, "version=%u\nmode=observe\nwindow_ms=1000\nrevision=1\nmodel_2=6\n", LAPIS_ABI) >= 0 && !fclose(legacy));
	assert((!load_config_file(path, &restored, services, &rev, NULL, &present)) == LAPIS_ENABLE_PROPOSAL);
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
	assert(file && fputs("version=9\r\nwindow_ms=1000\r\n # Legacy profile\r\nrevision=31\r\n"
	                     "future_field=opaque\r\n mode =observe\r\nsvc_0=0,443,6,1\r\n"
	                     "rule_2=-1,-1,-1,-1,-1,-1", file) >= 0 && !fclose(file));
	assert(!load_config_file(path, &cfg, services, &rev, &meta, &present) && present && rev == 31);
	assert(!(cfg.flags & F_ENFORCE) && (cfg.flags & F_UDP_DEFDROP) &&
	       services[0].used && services[0].key.port == 443 && cfg.rule[2].atk_ratio_pm == -1);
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

static void saved_model_integrity_test(__u64 gen)
{
	char path[PATH_MAX];
	assert(snprintf(path, sizeof(path), "%s.staging-%llu.ml", config_path,
	                (unsigned long long)gen) < (int)sizeof(path));
	FILE *file = fopen(path, "r+b");
	assert(file && !fseek(file, 0, SEEK_END));
	long len = ftell(file);
	assert(len == (long)(3 * sizeof(__u64) + sizeof(lapis_default_ml) + sizeof(__u32)));
	/* Threshold is an unrestricted u64, so ordinary bounds checks accept this. */
	long offset = 3 * sizeof(__u64) + offsetof(struct lapis_ml_bank, per_class[0].dt.nodes[0].threshold);
	assert(!fseek(file, offset, SEEK_SET));
	int original = fgetc(file);
	assert(original != EOF && !fseek(file, offset, SEEK_SET) && fputc(original ^ 1, file) != EOF && !fclose(file));
	assert(check_model_revision(gen));
	file = fopen(path, "r+b");
	assert(file && !fseek(file, offset, SEEK_SET) && fputc(original, file) != EOF && !fclose(file));
	assert(!check_model_revision(gen));
	file = fopen(path, "ab");
	assert(file && fputc(0, file) == 0 && !fclose(file));
	assert(check_model_revision(gen));
	int fd = open(path, O_WRONLY);
	assert(fd >= 0 && !ftruncate(fd, len) && !close(fd));
	assert(!check_model_revision(gen));
}

static void control_bounds_and_validation_test(void)
{
	cfg_defaults(candidate_cfg, 11, 12, 2);
	candidate_generation = 200;
	candidate_base_rev = 7;
	candidate_model_gen = 9;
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
	/* Valid negative signed rule value remains accepted. */
	command("SET rule tcp atk-vs -1", "OK candidate changed");
	assert(candidate_cfg->rule[C_TCP].atk_vs_pm == -1);

	/* STAGE validation failure must roll back label, base_rev, and model_gen too. */
	char bad_stage[256];
	snprintf(bad_stage, sizeof(bad_stage), "STAGE %llu SET label temp|SET l3-scale normal 0",
	         (unsigned long long)candidate_generation);
	command(bad_stage, "ERR");
	assert(!strcmp(candidate_label, "orig") && candidate_base_rev == 7 && candidate_model_gen == 9);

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
	char reason[96];
	assert(iface_check_ethernet("lo", reason, sizeof(reason)) && strstr(reason, "loopback"));
	gcra_config_test();
	pin_publication_test(argc > 1 ? argv[1] : "build/lapis.bpf.o");
	model_record_compatibility_test();
	struct lapis_cfg running, candidate, rollback;
	cfg_defaults(&running, 11, 12, 2);
	candidate = rollback = running;
	running_cfg = &running;
	candidate_cfg = &candidate;
	rollback_cfg = &rollback;
	command("SET model tcp prop-mlp", LAPIS_ENABLE_PROPOSAL ? "OK candidate changed" : "ERR invalid class/model");
	command("SET model tcp 6", LAPIS_ENABLE_PROPOSAL ? "OK candidate changed" : "ERR invalid class/model");
	assert(candidate.model_sel[C_TCP] == (LAPIS_ENABLE_PROPOSAL ? 6 : 0));
	command("SET model tcp r", "OK candidate changed");
	command("GET config", "build_profile=" LAPIS_BUILD_PROFILE);
	svc_fd = 10;
	port_blocks_fd = 11;
	manual_blocks_fd = MOCK_MANUAL_FD;
	v6_blocks_fd = MOCK_V6_FD;
	policy_maps = (struct lapis_policy_maps){
		.blocks = 20, .proof = LAPIS_COMPAT_PROOF_MAP ? 21 : -1, .unverified = mock_budget_fd(LAPIS_UNV_BUD),
		.verified = mock_budget_fd(LAPIS_VER_BUD), .prefix = mock_budget_fd(LAPIS_PFX_BUD),
		.mode = 18, .budgets = 19, .ncpu = 2,
	};
	bundle_fd = 15; tx_fd = 16; meta_fd = 17;
	g_ncpu = 2;
	assert(!init_generation(running_cfg, running_services));
	assert(mock_frozen && pinned_meta_matches(&mock_meta));
	struct lapis_abi_meta wrong = mock_meta;
	wrong.schema_hash ^= 1;
	assert(!pinned_meta_matches(&wrong));
	wrong = mock_meta;
	wrong.map_flags_mask ^= BPF_F_RDONLY_PROG;
	assert(!pinned_meta_matches(&wrong));
	assert(__wrap_bpf_map_update_elem(MOCK_BUNDLE_FD, &(__u32){0}, &mock_inner, BPF_ANY) == -EPERM);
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
	command("BLOCK-PORT 192.168.10.100 tcp 192.168.20.99 443 60", "ERR destination");
	command("BLOCK-PORT 192.168.10.2 tcp 192.168.20.3 443 60", "ERR refusing");
	command("BLOCK-PORT any tcp 192.168.20.3 4430060", "ERR expected");
	command("BLOCK-PORT any udp 192.168.20.3 8443 60", "OK port block added");
	command("BLOCK-PORT 192.168.10.100 tcp 192.168.20.3 443 60", "OK port block added");
	command("GET blocked", "ip=any class=udp dst=192.168.20.3 dport=8443");
	command("GET blocked-count", "OK 2\n");
	command("BLOCK-PORT any tcp 192.168.20.3 53 60", "ERR could not add");
	mock_ports[0].expires = 1;
	command("BLOCK-PORT any tcp 192.168.20.3 53 60", "OK port block added");
	command("UNBLOCK-PORT any tcp 192.168.20.3 8443", "OK port block removed");
	command("GET blocked", "ip=any class=tcp dst=192.168.20.3 dport=53");
	command("UNBLOCK-PORT any tcp 192.168.20.3 53", "OK port block removed");
	command("UNBLOCK-PORT 192.168.10.100 tcp 192.168.20.3 443", "OK port block removed");
	command("GET blocked", "(none)");
	command("GET blocked-count", "OK 0\n");
	command("BLOCK 203.0.113.129 all 60", "OK blocked");
	command("BLOCK 203.0.113.129 tcp typo", "ERR block syntax");
	command("BLOCK 203.0.113.129 tcp 30 extra", "ERR block syntax");
	command("UNBLOCK 203.0.113.129 tcp extra", "ERR unblock syntax");
	__u32 manual_ip = ip4("203.0.113.129");
	int manual = manual_row(&manual_ip);
	assert(manual >= 0);
	__u64 expires = mock_manual[manual].value.expires[C_TCP - C_ICMP];
	for (int cls = C_ICMP; cls < C_N; cls++)
		assert(mock_manual[manual].value.expires[cls - C_ICMP] == expires);
	command("UNBLOCK 203.0.113.129 tcp", "OK unblocked");
	assert(!mock_manual[manual].value.expires[C_TCP - C_ICMP]);
	command("BLOCK 203.0.113.130 tcp 60", "OK blocked");
	command("BLOCK 203.0.113.131 tcp 60", "ERR blocked map update failed");
	for (int cls = C_ICMP; cls < C_N; cls++) mock_manual[manual].value.expires[cls - C_ICMP] = 1;
	command("BLOCK 203.0.113.131 tcp 60", "OK blocked");
	assert(manual_row(&manual_ip) < 0);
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
	command("IMPORT-ML models/models.json", "OK ML weights staged into candidate");
	command("DISCARD", "OK candidate discarded");
	command("IMPORT-ML /nonexistent/model.json", "ERR cannot open ML file");
	{
		FILE *src = fopen("models/models.json", "rb");
		assert(src && !fseek(src, 0, SEEK_END));
		long sz = ftell(src);
		assert(sz > 0 && !fseek(src, 0, SEEK_SET));
		char *base = malloc((size_t)sz + 1);
		assert(base && fread(base, 1, (size_t)sz, src) == (size_t)sz);
		base[sz] = '\0';
		fclose(src);

		const struct { const char *field; unsigned index; const char *replacement; } cases[] = {
			{ "\"weight\"", F_UNVR, "32768" },
			{ "\"weight\"", F_UNVR, "-32769" },
			{ "\"bias\"", 0, "16777217" },
			{ "\"scale\"", F_PPS, "1" },
			{ "\"weight\"", F_PPSU, "-1" },
		};
		for (unsigned ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
			const char *array = strstr(base, cases[ci].field);
			assert(array && (array = strchr(array, ':')));
			const char *pos = array + 1;
			char *end;
			for (unsigned i = 0; ; i++) {
				pos += strspn(pos, " \t\r\n[,]");
				strtol(pos, &end, 10);
				assert(end != pos);
				if (i == cases[ci].index) break;
				pos = end;
			}
			size_t old_len = (size_t)(end - pos), new_len = strlen(cases[ci].replacement);
			size_t prefix = (size_t)(pos - base);
			char tmp[] = "/tmp/lapis-ml-test.XXXXXX";
			int fd = mkstemp(tmp);
			assert(fd >= 0);
			assert(write(fd, base, prefix) == (ssize_t)prefix);
			assert(write(fd, cases[ci].replacement, new_len) == (ssize_t)new_len);
			assert(write(fd, pos + old_len, (size_t)sz - prefix - old_len) == (ssize_t)((size_t)sz - prefix - old_len));
			close(fd);
			char cmd[128];
			snprintf(cmd, sizeof(cmd), "IMPORT-ML %s", tmp);
			command(cmd, "ERR");
			unlink(tmp);
		}
		free(base);
	}
	candidate_generation = 100;
	command("BLOCK-IPV4 any tcp-udp 192.168.30.9 53 60", "ERR update");
	ingress_blocks_supported = 1;
	command("STATUS", "ingress_blocks=1");
	command("BLOCK-IPV4 any tcp-udp 192.168.30.9 53 60", "OK port block added");
	command("BLOCK-IPV4 192.168.10.100 icmp-echo 192.168.30.9 53 60", "ERR expected");
	command("BLOCK-IPV4 192.168.10.100 icmp-echo 192.168.30.9 any 60", "OK port block added");
	command("BLOCK-IPV4 any tcp 192.168.10.2 any 60", "ERR choose");
	command("BLOCK-IPV4 any ospf 192.168.30.9 any 60", "ERR unsupported");
	command("GET blocked", "ip=any class=tcp-udp dst=192.168.30.9 dport=53");
	command("GET blocked", "kind=ingress");
	command("UNBLOCK-IPV4 any tcp-udp 192.168.30.9 53", "OK port block removed");
	command("UNBLOCK-IPV4 192.168.10.100 icmp-echo 192.168.30.9 any", "OK port block removed");
	command("GET blocked", "(none)");
	command("BLOCK-IPV4 any tcp 192.168.30.0/24 443 60", "ERR update");
	prefix_blocks_fd = 13;
	command("STATUS", "prefix_blocks=1");
	command("BLOCK-IPV4 203.0.113.11/255.255.255.0 tcp 192.168.30.9/24 443 60", "OK");
	command("GET blocked", "ip=203.0.113.0/24 class=tcp dst=192.168.30.0/24 dport=443");
	command("BLOCK-IPV4 any tcp 192.168.30.0/0 443 60", "ERR");
	command("BLOCK-IPV4 any tcp 192.168.30.0/0.0.0.255 443 60", "ERR");
	command("BLOCK-IPV4 any tcp 126.0.0.0/7 443 60", "ERR choose");
	command("BLOCK-IPV4 203.0.113.0/24 tcp 192.168.30.0/24 444 3600", "OK");
	struct prefix_block_key gate = {.tuple.proto = PREFIX_BLOCK_GATE_PROTO};
	__u64 latest, reduced;
	assert(!__wrap_bpf_map_lookup_elem(prefix_blocks_fd, &gate, &latest));
	command("UNBLOCK-IPV4 203.0.113.0/24 tcp 192.168.30.0/24 444", "OK");
	assert(!__wrap_bpf_map_lookup_elem(prefix_blocks_fd, &gate, &reduced) && reduced < latest);
	command("UNBLOCK-IPV4 203.0.113.0/24 tcp 192.168.30.0/255.255.255.0 443", "OK");
	assert(__wrap_bpf_map_lookup_elem(prefix_blocks_fd, &gate, &latest) && errno == ENOENT);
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
	saved_model_integrity_test(bundle_gen);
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
	assert(snprintf(temporary, sizeof(temporary), "%s.staging-1.ml.tmp.Abc123", path) < (int)sizeof(temporary));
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
	struct lapis_ml_bank saved_ml = lapis_default_ml, restored_ml;
	int had_staged_ml;
	restore_staged_ml_snapshot(1, &saved_ml);
	char failed_stage[128];
	snprintf(failed_stage, sizeof(failed_stage), "STAGE %llu SET restore %llu|invalid",
	         (unsigned long long)candidate_generation, rev_prev);
	command(failed_stage, "ERR only SET commands");
	save_staged_ml_snapshot(&had_staged_ml, &restored_ml);
	assert(had_staged_ml && !memcmp(&saved_ml, &restored_ml, sizeof(saved_ml)));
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
	assert(!sync_pending_trial() && !confirm_pending && mock_meta.active_gen_id == bundle_gen);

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
	startup.model_sel[C_TCP] = LAPIS_ENABLE_PROPOSAL ? 3 : 0;
	__u64 before_startup = revision;
	assert(!commit_startup_override(&startup));
	assert(revision > before_startup && running_parent_rev == before_startup);
	assert(mock_meta.active_gen_id == bundle_gen && mock_tx.state == TX_CONFIRMED);
	assert(running.window_ns == startup.window_ns && (running.flags & F_ENFORCE) &&
	       mock_slots[mock_tx.cur_slot].cfg.model_sel[C_TCP] == startup.model_sel[C_TCP]);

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
		assert(!stage_generation(running_cfg, running_services, &orphan_meta, bundle_gen, &unpublished));
		assert(!check_model_revision(bundle_gen) && !check_model_revision(unpublished.gen_id));
		if (!previous) continue;
		assert(check_model_revision(previous));
		assert(snprintf(orphan, sizeof(orphan), "%s.staging-%llu.conf", path,
		                (unsigned long long)previous) < (int)sizeof(orphan));
		assert(access(orphan, F_OK) && errno == ENOENT);
	}
	/* Record syntax accepted on restore must also protect the model from pruning. */
	char retained_snapshot[PATH_MAX];
	__u64 referenced_gen = unpublished.gen_id;
	__u64 retained_rev = next_history_rev(revision + 1);
	assert(!history_file(retained_snapshot, sizeof(retained_snapshot), retained_rev));
	FILE *retained_file = fopen(retained_snapshot, "wx");
	assert(retained_file);
	assert(fprintf(retained_file, "version=%u\r\nmode=enforce\r\nwindow_ms=1000\r\nrevision=%llu\r\n \tbundle_gen_id \t=0%llu\r\n",
	               LAPIS_ABI, (unsigned long long)retained_rev, (unsigned long long)referenced_gen) > 0);
	assert(!fclose(retained_file));
	struct lapis_cfg retained_cfg = *running_cfg;
	struct rev_meta retained_meta;
	__u64 loaded_rev = 0;
	present = 0;
	assert(!load_config_file(retained_snapshot, &retained_cfg, empty, &loaded_rev, &retained_meta, &present));
	assert(present && loaded_rev == retained_rev && retained_meta.bundle_gen == referenced_gen);
	assert(!stage_generation(running_cfg, running_services, &orphan_meta, bundle_gen, &unpublished));
	assert(!check_model_revision(referenced_gen));

	/* A queued commit keeps the running metadata/policy until its durable
	 * journal is ready. Cancellation cannot activate the proposed policy. */
	enable_async_commits();
	*candidate_cfg = *running_cfg;
	memcpy(candidate_services, running_services, sizeof(candidate_services));
	candidate_model_gen = bundle_gen;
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

	/* Invalid model input fails in the file worker without changing policy. */
	candidate_model_gen = LAPIS_GEN_MAX;
	command("COMMIT 60", "OK preparing-commit");
	until = mono_ns() + 5 * L_NS;
	while (commit_preparation_pending() && mono_ns() < until) { sync_pending_commit(); usleep(1000); }
	assert(!commit_preparation_pending());
	command("GET running", "commit_preparation=failed");
	assert(!confirm_pending && bundle_gen == async_base && revision == async_rev);
	candidate_model_gen = bundle_gen;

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
	release_retained_bundles(1);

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
		release_retained_bundles(1);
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
		rollback_cfg = NULL;
	}

	close(policy_maps.unverified);
	close(policy_maps.verified);
	close(policy_maps.prefix);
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

	/* Shadow Adaptive Scaler & @actor audit propagation regression tests. */
	{
		reset_telemetry_health();
		command("GET scaler", "OK mode=shadow frozen=0 frozen_reason=none total_windows=0");
		command("PROMOTE-SCALER", "ERR no clean shadow windows observed");

		struct lapis_event ev = {
			.abi = LAPIS_ABI,
			.type = EV_WINDOW,
			.cls = C_TCP,
			.valid = 1,
			.mode = M_NORMAL,
			.prev_mode = M_NORMAL,
			.epoch = 1,
			.start_ns = 1000000000ULL,
			.end_ns = 2000000000ULL,
			.off_pkts = 1200,
			.off_ver = 900,
			.pass_ver = 880,
			.sketch_factor = 1,
		};
		shadow_scaler_observe(&ev);
		command("GET scaler", "class=tcp clean_windows=1 ewma_ver_pps=900 ewma_pass_ver_pps=880 ewma_off_pps=1200");
		command("GET scaler json", "\"rec_floor_pps\":1800");

		/* Anti-poisoning: attack mode freezes scaler across all classes without altering EWMA. */
		struct lapis_event atk_ev = ev;
		atk_ev.epoch = 2;
		atk_ev.mode = M_ATTACK;
		atk_ev.off_ver = 10;
		atk_ev.pass_ver = 10;
		shadow_scaler_observe(&atk_ev);
		command("GET scaler", "frozen=1 frozen_reason=attack_mode");
		command("GET scaler", "class=tcp clean_windows=1 ewma_ver_pps=900");
		command("PROMOTE-SCALER tcp", "ERR shadow scaler is frozen (attack_mode)");

		/* Sibling class M_NORMAL in the same tainted epoch (or before tcp recovers) must NOT unfreeze. */
		struct lapis_event udp_same = ev;
		udp_same.cls = C_UDP;
		udp_same.epoch = 2;
		udp_same.off_pkts = 90000;
		udp_same.off_ver = 0;
		udp_same.pass_ver = 0;
		shadow_scaler_observe(&udp_same);
		command("GET scaler", "frozen=1 frozen_reason=attack_mode");
		command("GET scaler", "class=udp clean_windows=0");
		command("PROMOTE-SCALER all", "ERR shadow scaler is frozen (attack_mode)");

		/* Egress degradation (<90% pass_ver/off_ver) also freezes scaler. */
		struct lapis_event deg_ev = ev;
		deg_ev.epoch = 3;
		deg_ev.off_ver = 1000;
		deg_ev.pass_ver = 500;
		shadow_scaler_observe(&deg_ev);
		command("GET scaler", "frozen=1 frozen_reason=egress_degraded");

		/* Recovery on clean window unfreezes and allows explicit promotion into candidate_cfg. */
		ev.epoch = 4;
		shadow_scaler_observe(&ev);
		command("GET scaler", "frozen=0 frozen_reason=none");
		/* Unverified off_pkts (with off_ver=0) must never inflate rec_floor_pps. */
		struct lapis_event unv_udp = ev;
		unv_udp.cls = C_UDP;
		unv_udp.epoch = 4;
		unv_udp.off_pkts = 50000;
		unv_udp.off_ver = 0;
		unv_udp.pass_ver = 0;
		shadow_scaler_observe(&unv_udp);
		command("GET scaler", "class=udp clean_windows=1 ewma_ver_pps=0 ewma_pass_ver_pps=0 ewma_off_pps=50000 running_floor=300 rec_floor=50");
		__u32 prev_run_floor = running_cfg->floor_pps[C_TCP];
		command("@actor=alice@example.com PROMOTE-SCALER tcp", "OK shadow scaler staged into candidate");
		assert(strcmp(ctl_peer_actor, "alice@example.com") == 0);
		assert(running_cfg->floor_pps[C_TCP] == prev_run_floor);
		assert(candidate_cfg->floor_pps[C_TCP] == 1800);
		command("@actor=alice@example.com DISCARD", "OK candidate discarded");
		assert(candidate_cfg->floor_pps[C_TCP] == prev_run_floor);
		/* telemetry_problem() advancing global event_drops must NOT hide ring-buffer loss from scaler. */
		struct tstate drop_ts = {.ev_drops = 1};
		(void)telemetry_problem(&drop_ts);
		struct lapis_event loss_ev = ev;
		loss_ev.epoch = 5;
		loss_ev.aux0 = 1;
		shadow_scaler_observe(&loss_ev);
		command("GET scaler", "frozen=1 frozen_reason=event_drops");
		ev.epoch = 6;
		ev.aux0 = 1;
		shadow_scaler_observe(&ev);
		command("GET scaler", "frozen=0 frozen_reason=none");
		ctl_peer_actor[0] = '\0';
	}

	puts("Control plane host regression passed");
}

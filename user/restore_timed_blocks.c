/* Restore operator timed blocks between ABI 15 namespaces on the same boot. */
#include <errno.h>
#include <linux/magic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>

#include "lapis.h"

struct map_spec {
	const char *name;
	__u32 key_size, value_size, capacity, flags;
};

static const struct map_spec block_maps[] = {
	{"manual_blocks", sizeof(__u32), sizeof(struct manual_block), LAPIS_BLOCK_MAX, BPF_F_RDONLY_PROG},
	{"ingress_blocks", sizeof(struct port_block_key), sizeof(__u64), LAPIS_PORT_BLOCK_MAX, 0},
	{"ingress_prefix", sizeof(struct prefix_block_key), sizeof(__u64), LAPIS_PREFIX_BLOCK_MAX + 1, 0},
	{"ingress_multi", sizeof(struct acl_rule), sizeof(__u64), LAPIS_ACL_MAX + 1, 0},
	{"v6_blocks", sizeof(struct v6_block_key), sizeof(__u64), LAPIS_V6_BLOCK_MAX, BPF_F_RDONLY_PROG},
};

union block_key {
	struct acl_rule acl;
	struct prefix_block_key prefix;
	struct port_block_key port;
	struct v6_block_key v6;
	__u32 ipv4;
};

static int open_pin(const char *root, const char *directory, const char *name)
{
	char path[4096];
	if (snprintf(path, sizeof(path), "%s/%s/%s", root, directory, name) >= (int)sizeof(path))
		return -1;
	return bpf_obj_get(path);
}

static int read_meta(const char *root, struct lapis_abi_meta *meta)
{
	struct statfs fs;
	if (statfs(root, &fs) || fs.f_type != BPF_FS_MAGIC) return -1;
	int fd = open_pin(root, "maps", "abi_meta");
	if (fd < 0) return -1;
	struct bpf_map_info info = {};
	__u32 size = sizeof(info), key = 0;
	int rc = bpf_obj_get_info_by_fd(fd, &info, &size) ||
	         info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(key) ||
	         info.value_size != sizeof(*meta) || info.max_entries != 1 ||
	         bpf_map_lookup_elem(fd, &key, meta) ||
	         meta->abi_version != LAPIS_ABI || meta->schema_hash != LAPIS_SCHEMA_HASH;
	close(fd);
	return rc ? -1 : 0;
}

static int match_map(int fd, const struct map_spec *spec, __u32 *id)
{
	struct bpf_map_info info = {};
	__u32 size = sizeof(info);
	if (bpf_obj_get_info_by_fd(fd, &info, &size) || info.type != BPF_MAP_TYPE_HASH ||
	    info.key_size != spec->key_size || info.value_size != spec->value_size ||
	    info.max_entries != spec->capacity || info.map_flags != spec->flags)
		return -1;
	*id = info.id;
	return 0;
}

/* block_gate is intentionally not pinned. Find the new program's map. */
static int open_gate(const char *root)
{
	int prog = open_pin(root, "progs", "lapis_in");
	if (prog < 0) return -1;
	struct bpf_prog_info info = {};
	__u32 size = sizeof(info);
	int gate = -1;
	if (!bpf_obj_get_info_by_fd(prog, &info, &size) && info.nr_map_ids <= 4096) {
		__u32 count = info.nr_map_ids;
		__u32 *ids = calloc(count, sizeof(*ids));
		if (ids) {
			info.map_ids = (__u64)(uintptr_t)ids;
			size = sizeof(info);
			if (!bpf_obj_get_info_by_fd(prog, &info, &size) && info.nr_map_ids <= count) {
				for (__u32 i = 0; i < info.nr_map_ids; i++) {
					int fd = bpf_map_get_fd_by_id(ids[i]);
					if (fd < 0) continue;
					struct bpf_map_info map = {};
					size = sizeof(map);
					if (!bpf_obj_get_info_by_fd(fd, &map, &size) && !strcmp((char *)map.name, "block_gate") &&
					    map.type == BPF_MAP_TYPE_ARRAY && map.key_size == sizeof(__u32) &&
					    map.value_size == sizeof(__u64) && map.max_entries == 1) {
						gate = fd;
						break;
					}
					close(fd);
				}
			}
			free(ids);
		}
	}
	close(prog);
	return gate;
}

static int transfer_map(int from, int to, const struct map_spec *spec, __u64 now, __u64 *highest, unsigned *total)
{
	union block_key key = {}, next, sentinel = {};
	int gated = 0;
	if (!strcmp(spec->name, "ingress_prefix")) {
		sentinel.prefix.tuple.proto = PREFIX_BLOCK_GATE_PROTO;
		gated = 1;
	} else if (!strcmp(spec->name, "ingress_multi")) {
		sentinel.acl.proto = PREFIX_BLOCK_GATE_PROTO;
		gated = 1;
	}
	__u64 latest = 0;
	int rc, have = 0;
	unsigned scanned = 0;
	while (!(rc = bpf_map_get_next_key(from, have ? &key : NULL, &next))) {
		if (++scanned > spec->capacity) return -1;
		memcpy(&key, &next, spec->key_size);
		have = 1;
		if (gated && !memcmp(&key, &sentinel, spec->key_size)) continue;
		__u64 deadlines[C_N - C_ICMP] = {}, expiry = 0;
		if (bpf_map_lookup_elem(from, &key, deadlines)) return -1;
		for (__u32 n = 0; n < spec->value_size / sizeof(__u64); n++) {
			if (deadlines[n] <= now) deadlines[n] = 0;
			if (deadlines[n] > expiry) expiry = deadlines[n];
		}
		if (!expiry) continue;
		if (bpf_map_update_elem(to, &key, deadlines, BPF_ANY)) return -1;
		if (expiry > latest) latest = expiry;
		(*total)++;
	}
	if (rc != -ENOENT && (rc != -1 || errno != ENOENT)) return -1;
	if (gated && latest && bpf_map_update_elem(to, &sentinel, &latest, BPF_ANY)) return -1;
	if (latest > *highest) *highest = latest;
	return 0;
}

int main(int argc, char **argv)
{
	struct lapis_abi_meta old = {}, new = {};
	struct timespec clock;
	if (argc != 3 || read_meta(argv[1], &old) || read_meta(argv[2], &new) ||
	    !memcmp(old.instance_uuid, new.instance_uuid, sizeof(old.instance_uuid)) ||
	    clock_gettime(CLOCK_MONOTONIC, &clock)) {
		fprintf(stderr, "Timed-block restore requires two different compatible ABI %u bpffs namespaces.\n", LAPIS_ABI);
		return 1;
	}
	int gate = open_gate(argv[2]);
	if (gate < 0) {
		fprintf(stderr, "Could not verify the timed-block gate on the restored XDP program.\n");
		return 1;
	}
	__u64 now = (__u64)clock.tv_sec * 1000000000 + clock.tv_nsec, latest = 1;
	unsigned total = 0;
	for (size_t i = 0; i < sizeof(block_maps) / sizeof(block_maps[0]); i++) {
		const struct map_spec *spec = &block_maps[i];
		int from = open_pin(argv[1], "maps", spec->name), to = open_pin(argv[2], "maps", spec->name);
		__u32 from_id, to_id;
		int failed = from < 0 || to < 0 || match_map(from, spec, &from_id) ||
		             match_map(to, spec, &to_id) || from_id == to_id ||
		             transfer_map(from, to, spec, now, &latest, &total);
		if (from >= 0) close(from);
		if (to >= 0) close(to);
		if (failed) {
			fprintf(stderr, "Could not restore compatible timed-block map %s.\n", spec->name);
			close(gate);
			return 1;
		}
	}
	__u32 zero = 0;
	int failed = bpf_map_update_elem(gate, &zero, &latest, BPF_ANY);
	close(gate);
	if (failed) {
		fprintf(stderr, "Could not activate the restored timed blocks.\n");
		return 1;
	}
	printf("Restored %u live timed-block entries with their original deadlines.\n", total);
	return 0;
}

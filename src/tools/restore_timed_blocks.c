/* Restore operator timed blocks between LAPIS pin namespaces on the same boot.
 * Migrates consolidated ops_blocks (kind=0 manual, kind=1 ingress, kind=2 v6)
 * and double-buffered ops_block_ctrl (active prefix bank + gate_word). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>

#include "lapis/types.h"

struct map_spec {
	const char *name;
	__u32 type, key_size, value_size, capacity, flags;
};

static const struct map_spec ops_blocks_spec = {
	"ops_blocks", BPF_MAP_TYPE_HASH,
	sizeof(struct lapis_ops_block_key), sizeof(struct lapis_ops_block_val),
	LAPIS_OPS_BLOCK_MAX, BPF_F_RDONLY_PROG | BPF_F_NO_PREALLOC,
};

static const struct map_spec ops_ctrl_spec = {
	"ops_block_ctrl", BPF_MAP_TYPE_ARRAY,
	sizeof(__u32), sizeof(struct lapis_ops_block_ctrl),
	LAPIS_OPS_CTRL_SLOTS, BPF_F_RDONLY_PROG,
};

/* A04-4: open bpffs directory without following symlinks and verify magic via fstatfs(). */
static int open_bpffs_dir(const char *root)
{
	int fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return -1;
	struct statfs fs;
	if (fstatfs(fd, &fs) || (unsigned long)fs.f_type != (unsigned long)BPF_FS_MAGIC) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	return fd;
}

static int open_bpffs_subdir(int dir_fd, const char *sub)
{
	int fd = openat(dir_fd, sub, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return -1;
	struct statfs fs;
	if (fstatfs(fd, &fs) || (unsigned long)fs.f_type != (unsigned long)BPF_FS_MAGIC) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	return fd;
}

static int open_pin_at(int maps_fd, const char *root, const char *directory, const char *name)
{
	int probe = openat(maps_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (probe < 0) return -1;
	struct statfs fs;
	struct stat st;
	int bad = fstatfs(probe, &fs) || (unsigned long)fs.f_type != (unsigned long)BPF_FS_MAGIC ||
	          fstat(probe, &st) || S_ISLNK(st.st_mode) || S_ISDIR(st.st_mode);
	close(probe);
	if (bad) {
		errno = EINVAL;
		return -1;
	}
	char path[4096];
	int n = snprintf(path, sizeof(path), "%s/%s/%s", root, directory, name);
	if (n < 0 || (size_t)n >= sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return bpf_obj_get(path);
}

static int read_meta(int maps_fd, const char *root, struct lapis_runtime_meta *meta)
{
	int fd = open_pin_at(maps_fd, root, "maps", "runtime_meta");
	if (fd < 0) return -1;
	struct bpf_map_info info = {};
	__u32 size = sizeof(info), key = 0;
	int rc = bpf_obj_get_info_by_fd(fd, &info, &size) ||
	         info.type != BPF_MAP_TYPE_ARRAY || info.key_size != sizeof(key) ||
	         info.value_size != sizeof(*meta) || info.max_entries != 1 ||
	         bpf_map_lookup_elem(fd, &key, meta) ||
	         meta->version != LAPIS_SCHEMA_VERSION || meta->schema_hash != LAPIS_SCHEMA_HASH;
	close(fd);
	return rc ? -1 : 0;
}

static int match_map(int fd, const struct map_spec *spec, __u32 *id)
{
	struct bpf_map_info info = {};
	__u32 size = sizeof(info);
	if (bpf_obj_get_info_by_fd(fd, &info, &size) || info.type != spec->type ||
	    info.key_size != spec->key_size || info.value_size != spec->value_size ||
	    info.max_entries != spec->capacity || info.map_flags != spec->flags)
		return -1;
	*id = info.id;
	return 0;
}

struct block_undo {
	struct lapis_ops_block_key key;
	struct lapis_ops_block_val val;
	int existed;
};

static int transfer_ops_blocks_merge(int from, int to, __u64 now, unsigned *mask,
                                     __u64 *highest, unsigned *total, int merge_existing, struct block_undo *undo, unsigned *undo_count)
{
	struct lapis_ops_block_key key = {}, next = {};
	int rc, have = 0;
	unsigned scanned = 0;
	while (!(rc = bpf_map_get_next_key(from, have ? &key : NULL, &next))) {
		if (++scanned > LAPIS_OPS_BLOCK_MAX) return -1;
		key = next;
		have = 1;
		struct lapis_ops_block_val val = {};
		int lrc = bpf_map_lookup_elem(from, &key, &val);
		if (lrc) {
			if (lrc == -ENOENT || errno == ENOENT) continue;
			return -1;
		}
		__u64 expiry = 0;
		if (key.kind == LAPIS_OPS_KIND_MANUAL) {
			for (__u32 n = 0; n < C_N - C_ICMP; n++) {
				if (val.expires[n] <= now) val.expires[n] = 0;
				if (val.expires[n] > expiry) expiry = val.expires[n];
			}
			if (expiry) *mask |= LAPIS_GATE_MANUAL;
		} else if (key.kind == LAPIS_OPS_KIND_INGRESS || key.kind == LAPIS_OPS_KIND_V6) {
			if (val.expires[0] > now) {
				expiry = val.expires[0];
				*mask |= (key.kind == LAPIS_OPS_KIND_INGRESS) ? LAPIS_GATE_INGRESS : LAPIS_GATE_V6;
			}
			for (__u32 n = 1; n < C_N - C_ICMP; n++) val.expires[n] = 0;
		} else {
			continue;
		}
		if (!expiry) continue;
		/* A04-5: preserve max(existing_ttl, restored_ttl) so longer live blocks are not shortened. */
		if (merge_existing) {
			struct lapis_ops_block_val existing = {};
			int erc = bpf_map_lookup_elem(to, &key, &existing);
			if (undo)
				undo[*undo_count] = (struct block_undo){ .key = key, .val = existing, .existed = !erc };
			if (!erc) {
				if (key.kind == LAPIS_OPS_KIND_MANUAL) {
					for (__u32 n = 0; n < C_N - C_ICMP; n++) {
						if (existing.expires[n] > now && existing.expires[n] > val.expires[n])
							val.expires[n] = existing.expires[n];
						if (val.expires[n] > expiry) expiry = val.expires[n];
					}
				} else if (existing.expires[0] > now && existing.expires[0] > val.expires[0]) {
					val.expires[0] = existing.expires[0];
					expiry = val.expires[0];
				}
			} else if (erc != -ENOENT && errno != ENOENT) {
				return -1;
			}
		}
		if (bpf_map_update_elem(to, &key, &val, BPF_ANY)) return -1;
		if (undo) (*undo_count)++;
		if (expiry > *highest) *highest = expiry;
		(*total)++;
	}
	if (rc != -ENOENT && (rc != -1 || errno != ENOENT)) return -1;
	return 0;
}

static inline int transfer_ops_blocks(int from, int to, __u64 now, unsigned *mask, __u64 *highest, unsigned *total)
{
	return transfer_ops_blocks_merge(from, to, now, mask, highest, total, 0, NULL, NULL);
}

static int transfer_ops_ctrl(int from, int to, __u64 now, unsigned *mask, __u64 *highest, unsigned *total)
{
	__u32 gkey = LAPIS_OPS_CTRL_GATE;
	struct lapis_ops_block_ctrl old_g = {}, old_bank = {}, new_bank = {};
	if (bpf_map_lookup_elem(from, &gkey, &old_g)) return -1;
	__u32 active = (__u32)((old_g.gate >> LAPIS_GATE_BANK_SHIFT) & 1U);
	if (bpf_map_lookup_elem(from, &active, &old_bank)) return -1;
	if (old_bank.count > LAPIS_PREFIX_BLOCK_MAX) {
		fprintf(stderr, "ERROR: source prefix bank count %u exceeds capacity %u\n",
		        old_bank.count, (unsigned)LAPIS_PREFIX_BLOCK_MAX);
		return -ENOSPC;
	}
	__u32 cnt = old_bank.count;
	__u64 pfx_latest = 0;
	for (__u32 i = 0; i < cnt; i++) {
		if (old_bank.prefixes[i].exp_ns <= now) continue;
		new_bank.prefixes[new_bank.count++] = old_bank.prefixes[i];
		if (old_bank.prefixes[i].exp_ns > pfx_latest) pfx_latest = old_bank.prefixes[i].exp_ns;
		(*total)++;
	}
	new_bank.gate = pfx_latest;
	if (pfx_latest) {
		*mask |= LAPIS_GATE_PREFIX;
		if (pfx_latest > *highest) *highest = pfx_latest;
	}
	/* Double-buffered RCU bank swap: write to destination's INACTIVE bank and merge live dst state. */
	struct lapis_ops_block_ctrl dst_g = {}, dst_bank = {};
	if (bpf_map_lookup_elem(to, &gkey, &dst_g)) return -1;
	__u32 dst_cur_bank = (__u32)((dst_g.gate >> LAPIS_GATE_BANK_SHIFT) & 1U);
	__u64 dst_exp = dst_g.gate & LAPIS_GATE_EXP_MASK;
	unsigned dst_mask = (unsigned)((dst_g.gate >> LAPIS_GATE_MASK_SHIFT) & LAPIS_GATE_MASK_BITS);
	if (dst_exp > (now & LAPIS_GATE_EXP_MASK) && dst_mask) {
		*mask |= dst_mask;
		if (dst_exp > *highest) *highest = dst_exp;
	}
	if (bpf_map_lookup_elem(to, &dst_cur_bank, &dst_bank)) return -1;
	if (dst_bank.count > LAPIS_PREFIX_BLOCK_MAX) {
		fprintf(stderr, "ERROR: destination prefix bank count %u exceeds capacity %u\n",
		        dst_bank.count, (unsigned)LAPIS_PREFIX_BLOCK_MAX);
		return -ENOSPC;
	}
	__u32 dcnt = dst_bank.count;
	for (__u32 i = 0; i < dcnt; i++) {
		if (dst_bank.prefixes[i].exp_ns <= now) continue;
		int dup = 0;
		for (__u32 j = 0; j < new_bank.count; j++) {
			if (new_bank.prefixes[j].src == dst_bank.prefixes[i].src &&
			    new_bank.prefixes[j].dst == dst_bank.prefixes[i].dst &&
			    new_bank.prefixes[j].src_mask == dst_bank.prefixes[i].src_mask &&
			    new_bank.prefixes[j].dst_mask == dst_bank.prefixes[i].dst_mask &&
			    new_bank.prefixes[j].dport == dst_bank.prefixes[i].dport &&
			    new_bank.prefixes[j].proto == dst_bank.prefixes[i].proto) {
				if (dst_bank.prefixes[i].exp_ns > new_bank.prefixes[j].exp_ns)
					new_bank.prefixes[j].exp_ns = dst_bank.prefixes[i].exp_ns;
				dup = 1;
				break;
			}
		}
		if (!dup) {
			/* A04-10: fail loudly instead of silently dropping live prefixes when full. */
			if (new_bank.count >= LAPIS_PREFIX_BLOCK_MAX) {
				fprintf(stderr, "ERROR: prefix block bank full (%u/%u); refusing silent prefix drop\n",
				        new_bank.count, (unsigned)LAPIS_PREFIX_BLOCK_MAX);
				return -ENOSPC;
			}
			new_bank.prefixes[new_bank.count++] = dst_bank.prefixes[i];
		}
		if (dst_bank.prefixes[i].exp_ns > pfx_latest) pfx_latest = dst_bank.prefixes[i].exp_ns;
	}
	new_bank.gate = pfx_latest;
	if (pfx_latest) {
		*mask |= LAPIS_GATE_PREFIX;
		if (pfx_latest > *highest) *highest = pfx_latest;
	}
	__u32 target_bank = 1U - dst_cur_bank;
	if (bpf_map_update_elem(to, &target_bank, &new_bank, BPF_ANY))
		return -1;
	__atomic_thread_fence(__ATOMIC_RELEASE);
	struct lapis_ops_block_ctrl new_g = {};
	if (*mask) {
		__u64 clamped_exp = *highest > LAPIS_GATE_EXP_MASK ? LAPIS_GATE_EXP_MASK : *highest;
		new_g.gate = ((__u64)target_bank << LAPIS_GATE_BANK_SHIFT) |
		             ((__u64)(*mask & LAPIS_GATE_MASK_BITS) << LAPIS_GATE_MASK_SHIFT) |
		             clamped_exp;
	} else {
		new_g.gate = ((__u64)target_bank << LAPIS_GATE_BANK_SHIFT) | 1ULL;
	}
	return bpf_map_update_elem(to, &gkey, &new_g, BPF_ANY);
}

int main(int argc, char **argv)
{
	struct lapis_runtime_meta old = {}, new = {};
	struct timespec clock;
	if (argc != 3 || clock_gettime(CLOCK_BOOTTIME, &clock)) {
		fprintf(stderr, "Timed-block restore requires two different compatible LAPIS %s bpffs namespaces.\n", LAPIS_VERSION_STR);
		return 1;
	}
	int src_root = open_bpffs_dir(argv[1]);
	int dst_root = open_bpffs_dir(argv[2]);
	int src_maps = src_root >= 0 ? open_bpffs_subdir(src_root, "maps") : -1;
	int dst_maps = dst_root >= 0 ? open_bpffs_subdir(dst_root, "maps") : -1;
	if (src_root < 0 || dst_root < 0 || src_maps < 0 || dst_maps < 0 ||
	    read_meta(src_maps, argv[1], &old) || read_meta(dst_maps, argv[2], &new) ||
	    !memcmp(old.instance_uuid, new.instance_uuid, sizeof(old.instance_uuid))) {
		fprintf(stderr, "Timed-block restore requires two different compatible LAPIS %s bpffs namespaces.\n", LAPIS_VERSION_STR);
		if (src_maps >= 0) close(src_maps);
		if (dst_maps >= 0) close(dst_maps);
		if (src_root >= 0) close(src_root);
		if (dst_root >= 0) close(dst_root);
		return 1;
	}
	/* A04-5: serialize RMW on destination maps directory to avoid concurrent restore races. */
	if (flock(dst_maps, LOCK_EX)) {
		fprintf(stderr, "Could not lock destination timed-block maps directory: %s\n", strerror(errno));
		close(src_maps); close(dst_maps); close(src_root); close(dst_root);
		return 1;
	}
	__u64 now = (__u64)clock.tv_sec * 1000000000ULL + (__u64)clock.tv_nsec, latest = 1;
	unsigned mask = 0, total = 0;

	int from_blk = open_pin_at(src_maps, argv[1], "maps", ops_blocks_spec.name);
	int to_blk = open_pin_at(dst_maps, argv[2], "maps", ops_blocks_spec.name);
	int from_ctrl = open_pin_at(src_maps, argv[1], "maps", ops_ctrl_spec.name);
	int to_ctrl = open_pin_at(dst_maps, argv[2], "maps", ops_ctrl_spec.name);
	__u32 from_id = 0, to_id = 0;
	unsigned undo_count = 0;
	struct block_undo *undo = calloc(LAPIS_OPS_BLOCK_MAX, sizeof(*undo));
	int failed = !undo || from_blk < 0 || to_blk < 0 || from_ctrl < 0 || to_ctrl < 0 ||
	             match_map(from_blk, &ops_blocks_spec, &from_id) ||
	             match_map(to_blk, &ops_blocks_spec, &to_id) || from_id == to_id ||
	             match_map(from_ctrl, &ops_ctrl_spec, &from_id) ||
	             match_map(to_ctrl, &ops_ctrl_spec, &to_id) || from_id == to_id ||
	             transfer_ops_blocks_merge(from_blk, to_blk, now, &mask, &latest, &total, 1, undo, &undo_count) ||
	             transfer_ops_ctrl(from_ctrl, to_ctrl, now, &mask, &latest, &total);
	if (failed) {
		while (undo_count) {
			const struct block_undo *entry = &undo[--undo_count];
			int rc = entry->existed ? bpf_map_update_elem(to_blk, &entry->key, &entry->val, BPF_ANY)
			                        : bpf_map_delete_elem(to_blk, &entry->key);
			if (rc) fprintf(stderr, "Could not roll back a timed-block write: %s\n", strerror(errno));
		}
	}
	free(undo);
	if (from_blk >= 0) close(from_blk);
	if (to_blk >= 0) close(to_blk);
	if (from_ctrl >= 0) close(from_ctrl);
	if (to_ctrl >= 0) close(to_ctrl);
	close(src_maps); close(dst_maps); close(src_root); close(dst_root);
	if (failed) {
		fprintf(stderr, "Could not restore compatible timed-block map %s.\n", ops_ctrl_spec.name);
		return 1;
	}

	printf("Restored %u live timed-block entries with their original deadlines.\n", total);
	return 0;
}

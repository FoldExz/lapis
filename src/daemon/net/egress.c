#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
#include "daemon_state.h"
#include "egress.h"

enum { TC_HANDLE = 0x4c415053, TC_PRIORITY = 49233 };
struct tc_lease { unsigned long long netns; unsigned ifindex, prog_id; };

struct egress_slot_state {
	struct bpf_link *tcx_link;
	int tcx_raw_fd;
	int lease_lock;
	int cleanup_pending;
};

static struct bpf_program *tcx_prog, *clsact_prog;
static int adopted_tcx_prog_fd = -1;
static const char *lease_base_path;
static int prefer_clsact;
static struct egress_slot_state slots[LAPIS_EGRESS_SLOTS] = {
	{ .tcx_link = NULL, .tcx_raw_fd = -1, .lease_lock = -1 },
	{ .tcx_link = NULL, .tcx_raw_fd = -1, .lease_lock = -1 },
};

static int tcx_prog_fd(void)
{
	if (adopted_tcx_prog_fd >= 0) return adopted_tcx_prog_fd;
	return tcx_prog ? bpf_program__fd(tcx_prog) : -1;
}

static int slot_link_fd(unsigned slot)
{
	if (slot >= LAPIS_EGRESS_SLOTS) return -1;
	if (slots[slot].tcx_link) return bpf_link__fd(slots[slot].tcx_link);
	return slots[slot].tcx_raw_fd;
}

void egress_set_adopted_prog_fd(int fd)
{
	if (adopted_tcx_prog_fd >= 0) close(adopted_tcx_prog_fd);
	adopted_tcx_prog_fd = fd;
}

int egress_has_adopted_prog(void)
{
	return adopted_tcx_prog_fd >= 0;
}

void egress_close_adopted_prog_fd(void)
{
	if (adopted_tcx_prog_fd >= 0) {
		close(adopted_tcx_prog_fd);
		adopted_tcx_prog_fd = -1;
	}
}

static int slot_lease_path(unsigned slot, char *out, size_t out_sz)
{
	if (!lease_base_path || slot >= LAPIS_EGRESS_SLOTS) return -EINVAL;
	int n = slot == 0
		? snprintf(out, out_sz, "%s", lease_base_path)
		: snprintf(out, out_sz, "%s.in", lease_base_path);
	return n < 0 || (size_t)n >= out_sz ? -ENAMETOOLONG : 0;
}

static int namespace_inode(unsigned long long *ino)
{
	struct stat st;
	if (stat("/proc/self/ns/net", &st)) return -errno;
	*ino = st.st_ino;
	return 0;
}

static int lock_lease(const char *path)
{
	char lock[PATH_MAX];
	int n = snprintf(lock, sizeof(lock), "%s.lock", path);
	if (n < 0 || (size_t)n >= sizeof(lock)) return -ENAMETOOLONG;
	if (ensure_parent_dir(path, 0750)) return -errno;
	int fd = open(lock, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0) return -errno;
	if (!flock(fd, LOCK_EX | LOCK_NB)) return fd;
	int rc = -errno;
	close(fd);
	return rc;
}

static int read_lease(const char *path, struct tc_lease *lease)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0) return -errno;
	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); return -EINVAL; }
	FILE *file = fdopen(fd, "r");
	if (!file) { int rc = -errno; close(fd); return rc; }
	unsigned handle, priority;
	int end = 0;
	char tail;
	int read = fscanf(file, "{\"netns_ino\":%llu,\"ifindex\":%u,\"handle\":%u,\"priority\":%u,\"prog_id\":%u}%n %c",
	                  &lease->netns, &lease->ifindex, &handle, &priority, &lease->prog_id, &end, &tail);
	int error = ferror(file);
	if (fclose(file)) error = 1;
	return !error && read == 5 && end && lease->ifindex && lease->prog_id && handle == TC_HANDLE && priority == TC_PRIORITY
	       ? 0 : -EINVAL;
}

static int write_lease(const char *path, const struct tc_lease *lease)
{
	char tmp[PATH_MAX];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path);
	if (n < 0 || (size_t)n >= sizeof(tmp)) return -ENAMETOOLONG;
	int fd = mkostemp(tmp, O_CLOEXEC);
	if (fd < 0) return -errno;
	int rc = 0;
	if (dprintf(fd, "{\"netns_ino\":%llu,\"ifindex\":%u,\"handle\":%u,\"priority\":%u,\"prog_id\":%u}\n",
	            lease->netns, lease->ifindex, (unsigned)TC_HANDLE, (unsigned)TC_PRIORITY, lease->prog_id) < 0 || fsync(fd)) rc = -errno;
	if (close(fd) && !rc) rc = -errno;
	if (!rc && rename(tmp, path)) rc = -errno;
	if (rc) { unlink(tmp); return rc; }
	return fsync_parent_dir(path) ? -errno : 0;
}

static int owned_filter(const struct tc_lease *lease, int remove)
{
	LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = (int)lease->ifindex, .attach_point = BPF_TC_EGRESS);
	LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY);
	int rc = bpf_tc_query(&hook, &opts);
	if (rc == -ENODEV || rc == -ENOENT) return remove ? 0 : rc;
	if (rc) return rc;
	if (opts.prog_id != lease->prog_id) return remove ? 0 : -ESTALE;
	if (!remove) return 0;
	opts.prog_id = 0;
	rc = bpf_tc_detach(&hook, &opts);
	return rc == -ENODEV || rc == -ENOENT ? 0 : rc;
}

static int clean_locked(const char *path)
{
	struct tc_lease lease;
	int rc = read_lease(path, &lease);
	if (rc == -ENOENT) return 0;
	if (rc) return rc;
	unsigned long long ino;
	if ((rc = namespace_inode(&ino))) return rc;
	if (ino != lease.netns) return -EXDEV;
	if ((rc = owned_filter(&lease, 1))) return rc;
	if (unlink(path) && errno != ENOENT) return -errno;
	return fsync_parent_dir(path) ? -errno : 0;
}

int egress_clean_lease(const char *path)
{
	int fd = lock_lease(path);
	if (fd < 0) return fd;
	int rc = clean_locked(path);
	close(fd);
	return rc;
}

void egress_configure(struct bpf_object *obj, const char *lease, int force_clsact)
{
	tcx_prog = bpf_object__find_program_by_name(obj, "lapis_egress");
	clsact_prog = bpf_object__find_program_by_name(obj, "lapis_egress_tc");
	lease_base_path = lease;
	prefer_clsact = force_clsact;
}

static int attach_clsact(const char *path, unsigned ifindex)
{
	struct tc_lease lease = {.ifindex = ifindex};
	int rc = namespace_inode(&lease.netns);
	if (rc) return rc;
	int prog_fd = bpf_program__fd(clsact_prog);
	struct bpf_prog_info prog = {};
	__u32 size = sizeof(prog);
	if ((rc = bpf_obj_get_info_by_fd(prog_fd, &prog, &size))) return rc;
	lease.prog_id = prog.id;
	LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = (int)ifindex, .attach_point = BPF_TC_EGRESS);
	rc = bpf_tc_hook_create(&hook);
	if (rc && rc != -EEXIST) return rc;
	if ((rc = write_lease(path, &lease))) return rc;
	LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY, .prog_fd = prog_fd);
	return bpf_tc_attach(&hook, &opts);
}

int egress_attach_slot(unsigned slot, unsigned ifindex)
{
	if (slot >= LAPIS_EGRESS_SLOTS || (!tcx_prog && adopted_tcx_prog_fd < 0) || (!clsact_prog && adopted_tcx_prog_fd < 0) ||
	    slot_link_fd(slot) >= 0 || slots[slot].lease_lock >= 0)
		return -EINVAL;
	char path[PATH_MAX];
	int rc = slot_lease_path(slot, path, sizeof(path));
	if (rc) return rc;
	slots[slot].lease_lock = lock_lease(path);
	if (slots[slot].lease_lock < 0) {
		rc = slots[slot].lease_lock;
		slots[slot].lease_lock = -1;
		return rc;
	}
	rc = clean_locked(path);
	if (rc) goto fail;
	if (!prefer_clsact && tcx_prog_fd() >= 0) {
		if (adopted_tcx_prog_fd >= 0) {
			int lfd = bpf_link_create(adopted_tcx_prog_fd, (int)ifindex, BPF_TCX_EGRESS, NULL);
			if (lfd >= 0) {
				slots[slot].tcx_raw_fd = lfd;
				return 0;
			}
			rc = lfd;
			if (rc != -EINVAL && rc != -EOPNOTSUPP && rc != -ENOSYS) goto fail;
		} else {
			slots[slot].tcx_link = bpf_program__attach_tcx(tcx_prog, (int)ifindex, NULL);
			rc = (int)libbpf_get_error(slots[slot].tcx_link);
			if (!slots[slot].tcx_link && !rc) rc = -EIO;
			if (!rc) return 0;
			slots[slot].tcx_link = NULL;
			if (rc != -EINVAL && rc != -EOPNOTSUPP && rc != -ENOSYS) goto fail;
		}
	}
	if (!clsact_prog || bpf_program__fd(clsact_prog) < 0) {
		rc = -EOPNOTSUPP;
		goto fail;
	}
	rc = attach_clsact(path, ifindex);
	if (!rc) return 0;
	(void)clean_locked(path);
fail:
	close(slots[slot].lease_lock);
	slots[slot].lease_lock = -1;
	return rc;
}

static int tcx_link_info_fd(int link_fd, unsigned ifindex, struct bpf_link_info *info)
{
	__u32 size = sizeof(*info);
	int rc = bpf_obj_get_info_by_fd(link_fd, info, &size);
	if (rc) return rc;
	return info->type == BPF_LINK_TYPE_TCX && info->tcx.ifindex == ifindex &&
	       info->tcx.attach_type == BPF_TCX_EGRESS && info->prog_id ? 0 : -ESTALE;
}

int egress_check_slot(unsigned slot, unsigned ifindex)
{
	if (slot >= LAPIS_EGRESS_SLOTS) return -EINVAL;
	int lfd = slot_link_fd(slot);
	if (lfd >= 0) {
		int pfd = tcx_prog_fd();
		if (pfd < 0) return -EINVAL;
		struct bpf_link_info link = {};
		int rc = tcx_link_info_fd(lfd, ifindex, &link);
		if (rc) return rc;
		struct bpf_prog_info prog = {};
		__u32 size = sizeof(prog);
		rc = bpf_obj_get_info_by_fd(pfd, &prog, &size);
		if (rc) return rc;
		return link.prog_id == prog.id ? 0 : -ESTALE;
	}
	if (slots[slot].lease_lock < 0) return -ENOENT;
	char path[PATH_MAX];
	int rc = slot_lease_path(slot, path, sizeof(path));
	if (rc) return rc;
	struct tc_lease lease;
	rc = read_lease(path, &lease);
	if (rc) return rc;
	return lease.ifindex == ifindex ? owned_filter(&lease, 0) : -ESTALE;
}

int egress_link_fd_slot(unsigned slot)
{
	return slot_link_fd(slot);
}

static int update_tcx_fd(int link_fd, int new_fd, int old_fd)
{
	LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = old_fd);
	return bpf_link_update(link_fd, new_fd, &update);
}

int egress_adopt_slot(unsigned slot, const char *path, unsigned ifindex, int *previous_prog_fd)
{
	if (!previous_prog_fd) return -EINVAL;
	*previous_prog_fd = -1;
	int cur_pfd = tcx_prog_fd();
	if (slot >= LAPIS_EGRESS_SLOTS || cur_pfd < 0 ||
	    slot_link_fd(slot) >= 0 || slots[slot].lease_lock >= 0 || prefer_clsact)
		return -EBUSY;
	char lpath[PATH_MAX];
	int rc = slot_lease_path(slot, lpath, sizeof(lpath));
	if (rc) return rc;
	int fd = lock_lease(lpath);
	if (fd < 0) return fd;
	rc = clean_locked(lpath);
	if (rc) { close(fd); return rc; }
	struct bpf_link *link = bpf_link__open(path);
	rc = (int)libbpf_get_error(link);
	if (!link && !rc) rc = -EIO;
	if (rc) { close(fd); return rc; }
	struct bpf_link_info info = {};
	rc = tcx_link_info_fd(bpf_link__fd(link), ifindex, &info);
	int previous = -1;
	if (!rc && adopted_tcx_prog_fd >= 0) {
		struct bpf_prog_info cur_info = {};
		__u32 cur_len = sizeof(cur_info);
		if (!bpf_obj_get_info_by_fd(cur_pfd, &cur_info, &cur_len) &&
		    cur_info.id && cur_info.id == info.prog_id) {
			/* Warm-adopted TCX link already points to the verified running egress program. */
			slots[slot].tcx_link = link;
			slots[slot].lease_lock = fd;
			return 0;
		}
	}
	if (!rc) {
		previous = bpf_prog_get_fd_by_id(info.prog_id);
		rc = previous < 0 ? previous : update_tcx_fd(bpf_link__fd(link), cur_pfd, previous);
	}
	if (rc) {
		if (previous >= 0) close(previous);
		bpf_link__destroy(link);
		close(fd);
		return rc;
	}
	slots[slot].tcx_link = link;
	slots[slot].lease_lock = fd;
	*previous_prog_fd = previous;
	return 0;
}

int egress_restore_slot(unsigned slot, int previous_prog_fd)
{
	int lfd = slot_link_fd(slot);
	int cur_pfd = tcx_prog_fd();
	if (slot >= LAPIS_EGRESS_SLOTS || lfd < 0 || previous_prog_fd < 0 || cur_pfd < 0)
		return -EINVAL;
	return update_tcx_fd(lfd, previous_prog_fd, cur_pfd);
}

int egress_adopt(const char *path, unsigned ifindex, int *previous_prog_fd)
{
	return egress_adopt_slot(0, path, ifindex, previous_prog_fd);
}

int egress_restore(int previous_prog_fd)
{
	return egress_restore_slot(0, previous_prog_fd);
}

int egress_detach_slot(unsigned slot)
{
	if (slot >= LAPIS_EGRESS_SLOTS) return -EINVAL;
	int rc = 0;
	if (slots[slot].tcx_link) {
		rc = bpf_link__destroy(slots[slot].tcx_link);
		slots[slot].tcx_link = NULL;
	} else if (slots[slot].tcx_raw_fd >= 0) {
		if (close(slots[slot].tcx_raw_fd)) rc = -errno;
		slots[slot].tcx_raw_fd = -1;
	}
	char path[PATH_MAX];
	if (slots[slot].lease_lock < 0) {
		if (!slots[slot].cleanup_pending) return rc;
		int prc = slot_lease_path(slot, path, sizeof(path));
		int cleaned = prc ? prc : egress_clean_lease(path);
		if (!cleaned) slots[slot].cleanup_pending = 0;
		return cleaned ? cleaned : rc;
	}
	int prc = slot_lease_path(slot, path, sizeof(path));
	int cleaned = prc ? prc : clean_locked(path);
	/* A04-6: always release lease_lock FD even when clean_locked fails to prevent ATTACH deadlock. */
	close(slots[slot].lease_lock);
	slots[slot].lease_lock = -1;
	slots[slot].cleanup_pending = (cleaned != 0);
	return cleaned ? cleaned : rc;
}

int egress_detach_all(void)
{
	int rc = 0;
	for (unsigned s = 0; s < LAPIS_EGRESS_SLOTS; s++) {
		int r = egress_detach_slot(s);
		if (r && !rc) rc = r;
	}
	return rc;
}

int egress_attach(unsigned ifindex) { return egress_attach_slot(0, ifindex); }
int egress_check(unsigned ifindex) { return egress_check_slot(0, ifindex); }
int egress_link_fd(void) { return egress_link_fd_slot(0); }
int egress_detach(void) { return egress_detach_slot(0); }

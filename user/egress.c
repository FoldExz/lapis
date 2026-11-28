#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
#include "daemon_state.h"
#include "egress.h"

enum { TC_HANDLE = 0x4c415053, TC_PRIORITY = 49233 };
struct tc_lease { unsigned long long netns; unsigned ifindex, prog_id; };

static struct bpf_program *tcx_prog, *clsact_prog;
static struct bpf_link *tcx_link;
static const char *lease_path;
static int prefer_clsact, lease_lock = -1;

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
	if (snprintf(lock, sizeof(lock), "%s.lock", path) >= (int)sizeof(lock)) return -ENAMETOOLONG;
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
	if (snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path) >= (int)sizeof(tmp)) return -ENAMETOOLONG;
	int fd = mkstemp(tmp);
	if (fd < 0) return -errno;
	int rc = 0;
	if (dprintf(fd, "{\"netns_ino\":%llu,\"ifindex\":%u,\"handle\":%u,\"priority\":%u,\"prog_id\":%u}\n",
	            lease->netns, lease->ifindex, TC_HANDLE, TC_PRIORITY, lease->prog_id) < 0 || fsync(fd)) rc = -errno;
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
	lease_path = lease;
	prefer_clsact = force_clsact;
}

static int attach_clsact(unsigned ifindex)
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
	if ((rc = write_lease(lease_path, &lease))) return rc;
	/* With no BPF_TC_F_REPLACE, the kernel adds the filter exclusively. */
	LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY, .prog_fd = prog_fd);
	return bpf_tc_attach(&hook, &opts);
}

int egress_attach(unsigned ifindex)
{
	if (!tcx_prog || !clsact_prog || tcx_link || lease_lock >= 0) return -EINVAL;
	lease_lock = lock_lease(lease_path);
	if (lease_lock < 0) { int rc = lease_lock; lease_lock = -1; return rc; }
	int rc = clean_locked(lease_path);
	if (rc) goto fail;
	if (!prefer_clsact && bpf_program__fd(tcx_prog) >= 0) {
		tcx_link = bpf_program__attach_tcx(tcx_prog, (int)ifindex, NULL);
		rc = (int)libbpf_get_error(tcx_link);
		if (!rc) return 0;
		tcx_link = NULL;
		if (rc != -EINVAL && rc != -EOPNOTSUPP && rc != -ENOSYS) goto fail;
	}
	rc = attach_clsact(ifindex);
	if (!rc) return 0;
	(void)clean_locked(lease_path);
fail:
	close(lease_lock);
	lease_lock = -1;
	return rc;
}

static int tcx_link_info(struct bpf_link *link, unsigned ifindex, struct bpf_link_info *info)
{
	__u32 size = sizeof(*info);
	int rc = bpf_obj_get_info_by_fd(bpf_link__fd(link), info, &size);
	if (rc) return rc;
	return info->type == BPF_LINK_TYPE_TCX && info->tcx.ifindex == ifindex &&
	       info->tcx.attach_type == BPF_TCX_EGRESS && info->prog_id ? 0 : -ESTALE;
}

int egress_check(unsigned ifindex)
{
	if (tcx_link) {
		struct bpf_link_info link = {};
		int rc = tcx_link_info(tcx_link, ifindex, &link);
		if (rc) return rc;
		struct bpf_prog_info prog = {};
		__u32 size = sizeof(prog);
		rc = bpf_obj_get_info_by_fd(bpf_program__fd(tcx_prog), &prog, &size);
		if (rc) return rc;
		return link.prog_id == prog.id ? 0 : -ESTALE;
	}
	if (lease_lock < 0) return -ENOENT;
	struct tc_lease lease;
	int rc = read_lease(lease_path, &lease);
	if (rc) return rc;
	return lease.ifindex == ifindex ? owned_filter(&lease, 0) : -ESTALE;
}

int egress_link_fd(void) { return tcx_link ? bpf_link__fd(tcx_link) : -1; }

static int update_tcx(struct bpf_link *link, int new_fd, int old_fd)
{
	LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = old_fd);
	return bpf_link_update(bpf_link__fd(link), new_fd, &update);
}

int egress_adopt(const char *path, unsigned ifindex, int *previous_prog_fd)
{
	*previous_prog_fd = -1;
	if (!tcx_prog || tcx_link || lease_lock >= 0 || prefer_clsact) return -EBUSY;
	int fd = lock_lease(lease_path);
	if (fd < 0) return fd;
	int rc = clean_locked(lease_path);
	if (rc) { close(fd); return rc; }
	struct bpf_link *link = bpf_link__open(path);
	rc = (int)libbpf_get_error(link);
	if (rc) { close(fd); return rc; }
	struct bpf_link_info info = {};
	rc = tcx_link_info(link, ifindex, &info);
	int previous = -1;
	if (!rc) {
		previous = bpf_prog_get_fd_by_id(info.prog_id);
		rc = previous < 0 ? previous : update_tcx(link, bpf_program__fd(tcx_prog), previous);
	}
	if (rc) {
		if (previous >= 0) close(previous);
		bpf_link__destroy(link);
		close(fd);
		return rc;
	}
	tcx_link = link;
	lease_lock = fd;
	*previous_prog_fd = previous;
	return 0;
}

int egress_restore(int previous_prog_fd)
{
	return update_tcx(tcx_link, previous_prog_fd, bpf_program__fd(tcx_prog));
}

int egress_detach(void)
{
	int rc = 0;
	if (tcx_link) {
		rc = bpf_link__destroy(tcx_link);
		tcx_link = NULL;
	}
	if (lease_lock < 0) return rc;
	int cleaned = clean_locked(lease_path);
	if (cleaned) return cleaned;
	close(lease_lock);
	lease_lock = -1;
	return rc;
}

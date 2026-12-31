/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Shared safe bpffs directory helpers (A04-4 / AUD-07). */
#ifndef LAPIS_USERSPACE_BPFFS_H
#define LAPIS_USERSPACE_BPFFS_H

#include <errno.h>
#include <fcntl.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11U
#endif

static inline int lapis_open_bpffs_dir(const char *path, int allow_non_bpffs)
{
	if (!path || !*path) {
		errno = EINVAL;
		return -1;
	}
	int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (!allow_non_bpffs) {
		struct statfs sfs;
		if (fstatfs(fd, &sfs) != 0) {
			int saved = errno;
			close(fd);
			errno = saved;
			return -1;
		}
		if ((unsigned long)sfs.f_type != (unsigned long)BPF_FS_MAGIC) {
			close(fd);
			errno = EINVAL;
			return -1;
		}
	}
	return fd;
}

static inline int lapis_open_bpffs_subdir(int dir_fd, const char *sub)
{
	if (dir_fd < 0 || !sub || !*sub) {
		errno = EINVAL;
		return -1;
	}
	int fd = openat(dir_fd, sub, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -1;
	struct statfs sfs;
	if (fstatfs(fd, &sfs) != 0 || (unsigned long)sfs.f_type != (unsigned long)BPF_FS_MAGIC) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	return fd;
}

#endif

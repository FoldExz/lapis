/* SPDX-License-Identifier: BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Policy JSON Atomic File Persistence & Path Validation. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "acl_policy_json.h"

/* Open the parent directory of `path` component-by-component with O_NOFOLLOW so
 * no intermediate symlink can redirect reads or writes (A13-4).
 * Writes the final basename into `base_out` (size `base_sz`).
 * Returns a directory fd >= 0 on success, or negative -errno on failure. */
static int open_parent_dir_nofollow(const char *path, int create_missing, mode_t mode,
                                    char *base_out, size_t base_sz)
{
	if (!path || !path[0] || !base_out || base_sz < 2) return -EINVAL;
	char copy[PATH_MAX];
	if (snprintf(copy, sizeof(copy), "%s", path) >= (int)sizeof(copy))
		return -ENAMETOOLONG;

	char *slash = strrchr(copy, '/');
	const char *base = slash ? slash + 1 : copy;
	if (!base[0] || !strcmp(base, ".") || !strcmp(base, ".."))
		return -EINVAL;
	if (snprintf(base_out, base_sz, "%s", base) >= (int)base_sz)
		return -ENAMETOOLONG;

	int is_abs = (copy[0] == '/');
	int dirfd = open(is_abs ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dirfd < 0) return -errno;

	if (!slash || (is_abs && slash == copy))
		return dirfd;

	*slash = '\0';
	char *p = is_abs ? copy + 1 : copy;
	while (*p) {
		while (*p == '/') p++;
		if (!*p) break;
		char *next = strchr(p, '/');
		if (next) *next = '\0';

		if (!strcmp(p, ".") || !strcmp(p, "..")) {
			close(dirfd);
			return -EACCES;
		}
		if (create_missing) {
			if (mkdirat(dirfd, p, mode) != 0 && errno != EEXIST) {
				int saved = errno;
				close(dirfd);
				return -saved;
			}
		}
		int nfd = openat(dirfd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (nfd < 0) {
			int saved = errno;
			close(dirfd);
			return -saved;
		}
		close(dirfd);
		dirfd = nfd;
		if (!next) break;
		p = next + 1;
	}
	return dirfd;
}

static int segment_contains(const char *seg, size_t len, const char *needle)
{
	size_t nlen = strlen(needle);
	if (nlen == 0 || nlen > len) return 0;
	for (size_t i = 0; i + nlen <= len; i++) {
		if (!memcmp(seg + i, needle, nlen))
			return 1;
	}
	return 0;
}

static int path_has_forbidden_segments(const char *path)
{
	if (strstr(path, "//")) return 1;
	const char *p = path;
	while (*p) {
		if (*p == '/') { p++; continue; }
		const char *end = strchr(p, '/');
		size_t clen = end ? (size_t)(end - p) : strlen(p);
		if ((clen == 1 && p[0] == '.') || (clen == 2 && p[0] == '.' && p[1] == '.'))
			return 1;
		if (clen >= 8 && !memcmp(p + clen - 8, ".history", 8))
			return 1;
		if (segment_contains(p, clen, ".staging-"))
			return 1;
		if (!end) break;
		p = end + 1;
	}
	return 0;
}

int acl_policy_path_for_config(const char *cfg_path, char *out, size_t out_sz)
{
	if (!cfg_path || !cfg_path[0] || !out || out_sz < 16) return -EINVAL;
	if (snprintf(out, out_sz, "%s.acl.json", cfg_path) >= (int)out_sz) return -ENAMETOOLONG;
	return 0;
}

int acl_policy_validate_ctl_path(const char *path, int require_root_0600, char *err, size_t err_sz)
{
	if (!path || path[0] != '/') {
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON path must be absolute");
		return -EINVAL;
	}
	if (strstr(path, "..") || path_has_forbidden_segments(path) ||
	    !strncmp(path, "/tmp/", 5) || !strcmp(path, "/tmp") ||
	    !strncmp(path, "/var/tmp/", 9)) {
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON path rejects /tmp, traversal, and internal history/staging paths");
		return -EACCES;
	}
	if (strncmp(path, "/run/lapis/", 11) != 0 && strncmp(path, "/var/lib/lapis/", 15) != 0) {
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON path must reside under /run/lapis/ or /var/lib/lapis/");
		return -EACCES;
	}
	size_t plen = strlen(path);
	if (plen < 6 || strcmp(path + plen - 5, ".json") != 0) {
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON path must end with .json");
		return -EACCES;
	}
	/* A13-4: Prevent ctl export/import from targeting active or bound daemon ACL sidecar (.acl.json / .acl.<hash>.json). */
	const char *base_chk = strrchr(path, '/');
	base_chk = base_chk ? base_chk + 1 : path;
	if ((plen >= 9 && strcmp(path + plen - 9, ".acl.json") == 0) ||
	    strstr(base_chk, ".acl.") != NULL) {
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON ctl path cannot target active .acl.json or bound .acl.<hash>.json config file");
		return -EACCES;
	}

	/* Verify every existing parent directory component without following symlinks (O_NOFOLLOW). */
	char base[NAME_MAX + 1];
	int dirfd = open_parent_dir_nofollow(path, 0, 0, base, sizeof(base));
	if (dirfd < 0) {
		if (dirfd == -ELOOP || dirfd == -ENOTDIR) {
			if (err && err_sz) snprintf(err, err_sz, "ACL JSON parent directory must not contain symlinks");
			return -EACCES;
		}
		if (!require_root_0600 && dirfd == -ENOENT)
			return 0;
		if (err && err_sz) snprintf(err, err_sz, "cannot open ACL JSON parent directory: %s", strerror(-dirfd));
		return dirfd;
	}

	struct stat st;
	int stat_rc = fstatat(dirfd, base, &st, AT_SYMLINK_NOFOLLOW);
	int stat_err = errno;
	close(dirfd);

	if (require_root_0600) {
		if (stat_rc != 0) {
			if (err && err_sz) snprintf(err, err_sz, "cannot stat ACL JSON file: %s", strerror(stat_err));
			return -stat_err;
		}
		if (!S_ISREG(st.st_mode)) {
			if (err && err_sz) snprintf(err, err_sz, "ACL JSON path must be a regular file (no symlinks)");
			return -EACCES;
		}
		if (st.st_uid != 0 || (st.st_mode & 0777) != 0600) {
			if (err && err_sz) snprintf(err, err_sz, "ACL JSON file must be root-owned with mode 0600");
			return -EACCES;
		}
		if (st.st_size < 0 || (size_t)st.st_size > LAPIS_ACL_JSON_MAX_BYTES) {
			if (err && err_sz) snprintf(err, err_sz, "ACL JSON file exceeds 2 MiB limit");
			return -EFBIG;
		}
	} else if (stat_rc == 0 && !S_ISREG(st.st_mode)) {
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON target exists and is not a regular file");
		return -EACCES;
	}
	return 0;
}

int acl_policy_save_file(const char *path, const struct lapis_acl_policy *pol)
{
	if (!path || !path[0] || !pol) return -EINVAL;
	char base[NAME_MAX + 1];
	int dirfd = open_parent_dir_nofollow(path, 1, 0750, base, sizeof(base));
	if (dirfd < 0) {
		errno = -dirfd;
		return dirfd;
	}

	size_t cap = LAPIS_ACL_JSON_MAX_BYTES;
	char *buf = malloc(cap);
	if (!buf) { close(dirfd); return -ENOMEM; }
	int n = acl_policy_to_json(pol, buf, cap);
	if (n < 0) { free(buf); close(dirfd); return n; }

	char tmpname[NAME_MAX + 1];
	int fd = -1;
	struct timespec ts = {};
	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	uint64_t seed = ((uint64_t)getpid() << 32) ^ (uint64_t)ts.tv_nsec ^ (uint64_t)(uintptr_t)buf;
	for (unsigned attempt = 0; attempt < 64; attempt++) {
		seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
		if (snprintf(tmpname, sizeof(tmpname), ".%s.tmp.%08x",
		             base, (unsigned)(seed >> 32)) >= (int)sizeof(tmpname)) {
			free(buf);
			close(dirfd);
			return -ENAMETOOLONG;
		}
		fd = openat(dirfd, tmpname, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd >= 0) break;
		if (errno != EEXIST) {
			int saved = errno;
			free(buf);
			close(dirfd);
			errno = saved;
			return -saved;
		}
	}
	if (fd < 0) {
		free(buf);
		close(dirfd);
		errno = EEXIST;
		return -EEXIST;
	}
	if (fchmod(fd, 0600)) {
		int saved = errno;
		close(fd);
		unlinkat(dirfd, tmpname, 0);
		close(dirfd);
		free(buf);
		errno = saved;
		return -saved;
	}
	size_t off = 0;
	while (off < (size_t)n) {
		ssize_t w = write(fd, buf + off, (size_t)n - off);
		if (w < 0 && errno == EINTR) continue;
		if (w <= 0) {
			int saved = w < 0 ? errno : EIO;
			close(fd);
			unlinkat(dirfd, tmpname, 0);
			close(dirfd);
			free(buf);
			errno = saved;
			return -saved;
		}
		off += (size_t)w;
	}
	free(buf);
	int fsrc = fsync(fd);
	int saved = errno;
	int clrc = close(fd);
	if (!fsrc && clrc) saved = errno;
	if (fsrc || clrc) {
		unlinkat(dirfd, tmpname, 0);
		close(dirfd);
		errno = saved;
		return -saved;
	}
	if (renameat(dirfd, tmpname, dirfd, base)) {
		saved = errno;
		unlinkat(dirfd, tmpname, 0);
		close(dirfd);
		errno = saved;
		return -saved;
	}
	int drc = fsync(dirfd);
	saved = errno;
	close(dirfd);
	errno = saved;
	return drc ? -(saved ? saved : EIO) : 0;
}

int acl_policy_load_file_checked(const char *path, int require_root_0600,
                                 struct lapis_acl_policy *out,
                                 int *present, char *err, size_t err_sz)
{
	if (present) *present = 0;
	if (!path || !path[0] || !out) return -EINVAL;

	char base[NAME_MAX + 1];
	int dirfd = open_parent_dir_nofollow(path, 0, 0, base, sizeof(base));
	if (dirfd < 0) {
		if (!require_root_0600 && dirfd == -ENOENT) return 0;
		if (dirfd == -ELOOP || dirfd == -ENOTDIR) {
			if (err && err_sz) snprintf(err, err_sz, "ACL JSON parent directory must not contain symlinks");
			return -EACCES;
		}
		if (err && err_sz) snprintf(err, err_sz, "open parent failed: %s", strerror(-dirfd));
		return dirfd;
	}

	int fd = openat(dirfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	int open_err = errno;
	close(dirfd);
	if (fd < 0) {
		if (!require_root_0600 && open_err == ENOENT) return 0;
		if (open_err == ELOOP) {
			if (err && err_sz) snprintf(err, err_sz, "ACL JSON path must be a regular file (no symlinks)");
			return -EACCES;
		}
		if (err && err_sz) snprintf(err, err_sz, "open failed: %s", strerror(open_err));
		return -open_err;
	}
	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
		close(fd);
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON path must be a regular file (no symlinks)");
		return -EACCES;
	}
	if (require_root_0600 && (st.st_uid != 0 || (st.st_mode & 0777) != 0600)) {
		close(fd);
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON file must be root-owned with mode 0600");
		return -EACCES;
	}
	if (st.st_size < 0 || (size_t)st.st_size > LAPIS_ACL_JSON_MAX_BYTES) {
		close(fd);
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON file exceeds 2 MiB limit");
		return -EFBIG;
	}

	/* A13-9: Read until true EOF (handling short reads & concurrent growth up to limit). */
	size_t cap = (size_t)st.st_size + 1;
	if (cap < 4096) cap = 4096;
	if (cap > LAPIS_ACL_JSON_MAX_BYTES + 1) cap = LAPIS_ACL_JSON_MAX_BYTES + 1;
	char *buf = malloc(cap + 1);
	if (!buf) { close(fd); return -ENOMEM; }
	size_t got = 0;
	for (;;) {
		if (got == cap) {
			if (cap >= LAPIS_ACL_JSON_MAX_BYTES + 1) {
				free(buf);
				close(fd);
				if (err && err_sz) snprintf(err, err_sz, "ACL JSON file exceeds 2 MiB limit");
				return -EFBIG;
			}
			size_t ncap = cap * 2;
			if (ncap > LAPIS_ACL_JSON_MAX_BYTES + 1) ncap = LAPIS_ACL_JSON_MAX_BYTES + 1;
			char *nbuf = realloc(buf, ncap + 1);
			if (!nbuf) { free(buf); close(fd); return -ENOMEM; }
			buf = nbuf;
			cap = ncap;
		}
		ssize_t r = read(fd, buf + got, cap - got);
		if (r < 0) {
			if (errno == EINTR) continue;
			int saved = errno;
			free(buf);
			close(fd);
			if (err && err_sz) snprintf(err, err_sz, "read failed: %s", strerror(saved));
			return -saved;
		}
		if (r == 0) break;
		got += (size_t)r;
		if (got > LAPIS_ACL_JSON_MAX_BYTES) {
			free(buf);
			close(fd);
			if (err && err_sz) snprintf(err, err_sz, "ACL JSON file exceeds 2 MiB limit");
			return -EFBIG;
		}
	}
	close(fd);
	if (got > 0 && memchr(buf, '\0', got) != NULL) {
		free(buf);
		if (err && err_sz) snprintf(err, err_sz, "ACL JSON file contains embedded NUL byte");
		return -EINVAL;
	}
	buf[got] = '\0';
	int rc = acl_policy_from_json(buf, got, out, err, err_sz);
	free(buf);
	if (!rc && present) *present = 1;
	return rc;
}

int acl_policy_load_file(const char *path, struct lapis_acl_policy *out,
                         int *present, char *err, size_t err_sz)
{
	return acl_policy_load_file_checked(path, 0, out, present, err, err_sz);
}

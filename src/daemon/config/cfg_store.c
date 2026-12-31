#define _GNU_SOURCE
#include <stdatomic.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <unistd.h>
#include <zlib.h>
#include "cfg_internal.h"
#include "acl_blocks.h"
#include "acl_policy_json.h"

#define CONFIG_RECORD_MAX (1024U * 1024U)
#define CONFIG_RECORD_HEADER "storage_format=2\n"
#define CONFIG_RECORD_TRAILER "record_crc32="

/* Compact FIPS 180-4 SHA-256 for content-addressed config/ACL generation binding (D01/D02). */
static inline __u32 sha256_rotr(__u32 x, unsigned n) { return (x >> n) | (x << (32U - n)); }

static void sha256_transform(__u32 state[8], const unsigned char block[64])
{
	static const __u32 K[64] = {
		0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
		0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
		0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
		0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
		0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
		0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
		0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
		0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
	};
	__u32 w[64];
	for (unsigned i = 0; i < 16; i++) {
		w[i] = ((__u32)block[i * 4] << 24) | ((__u32)block[i * 4 + 1] << 16) |
		       ((__u32)block[i * 4 + 2] << 8) | (__u32)block[i * 4 + 3];
	}
	for (unsigned i = 16; i < 64; i++) {
		__u32 s0 = sha256_rotr(w[i - 15], 7) ^ sha256_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
		__u32 s1 = sha256_rotr(w[i - 2], 17) ^ sha256_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	__u32 a = state[0], b = state[1], c = state[2], d = state[3];
	__u32 e = state[4], f = state[5], g = state[6], h = state[7];
	for (unsigned i = 0; i < 64; i++) {
		__u32 S1 = sha256_rotr(e, 6) ^ sha256_rotr(e, 11) ^ sha256_rotr(e, 25);
		__u32 ch = (e & f) ^ ((~e) & g);
		__u32 temp1 = h + S1 + ch + K[i] + w[i];
		__u32 S0 = sha256_rotr(a, 2) ^ sha256_rotr(a, 13) ^ sha256_rotr(a, 22);
		__u32 maj = (a & b) ^ (a & c) ^ (b & c);
		__u32 temp2 = S0 + maj;
		h = g; g = f; f = e; e = d + temp1;
		d = c; c = b; b = a; a = temp1 + temp2;
	}
	state[0] += a; state[1] += b; state[2] += c; state[3] += d;
	state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void cfg_sha256_hex(const void *data, size_t len, char out[65])
{
	static const char hex[] = "0123456789abcdef";
	__u32 st[8] = {
		0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
		0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
	};
	const unsigned char *p = (const unsigned char *)data;
	size_t off = 0;
	while (len - off >= 64) {
		sha256_transform(st, p + off);
		off += 64;
	}
	unsigned char tail[64];
	memset(tail, 0, sizeof(tail));
	size_t rem = len - off;
	if (rem) memcpy(tail, p + off, rem);
	tail[rem] = 0x80;
	if (rem >= 56) {
		sha256_transform(st, tail);
		memset(tail, 0, sizeof(tail));
	}
	__u64 bits = (__u64)len * 8ULL;
	for (unsigned i = 0; i < 8; i++)
		tail[56 + i] = (unsigned char)(bits >> (56U - i * 8U));
	sha256_transform(st, tail);
	for (unsigned i = 0; i < 8; i++) {
		out[i * 8 + 0] = hex[(st[i] >> 28) & 0xfU];
		out[i * 8 + 1] = hex[(st[i] >> 24) & 0xfU];
		out[i * 8 + 2] = hex[(st[i] >> 20) & 0xfU];
		out[i * 8 + 3] = hex[(st[i] >> 16) & 0xfU];
		out[i * 8 + 4] = hex[(st[i] >> 12) & 0xfU];
		out[i * 8 + 5] = hex[(st[i] >> 8) & 0xfU];
		out[i * 8 + 6] = hex[(st[i] >> 4) & 0xfU];
		out[i * 8 + 7] = hex[st[i] & 0xfU];
	}
	out[64] = '\0';
}

static int is_lower_hex_str(const char *s, size_t expected_len)
{
	if (!s || strlen(s) != expected_len) return 0;
	for (size_t i = 0; i < expected_len; i++) {
		char ch = s[i];
		if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return 0;
	}
	return 1;
}

/* Last completed file transaction; retry start does not erase its failure.
 * Workers publish errno only. The main loop formats operator-facing status. */
static _Atomic int persistence_errno;
/* Explicit opt-in required to accept unframed legacy config files (A13-8). */
static _Atomic int allow_legacy_config;

void cfg_set_persistence_errno(int err) { atomic_store(&persistence_errno, err); }
int config_persistence_errno(void) { return atomic_load(&persistence_errno); }
void cfg_set_allow_legacy_config(int allow) { atomic_store(&allow_legacy_config, allow ? 1 : 0); }

static int legacy_config_allowed(void)
{
	if (atomic_load(&allow_legacy_config)) return 1;
	const char *env = getenv("LAPIS_ALLOW_LEGACY_CONFIG");
	return env && !strcmp(env, "1");
}

const char *config_persistence_error_name(int error)
{
	switch (error) {
	case 0: return "none";
	case EDQUOT: return "quota_exceeded";
	case ENOSPC: return "no_space";
	case EROFS: return "read_only";
	case EACCES: case EPERM: return "permission_denied";
	case EIO: return "io_error";
	default: return "write_failed";
	}
}

struct rev_meta cfg_running_meta(void)
{
	struct rev_meta meta = {.rev = revision, .parent_rev = running_parent_rev, .bundle_gen = bundle_gen};
	snprintf(meta.tree_id, sizeof(meta.tree_id), "%s", running_tree_id);
	snprintf(meta.label, sizeof(meta.label), "%s", running_label);
	return meta;
}

int cfg_numbered_file(const char *name, const char *prefix, __u64 *number, const char **suffix)
{
	size_t len = strlen(prefix);
	if (strncmp(name, prefix, len) || name[len] < '1' || name[len] > '9') return 0;
	char *end;
	errno = 0;
	*number = strtoull(name + len, &end, 10);
	*suffix = end;
	return !errno;
}

static int split_parent_base(const char *path, char parent[PATH_MAX], const char **base_out)
{
	if (!path || !*path) { errno = EINVAL; return -1; }
	const char *slash = strrchr(path, '/');
	const char *base = slash ? slash + 1 : path;
	if (!*base || !strcmp(base, ".") || !strcmp(base, "..")) { errno = EINVAL; return -1; }
	if (!slash) {
		strcpy(parent, ".");
	} else if (slash == path) {
		strcpy(parent, "/");
	} else {
		size_t plen = (size_t)(slash - path);
		while (plen > 1 && path[plen - 1] == '/') plen--;
		if (plen >= PATH_MAX) { errno = ENAMETOOLONG; return -1; }
		memcpy(parent, path, plen);
		parent[plen] = '\0';
	}
	if (base_out) *base_out = base;
	return 0;
}

/* Create parent directory if missing, fsync grandparent on mkdir, and return
 * an O_NOFOLLOW directory FD for the parent (A07-4, A07-5, A13-8). */
static int ensure_parent_dir_durable(const char *path, mode_t mode)
{
	char parent[PATH_MAX];
	if (split_parent_base(path, parent, NULL)) return -1;
	if (!strcmp(parent, ".") || !strcmp(parent, "/"))
		return open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);

	char grand[PATH_MAX];
	const char *pbase = NULL;
	if (split_parent_base(parent, grand, &pbase)) return -1;
	int gfd = open(grand, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (gfd < 0) return -1;
	if (!mkdirat(gfd, pbase, mode)) {
		if (fsync(gfd)) {
			int saved = errno;
			close(gfd);
			errno = saved;
			return -1;
		}
	} else if (errno != EEXIST) {
		int saved = errno;
		close(gfd);
		errno = saved;
		return -1;
	}
	int pfd = openat(gfd, pbase, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	int saved = errno;
	close(gfd);
	if (pfd < 0) errno = saved;
	return pfd;
}

static int random_temp_suffix(char suffix[7])
{
	static const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
	unsigned char rnd[6];
	size_t off = 0;
	while (off < sizeof(rnd)) {
		ssize_t n = getrandom(rnd + off, sizeof(rnd) - off, 0);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) { errno = EIO; return -1; }
		off += (size_t)n;
	}
	for (size_t i = 0; i < 6; i++)
		suffix[i] = alphabet[rnd[i] % (sizeof(alphabet) - 1)];
	suffix[6] = '\0';
	return 0;
}

/* Create a mode-0600 temporary file strictly inside an O_NOFOLLOW dirfd. */
static int create_temp_at(int dirfd, const char *base, char name_out[NAME_MAX + 1])
{
	for (int attempt = 0; attempt < 64; attempt++) {
		char suffix[7];
		if (random_temp_suffix(suffix)) return -1;
		if (snprintf(name_out, NAME_MAX + 1, "%s.tmp.%s", base, suffix) >= NAME_MAX + 1) {
			errno = ENAMETOOLONG;
			return -1;
		}
		int fd = openat(dirfd, name_out, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd >= 0) {
			if (fchmod(fd, 0600)) {
				int saved = errno;
				close(fd);
				(void)unlinkat(dirfd, name_out, 0);
				errno = saved;
				return -1;
			}
			return fd;
		}
		if (errno != EEXIST) return -1;
	}
	errno = EEXIST;
	return -1;
}

/* mkostemp opens O_RDWR. Read only flushed bytes without moving stdio's offset. */
static int flushed_record_crc(FILE *file, __u32 *result)
{
	if (fflush(file) || ferror(file)) return -1;
	struct stat st;
	int fd = fileno(file);
	if (fstat(fd, &st)) return -1;
	uLong crc = crc32(0L, Z_NULL, 0);
	unsigned char buf[8192];
	for (off_t offset = 0; offset < st.st_size;) {
		size_t count = st.st_size - offset < (off_t)sizeof(buf) ?
		               (size_t)(st.st_size - offset) : sizeof(buf);
		ssize_t n = pread(fd, buf, count, offset);
		if (n < 0 && errno == EINTR) continue;
		if (n <= 0) return -1;
		crc = crc32(crc, buf, (uInt)n);
		offset += n;
	}
	*result = (__u32)crc;
	return 0;
}

static int temporary_suffix(const char *suffix)
{
	return strlen(suffix) == 6 &&
	       strspn(suffix, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == 6;
}

static int is_acl_digest_suffix(const char *p, const char **after)
{
	if (strncmp(p, ".acl.", 5)) return 0;
	const char *h = p + 5;
	for (size_t i = 0; i < 16; i++) {
		char ch = h[i];
		if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return 0;
	}
	if (strncmp(h + 16, ".json", 5)) return 0;
	if (after) *after = h + 21;
	return 1;
}

static int abandoned_config_temp(const char *name, const char *base, int history)
{
	if (!history) {
		size_t len = strlen(base);
		if (strncmp(name, base, len)) return 0;
		const char *p = name + len;
		if (!strncmp(p, ".acl.json", 9)) p += 9;
		else (void)is_acl_digest_suffix(p, &p);
		return !strncmp(p, ".tmp.", 5) && temporary_suffix(p + 5);
	}
	if (strncmp(name, "rev-", 4) || name[4] < '1' || name[4] > '9') return 0;
	char *end;
	errno = 0;
	(void)strtoull(name + 4, &end, 10);
	if (errno || strncmp(end, ".conf", 5)) return 0;
	const char *p = end + 5;
	if (!strncmp(p, ".acl.json", 9)) p += 9;
	else (void)is_acl_digest_suffix(p, &p);
	return !strncmp(p, ".tmp.", 5) && temporary_suffix(p + 5);
}

static int configured_file(const struct stat *candidate, const char *const *paths, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		if (!paths[i] || !paths[i][0]) continue;
		struct stat st;
		if (stat(paths[i], &st)) {
			if (errno == ENOENT || errno == ENOTDIR) continue;
			return -1;
		}
		if (st.st_dev == candidate->st_dev && st.st_ino == candidate->st_ino) return 1;
	}
	return 0;
}

static int clean_config_temp_dir(int fd, const char *base, int history,
                                  const char *const *protected, size_t protected_count)
{
	DIR *dir = fdopendir(fd);
	if (!dir) { int saved = errno; close(fd); errno = saved; return -1; }
	int rc = 0, changed = 0, saved = 0;
	for (;;) {
		errno = 0;
		struct dirent *entry = readdir(dir);
		if (!entry) { if (errno) { rc = -1; saved = errno; } break; }
		if (!abandoned_config_temp(entry->d_name, base, history)) continue;
		struct stat st;
		if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
			if (errno == ENOENT) continue;
			rc = -1; saved = errno; break;
		}
		if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid()) continue;
		int keep = configured_file(&st, protected, protected_count);
		if (keep < 0) { rc = -1; saved = errno; break; }
		if (keep) continue;
		if (unlinkat(dirfd(dir), entry->d_name, 0)) {
			if (errno == ENOENT) continue;
			rc = -1; saved = errno; break;
		}
		changed = 1;
	}
	if (changed && fsync(dirfd(dir))) { rc = -1; saved = errno; }
	if (closedir(dir) && !rc) { rc = -1; saved = errno; }
	if (rc) errno = saved;
	return rc;
}

/* Only the process holding the configuration flock calls this, before any
 * writer starts. Match this store's mkostemp namespace and never follow links. */
static int clean_abandoned_config_temps(const char *const *protected, size_t protected_count)
{
	char parent[PATH_MAX], history[PATH_MAX];
	const char *base = NULL;
	if (split_parent_base(config_path, parent, &base)) return -1;
	int fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) return -1;
	if (snprintf(history, sizeof(history), "%s.history", base) >= (int)sizeof(history)) {
		close(fd); errno = ENAMETOOLONG; return -1;
	}
	int history_fd = openat(fd, history, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	int history_error = history_fd < 0 && errno != ENOENT && errno != ENOTDIR && errno != ELOOP ? errno : 0;
	int rc = clean_config_temp_dir(fd, base, 0, protected, protected_count);
	int saved = errno;
	if (history_fd >= 0 && clean_config_temp_dir(history_fd, base, 1, protected, protected_count)) { rc = -1; saved = errno; }
	if (history_error) { rc = -1; saved = history_error; }
	if (rc) errno = saved;
	return rc;
}

int claim_config_store(const char *const *protected, size_t protected_count)
{
	char path[PATH_MAX];
	if (snprintf(path, sizeof(path), "%s.lock", config_path) >= (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	int dirfd = ensure_parent_dir_durable(path, 0750);
	if (dirfd < 0) return -1;
	char parent[PATH_MAX];
	const char *base = NULL;
	if (split_parent_base(path, parent, &base)) {
		int saved = errno;
		close(dirfd);
		errno = saved;
		return -1;
	}
	int fd = openat(dirfd, base, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
	int saved = errno;
	close(dirfd);
	if (fd < 0) { errno = saved; return -1; }
	struct stat st;
	if (!fstat(fd, &st)) {
		/* A07-15: Enforce regular file, single link, owner == euid, and 0600 mode on lockfile. */
		if (!S_ISREG(st.st_mode)) {
			errno = EINVAL;
		} else if (st.st_uid != geteuid()) {
			errno = EPERM;
		} else if (st.st_nlink != 1) {
			errno = ELOOP;
		} else if ((st.st_mode & 07777) != 0600 && fchmod(fd, 0600)) {
			/* fchmod sets errno */
		} else if (!flock(fd, LOCK_EX | LOCK_NB)) {
			if (clean_abandoned_config_temps(protected, protected_count))
				perror("could not clean abandoned configuration temporaries");
			return fd;
		}
	}
	saved = errno;
	close(fd);
	errno = saved;
	return -1;
}

void sanitize_rev_label(const char *src, char *dst, size_t dst_sz)
{
	if (!dst_sz) return;
	dst[0] = '\0';
	if (!src) return;
	while (*src == ' ' || *src == '\t') src++;
	size_t w = 0;
	for (const unsigned char *p = (const unsigned char *)src; *p && w + 1 < dst_sz; p++) {
		if (*p < 0x20 || *p == 0x7f) continue;
		dst[w++] = (char)*p;
	}
	while (w > 0 && (dst[w - 1] == ' ' || dst[w - 1] == '\t')) w--;
	dst[w] = '\0';
}

static int acl_policy_nonempty(const struct lapis_acl_policy *pol)
{
	if (!pol) return 0;
	if (pol->non_strict_rfc9899_isid) return 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ACLS; i++)
		if (pol->acls[i].used) return 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_ATTACH; i++)
		if (pol->attaches[i].used) return 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SETS; i++)
		if (pol->pfx_sets[i].used || pol->pfx6_sets[i].used ||
		    pol->port_sets[i].used || pol->proto_sets[i].used ||
		    pol->ep_v4[i].used || pol->ep_v6[i].used || pol->aux[i].used)
			return 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_SCHEDULES; i++)
		if (pol->schedules[i].used) return 1;
	for (unsigned i = 0; i < LAPIS_ACL_MAX_FQDNS; i++)
		if (pol->fqdns[i].used) return 1;
	return 0;
}

/* Write and fsync an already-serialized ACL JSON buffer into a dirfd-anchored temporary file. */
static int write_acl_buf_temp_file(int dirfd, const char *acl_base, const char *buf, size_t n,
                                   char acl_tmp_base[NAME_MAX + 1])
{
	int fd = create_temp_at(dirfd, acl_base, acl_tmp_base);
	if (fd < 0) return -1;
	size_t off = 0;
	while (off < n) {
		ssize_t w = write(fd, buf + off, n - off);
		if (w < 0 && errno == EINTR) continue;
		if (w <= 0) {
			int saved = w < 0 ? errno : EIO;
			close(fd);
			(void)unlinkat(dirfd, acl_tmp_base, 0);
			errno = saved;
			return -1;
		}
		off += (size_t)w;
	}
	int fsrc = fsync(fd);
	int saved = errno;
	int clrc = close(fd);
	if (!fsrc && clrc) saved = errno;
	if (fsrc || clrc) {
		(void)unlinkat(dirfd, acl_tmp_base, 0);
		errno = saved ? saved : EIO;
		return -1;
	}
	return 0;
}

static void prune_obsolete_acl_digests(int dirfd, const char *base, const char *keep_base)
{
	int dup_fd = dup(dirfd);
	if (dup_fd < 0) return;
	DIR *dir = fdopendir(dup_fd);
	if (!dir) { close(dup_fd); return; }
	size_t blen = strlen(base);
	struct dirent *entry;
	while ((entry = readdir(dir))) {
		if (strncmp(entry->d_name, base, blen)) continue;
		const char *after = NULL;
		if (!is_acl_digest_suffix(entry->d_name + blen, &after) || *after) continue;
		if (keep_base && !strcmp(entry->d_name, keep_base)) continue;
		struct stat st;
		if (!fstatat(dirfd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISREG(st.st_mode))
			(void)unlinkat(dirfd, entry->d_name, 0);
	}
	closedir(dir);
}

int save_config_to_with_acl(const char *path, const struct lapis_cfg *c,
                            const struct ctl_svc *services,
                            const struct lapis_acl_policy *acl_pol,
                            __u64 rev, const struct rev_meta *meta)
{
	char parent[PATH_MAX];
	const char *base = NULL;
	if (split_parent_base(path, parent, &base)) return -1;

	/* Open parent dir with O_NOFOLLOW and fsync grandparent if created (A07-4, A07-5, A13-8). */
	int dirfd = ensure_parent_dir_durable(path, 0750);
	if (dirfd < 0) return -1;

	struct stat cst;
	if (!fstatat(dirfd, base, &cst, AT_SYMLINK_NOFOLLOW)) {
		if (!S_ISREG(cst.st_mode)) {
			close(dirfd);
			errno = S_ISLNK(cst.st_mode) ? ELOOP : EINVAL;
			return -1;
		}
	} else if (errno != ENOENT) {
		int saved = errno;
		close(dirfd);
		errno = saved;
		return -1;
	}

	char acl_path[PATH_MAX], acl_base[PATH_MAX];
	int acl_path_rc = acl_policy_path_for_config(path, acl_path, sizeof(acl_path));
	if (acl_path_rc) {
		close(dirfd);
		errno = -acl_path_rc;
		return -1;
	}
	if (snprintf(acl_base, sizeof(acl_base), "%s.acl.json", base) >= (int)sizeof(acl_base)) {
		close(dirfd);
		errno = ENAMETOOLONG;
		return -1;
	}
	struct stat ast;
	int acl_existed = 0;
	if (!fstatat(dirfd, acl_base, &ast, AT_SYMLINK_NOFOLLOW)) {
		if (!S_ISREG(ast.st_mode)) {
			close(dirfd);
			errno = S_ISLNK(ast.st_mode) ? ELOOP : EINVAL;
			return -1;
		}
		acl_existed = 1;
	} else if (errno != ENOENT) {
		int saved = errno;
		close(dirfd);
		errno = saved;
		return -1;
	}

	const struct lapis_acl_policy *pol = acl_pol ? acl_pol : &running_acl_policy;
	int acl_present = acl_policy_nonempty(pol);
	char *acl_buf = NULL;
	size_t acl_len = 0;
	char acl_sha256[65] = "";
	char acl_digest_base[PATH_MAX] = "";

	/* Phase 1 (D01/D02): Serialize ACL and publish immutable content-addressed ACL blob BEFORE
	 * writing or renaming .conf so a crash at any point yields one complete old or new generation. */
	if (acl_present) {
		acl_buf = malloc(LAPIS_ACL_JSON_MAX_BYTES);
		if (!acl_buf) {
			close(dirfd);
			errno = ENOMEM;
			return -1;
		}
		int n = acl_policy_to_json(pol, acl_buf, LAPIS_ACL_JSON_MAX_BYTES);
		if (n < 0) {
			free(acl_buf);
			close(dirfd);
			errno = -n;
			return -1;
		}
		acl_len = (size_t)n;
		cfg_sha256_hex(acl_buf, acl_len, acl_sha256);
		if (snprintf(acl_digest_base, sizeof(acl_digest_base), "%s.acl.%.16s.json", base, acl_sha256) >=
		    (int)sizeof(acl_digest_base)) {
			free(acl_buf);
			close(dirfd);
			errno = ENAMETOOLONG;
			return -1;
		}
		char digest_tmp[NAME_MAX + 1] = "";
		if (write_acl_buf_temp_file(dirfd, acl_digest_base, acl_buf, acl_len, digest_tmp)) {
			int saved = errno;
			free(acl_buf);
			close(dirfd);
			errno = saved ? saved : EIO;
			return -1;
		}
		if (renameat(dirfd, digest_tmp, dirfd, acl_digest_base) || fsync(dirfd)) {
			int saved = errno;
			(void)unlinkat(dirfd, digest_tmp, 0);
			free(acl_buf);
			close(dirfd);
			errno = saved ? saved : EIO;
			return -1;
		}
	}

	/* Phase 2: Write and fsync dirfd-anchored .conf.tmp.XXXXXX with bound ACL digest (CRC-protected). */
	char tmp_base[NAME_MAX + 1];
	int fd = create_temp_at(dirfd, base, tmp_base);
	if (fd < 0) {
		int saved = errno;
		free(acl_buf);
		close(dirfd);
		errno = saved;
		return -1;
	}
	FILE *f = fdopen(fd, "w");
	if (!f) {
		int saved = errno;
		close(fd);
		(void)unlinkat(dirfd, tmp_base, 0);
		free(acl_buf);
		close(dirfd);
		errno = saved;
		return -1;
	}
	fputs(CONFIG_RECORD_HEADER, f);
	fprintf(f, "version=%u\nmode=%s\nwindow_ms=%llu\n",
	        c->version, (c->flags & F_ENFORCE) ? "enforce" : "observe",
	        (unsigned long long)(c->window_ns / 1000000ULL));
	fprintf(f, "revision=%llu\n", (unsigned long long)rev);
	fprintf(f, "topology=%s\n", c->topology == TOPOLOGY_HOST ? "host" : "inline");
	fprintf(f, "acl_present=%d\n", acl_present ? 1 : 0);
	if (acl_present) {
		fprintf(f, "acl_bytes=%llu\nacl_sha256=%s\n",
		        (unsigned long long)acl_len, acl_sha256);
	}
	if (meta) {
		char clean_label[LAPIS_LABEL_MAX];
		sanitize_rev_label(meta->label, clean_label, sizeof(clean_label));
		fprintf(f, "parent_rev=%llu\n", (unsigned long long)meta->parent_rev);
		if (meta->bundle_gen)
			fprintf(f, "bundle_gen_id=%llu\n", (unsigned long long)meta->bundle_gen);
		if (meta->tree_id[0])
			fprintf(f, "tree_id=%s\n", meta->tree_id);
		if (clean_label[0])
			fprintf(f, "label=%s\n", clean_label);
	}
	if (daemon_boot_id[0])
		fprintf(f, "saved_boot_id=%s\n", daemon_boot_id);
	fprintf(f, "saved_mono_ns=%llu\n", (unsigned long long)mono_ns());
	fprintf(f, "challenge=%u\nudp_defdrop=%u\ndrop_unsup=%u\n",
	        !!(c->flags & F_CHALLENGE), !!(c->flags & F_UDP_DEFDROP),
	        !!(c->flags & F_DROP_UNSUP));
	fprintf(f, "strict_sockets=%u\nhost_dnat=%u\nipv6_guard=%u\nipv6_multicast=%u\n", !!(c->flags & F_STRICT_SOCKETS),
	        !!(c->flags & F_HOST_DNAT), !!(c->flags & F_IPV6_GUARD_L4), !!(c->flags & F_IPV6_MULTICAST));
	fprintf(f, "v5_mode=%s\nblind_egress=%u\nmacro_eval_mask=%u\nmacro_active_eng=%u\nrebaseline_seq=%u\n",
	        detection_mode_name(c->detection_mode), (unsigned)c->blind_egress,
	        (unsigned)c->macro_eval_mask, (unsigned)c->macro_active_eng, c->rebaseline_seq);
	fprintf(f, "v5_probation_ttl_s=%u\nv5_block_ttl_s=%u\nv5_ver_host_ttl_s=%u\n",
	        c->micro_probation_ttl_s, c->micro_block_ttl_s, c->micro_ver_host_ttl_s);
	fprintf(f, "ttl_ver_s=%u\nblock0_s=%u\nblockmax_s=%u\nprobation_s=%u\n",
	        c->ttl_ver_s, c->block0_s, c->blockmax_s, c->probation_s);
	fprintf(f, "flow_idle_s=%u\nsettle_ms=%llu\nescalate_windows=%u\nhh_mult=%u\n",
	        c->flow_idle_s, (unsigned long long)(c->settle_ns / 1000000ULL),
	        c->escalate_windows, c->hh_mult);
	fprintf(f, "overload=%u,%u\nmanagement=%u,%u,%u,%llu,%llu\n", c->cpu_overload_pps, c->sketch_factor,
	        c->mgmt.src, c->mgmt.dst, c->mgmt.port, (unsigned long long)c->mgmt.limit.T_ns,
	        (unsigned long long)c->mgmt.limit.tau_ns);
	for (__u32 i = 0; i < c->tcp_cps_count && i < LAPIS_TCP_CPS_RULES; i++) {
		const struct lapis_tcp_cps *rule = &c->tcp_cps[i];
		fprintf(f, "tcp_cps=%u,%u,%u,%u\n", rule->dst, rule->port, rule->rate, rule->burst);
	}
	for (int k = 0; k < C_N; k++) {
		fprintf(f, "floor_%d=%u\n", k, c->floor_pps[k]);
		fprintf(f, "hh_min_%d=%u\n", k, c->hh_min_pkts[k]);
		fprintf(f, "l3_rate_%d=%u\nl4_rate_%d=%u\nreserve_%d=%u\n",
		        k, c->l3_rate[k], k, c->l4_rate[k], k, c->reserve_rate[k]);
		fprintf(f, "l1v_%d=%llu,%llu\nl1u_%d=%llu,%llu\nl2_%d=%llu,%llu\n",
		        k, (unsigned long long)c->l1v[k].T_ns, (unsigned long long)c->l1v[k].tau_ns,
		        k, (unsigned long long)c->l1u[k].T_ns, (unsigned long long)c->l1u[k].tau_ns,
		        k, (unsigned long long)c->l2[k].T_ns, (unsigned long long)c->l2[k].tau_ns);
		fprintf(f, "l3_%d=%llu,%llu\nl4_%d=%llu,%llu\n",
		        k, (unsigned long long)c->l3[k].T_ns, (unsigned long long)c->l3[k].tau_ns,
		        k, (unsigned long long)c->l4[k].T_ns, (unsigned long long)c->l4[k].tau_ns);
	}
	fprintf(f, "arp_known=%llu,%llu\ndns_unm=%llu,%llu\n",
	        (unsigned long long)c->arp_known.T_ns, (unsigned long long)c->arp_known.tau_ns,
	        (unsigned long long)c->dns_unm.T_ns, (unsigned long long)c->dns_unm.tau_ns);
	fprintf(f, "icmp_err=%llu,%llu\nicmp_unpaired=%llu,%llu\nipv4_frag=%llu,%llu\nchal=%llu,%llu\nprobation_rl=%llu,%llu\n",
	        (unsigned long long)c->icmp_err.T_ns, (unsigned long long)c->icmp_err.tau_ns,
	        (unsigned long long)c->icmp_unpaired.T_ns, (unsigned long long)c->icmp_unpaired.tau_ns,
	        (unsigned long long)c->ipv4_frag.T_ns, (unsigned long long)c->ipv4_frag.tau_ns,
	        (unsigned long long)c->chal.T_ns, (unsigned long long)c->chal.tau_ns,
	        (unsigned long long)c->probation_rl.T_ns, (unsigned long long)c->probation_rl.tau_ns);
	fprintf(f, "l3_scale=%u,%u,%u\n",
	        c->l3_scale_pm[0], c->l3_scale_pm[1], c->l3_scale_pm[2]);
	fprintf(f, "protected_ip=%u\ngateway_ip=%u\noutside_net=%u\noutside_mask=%u\ninside_net=%u\ninside_mask=%u\n",
	        c->protected_ip, c->gateway_ip, c->outside_net, c->outside_mask,
	        c->inside_net, c->inside_mask);
	for (int i = 0; i < NBOGON_ALLOW; i++)
		fprintf(f, "allow_%d=%u,%u\n", i, c->allow_net[i], c->allow_mask[i]);
	for (int i = 0; i < NREFL; i++)
		fprintf(f, "refl_port_%d=%u\n", i, c->refl_port[i]);
	for (unsigned i = 0; i < c->acl_count && i < LAPIS_ACL_MAX; i++) {
		char rule[160];
		format_acl(&c->acl[i], rule, sizeof(rule));
		fprintf(f, "acl=%s\n", rule);
	}
	/* Persist the services that are actually running, not the candidate (RFC 8342 running store). */
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++) {
		if (!services[i].used) continue;
		const struct svc_key *k = &services[i].key;
		const struct svc_ent *e = &services[i].ent;
		fprintf(f, "svc_%d=%u,%u,%u,%u\n", i, k->ip, k->port, (unsigned)k->proto, e->role);
	}
	__u32 crc;
	int rc = flushed_record_crc(f, &crc);
	if (!rc) rc = fprintf(f, CONFIG_RECORD_TRAILER "%08x\n", crc) < 0 || fflush(f) || ferror(f);
	if (!rc) rc = fsync(fileno(f));
	int saved = errno;
	if (fclose(f) && !rc) { rc = -1; saved = errno; }
	if (rc) {
		(void)unlinkat(dirfd, tmp_base, 0);
		free(acl_buf);
		close(dirfd);
		errno = saved ? saved : EIO;
		return -1;
	}

	/* Phase 3: Single atomic commit point — renameat .conf into place and fsync parent dir.
	 * The immutable content-addressed ACL blob is already durable on disk when acl_present=1. */
	if (renameat(dirfd, tmp_base, dirfd, base)) {
		saved = errno;
		(void)unlinkat(dirfd, tmp_base, 0);
		free(acl_buf);
		close(dirfd);
		errno = saved;
		return -1;
	}
	if (fsync(dirfd)) {
		saved = errno;
		free(acl_buf);
		close(dirfd);
		errno = saved;
		return -1;
	}

	/* Phase 4: Update human/tool compatibility mirror <base>.acl.json and prune old digest blobs. */
	if (acl_present) {
		char acl_tmp_base[NAME_MAX + 1] = "";
		if (!write_acl_buf_temp_file(dirfd, acl_base, acl_buf, acl_len, acl_tmp_base)) {
			if (renameat(dirfd, acl_tmp_base, dirfd, acl_base))
				(void)unlinkat(dirfd, acl_tmp_base, 0);
		}
		prune_obsolete_acl_digests(dirfd, base, acl_digest_base);
		(void)fsync(dirfd);
	} else {
		if (acl_existed) (void)unlinkat(dirfd, acl_base, 0);
		prune_obsolete_acl_digests(dirfd, base, NULL);
		(void)fsync(dirfd);
	}
	free(acl_buf);
	close(dirfd);
	return 0;
}

int save_config_to(const char *path, const struct lapis_cfg *c,
                   const struct ctl_svc *services, __u64 rev,
                   const struct rev_meta *meta)
{
	return save_config_to_with_acl(path, c, services, &running_acl_policy, rev, meta);
}

int save_config(const struct lapis_cfg *c, const struct ctl_svc *services)
{
	struct rev_meta meta = {
		.rev = revision,
		.parent_rev = running_parent_rev, .bundle_gen = bundle_gen,
	};
	snprintf(meta.tree_id, sizeof(meta.tree_id), "%s", running_tree_id[0] ? running_tree_id : "1");
	snprintf(meta.label, sizeof(meta.label), "%s", running_label);
	return save_config_to(config_path, c, services, revision, &meta);
}

static FILE *open_record(int dir, const char *path, struct stat *info)
{
	int fd;
	if (dir == AT_FDCWD && strchr(path, '/')) {
		char parent[PATH_MAX];
		const char *base = NULL;
		if (split_parent_base(path, parent, &base)) return NULL;
		int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
		if (pfd < 0) return NULL;
		fd = openat(pfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		int saved_open = errno;
		close(pfd);
		if (fd < 0) { errno = saved_open; return NULL; }
	} else {
		fd = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0) return NULL;
	}
	struct stat st;
	int saved;
	if (fstat(fd, &st)) goto fail;
	if (!S_ISREG(st.st_mode)) {
		errno = EINVAL;
		goto fail;
	}
	FILE *file = fdopen(fd, "r");
	if (!file) goto fail;
	if (info) *info = st;
	return file;

fail:
	saved = errno;
	close(fd);
	errno = saved;
	return NULL;
}

static int read_config_line(FILE *file, char *line, size_t size)
{
	size_t used = 0;
	int ch;
	while ((ch = fgetc(file)) != EOF && ch != '\n') {
		if (!ch || used + 1 == size) return -EINVAL;
		line[used++] = (char)ch;
	}
	if (ch == EOF) {
		if (ferror(file)) return -EIO;
		if (!used) return 0;
	}
	if (used && line[used - 1] == '\r') used--;
	line[used] = '\0';
	return 1;
}

int cfg_read_config_record(FILE *file, char *line, size_t size, char **key, char **value)
{
	int rc;
	while ((rc = read_config_line(file, line, size)) > 0) {
		*key = line + strspn(line, " \t");
		if (!**key || **key == '#') continue;
		char *separator = strchr(*key, '=');
		if (!separator || separator == *key) return -EINVAL;
		*value = separator + 1;
		while (separator > *key && (separator[-1] == ' ' || separator[-1] == '\t')) separator--;
		*separator = '\0';
		return strpbrk(*key, " \t\r") ? -EINVAL : 1;
	}
	return rc;
}

/* Parse the exact bytes whose checksum was checked, including for GC references.
 * Reject silent downgrade from framed CRC32 v2 records to unframed legacy records
 * unless explicitly opted in via cfg_set_allow_legacy_config() / env (A13-8). */
FILE *cfg_open_config_record(int dir, const char *path, char **storage, struct stat *info)
{
	*storage = NULL;
	struct stat st;
	FILE *disk = open_record(dir, path, &st);
	if (!disk) return NULL;
	if (st.st_size <= 0 || st.st_size > CONFIG_RECORD_MAX) {
		fclose(disk);
		errno = EINVAL;
		return NULL;
	}
	size_t len = (size_t)st.st_size;
	char *bytes = malloc(len + 1);
	if (!bytes) { int saved = errno; fclose(disk); errno = saved ? saved : ENOMEM; return NULL; }
	int rc = fread(bytes, 1, len, disk) != len || fgetc(disk) != EOF || ferror(disk);
	if (fclose(disk)) rc = -1;
	if (rc || memchr(bytes, '\0', len)) goto invalid;
	bytes[len] = '\0';
	size_t start = 0, end = len;
	const size_t header = sizeof(CONFIG_RECORD_HEADER) - 1;
	if (len >= header && !memcmp(bytes, CONFIG_RECORD_HEADER, header)) {
		const size_t trailer = sizeof(CONFIG_RECORD_TRAILER) - 1 + 8 + 1;
		if (len < header + trailer || bytes[len - 1] != '\n') goto invalid;
		end = len - trailer;
		if (!end || bytes[end - 1] != '\n' ||
		    memcmp(bytes + end, CONFIG_RECORD_TRAILER, sizeof(CONFIG_RECORD_TRAILER) - 1)) goto invalid;
		__u32 expected = 0;
		for (size_t i = end + sizeof(CONFIG_RECORD_TRAILER) - 1; i < len - 1; i++) {
			unsigned char ch = (unsigned char)bytes[i];
			unsigned digit;
			if (ch >= '0' && ch <= '9') digit = ch - '0';
			else if (ch >= 'a' && ch <= 'f') digit = ch - 'a' + 10;
			else goto invalid;
			expected = (expected << 4) | digit;
		}
		if ((__u32)crc32(crc32(0L, Z_NULL, 0), (const Bytef *)bytes, (uInt)end) != expected) goto invalid;
		start = header;
	} else if (!legacy_config_allowed()) {
		goto invalid;
	}
	FILE *memory = fmemopen(bytes + start, end - start, "r");
	if (!memory) { free(bytes); return NULL; }
	*storage = bytes;
	if (info) *info = st;
	return memory;
invalid:
	free(bytes);
	errno = EINVAL;
	return NULL;
}

static int config_u64_fields(char *value, __u64 *fields, size_t count, __u64 max)
{
	for (size_t i = 0; i < count; i++)
		if (parse_u64_decimal(strsep(&value, ","), 0, max, &fields[i])) return -EINVAL;
	return value ? -EINVAL : 0;
}

static int config_field(struct lapis_cfg *c, struct ctl_svc *services, __u64 *rev,
                        struct rev_meta *meta, const char *key, char *value)
{
	if (!strcmp(key, "storage_format") || !strcmp(key, "record_crc32")) return -EINVAL;
	const struct { const char *name; __u32 flag; } flags[] = {
		{"challenge", F_CHALLENGE}, {"udp_defdrop", F_UDP_DEFDROP}, {"drop_unsup", F_DROP_UNSUP},
		{"strict_sockets", F_STRICT_SOCKETS}, {"host_dnat", F_HOST_DNAT},
		{"ipv6_guard", F_IPV6_GUARD_L4}, {"ipv6_multicast", F_IPV6_MULTICAST},
	};
	for (size_t i = 0; i < sizeof(flags) / sizeof(*flags); i++) {
		if (strcmp(key, flags[i].name)) continue;
		if (strcmp(value, "0") && strcmp(value, "1")) return -EINVAL;
		c->flags = value[0] == '1' ? c->flags | flags[i].flag : c->flags & ~flags[i].flag;
		return 0;
	}
	const struct { const char *name; __u32 *field; } unsigned_fields[] = {
		{"ttl_ver_s", &c->ttl_ver_s}, {"block0_s", &c->block0_s}, {"blockmax_s", &c->blockmax_s},
		{"probation_s", &c->probation_s}, {"flow_idle_s", &c->flow_idle_s},
		{"escalate_windows", &c->escalate_windows}, {"hh_mult", &c->hh_mult},
		{"protected_ip", &c->protected_ip}, {"gateway_ip", &c->gateway_ip},
		{"outside_net", &c->outside_net}, {"outside_mask", &c->outside_mask},
		{"inside_net", &c->inside_net}, {"inside_mask", &c->inside_mask},
		{"rebaseline_seq", &c->rebaseline_seq},
		{"v5_probation_ttl_s", &c->micro_probation_ttl_s},
		{"v5_block_ttl_s", &c->micro_block_ttl_s},
		{"v5_ver_host_ttl_s", &c->micro_ver_host_ttl_s},
	};
	for (size_t i = 0; i < sizeof(unsigned_fields) / sizeof(*unsigned_fields); i++)
		if (!strcmp(key, unsigned_fields[i].name))
			return parse_u32_decimal(value, 0, UINT32_MAX, unsigned_fields[i].field);

	const struct { const char *prefix; __u32 *fields; __u32 count; } u32_arrays[] = {
		{"floor_", c->floor_pps, C_N}, {"hh_min_", c->hh_min_pkts, C_N},
		{"l3_rate_", c->l3_rate, C_N}, {"l4_rate_", c->l4_rate, C_N},
		{"reserve_", c->reserve_rate, C_N}, {"refl_port_", c->refl_port, NREFL},
	};
	for (size_t i = 0; i < sizeof(u32_arrays) / sizeof(*u32_arrays); i++) {
		size_t prefix = strlen(u32_arrays[i].prefix);
		if (strncmp(key, u32_arrays[i].prefix, prefix)) continue;
		__u32 index;
		if (parse_u32_decimal(key + prefix, 0, u32_arrays[i].count - 1, &index)) return -EINVAL;
		return parse_u32_decimal(value, 0, UINT32_MAX, &u32_arrays[i].fields[index]);
	}

	const struct { const char *name; struct gcra_p *limit; } gcra_fields[] = {
		{"arp_known", &c->arp_known}, {"dns_unm", &c->dns_unm}, {"icmp_err", &c->icmp_err},
		{"icmp_unpaired", &c->icmp_unpaired}, {"ipv4_frag", &c->ipv4_frag},
		{"chal", &c->chal}, {"probation_rl", &c->probation_rl},
	};
	for (size_t i = 0; i < sizeof(gcra_fields) / sizeof(*gcra_fields); i++) {
		if (strcmp(key, gcra_fields[i].name)) continue;
		__u64 fields[2];
		if (config_u64_fields(value, fields, 2, UINT64_MAX)) return -EINVAL;
		*gcra_fields[i].limit = (struct gcra_p){.T_ns = fields[0], .tau_ns = fields[1]};
		return 0;
	}
	if (!strcmp(key, "l3_scale")) {
		__u64 fields[M_N];
		if (config_u64_fields(value, fields, M_N, UINT16_MAX)) return -EINVAL;
		for (unsigned i = 0; i < M_N; i++) c->l3_scale_pm[i] = (__u16)fields[i];
		return 0;
	}
	const struct { const char *prefix; struct gcra_p *limits; } gcra_arrays[] = {
		{"l1v_", c->l1v}, {"l1u_", c->l1u}, {"l2_", c->l2}, {"l3_", c->l3}, {"l4_", c->l4},
	};
	for (size_t i = 0; i < sizeof(gcra_arrays) / sizeof(*gcra_arrays); i++) {
		size_t prefix = strlen(gcra_arrays[i].prefix);
		if (strncmp(key, gcra_arrays[i].prefix, prefix)) continue;
		__u32 index;
		__u64 fields[2];
		if (parse_u32_decimal(key + prefix, 0, C_N - 1, &index) ||
		    config_u64_fields(value, fields, 2, UINT64_MAX)) return -EINVAL;
		gcra_arrays[i].limits[index] = (struct gcra_p){.T_ns = fields[0], .tau_ns = fields[1]};
		return 0;
	}

	if (!strcmp(key, "acl")) {
		if (c->acl_count >= LAPIS_ACL_MAX || parse_acl(value, &c->acl[c->acl_count], NULL)) return -EINVAL;
		c->acl_count++;
	} else if (!strcmp(key, "version")) {
		__u32 version;
		if (parse_u32_decimal(value, 0, UINT32_MAX, &version) || version != LAPIS_SCHEMA_VERSION) return -EINVAL;
	} else if (!strcmp(key, "revision")) {
		return parse_u64_decimal(value, 0, UINT64_MAX, rev);
	} else if (!strcmp(key, "bundle_gen_id")) {
		return parse_u64_decimal(value, 1, LAPIS_GEN_MAX, &meta->bundle_gen);
	} else if (!strcmp(key, "parent_rev")) {
		return parse_u64_decimal(value, 0, UINT64_MAX, &meta->parent_rev);
	} else if (!strcmp(key, "tree_id")) {
		size_t tlen = strlen(value);
		if (!tlen || tlen >= sizeof(meta->tree_id)) return -EINVAL;
		for (size_t i = 0; i < tlen; i++) {
			char ch = value[i];
			if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') ||
			      (ch >= 'A' && ch <= 'Z') || ch == '.' || ch == '_' || ch == '-'))
				return -EINVAL;
		}
		memcpy(meta->tree_id, value, tlen + 1);
	} else if (!strcmp(key, "label")) {
		sanitize_rev_label(value, meta->label, sizeof(meta->label));
	} else if (!strcmp(key, "saved_boot_id")) {
		size_t blen = strlen(value);
		if (!blen || blen >= sizeof(meta->saved_boot_id)) return -EINVAL;
		memcpy(meta->saved_boot_id, value, blen + 1);
		if (daemon_boot_id[0] && strcmp(meta->saved_boot_id, daemon_boot_id) != 0)
			meta->saved_mono_ns = 0;
	} else if (!strcmp(key, "acl_present")) {
		if (strcmp(value, "0") && strcmp(value, "1")) return -EINVAL;
		meta->acl_bound = 1;
		meta->acl_present = value[0] == '1';
	} else if (!strcmp(key, "acl_bytes")) {
		if (parse_u64_decimal(value, 1, LAPIS_ACL_JSON_MAX_BYTES, &meta->acl_bytes)) return -EINVAL;
	} else if (!strcmp(key, "acl_sha256")) {
		if (!is_lower_hex_str(value, 64)) return -EINVAL;
		memcpy(meta->acl_sha256, value, 65);
	} else if (!strcmp(key, "saved_mono_ns")) {
		__u64 v = 0;
		if (parse_u64_decimal(value, 0, UINT64_MAX, &v)) return -EINVAL;
		/* Discard monotonic timestamp if paired boot_id belongs to a prior boot. */
		if (!meta->saved_boot_id[0] || !daemon_boot_id[0] || !strcmp(meta->saved_boot_id, daemon_boot_id))
			meta->saved_mono_ns = v;
		else
			meta->saved_mono_ns = 0;
	} else if (!strcmp(key, "topology")) {
		if (!strcmp(value, "host")) c->topology = TOPOLOGY_HOST;
		else if (!strcmp(value, "inline")) c->topology = TOPOLOGY_INLINE;
		else return -EINVAL;
	} else if (!strcmp(key, "mode")) {
		if (!strcmp(value, "enforce")) c->flags |= F_ENFORCE;
		else if (!strcmp(value, "observe")) c->flags &= ~F_ENFORCE;
		else return -EINVAL;
		snprintf(meta->mode, sizeof(meta->mode), "%.15s", value);
	} else if (!strcmp(key, "v5_mode")) {
		if (parse_detection_mode(value, &c->detection_mode)) return -EINVAL;
	} else if (!strcmp(key, "blind_egress")) {
		__u32 v;
		if (parse_u32_decimal(value, 0, 1, &v)) return -EINVAL;
		c->blind_egress = (__u8)v;
	} else if (!strcmp(key, "macro_eval_mask")) {
		__u32 v;
		if (parse_u32_decimal(value, 0, MACRO_EVAL_MASK_ALL, &v)) return -EINVAL;
		c->macro_eval_mask = (__u8)v;
	} else if (!strcmp(key, "macro_active_eng")) {
		__u32 v;
		if (parse_u32_decimal(value, 0, MACRO_ENG_N - 1, &v)) return -EINVAL;
		c->macro_active_eng = (__u8)v;
	} else if (!strcmp(key, "window_ms")) {
		__u64 ms;
		if (parse_u64_decimal(value, 100, 60000, &ms)) return -EINVAL;
		c->window_ns = ms * 1000000ULL;
		c->recip_sub = (16ULL << 32) / c->window_ns;
	} else if (!strcmp(key, "settle_ms")) {
		__u64 ms;
		if (parse_u64_decimal(value, 0, UINT64_MAX / 1000000ULL, &ms)) return -EINVAL;
		c->settle_ns = ms * 1000000ULL;
	} else if (!strcmp(key, "overload")) {
		__u64 fields[2];
		if (config_u64_fields(value, fields, 2, UINT32_MAX) ||
		    !cfg_overload_valid((__u32)fields[0], (__u32)fields[1])) return -EINVAL;
		c->cpu_overload_pps = (__u32)fields[0];
		c->sketch_factor = (__u32)fields[1];
	} else if (!strcmp(key, "management")) {
		__u64 fields[5];
		if (config_u64_fields(value, fields, 5, UINT64_MAX) ||
		    fields[0] > UINT32_MAX || fields[1] > UINT32_MAX || fields[2] > UINT32_MAX) return -EINVAL;
		c->mgmt = (struct lapis_mgmt){
			.src = (__u32)fields[0], .dst = (__u32)fields[1], .port = (__u32)fields[2],
			.limit = {.T_ns = fields[3], .tau_ns = fields[4]},
		};
	} else if (!strcmp(key, "tcp_cps")) {
		__u64 fields[4];
		if (config_u64_fields(value, fields, 4, UINT32_MAX) || !fields[2]) return -EINVAL;
		__u32 dst = (__u32)fields[0], port = (__u32)fields[1];
		if (lapis_cps_index(c, lapis_cps_key(dst, port)) >= 0 ||
		    cfg_set_tcp_cps(c, dst, port, (__u32)fields[2], (__u32)fields[3])) return -EINVAL;
	} else if (!strncmp(key, "allow_", 6)) {
		__u32 index;
		__u64 fields[2];
		if (parse_u32_decimal(key + 6, 0, NBOGON_ALLOW - 1, &index) ||
		    config_u64_fields(value, fields, 2, UINT32_MAX)) return -EINVAL;
		c->allow_net[index] = (__u32)fields[0];
		c->allow_mask[index] = (__u32)fields[1];
	} else if (!strncmp(key, "svc_", 4)) {
		__u32 index;
		__u64 fields[4];
		if (parse_u32_decimal(key + 4, 0, LAPIS_CTL_MAX_SERVICES - 1, &index) ||
		    config_u64_fields(value, fields, 4, UINT32_MAX) ||
		    fields[1] > UINT16_MAX || fields[2] > UINT8_MAX ||
		    !fields[3] || (fields[3] & ~(SVC_SERVER | SVC_CLIENT | SVC_ONE_WAY))) return -EINVAL;
		struct svc_key sk = {.ip = (__u32)fields[0], .port = (__u16)fields[1], .proto = (__u8)fields[2]};
		/* A07-13: Reject duplicate svc_<index> slots and duplicate service keys. */
		if (services[index].used || has_service(services, &sk)) return -EINVAL;
		services[index] = (struct ctl_svc){
			.used = 1, .key = sk,
			.ent = {.role = (__u32)fields[3]},
		};
	}
	return 0;
}

int load_config_file(const char *path, struct lapis_cfg *c, struct ctl_svc *services,
                     __u64 *rev_out, struct rev_meta *meta_out, int *present)
{
	if (present) *present = 0;
	char *storage;
	FILE *file = cfg_open_config_record(AT_FDCWD, path, &storage, NULL);
	if (!file) return errno == ENOENT ? 0 : -1;

	/* A07-13: Reset variable/list fields and services completely before parsing. */
	struct lapis_cfg cfg = *c;
	struct ctl_svc loaded_services[LAPIS_CTL_MAX_SERVICES];
	memset(loaded_services, 0, sizeof(loaded_services));
	__u64 rev = *rev_out;
	struct rev_meta meta;
	memset(&meta, 0, sizeof(meta));
	snprintf(meta.mode, sizeof(meta.mode), "%s", "observe");
	/* Options omitted by older profiles restore as disabled. */
	cfg.cpu_overload_pps = cfg.sketch_factor = 0;
	cfg.mgmt = (struct lapis_mgmt){};
	cfg.tcp_cps_count = 0;
	memset(cfg.tcp_cps, 0, sizeof(cfg.tcp_cps));
	cfg.acl_count = 0;
	memset(cfg.acl, 0, sizeof(cfg.acl));
	cfg.service_count = 0;
	memset(cfg.services, 0, sizeof(cfg.services));

	char line[LAPIS_CTL_MAX_LINE], *key, *value;
	int rc;
	unsigned required = 0;
	while ((rc = cfg_read_config_record(file, line, sizeof(line), &key, &value)) > 0) {
		const char *core[] = {"version", "mode", "window_ms", "revision"};
		for (unsigned i = 0; i < sizeof(core) / sizeof(*core); i++) {
			if (strcmp(key, core[i])) continue;
			if (required & (1U << i)) { rc = -EINVAL; break; }
			required |= 1U << i;
		}
		if (rc < 0) break;
		rc = config_field(&cfg, loaded_services, &rev, &meta, key, value);
		if (rc) break;
	}
	int closed = fclose(file);
	free(storage);
	if (closed || rc < 0 || required != 15) return -1;
	if (meta.acl_bound) {
		if (meta.acl_present && (!meta.acl_bytes || !meta.acl_sha256[0])) return -1;
		if (!meta.acl_present && (meta.acl_bytes || meta.acl_sha256[0])) return -1;
	} else if (meta.acl_bytes || meta.acl_sha256[0]) {
		return -1;
	}

	meta.rev = rev;
	if (!meta.tree_id[0])
		snprintf(meta.tree_id, sizeof(meta.tree_id), "%llu", (unsigned long long)(rev ? rev : 1));
	*c = cfg;
	memcpy(services, loaded_services, sizeof(loaded_services));
	*rev_out = rev;
	if (meta_out) *meta_out = meta;
	if (present) *present = 1;
	return 0;
}

static int read_verified_acl_candidate(const char *path, __u64 expected_bytes,
                                       const char expected_sha256[65],
                                       struct lapis_acl_policy *out,
                                       int *found_out, char *err, size_t err_sz)
{
	if (found_out) *found_out = 0;
	char parent[PATH_MAX];
	const char *base = NULL;
	if (split_parent_base(path, parent, &base)) return -EINVAL;
	int dirfd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dirfd < 0) return errno == ENOENT ? 0 : -errno;
	int fd = openat(dirfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	int saved_open = errno;
	close(dirfd);
	if (fd < 0) return saved_open == ENOENT ? 0 : -saved_open;

	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
		close(fd);
		if (err && err_sz) snprintf(err, err_sz, "bound ACL file is not a regular file");
		return -EINVAL;
	}
	if (st.st_size < 0 || (size_t)st.st_size > LAPIS_ACL_JSON_MAX_BYTES) {
		close(fd);
		if (err && err_sz) snprintf(err, err_sz, "bound ACL file exceeds 2 MiB limit");
		return -EFBIG;
	}
	size_t cap = (size_t)st.st_size;
	char *buf = malloc(cap + 1);
	if (!buf) { close(fd); return -ENOMEM; }
	size_t got = 0;
	while (got < cap) {
		ssize_t r = read(fd, buf + got, cap - got);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) break;
		got += (size_t)r;
	}
	char extra;
	ssize_t eof_r;
	do eof_r = read(fd, &extra, 1); while (eof_r < 0 && errno == EINTR);
	close(fd);
	if (got != cap || eof_r != 0 || got != expected_bytes) {
		free(buf);
		if (err && err_sz) snprintf(err, err_sz, "bound ACL file size mismatch");
		return -EINVAL;
	}
	if (memchr(buf, '\0', got)) {
		free(buf);
		if (err && err_sz) snprintf(err, err_sz, "bound ACL file contains embedded NUL");
		return -EINVAL;
	}
	buf[got] = '\0';
	char actual_sha[65];
	cfg_sha256_hex(buf, got, actual_sha);
	if (strcmp(actual_sha, expected_sha256) != 0) {
		free(buf);
		if (err && err_sz) snprintf(err, err_sz, "bound ACL SHA-256 mismatch (torn or swapped generation)");
		return -EINVAL;
	}
	int rc = acl_policy_from_json(buf, got, out, err, err_sz);
	free(buf);
	if (!rc && found_out) *found_out = 1;
	return rc;
}

int cfg_load_bound_acl_policy(const char *conf_path, const struct rev_meta *meta,
                              struct lapis_acl_policy *out, int *present,
                              char *err, size_t err_sz)
{
	if (present) *present = 0;
	if (!conf_path || !conf_path[0] || !out) return -EINVAL;
	acl_policy_init(out);

	char acl_path[PATH_MAX];
	int prc = acl_policy_path_for_config(conf_path, acl_path, sizeof(acl_path));
	if (prc) return prc;

	if (!meta || !meta->acl_bound) {
		/* Backward-compatible path for legacy unbound config files without acl_present. */
		return acl_policy_load_file_checked(acl_path, 0, out, present, err, err_sz);
	}

	if (!meta->acl_present) {
		/* Config explicitly bound to empty ACL. Still fail closed if <conf>.acl.json exists
		 * and is corrupt/unparseable; otherwise enforce empty policy cleanly. */
		struct lapis_acl_policy *tmp = calloc(1, sizeof(*tmp));
		if (!tmp) return -ENOMEM;
		int tmp_present = 0;
		int lrc = acl_policy_load_file_checked(acl_path, 0, tmp, &tmp_present, err, err_sz);
		free(tmp);
		if (lrc) return lrc;
		acl_policy_init(out);
		return 0;
	}

	/* Config explicitly bound to a non-empty ACL: verify immutable digest blob first,
	 * then fall back to <conf>.acl.json (still enforcing exact byte length + SHA-256). */
	char digest_path[PATH_MAX];
	if (snprintf(digest_path, sizeof(digest_path), "%s.acl.%.16s.json", conf_path, meta->acl_sha256) >=
	    (int)sizeof(digest_path))
		return -ENAMETOOLONG;

	int found = 0;
	int drc = read_verified_acl_candidate(digest_path, meta->acl_bytes, meta->acl_sha256,
	                                      out, &found, err, err_sz);
	if (drc == 0 && found) {
		if (present) *present = 1;
		return 0;
	}
	int mrc = read_verified_acl_candidate(acl_path, meta->acl_bytes, meta->acl_sha256,
	                                      out, &found, err, err_sz);
	if (mrc == 0 && found) {
		if (present) *present = 1;
		return 0;
	}
	if (err && err_sz && !err[0])
		snprintf(err, err_sz, "missing or mismatched bound ACL policy for generation digest %.16s",
		         meta->acl_sha256);
	return drc ? drc : (mrc ? mrc : -ENOENT);
}

int load_config_with_meta(struct lapis_cfg *c, struct rev_meta *meta_out, int *present)
{
	struct rev_meta meta;
	memset(&meta, 0, sizeof(meta));
	int found = 0;
	int rc = load_config_file(config_path, c, candidate_services, &revision, &meta, &found);
	if (present) *present = found;
	if (!rc && found) {
		if (!revision) revision = 1;
		running_parent_rev = meta.parent_rev;
		bundle_gen = rollback_gen = meta.bundle_gen;
		candidate_base_rev = revision;
		rollback_rev = revision;
		rollback_parent_rev = meta.parent_rev;
		snprintf(running_tree_id, sizeof(running_tree_id), "%s",
		         meta.tree_id[0] ? meta.tree_id : "1");
		snprintf(rollback_tree_id, sizeof(rollback_tree_id), "%s", running_tree_id);
		snprintf(running_label, sizeof(running_label), "%s", meta.label);
		snprintf(rollback_label, sizeof(rollback_label), "%s", meta.label);
		candidate_label[0] = '\0';
		trial_history = HISTORY_SAVE;
		if (meta_out) *meta_out = meta;
	}
	return rc;
}

int load_config(struct lapis_cfg *c, int *present)
{
	return load_config_with_meta(c, NULL, present);
}

struct ctl_svc *find_service(struct ctl_svc *services, const struct svc_key *key)
{
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++)
		if (services[i].used && services[i].key.ip == key->ip &&
		    services[i].key.port == key->port && services[i].key.proto == key->proto)
			return &services[i];
	return NULL;
}

int has_service(const struct ctl_svc *services, const struct svc_key *key)
{
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++)
		if (services[i].used && services[i].key.ip == key->ip &&
		    services[i].key.port == key->port && services[i].key.proto == key->proto)
			return 1;
	return 0;
}

int set_service(struct ctl_svc *services, const struct svc_key *key, __u32 role)
{
	struct ctl_svc *existing = find_service(services, key);
	if (existing) { existing->ent.role = role; return 0; }
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++) if (!services[i].used) {
		services[i].used = 1; services[i].key = *key; services[i].ent = (struct svc_ent){.role = role}; return 0;
	}
	return -1;
}

int delete_service(struct ctl_svc *services, const struct svc_key *key)
{
	struct ctl_svc *existing = find_service(services, key);
	if (!existing) return -1;
	memset(existing, 0, sizeof(*existing));
	return 0;
}

/* Compare against the kernel map, including after interrupted publication
 * or reuse of a pinned map. Leave unchanged keys present throughout. */
int reconcile_services(const struct ctl_svc *services)
{
	struct svc_key keys[LAPIS_CTL_MAX_SERVICES], key;
	size_t count = 0;
	while (!bpf_map_get_next_key(svc_fd, count ? &keys[count - 1] : NULL, &key)) {
		if (count == LAPIS_CTL_MAX_SERVICES) return -1;
		keys[count++] = key;
	}
	if (errno != ENOENT) return -1;

	for (size_t i = 0; i < count; i++)
		if (!has_service(services, &keys[i]) &&
		    bpf_map_delete_elem(svc_fd, &keys[i]) && errno != ENOENT)
			return -1;
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++)
		if (services[i].used &&
		    bpf_map_update_elem(svc_fd, &services[i].key, &services[i].ent, BPF_ANY))
			return -1;
	return 0;
}

void restore_running_services(void)
{
	if (reconcile_services(running_services)) {
		control_fault = 1;
		audit("service-policy-recovery", "map-update-failed");
	}
}

#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/membarrier.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <zlib.h>
#include "cfg_store.h"
#include "acl_blocks.h"
#include "lapis_bundle.h"
#include "local_scope.h"
#include "netif_xdp.h"

#define CONFIG_RECORD_MAX (1024U * 1024U)
#define CONFIG_RECORD_HEADER "storage_format=2\n"
#define CONFIG_RECORD_TRAILER "record_crc32="

/* Last completed file transaction; retry start does not erase its failure.
 * Workers publish errno only. The main loop formats operator-facing status. */
static _Atomic int persistence_errno;

int config_persistence_errno(void) { return atomic_load(&persistence_errno); }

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

/* mkstemp opens O_RDWR. Read only flushed bytes without moving stdio's offset. */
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

static int abandoned_config_temp(const char *name, const char *base, int history)
{
	if (!history) {
		size_t len = strlen(base);
		return !strncmp(name, base, len) && !strncmp(name + len, ".tmp.", 5) &&
		       temporary_suffix(name + len + 5);
	}
	if (strncmp(name, "rev-", 4) || name[4] < '1' || name[4] > '9') return 0;
	char *end;
	errno = 0;
	(void)strtoull(name + 4, &end, 10);
	return !errno && !strncmp(end, ".conf.tmp.", 10) && temporary_suffix(end + 10);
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
 * writer starts. Match this store's mkstemp namespace and never follow links. */
static int clean_abandoned_config_temps(const char *const *protected, size_t protected_count)
{
	char parent[PATH_MAX], history[PATH_MAX];
	const char *slash = strrchr(config_path, '/');
	const char *base = slash ? slash + 1 : config_path;
	if (!*base) { errno = EINVAL; return -1; }
	if (!slash) strcpy(parent, ".");
	else if (slash == config_path) strcpy(parent, "/");
	else snprintf(parent, sizeof(parent), "%.*s", (int)(slash - config_path), config_path);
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
	if (ensure_parent_dir(path, 0750)) return -1;
	int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
	if (fd < 0) return -1;
	struct stat st;
	if (!fstat(fd, &st)) {
		if (!S_ISREG(st.st_mode)) errno = EINVAL;
		else if (!flock(fd, LOCK_EX | LOCK_NB)) {
			if (clean_abandoned_config_temps(protected, protected_count))
				perror("could not clean abandoned configuration temporaries");
			return fd;
		}
	}
	int saved = errno;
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

int save_config_to(const char *path, const struct lapis_cfg *c,
                          const struct ctl_svc *services, __u64 rev,
                          const struct rev_meta *meta)
{
	if (ensure_parent_dir(path, 0750)) return -1;
	char tmp[PATH_MAX];
	if (snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path) >= (int)sizeof(tmp)) return -1;
	int fd = mkstemp(tmp);
	if (fd < 0) return -1;
	if (fchmod(fd, 0600)) { int saved = errno; close(fd); unlink(tmp); errno = saved; return -1; }
	FILE *f = fdopen(fd, "w");
	if (!f) { int saved = errno; close(fd); unlink(tmp); errno = saved; return -1; }
	fputs(CONFIG_RECORD_HEADER, f);
	fprintf(f, "version=%u\nmode=%s\nwindow_ms=%llu\n",
	        c->abi, (c->flags & F_ENFORCE) ? "enforce" : "observe",
	        (unsigned long long)(c->window_ns / 1000000ULL));
	fprintf(f, "revision=%llu\n", (unsigned long long)rev);
	fprintf(f, "topology=%s\n", c->topology == TOPOLOGY_HOST ? "host" : "inline");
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
	fprintf(f, "challenge=%u\nudp_defdrop=%u\ndrop_unsup=%u\n",
	        !!(c->flags & F_CHALLENGE), !!(c->flags & F_UDP_DEFDROP),
	        !!(c->flags & F_DROP_UNSUP));
	fprintf(f, "strict_sockets=%u\nhost_dnat=%u\nipv6_guard=%u\nipv6_multicast=%u\n", !!(c->flags & F_STRICT_SOCKETS),
	        !!(c->flags & F_HOST_DNAT), !!(c->flags & F_IPV6_GUARD_L4), !!(c->flags & F_IPV6_MULTICAST));
	fprintf(f, "v5_mode=%s\nblind_egress=%u\nmacro_eval_mask=%u\nmacro_active_eng=%u\nrebaseline_seq=%u\n",
	        v5_mode_name(c->v5_mode), (unsigned)c->blind_egress,
	        (unsigned)c->macro_eval_mask, (unsigned)c->macro_active_eng, c->rebaseline_seq);
	fprintf(f, "v5_probation_ttl_s=%u\nv5_block_ttl_s=%u\nv5_ver_host_ttl_s=%u\n",
	        c->v5_probation_ttl_s, c->v5_block_ttl_s, c->v5_ver_host_ttl_s);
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
	for (int k = 0; k < C_N; k++)
	{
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
	for (unsigned i = 0; i < c->acl_count; i++) {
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
	if (rc) { unlink(tmp); errno = saved; return -1; }
	if (rename(tmp, path)) { saved = errno; unlink(tmp); errno = saved; return -1; }
	return fsync_parent_dir(path);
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
	int fd = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) return NULL;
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

static int read_config_record(FILE *file, char *line, size_t size, char **key, char **value)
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
 * Legacy records have no integrity trailer, but must still contain core fields
 * when loaded as policies. Reserved framing keys cannot silently downgrade. */
static FILE *open_config_record(int dir, const char *path, char **storage, struct stat *info)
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
	if (!bytes) { fclose(disk); return NULL; }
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
		{"v5_probation_ttl_s", &c->v5_probation_ttl_s},
		{"v5_block_ttl_s", &c->v5_block_ttl_s},
		{"v5_ver_host_ttl_s", &c->v5_ver_host_ttl_s},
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
		if (parse_u32_decimal(value, 0, UINT32_MAX, &version) || version != LAPIS_ABI) return -EINVAL;
	} else if (!strcmp(key, "revision")) {
		return parse_u64_decimal(value, 0, UINT64_MAX, rev);
	} else if (!strcmp(key, "bundle_gen_id")) {
		return parse_u64_decimal(value, 1, LAPIS_GEN_MAX, &meta->bundle_gen);
	} else if (!strcmp(key, "parent_rev")) {
		return parse_u64_decimal(value, 0, UINT64_MAX, &meta->parent_rev);
	} else if (!strcmp(key, "tree_id")) {
		snprintf(meta->tree_id, sizeof(meta->tree_id), "%.31s", value);
	} else if (!strcmp(key, "label")) {
		sanitize_rev_label(value, meta->label, sizeof(meta->label));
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
		if (parse_v5_mode(value, &c->v5_mode)) return -EINVAL;
	} else if (!strcmp(key, "blind_egress")) {
		__u32 v;
		if (parse_u32_decimal(value, 0, 1, &v)) return -EINVAL;
		c->blind_egress = (__u8)v;
	} else if (!strcmp(key, "macro_eval_mask")) {
		__u32 v;
		if (parse_u32_decimal(value, 0, V4_EVAL_MASK_ALL, &v)) return -EINVAL;
		c->macro_eval_mask = (__u8)v;
	} else if (!strcmp(key, "macro_active_eng")) {
		__u32 v;
		if (parse_u32_decimal(value, 0, V4_ENG_N - 1, &v)) return -EINVAL;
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
		services[index] = (struct ctl_svc){
			.used = 1, .key = {.ip = (__u32)fields[0], .port = (__u16)fields[1], .proto = (__u8)fields[2]},
			.ent = {.role = (__u32)fields[3]},
		};
	}
	return 0;
}

int load_config_file(const char *path, struct lapis_cfg *c, struct ctl_svc *services,
                     __u64 *rev_out, struct rev_meta *meta_out, int *present)
{
	char *storage;
	FILE *file = open_config_record(AT_FDCWD, path, &storage, NULL);
	if (!file) return errno == ENOENT ? 0 : -1;

	struct lapis_cfg cfg = *c;
	struct ctl_svc loaded_services[LAPIS_CTL_MAX_SERVICES];
	memcpy(loaded_services, services, sizeof(loaded_services));
	__u64 rev = *rev_out;
	struct rev_meta meta = {.mode = "observe"};
	/* Options omitted by older profiles restore as disabled. */
	cfg.cpu_overload_pps = cfg.sketch_factor = 0;
	cfg.mgmt = (struct lapis_mgmt){};
	cfg.tcp_cps_count = 0;
	memset(cfg.tcp_cps, 0, sizeof(cfg.tcp_cps));

	char line[LAPIS_CTL_MAX_LINE], *key, *value;
	int rc;
	unsigned required = 0;
	while ((rc = read_config_record(file, line, sizeof(line), &key, &value)) > 0) {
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

	meta.rev = rev;
	if (!meta.tree_id[0])
		snprintf(meta.tree_id, sizeof(meta.tree_id), "%llu", (unsigned long long)(rev ? rev : 1));
	*c = cfg;
	memcpy(services, loaded_services, sizeof(loaded_services));
	*rev_out = rev;
	if (meta_out) *meta_out = meta;
	*present = 1;
	return 0;
}

int load_config(struct lapis_cfg *c, int *present)
{
	struct rev_meta meta;
	memset(&meta, 0, sizeof(meta));
	int rc = load_config_file(config_path, c, candidate_services, &revision, &meta, present);
	if (!rc && *present) {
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
	}
	return rc;
}

/* Confirmed-revision history tree: every confirmed running config is archived to
 * <config>.history/rev-N.conf with parent_rev, tree_id, and optional commit note.
 * Returning to an older revision checks it out or branches from it (1 -> 1a, 2 -> 2a). */

int history_dir(char *out, size_t size)
{
	return snprintf(out, size, "%s.history", config_path) >= (int)size ? -1 : 0;
}

int history_file(char *out, size_t size, unsigned long long rev)
{
	char dir[PATH_MAX];
	if (history_dir(dir, sizeof(dir))) return -1;
	return snprintf(out, size, "%s/rev-%llu.conf", dir, rev) >= (int)size ? -1 : 0;
}

int history_has_snapshot(__u64 rev)
{
	char path[PATH_MAX];
	struct stat st;
	return !history_file(path, sizeof(path), rev) && !lstat(path, &st) && S_ISREG(st.st_mode);
}

static int numbered_file(const char *name, const char *prefix, __u64 *number, const char **suffix);
static void clean_generation_records(const struct lapis_tx_ctrl *tx);

static int history_entry_rev(DIR *dir, const struct dirent *entry, __u64 *rev)
{
	const char *suffix;
	if (!numbered_file(entry->d_name, "rev-", rev, &suffix) || strcmp(suffix, ".conf")) return 0;
	struct stat st;
	if (fstatat(dirfd(dir), entry->d_name, &st, AT_SYMLINK_NOFOLLOW))
		return errno == ENOENT ? 0 : -1;
	return S_ISREG(st.st_mode);
}

static int history_revs(unsigned long long *revs, int max)
{
	if (!config_path[0]) return 0;
	char dir[PATH_MAX];
	if (history_dir(dir, sizeof(dir))) return -1;
	DIR *d = opendir(dir);
	if (!d) return errno == ENOENT ? 0 : -1;
	int n = 0;
	for (;;) {
		errno = 0;
		struct dirent *entry = readdir(d);
		if (!entry) {
			if (errno) n = -1;
			break;
		}
		__u64 rev;
		int found = history_entry_rev(d, entry, &rev);
		if (found < 0) { n = -1; break; }
		if (!found || (n == max && rev <= revs[max - 1])) continue;
		int pos = n < max ? n++ : max - 1;
		while (pos > 0 && rev > revs[pos - 1]) {
			revs[pos] = revs[pos - 1];
			pos--;
		}
		revs[pos] = rev;
	}
	closedir(d);
	return n;
}

static void prune_history(__u64 protected_revision)
{
	unsigned long long newest[LAPIS_HISTORY_MAX];
	if (history_revs(newest, LAPIS_HISTORY_MAX) < LAPIS_HISTORY_MAX) return;
	char path[PATH_MAX];
	if (history_dir(path, sizeof(path))) return;
	DIR *dir = opendir(path);
	if (!dir) return;
	struct dirent *entry;
	while ((entry = readdir(dir))) {
		__u64 rev;
		if (history_entry_rev(dir, entry, &rev) > 0 &&
		    rev < newest[LAPIS_HISTORY_MAX - 1] && rev != protected_revision)
			unlinkat(dirfd(dir), entry->d_name, 0);
	}
	closedir(dir);
}

static int history_revision_deletable(__u64 rev, __u64 newest)
{
	return !confirm_pending && newest && rev < newest &&
	       rev != revision && rev != candidate_base_rev;
}

int delete_history_snapshot(__u64 rev, char *why, size_t size)
{
	unsigned long long newest;
	struct lapis_tx_ctrl tx;
	if (confirm_pending || generation_status(&tx) ||
	    (tx.state != TX_CONFIRMED && tx.state != TX_EXPIRED)) {
		snprintf(why, size, "Finish the pending trial or wait for policy recovery first");
		return -1;
	}
	if (history_revs(&newest, 1) != 1) {
		snprintf(why, size, "No accessible revision history");
		return -1;
	}
	if (!history_revision_deletable(rev, newest)) {
		snprintf(why, size, "The running revision, draft base and newest snapshot are protected");
		return -1;
	}

	char path[PATH_MAX], name[48];
	if (history_dir(path, sizeof(path))) {
		snprintf(why, size, "Revision history path is too long");
		return -1;
	}
	int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dir < 0) {
		snprintf(why, size, "Cannot open revision history: %s", strerror(errno));
		return -1;
	}
	snprintf(name, sizeof(name), "rev-%llu.conf", (unsigned long long)rev);
	struct stat st;
	int rc = -1;
	if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) {
		snprintf(why, size, "Revision snapshot is missing or is not a regular file");
	} else if (unlinkat(dir, name, 0)) {
		snprintf(why, size, "Cannot delete revision: %s", strerror(errno));
	} else if (fsync(dir)) {
		snprintf(why, size, "Revision removed but disk synchronization failed");
	} else {
		rc = 0;
	}
	close(dir);
	if (!rc) clean_generation_records(&tx);
	return rc;
}

static int save_history_snapshot_protected(const struct lapis_cfg *c,
                                 const struct ctl_svc *services, __u64 rev,
                                 const struct rev_meta *meta, __u64 protected_revision)
{
	if (!config_path[0]) return 0;
	char dst[PATH_MAX];
	if (history_file(dst, sizeof(dst), (unsigned long long)rev)) return -1;
	if (save_config_to(dst, c, services, rev, meta)) return -1;
	prune_history(protected_revision);
	return 0;
}

int save_history_snapshot(const struct lapis_cfg *c, const struct ctl_svc *services,
                          __u64 rev, const struct rev_meta *meta)
{
	return save_history_snapshot_protected(c, services, rev, meta, revision);
}

int load_history_entries(struct rev_meta *out, int max)
{
	unsigned long long revs[256];
	int n = history_revs(revs, 256);
	int count = 0;
	for (int i = 0; i < n && count < max; i++) {
		char path[PATH_MAX], line[LAPIS_CTL_MAX_LINE], *key, *val, *storage;
		struct stat st;
		if (history_file(path, sizeof(path), revs[i])) continue;
		FILE *f = open_config_record(AT_FDCWD, path, &storage, &st);
		if (!f) continue;
		struct rev_meta m;
		memset(&m, 0, sizeof(m));
		m.rev = revs[i];
		m.mtime_s = (__u64)st.st_mtime;
		snprintf(m.mode, sizeof(m.mode), "%s", "observe");
		int rc;
		while ((rc = read_config_record(f, line, sizeof(line), &key, &val)) > 0) {
			if (!strcmp(key, "storage_format") || !strcmp(key, "record_crc32")) { rc = -EINVAL; break; }
			if (!strcmp(key, "parent_rev")) {
				if (parse_u64_decimal(val, 0, UINT64_MAX, &m.parent_rev)) { rc = -EINVAL; break; }
			}
			else if (!strcmp(key, "tree_id")) snprintf(m.tree_id, sizeof(m.tree_id), "%.31s", val);
			else if (!strcmp(key, "mode")) {
				if (strcmp(val, "enforce") && strcmp(val, "observe")) { rc = -EINVAL; break; }
				snprintf(m.mode, sizeof(m.mode), "%.15s", val);
			}
			else if (!strcmp(key, "label")) sanitize_rev_label(val, m.label, sizeof(m.label));
		}
		int closed = fclose(f);
		free(storage);
		if (closed || rc < 0) continue;
		if (!m.tree_id[0])
			snprintf(m.tree_id, sizeof(m.tree_id), "%llu", (unsigned long long)m.rev);
		out[count++] = m;
	}
	return count;
}

__u64 next_history_rev(__u64 min_rev)
{
	unsigned long long latest;
	int n = history_revs(&latest, 1);
	if (n < 0 || (n > 0 && latest == UINT64_MAX)) return 0;
	__u64 next = min_rev ? min_rev : 1;
	if (n > 0 && latest >= next) next = latest + 1;
	return next;
}

static int tree_id_exists(const struct rev_meta *entries, int n, const char *id)
{
	for (int i = 0; i < n; i++)
		if (!strcmp(entries[i].tree_id, id)) return 1;
	return 0;
}

static int rev_has_child(const struct rev_meta *entries, int n, __u64 parent_rev)
{
	for (int i = 0; i < n; i++)
		if (entries[i].parent_rev == parent_rev) return 1;
	return 0;
}

static int is_digits_only(const char *s)
{
	if (!s || !*s) return 0;
	for (const char *p = s; *p; p++)
		if (*p < '0' || *p > '9') return 0;
	return 1;
}

void compute_next_tree_id(const struct rev_meta *entries, int n,
                          const char *parent_tree_id, __u64 parent_rev,
                          char *out, size_t out_sz)
{
	if (!parent_rev || !parent_tree_id || !parent_tree_id[0]) {
		snprintf(out, out_sz, "1");
		return;
	}
	int has_child = rev_has_child(entries, n, parent_rev);
	if (is_digits_only(parent_tree_id)) {
		unsigned long long trunk = strtoull(parent_tree_id, NULL, 10);
		if (!has_child) {
			snprintf(out, out_sz, "%llu", trunk + 1);
			if (!tree_id_exists(entries, n, out)) return;
		}
		for (int i = 0; i < 26; i++) {
			snprintf(out, out_sz, "%s%c", parent_tree_id, 'a' + i);
			if (!tree_id_exists(entries, n, out)) return;
		}
		for (int k = 1; k < 1000; k++) {
			snprintf(out, out_sz, "%s.b%d", parent_tree_id, k);
			if (!tree_id_exists(entries, n, out)) return;
		}
		return;
	}
	if (!has_child) {
		const char *dot = strrchr(parent_tree_id, '.');
		if (dot && is_digits_only(dot + 1)) {
			size_t prefix = (size_t)(dot - parent_tree_id);
			unsigned long long step = strtoull(dot + 1, NULL, 10);
			snprintf(out, out_sz, "%.*s.%llu", (int)prefix, parent_tree_id, step + 1);
		} else {
			snprintf(out, out_sz, "%s.2", parent_tree_id);
		}
		if (!tree_id_exists(entries, n, out)) return;
	}
	size_t plen = strlen(parent_tree_id);
	int ended_digit = plen > 0 && parent_tree_id[plen - 1] >= '0' && parent_tree_id[plen - 1] <= '9';
	for (int i = 0; i < 26; i++) {
		snprintf(out, out_sz, ended_digit ? "%s%c" : "%s.%c", parent_tree_id, 'a' + i);
		if (!tree_id_exists(entries, n, out)) return;
	}
	for (int k = 1; k < 1000; k++) {
		snprintf(out, out_sz, "%s.b%d", parent_tree_id, k);
		if (!tree_id_exists(entries, n, out)) return;
	}
}

static int services_equal(const struct ctl_svc *a, const struct ctl_svc *b)
{
	int na = 0, nb = 0;
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++) {
		if (a[i].used) na++;
		if (b[i].used) nb++;
	}
	if (na != nb) return 0;
	for (int i = 0; i < LAPIS_CTL_MAX_SERVICES; i++) {
		if (!a[i].used) continue;
		const struct ctl_svc *m = find_service((struct ctl_svc *)b, &a[i].key);
		if (!m || m->ent.role != a[i].ent.role) return 0;
	}
	return 1;
}

static int acl_equal(const struct acl_rule *a, const struct acl_rule *b)
{
	if (a->src != b->src || a->dst != b->dst ||
	    a->src_mask != b->src_mask || a->dst_mask != b->dst_mask ||
	    a->proto != b->proto || a->nports != b->nports)
		return 0;
	for (__u8 i = 0; i < a->nports && i < LAPIS_ACL_INTERVALS; i++)
		if (a->ports[i].first != b->ports[i].first || a->ports[i].last != b->ports[i].last)
			return 0;
	return 1;
}

static int cfg_policy_equal(const struct lapis_cfg *a, const struct lapis_cfg *b)
{
	if (a->topology != b->topology || a->flags != b->flags || a->window_ns != b->window_ns || a->settle_ns != b->settle_ns ||
	    a->ttl_ver_s != b->ttl_ver_s || a->block0_s != b->block0_s || a->blockmax_s != b->blockmax_s ||
	    a->probation_s != b->probation_s || a->flow_idle_s != b->flow_idle_s ||
	    a->escalate_windows != b->escalate_windows || a->hh_mult != b->hh_mult ||
	    a->protected_ip != b->protected_ip || a->gateway_ip != b->gateway_ip ||
	    a->outside_net != b->outside_net || a->outside_mask != b->outside_mask ||
	    a->inside_net != b->inside_net || a->inside_mask != b->inside_mask ||
	    a->cpu_overload_pps != b->cpu_overload_pps || a->sketch_factor != b->sketch_factor ||
	    memcmp(&a->mgmt, &b->mgmt, sizeof(a->mgmt)) ||
	    a->tcp_cps_count != b->tcp_cps_count || memcmp(a->tcp_cps, b->tcp_cps, sizeof(a->tcp_cps)) ||
	    a->v5_mode != b->v5_mode || a->blind_egress != b->blind_egress ||
	    a->macro_eval_mask != b->macro_eval_mask || a->macro_active_eng != b->macro_active_eng ||
	    a->rebaseline_seq != b->rebaseline_seq ||
	    a->v5_probation_ttl_s != b->v5_probation_ttl_s || a->v5_block_ttl_s != b->v5_block_ttl_s ||
	    a->v5_ver_host_ttl_s != b->v5_ver_host_ttl_s ||
	    a->acl_count != b->acl_count)
		return 0;
	for (int i = 0; i < 3; i++)
		if (a->l3_scale_pm[i] != b->l3_scale_pm[i]) return 0;
	const struct gcra_p *ga[] = {&a->arp_known, &a->dns_unm, &a->icmp_err, &a->icmp_unpaired, &a->ipv4_frag, &a->chal, &a->probation_rl};
	const struct gcra_p *gb[] = {&b->arp_known, &b->dns_unm, &b->icmp_err, &b->icmp_unpaired, &b->ipv4_frag, &b->chal, &b->probation_rl};
	for (int i = 0; i < 7; i++)
		if (ga[i]->T_ns != gb[i]->T_ns || ga[i]->tau_ns != gb[i]->tau_ns) return 0;
	for (int i = 0; i < NBOGON_ALLOW; i++)
		if (a->allow_net[i] != b->allow_net[i] || a->allow_mask[i] != b->allow_mask[i]) return 0;
	for (int i = 0; i < NREFL; i++)
		if (a->refl_port[i] != b->refl_port[i]) return 0;
	for (int k = 0; k < C_N; k++) {
		if (a->floor_pps[k] != b->floor_pps[k] ||
		    a->hh_min_pkts[k] != b->hh_min_pkts[k] || a->l3_rate[k] != b->l3_rate[k] ||
		    a->l4_rate[k] != b->l4_rate[k] || a->reserve_rate[k] != b->reserve_rate[k])
			return 0;
		const struct gcra_p *ca[] = {&a->l1v[k], &a->l1u[k], &a->l2[k], &a->l3[k], &a->l4[k]};
		const struct gcra_p *cb[] = {&b->l1v[k], &b->l1u[k], &b->l2[k], &b->l3[k], &b->l4[k]};
		for (int g = 0; g < 5; g++)
			if (ca[g]->T_ns != cb[g]->T_ns || ca[g]->tau_ns != cb[g]->tau_ns) return 0;
	}
	for (unsigned i = 0; i < a->acl_count; i++)
		if (!acl_equal(&a->acl[i], &b->acl[i])) return 0;
	return 1;
}

int candidate_policy_dirty(void)
{
	return candidate_label[0] || candidate_base_rev != revision ||
	       !cfg_policy_equal(candidate_cfg, running_cfg) ||
	       !services_equal(candidate_services, running_services);
}

int cfg_matches_saved_rev(__u64 rev, const struct lapis_cfg *cfg,
                          const struct ctl_svc *svcs)
{
	char path[PATH_MAX];
	if (!rev || !config_path[0] || history_file(path, sizeof(path), (unsigned long long)rev))
		return 0;
	struct lapis_cfg saved = *cfg;
	saved.acl_count = 0;
	memset(saved.acl, 0, sizeof(saved.acl));
	static struct ctl_svc saved_svcs[LAPIS_CTL_MAX_SERVICES];
	memset(saved_svcs, 0, sizeof(saved_svcs));
	__u64 f_rev = 0;
	struct rev_meta meta;
	int present = 0;
	if (load_config_file(path, &saved, saved_svcs, &f_rev, &meta, &present) || !present)
		return 0;
	return cfg_policy_equal(cfg, &saved) && services_equal(svcs, saved_svcs);
}

static int append_json_escaped(char *out, size_t size, size_t *used, const char *s)
{
	if (!out || !used || *used + 2 >= size) return -1;
	size_t pos = *used;
	out[pos++] = '"';
	for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
		if (*p == '"' || *p == '\\') {
			if (pos + 3 >= size) return -1;
			out[pos++] = '\\';
			out[pos++] = (char)*p;
		} else if (*p >= 0x20 && *p != 0x7f) {
			if (pos + 2 >= size) return -1;
			out[pos++] = (char)*p;
		}
	}
	out[pos++] = '"';
	out[pos] = '\0';
	*used = pos;
	return 0;
}

void format_history_json(char *out, size_t size)
{
	if (!out || size < 4) return;
	struct rev_meta entries[LAPIS_HISTORY_MAX];
	int n = load_history_entries(entries, LAPIS_HISTORY_MAX);
	unsigned long long newest = 0;
	if (history_revs(&newest, 1) != 1) newest = 0;
	const char *base_tree = running_tree_id[0] ? running_tree_id : "1";
	for (int i = 0; i < n; i++) {
		if (entries[i].rev == candidate_base_rev) {
			base_tree = entries[i].tree_id;
			break;
		}
	}
	/* Reserve 3 bytes for the closing "]}\n". */
	size_t cap = size - 3, used = 0;
	out[0] = '\0';
	if (lapis_appendf(out, cap, &used, NULL, "OK {\"current_revision\":%llu,\"current_tree_id\":",
	                  (unsigned long long)revision) ||
	    append_json_escaped(out, cap, &used, running_tree_id[0] ? running_tree_id : "1") ||
	    lapis_appendf(out, cap, &used, NULL, ",\"candidate_base_revision\":%llu,\"candidate_base_tree_id\":",
	                  (unsigned long long)candidate_base_rev) ||
	    append_json_escaped(out, cap, &used, base_tree) ||
	    lapis_appendf(out, cap, &used, NULL, ",\"retention_limit\":%u,\"revisions\":[",
	                  (unsigned)LAPIS_HISTORY_MAX)) {
		snprintf(out, size, "ERR history response truncated\n");
		return;
	}
	for (int i = 0; i < n; i++) {
		size_t mark = used;
		if ((i > 0 && lapis_appendf(out, cap, &used, NULL, ",")) ||
		    lapis_appendf(out, cap, &used, NULL,
		                  "{\"rev\":%llu,\"parent_rev\":%llu,\"mtime\":%llu,\"tree_id\":",
		                  (unsigned long long)entries[i].rev,
		                  (unsigned long long)entries[i].parent_rev,
		                  (unsigned long long)entries[i].mtime_s) ||
		    append_json_escaped(out, cap, &used, entries[i].tree_id) ||
		    lapis_appendf(out, cap, &used, NULL, ",\"mode\":") ||
		    append_json_escaped(out, cap, &used, entries[i].mode) ||
		    lapis_appendf(out, cap, &used, NULL, ",\"label\":") ||
		    append_json_escaped(out, cap, &used, entries[i].label) ||
		    lapis_appendf(out, cap, &used, NULL, ",\"deletable\":%s}",
		                  history_revision_deletable(entries[i].rev, newest) ? "true" : "false")) {
			used = mark;
			out[used] = '\0';
			break;
		}
	}
	snprintf(out + used, size - used, "]}\n");
}

void list_history(char *out, size_t size)
{
	if (!out || size < 2) return;
	struct rev_meta entries[LAPIS_HISTORY_MAX];
	int n = load_history_entries(entries, LAPIS_HISTORY_MAX);
	size_t cap = size - 1, used = 0;
	out[0] = '\0';
	(void)lapis_appendf(out, cap, &used, NULL, "OK revisions=");
	for (int i = 0; i < n; i++) {
		size_t mark = used;
		if (lapis_appendf(out, cap, &used, NULL, "%s%llu:%llu:%s", used > 13 ? "," : "",
		                  (unsigned long long)entries[i].rev,
		                  (unsigned long long)entries[i].mtime_s, entries[i].mode)) {
			used = mark;
			break;
		}
	}
	snprintf(out + used, size - used, "\n");
}

/* Policy and invariant validation (RFC 6241 §8.6 validate capability).
 * Enforces:
 *  - L4 budget invariant (L3 + reserve <= L4) via cfg_check()
 *  - Monotonic L3 mode scaling (NORMAL >= SUSPECT >= ATTACK)
 *  - Palo Alto / FortiGate-style ordered thresholds:
 *      sus_ratio_pm <= atk_ratio_pm, sus_pool_pm <= atk_pool_pm <= 1000,
 *      atk_vs_pm <= sus_vs_pm <= 1000 (lower verification success = worse)
 *  - GCRA parameter consistency (ITU-T I.371 / RFC 2697)
 *  - Contiguous CIDR masks and non-conflicting allowlist prefixes */
int validate_config(const struct lapis_cfg *c, char *why, size_t n)
{
	struct lapis_cfg tmp;
	const struct lapis_cfg *chk = c;
	if (!g_xdp_attached && (!c->outside_if || (c->topology == TOPOLOGY_INLINE && !c->inside_if))) {
		tmp = *c;
		tmp.outside_if = 1; tmp.inside_if = c->topology == TOPOLOGY_HOST ? 0 : 2;
		chk = &tmp;
	}
	if (cfg_check(chk, why, (unsigned)n)) return -1;
	if (!cfg_overload_valid(c->cpu_overload_pps, c->sketch_factor)) {
		snprintf(why, n, "overload requires a positive rate and a power-of-two factor from 2 to 256");
		return -1;
	}
	const struct lapis_mgmt *mgmt = &c->mgmt;
	if (mgmt->limit.T_ns || mgmt->limit.tau_ns || mgmt->src || mgmt->dst || mgmt->port) {
		unsigned src_octet = ntohl(mgmt->src) >> 24, dst_octet = ntohl(mgmt->dst) >> 24;
		if (!src_octet || !dst_octet || src_octet == 127 || dst_octet == 127 || src_octet >= 224 || dst_octet >= 224 ||
		    mgmt->src == mgmt->dst || !mgmt->port || mgmt->port > 65535 ||
		    (c->topology == TOPOLOGY_INLINE && mgmt->dst != c->protected_ip) ||
		    mgmt->limit.T_ns < gcra_interval(LAPIS_OVERLOAD_MAX_PPS) || mgmt->limit.T_ns > L_NS ||
		    mgmt->limit.tau_ns > 24ULL * L_NS) {
			snprintf(why, n, "management requires exact IPv4 endpoints, TCP port and a finite GCRA quota");
			return -1;
		}
	}
	if (c->tcp_cps_count > LAPIS_TCP_CPS_RULES) {
		snprintf(why, n, "too many TCP connection admission limits");
		return -1;
	}
	for (__u32 i = 0; i < c->tcp_cps_count; i++) {
		const struct lapis_tcp_cps *rule = &c->tcp_cps[i];
		if (rule->dst && ((ntohl(rule->dst) >> 24) >= 224 ||
		                  (c->topology == TOPOLOGY_INLINE && rule->dst != c->protected_ip))) {
			snprintf(why, n, "TCP admission limit requires a protected IPv4 destination or wildcard");
			return -1;
		}
	}
	if (c->topology != TOPOLOGY_HOST && (c->flags & (F_STRICT_SOCKETS | F_HOST_DNAT))) {
		snprintf(why, n, "socket and DNAT options require Host topology");
		return -1;
	}
	if ((c->flags & F_STRICT_SOCKETS) && ((c->flags & F_HOST_DNAT) || !host_forwarding_disabled() ||
	                                    namespace_has_sk_lookup())) {
		snprintf(why, n, "strict sockets require a verified namespace without SK_LOOKUP or Host DNAT");
		return -1;
	}
	if (c->acl_count > LAPIS_ACL_MAX) {
		snprintf(why, n, "too many permanent blocks");
		return -1;
	}
	for (unsigned i = 0; i < c->acl_count; i++) {
		if (acl_gateway_conflict(&c->acl[i], c)) {
			snprintf(why, n, "permanent block conflicts with the configured gateway");
			return -1;
		}
	}
	if (c->protected_ip == c->gateway_ip ||
	    c->protected_ip == c->outside_net ||
	    c->gateway_ip == c->outside_net) {
		snprintf(why, n, "protected/gateway/outside addresses must be distinct");
		return -1;
	}
	if (!c->outside_mask || !c->inside_mask) {
		snprintf(why, n, "outside/inside network masks must be nonzero");
		return -1;
	}
	__u32 scaled_out = ntohl(c->outside_mask), scaled_in = ntohl(c->inside_mask);
	if ((~scaled_out & (~scaled_out + 1)) || (~scaled_in & (~scaled_in + 1))) {
		snprintf(why, n, "outside/inside network mask must be contiguous");
		return -1;
	}
	if ((c->outside_net & ~c->outside_mask) || (c->inside_net & ~c->inside_mask)) {
		snprintf(why, n, "outside/inside network address has host bits outside subnet mask");
		return -1;
	}
	if (c->l3_scale_pm[0] == 0 || c->l3_scale_pm[1] == 0 ||
	    c->l3_scale_pm[2] == 0 ||
	    c->l3_scale_pm[0] > 1000 || c->l3_scale_pm[1] > 1000 ||
	    c->l3_scale_pm[2] > 1000) {
		snprintf(why, n, "L3 scale per mode must be 1..1000 permille");
		return -1;
	}
	if (c->l3_scale_pm[M_NORMAL] < c->l3_scale_pm[M_SUSPECT] ||
	    c->l3_scale_pm[M_SUSPECT] < c->l3_scale_pm[M_ATTACK]) {
		snprintf(why, n, "L3 scale must tighten monotonically (normal >= suspect >= attack)");
		return -1;
	}
	if (!c->ttl_ver_s || c->ttl_ver_s > 86400 ||
	    c->block0_s < 1 || c->block0_s > c->blockmax_s ||
	    c->blockmax_s > 86400 || c->probation_s < 1 || c->probation_s > 86400 ||
	    c->flow_idle_s < 1 || c->flow_idle_s > 86400 ||
	    c->escalate_windows < 1 || c->escalate_windows > 360 ||
	    c->hh_mult < 1 || c->hh_mult > 100 ||
	    !c->settle_ns || c->settle_ns >= c->window_ns ||
	    c->v5_mode > V5_MODE_SHADOW || c->blind_egress > 1 ||
	    c->macro_active_eng >= V4_ENG_N ||
	    !c->v5_probation_ttl_s || c->v5_probation_ttl_s > 86400 ||
	    !c->v5_block_ttl_s || c->v5_block_ttl_s > 86400 ||
	    !c->v5_ver_host_ttl_s || c->v5_ver_host_ttl_s > 86400) {
		snprintf(why, n, "invalid ttl/backoff/window/v5 guard values");
		return -1;
	}
	for (int k = 0; k < C_N; k++) {
		if (c->floor_pps[k] > 100000000 || c->l3_rate[k] > 100000000 ||
		    c->l4_rate[k] > 100000000 || c->reserve_rate[k] > c->l4_rate[k]) {
			snprintf(why, n, "class %d has invalid rate/floor values", k);
			return -1;
		}
		if (c->l3[k].T_ns != gcra_interval(c->l3_rate[k]) ||
		    c->l4[k].T_ns != gcra_interval(c->l4_rate[k])) {
			snprintf(why, n, "class %d has inconsistent l3/l4 rate and GCRA T_ns", k);
			return -1;
		}
		__u64 t3 = c->l3[k].T_ns, t4 = c->l4[k].T_ns;
		/* Compare reserve with L_NS/t4 - L_NS/t3 without rounding either rate. */
		if (c->reserve_rate[k] && t4 && (!t3 ||
		    (__uint128_t)c->reserve_rate[k] * t3 * t4 > L_NS * (t3 - t4))) {
			snprintf(why, n, "class %d has insufficient reserve at the encoded GCRA rates", k);
			return -1;
		}
		const struct gcra_p *gcra_values[5] = { &c->l1v[k], &c->l1u[k], &c->l2[k], &c->l3[k], &c->l4[k] };
		for (int g = 0; g < 5; g++) {
			if (gcra_values[g]->T_ns > L_NS ||
			    gcra_values[g]->tau_ns > 24ULL * L_NS ||
			    (!gcra_values[g]->T_ns && gcra_values[g]->tau_ns)) {
				snprintf(why, n, "class %d has invalid GCRA timing", k);
				return -1;
			}
		}
	}
	const struct gcra_p *special_gcra[7] = {
		&c->arp_known, &c->dns_unm, &c->icmp_err, &c->icmp_unpaired,
		&c->ipv4_frag, &c->chal, &c->probation_rl
	};
	for (int i = 0; i < 7; i++)
		if (special_gcra[i]->T_ns > L_NS || special_gcra[i]->tau_ns > 24ULL * L_NS ||
		    (!special_gcra[i]->T_ns && special_gcra[i]->tau_ns)) {
			snprintf(why, n, "special GCRA has invalid timing");
			return -1;
		}
	for (int i = 0; i < NBOGON_ALLOW; i++) {
		if (!c->allow_mask[i]) {
			if (c->allow_net[i]) {
				snprintf(why, n, "allowlist entry %d has nonzero net with zero mask", i);
				return -1;
			}
			continue;
		}
		if (c->allow_net[i] == c->protected_ip || c->allow_net[i] == c->gateway_ip) {
			snprintf(why, n, "allowlist entry %d conflicts with protected/gateway IP", i);
			return -1;
		}
		__u32 hm = ntohl(c->allow_mask[i]);
		if (~hm & (~hm + 1)) {
			snprintf(why, n, "allowlist entry %d has invalid mask", i);
			return -1;
		}
		if (c->allow_net[i] & ~c->allow_mask[i]) {
			snprintf(why, n, "allowlist entry %d has host bits outside subnet mask", i);
			return -1;
		}
	}
	for (int i = 0; i < NREFL; i++)
		if (c->refl_port[i] > 65535) {
			snprintf(why, n, "reflection port %d is out of range", i);
			return -1;
		}
	return 0;
}

struct ctl_svc *find_service(struct ctl_svc *services, const struct svc_key *key)
{
	for(int i=0;i<LAPIS_CTL_MAX_SERVICES;i++)
		if(services[i].used&&services[i].key.ip==key->ip&&services[i].key.port==key->port&&services[i].key.proto==key->proto)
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
	struct ctl_svc *existing=find_service(services,key);
	if(existing){existing->ent.role=role;return 0;}
	for(int i=0;i<LAPIS_CTL_MAX_SERVICES;i++) if(!services[i].used){
		services[i].used=1;services[i].key=*key;services[i].ent=(struct svc_ent){.role=role};return 0;
	}
	return -1;
}

int delete_service(struct ctl_svc *services,const struct svc_key *key)
{
	struct ctl_svc *existing=find_service(services,key);
	if(!existing)return -1;
	memset(existing,0,sizeof(*existing));return 0;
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

static int generation_file(char *path, size_t len, __u64 gen, const char *suffix)
{
	int n = snprintf(path, len, "%s.staging-%llu.%s", config_path,
	                 (unsigned long long)gen, suffix);
	return n < 0 || (size_t)n >= len ? -1 : 0;
}

static int numbered_file(const char *name, const char *prefix, __u64 *number, const char **suffix)
{
	size_t len = strlen(prefix);
	if (strncmp(name, prefix, len) || name[len] < '1' || name[len] > '9') return 0;
	char *end;
	errno = 0;
	*number = strtoull(name + len, &end, 10);
	*suffix = end;
	return !errno;
}

static int read_generation_ref(int dir, const char *name, __u64 *gen, int allow_missing)
{
	*gen = 0;
	char *storage;
	FILE *file = open_config_record(dir, name, &storage, NULL);
	if (!file) return allow_missing && errno == ENOENT ? 0 : -1;
	char line[LAPIS_CTL_MAX_LINE], *key, *value;
	int rc;
	while ((rc = read_config_record(file, line, sizeof(line), &key, &value)) > 0) {
		if (!strcmp(key, "storage_format") || !strcmp(key, "record_crc32")) { rc = -EINVAL; break; }
		if (!strcmp(key, "bundle_gen_id") && parse_u64_decimal(value, 1, LAPIS_GEN_MAX, gen)) {
			rc = -EINVAL;
			break;
		}
	}
	int closed = fclose(file);
	free(storage);
	return closed || rc < 0 ? -1 : 0;
}

/* Before creating another candidate, remove only files owned by this journal.
 * A generation may still be needed by a kernel route or the persisted config. */
static int prune_generation_records(const struct lapis_tx_ctrl *tx, __u64 running_gen)
{
	char parent[PATH_MAX], prefix[PATH_MAX];
	const char *slash = strrchr(config_path, '/');
	const char *base = slash ? slash + 1 : config_path;
	if (snprintf(prefix, sizeof(prefix), "%s.staging-", base) >= (int)sizeof(prefix)) return -1;
	if (!slash) strcpy(parent, ".");
	else if (slash == config_path) strcpy(parent, "/");
	else snprintf(parent, sizeof(parent), "%.*s", (int)(slash - config_path), config_path);
	DIR *dir = opendir(parent);
	if (!dir) return errno == ENOENT ? 0 : -1;
	int dfd = dirfd(dir);
	__u64 disk_gen;
	int rc = read_generation_ref(dfd, base, &disk_gen, 1);
	int changed = 0;
	while (!rc) {
		errno = 0;
		struct dirent *item = readdir(dir);
		if (!item) { rc = errno ? -1 : 0; break; }
		__u64 gen;
		const char *suffix;
		if (!numbered_file(item->d_name, prefix, &gen, &suffix) || gen > LAPIS_GEN_MAX) continue;
		if (!strncmp(suffix, ".conf", 5)) suffix += 5;
		else continue;
		int temp = strncmp(suffix, ".tmp.", 5) == 0 && strlen(suffix + 5) == 6 &&
		           strspn(suffix + 5, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == 6;
		if (*suffix && !temp) continue;
		if (!temp && (gen == disk_gen || gen == running_gen ||
		    gen == tx->fallback_gen_id ||
		    (tx->state != TX_EXPIRED && gen == tx->active_gen_id))) continue;
		struct stat st;
		if (fstatat(dfd, item->d_name, &st, AT_SYMLINK_NOFOLLOW)) { rc = -1; break; }
		if (!S_ISREG(st.st_mode)) continue;
		if (unlinkat(dfd, item->d_name, 0)) { rc = -1; break; }
		changed = 1;
	}
	if (changed && fsync(dfd)) rc = -1;
	closedir(dir);
	return rc;
}

static void clean_generation_records(const struct lapis_tx_ctrl *tx)
{
	if (config_path[0] && prune_generation_records(tx, bundle_gen))
		fprintf(stderr, "could not prune obsolete LAPIS generation records\n");
}

static int save_generation(const struct lapis_gen_bundle *bundle, const struct ctl_svc *services,
                           const struct rev_meta *meta, const struct lapis_cfg *desired_cfg)
{
	if (!config_path[0]) return 0;
	char path[PATH_MAX];
	if (generation_file(path, sizeof(path), bundle->gen_id, "conf")) return -1;
	return save_config_to(path, desired_cfg, services, meta->rev, meta);
}

static __u64 next_generation(__u64 base)
{
	struct timespec now;
	if (clock_gettime(CLOCK_REALTIME, &now)) return 0;
	__u64 gen = (__u64)now.tv_sec * 1000000 + now.tv_nsec / 1000;
	if (gen <= base) gen = base + 1;
	while (config_path[0] && gen && gen <= LAPIS_GEN_MAX) {
		char path[PATH_MAX];
		struct stat st;
		if (generation_file(path, sizeof(path), gen, "conf")) return 0;
		if (lstat(path, &st)) {
			if (errno != ENOENT) return 0;
			break;
		}
		gen++;
	}
	return gen <= LAPIS_GEN_MAX ? gen : 0;
}

static int prepare_bundle(struct lapis_gen_bundle *b, __u64 gen, const struct lapis_cfg *cfg,
                          const struct ctl_svc *services)
{
	memset(b, 0, sizeof(*b));
	b->gen_id = gen;
	b->schema_hash = LAPIS_SCHEMA_HASH;
	b->cfg = *cfg;
	cfg_prepare_slices(&b->cfg);
	b->cfg.service_count = 0;
	memset(b->cfg.services, 0, sizeof(b->cfg.services));
	for (unsigned i = 0; i < LAPIS_CTL_MAX_SERVICES; i++)
		if (services[i].used && cfg_add_service(&b->cfg, &services[i].key, services[i].ent.role))
			return -1;
	return 0;
}

int generation_command(enum lapis_admin_cmd cmd, const struct lapis_admin_tx *req)
{
	return lapis_tx_command(bpf_program__fd(g_adm_prog), cmd, req);
}

int generation_status(struct lapis_tx_ctrl *tx)
{
	return lapis_tx_read(tx_fd, tx);
}

/* Wait out any concurrent XDP reader that may still hold an excluded slot index
 * before overwriting that slot in flat 2-slot cfg_bundles / per-slot arrays. */
static int sync_excluded_slot(int attached)
{
	if (attached && syscall(SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0))
		return -1;
	return 0;
}

static struct rev_meta running_meta(void)
{
	struct rev_meta meta = {.rev = revision, .parent_rev = running_parent_rev, .bundle_gen = bundle_gen};
	snprintf(meta.tree_id, sizeof(meta.tree_id), "%s", running_tree_id);
	snprintf(meta.label, sizeof(meta.label), "%s", running_label);
	return meta;
}

static int stage_generation_policy(const struct lapis_cfg *cfg, const struct ctl_svc *services,
                                   struct rev_meta *meta, struct lapis_admin_tx *req, int passive)
{
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx)) return -1;
	if (tx.state == TX_PENDING) return -EBUSY;
	clean_generation_records(&tx);
	__u32 slot = lapis_staging_slot(&tx);
	if (slot >= LAPIS_BUNDLE_SLOTS) return -EPROTO;
	__u64 gen = next_generation(tx.active_gen_id);
	if (!gen) return -EOVERFLOW;
	struct lapis_gen_bundle b;
	meta->bundle_gen = gen;
	if (prepare_bundle(&b, gen, cfg, services)) return -1;
	if (passive) b.cfg.flags = (b.cfg.flags & ~F_ENFORCE) | F_PASSIVE;
	if (save_generation(&b, services, meta, cfg) ||
	    sync_excluded_slot(g_xdp_attached) ||
	    lapis_stage_generation(bundle_fd, &policy_maps, lapis_active_slot(&tx), slot, &b)) return -1;
	*req = (struct lapis_admin_tx){.tx_id = gen, .gen_id = gen, .slot = slot};
	return 0;
}

int stage_generation(const struct lapis_cfg *cfg, const struct ctl_svc *services,
                     struct rev_meta *meta, struct lapis_admin_tx *req)
{
	return stage_generation_policy(cfg, services, meta, req, 0);
}

/* The main loop owns this payload until pthread_create and regains it after
 * join. The worker uses captured map FDs and writes only the excluded slot. */
static struct {
	int active;
	pthread_t thread;
	_Atomic int done, error;
	struct lapis_cfg cfg, old_cfg;
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES], old_services[LAPIS_CTL_MAX_SERVICES];
	struct rev_meta meta, old_meta;
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle bundle;
	struct lapis_policy_maps maps;
	int outer, control, attached, stage_error;
	enum trial_history history;
	__u32 slot;
} commit_writer;

static int commit_route_matches(const struct lapis_tx_ctrl *tx)
{
	const struct lapis_tx_ctrl *base = &commit_writer.tx;
	return tx->state != TX_PENDING && tx->state == base->state && tx->tx_id == base->tx_id &&
	       tx->active_gen_id == base->active_gen_id && tx->fallback_gen_id == base->fallback_gen_id &&
	       tx->cur_slot == base->cur_slot && tx->fallback_slot == base->fallback_slot &&
	       tx->retired_slot == base->retired_slot && tx->route == base->route;
}

static int stage_commit_slot(void)
{
	struct lapis_tx_ctrl tx;
	if (lapis_tx_read(commit_writer.control, &tx) || !commit_route_matches(&tx))
		return ESTALE;
	__u32 slot = lapis_staging_slot(&tx);
	if (slot >= LAPIS_BUNDLE_SLOTS) return EPROTO;
	if (sync_excluded_slot(commit_writer.attached))
		return errno ? errno : EIO;
	int rc = lapis_stage_generation(commit_writer.outer, &commit_writer.maps, lapis_active_slot(&tx),
	                                slot, &commit_writer.bundle);
	if (rc) return rc < -1 ? -rc : errno ? errno : EIO;
	commit_writer.slot = slot;
	return 0;
}


static void *write_commit_journal(void *unused)
{
	(void)unused;
	errno = 0;
	int rc = 0;
	if (config_path[0]) {
		/* Pruning is best effort, as on the synchronous startup path. */
		(void)prune_generation_records(&commit_writer.tx, commit_writer.old_meta.bundle_gen);
		if (commit_writer.history != HISTORY_SKIP && !history_has_snapshot(commit_writer.old_meta.rev))
			rc = save_history_snapshot_protected(&commit_writer.old_cfg, commit_writer.old_services,
			        commit_writer.old_meta.rev, &commit_writer.old_meta, commit_writer.old_meta.rev);
	}
	__u64 gen = rc ? 0 : next_generation(commit_writer.tx.active_gen_id);
	if (!rc && !gen) { errno = EOVERFLOW; rc = -1; }
	commit_writer.meta.bundle_gen = gen;
	if (!rc)
		rc = prepare_bundle(&commit_writer.bundle, gen, &commit_writer.cfg, commit_writer.services);
	if (!rc) rc = save_generation(&commit_writer.bundle, commit_writer.services,
	                              &commit_writer.meta, &commit_writer.cfg);
	int error = rc ? (errno ? errno : EIO) : 0;
	atomic_store(&persistence_errno, error);
	atomic_store(&commit_writer.error, error);
	if (!error) commit_writer.stage_error = stage_commit_slot();
	atomic_store_explicit(&commit_writer.done, 1, memory_order_release);
	return NULL;
}

int begin_commit_generation(const struct lapis_cfg *cfg, const struct rev_meta *meta,
                            enum trial_history history)
{
	if (commit_writer.active) { errno = EBUSY; return -1; }
	if (generation_status(&commit_writer.tx) || commit_writer.tx.state == TX_PENDING) {
		errno = EBUSY; return -1;
	}
	commit_writer.cfg = *cfg;
	commit_writer.old_cfg = *running_cfg;
	memcpy(commit_writer.services, candidate_services, sizeof(candidate_services));
	memcpy(commit_writer.old_services, running_services, sizeof(running_services));
	commit_writer.meta = *meta;
	commit_writer.old_meta = running_meta();
	commit_writer.history = history;
	commit_writer.maps = policy_maps;
	commit_writer.outer = bundle_fd;
	commit_writer.control = tx_fd;
	commit_writer.attached = g_xdp_attached;
	commit_writer.stage_error = 0;
	atomic_store(&commit_writer.done, 0);
	atomic_store(&commit_writer.error, 0);
	int rc = pthread_create(&commit_writer.thread, NULL, write_commit_journal, NULL);
	if (rc) { errno = rc; return -1; }
	commit_writer.active = 1;
	return 0;
}

int poll_commit_generation(void)
{
	if (!commit_writer.active) { errno = EINVAL; return -1; }
	if (!atomic_load_explicit(&commit_writer.done, memory_order_acquire)) return 1;
	int rc = pthread_tryjoin_np(commit_writer.thread, NULL);
	if (rc == EBUSY) return 1;
	if (rc) { errno = rc; return -1; }
	commit_writer.active = 0;
	if (atomic_load(&commit_writer.error)) { errno = atomic_load(&commit_writer.error); return -1; }
	return 0;
}

int publish_commit_generation(struct rev_meta *meta, struct lapis_admin_tx *req)
{
	if (commit_writer.active || !atomic_load_explicit(&commit_writer.done, memory_order_acquire) ||
	    atomic_load(&commit_writer.error)) { errno = EBUSY; return -1; }
	if (commit_writer.stage_error) { errno = commit_writer.stage_error; return -1; }
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx) || !commit_route_matches(&tx) ||
	    commit_writer.slot != lapis_staging_slot(&tx)) {
		errno = ESTALE; return -1;
	}
	*meta = commit_writer.meta;
	__u64 gen = meta->bundle_gen;
	*req = (struct lapis_admin_tx){.tx_id = gen, .gen_id = gen, .slot = commit_writer.slot};
	return 0;
}

int stop_commit_writer(unsigned timeout_ms)
{
	if (!commit_writer.active) return 0;
	__u64 deadline = mono_ns() + (__u64)timeout_ms * 1000000;
	do {
		int rc = pthread_tryjoin_np(commit_writer.thread, NULL);
		if (!rc) {
			commit_writer.active = 0;
			return 0;
		}
		if (rc != EBUSY) { errno = rc; return -1; }
		struct timespec delay = {.tv_nsec = 1000000};
		nanosleep(&delay, NULL);
	} while (mono_ns() < deadline);
	errno = ETIMEDOUT;
	return -1;
}

int persist_generation(int snapshot)
{
	if (config_path[0] && save_config(running_cfg, running_services)) return -1;
	__u32 zero = 0;
	struct lapis_abi_meta abi;
	if (bpf_map_lookup_elem(meta_fd, &zero, &abi)) return -1;
	abi.active_gen_id = bundle_gen;
	if (bpf_map_update_elem(meta_fd, &zero, &abi, BPF_ANY)) return -1;
	if (!config_path[0]) return 0;
	struct rev_meta meta = running_meta();
	if (snapshot && save_history_snapshot(running_cfg, running_services, revision, &meta)) return -1;
	return 0;
}

/* One immutable confirmation snapshot. The worker performs file I/O only;
 * generation publication and control state remain owned by the main loop. */
static struct {
	int enabled, active, files_ready;
	pthread_t thread;
	_Atomic int done, error;
	struct lapis_cfg cfg;
	struct ctl_svc services[LAPIS_CTL_MAX_SERVICES];
	struct rev_meta meta;
	__u64 started_ns;
	__u64 retry_after_ns;
	enum trial_history history;
} confirmation_writer;

static void *write_confirmation(void *unused)
{
	(void)unused;
	errno = 0;
	int rc = 0;
	if (config_path[0]) {
		rc = save_config_to(config_path, &confirmation_writer.cfg, confirmation_writer.services,
		                    confirmation_writer.meta.rev, &confirmation_writer.meta);
		if (!rc && (confirmation_writer.history == HISTORY_SAVE ||
		    (confirmation_writer.history == HISTORY_ENSURE && !history_has_snapshot(confirmation_writer.meta.rev))))
			rc = save_history_snapshot_protected(&confirmation_writer.cfg, confirmation_writer.services,
			                                      confirmation_writer.meta.rev, &confirmation_writer.meta,
			                                      confirmation_writer.meta.rev);
	}
	int error = rc ? (errno ? errno : EIO) : 0;
	atomic_store(&persistence_errno, error);
	atomic_store(&confirmation_writer.error, error);
	atomic_store_explicit(&confirmation_writer.done, 1, memory_order_release);
	return NULL;
}

void enable_async_confirmation(void) { confirmation_writer.enabled = 1; }
int confirmation_writer_pending(void)
{
	return confirmation_writer.enabled && (confirmation_writer.active || confirmation_writer.files_ready ||
	                                       atomic_load(&confirmation_writer.error));
}
const char *confirmation_writer_state(void)
{
	if (!confirmation_writer.enabled) return "synchronous";
	if (confirmation_writer.active) return atomic_load(&confirmation_writer.done) ?
		(atomic_load(&confirmation_writer.error) ? "retrying" : "finishing") : "writing";
	return confirmation_writer.files_ready ? "finishing" : atomic_load(&confirmation_writer.error) ? "retrying" : "idle";
}
unsigned long long confirmation_writer_age_ms(void)
{
	return confirmation_writer.started_ns && (confirmation_writer_pending() || atomic_load(&confirmation_writer.error)) ?
	       (mono_ns() - confirmation_writer.started_ns) / 1000000ULL : 0;
}

static int finish_confirmation_writer(void)
{
	struct lapis_tx_ctrl tx;
	__u64 expected = confirmation_writer.meta.bundle_gen;
	if (expected != bundle_gen || generation_status(&tx) || tx.state != TX_CONFIRMED ||
	    tx.active_gen_id != expected || tx.tx_id != expected) { errno = ESTALE; return -1; }
	struct lapis_abi_meta abi;
	__u32 zero = 0;
	if (bpf_map_lookup_elem(meta_fd, &zero, &abi)) return -1;
	abi.active_gen_id = expected;
	if (bpf_map_update_elem(meta_fd, &zero, &abi, BPF_ANY)) return -1;
	confirmation_writer.files_ready = 0;
	return 0;
}

int persist_confirmed_generation(enum trial_history history)
{
	if (!confirmation_writer.enabled) {
		int snapshot = history == HISTORY_SAVE ||
		               (history == HISTORY_ENSURE && config_path[0] && !history_has_snapshot(revision));
		return persist_generation(snapshot);
	}
	if (confirmation_writer.active) {
		if (!atomic_load_explicit(&confirmation_writer.done, memory_order_acquire)) return 1;
		int rc = pthread_tryjoin_np(confirmation_writer.thread, NULL);
		if (rc == EBUSY) return 1;
		if (rc) { errno = rc; return -1; }
		confirmation_writer.active = 0;
		if (atomic_load(&confirmation_writer.error)) {
			confirmation_writer.retry_after_ns = mono_ns() + L_NS;
			errno = atomic_load(&confirmation_writer.error);
			return -1;
		}
		confirmation_writer.files_ready = 1;
	}
	if (confirmation_writer.files_ready) {
		return finish_confirmation_writer();
	}
	if (atomic_load(&confirmation_writer.error) && mono_ns() < confirmation_writer.retry_after_ns) {
		errno = atomic_load(&confirmation_writer.error);
		return -1;
	}
	confirmation_writer.cfg = *running_cfg;
	memcpy(confirmation_writer.services, running_services, sizeof(running_services));
	confirmation_writer.meta = running_meta();
	confirmation_writer.history = history;
	confirmation_writer.started_ns = mono_ns();
	atomic_store(&confirmation_writer.done, 0);
	atomic_store(&confirmation_writer.error, 0);
	int rc = pthread_create(&confirmation_writer.thread, NULL, write_confirmation, NULL);
	if (rc) {
		atomic_store(&confirmation_writer.error, rc);
		confirmation_writer.retry_after_ns = mono_ns() + L_NS;
		errno = rc;
		return -1;
	}
	confirmation_writer.active = 1;
	return 1;
}

int stop_confirmation_writer(unsigned timeout_ms)
{
	if (!confirmation_writer.active) {
		confirmation_writer.enabled = 0;
		int error = atomic_load(&confirmation_writer.error);
		if (error) { errno = error; return -1; }
		return confirmation_writer.files_ready ? finish_confirmation_writer() : 0;
	}
	__u64 deadline = mono_ns() + (__u64)timeout_ms * 1000000;
	while (mono_ns() < deadline) {
		int rc = pthread_tryjoin_np(confirmation_writer.thread, NULL);
		if (!rc) {
			confirmation_writer.active = confirmation_writer.enabled = 0;
			int error = atomic_load(&confirmation_writer.error);
			if (error) { errno = error; return -1; }
			confirmation_writer.files_ready = 1;
			return finish_confirmation_writer();
		}
		if (rc != EBUSY) { errno = rc; return -1; }
		struct timespec delay = {.tv_nsec = 1000000};
		nanosleep(&delay, NULL);
	}
	errno = ETIMEDOUT;
	return -1;
}

int init_generation(struct lapis_cfg *cfg, struct ctl_svc *services)
{
	struct lapis_tx_ctrl tx;
	if (generation_status(&tx)) return -1;
	struct lapis_gen_bundle b;
	if (!tx.state) {
		clean_generation_records(&tx);
		__u64 gen = next_generation(bundle_gen);
		if (!gen || prepare_bundle(&b, gen, cfg, services)) return -1;
		struct rev_meta meta = running_meta();
		meta.bundle_gen = gen;
		if (save_generation(&b, services, &meta, cfg) || lapis_bundle_bootstrap(bundle_fd, tx_fd, &policy_maps, &b)) return -1;
		struct lapis_abi_meta abi = {
			.abi_version = LAPIS_ABI, .schema_hash = LAPIS_SCHEMA_HASH,
			.map_flags_mask = 0, .active_gen_id = gen,
		};
		if (getrandom(abi.instance_uuid, sizeof(abi.instance_uuid), 0) != sizeof(abi.instance_uuid) ||
		    bpf_map_update_elem(meta_fd, &(__u32){0}, &abi, BPF_ANY)) return -1;
		bundle_gen = gen;
		return 0;
	}
	if (tx.state == TX_PENDING) {
		struct lapis_admin_tx req = {.tx_id = tx.tx_id};
		int rc = generation_command(ADMIN_EXPIRE_TX, &req);
		if (rc && rc != -ESTALE) return -1;
		if (generation_status(&tx)) return -1;
	}
	if (tx.state != TX_CONFIRMED && tx.state != TX_EXPIRED) return -1;
	__u32 slot = lapis_active_slot(&tx);
	__u64 gen = tx.state == TX_EXPIRED ? tx.fallback_gen_id : tx.active_gen_id;
	if (lapis_bundle_read(bundle_fd, slot, &b) || b.gen_id != gen)
		return -1;
	__u32 desired_mode = cfg->flags & F_ENFORCE;
	*cfg = b.cfg;
	if (cfg->service_count > LAPIS_MAX_SERVICES) return -1;
	int repaired = bundle_gen != gen;
	int passive = !!(b.cfg.flags & F_PASSIVE);
	if (config_path[0] && (repaired || passive)) {
		char path[PATH_MAX];
		struct rev_meta meta;
		struct lapis_cfg disk = b.cfg;
		disk.acl_count = 0;
		memset(services, 0, sizeof(struct ctl_svc) * LAPIS_CTL_MAX_SERVICES);
		__u64 rev = 0;
		int present = 0;
		if (generation_file(path, sizeof(path), gen, "conf") ||
		    load_config_file(path, &disk, services, &rev, &meta, &present) ||
		    !present || meta.bundle_gen != gen) return -1;
		desired_mode = disk.flags & F_ENFORCE;
		revision = candidate_base_rev = rev;
		running_parent_rev = meta.parent_rev;
		snprintf(running_tree_id, sizeof(running_tree_id), "%s", meta.tree_id);
		snprintf(running_label, sizeof(running_label), "%s", meta.label);
	}
	if (passive) cfg->flags = (cfg->flags & ~(F_PASSIVE | F_ENFORCE)) | desired_mode;
	memset(services, 0, sizeof(struct ctl_svc) * LAPIS_CTL_MAX_SERVICES);
	for (__u32 i = 0; i < cfg->service_count; i++) {
		__u64 encoded = cfg->services[i].key;
		struct svc_key key = {.ip = encoded >> 24, .port = encoded, .proto = encoded >> 16};
		__u32 role = cfg->services[i].role;
		if (!role || (role & ~(SVC_SERVER | SVC_CLIENT | SVC_ONE_WAY)) || set_service(services, &key, role))
			return -1;
	}
	bundle_gen = gen;
	__u32 zero = 0;
	struct lapis_abi_meta abi;
	if (bpf_map_lookup_elem(meta_fd, &zero, &abi)) return -1;
	if (config_path[0]) {
		int snapshot = !history_has_snapshot(revision);
		if ((repaired || snapshot || abi.active_gen_id != gen) && persist_generation(snapshot))
			return -1;
	} else if (abi.active_gen_id != gen && persist_generation(0)) {
		return -1;
	}
	clean_generation_records(&tx);
	return 0;
}

/* Explicit flags on a warm start apply to the recovered policy and keep
 * its predecessor in the commit tree. */
int commit_startup_override(const struct lapis_cfg *cfg)
{
	struct rev_meta entries[LAPIS_HISTORY_MAX];
	int count = load_history_entries(entries, LAPIS_HISTORY_MAX);
	struct rev_meta meta = {.rev = next_history_rev(revision + 1), .parent_rev = revision};
	if (meta.rev <= revision) return -EOVERFLOW;
	compute_next_tree_id(entries, count, running_tree_id, revision, meta.tree_id, sizeof(meta.tree_id));
	snprintf(meta.label, sizeof(meta.label), "Startup override");
	struct lapis_admin_tx req;
	if (stage_generation(cfg, running_services, &meta, &req)) return -1;
	req.deadline_boot_ns = boot_ns() + 30 * L_NS;
	int rc = generation_command(ADMIN_ARM_TX, &req);
	if (!rc) rc = generation_command(ADMIN_CONFIRM_TX, &req);
	if (rc) return rc;
	*running_cfg = *cfg;
	revision = candidate_base_rev = meta.rev;
	running_parent_rev = meta.parent_rev;
	bundle_gen = req.gen_id;
	snprintf(running_tree_id, sizeof(running_tree_id), "%s", meta.tree_id);
	snprintf(running_label, sizeof(running_label), "%s", meta.label);
	return persist_generation(1);
}

int arm_attachment(const struct lapis_cfg *cfg, struct lapis_admin_tx *req)
{
	*req = (struct lapis_admin_tx){};
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle selected;
	if (generation_status(&tx) || tx.state == TX_PENDING ||
	    lapis_bundle_read(bundle_fd, lapis_active_slot(&tx), &selected)) return -1;

	/* Publish a passive fallback while detached. The journal stores the
	 * desired mode so recovery can reopen in standby and retry the attach. */
	struct rev_meta meta = running_meta();
	if (!(selected.cfg.flags & F_PASSIVE)) {
		struct lapis_admin_tx passive;
		if (stage_generation_policy(running_cfg, running_services, &meta, &passive, 1)) return -1;
		passive.deadline_boot_ns = boot_ns() + 30 * L_NS;
		int rc = generation_command(ADMIN_ARM_TX, &passive);
		if (!rc) rc = confirm_attachment(&passive);
		if (rc) {
			(void)generation_command(ADMIN_EXPIRE_TX, &passive);
			return rc;
		}
	}
	if (stage_generation(cfg, running_services, &meta, req)) return -1;
	req->first_attach = 1;
	req->deadline_boot_ns = boot_ns() + 30 * L_NS;
	return generation_command(ADMIN_ARM_TX, req);
}

int confirm_attachment(const struct lapis_admin_tx *req)
{
	if (!req->tx_id) return 0;
	int rc = generation_command(ADMIN_CONFIRM_TX, req);
	if (rc) return rc;
	bundle_gen = req->gen_id;
	return 0;
}

/* A recovered standby remains the fallback until its active timer starts. */
int activate_recovered_bundle(unsigned ifindex, unsigned inside)
{
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle selected;
	int rc = generation_status(&tx);
	if (rc) return rc < 0 ? rc : -EIO;
	if (tx.state == TX_PENDING) return -EBUSY;
	rc = lapis_bundle_read(bundle_fd, lapis_active_slot(&tx), &selected);
	if (rc) return rc < 0 ? rc : -EINVAL;
	if (!(selected.cfg.flags & F_PASSIVE))
		return run_admin(g_adm_prog, ADMIN_TIMER_START, NULL, 0) ? -EIO : 0;

	struct lapis_cfg active = *running_cfg;
	active.outside_if = ifindex;
	active.inside_if = inside;
	struct rev_meta meta = running_meta();
	struct lapis_admin_tx req;
	if (stage_generation(&active, running_services, &meta, &req))
		return -EINVAL;
	req.deadline_boot_ns = boot_ns() + 30 * L_NS;
	rc = generation_command(ADMIN_ARM_TX, &req);
	if (rc) return rc < 0 ? rc : -EIO;
	int started = !run_admin(g_adm_prog, ADMIN_TIMER_START, NULL, 0);
	rc = started ? confirm_attachment(&req) : -EIO;
	if (rc) {
		if (started) (void)run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
		(void)generation_command(ADMIN_EXPIRE_TX, &req);
		return rc < 0 ? rc : -EIO;
	}
	*running_cfg = active;
	if (candidate_cfg) { candidate_cfg->outside_if = ifindex; candidate_cfg->inside_if = inside; }
	if (rollback_cfg) { rollback_cfg->outside_if = ifindex; rollback_cfg->inside_if = inside; }
	(void)persist_generation(0);
	return 0;
}

int activate_recovered_host_bundle(unsigned ifindex)
{
	return activate_recovered_bundle(ifindex, 0);
}

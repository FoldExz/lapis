#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <ifaddrs.h>
#include <linux/if_link.h>
#include <net/if_arp.h>
#include <netpacket/packet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/vfs.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11U
#endif
#include <sys/socket.h>
#include <unistd.h>
#include <bpf/libbpf_version.h>
#if __has_include(<linux/netdev.h>) && (LIBBPF_MAJOR_VERSION > 1 || (LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 3))
#include <linux/netdev.h>
#define LAPIS_HAS_XDP_FEATURE_QUERY 1
#endif
#include "netif_xdp.h"
#include "cfg_store.h"
#include "lapis/userspace/bpffs.h"
#include "lapis/userspace/bundle.h"
#include "telemetry.h"
#include "egress.h"
#include "local_scope.h"

static int xdp_cleanup_pending;
static int host_egress_cleanup_pending;
static int host_links_pinned;
static int inline_links_pinned;

int egress_cleanup_pending(void) { return host_egress_cleanup_pending || xdp_cleanup_pending; }

static int check_xdp_pair(const unsigned ifs[2], const unsigned flags[2], const int links[2],
                          int prog_fd, unsigned *present)
{
	int rc = 0;
	*present = 0;
	struct bpf_prog_info prog = {};
	__u32 prog_size = sizeof(prog);
	int info_rc = bpf_obj_get_info_by_fd(prog_fd, &prog, &prog_size);
	if (info_rc) return info_rc;
	if (!prog.id) return -ESTALE;
	for (unsigned i = 0; i < 2; i++) {
		if (!flags[i]) continue;
		int error;
		int attached = 0;
		if (links[i] >= 0) {
			struct bpf_link_info link = {};
			__u32 size = sizeof(link);
			error = bpf_obj_get_info_by_fd(links[i], &link, &size);
			attached = link.type == BPF_LINK_TYPE_XDP && link.xdp.ifindex == ifs[i] &&
			           link.prog_id == prog.id;
		} else {
			__u32 id = 0;
			error = bpf_xdp_query_id((int)ifs[i], flags[i], &id);
			attached = prog.id == id;
		}
		if (error == -ENODEV) continue;
		if (error) rc = error;
		if (attached && !error) *present |= 1U << i;
	}
	return rc;
}

int attachment_ready(char *why, size_t n, unsigned *present)
{
	unsigned actual = 0;
	int rc = g_xdp_attached ? check_xdp_pair(g_ifs, g_attached_flags, g_link_fds,
	                                        lapis_in_prog_fd(), &actual) : 0;
	if (present) *present = actual;
	int host = running_cfg && running_cfg->topology == TOPOLOGY_HOST;
	const char *problem = xdp_cleanup_pending ? "XDP detach incomplete" :
	                      host_egress_cleanup_pending ? "Host egress detach incomplete" :
	                      rc ? "cannot verify XDP attachments" :
	                      g_xdp_attached && actual != (host ? 1U : 3U) ? "XDP attachment pair incomplete" :
	                      g_xdp_attached && host && egress_check(g_ifs[0]) ? "Host egress attachment missing" :
	                      g_xdp_attached && !host && (egress_check_slot(0, g_ifs[0]) || egress_check_slot(1, g_ifs[1])) ? "Inline egress attachment missing" :
	                      g_xdp_attached && host && !local_scope_ready(g_ifs[0]) ? "Host link or address scope unavailable" : NULL;
	if (!problem) return 0;
	snprintf(why, n, "%s", problem);
	return -1;
}

int runtime_ready(char *why, size_t n, unsigned *present)
{
	if (attachment_ready(why, n, present)) return -1;
	if (ts_fd < 0) { snprintf(why, n, "timer state unavailable"); return -1; }
	__u32 z = 0;
	struct tstate ts;
	if (bpf_map_lookup_elem(ts_fd, &z, &ts)) { snprintf(why, n, "timer state lookup failed"); return -1; }
	const char *problem = telemetry_problem(&ts);
	if (problem) { snprintf(why, n, "%s", problem); return -1; }
	if (!running_cfg) { snprintf(why, n, "configuration unavailable"); return -1; }
	double window_s = (double)running_cfg->window_ns / L_NS;
	double max_age = window_s > 5.0 ? 3 * window_s : 15.0;
	double last = last_window_at > window_grace_at ? last_window_at : window_grace_at;
	if (g_xdp_attached && mono() - last > max_age) {
		snprintf(why, n, "timer window stale");
		return -1;
	}
	return 0;
}

int g_allow_non_bpffs_for_test;

/* A04-4 / AUD-07: shared safe bpffs directory open with O_NOFOLLOW + BPF_FS_MAGIC verification. */
static int open_bpffs_dir(const char *path)
{
	return lapis_open_bpffs_dir(path, g_allow_non_bpffs_for_test);
}

int claim_pin_dir(const char *dir)
{
	if (ensure_pin_dir(dir)) return -1;
	int fd = open_bpffs_dir(dir);
	if (fd < 0) return -1;
	if (flock(fd, LOCK_EX | LOCK_NB)) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	return fd;
}

int verify_bpffs_magic(const char *path)
{
	if (!path || !*path) return 0;
	if (g_allow_non_bpffs_for_test) return 0;
	char probe[PATH_MAX];
	if (snprintf(probe, sizeof(probe), "%s", path) >= (int)sizeof(probe)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	int fd = -1;
	while ((fd = open(probe, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) < 0) {
		if (errno != ENOENT) return -1;
		char *slash = strrchr(probe, '/');
		if (!slash) return -1;
		if (slash == probe) { probe[1] = '\0'; continue; }
		*slash = '\0';
	}
	struct statfs sfs;
	int rc = fstatfs(fd, &sfs);
	int saved = errno;
	close(fd);
	if (rc != 0) {
		errno = saved;
		return -1;
	}
	if ((unsigned long)sfs.f_type != (unsigned long)BPF_FS_MAGIC) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

int iface_check_offloads(const char *ifname, int strict_offload, char *why, size_t why_len)
{
	if (!ifname || !*ifname) return 0;
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) return 0;
	char bad[128] = "";
	size_t used = 0;
	struct ifreq ifr;
	struct ethtool_value ev;
	/* Check LRO & rx-vlan-offload via ETHTOOL_GFLAGS */
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	memset(&ev, 0, sizeof(ev));
	ev.cmd = ETHTOOL_GFLAGS;
	ifr.ifr_data = (void *)&ev;
	if (ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
		if (ev.data & ETH_FLAG_LRO)
			(void)lapis_appendf(bad, sizeof(bad), &used, NULL, "%sLRO", used ? "," : "");
		if (ev.data & ETH_FLAG_RXVLAN)
			(void)lapis_appendf(bad, sizeof(bad), &used, NULL, "%srx-vlan-offload", used ? "," : "");
	}
	/* Check GRO, TSO, GSO */
	static const struct { __u32 cmd; const char *name; } checks[] = {
		{ ETHTOOL_GGRO, "GRO" },
		{ ETHTOOL_GTSO, "TSO" },
		{ ETHTOOL_GGSO, "GSO" },
	};
	for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
		memset(&ev, 0, sizeof(ev));
		ev.cmd = checks[i].cmd;
		ifr.ifr_data = (void *)&ev;
		if (ioctl(fd, SIOCETHTOOL, &ifr) == 0 && ev.data)
			(void)lapis_appendf(bad, sizeof(bad), &used, NULL, "%s%s", used ? "," : "", checks[i].name);
	}
	close(fd);
	if (used) {
		if (strict_offload) {
			snprintf(why, why_len, "offload preflight rejected %s (--strict-offload): enabled=%s", ifname, bad);
			audit_command("offload-preflight", "rejected", bad, 0);
			return -1;
		}
		audit_command("offload-preflight", "warning", bad, 0);
	}
	return 0;
}

int ensure_pin_dir(const char *dir)
{
	if (!dir || !*dir) return 0;
	if (verify_bpffs_magic(dir)) return -1;
	if (ensure_parent_dir(dir, 0700) || (mkdir(dir, 0700) && errno != EEXIST)) return -1;
	int dir_fd = open_bpffs_dir(dir);
	if (dir_fd < 0) return -1;
	int rc = 0;
	if (mkdirat(dir_fd, "progs", 0700) && errno != EEXIST) {
		rc = -1;
	} else {
		int progs_fd = openat(dir_fd, "progs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (progs_fd < 0) rc = -1;
		else close(progs_fd);
	}
	int saved = errno;
	close(dir_fd);
	if (rc) errno = saved;
	return rc;
}

/* Internal maps (.rodata/.bss/.data) belong to the compiled BPF object (e.g. ln_tab).
 * Per-instance runtime/scratch maps (timer_ctl, events, per-CPU scratch, per-window observers,
 * test hooks) start fresh on each daemon launch; persistent dataplane schema policy & ML maps
 * (cfg_bundles, blocked, verified_host, udp_pending, micro_src_policy, micro_pop_state, micro_src_state,
 * macro_state, etc.) are pinned under /sys/fs/bpf/lapis. */
static int is_pinnable_map(const struct bpf_map *map)
{
	if (bpf_map__is_internal(map)) return 0;
	const char *name = bpf_map__name(map);
	if (!name) return 0;
	if (!strcmp(name, "timer_ctl") || !strcmp(name, "pctx_scratch") ||
	    !strcmp(name, "egress_scratch") || !strcmp(name, "events") ||
	    !strcmp(name, "sockobs_scope") || !strcmp(name, "sk_established") ||
	    !strcmp(name, "sk_born") ||
	    !strcmp(name, "macro_obs_bank") || !strcmp(name, "macro_ss_bank") ||
	    !strcmp(name, "macro_rev_bank") || !strcmp(name, "macro_loss") ||
	    !strcmp(name, "macro_scratch") || !strcmp(name, "micro_src_obs_0") ||
	    !strcmp(name, "micro_src_obs_1") || !strcmp(name, "micro_src_cand") ||
	    !strcmp(name, "micro_iat_pcpu") ||
	    !strcmp(name, "test_ctx") ||
	    !strcmp(name, "test_io") || !strcmp(name, "test_macro_io") ||
	    !strcmp(name, "test_micro_io"))
		return 0;
	return 1;
}

int pinned_map_matches(const struct bpf_map *map, const struct bpf_map_info *info)
{
	if (info->type != (__u32)bpf_map__type(map) || info->key_size != bpf_map__key_size(map) ||
	    info->value_size != bpf_map__value_size(map)) return 0;
	__u32 flags = bpf_map__map_flags(map), max = bpf_map__max_entries(map);
	if (flags & BPF_F_NO_COMMON_LRU) {
		int ncpu = libbpf_num_possible_cpus();
		if (ncpu <= 0 || ncpu > LAPIS_MAXCPU) return 0;
		max = (max + (unsigned)ncpu - 1U) / (unsigned)ncpu * (unsigned)ncpu;
	}
	/* Linux kernel implicitly sets BPF_F_RDONLY_PROG on DEVMAP/DEVMAP_HASH maps at creation. */
	if (info->type == BPF_MAP_TYPE_DEVMAP || info->type == BPF_MAP_TYPE_DEVMAP_HASH)
		flags |= BPF_F_RDONLY_PROG;
	return info->max_entries == max && info->map_flags == flags;
}

/* Current dataplane schema retains these key/value layouts. Older builds used per-CPU
 * eviction lists for two maps written by the timer. Replace those maps
 * on upgrade while retaining the rest of the pinned namespace. */
static unsigned timer_lru_map_bit(const char *name)
{
	if (!strcmp(name, "micro_src_policy")) return 1U;
	if (!strcmp(name, "micro_src_state")) return 2U;
	return 0U;
}

static unsigned replace_timer_lru;
static int pinned_maps_reused;
static char g_bpf_obj_path[PATH_MAX];

void set_bpf_obj_path(const char *path)
{
	if (!path || !*path) {
		g_bpf_obj_path[0] = '\0';
		return;
	}
	(void)snprintf(g_bpf_obj_path, sizeof(g_bpf_obj_path), "%s", path);
}

int lapis_obj_sha256_file(const char *obj_path, char out[65])
{
	if (!obj_path || !*obj_path || !out) return -1;
	int fd = open(obj_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) return -1;
	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    (unsigned long long)st.st_size > (64ULL << 20)) {
		close(fd);
		return -1;
	}
	size_t total = (size_t)st.st_size;
	unsigned char *buf = malloc(total);
	if (!buf) { close(fd); return -1; }
	size_t got = 0;
	while (got < total) {
		ssize_t r = read(fd, buf + got, total - got);
		if (r < 0) {
			if (errno == EINTR) continue;
			free(buf); close(fd); return -1;
		}
		if (r == 0) { free(buf); close(fd); return -1; }
		got += (size_t)r;
	}
	close(fd);
	cfg_sha256_hex(buf, total, out);
	free(buf);
	return 0;
}

int pin_obj_sha256(const char *obj_path)
{
	if (!pin_dir[0] || !obj_path || !*obj_path) return 0;
	char sha[65];
	if (lapis_obj_sha256_file(obj_path, sha)) return -1;
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return -1;

	if (g_allow_non_bpffs_for_test) {
		(void)unlinkat(pin_fd, "bpf_obj_sha256_staging", 0);
		int fd = openat(pin_fd, "bpf_obj_sha256_staging",
		                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd < 0) { close(pin_fd); return -1; }
		char line[65];
		memcpy(line, sha, 64);
		line[64] = '\n';
		ssize_t w = write(fd, line, sizeof(line));
		int crc = close(fd);
		if (w != (ssize_t)sizeof(line) || crc ||
		    renameat(pin_fd, "bpf_obj_sha256_staging", pin_fd, "bpf_obj_sha256")) {
			(void)unlinkat(pin_fd, "bpf_obj_sha256_staging", 0);
			close(pin_fd);
			return -1;
		}
		close(pin_fd);
		return 0;
	}

	char staging[PATH_MAX];
	if (snprintf(staging, sizeof(staging), "%s/bpf_obj_sha256_staging", pin_dir) >= (int)sizeof(staging)) {
		close(pin_fd);
		return -1;
	}
	(void)unlinkat(pin_fd, "bpf_obj_sha256_staging", 0);
	int mfd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "lapis_obj_sha", sizeof(__u32), 64, 1, NULL);
	if (mfd < 0) { close(pin_fd); return -1; }
	__u32 zero = 0;
	int rc = bpf_map_update_elem(mfd, &zero, sha, BPF_ANY);
	if (!rc) (void)bpf_map_freeze(mfd);
	if (!rc) rc = bpf_obj_pin(mfd, staging);
	close(mfd);
	if (!rc && renameat(pin_fd, "bpf_obj_sha256_staging", pin_fd, "bpf_obj_sha256"))
		rc = -1;
	if (rc) (void)unlinkat(pin_fd, "bpf_obj_sha256_staging", 0);
	close(pin_fd);
	return rc ? -1 : 0;
}

int verify_pinned_obj_sha256(const char *obj_path)
{
	if (!pin_dir[0] || !obj_path || !*obj_path) return 0;
	char expected[65];
	if (lapis_obj_sha256_file(obj_path, expected)) return 0;

	if (g_allow_non_bpffs_for_test) {
		int pin_fd = open_bpffs_dir(pin_dir);
		if (pin_fd < 0) return 0;
		int fd = openat(pin_fd, "bpf_obj_sha256", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		close(pin_fd);
		if (fd < 0) return 0;
		char stored[64];
		ssize_t r = read(fd, stored, sizeof(stored));
		close(fd);
		return r == (ssize_t)sizeof(stored) && memcmp(stored, expected, 64) == 0;
	}

	char path[PATH_MAX];
	if (snprintf(path, sizeof(path), "%s/bpf_obj_sha256", pin_dir) >= (int)sizeof(path))
		return 0;
	int mfd = bpf_obj_get(path);
	if (mfd < 0) return 0;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);
	char stored[64];
	__u32 zero = 0;
	int ok = !bpf_obj_get_info_by_fd(mfd, &info, &len) &&
	         info.type == BPF_MAP_TYPE_ARRAY && info.key_size == sizeof(__u32) &&
	         info.value_size == 64 && info.max_entries == 1 &&
	         !bpf_map_lookup_elem(mfd, &zero, stored) &&
	         memcmp(stored, expected, 64) == 0;
	close(mfd);
	return ok;
}

static int pin_attach_mono_ns(__u64 ts_ns)
{
	if (!pin_dir[0] || !ts_ns) return 0;
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return -1;

	if (g_allow_non_bpffs_for_test) {
		(void)unlinkat(pin_fd, "attach_mono_ns_staging", 0);
		int fd = openat(pin_fd, "attach_mono_ns_staging",
		                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd < 0) { close(pin_fd); return -1; }
		ssize_t w = write(fd, &ts_ns, sizeof(ts_ns));
		int crc = close(fd);
		if (w != (ssize_t)sizeof(ts_ns) || crc ||
		    renameat(pin_fd, "attach_mono_ns_staging", pin_fd, "attach_mono_ns")) {
			(void)unlinkat(pin_fd, "attach_mono_ns_staging", 0);
			close(pin_fd);
			return -1;
		}
		close(pin_fd);
		return 0;
	}

	char staging[PATH_MAX];
	if (snprintf(staging, sizeof(staging), "%s/attach_mono_ns_staging", pin_dir) >= (int)sizeof(staging)) {
		close(pin_fd);
		return -1;
	}
	(void)unlinkat(pin_fd, "attach_mono_ns_staging", 0);
	int mfd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "attach_mono_ns", sizeof(__u32), sizeof(__u64), 1, NULL);
	if (mfd < 0) { close(pin_fd); return -1; }
	__u32 zero = 0;
	int rc = bpf_map_update_elem(mfd, &zero, &ts_ns, BPF_ANY);
	if (!rc) (void)bpf_map_freeze(mfd);
	if (!rc) rc = bpf_obj_pin(mfd, staging);
	close(mfd);
	if (!rc && renameat(pin_fd, "attach_mono_ns_staging", pin_fd, "attach_mono_ns"))
		rc = -1;
	if (rc) (void)unlinkat(pin_fd, "attach_mono_ns_staging", 0);
	close(pin_fd);
	return rc ? -1 : 0;
}

static int read_pinned_attach_mono_ns(__u64 *out_ns)
{
	if (!out_ns || !pin_dir[0]) return 0;
	__u64 now_ns = mono_ns();
	__u64 stored = 0;

	if (g_allow_non_bpffs_for_test) {
		int pin_fd = open_bpffs_dir(pin_dir);
		if (pin_fd < 0) return 0;
		int fd = openat(pin_fd, "attach_mono_ns", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		close(pin_fd);
		if (fd < 0) return 0;
		ssize_t r = read(fd, &stored, sizeof(stored));
		close(fd);
		if (r != (ssize_t)sizeof(stored) || !stored || stored > now_ns) return 0;
		*out_ns = stored;
		return 1;
	}

	char path[PATH_MAX];
	if (snprintf(path, sizeof(path), "%s/attach_mono_ns", pin_dir) >= (int)sizeof(path))
		return 0;
	int mfd = bpf_obj_get(path);
	if (mfd < 0) return 0;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), zero = 0;
	int ok = !bpf_obj_get_info_by_fd(mfd, &info, &len) &&
	         info.type == BPF_MAP_TYPE_ARRAY && info.key_size == sizeof(__u32) &&
	         info.value_size == sizeof(__u64) && info.max_entries == 1 &&
	         !bpf_map_lookup_elem(mfd, &zero, &stored) &&
	         stored > 0 && stored <= now_ns;
	close(mfd);
	if (!ok) return 0;
	*out_ns = stored;
	return 1;
}

static void unlink_attach_mono_ns(void)
{
	if (!pin_dir[0]) return;
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return;
	(void)unlinkat(pin_fd, "attach_mono_ns", 0);
	(void)unlinkat(pin_fd, "counter_meta", 0);
	close(pin_fd);
}

struct lapis_pinned_counter_meta {
	__u64 epoch;
	__u64 reset_mono_ns;
};

static int pin_counter_meta(__u64 epoch, __u64 reset_ns)
{
	if (!pin_dir[0] || !epoch) return 0;
	struct lapis_pinned_counter_meta meta = { .epoch = epoch, .reset_mono_ns = reset_ns };
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return -1;

	if (g_allow_non_bpffs_for_test) {
		(void)unlinkat(pin_fd, "counter_meta_staging", 0);
		int fd = openat(pin_fd, "counter_meta_staging",
		                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd < 0) { close(pin_fd); return -1; }
		ssize_t w = write(fd, &meta, sizeof(meta));
		int crc = close(fd);
		if (w != (ssize_t)sizeof(meta) || crc ||
		    renameat(pin_fd, "counter_meta_staging", pin_fd, "counter_meta")) {
			(void)unlinkat(pin_fd, "counter_meta_staging", 0);
			close(pin_fd);
			return -1;
		}
		close(pin_fd);
		return 0;
	}

	char staging[PATH_MAX];
	if (snprintf(staging, sizeof(staging), "%s/counter_meta_staging", pin_dir) >= (int)sizeof(staging)) {
		close(pin_fd);
		return -1;
	}
	(void)unlinkat(pin_fd, "counter_meta_staging", 0);
	int mfd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "counter_meta", sizeof(__u32), sizeof(meta), 1, NULL);
	if (mfd < 0) { close(pin_fd); return -1; }
	__u32 zero = 0;
	int rc = bpf_map_update_elem(mfd, &zero, &meta, BPF_ANY);
	if (!rc) (void)bpf_map_freeze(mfd);
	if (!rc) rc = bpf_obj_pin(mfd, staging);
	close(mfd);
	if (!rc && renameat(pin_fd, "counter_meta_staging", pin_fd, "counter_meta"))
		rc = -1;
	if (rc) (void)unlinkat(pin_fd, "counter_meta_staging", 0);
	close(pin_fd);
	return rc ? -1 : 0;
}

static int read_pinned_counter_meta(__u64 *epoch_out, __u64 *reset_ns_out)
{
	if (!epoch_out || !reset_ns_out || !pin_dir[0]) return 0;
	__u64 now_ns = mono_ns();
	struct lapis_pinned_counter_meta meta = {};

	if (g_allow_non_bpffs_for_test) {
		int pin_fd = open_bpffs_dir(pin_dir);
		if (pin_fd < 0) return 0;
		int fd = openat(pin_fd, "counter_meta", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		close(pin_fd);
		if (fd < 0) return 0;
		ssize_t r = read(fd, &meta, sizeof(meta));
		close(fd);
		if (r != (ssize_t)sizeof(meta) || !meta.epoch || !meta.reset_mono_ns || meta.reset_mono_ns > now_ns)
			return 0;
		*epoch_out = meta.epoch;
		*reset_ns_out = meta.reset_mono_ns;
		return 1;
	}

	char path[PATH_MAX];
	if (snprintf(path, sizeof(path), "%s/counter_meta", pin_dir) >= (int)sizeof(path))
		return 0;
	int mfd = bpf_obj_get(path);
	if (mfd < 0) return 0;
	struct bpf_map_info info = {};
	__u32 len = sizeof(info), zero = 0;
	int ok = !bpf_obj_get_info_by_fd(mfd, &info, &len) &&
	         info.type == BPF_MAP_TYPE_ARRAY && info.key_size == sizeof(__u32) &&
	         info.value_size == sizeof(meta) && info.max_entries == 1 &&
	         !bpf_map_lookup_elem(mfd, &zero, &meta) &&
	         meta.epoch > 0 && meta.reset_mono_ns > 0 && meta.reset_mono_ns <= now_ns;
	close(mfd);
	if (!ok) return 0;
	*epoch_out = meta.epoch;
	*reset_ns_out = meta.reset_mono_ns;
	return 1;
}

static int legacy_timer_lru(const struct bpf_map *map, const struct bpf_map_info *info)
{
	if (!timer_lru_map_bit(bpf_map__name(map)) || bpf_map__map_flags(map) ||
	    bpf_map__type(map) != BPF_MAP_TYPE_LRU_HASH || info->type != BPF_MAP_TYPE_LRU_HASH ||
	    info->map_flags != BPF_F_NO_COMMON_LRU || info->key_size != bpf_map__key_size(map) ||
	    info->value_size != bpf_map__value_size(map)) return 0;
	int cpus = libbpf_num_possible_cpus();
	if (cpus <= 0 || cpus > LAPIS_MAXCPU) return 0;
	unsigned count = bpf_map__max_entries(map);
	unsigned ncpu = (unsigned)cpus;
	return info->max_entries == (count + ncpu - 1U) / ncpu * ncpu;
}

int pinned_meta_matches(const struct lapis_runtime_meta *meta)
{
	static const __u8 zero[16];
	return meta->version == LAPIS_SCHEMA_VERSION && meta->schema_hash == LAPIS_SCHEMA_HASH &&
	       meta->map_flags_mask == 0 && meta->active_gen_id &&
	       meta->active_gen_id <= LAPIS_GEN_MAX && memcmp(meta->instance_uuid, zero, sizeof(zero));
}

/* BPF_OBJ_GET opens bpffs objects. The metadata must authorize the layout
 * before any of the pinned maps are handed back to libbpf. */
int reuse_pinned_maps(struct bpf_object *obj)
{
	replace_timer_lru = 0;
	pinned_maps_reused = 0;
	if (!pin_dir[0]) return 0;
	char path[PATH_MAX];
	if (snprintf(path, sizeof(path), "%s/maps/runtime_meta", pin_dir) >= (int)sizeof(path)) return -1;
	int meta_fd = bpf_obj_get(path);
	if (meta_fd < 0 && errno != ENOENT) return -1;
	int has_meta = meta_fd >= 0;
	if (has_meta) {
		struct lapis_runtime_meta meta;
		struct bpf_map_info info = {};
		__u32 len = sizeof(info), zero = 0;
		struct bpf_map *map = bpf_object__find_map_by_name(obj, "runtime_meta");
		int rc = !map || bpf_obj_get_info_by_fd(meta_fd, &info, &len) ||
		         !pinned_map_matches(map, &info) || bpf_map_lookup_elem(meta_fd, &zero, &meta) ||
		         !pinned_meta_matches(&meta);
		close(meta_fd);
		if (rc) { fprintf(stderr, "pinned runtime metadata does not match this build\n"); return -1; }
	}
	struct bpf_map *map;
	bpf_object__for_each_map(map, obj) {
		if (!is_pinnable_map(map)) continue;
		const char *name = bpf_map__name(map);
		if (snprintf(path, sizeof(path), "%s/maps/%s", pin_dir, name) >= (int)sizeof(path))
			return -1;
		int fd = bpf_obj_get(path);
		if (fd >= 0) {
			struct bpf_map_info info = {};
			__u32 len = sizeof(info);
			int rc = !has_meta || bpf_obj_get_info_by_fd(fd, &info, &len);
			if (!rc && legacy_timer_lru(map, &info))
				replace_timer_lru |= timer_lru_map_bit(name);
			else if (!rc)
				rc = !pinned_map_matches(map, &info) || bpf_map__reuse_fd(map, fd);
			close(fd);
			if (rc) { fprintf(stderr, "cannot reuse pinned map %s\n", name); return -1; }
		} else if (errno != ENOENT || has_meta) {
			fprintf(stderr, "cannot open pinned map %s: %s\n", name, strerror(errno));
			return -1;
		}
	}
	pinned_maps_reused = has_meta && !replace_timer_lru;
	return 0;
}

static int discard_unpublished_maps(struct bpf_object *obj, int pin_fd, const char *staging_name)
{
	int stage_fd = openat(pin_fd, staging_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (stage_fd < 0) return errno == ENOENT ? 0 : -1;
	struct bpf_map *map;
	int rc = 0;
	bpf_object__for_each_map(map, obj) {
		if (!is_pinnable_map(map)) continue;
		if (unlinkat(stage_fd, bpf_map__name(map), 0) && errno != ENOENT) {
			rc = -1;
			break;
		}
	}
	int saved = errno;
	close(stage_fd);
	if (rc) { errno = saved; return -1; }
	return unlinkat(pin_fd, staging_name, AT_REMOVEDIR) && errno != ENOENT ? -1 : 0;
}

static int publish_timer_lru_maps(struct bpf_object *obj, int pin_fd)
{
	if (!replace_timer_lru) return 0;
	if (mkdirat(pin_fd, "maps_staging", 0700)) return -1;
	int rc = 0;
	struct bpf_map *map;
	bpf_object__for_each_map(map, obj) {
		const char *name = bpf_map__name(map);
		if (!(timer_lru_map_bit(name) & replace_timer_lru)) continue;
		char path[PATH_MAX];
		int len = snprintf(path, sizeof(path), "%s/maps_staging/%s", pin_dir, name);
		if (len < 0 || len >= (int)sizeof(path) || bpf_obj_pin(bpf_map__fd(map), path)) {
			rc = -1;
			break;
		}
	}
	if (!rc) {
		bpf_object__for_each_map(map, obj) {
			const char *name = bpf_map__name(map);
			if (!(timer_lru_map_bit(name) & replace_timer_lru)) continue;
			char from[64], to[64];
			snprintf(from, sizeof(from), "maps_staging/%s", name);
			snprintf(to, sizeof(to), "maps/%s", name);
			if (renameat(pin_fd, from, pin_fd, to)) { rc = -1; break; }
		}
	}
	int saved = errno;
	int cleaned = discard_unpublished_maps(obj, pin_fd, "maps_staging");
	if (rc) errno = saved;
	return rc ? rc : cleaned;
}

static int pin_maps(struct bpf_object *obj, int pin_fd)
{
	char staging[PATH_MAX], path[PATH_MAX];
	if (snprintf(staging, sizeof(staging), "%s/maps_staging", pin_dir) >= (int)sizeof(staging))
		return -1;

	/* The instance lock covers this directory. A previous interrupted
	 * publication can only have left daemon-owned names in staging. */
	if (discard_unpublished_maps(obj, pin_fd, "maps_staging")) return -1;
	int maps_fd = openat(pin_fd, "maps", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (maps_fd >= 0) {
		int exists = faccessat(maps_fd, "runtime_meta", F_OK, AT_SYMLINK_NOFOLLOW);
		int saved = errno;
		close(maps_fd);
		if (exists == 0) return publish_timer_lru_maps(obj, pin_fd);
		if (saved != ENOENT) { errno = saved; return -1; }
	} else if (errno != ENOENT) {
		return -1;
	}
	if (mkdirat(pin_fd, "maps_staging", 0700)) return -1;

	int rc = 0;
	struct bpf_map *map;
	bpf_object__for_each_map(map, obj) {
		if (!is_pinnable_map(map)) continue;
		if (snprintf(path, sizeof(path), "%s/%s", staging, bpf_map__name(map)) >= (int)sizeof(path) ||
		    bpf_obj_pin(bpf_map__fd(map), path)) {
			rc = -1;
			break;
		}
	}
	if (!rc && !renameat(pin_fd, "maps_staging", pin_fd, "maps")) return 0;
	int saved = errno;
	(void)discard_unpublished_maps(obj, pin_fd, "maps_staging");
	errno = saved;
	return -1;
}

int pin_object(struct bpf_object *obj)
{
	if (!pin_dir[0]) return 0;
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return -1;
	if (pin_maps(obj, pin_fd)) {
		int saved = errno;
		close(pin_fd);
		errno = saved;
		return -1;
	}
	int progs_fd = openat(pin_fd, "progs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (progs_fd < 0) {
		int saved = errno;
		close(pin_fd);
		errno = saved;
		return -1;
	}
	int rc = 0;
	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		char path[PATH_MAX];
		const char *name = bpf_program__name(prog);
		if (bpf_program__fd(prog) < 0 || !strcmp(name, "lapis_admin") || !strcmp(name, "lapis_sockops") ||
		    bpf_program__type(prog) == BPF_PROG_TYPE_SCHED_CLS) continue;
		if (snprintf(path, sizeof(path), "%s/progs/%s", pin_dir, name) >= (int)sizeof(path)) {
			rc = -1;
			break;
		}
		if (unlinkat(progs_fd, name, 0) && errno != ENOENT) {
			rc = -1;
			break;
		}
		if (bpf_program__pin(prog, path)) {
			rc = -1;
			break;
		}
	}
	int saved = errno;
	close(progs_fd);
	close(pin_fd);
	if (rc) errno = saved;
	return rc;
}

static int mask_prefix_len(__u32 mask_be)
{
	__u32 h = ntohl(mask_be);
	int n = 0;
	while (h & 0x80000000U) { n++; h <<= 1; }
	return n;
}

static void read_sysfs_token(const char *path, char *out, size_t n, const char *fallback)
{
	snprintf(out, n, "%s", fallback);
	FILE *f = fopen(path, "re");
	if (!f) return;
	if (fgets(out, (int)n, f)) {
		size_t l = strlen(out);
		while (l && (out[l - 1] == '\n' || out[l - 1] == '\r' || out[l - 1] == ' '))
			out[--l] = '\0';
	}
	fclose(f);
}

static int read_sysfs_int(const char *path, int fallback)
{
	char buf[32];
	read_sysfs_token(path, buf, sizeof(buf), "");
	if (!buf[0]) return fallback;
	char *end; errno = 0;
	long v = strtol(buf, &end, 10);
	return (errno || *end) ? fallback : (int)v;
}

static void read_driver_name(const char *ifname, char *out, size_t n)
{
	char linkpath[PATH_MAX], target[PATH_MAX];
	snprintf(out, n, "virtual");
	if (snprintf(linkpath, sizeof(linkpath), "/sys/class/net/%s/device/driver", ifname) >= (int)sizeof(linkpath))
		return;
	ssize_t r = readlink(linkpath, target, sizeof(target) - 1);
	if (r <= 0) return;
	target[r] = '\0';
	const char *base = strrchr(target, '/');
	const char *src = base ? base + 1 : target;
	snprintf(out, n, "%.*s", (int)(n - 1), src);
}

static void mark_default_routes(struct netif_info *list, int count)
{
	FILE *f = fopen("/proc/net/route", "re");
	if (!f) return;
	char line[256];
	if (!fgets(line, sizeof(line), f)) { fclose(f); return; } /* header */
	while (fgets(line, sizeof(line), f)) {
		char ifn[IFNAMSIZ];
		unsigned long dest = 1, gw = 0, flags = 0, mask = 1;
		int rc = sscanf(line, "%15s %lx %lx %lx %*d %*d %*d %lx", ifn, &dest, &gw, &flags, &mask);
		if (rc == 5 && dest == 0 && mask == 0 && (flags & 0x1 /* RTF_UP */)) {
			for (int i = 0; i < count; i++)
				if (!strcmp(list[i].name, ifn)) list[i].has_default_route = 1;
		}
	}
	fclose(f);
}

int iface_check_ethernet(const char *ifname, char *why, size_t why_len)
{
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct ifreq ifr = {};
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	int error = s < 0 || ioctl(s, SIOCGIFHWADDR, &ifr) ? errno : 0;
	if (s >= 0) close(s);
	if (error) snprintf(why, why_len, "cannot verify interface %s hardware type: %s", ifname, strerror(error));
	else if (ifr.ifr_hwaddr.sa_family == ARPHRD_LOOPBACK)
		snprintf(why, why_len, "loopback interface cannot be attached");
	else if (ifr.ifr_hwaddr.sa_family != ARPHRD_ETHER)
		snprintf(why, why_len, "interface %s needs an Ethernet header", ifname);
	else return 0;
	return -1;
}

static enum native_support probe_native_xdp(unsigned ifindex, __u32 *prog_id)
{
	if (!ifindex) return NATIVE_UNKNOWN;
	enum native_support support = NATIVE_UNKNOWN;
#ifdef LAPIS_HAS_XDP_FEATURE_QUERY
	LIBBPF_OPTS(bpf_xdp_query_opts, query);
	int rc = bpf_xdp_query((int)ifindex, 0, &query);
	if (prog_id) *prog_id = query.prog_id;
	/* libbpf also returns zero flags when the kernel has no netdev query. */
	if (!rc && query.feature_flags)
		support = query.feature_flags & NETDEV_XDP_ACT_BASIC ? NATIVE_SUPPORTED : NATIVE_UNSUPPORTED;
	if (query.drv_prog_id) support = NATIVE_SUPPORTED;
#else
	if (prog_id) (void)bpf_xdp_query_id((int)ifindex, 0, prog_id);
#endif
	if (ifindex == native_rejected_ifindex[0] || ifindex == native_rejected_ifindex[1])
		return NATIVE_UNSUPPORTED;
	return support;
}

int discover_interfaces(struct netif_info *list, int max_n)
{
	struct ifaddrs *ifap = NULL;
	if (getifaddrs(&ifap)) return -1;
	int count = 0;
	for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
		if (!ifa->ifa_name || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
		int idx = -1;
		for (int i = 0; i < count; i++)
			if (!strcmp(list[i].name, ifa->ifa_name)) { idx = i; break; }
		if (idx < 0) {
			if (count >= max_n) continue;
			idx = count++;
			memset(&list[idx], 0, sizeof(list[idx]));
			snprintf(list[idx].name, sizeof(list[idx].name), "%s", ifa->ifa_name);
			list[idx].ifindex = if_nametoindex(ifa->ifa_name);
			list[idx].flags = ifa->ifa_flags;
			list[idx].prefix_len = -1;
		}
		if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_PACKET) {
			const struct sockaddr_ll *sll = (const struct sockaddr_ll *)ifa->ifa_addr;
			if (sll->sll_halen == 6) {
				snprintf(list[idx].mac, sizeof(list[idx].mac),
					"%02x:%02x:%02x:%02x:%02x:%02x",
					sll->sll_addr[0], sll->sll_addr[1], sll->sll_addr[2],
					sll->sll_addr[3], sll->sll_addr[4], sll->sll_addr[5]);
			}
		} else if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET && !list[idx].ipv4[0]) {
			const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
			inet_ntop(AF_INET, &sin->sin_addr, list[idx].ipv4, sizeof(list[idx].ipv4));
			list[idx].ip_be = sin->sin_addr.s_addr;
			if (ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET) {
				const struct sockaddr_in *sm = (const struct sockaddr_in *)ifa->ifa_netmask;
				list[idx].mask_be = sm->sin_addr.s_addr;
				list[idx].prefix_len = mask_prefix_len(sm->sin_addr.s_addr);
			}
		}
	}
	freeifaddrs(ifap);
	mark_default_routes(list, count);
	for (int i = 0; i < count; i++) {
		char p[PATH_MAX];
		snprintf(p, sizeof(p), "/sys/class/net/%s/operstate", list[i].name);
		const char *fb = ((list[i].flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)) ? "up" : "down";
		read_sysfs_token(p, list[i].operstate, sizeof(list[i].operstate), fb);
		snprintf(p, sizeof(p), "/sys/class/net/%s/mtu", list[i].name);
		list[i].mtu = read_sysfs_int(p, 0);
		read_driver_name(list[i].name, list[i].driver, sizeof(list[i].driver));
		list[i].native_support = probe_native_xdp(list[i].ifindex, &list[i].xdp_prog_id);
	}
	return count;
}

static const char *interface_role(const struct netif_info *ni)
{
	if (g_xdp_attached && ni->ifindex && ni->ifindex == g_ifs[0]) return "attached_outside";
	if (g_xdp_attached && ni->ifindex && ni->ifindex == g_ifs[1]) return "attached_inside";
	/* Prefer explicit configured outside_net/inside_net over default route so a management NIC
	 * carrying the host default route is not confused with the inline data-plane outside NIC. */
	if (running_cfg && ni->ip_be) {
		__u32 outside_mask = running_cfg->outside_mask, inside_mask = running_cfg->inside_mask;
		int outside = outside_mask && (ni->ip_be & outside_mask) == (running_cfg->outside_net & outside_mask);
		int inside = inside_mask && (ni->ip_be & inside_mask) == (running_cfg->inside_net & inside_mask);
		if (outside && inside) return "hint_ambiguous";
		if (outside) return "hint_outside";
		if (inside) return "hint_inside";
	}
	if (ni->has_default_route) return "hint_default_route";
	return "available";
}

size_t format_interfaces_text(char *out, size_t n, const struct netif_info *list, int count, int with_ok)
{
	if (!out || !n) return 0;
	size_t used = 0;
	out[0] = '\0';
	if (with_ok && lapis_appendf(out, n, &used, NULL, "OK\n")) return used;
	if (count <= 0) {
		(void)lapis_appendf(out, n, &used, NULL, "(none)\n");
		return used;
	}
	for (int i = 0; i < count; i++) {
		char ipcol[32];
		if (list[i].ipv4[0] && list[i].prefix_len >= 0)
			snprintf(ipcol, sizeof(ipcol), "%s/%d", list[i].ipv4, list[i].prefix_len);
		else if (list[i].ipv4[0])
			snprintf(ipcol, sizeof(ipcol), "%s", list[i].ipv4);
		else
			snprintf(ipcol, sizeof(ipcol), "none");
		size_t mark = used;
		if (lapis_appendf(out, n, &used, NULL,
		                  "name=%s ifindex=%u state=%s mtu=%d mac=%s ipv4=%s driver=%s xdp_prog_id=%u role=%s\n",
		                  list[i].name, list[i].ifindex, list[i].operstate, list[i].mtu,
		                  list[i].mac[0] ? list[i].mac : "none", ipcol, list[i].driver,
		                  list[i].xdp_prog_id, interface_role(&list[i]))) {
			used = mark;
			out[used] = '\0';
			break;
		}
	}
	return used;
}

static void json_escape_str(char *dst, size_t n, const char *s)
{
	if (!dst || !n) return;
	size_t j = 0;
	for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p && j + 1 < n; p++) {
		unsigned char ch = *p;
		if (ch == '"' || ch == '\\') {
			if (j + 2 >= n) break;
			dst[j++] = '\\';
			dst[j++] = (char)ch;
		} else if (ch < 0x20) {
			if (j + 6 >= n) break;
			snprintf(dst + j, n - j, "\\u%04x", ch);
			j += 6;
		} else {
			dst[j++] = (char)ch;
		}
	}
	dst[j] = '\0';
}

size_t format_interfaces_json(char *out, size_t n, const struct netif_info *list, int count, int with_ok)
{
	if (!out || n < 3) return 0;
	size_t cap = n - 2, used = 0;
	out[0] = '\0';
	if (lapis_appendf(out, cap, &used, NULL, "%s[", with_ok ? "OK " : "")) return used;
	for (int i = 0; i < count; i++) {
		const char *native = list[i].native_support == NATIVE_SUPPORTED ? "supported" :
		                     list[i].native_support == NATIVE_UNSUPPORTED ? "unsupported" : "unknown";
		char qname[IF_NAMESIZE * 2 + 2], qstate[32], qmac[32], qdrv[128];
		json_escape_str(qname, sizeof(qname), list[i].name);
		json_escape_str(qstate, sizeof(qstate), list[i].operstate);
		json_escape_str(qmac, sizeof(qmac), list[i].mac);
		json_escape_str(qdrv, sizeof(qdrv), list[i].driver);
		size_t mark = used;
		if (lapis_appendf(out, cap, &used, NULL,
		                  "%s{\"name\":\"%s\",\"ifindex\":%u,\"state\":\"%s\",\"mtu\":%d,"
		                  "\"mac\":\"%s\",\"ipv4\":\"%s\",\"prefix\":%d,\"driver\":\"%s\","
		                  "\"xdp_attached\":%s,\"xdp_prog_id\":%u,\"default_route\":%s,\"role\":\"%s\",\"native_xdp\":\"%s\"}",
		                  i ? "," : "", qname, list[i].ifindex, qstate, list[i].mtu,
		                  qmac, list[i].ipv4, list[i].prefix_len, qdrv,
		                  list[i].xdp_prog_id ? "true" : "false", list[i].xdp_prog_id,
		                  list[i].has_default_route ? "true" : "false", interface_role(&list[i]), native)) {
			used = mark;
			out[used] = '\0';
			break;
		}
	}
	(void)lapis_appendf(out, n, &used, NULL, "]\n");
	return used;
}

int run_admin(struct bpf_program *p, unsigned char cmd, char *why, size_t why_len)
{
	unsigned char in[64] = { 0 }, out[64];
	in[14] = cmd;
	LIBBPF_OPTS(bpf_test_run_opts, t, .data_in = in, .data_size_in = 64, .data_out = out,
	            .data_size_out = sizeof(out), .repeat = 1);
	int rc = bpf_prog_test_run_opts(bpf_program__fd(p), &t);
	if (!rc && t.retval == XDP_PASS) return 0;
	if (!why) return -1;
	if (rc) {
		snprintf(why, why_len, "timer command failed in BPF_PROG_TEST_RUN: %s", strerror(-rc));
		return -1;
	}
	struct lapis_timer_diag diag = {};
	if (t.data_size_out >= LAPIS_TIMER_DIAG_OFFSET + sizeof(diag))
		memcpy(&diag, out + LAPIS_TIMER_DIAG_OFFSET, sizeof(diag));
	static const char *const stage[] = {
		[TIMER_INIT] = "bpf_timer_init", [TIMER_CALLBACK] = "bpf_timer_set_callback",
		[TIMER_START] = "bpf_timer_start", [TIMER_CANCEL] = "bpf_timer_cancel",
	};
	if (diag.stage > 0 && diag.stage < sizeof(stage) / sizeof(stage[0]) && diag.error < 0 && diag.error >= -4095)
		snprintf(why, why_len, "%s failed: %s (%d)", stage[diag.stage], strerror(-diag.error), diag.error);
	else
		snprintf(why, why_len, "timer command failed before XDP attach (admin verdict %u)", t.retval);
	return -1;
}

static int legacy_attachment_gone(unsigned ifindex, unsigned flags, int fd)
{
	__u32 installed = 0;
	int rc = bpf_xdp_query_id((int)ifindex, flags, &installed);
	if (rc) return rc == -ENODEV;
	if (!installed) return 1;
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);
	return !bpf_obj_get_info_by_fd(fd, &info, &len) && info.id != installed;
}

/* Clear each attachment only once its link is closed or its legacy
 * program is gone. Keep owned attachments available for a retry. */
static void detach_all(const unsigned ifs[2], unsigned att[2], int link_fds[2], int fd)
{
	LIBBPF_OPTS(bpf_xdp_attach_opts, opts, .old_prog_fd = fd);
	for (int j = 0; j < 2; j++) {
		if (link_fds[j] >= 0) {
			close(link_fds[j]);
			link_fds[j] = -1;
		} else if (att[j]) {
			int rc = bpf_xdp_detach((int)ifs[j], att[j], &opts);
			if (rc && rc != -ENODEV && !legacy_attachment_gone(ifs[j], att[j], fd)) {
				fprintf(stderr, "detach failed on ifindex %u: %s\n", ifs[j], strerror(-rc));
				continue;
			}
		}
		att[j] = 0;
	}
}

static void remember_attachment(const unsigned ifs[2], const char *const names[2],
                                const unsigned att[2], const int link_fds[2], unsigned fallback)
{
	g_xdp_attached = !!(att[0] || att[1]);
	g_native_fallback = 0;
	for (int j = 0; j < 2; j++) {
		g_ifs[j] = att[j] ? ifs[j] : 0;
		g_attached_flags[j] = att[j];
		g_link_fds[j] = link_fds[j];
		if (att[j]) g_native_fallback |= fallback & (1U << j);
		snprintf(g_ifnames[j], sizeof(g_ifnames[j]), "%s", att[j] ? names[j] : "");
	}
}

/* Attach LAPIS XDP program to an explicit (outside, inside) interface pair.
 * Used at startup and by ATTACH. A failed pair attach closes any acquired
 * links, stops the timer, and expires the arm request.
 * D04: When pinning is requested (pin_dir non-empty), bpf_link is mandatory —
 * never silently fall back to unpinned legacy bpf_xdp_attach. */
static int attach_one(unsigned ifindex, int fd, unsigned flags, int require_link, int *link_fd)
{
	/* Use bpf_link where supported. Legacy attach must preserve any existing program. */
	LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = flags);
	int link = bpf_link_create(fd, (int)ifindex, BPF_XDP, &opts);
	if (link >= 0) {
		*link_fd = link;
		return 0;
	}
	if (require_link) return (link == -EINVAL || link == -EOPNOTSUPP) ? -EOPNOTSUPP : link;
	if (link != -EINVAL && link != -EOPNOTSUPP) return link;
	return bpf_xdp_attach((int)ifindex, fd, flags | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL);
}

static int host_link_paths(const char *name, char dir[PATH_MAX], char rx[PATH_MAX], char tx[PATH_MAX])
{
	return snprintf(dir, PATH_MAX, "%s/%s", pin_dir, name) >= PATH_MAX ||
	       snprintf(rx, PATH_MAX, "%s/xdp", dir) >= PATH_MAX ||
	       snprintf(tx, PATH_MAX, "%s/egress", dir) >= PATH_MAX ? -ENAMETOOLONG : 0;
}

static int remove_pin_subdir(const char *name, const char *const entries[], size_t count)
{
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return errno == ENOENT ? 0 : -errno;
	int sub_fd = openat(pin_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (sub_fd < 0) {
		int rc = errno == ENOENT ? 0 : -errno;
		close(pin_fd);
		return rc;
	}
	int rc = 0;
	for (size_t i = 0; i < count; i++) {
		if (unlinkat(sub_fd, entries[i], 0) && errno != ENOENT) {
			rc = -errno;
			break;
		}
	}
	close(sub_fd);
	if (!rc && unlinkat(pin_fd, name, AT_REMOVEDIR) && errno != ENOENT)
		rc = -errno;
	close(pin_fd);
	return rc;
}

static int remove_host_pins(const char *name)
{
	static const char *const entries[] = { "xdp", "egress" };
	return remove_pin_subdir(name, entries, sizeof(entries) / sizeof(entries[0]));
}

static int pin_host_links(int rx, int tx)
{
	if (!pin_dir[0]) return 0;
	if (rx < 0) return -EOPNOTSUPP;
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return -errno;
	char stage[PATH_MAX], xdp[PATH_MAX], egress[PATH_MAX];
	if (host_link_paths("links_staging", stage, xdp, egress)) {
		close(pin_fd);
		return -ENAMETOOLONG;
	}
	int clean_rc = remove_host_pins("links_staging");
	if (clean_rc) {
		close(pin_fd);
		return clean_rc;
	}
	if (mkdirat(pin_fd, "links_staging", 0700)) {
		int rc = -errno;
		close(pin_fd);
		return rc;
	}
	int rc = bpf_obj_pin(rx, xdp);
	if (!rc && tx >= 0) rc = bpf_obj_pin(tx, egress);
	if (!rc && renameat(pin_fd, "links_staging", pin_fd, "links")) rc = -errno;
	close(pin_fd);
	if (rc) { (void)remove_host_pins("links_staging"); return rc; }
	host_links_pinned = 1;
	return 0;
}

static int inline_link_paths(const char *name, char dir[PATH_MAX], char paths[2][PATH_MAX],
                             char tx_paths[2][PATH_MAX])
{
	if (snprintf(dir, PATH_MAX, "%s/%s", pin_dir, name) >= PATH_MAX ||
	    snprintf(paths[0], PATH_MAX, "%s/outside", dir) >= PATH_MAX ||
	    snprintf(paths[1], PATH_MAX, "%s/inside", dir) >= PATH_MAX)
		return -ENAMETOOLONG;
	if (tx_paths &&
	    (snprintf(tx_paths[0], PATH_MAX, "%s/egress_outside", dir) >= PATH_MAX ||
	     snprintf(tx_paths[1], PATH_MAX, "%s/egress_inside", dir) >= PATH_MAX))
		return -ENAMETOOLONG;
	return 0;
}

static int remove_inline_pins(const char *name)
{
	static const char *const entries[] = { "outside", "inside", "egress_outside", "egress_inside" };
	return remove_pin_subdir(name, entries, sizeof(entries) / sizeof(entries[0]));
}

/* A19-6/D04: pin both inline XDP links and inline TCX egress links symmetrically; reject unpinned when pin_dir set. */
static int pin_inline_links(const int links[2], const int tx_links[2])
{
	if (!pin_dir[0]) return 0;
	if (links[0] < 0 || links[1] < 0) return -EOPNOTSUPP;
	int pin_fd = open_bpffs_dir(pin_dir);
	if (pin_fd < 0) return -errno;
	char dir[PATH_MAX], paths[2][PATH_MAX], tx_paths[2][PATH_MAX];
	int rc = inline_link_paths("inline_links_staging", dir, paths, tx_paths);
	if (rc) {
		close(pin_fd);
		return -ENAMETOOLONG;
	}
	rc = remove_inline_pins("inline_links_staging");
	if (rc) {
		close(pin_fd);
		return rc;
	}
	if (mkdirat(pin_fd, "inline_links_staging", 0700)) {
		rc = -errno;
		close(pin_fd);
		return rc;
	}
	rc = bpf_obj_pin(links[0], paths[0]);
	if (!rc) rc = bpf_obj_pin(links[1], paths[1]);
	if (!rc && tx_links[0] >= 0) rc = bpf_obj_pin(tx_links[0], tx_paths[0]);
	if (!rc && tx_links[1] >= 0) rc = bpf_obj_pin(tx_links[1], tx_paths[1]);
	if (!rc && renameat(pin_fd, "inline_links_staging", pin_fd, "inline_links")) rc = -errno;
	close(pin_fd);
	if (rc) { (void)remove_inline_pins("inline_links_staging"); return rc; }
	inline_links_pinned = 1;
	return 0;
}

/* Validate requested bindings before startup flags can publish a new policy.
 * Recovery repeats these checks immediately before replacing link programs. */
int validate_pinned_pair_binding(const char *outside, const char *inside, enum attach_mode mode)
{
	if (!pin_dir[0]) return 0;
	char dir[PATH_MAX], paths[2][PATH_MAX];
	int rc = inside ? inline_link_paths("inline_links", dir, paths, NULL) :
	                  host_link_paths("links", dir, paths[0], paths[1]);
	if (rc) return rc;
	struct stat st;
	if (lstat(dir, &st)) return errno == ENOENT ? 0 : -errno;
	if (!S_ISDIR(st.st_mode)) return -EINVAL;
	const char *names[2] = {outside, inside};
	int count = inside ? 2 : 1, detached = 0;
	for (int i = 0; i < count; i++) {
		unsigned index = if_nametoindex(names[i]);
		if (!index) return -ENODEV;
		int link = bpf_obj_get(paths[i]);
		if (link < 0) return -errno;
		struct bpf_link_info info = {};
		__u32 len = sizeof(info);
		rc = bpf_obj_get_info_by_fd(link, &info, &len);
		close(link);
		if (rc) return rc;
		if (info.type != BPF_LINK_TYPE_XDP) return -EINVAL;
		if (!info.xdp.ifindex) { detached++; continue; }
		if (info.xdp.ifindex != index) return -ESTALE;
		LIBBPF_OPTS(bpf_xdp_query_opts, query);
		if ((rc = bpf_xdp_query((int)index, 0, &query))) return rc;
		if (query.prog_id != info.prog_id ||
		    (mode == ATTACH_NATIVE && query.attach_mode != XDP_ATTACHED_DRV) ||
		    (mode == ATTACH_GENERIC && query.attach_mode != XDP_ATTACHED_SKB)) return -EBUSY;
	}
	return detached && detached != count ? -ESTALE : 0;
}

void warm_adopt_release(void)
{
	if (g_in_prog_fd >= 0) {
		close(g_in_prog_fd);
		g_in_prog_fd = -1;
	}
	egress_close_adopted_prog_fd();
}

static int map_ids_contain(const __u32 *ids, __u32 n, __u32 target)
{
	if (!target) return 0;
	for (__u32 i = 0; i < n; i++)
		if (ids[i] == target) return 1;
	return 0;
}

static int collect_prog_unpinned_maps(struct bpf_object *obj, const __u32 *ids, __u32 n,
                                      struct bpf_map **maps_out, int *fds_out,
                                      size_t *count, size_t cap)
{
	for (__u32 i = 0; i < n; i++) {
		int mfd = bpf_map_get_fd_by_id(ids[i]);
		if (mfd < 0) return -1;
		struct bpf_map_info minfo = {};
		__u32 mlen = sizeof(minfo);
		if (bpf_obj_get_info_by_fd(mfd, &minfo, &mlen)) {
			close(mfd);
			return -1;
		}
		struct bpf_map *m = bpf_object__find_map_by_name(obj, minfo.name);
		if (!m || bpf_map__is_internal(m) || bpf_map__fd(m) >= 0) {
			close(mfd);
			continue;
		}
		int dup_seen = 0;
		for (size_t j = 0; j < *count; j++) {
			if (maps_out[j] == m) { dup_seen = 1; break; }
		}
		if (dup_seen) {
			close(mfd);
			continue;
		}
		if (!pinned_map_matches(m, &minfo) || *count >= cap) {
			close(mfd);
			return -1;
		}
		maps_out[*count] = m;
		fds_out[*count] = mfd;
		(*count)++;
	}
	return 0;
}

/* Mutate BPF object for warm-adoption: bind shared unpinned maps and disable autoload on
 * already-running XDP/TCX programs. Any failure here leaves `obj` partially mutated so the
 * caller MUST abort instead of falling back to cold bpf_object__load(). */
int warm_adopt_apply_mutations(struct bpf_object *obj, struct bpf_map *const *shared_maps,
                               int *shared_fds, size_t n_shared, int need_sockops)
{
	int rc = 0;
	for (size_t i = 0; i < n_shared; i++) {
		if (!rc) {
			if (!shared_maps[i] || shared_fds[i] < 0 ||
			    bpf_map__reuse_fd(shared_maps[i], shared_fds[i]))
				rc = -1;
		}
		if (shared_fds[i] >= 0) {
			close(shared_fds[i]);
			shared_fds[i] = -1;
		}
	}
	if (rc || !obj) return -1;
	struct bpf_program *in_p = bpf_object__find_program_by_name(obj, "lapis_in");
	struct bpf_program *eg_tcx = bpf_object__find_program_by_name(obj, "lapis_egress");
	struct bpf_program *eg_tc = bpf_object__find_program_by_name(obj, "lapis_egress_tc");
	struct bpf_program *sockops = bpf_object__find_program_by_name(obj, "lapis_sockops");
	if (!in_p || !eg_tcx ||
	    bpf_program__set_autoload(in_p, false) ||
	    bpf_program__set_autoload(eg_tcx, false) ||
	    (eg_tc && bpf_program__set_autoload(eg_tc, false)) ||
	    (!need_sockops && sockops && bpf_program__set_autoload(sockops, false)))
		return -1;
	return 0;
}

/* Warm-adoption fast path: when pinned XDP + TCX links, maps, and pinned bpf_obj_sha256
 * already match this exact lapis.bpf.o binary and requested interfaces, reuse the running
 * lapis_in & lapis_egress programs and their shared unpinned maps so bpf_object__load()
 * only verifies lapis_admin (~1.1s instead of ~5.8s).
 * Returns:
 *   1  warm-adoption prepared
 *   0  not eligible / pre-mutation mismatch (obj untouched; safe to cold-load)
 *  -1  post-mutation failure (obj partially mutated; caller MUST abort startup) */
int try_warm_adopt_prepare(struct bpf_object *obj, const char *obj_path,
                           const char *outside, const char *inside,
                           int host, enum attach_mode mode, int need_sockops)
{
	if (!obj || !obj_path || !*obj_path || !pin_dir[0] || !pinned_maps_reused ||
	    (outside && !host && !inside))
		return 0;
	/* Require exact SHA-256 identity match with pinned lapis.bpf.o so same-ABI bytecode
	 * upgrades always fall back to cold load + atomic bpf_link_update(). */
	if (!verify_pinned_obj_sha256(obj_path))
		return 0;
	struct bpf_program *in_p = bpf_object__find_program_by_name(obj, "lapis_in");
	struct bpf_program *adm = bpf_object__find_program_by_name(obj, "lapis_admin");
	struct bpf_program *eg_tcx = bpf_object__find_program_by_name(obj, "lapis_egress");
	struct bpf_map *m_tx = bpf_object__find_map_by_name(obj, "tx_ctrl");
	struct bpf_map *m_bundle = bpf_object__find_map_by_name(obj, "cfg_bundles");
	if (!in_p || !adm || !eg_tcx || !m_tx || !m_bundle ||
	    bpf_map__fd(m_tx) < 0 || bpf_map__fd(m_bundle) < 0)
		return 0;

	char dir[PATH_MAX], xdp_paths[2][PATH_MAX], tx_paths[2][PATH_MAX];
	int eff_host = host;
	if (!outside) {
		char hdir[PATH_MAX], idir[PATH_MAX], hp[2][PATH_MAX], ip[2][PATH_MAX];
		if (host_link_paths("links", hdir, hp[0], hp[1]) ||
		    inline_link_paths("inline_links", idir, ip, NULL))
			return 0;
		struct stat hst, ist;
		int has_h = !lstat(hdir, &hst) && S_ISDIR(hst.st_mode);
		int has_i = !lstat(idir, &ist) && S_ISDIR(ist.st_mode);
		if (has_h == has_i) return 0;
		eff_host = has_h ? 1 : 0;
	}
	if (eff_host) {
		if (host_link_paths("links", dir, xdp_paths[0], tx_paths[0])) return 0;
	} else {
		if (inline_link_paths("inline_links", dir, xdp_paths, tx_paths)) return 0;
	}

	unsigned ifs[2] = {
		outside ? if_nametoindex(outside) : 0,
		inside ? if_nametoindex(inside) : 0,
	};
	int count = eff_host ? 1 : 2;
	if (outside && (!ifs[0] || (!eff_host && (!ifs[1] || ifs[0] == ifs[1]))))
		return 0;

	__u32 xdp_prog_id = 0, tcx_prog_id = 0;
	for (int i = 0; i < count; i++) {
		int lfd = bpf_obj_get(xdp_paths[i]);
		if (lfd < 0) return 0;
		struct bpf_link_info linfo = {};
		__u32 llen = sizeof(linfo);
		int rc = bpf_obj_get_info_by_fd(lfd, &linfo, &llen);
		close(lfd);
		if (rc || linfo.type != BPF_LINK_TYPE_XDP || !linfo.xdp.ifindex || !linfo.prog_id)
			return 0;
		if (outside) {
			if (linfo.xdp.ifindex != ifs[i]) return 0;
		} else {
			ifs[i] = linfo.xdp.ifindex;
			if (i == 1 && ifs[0] == ifs[1]) return 0;
		}
		LIBBPF_OPTS(bpf_xdp_query_opts, query);
		if (bpf_xdp_query((int)ifs[i], 0, &query)) return 0;
		if (query.prog_id != linfo.prog_id ||
		    (mode == ATTACH_NATIVE && query.attach_mode != XDP_ATTACHED_DRV) ||
		    (mode == ATTACH_GENERIC && query.attach_mode != XDP_ATTACHED_SKB))
			return 0;
		if (i == 0) xdp_prog_id = linfo.prog_id;
		else if (xdp_prog_id != linfo.prog_id) return 0;

		int tfd = bpf_obj_get(tx_paths[i]);
		if (tfd < 0) return 0;
		struct bpf_link_info tinfo = {};
		__u32 tlen = sizeof(tinfo);
		rc = bpf_obj_get_info_by_fd(tfd, &tinfo, &tlen);
		close(tfd);
		if (rc || tinfo.type != BPF_LINK_TYPE_TCX || tinfo.tcx.ifindex != ifs[i] ||
		    tinfo.tcx.attach_type != BPF_TCX_EGRESS || !tinfo.prog_id)
			return 0;
		if (i == 0) tcx_prog_id = tinfo.prog_id;
		else if (tcx_prog_id != tinfo.prog_id) return 0;
	}

	/* Verify pinned progs/lapis_in matches the active XDP link program ID. */
	{
		char ppath[PATH_MAX];
		if (snprintf(ppath, sizeof(ppath), "%s/progs/lapis_in", pin_dir) >= (int)sizeof(ppath))
			return 0;
		int pfd = bpf_obj_get(ppath);
		if (pfd < 0) return 0;
		struct bpf_prog_info pinfo = {};
		__u32 plen = sizeof(pinfo);
		int rc = bpf_obj_get_info_by_fd(pfd, &pinfo, &plen);
		close(pfd);
		if (rc || pinfo.id != xdp_prog_id) return 0;
	}

	struct bpf_map_info tx_info = {}, bundle_info = {};
	__u32 ti_len = sizeof(tx_info), bi_len = sizeof(bundle_info);
	if (bpf_obj_get_info_by_fd(bpf_map__fd(m_tx), &tx_info, &ti_len) ||
	    bpf_obj_get_info_by_fd(bpf_map__fd(m_bundle), &bundle_info, &bi_len) ||
	    !tx_info.id || !bundle_info.id)
		return 0;

	int in_fd = bpf_prog_get_fd_by_id(xdp_prog_id);
	int eg_fd = bpf_prog_get_fd_by_id(tcx_prog_id);
	struct bpf_map *shared_maps[32];
	int shared_fds[32];
	size_t n_shared = 0;
	if (in_fd < 0 || eg_fd < 0) goto fail;

	__u32 in_map_ids[64] = {}, eg_map_ids[64] = {};
	struct bpf_prog_info in_info = {}, eg_info = {};
	in_info.nr_map_ids = 64;
	in_info.map_ids = (__u64)(uintptr_t)in_map_ids;
	eg_info.nr_map_ids = 64;
	eg_info.map_ids = (__u64)(uintptr_t)eg_map_ids;
	__u32 in_len = sizeof(in_info), eg_len = sizeof(eg_info);
	if (bpf_obj_get_info_by_fd(in_fd, &in_info, &in_len) ||
	    bpf_obj_get_info_by_fd(eg_fd, &eg_info, &eg_len))
		goto fail;
	if (in_info.type != BPF_PROG_TYPE_XDP || strcmp(in_info.name, "lapis_in") != 0 ||
	    in_info.nr_map_ids == 0 || in_info.nr_map_ids > 64 ||
	    eg_info.type != BPF_PROG_TYPE_SCHED_CLS || strcmp(eg_info.name, "lapis_egress") != 0 ||
	    eg_info.nr_map_ids == 0 || eg_info.nr_map_ids > 64)
		goto fail;
	if (!map_ids_contain(in_map_ids, in_info.nr_map_ids, tx_info.id) ||
	    !map_ids_contain(in_map_ids, in_info.nr_map_ids, bundle_info.id) ||
	    !map_ids_contain(eg_map_ids, eg_info.nr_map_ids, tx_info.id) ||
	    !map_ids_contain(eg_map_ids, eg_info.nr_map_ids, bundle_info.id))
		goto fail;

	if (collect_prog_unpinned_maps(obj, in_map_ids, in_info.nr_map_ids,
	                               shared_maps, shared_fds, &n_shared, 32) ||
	    collect_prog_unpinned_maps(obj, eg_map_ids, eg_info.nr_map_ids,
	                               shared_maps, shared_fds, &n_shared, 32))
		goto fail;

	static const char *const required_shared[] = {
		"events",
		"macro_obs_bank", "macro_ss_bank", "macro_rev_bank", "macro_loss",
		"micro_src_obs_0", "micro_src_obs_1", "micro_src_cand", "micro_iat_pcpu",
	};
	for (size_t i = 0; i < sizeof(required_shared) / sizeof(required_shared[0]); i++) {
		struct bpf_map *req = bpf_object__find_map_by_name(obj, required_shared[i]);
		if (!req) goto fail;
		if (bpf_map__fd(req) >= 0) continue;
		int found = 0;
		for (size_t j = 0; j < n_shared; j++) {
			if (shared_maps[j] == req) { found = 1; break; }
		}
		if (!found) goto fail;
	}

	/* All pre-mutation verification gates passed. Any error past this point leaves
	 * `obj` partially mutated and MUST return -1 so main() aborts instead of cold-loading. */
	if (warm_adopt_apply_mutations(obj, shared_maps, shared_fds, n_shared, need_sockops)) {
		if (in_fd >= 0) close(in_fd);
		if (eg_fd >= 0) close(eg_fd);
		return -1;
	}

	g_in_prog_fd = in_fd;
	egress_set_adopted_prog_fd(eg_fd);
	return 1;

fail:
	for (size_t i = 0; i < n_shared; i++)
		if (shared_fds[i] >= 0) close(shared_fds[i]);
	if (in_fd >= 0) close(in_fd);
	if (eg_fd >= 0) close(eg_fd);
	return 0;
}

static int expired_passive_first_attach(void)
{
	struct lapis_tx_ctrl tx;
	struct lapis_gen_bundle selected;
	return !generation_status(&tx) && tx.state == TX_EXPIRED && tx.first_attach &&
	       !lapis_bundle_read(bundle_fd, lapis_active_slot(&tx), &selected) &&
	       (selected.cfg.flags & F_PASSIVE);
}

/* Both old programs keep the same pinned policy maps. Validate ownership of
 * both links before either update, and compare/replace each expected program.
 * A failed second update restores the first while the pins keep filtering. */
static int recover_inline_links(const char *const names[2], const unsigned ifs[2], enum attach_mode mode)
{
	if (!pin_dir[0]) return 0;
	int rc = remove_inline_pins("inline_links_staging");
	if (rc) return rc;
	char dir[PATH_MAX], paths[2][PATH_MAX], tx_paths[2][PATH_MAX];
	if ((rc = inline_link_paths("inline_links", dir, paths, tx_paths))) return rc;
	struct stat st;
	if (lstat(dir, &st)) return errno == ENOENT ? 0 : -errno;
	if (!S_ISDIR(st.st_mode)) return -EINVAL;
	int links[2] = {-1, -1}, old[2] = {-1, -1}, old_tx[2] = {-1, -1}, updated[2] = {0, 0}, pinned_tx[2] = {0, 0};
	struct bpf_link_info info[2] = {};
	unsigned flags[2] = {};
	for (int i = 0; i < 2; i++) {
		links[i] = bpf_obj_get(paths[i]);
		if (links[i] < 0) { rc = -errno; goto failed; }
		__u32 len = sizeof(info[i]);
		if ((rc = bpf_obj_get_info_by_fd(links[i], &info[i], &len))) goto failed;
		if (info[i].type != BPF_LINK_TYPE_XDP) { rc = -EINVAL; goto failed; }
	}
	if (!info[0].xdp.ifindex && !info[1].xdp.ifindex) {
		close(links[0]); close(links[1]);
		return remove_inline_pins("inline_links");
	}
	if (running_cfg->outside_if != ifs[0] || running_cfg->inside_if != ifs[1]) {
		/* A first attach from standby has a passive fallback with no bound
		 * interface IDs. The two retained links still establish their exact
		 * outside/inside identities below. Confirmed pairs remain strict. */
		if (!expired_passive_first_attach()) { rc = -ESTALE; goto failed; }
	}
	for (int i = 0; i < 2; i++) {
		if (info[i].xdp.ifindex != ifs[i]) { rc = -ESTALE; goto failed; }
		LIBBPF_OPTS(bpf_xdp_query_opts, query);
		if ((rc = bpf_xdp_query((int)ifs[i], 0, &query))) goto failed;
		flags[i] = query.attach_mode == XDP_ATTACHED_DRV ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
		if (query.prog_id != info[i].prog_id ||
		    (mode == ATTACH_NATIVE && flags[i] != XDP_FLAGS_DRV_MODE) ||
		    (mode == ATTACH_GENERIC && flags[i] != XDP_FLAGS_SKB_MODE)) { rc = -EBUSY; goto failed; }
		old[i] = bpf_prog_get_fd_by_id(info[i].prog_id);
		if (old[i] < 0) { rc = -errno; goto failed; }
	}
	int current = lapis_in_prog_fd();
	__u32 current_id = 0;
	if (g_in_prog_fd >= 0) {
		struct bpf_prog_info cur_info = {};
		__u32 cur_len = sizeof(cur_info);
		if (!bpf_obj_get_info_by_fd(current, &cur_info, &cur_len))
			current_id = cur_info.id;
	}
	for (int i = 0; i < 2; i++) {
		if (current_id && current_id == info[i].prog_id) continue;
		LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = old[i]);
		if ((rc = bpf_link_update(links[i], current, &update))) goto restore;
		updated[i] = 1;
	}
	unsigned present;
	if ((rc = check_xdp_pair(ifs, flags, links, current, &present)) || present != 3U) {
		if (!rc) rc = -ESTALE;
		goto restore;
	}
	/* A19-6: adopt pinned inline TCX egress links when present, else attach fresh. */
	{
		struct stat tx_st;
		if (!lstat(tx_paths[0], &tx_st))
			rc = egress_adopt_slot(0, tx_paths[0], ifs[0], &old_tx[0]);
		else if (errno == ENOENT) {
			rc = egress_attach_slot(0, ifs[0]);
			if (!rc && egress_link_fd_slot(0) >= 0) {
				rc = bpf_obj_pin(egress_link_fd_slot(0), tx_paths[0]);
				pinned_tx[0] = !rc;
			}
		}
		else
			rc = -errno;
		if (rc) goto restore;
		if (!lstat(tx_paths[1], &tx_st))
			rc = egress_adopt_slot(1, tx_paths[1], ifs[1], &old_tx[1]);
		else if (errno == ENOENT) {
			rc = egress_attach_slot(1, ifs[1]);
			if (!rc && egress_link_fd_slot(1) >= 0) {
				rc = bpf_obj_pin(egress_link_fd_slot(1), tx_paths[1]);
				pinned_tx[1] = !rc;
			}
		}
		else
			rc = -errno;
		if (rc) goto restore;
	}
	if (egress_check_slot(0, ifs[0]) || egress_check_slot(1, ifs[1])) {
		rc = -ESTALE;
		goto restore;
	}
	reset_telemetry_health();
	if ((rc = activate_recovered_bundle(ifs[0], ifs[1]))) goto restore;
	remember_attachment(ifs, names, flags, links, 0);
	inline_links_pinned = 1;
	{
		__u64 now_ns = mono_ns(), pin_ns = 0;
		window_grace_at = (double)now_ns / L_NS;
		attached_at = read_pinned_attach_mono_ns(&pin_ns) ? (double)pin_ns / L_NS : window_grace_at;
	}
	if (g_bpf_obj_path[0] && pin_obj_sha256(g_bpf_obj_path))
		fprintf(stderr, "warning: could not record pinned BPF object sha256\n");
	close(old[0]); close(old[1]);
	if (old_tx[0] >= 0) close(old_tx[0]);
	if (old_tx[1] >= 0) close(old_tx[1]);
	return 1;
restore:
	for (unsigned s = 0; s < 2; s++) {
		if (pinned_tx[s] && unlink(tx_paths[s]))
			fprintf(stderr, "cannot unpin recovered Inline TCX link %u: %s\n", s, strerror(errno));
		if (old_tx[s] >= 0) {
			int restored = egress_restore_slot(s, old_tx[s]);
			if (restored)
				fprintf(stderr, "cannot restore pinned Inline TCX link %u: %s\n", s, strerror(-restored));
		}
	}
	{
		/* A04-6: check egress_detach_all error instead of discarding it. */
		int drc = egress_detach_all();
		if (drc) {
			host_egress_cleanup_pending = 1;
			fprintf(stderr, "ERROR: inline recovery egress_detach_all failed: %s\n", strerror(-drc));
		}
	}
	for (int i = 1; i >= 0; i--) if (updated[i]) {
		LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = current);
		int restored = bpf_link_update(links[i], old[i], &update);
		if (restored) fprintf(stderr, "cannot restore pinned Inline link %d: %s\n", i, strerror(-restored));
	}
failed:
	for (int i = 0; i < 2; i++) {
		if (links[i] >= 0) close(links[i]);
		if (old[i] >= 0) close(old[i]);
		if (old_tx[i] >= 0) close(old_tx[i]);
	}
	return rc;
}

/* A new daemon can replace the programs on its confirmed links while the
 * pinned policy and protocol maps keep serving the previous generation. */
static int recover_host_links(const char *ifname, unsigned ifindex, enum attach_mode mode)
{
	if (!pin_dir[0]) return 0;
	int rc = remove_host_pins("links_staging");
	if (rc) return rc;
	char dir[PATH_MAX], rx[PATH_MAX], tx[PATH_MAX];
	if ((rc = host_link_paths("links", dir, rx, tx))) return rc;
	int link = bpf_obj_get(rx);
	if (link < 0) return errno == ENOENT ? remove_host_pins("links") : -errno;
	struct bpf_link_info info = {};
	__u32 size = sizeof(info);
	LIBBPF_OPTS(bpf_xdp_query_opts, query);
	rc = bpf_obj_get_info_by_fd(link, &info, &size);
	if (!rc && info.type == BPF_LINK_TYPE_XDP && !info.xdp.ifindex) {
		close(link);
		return remove_host_pins("links");
	}
	if (!rc && (info.type != BPF_LINK_TYPE_XDP || info.xdp.ifindex != ifindex)) rc = -ESTALE;
	if (!rc && running_cfg->outside_if != ifindex && !expired_passive_first_attach())
		rc = -ESTALE;
	if (!rc) rc = local_scope_identity(local_scope_fd, ifindex, ifname);
	if (!rc) rc = bpf_xdp_query((int)ifindex, 0, &query);
	unsigned flags = query.attach_mode == XDP_ATTACHED_DRV ? XDP_FLAGS_DRV_MODE : XDP_FLAGS_SKB_MODE;
	if (!rc && (query.prog_id != info.prog_id || (mode == ATTACH_NATIVE && flags != XDP_FLAGS_DRV_MODE) ||
	            (mode == ATTACH_GENERIC && flags != XDP_FLAGS_SKB_MODE))) rc = -EBUSY;
	int old_rx = -1, old_tx = -1, rx_updated = 0, pinned_tx = 0;
	if (!rc) {
		old_rx = bpf_prog_get_fd_by_id(info.prog_id);
		if (old_rx < 0) rc = old_rx;
	}
	if (!rc) rc = local_scope_start(local_scope_fd, ifindex, ifname);
	if (!rc) {
		struct stat pin;
		if (!lstat(tx, &pin)) rc = egress_adopt(tx, ifindex, &old_tx);
		else if (errno == ENOENT) {
			rc = egress_attach(ifindex);
			if (!rc && egress_link_fd_slot(0) >= 0) {
				rc = bpf_obj_pin(egress_link_fd_slot(0), tx);
				pinned_tx = !rc;
			}
		}
		else rc = -errno;
	}
	int new_rx = lapis_in_prog_fd();
	if (!rc) {
		__u32 new_id = 0;
		if (g_in_prog_fd >= 0) {
			struct bpf_prog_info new_info = {};
			__u32 new_len = sizeof(new_info);
			if (!bpf_obj_get_info_by_fd(new_rx, &new_info, &new_len))
				new_id = new_info.id;
		}
		if (!new_id || new_id != info.prog_id) {
			LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = old_rx);
			rc = bpf_link_update(link, new_rx, &update);
			rx_updated = !rc;
		}
	}
	if (!rc) {
		reset_telemetry_health();
		rc = activate_recovered_host_bundle(ifindex);
	}
	if (rc) {
		if (pinned_tx && unlink(tx))
			fprintf(stderr, "cannot unpin recovered Host TCX link: %s\n", strerror(errno));
		if (rx_updated) {
			LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = new_rx);
			int restored = bpf_link_update(link, old_rx, &update);
			if (restored) fprintf(stderr, "cannot restore pinned XDP program: %s\n", strerror(-restored));
		}
		if (old_tx >= 0) {
			int restored = egress_restore(old_tx);
			if (restored) fprintf(stderr, "cannot restore pinned TCX program: %s\n", strerror(-restored));
		}
		/* A04-6: check egress_detach error instead of ignoring it. */
		int drc = egress_detach();
		if (drc) {
			host_egress_cleanup_pending = 1;
			fprintf(stderr, "ERROR: host recovery egress_detach failed: %s\n", strerror(-drc));
		}
		local_scope_stop();
		close(link);
	}
	if (old_rx >= 0) close(old_rx);
	if (old_tx >= 0) close(old_tx);
	if (rc) return rc;
	const unsigned ifs[2] = {ifindex, 0}, modes[2] = {flags, 0};
	const char *names[2] = {ifname, NULL};
	const int links[2] = {link, -1};
	remember_attachment(ifs, names, modes, links, 0);
	host_links_pinned = 1;
	{
		__u64 now_ns = mono_ns(), pin_ns = 0;
		window_grace_at = (double)now_ns / L_NS;
		attached_at = read_pinned_attach_mono_ns(&pin_ns) ? (double)pin_ns / L_NS : window_grace_at;
	}
	if (g_bpf_obj_path[0] && pin_obj_sha256(g_bpf_obj_path))
		fprintf(stderr, "warning: could not record pinned BPF object sha256\n");
	return 1;
}

/* Inspect only final pins. Startup never attaches to an interface discovered
 * solely from the stored configuration. */
static int pinned_xdp_index(const char *path, unsigned *index)
{
	int fd = bpf_obj_get(path);
	if (fd < 0) return -errno;
	struct bpf_link_info info = {};
	__u32 size = sizeof(info);
	int rc = bpf_obj_get_info_by_fd(fd, &info, &size);
	close(fd);
	if (rc) return rc;
	if (info.type != BPF_LINK_TYPE_XDP) return -EINVAL;
	*index = info.xdp.ifindex;
	return 0;
}

static int pinned_link_dir(const char *path)
{
	struct stat st;
	if (lstat(path, &st)) return errno == ENOENT ? 0 : -errno;
	return S_ISDIR(st.st_mode) ? 1 : -EINVAL;
}

int recover_startup_attachment(const char *outside, const char *inside, enum attach_mode mode)
{
	if (!pin_dir[0]) return 0;
	char host_dir[PATH_MAX], inline_dir[PATH_MAX], host_paths[2][PATH_MAX], inline_paths[2][PATH_MAX];
	int rc = host_link_paths("links", host_dir, host_paths[0], host_paths[1]);
	if (!rc) rc = inline_link_paths("inline_links", inline_dir, inline_paths, NULL);
	if (rc) return rc;
	int host = pinned_link_dir(host_dir), pair = pinned_link_dir(inline_dir);
	if (host < 0 || pair < 0) return host < 0 ? host : pair;
	if (host && pair) return -ESTALE;
	if ((rc = remove_host_pins("links_staging")) ||
	    (rc = remove_inline_pins("inline_links_staging"))) return rc;
	if (!host && !pair) return 0;
	if ((running_cfg->topology == TOPOLOGY_HOST) != host || (outside && host == !!inside))
		return -ESTALE;

	unsigned ifs[2] = {};
	char ifnames[2][IFNAMSIZ];
	const char *names[2] = {ifnames[0], ifnames[1]};
	rc = pinned_xdp_index(host ? host_paths[0] : inline_paths[0], &ifs[0]);
	if (!rc && pair) rc = pinned_xdp_index(inline_paths[1], &ifs[1]);
	if (rc) return rc;
	if (!ifs[0] && !ifs[1]) return host ? remove_host_pins("links") : remove_inline_pins("inline_links");
	if (!ifs[0] || (pair && (!ifs[1] || ifs[0] == ifs[1]))) return -ESTALE;
	for (int i = 0; i < (host ? 1 : 2); i++) {
		char why[128];
		if (!if_indextoname(ifs[i], ifnames[i]) || iface_check_ethernet(ifnames[i], why, sizeof(why)))
			return -ENODEV;
	}
	if (outside && (strcmp(outside, names[0]) || (inside && strcmp(inside, names[1]))))
		return -ESTALE;
	if (host && !(running_cfg->flags & F_HOST_DNAT) && !host_forwarding_disabled())
		return -EPERM;
	rc = host ? recover_host_links(names[0], ifs[0], mode) : recover_inline_links(names, ifs, mode);
	if (rc > 0) {
		g_strict_offload_active = 0;
		__u64 now = mono_ns(), pin_epoch = 0, pin_reset = 0;
		__atomic_store_n(&g_last_switch_mono_ns, now, __ATOMIC_RELEASE);
		g_verdict_delta_reset_pending = 1;
		if (read_pinned_counter_meta(&pin_epoch, &pin_reset)) {
			g_counter_epoch = pin_epoch;
			g_counter_reset_mono_ns = pin_reset;
		} else {
			g_counter_epoch++;
			g_counter_reset_mono_ns = now;
			if (pin_counter_meta(g_counter_epoch, g_counter_reset_mono_ns))
				fprintf(stderr, "warning: could not record pinned counter epoch metadata\n");
		}
	}
	return rc;
}

static void record_attachment_epoch(int strict_offload)
{
	g_strict_offload_active = !!strict_offload;
	__u64 now = mono_ns();
	__atomic_store_n(&g_last_switch_mono_ns, now, __ATOMIC_RELEASE);
	g_counter_epoch++;
	g_counter_reset_mono_ns = now;
	if (pin_counter_meta(g_counter_epoch, g_counter_reset_mono_ns))
		fprintf(stderr, "warning: could not record pinned counter epoch metadata\n");
}

int attach_pair(const char *out_name, const char *in_name, enum attach_mode mode,
                       char *why, size_t why_len)
{
	return attach_pair_strict(out_name, in_name, mode, 0, why, why_len);
}

int attach_pair_strict(const char *out_name, const char *in_name, enum attach_mode mode,
                       int strict_offload, char *why, size_t why_len)
{
	if (xdp_cleanup_pending) {
		snprintf(why, why_len, "XDP detach incomplete; retry DETACH");
		return -1;
	}
	if (host_egress_cleanup_pending) {
		snprintf(why, why_len, "Host egress detach incomplete; retry DETACH");
		return -1;
	}
	if (g_xdp_attached) {
		snprintf(why, why_len, "already attached to %s/%s; DETACH first", g_ifnames[0], g_ifnames[1]);
		return -1;
	}
	if ((!g_in_prog && g_in_prog_fd < 0) || !g_adm_prog || !running_cfg) {
		snprintf(why, why_len, "BPF program not loaded");
		return -1;
	}
	int host = running_cfg->topology == TOPOLOGY_HOST;
	if (host == !!in_name) { snprintf(why, why_len, "interface count does not match topology"); return -1; }
	int count = host ? 1 : 2;
	unsigned ifo = if_nametoindex(out_name), ifi = in_name ? if_nametoindex(in_name) : 0;
	if (!ifo || (!host && (!ifi || ifo == ifi))) {
		snprintf(why, why_len, "unknown or identical interfaces");
		return -1;
	}
	if (iface_check_ethernet(out_name, why, why_len) || (in_name && iface_check_ethernet(in_name, why, why_len)))
		return -1;
	if (iface_check_offloads(out_name, strict_offload, why, why_len) ||
	    (in_name && iface_check_offloads(in_name, strict_offload, why, why_len)))
		return -1;
	if (host && !(running_cfg->flags & F_HOST_DNAT) && !host_forwarding_disabled()) {
		snprintf(why, why_len, "Host requires IPv4 forwarding disabled or explicit host-dnat mode");
		return -1;
	}
	if ((g_require_native && mode == ATTACH_GENERIC) || (g_force_generic && mode == ATTACH_NATIVE)) {
		snprintf(why, why_len, "daemon startup policy requires %s XDP", g_require_native ? "native" : "generic");
		return -1;
	}
	if (g_require_native) mode = ATTACH_NATIVE;
	if (g_force_generic) mode = ATTACH_GENERIC;
	if (host) {
		int rc = recover_host_links(out_name, ifo, mode);
		if (rc > 0) { record_attachment_epoch(strict_offload); return 0; }
		if (rc < 0) { snprintf(why, why_len, "cannot recover pinned Host links: %s", strerror(-rc)); return -1; }
	} else {
		const unsigned ifs[2] = {ifo, ifi};
		const char *names[2] = {out_name, in_name};
		int rc = recover_inline_links(names, ifs, mode);
		if (rc > 0) { record_attachment_epoch(strict_offload); return 0; }
		if (rc < 0) { snprintf(why, why_len, "cannot recover pinned Inline links: %s", strerror(-rc)); return -1; }
	}
	unsigned ifs[2] = { ifo, ifi }, attached[2] = { 0, 0 };
	const char *names[2] = { out_name, in_name };
	enum native_support native[2] = { NATIVE_UNKNOWN, NATIVE_UNKNOWN };
	for (int j = 0; j < count; j++) {
		LIBBPF_OPTS(bpf_xdp_query_opts, current);
		int rc = bpf_xdp_query((int)ifs[j], 0, &current);
		if (rc || current.attach_mode != XDP_ATTACHED_NONE) {
			if (rc)
				snprintf(why, why_len, "cannot check XDP ownership on %s: %s", names[j], strerror(-rc));
			else
				snprintf(why, why_len, "XDP is already attached on %s", names[j]);
			return -1;
		}
		if (mode != ATTACH_GENERIC) native[j] = probe_native_xdp(ifs[j], NULL);
		if (mode == ATTACH_NATIVE && native[j] == NATIVE_UNSUPPORTED) {
			snprintf(why, why_len, "native XDP is unavailable on %s; use Generic or Auto", names[j]);
			return -1;
		}
	}

	/* Publish the pair before starting the timer. Update user-space policy only on success. */
	struct lapis_cfg attachment_cfg = *running_cfg;
	attachment_cfg.outside_if = ifo;
	attachment_cfg.inside_if = ifi;
	if (host) {
		int rc = local_scope_start(local_scope_fd, ifo, out_name);
		if (rc) { snprintf(why, why_len, "cannot initialize Host scope: %s", strerror(-rc)); return -1; }
	}
	struct lapis_admin_tx trial;
	if (arm_attachment(&attachment_cfg, &trial)) {
		if (host) local_scope_stop();
		snprintf(why, why_len, "bundle publication failed: %s", strerror(errno));
		return -1;
	}
	int link_fds[2] = { -1, -1 };
	int fd = lapis_in_prog_fd();
	unsigned fallback = 0;
	if (host) {
		int rc = egress_attach(ifo);
		if (rc) { snprintf(why, why_len, "Host egress attach failed: %s", strerror(-rc)); goto cancel_trial; }
	} else {
		/* Sub-Gate 1A: attach Egress ACL on both outside_if & inside_if in TOPOLOGY_INLINE. */
		int rc0 = egress_attach_slot(0, ifo);
		int rc1 = rc0 ? rc0 : egress_attach_slot(1, ifi);
		if (rc1) {
			/* A04-6: track egress_detach_all error instead of discarding it. */
			int drc = egress_detach_all();
			if (drc) {
				host_egress_cleanup_pending = 1;
				fprintf(stderr, "ERROR: inline attach rollback egress_detach_all failed: %s\n", strerror(-drc));
			}
			snprintf(why, why_len, "Inline egress attach failed: %s", strerror(-rc1));
			goto cancel_trial;
		}
	}
	reset_telemetry_health();
	if (run_admin(g_adm_prog, ADMIN_TIMER_START, why, why_len)) goto rollback_attachment;
	int require_link = pin_dir[0] != '\0';
	for (int j = 0; j < count; j++) {
		unsigned flags = mode == ATTACH_GENERIC ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE;
		int rc = native[j] == NATIVE_UNSUPPORTED ? -EOPNOTSUPP : attach_one(ifs[j], fd, flags, require_link, &link_fds[j]);
		if (flags == XDP_FLAGS_DRV_MODE && rc == -EOPNOTSUPP) native_rejected_ifindex[j] = ifs[j];
		if (flags == XDP_FLAGS_DRV_MODE && mode != ATTACH_NATIVE &&
		    (rc == -EOPNOTSUPP || rc == -EINVAL || rc == -EMSGSIZE)) {
			fallback |= 1U << j;
			flags = XDP_FLAGS_SKB_MODE;
			rc = attach_one(ifs[j], fd, flags, require_link, &link_fds[j]);
		}
		if (rc) {
			snprintf(why, why_len, "%s XDP attach failed on %s: %s%s",
			         flags == XDP_FLAGS_DRV_MODE ? "native" : "generic", names[j], strerror(-rc),
			         flags == XDP_FLAGS_DRV_MODE && rc == -EOPNOTSUPP ? "; use Generic or Auto" : "");
			goto rollback_attachment;
		}
		attached[j] = flags;
	}
	unsigned present;
	if (check_xdp_pair(ifs, attached, link_fds, fd, &present) || present != (host ? 1U : 3U) ||
	    (host && egress_check(ifo)) ||
	    (!host && (egress_check_slot(0, ifo) || egress_check_slot(1, ifi)))) {
		snprintf(why, why_len, "XDP attachment pair incomplete");
		goto rollback_attachment;
	}
	if (host) {
		int rc = pin_host_links(link_fds[0], egress_link_fd());
		if (rc) { snprintf(why, why_len, "cannot pin Host links: %s", strerror(-rc)); goto rollback_attachment; }
	} else {
		const int tx_links[2] = { egress_link_fd_slot(0), egress_link_fd_slot(1) };
		int rc = pin_inline_links(link_fds, tx_links);
		if (rc) { snprintf(why, why_len, "cannot pin Inline links: %s", strerror(-rc)); goto rollback_attachment; }
	}
	if (confirm_attachment(&trial)) {
		snprintf(why, why_len, "attachment transaction expired or could not be confirmed");
		goto rollback_attachment;
	}
	*running_cfg = attachment_cfg;
	if (candidate_cfg) { candidate_cfg->outside_if = ifo; candidate_cfg->inside_if = ifi; }
	if (rollback_cfg) { rollback_cfg->outside_if = ifo; rollback_cfg->inside_if = ifi; }
	if (persist_generation(0)) {
		audit("attach", "persistence-pending");
		(void)persist_confirmed_generation(HISTORY_SKIP);
	}
	remember_attachment(ifs, names, attached, link_fds, fallback);
	record_attachment_epoch(strict_offload);
	{
		__u64 now_ns = mono_ns();
		attached_at = window_grace_at = (double)now_ns / L_NS;
		if (pin_attach_mono_ns(now_ns))
			fprintf(stderr, "warning: could not record pinned attach timestamp\n");
	}
	if (g_bpf_obj_path[0] && pin_obj_sha256(g_bpf_obj_path))
		fprintf(stderr, "warning: could not record pinned BPF object sha256\n");
	return 0;

rollback_attachment:
	{
		/* A04-2: if unpinning fails, mark xdp_cleanup_pending and log hard error so orphaned pins are tracked. */
		int unpin_failed = 0;
		if (!host && inline_links_pinned) {
			int urc = remove_inline_pins("inline_links");
			if (!urc) inline_links_pinned = 0;
			else {
				unpin_failed = 1;
				fprintf(stderr, "ERROR: rollback_attachment failed to unpin inline links: %s\n", strerror(-urc));
			}
		}
		if (host && host_links_pinned) {
			int urc = remove_host_pins("links");
			if (!urc) host_links_pinned = 0;
			else {
				unpin_failed = 1;
				fprintf(stderr, "ERROR: rollback_attachment failed to unpin host links: %s\n", strerror(-urc));
			}
		}
		(void)generation_command(ADMIN_EXPIRE_TX, &trial);
		(void)run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
		host_egress_cleanup_pending = egress_detach_all() != 0;
		detach_all(ifs, attached, link_fds, fd);
		if (attached[0] || attached[1] || unpin_failed) {
			if (attached[0] || attached[1])
				remember_attachment(ifs, names, attached, link_fds, fallback);
			xdp_cleanup_pending = 1;
			size_t used = strnlen(why, why_len);
			if (used < why_len)
				snprintf(why + used, why_len - used, "; %s",
				         unpin_failed ? "pinned XDP/TCX cleanup incomplete" : "XDP detach incomplete");
		}
	}
	if (host) local_scope_stop();
	return -1;

cancel_trial:
	(void)generation_command(ADMIN_EXPIRE_TX, &trial);
	if (host) local_scope_stop();
	return -1;
}

int detach_pair(void)
{
	if (!g_xdp_attached) {
		int pin_err = 0;
		if (inline_links_pinned) {
			if (remove_inline_pins("inline_links")) pin_err = 1;
			else inline_links_pinned = 0;
		}
		if (host_links_pinned) {
			if (remove_host_pins("links")) pin_err = 1;
			else host_links_pinned = 0;
		}
		xdp_cleanup_pending = pin_err;
		if (host_egress_cleanup_pending) host_egress_cleanup_pending = egress_detach_all() != 0;
		return (xdp_cleanup_pending || host_egress_cleanup_pending) ? -1 : 0;
	}
	if (inline_links_pinned) {
		if (remove_inline_pins("inline_links")) { xdp_cleanup_pending = 1; return -1; }
		inline_links_pinned = 0;
	}
	if (host_links_pinned) {
		if (remove_host_pins("links")) { xdp_cleanup_pending = 1; return -1; }
		host_links_pinned = 0;
	}
	detach_all(g_ifs, g_attached_flags, g_link_fds, lapis_in_prog_fd());
	for (int j = 0; j < 2; j++) {
		if (g_attached_flags[j]) continue;
		g_ifs[j] = 0;
		g_ifnames[j][0] = '\0';
		g_native_fallback &= ~(1U << j);
		native_rejected_ifindex[j] = 0;
	}
	xdp_cleanup_pending = g_xdp_attached = !!(g_attached_flags[0] || g_attached_flags[1]);
	if (xdp_cleanup_pending) return -1;
	unlink_attach_mono_ns();
	int rc = run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
	if (running_cfg->topology == TOPOLOGY_HOST)
		local_scope_stop();
	host_egress_cleanup_pending = egress_detach_all() != 0;
	if (host_egress_cleanup_pending) return -1;
	return rc;
}

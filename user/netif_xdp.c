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
#include <sys/socket.h>
#include <unistd.h>
#include <bpf/libbpf_version.h>
#if __has_include(<linux/netdev.h>) && (LIBBPF_MAJOR_VERSION > 1 || (LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 3))
#include <linux/netdev.h>
#define LAPIS_HAS_XDP_FEATURE_QUERY 1
#endif
#include "netif_xdp.h"
#include "cfg_store.h"
#include "lapis_bundle.h"
#include "telemetry.h"
#include "egress.h"
#include "local_scope.h"

static int xdp_cleanup_pending;
static int host_egress_cleanup_pending;
static int host_links_pinned;
static int inline_links_pinned;

int egress_cleanup_pending(void) { return host_egress_cleanup_pending; }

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
	                                        bpf_program__fd(g_in_prog), &actual) : 0;
	if (present) *present = actual;
	int host = running_cfg && running_cfg->topology == TOPOLOGY_HOST;
	const char *problem = xdp_cleanup_pending ? "XDP detach incomplete" :
	                      host_egress_cleanup_pending ? "Host egress detach incomplete" :
	                      rc ? "cannot verify XDP attachments" :
	                      g_xdp_attached && actual != (host ? 1U : 3U) ? "XDP attachment pair incomplete" :
	                      g_xdp_attached && host && egress_check(g_ifs[0]) ? "Host egress attachment missing" :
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
	double window_s = (double)running_cfg->window_ns / L_NS;
	double max_age = window_s > 5.0 ? 3 * window_s : 15.0;
	double last = last_window_at > attached_at ? last_window_at : attached_at;
	if (g_xdp_attached && mono() - last > max_age) {
		snprintf(why, n, "timer window stale");
		return -1;
	}
	return 0;
}

int claim_pin_dir(const char *dir)
{
	if (ensure_pin_dir(dir)) return -1;
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) return -1;
	if (flock(fd, LOCK_EX | LOCK_NB)) { close(fd); return -1; }
	return fd;
}

int ensure_pin_dir(const char *dir)
{
	if (!dir || !*dir) return 0;
	if (ensure_parent_dir(dir, 0700) || (mkdir(dir, 0700) && errno != EEXIST)) return -1;
	char progs[PATH_MAX];
	if (snprintf(progs, sizeof(progs), "%s/progs", dir) >= (int)sizeof(progs)) return -1;
	if (mkdir(progs, 0700) && errno != EEXIST) return -1;
	return 0;
}

/* Internal maps (.rodata/.bss/.data) belong to the compiled BPF object (e.g. ln_tab).
 * Per-instance maps (timer_ctl holds bpf_timer callback state; events/pctx_scratch are runtime
 * transport/scratch) must start fresh on each daemon launch so a crash never wedges tc->running. */
static int is_pinnable_map(const struct bpf_map *map)
{
	if (bpf_map__is_internal(map)) return 0;
	const char *name = bpf_map__name(map);
	if (!name) return 0;
	if (!strcmp(name, "timer_ctl") || !strcmp(name, "pctx_scratch") || !strcmp(name, "egress_scratch") || !strcmp(name, "ml_scratch") ||
	    !strcmp(name, "v3_ingress") || !strcmp(name, "v3_reverse") ||
	    !strcmp(name, "v3_pins") || !strcmp(name, "v3_loss") || !strcmp(name, "v3_timer") ||
	    !strcmp(name, "v3_dns") || !strcmp(name, "v3_tcp_ctx") || !strcmp(name, "v3_echo_ctx") ||
	    !strcmp(name, "v3_udp_echo_ctx") || !strcmp(name, "v3_udp_echo_key") ||
	    !strcmp(name, "v3_events") ||
	    !strcmp(name, "e13_offered") || !strcmp(name, "e13_timer") || !strcmp(name, "e13_loss") ||
	    !strcmp(name, "v4_obs_bank") || !strcmp(name, "v4_ss_bank") || !strcmp(name, "v4_rev_bank") || !strcmp(name, "v4_loss") ||
	    !strcmp(name, "v4_state") || !strcmp(name, "v4_ctrl") || !strcmp(name, "v4_scratch") || !strcmp(name, "test_v4_io") ||
	    !strcmp(name, "chal_grants") || !strcmp(name, "chal_src") || !strcmp(name, "v6_bud") ||
	    !strcmp(name, "udp_server") || !strcmp(name, "block_gate") ||
	    !strcmp(name, "events") || !strcmp(name, "sockobs_scope") || !strcmp(name, "sk_established") || !strcmp(name, "sk_born"))
		return 0;
	return 1;
}

int pinned_map_matches(const struct bpf_map *map, const struct bpf_map_info *info)
{
	if (info->type != (__u32)bpf_map__type(map) || info->key_size != bpf_map__key_size(map) ||
	    info->value_size != bpf_map__value_size(map)) return 0;
	/* For blocked this describes the outer ARRAY_OF_MAPS only. Its old
	 * and new pins have the same ABI; staging checks the inner template. */
	__u32 flags = bpf_map__map_flags(map), max = bpf_map__max_entries(map);
	if (flags & BPF_F_NO_COMMON_LRU) {
		/* Preserve compatible ABI 10 pins from before per-CPU LRU deployment. */
		if (info->map_flags == (flags & ~BPF_F_NO_COMMON_LRU)) return info->max_entries == max;
		int ncpu = libbpf_num_possible_cpus();
		if (ncpu <= 0 || ncpu > LAPIS_MAXCPU) return 0;
		max = (max + ncpu - 1) / ncpu * ncpu;
	}
	return info->max_entries == max && info->map_flags == flags;
}

int pinned_meta_matches(const struct lapis_abi_meta *meta)
{
	static const __u8 zero[16];
	return meta->abi_version == LAPIS_ABI && meta->schema_hash == LAPIS_SCHEMA_HASH &&
	       meta->map_flags_mask == LAPIS_INNER_FLAGS && meta->active_gen_id &&
	       meta->active_gen_id <= LAPIS_GEN_MAX && memcmp(meta->instance_uuid, zero, sizeof(zero));
}

static int pinned_bundles_frozen(int outer)
{
	for (__u32 slot = 0; slot < LAPIS_BUNDLE_SLOTS; slot++) {
		int fd = lapis_slot_open(outer, slot);
		if (fd == -ENOENT || (fd < 0 && errno == ENOENT)) continue;
		if (fd < 0) return 0;
		int frozen = lapis_bundle_fd_frozen(fd);
		close(fd);
		if (!frozen) return 0;
	}
	return 1;
}

/* BPF_OBJ_GET opens bpffs objects. The metadata must authorize the layout
 * before any of the pinned maps are handed back to libbpf. */
int reuse_pinned_maps(struct bpf_object *obj)
{
	if (!pin_dir[0]) return 0;
	char path[PATH_MAX];
	if (snprintf(path, sizeof(path), "%s/maps/abi_meta", pin_dir) >= (int)sizeof(path)) return -1;
	int meta_fd = bpf_obj_get(path);
	if (meta_fd < 0 && errno != ENOENT) return -1;
	int has_meta = meta_fd >= 0;
	if (has_meta) {
		struct lapis_abi_meta meta;
		struct bpf_map_info info = {};
		__u32 len = sizeof(info), zero = 0;
		struct bpf_map *map = bpf_object__find_map_by_name(obj, "abi_meta");
		int rc = !map || bpf_obj_get_info_by_fd(meta_fd, &info, &len) ||
		         !pinned_map_matches(map, &info) || bpf_map_lookup_elem(meta_fd, &zero, &meta) ||
		         !pinned_meta_matches(&meta);
		close(meta_fd);
		if (rc) { fprintf(stderr, "pinned ABI metadata does not match this build\n"); return -1; }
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
			int rc = !has_meta || bpf_obj_get_info_by_fd(fd, &info, &len) ||
			         !pinned_map_matches(map, &info) ||
			         (!strcmp(name, "bundle_outer") && !pinned_bundles_frozen(fd)) ||
			         bpf_map__reuse_fd(map, fd);
			close(fd);
			if (rc) { fprintf(stderr, "cannot reuse pinned map %s\n", name); return -1; }
		} else if (errno != ENOENT || has_meta) {
			fprintf(stderr, "cannot open pinned map %s: %s\n", name, strerror(errno));
			return -1;
		}
	}
	return 0;
}

static int discard_unpublished_maps(struct bpf_object *obj, const char *staging)
{
	struct bpf_map *map;
	bpf_object__for_each_map(map, obj) {
		if (!is_pinnable_map(map)) continue;
		char path[PATH_MAX];
		if (snprintf(path, sizeof(path), "%s/%s", staging, bpf_map__name(map)) >= (int)sizeof(path))
			return -1;
		if (unlink(path) && errno != ENOENT) return -1;
	}
	return rmdir(staging) && errno != ENOENT ? -1 : 0;
}

static int pin_maps(struct bpf_object *obj)
{
	char maps[PATH_MAX], staging[PATH_MAX], path[PATH_MAX];
	if (snprintf(maps, sizeof(maps), "%s/maps", pin_dir) >= (int)sizeof(maps) ||
	    snprintf(staging, sizeof(staging), "%s/maps_staging", pin_dir) >= (int)sizeof(staging) ||
	    snprintf(path, sizeof(path), "%s/abi_meta", maps) >= (int)sizeof(path))
		return -1;

	/* The instance lock covers this directory. A previous interrupted
	 * publication can only have left daemon-owned names in staging. */
	if (discard_unpublished_maps(obj, staging)) return -1;
	if (access(path, F_OK) == 0) return 0; /* already validated and reused */
	if (errno != ENOENT || mkdir(staging, 0700)) return -1;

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
	if (!rc && !rename(staging, maps)) return 0;
	int saved = errno;
	(void)discard_unpublished_maps(obj, staging);
	errno = saved;
	return -1;
}

int pin_object(struct bpf_object *obj)
{
	if (!pin_dir[0]) return 0;
	if (pin_maps(obj)) return -1;
	struct bpf_program *prog;
	bpf_object__for_each_program(prog, obj) {
		char path[PATH_MAX];
		const char *name = bpf_program__name(prog);
		if (bpf_program__fd(prog) < 0 || !strcmp(name, "lapis_admin") || !strcmp(name, "lapis_sockops") ||
		    bpf_program__type(prog) == BPF_PROG_TYPE_SCHED_CLS) continue;
		if (snprintf(path, sizeof(path), "%s/progs/%s", pin_dir, bpf_program__name(prog)) >= (int)sizeof(path))
			return -1;
		(void)unlink(path); /* replace stale program pin with newly loaded instance */
		if (bpf_program__pin(prog, path)) return -1;
	}
	return 0;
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
	FILE *f = fopen(path, "r");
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
	FILE *f = fopen("/proc/net/route", "r");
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
 * links, stops the timer, and expires the arm request. */
static int attach_one(unsigned ifindex, int fd, unsigned flags, int *link_fd)
{
	/* Use bpf_link where supported. Legacy attach must preserve any existing program. */
	LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = flags);
	int link = bpf_link_create(fd, (int)ifindex, BPF_XDP, &opts);
	if (link >= 0) {
		*link_fd = link;
		return 0;
	}
	if (link != -EINVAL && link != -EOPNOTSUPP) return link;
	return bpf_xdp_attach((int)ifindex, fd, flags | XDP_FLAGS_UPDATE_IF_NOEXIST, NULL);
}

static int host_link_paths(const char *name, char dir[PATH_MAX], char rx[PATH_MAX], char tx[PATH_MAX])
{
	return snprintf(dir, PATH_MAX, "%s/%s", pin_dir, name) >= PATH_MAX ||
	       snprintf(rx, PATH_MAX, "%s/xdp", dir) >= PATH_MAX ||
	       snprintf(tx, PATH_MAX, "%s/egress", dir) >= PATH_MAX ? -ENAMETOOLONG : 0;
}

static int remove_host_pins(const char *name)
{
	char dir[PATH_MAX], rx[PATH_MAX], tx[PATH_MAX];
	int rc = host_link_paths(name, dir, rx, tx);
	if (rc) return rc;
	if (unlink(rx) && errno != ENOENT) return -errno;
	if (unlink(tx) && errno != ENOENT) return -errno;
	return rmdir(dir) && errno != ENOENT ? -errno : 0;
}

static int pin_host_links(int rx, int tx)
{
	if (!pin_dir[0] || rx < 0) return 0;
	char stage[PATH_MAX], xdp[PATH_MAX], egress[PATH_MAX], final[PATH_MAX];
	if (host_link_paths("links_staging", stage, xdp, egress) ||
	    snprintf(final, sizeof(final), "%s/links", pin_dir) >= (int)sizeof(final)) return -ENAMETOOLONG;
	if (mkdir(stage, 0700)) return -errno;
	int rc = bpf_obj_pin(rx, xdp);
	if (!rc && tx >= 0) rc = bpf_obj_pin(tx, egress);
	if (!rc && rename(stage, final)) rc = -errno;
	if (rc) { (void)remove_host_pins("links_staging"); return rc; }
	host_links_pinned = 1;
	return 0;
}

static int inline_link_paths(const char *name, char dir[PATH_MAX], char paths[2][PATH_MAX])
{
	return snprintf(dir, PATH_MAX, "%s/%s", pin_dir, name) >= PATH_MAX ||
	       snprintf(paths[0], PATH_MAX, "%s/outside", dir) >= PATH_MAX ||
	       snprintf(paths[1], PATH_MAX, "%s/inside", dir) >= PATH_MAX ? -ENAMETOOLONG : 0;
}

static int remove_inline_pins(const char *name)
{
	char dir[PATH_MAX], paths[2][PATH_MAX];
	int rc = inline_link_paths(name, dir, paths);
	if (rc) return rc;
	for (int i = 0; i < 2; i++)
		if (unlink(paths[i]) && errno != ENOENT) return -errno;
	return rmdir(dir) && errno != ENOENT ? -errno : 0;
}

static int pin_inline_links(const int links[2])
{
	if (!pin_dir[0]) return 0;
	if (links[0] < 0 || links[1] < 0) return -EOPNOTSUPP;
	char dir[PATH_MAX], paths[2][PATH_MAX], final[PATH_MAX];
	int rc = inline_link_paths("inline_links_staging", dir, paths);
	if (rc || snprintf(final, sizeof(final), "%s/inline_links", pin_dir) >= (int)sizeof(final))
		return -ENAMETOOLONG;
	if (mkdir(dir, 0700)) return -errno;
	rc = bpf_obj_pin(links[0], paths[0]);
	if (!rc) rc = bpf_obj_pin(links[1], paths[1]);
	if (!rc && rename(dir, final)) rc = -errno;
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
	int rc = inside ? inline_link_paths("inline_links", dir, paths) :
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
	char dir[PATH_MAX], paths[2][PATH_MAX];
	if ((rc = inline_link_paths("inline_links", dir, paths))) return rc;
	struct stat st;
	if (lstat(dir, &st)) return errno == ENOENT ? 0 : -errno;
	if (!S_ISDIR(st.st_mode)) return -EINVAL;
	int links[2] = {-1, -1}, old[2] = {-1, -1}, updated[2] = {0, 0};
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
	int current = bpf_program__fd(g_in_prog);
	for (int i = 0; i < 2; i++) {
		LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = old[i]);
		if ((rc = bpf_link_update(links[i], current, &update))) goto restore;
		updated[i] = 1;
	}
	unsigned present;
	if ((rc = check_xdp_pair(ifs, flags, links, current, &present)) || present != 3U) {
		if (!rc) rc = -ESTALE;
		goto restore;
	}
	reset_telemetry_health();
	if ((rc = activate_recovered_bundle(ifs[0], ifs[1]))) goto restore;
	remember_attachment(ifs, names, flags, links, 0);
	inline_links_pinned = 1;
	attached_at = mono();
	close(old[0]); close(old[1]);
	return 1;
restore:
	for (int i = 1; i >= 0; i--) if (updated[i]) {
		LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = current);
		int restored = bpf_link_update(links[i], old[i], &update);
		if (restored) fprintf(stderr, "cannot restore pinned Inline link %d: %s\n", i, strerror(-restored));
	}
failed:
	for (int i = 0; i < 2; i++) {
		if (links[i] >= 0) close(links[i]);
		if (old[i] >= 0) close(old[i]);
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
	int old_rx = -1, old_tx = -1, rx_updated = 0;
	if (!rc) {
		old_rx = bpf_prog_get_fd_by_id(info.prog_id);
		if (old_rx < 0) rc = old_rx;
	}
	if (!rc) rc = local_scope_start(local_scope_fd, ifindex, ifname);
	if (!rc) {
		struct stat pin;
		if (!lstat(tx, &pin)) rc = egress_adopt(tx, ifindex, &old_tx);
		else if (errno == ENOENT) rc = egress_attach(ifindex);
		else rc = -errno;
	}
	int new_rx = bpf_program__fd(g_in_prog);
	if (!rc) {
		LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = old_rx);
		rc = bpf_link_update(link, new_rx, &update);
		rx_updated = !rc;
	}
	if (!rc) {
		reset_telemetry_health();
		rc = activate_recovered_host_bundle(ifindex);
	}
	if (rc) {
		if (rx_updated) {
			LIBBPF_OPTS(bpf_link_update_opts, update, .flags = BPF_F_REPLACE, .old_prog_fd = new_rx);
			int restored = bpf_link_update(link, old_rx, &update);
			if (restored) fprintf(stderr, "cannot restore pinned XDP program: %s\n", strerror(-restored));
		}
		if (old_tx >= 0) {
			int restored = egress_restore(old_tx);
			if (restored) fprintf(stderr, "cannot restore pinned TCX program: %s\n", strerror(-restored));
		}
		(void)egress_detach();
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
	attached_at = mono();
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
	if (!rc) rc = inline_link_paths("inline_links", inline_dir, inline_paths);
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
	return host ? recover_host_links(names[0], ifs[0], mode) : recover_inline_links(names, ifs, mode);
}

int attach_pair(const char *out_name, const char *in_name, enum attach_mode mode,
                       char *why, size_t why_len)
{
	if (host_egress_cleanup_pending) {
		snprintf(why, why_len, "Host egress detach incomplete; retry DETACH");
		return -1;
	}
	if (g_xdp_attached) {
		snprintf(why, why_len, "already attached to %s/%s; DETACH first", g_ifnames[0], g_ifnames[1]);
		return -1;
	}
	if (!g_in_prog || !g_adm_prog || !running_cfg) {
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
		if (rc > 0) return 0;
		if (rc < 0) { snprintf(why, why_len, "cannot recover pinned Host links: %s", strerror(-rc)); return -1; }
	} else {
		const unsigned ifs[2] = {ifo, ifi};
		const char *names[2] = {out_name, in_name};
		int rc = recover_inline_links(names, ifs, mode);
		if (rc > 0) return 0;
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
	int fd = bpf_program__fd(g_in_prog);
	unsigned fallback = 0;
	if (host) {
		int rc = egress_attach(ifo);
		if (rc) { snprintf(why, why_len, "Host egress attach failed: %s", strerror(-rc)); goto cancel_trial; }
	}
	reset_telemetry_health();
	if (run_admin(g_adm_prog, ADMIN_TIMER_START, why, why_len)) goto rollback_attachment;
	for (int j = 0; j < count; j++) {
		unsigned flags = mode == ATTACH_GENERIC ? XDP_FLAGS_SKB_MODE : XDP_FLAGS_DRV_MODE;
		int rc = native[j] == NATIVE_UNSUPPORTED ? -EOPNOTSUPP : attach_one(ifs[j], fd, flags, &link_fds[j]);
		if (flags == XDP_FLAGS_DRV_MODE && rc == -EOPNOTSUPP) native_rejected_ifindex[j] = ifs[j];
		if (flags == XDP_FLAGS_DRV_MODE && mode != ATTACH_NATIVE &&
		    (rc == -EOPNOTSUPP || rc == -EINVAL || rc == -EMSGSIZE)) {
			fallback |= 1U << j;
			flags = XDP_FLAGS_SKB_MODE;
			rc = attach_one(ifs[j], fd, flags, &link_fds[j]);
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
	    (host && egress_check(ifo))) {
		snprintf(why, why_len, "XDP attachment pair incomplete");
		goto rollback_attachment;
	}
	if (host) {
		int rc = pin_host_links(link_fds[0], egress_link_fd());
		if (rc) { snprintf(why, why_len, "cannot pin Host links: %s", strerror(-rc)); goto rollback_attachment; }
	} else {
		int rc = pin_inline_links(link_fds);
		if (rc) { snprintf(why, why_len, "cannot pin Inline links: %s", strerror(-rc)); goto rollback_attachment; }
	}
	if (confirm_attachment(&trial)) {
		snprintf(why, why_len, "attachment transaction expired or could not be confirmed");
		goto rollback_attachment;
	}
	*running_cfg = attachment_cfg;
	if (candidate_cfg) { candidate_cfg->outside_if = ifo; candidate_cfg->inside_if = ifi; }
	if (rollback_cfg) { rollback_cfg->outside_if = ifo; rollback_cfg->inside_if = ifi; }
	if (persist_generation(0)) audit("attach", "persistence-pending");
	remember_attachment(ifs, names, attached, link_fds, fallback);
	attached_at = mono();
	return 0;

rollback_attachment:
	if (!host && inline_links_pinned) {
		(void)remove_inline_pins("inline_links");
		inline_links_pinned = 0;
	}
	if (host && host_links_pinned) {
		(void)remove_host_pins("links");
		host_links_pinned = 0;
	}
	(void)generation_command(ADMIN_EXPIRE_TX, &trial);
	(void)run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
	if (host) host_egress_cleanup_pending = egress_detach() != 0;
	detach_all(ifs, attached, link_fds, fd);
	if (attached[0] || attached[1]) {
		remember_attachment(ifs, names, attached, link_fds, fallback);
		xdp_cleanup_pending = 1;
		size_t used = strnlen(why, why_len);
		if (used < why_len) snprintf(why + used, why_len - used, "; XDP detach incomplete");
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
		if (host_egress_cleanup_pending) host_egress_cleanup_pending = egress_detach() != 0;
		return host_egress_cleanup_pending ? -1 : 0;
	}
	if (inline_links_pinned) {
		if (remove_inline_pins("inline_links")) { xdp_cleanup_pending = 1; return -1; }
		inline_links_pinned = 0;
	}
	if (host_links_pinned) {
		if (remove_host_pins("links")) { xdp_cleanup_pending = 1; return -1; }
		host_links_pinned = 0;
	}
	detach_all(g_ifs, g_attached_flags, g_link_fds, bpf_program__fd(g_in_prog));
	for (int j = 0; j < 2; j++) {
		if (g_attached_flags[j]) continue;
		g_ifs[j] = 0;
		g_ifnames[j][0] = '\0';
		g_native_fallback &= ~(1U << j);
	}
	xdp_cleanup_pending = g_xdp_attached = !!(g_attached_flags[0] || g_attached_flags[1]);
	if (xdp_cleanup_pending) return -1;
	int rc = run_admin(g_adm_prog, ADMIN_TIMER_STOP, NULL, 0);
	if (running_cfg->topology == TOPOLOGY_HOST) {
		local_scope_stop();
		host_egress_cleanup_pending = egress_detach() != 0;
		if (host_egress_cleanup_pending) return -1;
	}
	return rc;
}

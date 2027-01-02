#ifndef LAPIS_USER_NETIF_XDP_H
#define LAPIS_USER_NETIF_XDP_H

#include <stddef.h>
#include "daemon_state.h"

#define LAPIS_MAX_NETIFS 64
struct netif_info {
	char name[IFNAMSIZ];
	unsigned ifindex;
	unsigned flags;
	int mtu;
	char operstate[16];
	char driver[64];
	char mac[20];
	char ipv4[INET_ADDRSTRLEN];
	int prefix_len;
	__u32 ip_be, mask_be;
	__u32 xdp_prog_id;
	int has_default_route;
	enum native_support native_support;
};

int attachment_ready(char *why, size_t n, unsigned *present);
int egress_cleanup_pending(void);
int runtime_ready(char *why, size_t n, unsigned *present);
extern int g_allow_non_bpffs_for_test;
int verify_bpffs_magic(const char *path);
int iface_check_offloads(const char *ifname, int strict_offload, char *why, size_t why_len);
int ensure_pin_dir(const char *dir);
int claim_pin_dir(const char *dir);
int pinned_map_matches(const struct bpf_map *map, const struct bpf_map_info *info);
int pinned_meta_matches(const struct lapis_runtime_meta *meta);
int reuse_pinned_maps(struct bpf_object *obj);
void set_bpf_obj_path(const char *path);
int lapis_obj_sha256_file(const char *obj_path, char out[65]);
int pin_obj_sha256(const char *obj_path);
int verify_pinned_obj_sha256(const char *obj_path);
int warm_adopt_apply_mutations(struct bpf_object *obj, struct bpf_map *const *shared_maps,
                               int *shared_fds, size_t n_shared, int need_sockops);
int try_warm_adopt_prepare(struct bpf_object *obj, const char *obj_path,
                           const char *outside, const char *inside,
                           int host, enum attach_mode mode, int need_sockops);
void warm_adopt_release(void);
int pin_object(struct bpf_object *obj);
int iface_check_ethernet(const char *ifname, char *why, size_t why_len);
int discover_interfaces(struct netif_info *list, int max_n);
size_t format_interfaces_text(char *out, size_t n, const struct netif_info *list, int count, int with_ok);
size_t format_interfaces_json(char *out, size_t n, const struct netif_info *list, int count, int with_ok);
int run_admin(struct bpf_program *p, unsigned char cmd, char *why, size_t why_len);
int attach_pair(const char *out_name, const char *in_name, enum attach_mode mode,
                char *why, size_t why_len);
int attach_pair_strict(const char *out_name, const char *in_name, enum attach_mode mode,
                       int strict_offload, char *why, size_t why_len);
int validate_pinned_pair_binding(const char *outside, const char *inside, enum attach_mode mode);
int recover_startup_attachment(const char *outside, const char *inside, enum attach_mode mode);
int detach_pair(void);

#endif /* LAPIS_USER_NETIF_XDP_H */

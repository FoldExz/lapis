#ifndef LAPIS_USER_DAEMON_STATE_H
#define LAPIS_USER_DAEMON_STATE_H

#include <arpa/inet.h>
#include <limits.h>
#include <net/if.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "lapis/types.h"
#include "lapis/acl.h"
#include "lapis/userspace/config.h"
#include "lapis/primitives.h"
#include "control.h"
#include "acl_map_writer.h"

enum attach_mode { ATTACH_DEFAULT, ATTACH_AUTO, ATTACH_NATIVE, ATTACH_GENERIC };
enum ctl_auth_tier { CTL_TIER_NONE = 0, CTL_TIER_RO = 1, CTL_TIER_OPS = 2, CTL_TIER_ADMIN = 3 };
enum native_support { NATIVE_UNKNOWN, NATIVE_SUPPORTED, NATIVE_UNSUPPORTED };

#define LAPIS_CTL_MAX_SERVICES LAPIS_MAX_SERVICES
#define LAPIS_TREE_ID_MAX 32
#define LAPIS_LABEL_MAX 96
#define LAPIS_HISTORY_MAX 64
struct ctl_svc {
	struct svc_key key;
	struct svc_ent ent;
	int used;
};
struct rev_meta {
	__u64 rev;
	__u64 parent_rev, bundle_gen;
	__u64 mtime_s;
	char tree_id[LAPIS_TREE_ID_MAX];
	char mode[16];
	char label[LAPIS_LABEL_MAX];
	char saved_boot_id[37];
	__u64 saved_mono_ns;
	int acl_bound;
	int acl_present;
	__u64 acl_bytes;
	char acl_sha256[65];
};

extern volatile sig_atomic_t stop_req;
extern volatile sig_atomic_t reopen_req;

extern const char *CLSNAME[C_N];
extern const char *MODENAME[M_N];
extern FILE *log_file;
extern char log_path[PATH_MAX];
extern unsigned long long n_window_events, n_invalid, n_blocks, n_modes, n_micro_src;
extern double last_window_at;
extern int verdict_fd, why_fd, g_ncpu;
extern int console_logs;
extern int oob_mode_switch;
extern char daemon_instance[33], daemon_boot_id[37], ctl_operation[33];
__u64 realtime_ms(void);
void log_frame_context(FILE *stream);
extern int sk_established_fd;
extern int lat_hist_fd;
extern int sockobs_scope_fd;
extern __u64 sockobs_netns_cookie;
void sync_tcp_observer_scope(void);
extern unsigned long long verdict_errors, prev_act[5];
extern int ctl_fd, ctl_client, ctl_lock_fd;
extern struct stat ctl_socket_stat;
extern uid_t ctl_peer_uid;
extern pid_t ctl_peer_pid;
extern int ctl_peer_valid;
extern enum ctl_auth_tier ctl_peer_tier;
extern char ctl_peer_actor[64];
extern __u64 g_last_switch_mono_ns;
extern __u64 g_map_full_errors;
extern __u64 g_ops_blocks_high_watermark_alerts;
extern __u64 g_counter_epoch;
extern __u64 g_counter_reset_mono_ns;
extern int g_verdict_delta_reset_pending;
extern int g_strict_offload_active;
void sanitize_actor_name(const char *raw, char *out, size_t out_sz);
extern char ctl_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
extern char config_path[PATH_MAX], audit_path[PATH_MAX], pin_dir[PATH_MAX];
extern struct lapis_cfg *running_cfg, *candidate_cfg, *rollback_cfg;
extern __u64 bundle_gen, rollback_gen;
extern double confirm_deadline, attached_at, window_grace_at;
extern int confirm_pending;
extern int bundle_fd, tx_fd, meta_fd, ts_fd, svc_fd, local_scope_fd;
extern int micro_pop_fd, micro_src_policy_fd, micro_src_state_fd, macro_state_fd;
extern struct lapis_policy_maps policy_maps;
extern struct lapis_acl_map_fds acl_map_fds;
#define LAPIS_ACL_DYN_EP_MAX 256U
extern pthread_mutex_t acl_sched_lock;
extern __u64 acl_active_sched_mask;
extern pthread_mutex_t acl_ep_lock;
extern struct lapis_acl_ep4_ent acl_dyn_ep4[LAPIS_ACL_DYN_EP_MAX];
extern __u32 acl_dyn_ep4_count;
extern struct lapis_acl_policy running_acl_policy, candidate_acl_policy, rollback_acl_policy;
extern struct lapis_acl_rule_origin running_acl_origins[LAPIS_ACL_MAX_RULES];
extern __u32 running_acl_rule_count;
extern struct lapis_acl_rule_origin rollback_acl_origins[LAPIS_ACL_MAX_RULES];
extern __u32 rollback_acl_rule_count;
extern struct lapis_acl_rule_origin staged_acl_origins[LAPIS_ACL_MAX_RULES];
extern __u32 staged_acl_rule_count;
extern int ops_blocks_fd, ops_block_ctrl_fd, multi_blocks_fd;
extern struct bpf_program *g_in_prog, *g_adm_prog;
extern int g_in_prog_fd;
int lapis_in_prog_fd(void);
extern int g_require_native, g_force_generic;
extern unsigned native_rejected_ifindex[2];
extern int g_xdp_attached, g_native_fallback;
extern unsigned g_ifs[2], g_attached_flags[2];
extern int g_link_fds[2];
extern char g_ifnames[2][IFNAMSIZ];
extern __u64 revision, candidate_generation;
extern __u64 running_parent_rev, candidate_base_rev;
extern __u64 rollback_rev, rollback_parent_rev;
extern char running_tree_id[LAPIS_TREE_ID_MAX], rollback_tree_id[LAPIS_TREE_ID_MAX];
extern char running_label[LAPIS_LABEL_MAX], candidate_label[LAPIS_LABEL_MAX], rollback_label[LAPIS_LABEL_MAX];
enum trial_history { HISTORY_SKIP = -1, HISTORY_ENSURE, HISTORY_SAVE };
extern enum trial_history trial_history;
extern int control_fault;
extern uid_t webui_uid;
extern gid_t webui_gid;
extern gid_t ctl_socket_gid;
extern int ctl_socket_gid_set;
extern gid_t telemetry_log_gid;
extern int telemetry_log_gid_set;
extern gid_t audit_log_gid;
extern int audit_log_gid_set;
extern char *captured_reply;
extern FILE *audit_file;
extern struct ctl_svc running_services[LAPIS_CTL_MAX_SERVICES];
extern struct ctl_svc candidate_services[LAPIS_CTL_MAX_SERVICES];
extern struct ctl_svc rollback_services[LAPIS_CTL_MAX_SERVICES];

void on_sig(int s);
void on_hup(int s);
__u64 mono_ns(void);
double mono(void);
__u64 boot_ns(void);
void audit_redact_text(const char *in, char *out, size_t out_sz);
void audit(const char *action, const char *result);
void audit_command(const char *action, const char *result, const char *detail, int sensitive);
const char *ctl_auth_tier_name(enum ctl_auth_tier tier);
int ensure_parent_dir(const char *path, mode_t mode);
int fsync_parent_dir(const char *path);
void ctl_reply(const char *s);
const char *detection_mode_name(__u8 mode);
int parse_detection_mode(const char *s, __u8 *out);
const char *macro_engine_name(__u8 eng);
int parse_macro_engine(const char *s, __u8 *out);
int parse_macro_engine_ex(const char *s, __u8 *out, int allow_supervised);
const char *micro_src_action_name(__u8 act);
int parse_class(const char *s);
int parse_ip(const char *s, __u32 *out);
unsigned parse_positive_decimal(const char *text, unsigned max);
int parse_u32_decimal(const char *text, __u32 min, __u32 max, __u32 *out);
int parse_u64_decimal(const char *text, __u64 min, __u64 max, __u64 *out);
int parse_s32_decimal(const char *text, __s32 min, __s32 max, __s32 *out);
int lapis_appendf(char *out, size_t size, size_t *used, int *truncated, const char *fmt, ...)
	__attribute__((format(printf, 5, 6)));

/* AUD-05: Shared inode identity check guarding against zero-initialized struct stat. */
static inline int lapis_same_inode(const struct stat *a, const struct stat *b)
{
	return a && b && a->st_ino != 0 && a->st_ino == b->st_ino && a->st_dev == b->st_dev;
}

#endif /* LAPIS_USER_DAEMON_STATE_H */

#ifndef LAPIS_USER_CFG_STORE_H
#define LAPIS_USER_CFG_STORE_H

#include <stddef.h>
#include "daemon_state.h"

int save_config_to(const char *path, const struct lapis_cfg *c,
                   const struct ctl_svc *services, __u64 rev,
                   const struct rev_meta *meta);
int save_config_to_with_acl(const char *path, const struct lapis_cfg *c,
                            const struct ctl_svc *services,
                            const struct lapis_acl_policy *acl_pol,
                            __u64 rev, const struct rev_meta *meta);
int save_config(const struct lapis_cfg *c, const struct ctl_svc *services);
void cfg_set_allow_legacy_config(int allow);
int load_config_file(const char *path, struct lapis_cfg *c, struct ctl_svc *services,
                     __u64 *rev_out, struct rev_meta *meta_out, int *present);
int load_config(struct lapis_cfg *c, int *present);
int load_config_with_meta(struct lapis_cfg *c, struct rev_meta *meta_out, int *present);
int cfg_load_bound_acl_policy(const char *conf_path, const struct rev_meta *meta,
                              struct lapis_acl_policy *out, int *present,
                              char *err, size_t err_sz);
void cfg_sha256_hex(const void *data, size_t len, char out[65]);
int config_persistence_errno(void);
const char *config_persistence_error_name(int error);
struct rev_meta cfg_running_meta(void);
void sanitize_rev_label(const char *src, char *dst, size_t dst_sz);
int history_dir(char *out, size_t size);
int history_file(char *out, size_t size, unsigned long long rev);
int history_has_snapshot(__u64 rev);
int history_has_valid_snapshot(__u64 rev);
int delete_history_snapshot(__u64 rev, char *why, size_t size);
int claim_config_store(const char *const *protected_paths, size_t protected_count);
int save_history_snapshot(const struct lapis_cfg *c,
                          const struct ctl_svc *services, __u64 rev,
                          const struct rev_meta *meta);
int load_history_entries(struct rev_meta *out, int max);
/* Zero indicates that the history could not be scanned or has no free revision. */
__u64 next_history_rev(__u64 min_rev);
void compute_next_tree_id(const struct rev_meta *entries, int n,
                          const char *parent_tree_id, __u64 parent_rev,
                          char *out, size_t out_sz);
int cfg_matches_saved_rev(__u64 rev, const struct lapis_cfg *cfg,
                          const struct ctl_svc *svcs);
int candidate_policy_dirty(void);
void format_history_json(char *out, size_t size);
void list_history(char *out, size_t size);
int validate_config(const struct lapis_cfg *c, char *why, size_t n);
int generation_status(struct lapis_tx_ctrl *tx);
int generation_command(enum lapis_admin_cmd cmd, const struct lapis_admin_tx *req);
int stage_generation(const struct lapis_cfg *cfg, const struct ctl_svc *services,
                     struct rev_meta *meta, struct lapis_admin_tx *req);
int stage_generation_policy(const struct lapis_cfg *cfg, const struct ctl_svc *services,
                            const struct lapis_acl_policy *acl_pol,
                            struct rev_meta *meta, struct lapis_admin_tx *req, int passive);
int begin_commit_generation(const struct lapis_cfg *cfg, const struct rev_meta *meta,
                            enum trial_history history);
/* 0 joined, 1 still writing, -1 failed. Publication is a separate main-loop step. */
int poll_commit_generation(void);
int publish_commit_generation(struct rev_meta *meta, struct lapis_admin_tx *req);
int stop_commit_writer(unsigned timeout_ms);
int persist_generation(int snapshot);
void enable_async_confirmation(void);
/* Main-loop API: 0 complete, 1 pending, -1 failed/retry. Worker does file I/O only. */
int persist_confirmed_generation(enum trial_history history);
int confirmation_writer_pending(void);
const char *confirmation_writer_state(void);
unsigned long long confirmation_writer_age_ms(void);
/* On failure a worker can still be alive; callers must avoid stdio exit cleanup. */
int stop_confirmation_writer(unsigned timeout_ms);
void cfg_clean_generation_records(const struct lapis_tx_ctrl *tx);
void cfg_clean_generation_records_async(const struct lapis_tx_ctrl *tx);
int stop_cleanup_worker(unsigned timeout_ms);
int init_generation(struct lapis_cfg *cfg, struct ctl_svc *services);
int commit_startup_override(const struct lapis_cfg *cfg);
int arm_attachment(const struct lapis_cfg *cfg, struct lapis_admin_tx *req);
int confirm_attachment(const struct lapis_admin_tx *req);
int activate_recovered_host_bundle(unsigned ifindex);
int activate_recovered_bundle(unsigned outside, unsigned inside);

struct ctl_svc *find_service(struct ctl_svc *services, const struct svc_key *key);
int has_service(const struct ctl_svc *services, const struct svc_key *key);
int set_service(struct ctl_svc *services, const struct svc_key *key, __u32 role);
int delete_service(struct ctl_svc *services, const struct svc_key *key);
int reconcile_services(const struct ctl_svc *services);
void restore_running_services(void);

#endif /* LAPIS_USER_CFG_STORE_H */

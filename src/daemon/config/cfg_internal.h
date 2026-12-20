#ifndef LAPIS_USER_CFG_INTERNAL_H
#define LAPIS_USER_CFG_INTERNAL_H

#include <stdio.h>
#include <sys/stat.h>
#include "cfg_store.h"

void cfg_set_persistence_errno(int err);
int cfg_commit_writer_active(void);
FILE *cfg_open_config_record(int dir, const char *path, char **storage, struct stat *info);
int cfg_read_config_record(FILE *file, char *line, size_t size, char **key, char **value);
int cfg_numbered_file(const char *name, const char *prefix, __u64 *number, const char **suffix);
int cfg_save_history_snapshot_protected(const struct lapis_cfg *c,
                                        const struct ctl_svc *services, __u64 rev,
                                        const struct rev_meta *meta, __u64 protected_revision);
int cfg_save_history_snapshot_protected_acl(const struct lapis_cfg *c,
                                            const struct ctl_svc *services,
                                            const struct lapis_acl_policy *acl_pol,
                                            __u64 rev, const struct rev_meta *meta,
                                            __u64 protected_revision);
void cfg_clean_generation_records(const struct lapis_tx_ctrl *tx);
void cfg_clean_generation_records_async(const struct lapis_tx_ctrl *tx);
struct rev_meta cfg_running_meta(void);

#endif

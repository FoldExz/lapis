#ifndef LAPIS_USER_CTL_SERVER_H
#define LAPIS_USER_CTL_SERVER_H

#include <poll.h>
#include <stddef.h>
#include "daemon_state.h"

void format_config(char *out, size_t n, const struct lapis_cfg *cfg);
void format_config_with_meta(char *out, size_t n, const struct lapis_cfg *cfg,
                             __u64 rev, __u64 parent_rev, const char *tree_id);
void ctl_command(char *line);
void enable_async_commits(void);
int commit_preparation_pending(void);
void sync_pending_commit(void);
int sync_pending_trial(void);
void control_close(void);
int control_claim(void);
int control_open(void);
void ctl_close_client(void);
enum { LAPIS_CONTROL_PEERS = 8, LAPIS_CONTROL_POLL_MAX = LAPIS_CONTROL_PEERS + 1 };
nfds_t control_poll_fds(struct pollfd *fds);
void control_poll(void);
int control_buffered(void);

int ctl_sync_confirm_probe_guard(void);

void init_block_gate(int fd);
void refresh_block_gate(void);
int extend_block_gate(__u64 expiry, unsigned map_bit);

#endif /* LAPIS_USER_CTL_SERVER_H */

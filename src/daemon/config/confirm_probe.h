#ifndef LAPIS_CONFIRM_PROBE_H
#define LAPIS_CONFIRM_PROBE_H

#include <linux/types.h>
#include <stddef.h>
#include <poll.h>

enum { LAPIS_CONFIRM_PEERS = 16, LAPIS_CONFIRM_POLL_MAX = LAPIS_CONFIRM_PEERS + 1 };

int confirm_probe_configure(const char *endpoint);
int confirm_probe_allow(const char *cidr);
int confirm_probe_has_allowlist(void);
int confirm_probe_copy_allowlist(__u32 *net_out, __u32 *mask_out, unsigned capacity);
int confirm_probe_timeout_ms(int timeout);
int confirm_probe_enabled(void);
int confirm_probe_is_loopback(void);
int confirm_probe_endpoint(__u32 *ip_out, __u16 *port_out);
int confirm_probe_active(__u64 tx_id);
int confirm_probe_can_extend(__u64 tx_id, __u64 new_deadline);
int confirm_probe_set_deadline(__u64 tx_id, __u64 new_deadline);
int confirm_probe_start(__u64 tx_id, __u64 deadline, unsigned ifindex, __u32 mgmt_src);
void confirm_probe_stop(void);
int confirm_probe_verified(__u64 tx_id);
int confirm_probe_format(__u64 tx_id, char *out, size_t size);
nfds_t confirm_probe_poll_fds(struct pollfd fds[LAPIS_CONFIRM_POLL_MAX]);
void confirm_probe_poll(const struct pollfd *fds, nfds_t count);

#endif

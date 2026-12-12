#ifndef LAPIS_LOCAL_SCOPE_H
#define LAPIS_LOCAL_SCOPE_H

int local_scope_start(int map_fd, unsigned ifindex, const char *ifname);
int local_scope_identity(int map_fd, unsigned ifindex, const char *ifname);
void local_scope_stop(void);
int local_scope_poll_fd(void);
int local_scope_ready(unsigned ifindex);
void local_scope_tick(int readable);
struct nlmsghdr;
struct lapis_local_scope;
int local_scope_event_matches(const struct nlmsghdr *hdr, const struct lapis_local_scope *scope);
int namespace_has_sk_lookup(void);
int host_forwarding_disabled(void);

#endif

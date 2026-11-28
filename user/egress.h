#ifndef LAPIS_USER_EGRESS_H
#define LAPIS_USER_EGRESS_H

#include <bpf/libbpf.h>

#define LAPIS_TC_LEASE "/run/lapis/tc_lease.json"

void egress_configure(struct bpf_object *obj, const char *lease, int force_clsact);
int egress_attach(unsigned ifindex);
int egress_check(unsigned ifindex);
int egress_link_fd(void);
int egress_adopt(const char *path, unsigned ifindex, int *previous_prog_fd);
int egress_restore(int previous_prog_fd);
int egress_detach(void);
int egress_clean_lease(const char *path);

#endif

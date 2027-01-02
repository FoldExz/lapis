#ifndef LAPIS_USER_EGRESS_H
#define LAPIS_USER_EGRESS_H

#include <bpf/libbpf.h>

#define LAPIS_TC_LEASE "/run/lapis/tc_lease.json"
#define LAPIS_EGRESS_SLOTS 2U

void egress_configure(struct bpf_object *obj, const char *lease, int force_clsact);
void egress_set_adopted_prog_fd(int fd);
int egress_has_adopted_prog(void);
void egress_close_adopted_prog_fd(void);

/* Multi-interface (slot 0 = outside_if, slot 1 = inside_if for TOPOLOGY_INLINE). */
int egress_attach_slot(unsigned slot, unsigned ifindex);
int egress_check_slot(unsigned slot, unsigned ifindex);
int egress_link_fd_slot(unsigned slot);
int egress_adopt_slot(unsigned slot, const char *path, unsigned ifindex, int *previous_prog_fd);
int egress_restore_slot(unsigned slot, int previous_prog_fd);
int egress_detach_slot(unsigned slot);
int egress_detach_all(void);

/* Backward-compatible Host (slot 0) wrappers. */
int egress_attach(unsigned ifindex);
int egress_check(unsigned ifindex);
int egress_link_fd(void);
int egress_adopt(const char *path, unsigned ifindex, int *previous_prog_fd);
int egress_restore(int previous_prog_fd);
int egress_detach(void);
int egress_clean_lease(const char *path);

#endif

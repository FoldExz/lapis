#ifndef LAPIS_USER_ACL_BLOCKS_H
#define LAPIS_USER_ACL_BLOCKS_H

#include <stddef.h>
#include "daemon_state.h"

void refresh_prefix_block_gate(__u64 now);
void refresh_multi_block_gate(__u64 now);
void reap_ops_blocks(__u64 now);
int parse_acl(char *text, struct acl_rule *rule, unsigned *seconds);
void format_acl(const struct acl_rule *rule, char *out, size_t size);
int acl_gateway_conflict(const struct acl_rule *rule, const struct lapis_cfg *cfg);
int parse_block_network(const char *text, __u32 *ip, __u32 *mask);
int validate_live_ingress_blocks(const struct lapis_cfg *cfg, char *why, size_t why_sz);
void change_ingress_block(char *args, int add);
void change_acl(char *args, int add, int permanent);
size_t format_acl_row(const struct acl_rule *rule, char *out, size_t size,
                      const char *kind, unsigned long long ttl);
int lapis_append_acl_row(const struct acl_rule *rule, char *out, size_t size,
                         size_t *used, int *truncated, const char *kind,
                         unsigned long long ttl);
void format_prefix_blocks(char *out, size_t size, size_t *used,
                          int *truncated, __u64 now, __u64 deadline);
void format_ingress_blocks(char *out, size_t size, size_t *used,
                           int *truncated, __u64 now, __u64 deadline);
void change_ipv6_block(char *args, int add);
void format_ipv6_blocks(char *out, size_t size, size_t *used,
                        int *truncated, __u64 now, __u64 deadline);

#endif /* LAPIS_USER_ACL_BLOCKS_H */

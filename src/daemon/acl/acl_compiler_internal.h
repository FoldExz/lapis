/* SPDX-License-Identifier: BSD-2-Clause */
/* LAPIS Programmable eBPF ACL — Internal Policy Compiler Helpers. */
#ifndef LAPIS_ACL_COMPILER_INTERNAL_H
#define LAPIS_ACL_COMPILER_INTERNAL_H

#include "acl_compiler.h"

__u32 acl_int_mask_from_plen(__u8 plen);
__u8 acl_int_plen_from_mask(__u32 mask_be);
void acl_int_mask_v6_bytes(const __u8 in[16], __u8 plen, __u8 out[16]);
int acl_int_ip6_prefix_contains(const __u8 parent[16], __u8 parent_plen, const __u8 child[16]);
const struct lapis_acl_def *acl_int_find_acl_def(const struct lapis_acl_policy *pol, __u32 acl_id);

#endif /* LAPIS_ACL_COMPILER_INTERNAL_H */

/* LAPIS Programmable eBPF ACL — Canonical + RFC 8519/9899/10065 JSON Serializer/Parser & Atomic Persistence. */
#ifndef LAPIS_USER_ACL_POLICY_JSON_H
#define LAPIS_USER_ACL_POLICY_JSON_H

#include <stddef.h>
#include "acl_compiler.h"

#define LAPIS_ACL_JSON_MAX_BYTES (2U << 20) /* 2 MiB safety cap */

/* Serialize policy to deterministic JSON string. Returns bytes written (excl NUL) or <0 on error/truncation. */
int acl_policy_to_json(const struct lapis_acl_policy *pol, char *out, size_t out_sz);
int acl_policy_to_json_at(const struct lapis_acl_policy *pol, char *out, size_t out_sz,
                          __u64 now_mono, __u64 now_wall);

/* Parse canonical or RFC 8519/9899/10065 YANG-JSON into policy (zeroes *out on entry). Returns 0 on success. */
int acl_policy_from_json(const char *json, size_t len, struct lapis_acl_policy *out,
                         char *err, size_t err_sz);

/* Derive companion ACL JSON path ("<cfg_path>.acl.json"). */
int acl_policy_path_for_config(const char *cfg_path, char *out, size_t out_sz);

/* Atomic save (mkstemp + 0600 + fsync + rename + dir fsync) & safe O_NOFOLLOW load. */
int acl_policy_save_file(const char *path, const struct lapis_acl_policy *pol);
int acl_policy_load_file(const char *path, struct lapis_acl_policy *out,
                         int *present, char *err, size_t err_sz);
int acl_policy_load_file_checked(const char *path, int require_root_0600,
                                 struct lapis_acl_policy *out,
                                 int *present, char *err, size_t err_sz);

/* Strict path validation for lapisctl GET acl-policy file=... & SET acl policy-json ...
 * Rejects /tmp, '..', relative paths, symlinks; requires /run/lapis/ or /var/lib/lapis/ and .json suffix.
 * If require_root_0600 != 0, enforces regular file owned by uid 0 with mode 0600. */
int acl_policy_validate_ctl_path(const char *path, int require_root_0600, char *err, size_t err_sz);

#endif /* LAPIS_USER_ACL_POLICY_JSON_H */

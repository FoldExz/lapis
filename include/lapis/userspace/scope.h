/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_SCOPE_H
#define LAPIS_SCOPE_H
#include <bpf/bpf.h>
#include <string.h>
#include "lapis/types.h"

static inline int lapis_scope_create(void)
{
	LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = LAPIS_SCOPE_FLAGS);
	return bpf_map_create(BPF_MAP_TYPE_HASH, "lapis_scope", sizeof(struct lapis_scope_key),
	                      sizeof(struct lapis_local_scope), LAPIS_LOCAL_ADDRS + 1, &opts);
}

static inline int lapis_scope_add(int fd, __u32 family, const void *address)
{
	struct lapis_scope_key key = {.family = family};
	struct lapis_local_scope present = {};
	memcpy(key.address, address, family == SCOPE_IPV4 ? 4 : 16);
	return bpf_map_update_elem(fd, &key, &present, BPF_ANY);
}

static inline int lapis_scope_publish(int outer, int inner, const struct lapis_local_scope *scope)
{
	const struct lapis_scope_key metadata = {};
	const __u32 zero = 0;
	int rc = bpf_map_update_elem(inner, &metadata, scope, BPF_ANY);
	if (!rc) rc = bpf_map_freeze(inner);
	return rc ? rc : bpf_map_update_elem(outer, &zero, &inner, BPF_ANY);
}
#endif

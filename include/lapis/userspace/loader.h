/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_LOAD_H
#define LAPIS_LOAD_H

#include <bpf/libbpf.h>
#include <stdio.h>
#include <sys/utsname.h>

#ifndef TCX_NEXT
#define TCX_NEXT (-1)
#endif

static inline int lapis_configure_tcx(struct bpf_object *obj, int clsact)
{
	struct utsname kernel;
	unsigned major, minor;
	struct bpf_program *tcx = bpf_object__find_program_by_name(obj, "lapis_egress");
	if (!tcx) return 0;
	if (!clsact && !uname(&kernel) && sscanf(kernel.release, "%u.%u", &major, &minor) == 2 &&
	    (major > 6 || (major == 6 && minor >= 6))) return 0;
	return bpf_program__set_autoload(tcx, false);
}

#endif

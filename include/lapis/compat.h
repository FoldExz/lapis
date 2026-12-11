/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef LAPIS_COMPAT_H
#define LAPIS_COMPAT_H

#include <linux/types.h>
#include <linux/bpf.h>

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif

#ifndef L_INLINE
#define L_INLINE static __inline__ __attribute__((always_inline))
#endif

#endif

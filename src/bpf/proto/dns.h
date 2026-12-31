/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* DNS forward guard, query-reply admission, and reverse query tracking. */
#ifndef LAPIS_PATH_PROTO_DNS_H
#define LAPIS_PATH_PROTO_DNS_H

#include "proto/common.h"

static __noinline int g_dns(struct pctx *x)
{
	if (!x) return 0;
	const struct pkt *p = &x->p;
	struct pc_bank *pb = pcb_get(x->bank);
	struct dnsq_ent *e = p->dns_ok && p->qr && p->qcomplete ? bpf_map_lookup_elem(&dns_q, &p->dns_key) : 0;
	if (!p->qcomplete) cnt_why(C_DNS, W_OBS_DNS_INCOMPLETE);
	__u64 exp = e ? L_READ_ONCE(e->exp_ns) : 0;
	if (pb) pb->try_[C_DNS]++;
	if (x->now < exp) peek_proof(x, PROOF_DNS, exp);
	return 0;
}

static __always_inline int admit_dns(struct pctx *x, __u64 exp)
{
	struct dnsq_ent *e = bpf_map_lookup_elem(&dns_q, &x->p.dns_key);
	int claimed = e && exp && __sync_val_compare_and_swap(&e->exp_ns, exp, 0) == exp;
	x->dnsmatch = claimed;
	return claimed;
}

#endif

/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS v5 (ABI 15) 2-slot flat bundle selection & atomic transaction control.
 * Flat cfg_bundles[2] + flat blocked LRU eliminate ARRAY_OF_MAPS blocked copy races (W4-04).
 */
#ifndef LAPIS_BPF_BUNDLE_H
#define LAPIS_BPF_BUNDLE_H
#include <linux/errno.h>
#include "maps.h"

static __always_inline const struct lapis_gen_bundle *bundle_lookup(__u32 slot)
{
	if (slot >= LAPIS_BUNDLE_SLOTS) return 0;
	return bpf_map_lookup_elem(&cfg_bundles, &slot);
}

static __always_inline void tx_publish(struct lapis_tx_ctrl *tx)
{
	__u32 expired = tx->state == TX_EXPIRED;
	__u32 slot = expired ? tx->fallback_slot : tx->cur_slot;
	L_BARRIER(tx->route);
	L_WRITE_ONCE(tx->route, lapis_tx_route(tx->active_gen_id, slot, tx->state, tx->first_attach));
}

static __always_inline __u64 tx_expire_if_due(struct lapis_tx_ctrl *tx, __u64 now)
{
	bpf_spin_lock(&tx->lock);
	if (tx->state == TX_PENDING && now >= tx->deadline_boot_ns) {
		tx->state = TX_EXPIRED;
		tx_publish(tx);
	}
	__u64 route = tx->route;
	bpf_spin_unlock(&tx->lock);
	return route;
}

struct bundle_view {
	__u64 rejected_gen;
	__u32 state, slot;
};

static __always_inline const struct lapis_gen_bundle *bundle_select(__u64 now, struct bundle_view *view)
{
	__u32 zero = 0;
	struct lapis_tx_ctrl *tx = bpf_map_lookup_elem(&tx_ctrl, &zero);
	if (!tx) return 0;
	__u64 route = L_READ_ONCE(tx->route);
	__u64 fallback = 0;
	__u32 state = 0;
#pragma clang loop unroll(disable)
	for (__u32 retry = 0; retry < 3; retry++) {
		state = (route >> 2) & 3;
		if (!state) break;
		if (state == TX_CONFIRMED) {
			/* A15-1: Acquire barrier on TX_CONFIRMED fast path so subsequent reads of
			 * b->gen_id, b->schema_hash, and b->cfg.* observe published bundle stores on ARM64. */
			L_BARRIER(tx->route);
			break;
		}
		L_BARRIER(tx->route);
		__u64 deadline = L_READ_ONCE(tx->deadline_boot_ns);
		fallback = state == TX_EXPIRED ? L_READ_ONCE(tx->fallback_gen_id) : 0;
		L_BARRIER(tx->route);
		__u64 check = L_READ_ONCE(tx->route);
		if (route != check) {
			route = check;
			state = 0;
			continue;
		}
		if (state != TX_PENDING || now < deadline) break;
		route = tx_expire_if_due(tx, now);
		state = 0;
	}
	if (!state) {
		bpf_spin_lock(&tx->lock);
		if (tx->state == TX_PENDING && now >= tx->deadline_boot_ns) {
			tx->state = TX_EXPIRED;
			tx_publish(tx);
		}
		route = tx->route;
		state = (route >> 2) & 3;
		fallback = tx->fallback_gen_id;
		bpf_spin_unlock(&tx->lock);
		if (!state) return 0;
	}
	view->state = state;
	view->slot = route & 3;
	view->rejected_gen = state == TX_EXPIRED ? route >> 5 : 0;
	__u64 expected = state == TX_EXPIRED ? fallback : route >> 5;
	const struct lapis_gen_bundle *b = bundle_lookup(view->slot);
	if (!b || b->gen_id != expected || b->schema_hash != LAPIS_SCHEMA_HASH ||
	    b->cfg.version != LAPIS_SCHEMA_VERSION) return 0;
	return b;
}

static __always_inline int admin_tx(__u32 cmd, const struct lapis_admin_tx *req, __u64 now)
{
	__u32 zero = 0;
	struct lapis_tx_ctrl *tx = bpf_map_lookup_elem(&tx_ctrl, &zero);
	if (!tx) return -ENOENT;
	__u32 passive_slot = LAPIS_BUNDLE_SLOTS;
	__u64 passive_gen = 0;
	if (cmd == ADMIN_ARM_TX) {
		const struct lapis_gen_bundle *b = bundle_lookup(req->slot);
		if (!b || req->slot >= LAPIS_BUNDLE_SLOTS ||
		    !req->tx_id || !req->gen_id || req->gen_id > LAPIS_GEN_MAX ||
		    b->gen_id != req->gen_id || b->schema_hash != LAPIS_SCHEMA_HASH ||
		    b->cfg.version != LAPIS_SCHEMA_VERSION || req->first_attach > 1 ||
		    req->deadline_boot_ns <= now) return -EINVAL;
		if (req->first_attach) {
			passive_slot = L_READ_ONCE(tx->fallback_slot);
			const struct lapis_gen_bundle *passive = bundle_lookup(passive_slot);
			if (!passive || passive->schema_hash != LAPIS_SCHEMA_HASH ||
			    (passive->cfg.flags & (F_ENFORCE | F_PASSIVE)) != F_PASSIVE)
				return -EINVAL;
			passive_gen = passive->gen_id;
		}
	}
	int error = 0;
	bpf_spin_lock(&tx->lock);
	if (tx->state == TX_PENDING && now >= tx->deadline_boot_ns) {
		tx->state = TX_EXPIRED;
		tx_publish(tx);
	}
	if (cmd == ADMIN_ARM_TX) {
		__u32 live_slot = tx->state == TX_EXPIRED ? tx->fallback_slot : tx->cur_slot;
		if (tx->state == TX_PENDING) error = -EBUSY;
		else if (!tx->state || req->slot >= LAPIS_BUNDLE_SLOTS || req->slot == live_slot ||
		         req->tx_id <= tx->tx_id || req->gen_id <= tx->active_gen_id)
			error = -EINVAL;
		else if (req->first_attach && (tx->fallback_slot != passive_slot ||
		                              tx->fallback_gen_id != passive_gen))
			error = -ESTALE;
		else {
			tx->tx_id = req->tx_id;
			tx->active_gen_id = req->gen_id;
			tx->deadline_boot_ns = req->deadline_boot_ns;
			tx->cur_slot = req->slot;
			tx->first_attach = req->first_attach;
			tx->state = TX_PENDING;
			tx_publish(tx);
		}
	} else if (req->tx_id != tx->tx_id || tx->state != TX_PENDING) {
		error = -ESTALE;
	} else if (cmd == ADMIN_CONFIRM_TX) {
		tx->retired_slot = tx->fallback_slot;
		tx->fallback_slot = tx->cur_slot;
		tx->fallback_gen_id = tx->active_gen_id;
		tx->first_attach = 0;
		tx->state = TX_CONFIRMED;
		tx_publish(tx);
	} else if (cmd == ADMIN_EXTEND_TX) {
		/* A01: Atomic deadline-only follow-up extension under tx->lock (RFC 6241 §8.4.1).
		 * req->gen_id carries the expected prior deadline_boot_ns for CAS validation so
		 * stale extensions cannot silently overwrite a changed or expired trial. */
		if (req->deadline_boot_ns <= now)
			error = -EINVAL;
		else if (req->gen_id != tx->deadline_boot_ns)
			error = -ESTALE;
		else {
			tx->deadline_boot_ns = req->deadline_boot_ns;
			tx_publish(tx);
		}
	} else if (cmd == ADMIN_EXPIRE_TX) {
		tx->state = TX_EXPIRED;
		tx_publish(tx);
	} else {
		error = -EINVAL;
	}
	bpf_spin_unlock(&tx->lock);
	return error;
}
#endif

/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* LAPIS v5 (ABI 15) Two-Tier Dataplane Observers & Periodic Decision Integration.
 *
 * Tier 2A (Macro Class Guard — LAPIS-R+ / selectable via macro_eval_mask):
 *   - Strictly pre-action: v5_observe_fwd runs BEFORE pk_s1/pk_s2.
 *   - Closes W2-08/W4-01 (only evaluates active engines in macro_eval_mask),
 *     W2-09 (win_cpu pin + store-release barrier on v5_rev_bank),
 *     W2-10 (explicit blind_egress propagation), W2-07 (IPv4 fragment observation).
 *
 * Tier 2B (Micro Per-Source In-Kernel ML — v5-PerSrc-LODA):
 *   - Zero spoofed LRU allocation (Wang et al. 2022): v5_observe_src_fwd is ONLY
 *     called after S1+S2+S3 for verified / verified_host (non-spoofed) IPv4 traffic.
 *   - Pure O(1) fast-path updates into 2-bank epoch-rotated LRU_HASH (v5_src_obs_{0,1})
 *     and bounded 256-entry candidate ring (v5_src_cand, V5_CAND_MAX=256).
 *   - Separate timer phase PH_MICRO runs bpf_loop(V5_CAND_MAX) calling v5_persrc_step(),
 *     updates v5_src_policy (PASS / PROBATION / BLOCK), and emits EV_V5_SRC on change.
 */
#ifndef LAPIS_V5_DECIDE_H
#define LAPIS_V5_DECIDE_H

#include "ml/observe.h"
#include "ml/macro_phase.h"
#include "ml/micro_phase.h"

#endif /* LAPIS_V5_DECIDE_H */

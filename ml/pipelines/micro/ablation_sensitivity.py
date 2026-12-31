#!/usr/bin/env python3
"""M2 & M3 ML Ablation and Hyperparameter Sensitivity Suite for LAPIS 0.x.

Reads all grids and bounds from `experiments/protocols/eval_protocol.json` (`pillar1_ml`):
  - M2 (LODA Adaptation Ablation): Compares in-kernel 24x8 analytic Q8 LODA
    against standard Pevny (2016) sparse random-projection LODA across
    `reference_projections_grid` x `reference_bins_grid`.
  - M3 (Hyperparameter Sensitivity & Boundary): Sweeps `v5_warmup_min`,
    `v5_cusum_drift`, `tcp_cohort_floor_tn`, and `v5_cand_max_probe_sources`
    (explicitly measuring the V5_CAND_MAX=256/epoch capacity boundary).
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import random
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "micro"))

from experiments.benchmarks.eval_protocol import DEFAULT_CONFIG_PATH, load_protocol  # noqa: E402
import micro_loda_falsify as g0  # noqa: E402


def _mix64(x: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    x ^= x >> 30
    x = (x * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    x ^= x >> 27
    x = (x * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (x ^ (x >> 31)) & 0xFFFFFFFFFFFFFFFF


def simulate_cand_ring_epoch(
    submissions: list[int],
    *,
    ep: int = 1,
    cand_cap: int = 256,
    valid_epoch_ips: set[int] | None = None,
) -> dict[str, Any]:
    """Simulate observe.h:402-427 reservoir sampling + micro_phase.h:100-119 epoch & dedup checks (S17)."""
    ring: list[int] = []
    seen_total = 0
    for ip in submissions:
        seen_total += 1
        if len(ring) < cand_cap:
            ring.append(ip)
        else:
            h = _mix64(((ip & 0xFFFFFFFF) << 32) ^ ((seen_total & 0xFFFFFFFF) << 1) ^ (ep & 0xFFFFFFFF)) & 0xFFFFFFFF
            slot = ((h * seen_total) >> 32) if seen_total else cand_cap
            if slot < cand_cap:
                ring[slot] = ip

    evaluated: set[int] = set()
    duplicate_skips = 0
    stale_skips = 0
    zero_skips = 0
    for ip in ring:
        if ip == 0:
            zero_skips += 1
            continue
        if valid_epoch_ips is not None and ip not in valid_epoch_ips:
            stale_skips += 1
            continue
        if ip in evaluated:
            duplicate_skips += 1
            continue
        evaluated.add(ip)

    distinct_eligible = (
        len({ip for ip in submissions if ip != 0 and (valid_epoch_ips is None or ip in valid_epoch_ips)})
    )
    return {
        "ring_capacity": cand_cap,
        "submissions_total": len(submissions),
        "distinct_eligible_sources": distinct_eligible,
        "ring_occupancy": len(ring),
        "distinct_evaluated_in_epoch": len(evaluated),
        "duplicate_ring_skips": duplicate_skips,
        "stale_epoch_skips": stale_skips,
        "zero_ip_skips": zero_skips,
        "deferred_distinct_sources": max(0, distinct_eligible - len(evaluated)),
        "single_epoch_coverage_pct": (
            round(100.0 * len(evaluated) / distinct_eligible, 2) if distinct_eligible > 0 else None
        ),
    }


def _roc_auc(labels: list[int], scores: list[float]) -> float | None:
    """Exact rank-based ROC-AUC; returns None when only one class is present (S09)."""
    pos = [s for y, s in zip(labels, scores) if y == 1]
    neg = [s for y, s in zip(labels, scores) if y == 0]
    if not pos or not neg:
        return None
    wins = 0.0
    for sp in pos:
        for sn in neg:
            if sp > sn:
                wins += 1.0
            elif sp == sn:
                wins += 0.5
    return wins / (len(pos) * len(neg))


def _tpr_at_zero_fpr(
    labels: list[int],
    scores: list[float],
    *,
    cal_benign_scores: list[float] | None = None,
) -> float | None:
    """TPR at held-out calibration zero-FPR threshold; returns None on single-class or empty calibration (S09)."""
    pos_scores = [s for y, s in zip(labels, scores) if y == 1]
    neg_scores = [s for y, s in zip(labels, scores) if y == 0]
    if not pos_scores or not neg_scores:
        return None
    ref_neg = list(cal_benign_scores) if cal_benign_scores is not None else neg_scores
    if not ref_neg:
        return None
    thresh = max(ref_neg)
    return sum(1 for s in pos_scores if s > thresh) / len(pos_scores)


def _eval_heldout_operating_point(
    labels: list[int],
    scores: list[float],
    cal_benign_scores: list[float],
) -> dict[str, Any]:
    """Select cutoff strictly on held-out calibration benign scores, evaluate once on test (S09)."""
    pos_scores = [s for y, s in zip(labels, scores) if y == 1]
    neg_scores = [s for y, s in zip(labels, scores) if y == 0]
    if not cal_benign_scores:
        return {
            "cal_threshold": None,
            "test_tpr_at_cal_0fpr": None,
            "test_fpr_at_cal_0fpr": None,
            "test_ties_at_threshold": 0,
            "undefined_reason": "empty_calibration_benign",
        }
    if not pos_scores or not neg_scores:
        return {
            "cal_threshold": round(float(max(cal_benign_scores)), 6),
            "test_tpr_at_cal_0fpr": None,
            "test_fpr_at_cal_0fpr": None,
            "test_ties_at_threshold": 0,
            "undefined_reason": "single_class_test_split",
        }
    thresh = max(cal_benign_scores)
    tpr = sum(1 for s in pos_scores if s > thresh) / len(pos_scores)
    fpr = sum(1 for s in neg_scores if s > thresh) / len(neg_scores)
    ties = sum(1 for s in scores if s == thresh)
    return {
        "cal_threshold": round(float(thresh), 6),
        "test_tpr_at_cal_0fpr": round(tpr, 5),
        "test_fpr_at_cal_0fpr": round(fpr, 5),
        "test_ties_at_threshold": ties,
        "undefined_reason": None,
    }


def _eval_standard_pevný_loda(
    train_vecs: list[list[float]],
    cal_vecs: list[list[float]],
    eval_vecs: list[list[float]],
    labels: list[int],
    n_proj: int,
    n_bins: int,
    seed: int,
    *,
    include_sentinels: bool = True,
) -> dict[str, Any]:
    """Standard float Pevny (2016) sparse random projection LODA (d=6, sqrt(d)=2 non-zeros)."""
    rng = random.Random(seed)
    d = 6
    k_nz = max(1, int(math.floor(math.sqrt(d))))
    projs: list[list[float]] = []
    for _ in range(n_proj):
        w = [0.0] * d
        for idx in rng.sample(range(d), k_nz):
            w[idx] = rng.gauss(0.0, 1.0)
        norm = math.sqrt(sum(x * x for x in w)) or 1.0
        projs.append([x / norm for x in w])

    eff_bins = (n_bins + 2) if include_sentinels else n_bins
    hists: list[tuple[float, float, float, list[float]]] = []
    n_tr = len(train_vecs)
    for w in projs:
        vals = [sum(wi * xi for wi, xi in zip(w, v)) for v in train_vecs]
        lo, hi = min(vals), max(vals)
        span = (hi - lo) if hi > lo else 1e-6
        counts = [1.0] * eff_bins
        for val in vals:
            if include_sentinels:
                if val < lo:
                    b = 0
                elif val > hi:
                    b = n_bins + 1
                else:
                    b = 1 + max(0, min(n_bins - 1, int(((val - lo) / span) * (n_bins - 1e-9))))
            else:
                b = max(0, min(n_bins - 1, int(((val - lo) / span) * (n_bins - 1e-9))))
            counts[b] += 1.0
        denom = n_tr + eff_bins
        neg_logs = [-math.log2(c / denom) for c in counts]
        hists.append((lo, hi, span, neg_logs))

    def _score_vecs(vecs: list[list[float]]) -> list[float]:
        out: list[float] = []
        for v in vecs:
            tot = 0.0
            for w, (lo, hi, span, neg_logs) in zip(projs, hists):
                p = sum(wi * xi for wi, xi in zip(w, v))
                if include_sentinels:
                    if p < lo:
                        b = 0
                    elif p > hi:
                        b = n_bins + 1
                    else:
                        b = 1 + max(0, min(n_bins - 1, int(((p - lo) / span) * (n_bins - 1e-9))))
                else:
                    b = max(0, min(n_bins - 1, int(((p - lo) / span) * (n_bins - 1e-9))))
                tot += neg_logs[b]
            out.append(tot / n_proj)
        return out

    cal_scores = _score_vecs(cal_vecs)
    eval_scores = _score_vecs(eval_vecs)
    auc = _roc_auc(labels, eval_scores)
    op = _eval_heldout_operating_point(labels, eval_scores, cal_scores)
    return {
        "n_proj": n_proj,
        "n_bins_nominal": n_bins,
        "effective_bins": eff_bins,
        "include_sentinels": include_sentinels,
        "roc_auc": round(auc, 5) if auc is not None else None,
        "tpr_at_0fpr": op["test_tpr_at_cal_0fpr"],
        "heldout_operating_point": op,
    }


def run_m2_loda_ablation(cfg: dict[str, Any], seed: int = 4242) -> dict[str, Any]:
    """Single-factor micro LODA ablation with shared train/cal/test splits and held-out cutoff (S09)."""
    p1 = (cfg.get("pillar1_ml") or {}).get("loda_ablation") or {
        "in_kernel_projections": 24,
        "in_kernel_bins": 8,
        "reference_projections_grid": [16, 24, 50, 100],
        "reference_bins_grid": [8, 10, 16],
        "max_auc_gap_pct": 2.0,
    }
    train_rng = random.Random(seed)
    cal_rng = random.Random(seed + 101)
    test_rng = random.Random(seed + 202)

    # Shared train / calibration / test splits across integer and float arms (S09).
    # Use a shuffled multiple of MICRO_LODA_WIN_SIZE (128) so power-user samples rotate into ref_hist/base_hist
    # identically for integer LODA instead of remaining unrotated in cur_hist.
    train_obs = [g0.gen_benign_normal(train_rng, pps_scale=1.0) for _ in range(256)]
    train_obs += [g0.gen_benign_power_user(train_rng) for _ in range(128)]
    train_rng.shuffle(train_obs)

    cal_benign_obs = [g0.gen_benign_normal(cal_rng, pps_scale=cal_rng.choice([1.0, 4.0])) for _ in range(100)]
    cal_benign_obs += [g0.gen_benign_power_user(cal_rng) for _ in range(30)]
    cal_benign_obs += [g0.gen_benign_intermittent(cal_rng) for _ in range(30)]

    eval_items: list[tuple[int, g0.SrcObs]] = []
    for _ in range(120):
        eval_items.append((0, g0.gen_benign_normal(test_rng, pps_scale=test_rng.choice([1.0, 4.0]))))
    for _ in range(40):
        eval_items.append((0, g0.gen_benign_power_user(test_rng)))
    for _ in range(40):
        eval_items.append((0, g0.gen_benign_intermittent(test_rng)))
    for _ in range(120):
        eval_items.append((1, g0.gen_attack_pulsing_shrew(test_rng)))
    for _ in range(80):
        eval_items.append((1, g0.gen_attack_oblique_mimicry(test_rng)))

    # Fit in-kernel population on the exact same shared train_obs through the production gate.
    shared_pop = g0.PopState()
    accepted_train_obs: list[g0.SrcObs] = []
    for obs in train_obs:
        st = g0.SrcState()
        g0.micro_persrc_step_py(shared_pop, st, obs, allow_pop_update=1)
        if st.updated_pop:
            accepted_train_obs.append(obs)
    fit_obs = accepted_train_obs if accepted_train_obs else train_obs

    def to_z_float(obs: g0.SrcObs) -> list[float]:
        raw6 = g0.micro_extract_feat6_py(obs)
        z6, _ = g0.micro_norm_transform_py(shared_pop.norm, raw6)
        return [z / float(g0.MICRO_Q14_ONE) for z in z6]

    train_vecs = [to_z_float(o) for o in fit_obs]
    cal_vecs = [to_z_float(o) for o in cal_benign_obs]
    eval_vecs = [to_z_float(o) for _, o in eval_items]
    labels = [y for y, _ in eval_items]

    def score_inkernel(obs_seq: list[g0.SrcObs]) -> list[float]:
        out: list[float] = []
        for obs in obs_seq:
            raw6 = g0.micro_extract_feat6_py(obs)
            z6, _ = g0.micro_norm_transform_py(shared_pop.norm, raw6)
            out.append(float(g0.micro_loda_score_py(shared_pop.loda, z6)))
        return out

    inkernel_cal = score_inkernel(cal_benign_obs)
    inkernel_eval = score_inkernel([o for _, o in eval_items])
    inkernel_auc = _roc_auc(labels, inkernel_eval)
    inkernel_op = _eval_heldout_operating_point(labels, inkernel_eval, inkernel_cal)

    inkernel_res = {
        "n_proj": int(p1["in_kernel_projections"]),
        "n_bins_nominal": int(p1["in_kernel_bins"]),
        "effective_bins": int(p1["in_kernel_bins"]),
        "train_accepted_obs": len(fit_obs),
        "roc_auc": round(inkernel_auc, 5) if inkernel_auc is not None else None,
        "tpr_at_0fpr": inkernel_op["test_tpr_at_cal_0fpr"],
        "heldout_operating_point": inkernel_op,
        "memory_bytes": 1264,
    }

    # Single-factor matched-bin reference (24 projections, 8 effective bins without sentinels).
    matched_float = _eval_standard_pevný_loda(
        train_vecs, cal_vecs, eval_vecs, labels,
        int(p1["in_kernel_projections"]), int(p1["in_kernel_bins"]),
        seed + 999, include_sentinels=False,
    )
    if matched_float["roc_auc"] is not None and inkernel_res["roc_auc"] is not None:
        matched_float["auc_gap_pct"] = round((matched_float["roc_auc"] - inkernel_res["roc_auc"]) * 100.0, 3)
    else:
        matched_float["auc_gap_pct"] = None

    grid_results = []
    for n_proj in p1["reference_projections_grid"]:
        for n_bins in p1["reference_bins_grid"]:
            res = _eval_standard_pevný_loda(
                train_vecs, cal_vecs, eval_vecs, labels, int(n_proj), int(n_bins), seed + n_proj * 17 + n_bins,
                include_sentinels=True,
            )
            if res["roc_auc"] is not None and inkernel_res["roc_auc"] is not None:
                res["auc_gap_pct"] = round((res["roc_auc"] - inkernel_res["roc_auc"]) * 100.0, 3)
            else:
                res["auc_gap_pct"] = None
            grid_results.append(res)

    gaps = [r["auc_gap_pct"] for r in grid_results if r["auc_gap_pct"] is not None]
    max_gap = max(gaps, default=None)
    return {
        "split_sizes": {
            "train_total": len(train_obs),
            "train_accepted": len(fit_obs),
            "calibration_benign": len(cal_benign_obs),
            "test_total": len(eval_items),
        },
        "in_kernel_24x8_q8": inkernel_res,
        "single_factor_matched_24x8_float": matched_float,
        "pevný_sparse_float_grid": grid_results,
        "max_positive_auc_gap_pct": max_gap,
        "within_gap_budget": (max_gap <= float(p1["max_auc_gap_pct"])) if max_gap is not None else False,
    }


def run_m3_sensitivity(cfg: dict[str, Any], seed: int = 5252) -> dict[str, Any]:
    """Hyperparameter sensitivity with shared trajectories, C-reachability guards (S08), and reservoir+dedup (S17)."""
    sgrid = (cfg.get("pillar1_ml") or {}).get("sensitivity_grid") or {
        "v5_warmup_min": [32, 64, 128],
        "v5_cusum_drift": [336, 420, 504],
        "tcp_cohort_floor_tn": [8, 16, 32],
        "v5_cand_max_probe_sources": [32, 64, 96, 128],
    }

    # Pre-generate shared warmup & evaluation trajectories so parameter contrasts do not confound RNG streams (S08).
    warmup_rng = random.Random(seed)
    max_reachable_w = g0.MICRO_LODA_WIN_SIZE
    shared_warmup_obs = [
        g0.gen_benign_normal(warmup_rng) if warmup_rng.random() < 0.75 else g0.gen_benign_power_user(warmup_rng)
        for _ in range(max_reachable_w * 2)
    ]
    eval_rng = random.Random(seed + 10)
    n_test = 100
    shared_power_user_traces = [
        [g0.gen_benign_power_user(eval_rng) for _ in range(25)]
        for _ in range(n_test)
    ]

    # 1. Warmup min sweep aligned with MICRO_LODA_WIN_SIZE (<=128 reachable in C; >128 flagged unreachable).
    warmup_sweep = []
    orig_warmup = g0.MICRO_WARMUP_MIN
    try:
        for raw_w in sgrid["v5_warmup_min"]:
            w_min = int(raw_w)
            if w_min > g0.MICRO_LODA_WIN_SIZE:
                warmup_sweep.append({
                    "v5_warmup_min": w_min,
                    "reachable_in_c": False,
                    "loda_win_size": g0.MICRO_LODA_WIN_SIZE,
                    "power_user_block_fpr_pct": None,
                    "reason": (
                        f"v5_warmup_min={w_min} exceeds MICRO_LODA_WIN_SIZE={g0.MICRO_LODA_WIN_SIZE}; "
                        "C total_ref saturates at MICRO_LODA_WIN_SIZE and permanently disables scoring"
                    ),
                })
                continue
            g0.MICRO_WARMUP_MIN = w_min
            pop = g0.PopState()
            accepted = 0
            for obs in shared_warmup_obs:
                if accepted >= w_min:
                    break
                st = g0.SrcState()
                g0.micro_persrc_step_py(pop, st, obs, allow_pop_update=1)
                if st.updated_pop:
                    accepted += 1
            fp = 0
            for trace in shared_power_user_traces:
                st = g0.SrcState()
                blocked_any = False
                for obs in trace:
                    act, _ = g0.micro_persrc_step_py(pop, st, obs, allow_pop_update=0)
                    if act == g0.MICRO_ACT_BLOCK:
                        blocked_any = True
                        break
                if blocked_any:
                    fp += 1
            warmup_sweep.append({
                "v5_warmup_min": w_min,
                "reachable_in_c": True,
                "loda_win_size": g0.MICRO_LODA_WIN_SIZE,
                "accepted_warmup_obs": accepted,
                "anchor_locked": bool(pop.norm.anchor_locked),
                "has_base_hist": bool(pop.loda.has_base),
                "power_user_block_fpr_pct": round(100.0 * fp / n_test, 2),
            })
    finally:
        g0.MICRO_WARMUP_MIN = orig_warmup

    # 2. CUSUM drift sweep on shared attack & benign trajectories (S08).
    base_pop, _ = g0.build_warm_population(seed=1001)
    cusum_rng = random.Random(seed + 20)
    shared_shrew_traces = [[g0.gen_attack_pulsing_shrew(cusum_rng) for _ in range(20)] for _ in range(30)]
    shared_ben_traces = [[g0.gen_benign_power_user(cusum_rng) for _ in range(25)] for _ in range(30)]
    cusum_sweep = []
    orig_drift = g0.MICRO_CUSUM_DRIFT
    try:
        for drift in sgrid["v5_cusum_drift"]:
            g0.MICRO_CUSUM_DRIFT = int(drift)
            ttds = []
            for trace in shared_shrew_traces:
                st = g0.SrcState()
                ttd = None
                for w, obs in enumerate(trace, start=1):
                    act, _ = g0.micro_persrc_step_py(base_pop, st, obs, allow_pop_update=0)
                    if act == g0.MICRO_ACT_BLOCK and ttd is None:
                        ttd = w
                        break
                if ttd is not None:
                    ttds.append(ttd)
            ben_fp = 0
            for trace in shared_ben_traces:
                bst = g0.SrcState()
                for bobs in trace:
                    bact, _ = g0.micro_persrc_step_py(base_pop, bst, bobs, allow_pop_update=0)
                    if bact == g0.MICRO_ACT_BLOCK:
                        ben_fp += 1
                        break
            cusum_sweep.append({
                "v5_cusum_drift": int(drift),
                "detect_rate_20w_pct": round(100.0 * len(ttds) / 30.0, 2),
                "median_ttd_windows": sorted(ttds)[len(ttds) // 2] if ttds else None,
                "power_user_block_fpr_pct": round(100.0 * ben_fp / 30.0, 2),
            })
    finally:
        g0.MICRO_CUSUM_DRIFT = orig_drift

    # 3. Candidate ring capacity boundary via actual observe.h reservoir + micro_phase.h dedup simulation (S17).
    cand_cap = 256
    cand_sweep = []
    for n_src in sorted(set(sgrid["v5_cand_max_probe_sources"]) | {256, 257, 512}):
        # Distinct sources (1..n_src) plus realistic 10% duplicate pushes and 5% stale entries.
        n_int = int(n_src)
        base_ips = [0xC6120001 + i for i in range(n_int)]
        valid_set = set(base_ips)
        dup_pushes = base_ips[: max(0, n_int // 10)]
        submissions = base_ips + dup_pushes
        sim = simulate_cand_ring_epoch(submissions, ep=1, cand_cap=cand_cap, valid_epoch_ips=valid_set)
        cand_sweep.append({
            "active_verified_sources_per_epoch": n_int,
            "evaluated_in_epoch": sim["distinct_evaluated_in_epoch"],
            "deferred_to_next_epoch": sim["deferred_distinct_sources"],
            "ring_occupancy": sim["ring_occupancy"],
            "duplicate_ring_skips": sim["duplicate_ring_skips"],
            "single_epoch_coverage_pct": sim["single_epoch_coverage_pct"],
        })

    cohort_rng = random.Random(seed + 1)

    def _make_unrecip_syn_window(openers: int) -> list[g0.SrcObs]:
        return [
            g0.SrcObs(
                valid=1,
                pkts=openers,
                bytes=openers * 60,
                len_min=60,
                len_max=60,
                sub_mask_16b=0xFFFF,
                sub_max_pkts=max(1, (openers + 15) // 16),
                opener_pkts=openers,
                reply_pkts=0,
            )
        ]

    # Straddle tcp_cohort_floor_tn grid [8, 16, 32] across attack windows (7x10, 7x20, 6x40 openers)
    # so the cohort floor gate genuinely toggles detection instead of producing vacuous all-zero curves.
    cohort_attack_sizes = [10] * 7 + [20] * 7 + [40] * 6
    indexed_windows = [
        [g0.gen_benign_normal(cohort_rng) for _ in range(8)]
        for _ in range(15)
    ] + [_make_unrecip_syn_window(n_op) for n_op in cohort_attack_sizes]
    cohort_sweep = []
    for floor in sgrid["tcp_cohort_floor_tn"]:
        controller = g0.BaselineLapisRPlusMacro(l3_rate=12000, tcp_cohort_floor_tn=int(floor))
        modes = [
            controller.step_window(window, verified_fraction=(0.8 if wi < 15 else 0.0))
            for wi, window in enumerate(indexed_windows)
        ]
        cohort_sweep.append({
            "tcp_cohort_floor_tn": int(floor),
            "benign_attack_windows": modes[:15].count(2),
            "detected_attack_windows": modes[15:].count(2),
        })

    return {
        "warmup_min_sweep": warmup_sweep,
        "cusum_drift_sweep": cusum_sweep,
        "tcp_cohort_floor_tn_sweep": cohort_sweep,
        "v5_cand_max_boundary": cand_sweep,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="LAPIS 0.x M2/M3 LODA Ablation & Sensitivity")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    cfg = load_protocol(args.config)
    default_out_root = cfg.get("output_root", "experiments/results/campaign")
    out_path = args.out or (ROOT / default_out_root / "p1_ml_ablation_sensitivity.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "schema_version": cfg.get("schema_version"),
        "m2_loda_ablation": run_m2_loda_ablation(cfg),
        "m3_sensitivity": run_m3_sensitivity(cfg),
    }
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

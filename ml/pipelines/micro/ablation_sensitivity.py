#!/usr/bin/env python3
"""M2 & M3 ML Ablation and Hyperparameter Sensitivity Suite for LAPIS v5.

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


def _roc_auc(labels: list[int], scores: list[float]) -> float:
    """Exact rank-based ROC-AUC (no external dependencies)."""
    pos = [s for y, s in zip(labels, scores) if y == 1]
    neg = [s for y, s in zip(labels, scores) if y == 0]
    if not pos or not neg:
        return 0.5
    wins = 0.0
    for sp in pos:
        for sn in neg:
            if sp > sn:
                wins += 1.0
            elif sp == sn:
                wins += 0.5
    return wins / (len(pos) * len(neg))


def _tpr_at_zero_fpr(labels: list[int], scores: list[float]) -> float:
    neg_scores = [s for y, s in zip(labels, scores) if y == 0]
    pos_scores = [s for y, s in zip(labels, scores) if y == 1]
    if not neg_scores or not pos_scores:
        return 0.0
    thresh = max(neg_scores)
    return sum(1 for s in pos_scores if s > thresh) / len(pos_scores)


def _eval_standard_pevný_loda(
    train_vecs: list[list[float]],
    eval_vecs: list[list[float]],
    labels: list[int],
    n_proj: int,
    n_bins: int,
    seed: int,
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

    # Project training data to build min/max + Laplace-smoothed histograms
    hists: list[tuple[float, float, float, list[float]]] = []
    n_tr = len(train_vecs)
    for w in projs:
        vals = [sum(wi * xi for wi, xi in zip(w, v)) for v in train_vecs]
        lo, hi = min(vals), max(vals)
        span = (hi - lo) if hi > lo else 1e-6
        # Reserve bin 0 for underflow (< lo) and bin n_bins+1 for overflow (> hi) so OOD samples do not clamp to benign edges
        counts = [1.0] * (n_bins + 2)  # Laplace smoothing
        for val in vals:
            if val < lo:
                b = 0
            elif val > hi:
                b = n_bins + 1
            else:
                b = 1 + max(0, min(n_bins - 1, int(((val - lo) / span) * (n_bins - 1e-9))))
            counts[b] += 1.0
        denom = n_tr + (n_bins + 2)
        neg_logs = [-math.log2(c / denom) for c in counts]
        hists.append((lo, hi, span, neg_logs))

    scores: list[float] = []
    for v in eval_vecs:
        tot = 0.0
        for w, (lo, hi, span, neg_logs) in zip(projs, hists):
            p = sum(wi * xi for wi, xi in zip(w, v))
            if p < lo:
                b = 0
            elif p > hi:
                b = n_bins + 1
            else:
                b = 1 + max(0, min(n_bins - 1, int(((p - lo) / span) * (n_bins - 1e-9))))
            tot += neg_logs[b]
        scores.append(tot / n_proj)

    return {
        "n_proj": n_proj,
        "n_bins": n_bins,
        "roc_auc": round(_roc_auc(labels, scores), 5),
        "tpr_at_0fpr": round(_tpr_at_zero_fpr(labels, scores), 5),
    }


def run_m2_loda_ablation(cfg: dict[str, Any], seed: int = 4242) -> dict[str, Any]:
    p1 = (cfg.get("pillar1_ml") or {}).get("loda_ablation") or {
        "in_kernel_projections": 24,
        "in_kernel_bins": 8,
        "reference_projections_grid": [16, 24, 50, 100],
        "reference_bins_grid": [8, 10, 16],
        "max_auc_gap_pct": 2.0,
    }
    base_pop, _ = g0.build_warm_population(seed=1001)
    rng = random.Random(seed)

    # Build clean training set (benign mix) & labeled eval set (benign vs pulsing/oblique/boiling)
    train_obs = [g0.gen_benign_normal(rng, pps_scale=1.0) for _ in range(256)]
    train_obs += [g0.gen_benign_power_user(rng) for _ in range(64)]

    eval_items: list[tuple[int, g0.SrcObs]] = []
    for _ in range(120):
        eval_items.append((0, g0.gen_benign_normal(rng, pps_scale=rng.choice([1.0, 4.0]))))
    for _ in range(40):
        eval_items.append((0, g0.gen_benign_power_user(rng)))
    for _ in range(40):
        eval_items.append((0, g0.gen_benign_intermittent(rng)))
    for _ in range(120):
        eval_items.append((1, g0.gen_attack_pulsing_shrew(rng)))
    for _ in range(80):
        eval_items.append((1, g0.gen_attack_oblique_mimicry(rng)))

    # Standardize using population normalizer for float Pevny LODA
    def to_z_float(obs: g0.SrcObs) -> list[float]:
        raw6 = g0.v5_extract_feat6_py(obs)
        z6, _ = g0.v5_norm_transform_py(base_pop.norm, raw6)
        return [z / float(g0.V5_Q14_ONE) for z in z6]

    train_vecs = [to_z_float(o) for o in train_obs]
    eval_vecs = [to_z_float(o) for _, o in eval_items]
    labels = [y for y, _ in eval_items]

    # In-kernel 24x8 analytic Q8 LODA score
    inkernel_scores: list[float] = []
    for _, obs in eval_items:
        raw6 = g0.v5_extract_feat6_py(obs)
        z6, _ = g0.v5_norm_transform_py(base_pop.norm, raw6)
        inkernel_scores.append(float(g0.v5_loda_score_py(base_pop.loda, z6)))

    inkernel_res = {
        "n_proj": int(p1["in_kernel_projections"]),
        "n_bins": int(p1["in_kernel_bins"]),
        "roc_auc": round(_roc_auc(labels, inkernel_scores), 5),
        "tpr_at_0fpr": round(_tpr_at_zero_fpr(labels, inkernel_scores), 5),
        "memory_bytes": 1264,
    }

    grid_results = []
    for n_proj in p1["reference_projections_grid"]:
        for n_bins in p1["reference_bins_grid"]:
            res = _eval_standard_pevný_loda(
                train_vecs, eval_vecs, labels, int(n_proj), int(n_bins), seed + n_proj * 17 + n_bins
            )
            res["auc_gap_pct"] = round((res["roc_auc"] - inkernel_res["roc_auc"]) * 100.0, 3)
            grid_results.append(res)

    max_gap = max((r["auc_gap_pct"] for r in grid_results), default=0.0)
    return {
        "in_kernel_24x8_q8": inkernel_res,
        "pevný_sparse_float_grid": grid_results,
        "max_positive_auc_gap_pct": max_gap,
        "within_gap_budget": max_gap <= float(p1["max_auc_gap_pct"]),
    }


def run_m3_sensitivity(cfg: dict[str, Any], seed: int = 5252) -> dict[str, Any]:
    sgrid = (cfg.get("pillar1_ml") or {}).get("sensitivity_grid") or {
        "v5_warmup_min": [64, 128, 256],
        "v5_cusum_drift": [336, 420, 504],
        "tcp_cohort_floor_tn": [8, 16, 32],
        "v5_cand_max_probe_sources": [32, 64, 96, 128],
    }
    rng = random.Random(seed)

    # 1. Warmup min sweep (FPR on held-out benign vs warmup size)
    warmup_sweep = []
    orig_warmup = g0.V5_WARMUP_MIN
    try:
        for w_min in sgrid["v5_warmup_min"]:
            g0.V5_WARMUP_MIN = int(w_min)
            pop = g0.PopState()
            for _ in range(int(w_min)):
                obs = g0.gen_benign_normal(rng) if rng.random() < 0.75 else g0.gen_benign_power_user(rng)
                raw6 = g0.v5_extract_feat6_py(obs)
                # Match micro_detector.h:653-656 exact order: norm_update -> norm_transform -> loda_update
                g0.v5_norm_update_py(pop.norm, raw6)
                z6, _ = g0.v5_norm_transform_py(pop.norm, raw6)
                g0.v5_loda_update_py(pop.loda, z6)
            fp = 0
            n_test = 100
            for _ in range(n_test):
                st = g0.SrcState()
                blocked_any = False
                for _w in range(25):
                    obs = g0.gen_benign_power_user(rng)
                    act, _ = g0.v5_persrc_step_py(pop, st, obs, allow_pop_update=0)
                    if act == g0.V5_ACT_BLOCK:
                        blocked_any = True
                        break
                if blocked_any:
                    fp += 1
            warmup_sweep.append({"v5_warmup_min": int(w_min), "power_user_block_fpr_pct": round(100.0 * fp / n_test, 2)})
    finally:
        g0.V5_WARMUP_MIN = orig_warmup

    # 2. CUSUM drift sweep (TTD in windows on pulsing shrew vs benign FPR)
    base_pop, _ = g0.build_warm_population(seed=1001)
    cusum_sweep = []
    orig_drift = g0.V5_CUSUM_DRIFT
    try:
        for drift in sgrid["v5_cusum_drift"]:
            g0.V5_CUSUM_DRIFT = int(drift)
            ttds = []
            for _ in range(30):
                st = g0.SrcState()
                ttd = None
                for w in range(1, 21):
                    obs = g0.gen_attack_pulsing_shrew(rng)
                    act, _ = g0.v5_persrc_step_py(base_pop, st, obs, allow_pop_update=0)
                    if act == g0.V5_ACT_BLOCK and ttd is None:
                        ttd = w
                        break
                if ttd is not None:
                    ttds.append(ttd)
            ben_fp = 0
            for _ in range(30):
                bst = g0.SrcState()
                for _w in range(25):
                    bobs = g0.gen_benign_power_user(rng)
                    bact, _ = g0.v5_persrc_step_py(base_pop, bst, bobs, allow_pop_update=0)
                    if bact == g0.V5_ACT_BLOCK:
                        ben_fp += 1
                        break
            cusum_sweep.append({
                "v5_cusum_drift": int(drift),
                "detect_rate_20w_pct": round(100.0 * len(ttds) / 30.0, 2),
                "median_ttd_windows": sorted(ttds)[len(ttds) // 2] if ttds else None,
                "power_user_block_fpr_pct": round(100.0 * ben_fp / 30.0, 2),
            })
    finally:
        g0.V5_CUSUM_DRIFT = orig_drift

    # 3. Candidate ring capacity boundary (V5_CAND_MAX = 256 per epoch)
    cand_cap = 256
    cand_sweep = []
    for n_src in sorted(set(sgrid["v5_cand_max_probe_sources"]) | {256, 257}):
        evaluated = min(int(n_src), cand_cap)
        deferred = max(0, int(n_src) - cand_cap)
        cand_sweep.append({
            "active_verified_sources_per_epoch": int(n_src),
            "evaluated_in_epoch": evaluated,
            "deferred_to_next_epoch": deferred,
            "single_epoch_coverage_pct": round(100.0 * evaluated / max(1, int(n_src)), 2),
        })

    cohort_rng = random.Random(seed + 1)
    indexed_windows = [
        [g0.gen_benign_normal(cohort_rng) for _ in range(8)]
        for _ in range(15)
    ] + [
        [g0.gen_attack_pulsing_shrew(cohort_rng) for _ in range(8)]
        for _ in range(20)
    ]
    cohort_sweep = []
    for floor in sgrid["tcp_cohort_floor_tn"]:
        controller = g0.BaselineLapisRPlusMacro(l3_rate=12000, tcp_cohort_floor_tn=int(floor))
        modes = [controller.step_window(window, verified_fraction=0.8) for window in indexed_windows]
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
    ap = argparse.ArgumentParser(description="LAPIS v5 M2/M3 LODA Ablation & Sensitivity")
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

#!/usr/bin/env python3
"""Statistical analysis helper for LAPIS 0.x evaluation campaigns.

Reads alpha, paired test, Holm-Bonferroni, Cliff's delta, and bootstrap CI
parameters from `experiments/protocols/eval_protocol.json` (`statistics`) and computes
paired comparisons on any campaign summary JSON (`multi5_summary.json`,
`breaking_summary.json`, `v5_live_ablation/summary.json`).
"""
from __future__ import annotations

import argparse
from functools import lru_cache
import json
import math
from pathlib import Path
import random
import statistics
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from experiments.benchmarks.eval_protocol import DEFAULT_CONFIG_PATH, load_protocol  # noqa: E402
from experiments.benchmarks import engine_names  # noqa: E402


TIE_TOLERANCE = 1e-12
EXACT_LIMIT = 50


def _signed_ranks_detail(differences):
    diffs = list(differences)
    n_total = len(diffs)
    ordered = sorted((abs(d), d > 0) for d in diffs if abs(d) > TIE_TOLERANCE)
    n_nonzero = len(ordered)
    n_zero = n_total - n_nonzero
    doubled = []
    positive = 0
    n_ties = 0
    n_tie_groups = 0
    i = 0
    while i < n_nonzero:
        j = i + 1
        while j < n_nonzero and ordered[j][0] - ordered[i][0] <= TIE_TOLERANCE:
            j += 1
        group_size = j - i
        if group_size > 1:
            n_ties += group_size - 1
            n_tie_groups += 1
        rank = i + j + 1  # Twice the average rank of this tie group.
        doubled.extend([rank] * group_size)
        positive += rank * sum(is_positive for _, is_positive in ordered[i:j])
        i = j
    return tuple(doubled), positive, {
        "n_total": n_total,
        "n_nonzero": n_nonzero,
        "n_zero": n_zero,
        "n_ties": n_ties,
        "n_tie_groups": n_tie_groups,
        "attainable_p_floor": math.ldexp(1.0, 1 - n_nonzero) if n_nonzero > 0 else 1.0,
    }


def _signed_ranks(differences):
    doubled, positive, _ = _signed_ranks_detail(differences)
    return doubled, positive


@lru_cache(maxsize=128)
def _subset_sum_counts(ranks):
    counts = [1]
    for rank in ranks:
        updated = counts + [0] * rank
        for i, count in enumerate(counts):
            updated[i + rank] += count
        counts = updated
    return tuple(counts)


def wilcoxon_signed_rank_two_sided(xs: list[float], ys: list[float]) -> tuple[float, float]:
    """Two-sided signed ranks with conditional exact probabilities for small samples."""
    if len(xs) != len(ys):
        raise ValueError(f"paired vectors must have equal length: {len(xs)} != {len(ys)}")
    ranks, positive = _signed_ranks(x - y for x, y in zip(xs, ys))
    if not ranks:
        return 0.0, 1.0
    w = min(positive, sum(ranks) - positive)
    if len(ranks) <= EXACT_LIMIT:
        tail = sum(_subset_sum_counts(ranks)[:w + 1]) / (1 << len(ranks))
        return w / 2, min(1.0, 2 * tail)

    # Variance of the sign-randomized sum, using doubled midranks throughout.
    mean = sum(ranks) / 2
    sd = math.sqrt(sum(rank * rank for rank in ranks)) / 2
    z = max(0.0, (mean - w - 1) / sd)
    return w / 2, math.erfc(z / math.sqrt(2))


def paired_rank_biserial(differences):
    ranks, positive = _signed_ranks(differences)
    total = sum(ranks)
    return (2 * positive - total) / total if total else 0.0


def hodges_lehmann(differences, alpha=0.05):
    """Paired shift and finite-sample Walsh interval under continuous symmetric differences."""
    walsh = sorted((x + y) / 2 for i, x in enumerate(differences) for y in differences[i:])
    if not walsh:
        return None, None, None
    shift = statistics.median(walsh)
    n = len(differences)
    if n > EXACT_LIMIT:
        return shift, None, None
    cumulative = 0
    critical = -1
    for rank_sum, count in enumerate(_subset_sum_counts(tuple(range(1, n + 1)))):
        cumulative += count
        if 2 * cumulative / (1 << n) >= alpha:
            break
        critical = rank_sum
    if critical < 0:
        return shift, None, None  # The exact interval is unbounded at this confidence level.
    return shift, walsh[critical], walsh[-critical - 1]


def holm_bonferroni(p_values: list[float], *, family_size: int | None = None) -> list[float]:
    m = len(p_values)
    if m == 0:
        return []
    planned_m = m if family_size is None else int(family_size)
    if planned_m < m:
        raise ValueError(f"planned family_size ({planned_m}) cannot be smaller than surviving comparisons ({m})")
    indexed = sorted(enumerate(p_values), key=lambda t: t[1])
    adj = [1.0] * m
    prev_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, max(prev_max, (planned_m - rank) * p))
        adj[orig_idx] = val
        prev_max = val
    return adj


def cliffs_delta(xs: list[float], ys: list[float]) -> float:
    if not xs or not ys:
        return 0.0
    gt = sum(1 for x in xs for y in ys if x - y > TIE_TOLERANCE)
    lt = sum(1 for x in xs for y in ys if y - x > TIE_TOLERANCE)
    return (gt - lt) / (len(xs) * len(ys))


def bootstrap_ci_mean_diff(
    xs: list[float],
    ys: list[float],
    n_resamples: int = 10000,
    seed: int = 2026,
    alpha: float = 0.05,
) -> tuple[float, float]:
    if len(xs) != len(ys):
        raise ValueError(f"paired vectors must have equal length: {len(xs)} != {len(ys)}")
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must lie in (0, 1): {alpha!r}")
    n = len(xs)
    if n == 0:
        return 0.0, 0.0
    diffs = [xs[i] - ys[i] for i in range(n)]
    rng = random.Random(seed)
    means = []
    for _ in range(n_resamples):
        sample = [diffs[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo_idx = max(0, int((alpha / 2.0) * n_resamples))
    hi_idx = min(n_resamples - 1, int((1.0 - alpha / 2.0) * n_resamples))
    return means[lo_idx], means[hi_idx]


def _extract_metric(row: dict[str, Any], metric_path: str) -> float | None:
    cur: Any = row
    for part in metric_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    if cur is None:
        return None
    val = float(cur)
    if math.isnan(val) or math.isinf(val):
        raise ValueError(f"Non-finite metric value for {metric_path}: {val!r}")
    return val


def compare_engines(
    rows: list[dict[str, Any]],
    ref_engine: str,
    metric: str,
    cfg: dict[str, Any],
    *,
    planned_family_size: int | None = None,
    planned_members: list[str] | None = None,
    allow_mixed_strata: bool = False,
    require_valid_status: bool = True,
    expected_pairs: int | None = None,
) -> list[dict[str, Any]]:
    ref_engine = engine_names.canonical_lapis_engine_name(ref_engine)
    stats_cfg = cfg["statistics"]
    alpha = float(stats_cfg["alpha"])
    if not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must lie in (0, 1): {alpha!r}")
    n_boot = int(stats_cfg.get("bootstrap_resamples", 10000))

    by_eng_seed: dict[str, dict[Any, tuple[float, str | None]]] = {}
    all_comparators: set[str] = set()
    seen_strata: set[tuple[str, str, str, str, str]] = set()
    missing_metric: dict[str, int] = {}
    for r in rows:
        eng = engine_names.canonical_lapis_engine_name(r.get("engine", ""))
        if not eng:
            continue
        if require_valid_status and "status" in r and r["status"] != "valid":
            raise ValueError(f"Invalid run status for engine={eng}: {r['status']!r}")
        stratum = (
            str(r.get("profile", "")),
            str(r.get("scenario", "")),
            str(r.get("variant", "")),
            str(r.get("family", "")),
            str(r.get("target_pps", "")),
        )
        seen_strata.add(stratum)
        if eng != ref_engine:
            all_comparators.add(eng)
        val = _extract_metric(r, metric)
        if val is None:  # audit F16: never drop a row silently
            missing_metric[eng] = missing_metric.get(eng, 0) + 1
        rep_key = r.get("seed") if r.get("seed") is not None else r.get("repeat")
        if val is not None and rep_key is not None:
            comp_key = (*stratum, str(rep_key))
            bucket = by_eng_seed.setdefault(eng, {})
            if comp_key in bucket:
                raise ValueError(f"Duplicate paired observation for engine={eng} key={comp_key}")
            raw_block = r.get("block_id") if r.get("block_id") is not None else r.get("session_block_id")
            block_id = str(raw_block) if raw_block not in (None, "") else None
            bucket[comp_key] = (val, block_id)

    if not allow_mixed_strata and len(seen_strata) > 1:
        raise ValueError(f"Mixed strata cannot be pooled in compare_engines: {sorted(seen_strata)}")

    ref_map = by_eng_seed.get(ref_engine, {})
    others = sorted(e for e in by_eng_seed if e != ref_engine)
    raw_results = []
    for eng in others:
        common = sorted(set(ref_map) & set(by_eng_seed[eng]))
        if not common:
            continue
        seed_xs = [ref_map[k][0] for k in common]
        seed_ys = [by_eng_seed[eng][k][0] for k in common]
        pair_blocks: list[str | None] = []
        for k in common:
            ref_blk = ref_map[k][1]
            cmp_blk = by_eng_seed[eng][k][1]
            if ref_blk is not None and cmp_blk is not None and ref_blk != cmp_blk:
                raise ValueError(f"Mismatched block_id for paired key={k}: {ref_blk!r} vs {cmp_blk!r}")
            pair_blocks.append(ref_blk if ref_blk is not None else cmp_blk)

        use_blocks = any(b is not None for b in pair_blocks)
        if use_blocks:
            if any(b is None for b in pair_blocks):
                raise ValueError(f"Partial block_id coverage for engine={eng}; all paired rows must declare block_id")
            by_block: dict[str, list[tuple[float, float]]] = {}
            for x_val, y_val, blk in zip(seed_xs, seed_ys, pair_blocks):
                assert blk is not None
                by_block.setdefault(blk, []).append((x_val, y_val))
            block_ids = sorted(by_block)
            xs = [statistics.mean(p[0] for p in by_block[b]) for b in block_ids]
            ys = [statistics.mean(p[1] for p in by_block[b]) for b in block_ids]
            inference_unit = "block"
        else:
            block_ids = []
            xs = seed_xs
            ys = seed_ys
            inference_unit = "pair"

        # STAT-AUD-07: Enforce expected_pairs on post-blocking inference units (len(xs)).
        if expected_pairs is not None and len(xs) < int(expected_pairs):
            raise ValueError(
                f"engine={eng} has {len(xs)} paired {inference_unit}s ({len(common)} seeds), "
                f"expected {expected_pairs} "
                f"(rows missing metric: ref={missing_metric.get(ref_engine, 0)}, cmp={missing_metric.get(eng, 0)})"
            )

        differences = [x - y for x, y in zip(xs, ys)]
        _, _, rank_diag = _signed_ranks_detail(differences)
        w, p_raw = wilcoxon_signed_rank_two_sided(xs, ys)
        delta = cliffs_delta(xs, ys)
        ci_lo, ci_hi = bootstrap_ci_mean_diff(xs, ys, n_resamples=n_boot, alpha=alpha)
        shift, hl_lo, hl_hi = hodges_lehmann(differences, alpha=alpha)
        mean_diff = statistics.mean(differences) if differences else None
        raw_results.append({
            "ref_engine": ref_engine,
            "cmp_engine": eng,
            "inference_unit": inference_unit,
            "n_paired": len(xs),
            "n_paired_seeds": len(common),
            "rows_missing_metric": {"ref": missing_metric.get(ref_engine, 0), "cmp": missing_metric.get(eng, 0)},
            "n_blocks": len(block_ids) if use_blocks else len(xs),
            **({"block_ids": block_ids} if use_blocks else {}),
            **rank_diag,
            "alpha": alpha,
            "ref_mean": round(statistics.mean(xs), 4) if xs else None,
            "cmp_mean": round(statistics.mean(ys), 4) if ys else None,
            "mean_diff": mean_diff,
            "mean_diff_ci_lo": ci_lo,
            "mean_diff_ci_hi": ci_hi,
            "wilcoxon_w": round(w, 4),
            "p_raw": p_raw,
            "paired_rank_biserial": round(paired_rank_biserial(differences), 4),
            "hodges_lehmann_shift": shift,
            "hodges_lehmann_ci_lo": hl_lo,
            "hodges_lehmann_ci_hi": hl_hi,
            "hodges_lehmann_ci95_lo": hl_lo if math.isclose(alpha, 0.05) else None,
            "hodges_lehmann_ci95_hi": hl_hi if math.isclose(alpha, 0.05) else None,
            "cliffs_delta": round(delta, 4),
            "diff_ci95_lo": round(ci_lo, 4) if math.isclose(alpha, 0.05) else None,
            "diff_ci95_hi": round(ci_hi, 4) if math.isclose(alpha, 0.05) else None,
            "estimands": {
                "shift": {
                    "name": "hodges_lehmann_paired_shift",
                    "assumptions": "continuous_symmetric_paired_differences",
                    "estimate": shift,
                    "ci_lo": hl_lo,
                    "ci_hi": hl_hi,
                    "alpha": alpha,
                    "confidence_level": round(1.0 - alpha, 12),
                },
                "mean_diff": {
                    "name": "paired_mean_difference",
                    "method": "percentile_bootstrap",
                    "estimate": mean_diff,
                    "ci_lo": ci_lo,
                    "ci_hi": ci_hi,
                    "alpha": alpha,
                    "confidence_level": round(1.0 - alpha, 12),
                    "n_resamples": n_boot,
                },
            },
        })

    resolved_members = sorted(
        engine_names.canonical_lapis_engine_name(m) for m in planned_members
    ) if planned_members is not None else sorted(all_comparators)
    resolved_family_size = (
        int(planned_family_size)
        if planned_family_size is not None
        else max(len(resolved_members), len(raw_results))
    )
    adj = holm_bonferroni([r["p_raw"] for r in raw_results], family_size=resolved_family_size)
    for r, p_adj in zip(raw_results, adj):
        r["p_holm"] = p_adj
        r["planned_family_size"] = resolved_family_size
        r["surviving_family_size"] = len(raw_results)
        r["planned_holm_p_floor"] = min(1.0, r["attainable_p_floor"] * resolved_family_size)
        r["significant_alpha"] = p_adj < alpha
    return raw_results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Paired Wilcoxon + Holm-Bonferroni + Cliff's delta Analyzer")
    ap.add_argument("summary_json", type=Path)
    ap.add_argument(
        "--ref-engine",
        type=engine_names.normalize_lapis_engine_name,
        default="lapis-two-tier-rule",
    )
    ap.add_argument("--metric", default="l3_attack_reduction_pct")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    cfg = load_protocol(args.config)
    data = json.loads(args.summary_json.read_text(encoding="utf-8"))
    rows = data.get("runs", data) if isinstance(data, dict) else data
    res = compare_engines(rows, args.ref_engine, args.metric, cfg)
    if args.out:
        args.out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

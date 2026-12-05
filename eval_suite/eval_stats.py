#!/usr/bin/env python3
"""Statistical analysis helper for LAPIS v5 evaluation campaigns.

Reads alpha, paired test, Holm-Bonferroni, Cliff's delta, and bootstrap CI
parameters from `eval_suite/eval_protocol_v5.json` (`statistics`) and computes
paired comparisons on any campaign summary JSON (`multi5_summary.json`,
`breaking_summary.json`, `v5_live_ablation/summary.json`).
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import random
import statistics
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval_suite.eval_protocol import DEFAULT_CONFIG_PATH, load_protocol  # noqa: E402


def wilcoxon_signed_rank_two_sided(xs: list[float], ys: list[float]) -> tuple[float, float]:
    """Exact (for n <= 16) / normal-approx two-sided Wilcoxon signed-rank test."""
    diffs = [x - y for x, y in zip(xs, ys) if abs(x - y) > 1e-12]
    n = len(diffs)
    if n == 0:
        return 0.0, 1.0
    abs_sorted = sorted((abs(d), i) for i, d in enumerate(diffs))
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs_sorted[j + 1][0] == abs_sorted[i][0]:
            j += 1
        avg_rank = 0.5 * (i + j) + 1.0
        for k in range(i, j + 1):
            ranks[abs_sorted[k][1]] = avg_rank
        i = j + 1

    w_plus = sum(r for d, r in zip(diffs, ranks) if d > 0)
    w_minus = sum(r for d, r in zip(diffs, ranks) if d < 0)
    w = min(w_plus, w_minus)

    has_ties = len({abs(d) for d in diffs}) < n
    if n <= 16 and not has_ties:
        # Exact enumeration over 2^n sign assignments
        total = 1 << n
        extreme = 0
        for mask in range(total):
            wp = sum(ranks[idx] for idx in range(n) if (mask >> idx) & 1)
            wm = (n * (n + 1) / 2.0) - wp
            if min(wp, wm) <= w + 1e-12:
                extreme += 1
        return w, min(1.0, extreme / total)

    mean_w = n * (n + 1) / 4.0
    sd_w = math.sqrt(n * (n + 1) * (2 * n + 1) / 24.0) or 1e-9
    z = (abs(w - mean_w) - 0.5) / sd_w
    p = math.erfc(max(0.0, z) / math.sqrt(2.0))
    return w, min(1.0, max(0.0, p))


def holm_bonferroni(p_values: list[float]) -> list[float]:
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda t: t[1])
    adj = [1.0] * m
    prev_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, max(prev_max, (m - rank) * p))
        adj[orig_idx] = val
        prev_max = val
    return adj


def cliffs_delta(xs: list[float], ys: list[float]) -> float:
    if not xs or not ys:
        return 0.0
    gt = sum(1 for x in xs for y in ys if x > y)
    lt = sum(1 for x in xs for y in ys if x < y)
    return (gt - lt) / (len(xs) * len(ys))


def bootstrap_ci_mean_diff(
    xs: list[float],
    ys: list[float],
    n_resamples: int = 10000,
    seed: int = 2026,
) -> tuple[float, float]:
    n = min(len(xs), len(ys))
    if n == 0:
        return 0.0, 0.0
    diffs = [xs[i] - ys[i] for i in range(n)]
    rng = random.Random(seed)
    means = []
    for _ in range(n_resamples):
        sample = [diffs[rng.randrange(n)] for _ in range(n)]
        means.append(sum(sample) / n)
    means.sort()
    lo_idx = max(0, int(0.025 * n_resamples))
    hi_idx = min(n_resamples - 1, int(0.975 * n_resamples))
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
    return float(cur)


def compare_engines(
    rows: list[dict[str, Any]],
    ref_engine: str,
    metric: str,
    cfg: dict[str, Any],
) -> list[dict[str, Any]]:
    stats_cfg = cfg["statistics"]
    alpha = float(stats_cfg["alpha"])
    n_boot = int(stats_cfg.get("bootstrap_resamples", 10000))

    by_eng_seed: dict[str, dict[Any, float]] = {}
    for r in rows:
        eng = r.get("engine")
        val = _extract_metric(r, metric)
        key = r.get("seed") if r.get("seed") is not None else r.get("repeat")
        if eng and val is not None and key is not None:
            by_eng_seed.setdefault(eng, {})[key] = val

    ref_map = by_eng_seed.get(ref_engine, {})
    others = [e for e in by_eng_seed if e != ref_engine]
    raw_results = []
    for eng in others:
        common = sorted(set(ref_map) & set(by_eng_seed[eng]))
        xs = [ref_map[k] for k in common]
        ys = [by_eng_seed[eng][k] for k in common]
        w, p_raw = wilcoxon_signed_rank_two_sided(xs, ys)
        delta = cliffs_delta(xs, ys)
        ci_lo, ci_hi = bootstrap_ci_mean_diff(xs, ys, n_resamples=n_boot)
        raw_results.append({
            "ref_engine": ref_engine,
            "cmp_engine": eng,
            "n_paired": len(common),
            "ref_mean": round(statistics.mean(xs), 4) if xs else None,
            "cmp_mean": round(statistics.mean(ys), 4) if ys else None,
            "wilcoxon_w": round(w, 4),
            "p_raw": round(p_raw, 6),
            "cliffs_delta": round(delta, 4),
            "diff_ci95_lo": round(ci_lo, 4),
            "diff_ci95_hi": round(ci_hi, 4),
        })

    adj = holm_bonferroni([r["p_raw"] for r in raw_results])
    for r, p_adj in zip(raw_results, adj):
        r["p_holm"] = round(p_adj, 6)
        r["significant_alpha"] = p_adj < alpha
    return raw_results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Paired Wilcoxon + Holm-Bonferroni + Cliff's delta Analyzer")
    ap.add_argument("summary_json", type=Path)
    ap.add_argument("--ref-engine", default="lapis-v5-twotier")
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

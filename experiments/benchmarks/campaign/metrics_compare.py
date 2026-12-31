"""Paired engine comparisons across strata, blocks, and compatible acquisition environments."""

from __future__ import annotations

from collections import defaultdict
from statistics import fmean, median

from experiments.benchmarks import eval_stats

from .metrics_core import percentile


def _row_family_stratum(row):
    family = row.get("family")
    if family is not None:
        return str(family)
    fs = row.get("family_status")
    if not isinstance(fs, dict) and isinstance(row.get("run"), dict):
        fs = row["run"].get("family_status")
    if isinstance(fs, dict):
        supported = {fam for fam, st in fs.items() if st == "supported"}
        if supported == {"ipv4", "ipv6"}:
            return "dual_stack"
        if supported == {"ipv4"}:
            return "ipv4"
        if supported == {"ipv6"}:
            return "ipv6"
        return "none"
    return None


def _row_block_id(row):
    for container in (row, row.get("run") if isinstance(row.get("run"), dict) else None):
        if isinstance(container, dict):
            val = container.get("block_id") or container.get("session_block_id")
            if val not in (None, ""):
                return str(val)
    return None


def _extract_dotted(row, metric):
    value = row
    for field in metric.split("."):
        value = value.get(field) if isinstance(value, dict) else None
    return value


def _normalize_xdp_mode(mode):
    if mode is None:
        return None
    if isinstance(mode, dict):
        if not mode:
            return None
        return tuple(sorted((str(k), str(v)) for k, v in mode.items()))
    if isinstance(mode, tuple):
        if not mode:
            return None
        if all(isinstance(item, tuple) and len(item) == 2 for item in mode):
            return tuple(sorted((str(k), str(v)) for k, v in mode))
    return str(mode)


def _format_xdp_mode(norm_mode):
    if isinstance(norm_mode, tuple):
        return dict(norm_mode)
    return norm_mode


def _xdp_mode_compatible(ref_mode, cmp_mode):
    """Compare XDP attach mode across shared interfaces (B01); non-XDP baselines (None) remain comparable."""
    ref_n = _normalize_xdp_mode(ref_mode)
    cmp_n = _normalize_xdp_mode(cmp_mode)
    if ref_n is None or cmp_n is None:
        return True
    if isinstance(ref_n, tuple) and isinstance(cmp_n, tuple):
        ref_map = dict(ref_n)
        cmp_map = dict(cmp_n)
        shared = ref_map.keys() & cmp_map.keys()
        if not shared:
            return False
        return all(ref_map[iface] == cmp_map[iface] for iface in shared)
    if isinstance(ref_n, tuple):
        return all(mode == cmp_n for _, mode in ref_n)
    if isinstance(cmp_n, tuple):
        return all(mode == ref_n for _, mode in cmp_n)
    return ref_n == cmp_n


def paired_comparisons(rows, *, ref_engine, metric, protocol, planned_runs=None, expected_pairs=None):
    """One Holm family per profile, scenario, variant, family stratum, and compatible acquisition environment.

    Enforces S01 (identical family stratum + compatible hardware_profile, protocol_sha256, git_head,
    and xdp_attach_mode), S02 (preserves planned_family_size and exports planned/excluded members),
    S03 (propagates independent reset block_id and counts independent blocks for pairing),
    and F16 (enforces expected_pairs downstream in eval_stats.compare_engines).
    """
    policy = protocol["statistics"]
    min_pairs = int(policy["minimum_paired_repeats"])
    effective_expected_pairs = min_pairs if expected_pairs is None else int(expected_pairs)
    groups = defaultdict(lambda: defaultdict(list))
    planned_by_stratum = defaultdict(set)

    for run in planned_runs or ():
        if run.get("status") != "ready":
            continue
        fam = _row_family_stratum(run)
        skey = (run.get("profile"), run.get("scenario"), run.get("variant"), fam)
        eng = run.get("engine")
        if eng and eng != ref_engine:
            planned_by_stratum[skey].add(eng)

    for row in rows:
        fam = _row_family_stratum(row)
        compat_env = (
            row.get("hardware_profile"),
            row.get("protocol_sha256"),
            row.get("git_head"),
        )
        key = (row["profile"], row["scenario"], row["variant"], fam, compat_env)
        groups[key][row["engine"]].append(row)

    result = []
    for key, all_engine_rows in sorted(groups.items(), key=lambda item: tuple(str(part) for part in item[0])):
        profile, scenario, variant, fam, compat_env = key
        ref_rows_all = all_engine_rows.get(ref_engine, [])
        ref_valid_rows = [r for r in ref_rows_all if r.get("status") == "valid"]
        ref_modes = sorted(
            {_normalize_xdp_mode(r.get("xdp_attach_mode")) for r in ref_valid_rows},
            key=lambda x: "" if x is None else str(x),
        )
        if not ref_modes:
            ref_modes = [None]

        for ref_xdp_mode in ref_modes:
            reference = {}
            for r in ref_valid_rows:
                if _normalize_xdp_mode(r.get("xdp_attach_mode")) != ref_xdp_mode:
                    continue
                val = _extract_dotted(r, metric)
                if val is None:
                    continue
                seed = r["seed"]
                if seed in reference:
                    raise ValueError(f"duplicate paired observation: {key}, {ref_engine}, {seed}")
                reference[seed] = (r, val)

            planned_set = set(planned_by_stratum.get((profile, scenario, variant, fam), ()))
            for eng in all_engine_rows:
                if eng != ref_engine:
                    planned_set.add(eng)
            planned_members = sorted(planned_set)
            planned_family_size = len(planned_members)

            qualifying = {}
            engine_valid_maps = {}
            excluded_members = []
            for eng in planned_members:
                eng_rows = all_engine_rows.get(eng, [])
                n_valid = sum(1 for r in eng_rows if r.get("status") == "valid")
                n_invalid = len(eng_rows) - n_valid
                if not eng_rows:
                    excluded_members.append({
                        "engine": eng, "reason": "not_executed",
                        "n_valid_rows": 0, "n_invalid_rows": 0, "n_paired": 0,
                    })
                    continue
                if n_valid == 0:
                    excluded_members.append({
                        "engine": eng, "reason": "all_rows_invalid",
                        "n_valid_rows": 0, "n_invalid_rows": n_invalid, "n_paired": 0,
                    })
                    continue

                compat_bucket = {}
                xdp_mismatches = 0
                metric_missing = 0
                for r in eng_rows:
                    if r.get("status") != "valid":
                        continue
                    if not _xdp_mode_compatible(ref_xdp_mode, r.get("xdp_attach_mode")):
                        xdp_mismatches += 1
                        continue
                    val = _extract_dotted(r, metric)
                    if val is None:
                        metric_missing += 1
                        continue
                    seed = r["seed"]
                    if seed in compat_bucket:
                        raise ValueError(f"duplicate paired observation: {key}, {eng}, {seed}")
                    compat_bucket[seed] = (r, val)

                matched_seeds = sorted(reference.keys() & compat_bucket.keys())
                # Count independent blocks when block_id is declared (S03); exclude None sentinels.
                matched_blocks = {
                    bid for s in matched_seeds
                    if (bid := (_row_block_id(reference[s][0]) or _row_block_id(compat_bucket[s][0]))) is not None
                }
                has_blocks = bool(matched_blocks)
                effective_n = len(matched_blocks) if has_blocks else len(matched_seeds)

                if not reference:
                    reason = "missing_reference"
                elif xdp_mismatches > 0 and not compat_bucket:
                    reason = "incompatible_xdp_attach_mode"
                elif metric_missing > 0 and not compat_bucket:
                    reason = "missing_metric"
                elif effective_n < effective_expected_pairs or len(matched_seeds) < effective_expected_pairs:
                    reason = (
                        "insufficient_independent_blocks"
                        if (has_blocks and len(matched_seeds) >= effective_expected_pairs)
                        else "insufficient_paired_repeats"
                    )
                else:
                    reason = None

                if reason is not None:
                    excluded_members.append({
                        "engine": eng,
                        "reason": reason,
                        "n_valid_rows": n_valid,
                        "n_invalid_rows": n_invalid,
                        "n_paired": len(matched_seeds),
                        "n_blocks": len(matched_blocks) if has_blocks else len(matched_seeds),
                    })
                    continue

                qualifying[eng] = matched_seeds
                engine_valid_maps[eng] = compat_bucket

            if not qualifying:
                continue

            reference_seeds = sorted({seed for seeds in qualifying.values() for seed in seeds})
            family_rows = []
            for seed in reference_seeds:
                row_copy = dict(reference[seed][0])
                if fam is not None and row_copy.get("family") is None:
                    row_copy["family"] = fam
                blk = _row_block_id(row_copy)
                if blk is not None and row_copy.get("block_id") is None:
                    row_copy["block_id"] = blk
                family_rows.append(row_copy)
            for eng, seeds in sorted(qualifying.items()):
                for seed in seeds:
                    row_copy = dict(engine_valid_maps[eng][seed][0])
                    if fam is not None and row_copy.get("family") is None:
                        row_copy["family"] = fam
                    blk = _row_block_id(row_copy)
                    if blk is not None and row_copy.get("block_id") is None:
                        row_copy["block_id"] = blk
                    family_rows.append(row_copy)

            compared = eval_stats.compare_engines(
                family_rows,
                ref_engine,
                metric,
                protocol,
                planned_family_size=planned_family_size,
                planned_members=planned_members,
                expected_pairs=effective_expected_pairs,
            )
            for row in compared:
                eng = row["cmp_engine"]
                seeds = qualifying[eng]
                # STAT-AUD-07: Compute median/IQR on the inference unit (block means when blocked).
                pair_blks = [
                    _row_block_id(reference[s][0]) or _row_block_id(engine_valid_maps[eng][s][0])
                    for s in seeds
                ]
                use_blks = any(b is not None for b in pair_blks)
                for label, values in (("ref", reference), ("cmp", engine_valid_maps[eng])):
                    if use_blks:
                        by_b: dict[str, list[float]] = {}
                        for s, b in zip(seeds, pair_blks):
                            by_b.setdefault(str(b), []).append(values[s][1])
                        samples = [fmean(by_b[b]) for b in sorted(by_b)]
                    else:
                        samples = [values[seed][1] for seed in seeds]
                    row[f"{label}_median"] = median(samples)
                    row[f"{label}_iqr"] = percentile(samples, 75) - percentile(samples, 25)
                reset_ev = sum(
                    1 for s in seeds
                    if isinstance(reference[s][0].get("cooldown"), dict)
                    and isinstance(engine_valid_maps[eng][s][0].get("cooldown"), dict)
                )
                public_key = (profile, scenario, variant, fam)
                result.append({
                    "holm_family": [*(part for part in public_key if part is not None), metric, ref_engine],
                    "family": fam,
                    "estimand_family": fam or "unspecified",
                    "acquisition_env": {
                        "hardware_profile": compat_env[0],
                        "protocol_sha256": compat_env[1],
                        "git_head": compat_env[2],
                        "xdp_attach_mode": _format_xdp_mode(ref_xdp_mode),
                    },
                    "planned_members": planned_members,
                    "excluded_members": excluded_members,
                    "expected_pairs": effective_expected_pairs,
                    "reset_evidence_pairs": reset_ev,
                    **row,
                })
    return result

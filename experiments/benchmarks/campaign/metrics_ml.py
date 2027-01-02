"""Classification, ranking, phase decomposition, and macro/micro drift metrics."""

from __future__ import annotations

import math
from collections import defaultdict
from statistics import fmean

from .metrics_core import ratio


def macro_average_recall(labels, predictions):
    labels, predictions = list(labels), list(predictions)
    if len(labels) != len(predictions):
        raise ValueError("classification lengths differ")
    counts = defaultdict(lambda: [0, 0])
    for label, prediction in zip(labels, predictions):
        counts[label][0] += label == prediction
        counts[label][1] += 1
    return fmean(ratio(*pair) for pair in counts.values()) if len(counts) >= 2 else None


def ranking_areas(labels, scores):
    """Integrate ROC (trapezoidal) and precision-recall (stepwise average precision) curves."""
    if len(labels) != len(scores) or not all(math.isfinite(score) for score in scores):
        raise ValueError("invalid anomaly scores")
    positives = sum(labels)
    negatives = len(labels) - positives
    if not positives or not negatives:
        return {"roc_auc": None, "pr_auc": None}
    score_buckets = defaultdict(lambda: [0, 0])
    for label, score in zip(labels, scores):
        score_buckets[score][label] += 1
    tp = fp = previous_tpr = previous_fpr = roc = pr = 0.0
    for score in sorted(score_buckets, reverse=True):
        false_count, true_count = score_buckets[score]
        tp += true_count
        fp += false_count
        tpr, fpr = tp / positives, fp / negatives
        precision = tp / (tp + fp)
        roc += (fpr - previous_fpr) * (tpr + previous_tpr) / 2
        pr += (tpr - previous_tpr) * precision
        previous_tpr, previous_fpr = tpr, fpr
    return {"roc_auc": roc, "pr_auc": pr}


def classification(labels, predictions, scores=None, *, roc_auc=None, pr_auc=None):
    labels, predictions = list(labels), list(predictions)
    if len(labels) != len(predictions) or set(labels + predictions) - {0, 1}:
        raise ValueError("classification requires equally sized binary observations")
    tp = sum(y == p == 1 for y, p in zip(labels, predictions))
    tn = sum(y == p == 0 for y, p in zip(labels, predictions))
    fp = sum(predictions) - tp
    fn = sum(labels) - tp
    f1 = ratio(2 * tp, 2 * tp + fp + fn)
    negative_f1 = ratio(2 * tn, 2 * tn + fp + fn)
    macro_f1 = fmean((f1, negative_f1)) if (f1 is not None and negative_f1 is not None) else None
    areas = ranking_areas(labels, list(scores)) if scores is not None else {
        "roc_auc": roc_auc, "pr_auc": pr_auc,
    }
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": ratio(tp + tn, len(labels)), "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn), "specificity": ratio(tn, tn + fp),
        "macro_average_recall": macro_average_recall(labels, predictions),
        "fpr": ratio(fp, fp + tn), "f1": f1,
        "macro_f1": macro_f1, **areas,
    }


def macro_phase_decomposition(labels, predictions, *, max_hysteresis_epochs=20):
    """Decompose negative epochs into pre-attack, bounded post-attack hysteresis tail, and post-recovery.

    Preserves raw FPR untouched while separating bounded deterministic state-machine recovery hold-down
    (capped at max_hysteresis_epochs so a stuck detector is never forgiven as hysteresis) from genuine
    benign false positives during pre-attack and post-recovery phases.
    """
    labels = list(labels)
    predictions = list(predictions)
    if len(labels) != len(predictions) or not labels:
        return None
    pos_indices = [i for i, y in enumerate(labels) if y == 1]
    if not pos_indices:
        return None
    first_pos, last_pos = pos_indices[0], pos_indices[-1]
    pre_neg = sum(1 for i in range(0, first_pos) if labels[i] == 0)
    pre_fp = sum(1 for i in range(0, first_pos) if labels[i] == 0 and predictions[i] == 1)

    # Check whether the detector actually returned to NORMAL within the post-attack recovery window.
    # If it never recovered, do NOT excuse the post-attack tail as bounded hysteresis.
    recovery_completed = any(labels[i] == 0 and predictions[i] == 0 for i in range(last_pos + 1, len(labels)))
    tail_end = last_pos + 1
    if recovery_completed:
        cap_end = min(len(labels), last_pos + 1 + max(0, int(max_hysteresis_epochs)))
        while tail_end < cap_end and labels[tail_end] == 0 and predictions[tail_end] == 1:
            tail_end += 1
    hyst_epochs = tail_end - (last_pos + 1)

    post_neg = sum(1 for i in range(tail_end, len(labels)) if labels[i] == 0)
    post_fp = sum(1 for i in range(tail_end, len(labels)) if labels[i] == 0 and predictions[i] == 1)
    # Include any interleaved negative epochs inside [first_pos, last_pos] in post_recovery/benign accounting.
    mid_neg = sum(1 for i in range(first_pos, last_pos + 1) if labels[i] == 0)
    mid_fp = sum(1 for i in range(first_pos, last_pos + 1) if labels[i] == 0 and predictions[i] == 1)

    benign_neg_excl = pre_neg + mid_neg + post_neg
    benign_fp_excl = pre_fp + mid_fp + post_fp
    return {
        "pre_attack_fp": pre_fp,
        "pre_attack_negatives": pre_neg,
        "pre_attack_fpr": ratio(pre_fp, pre_neg),
        "hysteresis_tail_epochs": hyst_epochs,
        "hysteresis_tail_fp": hyst_epochs,
        "hysteresis_tail_cap_epochs": int(max_hysteresis_epochs),
        "recovery_completed": recovery_completed,
        "post_recovery_fp": post_fp,
        "post_recovery_negatives": post_neg,
        "post_recovery_fpr": ratio(post_fp, post_neg),
        "benign_fpr_excl_hysteresis": ratio(benign_fp_excl, benign_neg_excl),
    }


def classification_levels(*, macro_epoch, micro_source):
    def _eval(entry, *, include_phase_decomp=False):
        if entry is None or entry == "N/A" or (
            isinstance(entry, dict)
            and (entry.get("status") == "N/A" or entry.get("applicable") is False)
        ):
            reason = entry.get("reason", "not_applicable") if isinstance(entry, dict) else "not_applicable"
            out = {
                "status": "N/A",
                "applicable": False,
                "reason": reason,
                "accuracy": None,
                "precision": None,
                "recall": None,
                "specificity": None,
                "macro_average_recall": None,
                "fpr": None,
                "f1": None,
                "macro_f1": None,
                "roc_auc": None,
                "pr_auc": None,
            }
            if isinstance(entry, dict):
                for diag_key in ("attacker_roster_size", "benign_sources_evaluated",
                                 "benign_false_blocks", "benign_false_probations",
                                 "unattributed_sources", "truncated"):
                    if diag_key in entry:
                        out[diag_key] = entry[diag_key]
            return out
        core = {k: entry[k] for k in ("labels", "predictions", "scores", "roc_auc", "pr_auc") if k in entry}
        out = classification(**core)
        if include_phase_decomp and not entry.get("is_aggregate_counts"):
            decomp = macro_phase_decomposition(entry["labels"], entry["predictions"])
            if decomp is not None:
                out.update(decomp)
        for meta_key in ("coverage", "truncated", "eligible_sources", "observed_sources",
                         "unknown_due_to_truncation", "unattributed_sources",
                         "invalid_windows_excluded", "override_windows",
                         "block_fpr", "ever_probation_fpr", "any_flag_ever_fpr",
                         "probation_source_epoch_fpr", "block_source_epoch_fpr",
                         "benign_probation_epochs", "benign_block_epochs", "benign_source_epochs",
                         "bot_probation_epochs", "bot_block_epochs", "bot_source_epochs",
                         "sustain_epochs"):
            if meta_key in entry:
                out[meta_key] = entry[meta_key]
        return out

    return {
        "macro_epoch": _eval(macro_epoch, include_phase_decomp=True),
        "micro_source": _eval(micro_source, include_phase_decomp=False),
    }


def _summarize_macro_drift_samples(rows):
    adjacent_steps = []
    skipped_gaps = 0
    idle_or_saturated = 0
    pre_warmup_skipped = 0
    interval_deltas = []
    for prior, current in zip(rows, rows[1:]):
        p_mu = int(prior["mu"])
        c_mu = int(current["mu"])
        interval_deltas.append(c_mu - p_mu)
        if not prior.get("initialized", 1) or not current.get("initialized", 1):
            pre_warmup_skipped += 1
            continue
        p_gen = prior.get("window_gen_id")
        c_gen = current.get("window_gen_id")
        if p_gen is None or c_gen is None or p_gen != c_gen:
            skipped_gaps += 1
            continue
        p_cnt = prior.get("normalizer_count")
        c_cnt = current.get("normalizer_count")
        if p_cnt is None or c_cnt is None:
            skipped_gaps += 1
            continue
        p_cnt, c_cnt = int(p_cnt), int(c_cnt)
        if p_cnt < 5 or c_cnt < 5:
            pre_warmup_skipped += 1
            continue
        delta_cnt = c_cnt - p_cnt
        if delta_cnt == 1:
            adjacent_steps.append(c_mu - p_mu)
        elif delta_cnt == 0:
            idle_or_saturated += 1
        else:
            skipped_gaps += 1
    eval_delta = (
        int(rows[-1].get("eval_count", 0)) - int(rows[0].get("eval_count", 0))
        if len(rows) >= 2 else 0
    )
    norm_delta = (
        int(rows[-1].get("normalizer_count", 0)) - int(rows[0].get("normalizer_count", 0))
        if len(rows) >= 2 and rows[0].get("normalizer_count") is not None and rows[-1].get("normalizer_count") is not None
        else 0
    )
    any_initialized = any(int(r.get("initialized", 0)) > 0 for r in rows)
    normalizer_frozen_by_detector = bool(any_initialized and norm_delta == 0 and idle_or_saturated > 0)
    return {
        "max_step_up": max([0, *adjacent_steps]),
        "max_step_down": max([0, *(-s for s in adjacent_steps)]),
        "step_cap_violations": sum(step > 8 or step < -16 for step in adjacent_steps),
        "eligible_adjacent_pairs": len(adjacent_steps),
        "skipped_update_gaps": skipped_gaps,
        "idle_or_saturated_polls": idle_or_saturated,
        "pre_warmup_skipped": pre_warmup_skipped,
        "max_interval_drift_up": max([0, *interval_deltas]),
        "max_interval_drift_down": max([0, *(-s for s in interval_deltas)]),
        "eval_delta": eval_delta,
        "normalizer_delta": norm_delta,
        "any_initialized": any_initialized,
        "normalizer_frozen_by_detector": normalizer_frozen_by_detector,
    }


def macro_drift(baseline=None, *, samples=None, ramp_tpr=None, post_ramp_tpr=None,
                in_domain_recall=None, ood_recall=None,
                target_class=None, per_class_samples=None):
    ood_delta = (
        ood_recall - in_domain_recall
        if ood_recall is not None and in_domain_recall is not None
        else None
    )
    if samples is not None:
        rows = list(samples)
        summary = _summarize_macro_drift_samples(rows)
        result = {
            "max_step_up": summary["max_step_up"],
            "max_step_down": summary["max_step_down"],
            "step_cap_violations": summary["step_cap_violations"],
            "eligible_adjacent_pairs": summary["eligible_adjacent_pairs"],
            "skipped_update_gaps": summary["skipped_update_gaps"],
            "idle_or_saturated_polls": summary["idle_or_saturated_polls"],
            "pre_warmup_skipped": summary["pre_warmup_skipped"],
            "max_interval_drift_up": summary["max_interval_drift_up"],
            "max_interval_drift_down": summary["max_interval_drift_down"],
            "eval_delta": summary["eval_delta"],
            "normalizer_delta": summary["normalizer_delta"],
            "any_initialized": summary["any_initialized"],
            "normalizer_frozen_by_detector": summary["normalizer_frozen_by_detector"],
            "ramp_tpr": ramp_tpr,
            "post_ramp_tpr": post_ramp_tpr,
            "ood_recall_delta": ood_delta,
        }
        if target_class is not None:
            result["target_class"] = str(target_class)
        if isinstance(per_class_samples, dict) and per_class_samples:
            active_summary = {}
            for cls_name, cls_rows in sorted(per_class_samples.items()):
                cls_list = list(cls_rows or ())
                if not cls_list:
                    continue
                cs = _summarize_macro_drift_samples(cls_list)
                is_active = (
                    cs["eval_delta"] > 0
                    or cs["normalizer_delta"] > 0
                    or cs["max_interval_drift_up"] > 0
                    or cs["max_interval_drift_down"] > 0
                    or any(int(r.get("initialized", 0)) > 0 and int(r.get("normalizer_count", 0)) > 0 for r in cls_list)
                )
                if is_active or str(cls_name) == str(target_class):
                    active_summary[str(cls_name)] = {"active": bool(is_active), **cs}
            result["active_classes_summary"] = active_summary
        return result
    data = list(baseline or ())
    steps = [current - prior for prior, current in zip(data, data[1:])]
    result = {
        "max_step_up": max([0, *steps]), "max_step_down": max([0, *(-s for s in steps)]),
        "step_cap_violations": sum(step > 8 or step < -16 for step in steps),
        "post_ramp_tpr": post_ramp_tpr,
        "ood_recall_delta": ood_delta,
    }
    if ramp_tpr is not None:
        result["ramp_tpr"] = ramp_tpr
    if target_class is not None:
        result["target_class"] = str(target_class)
    return result


def micro_drift(samples, *, max_mad):
    data = list(samples)
    locked = [row for row in data if row.get("anchor_locked", True) and row.get("initialized", True)]
    unlocked_cnt = len(data) - len(locked)
    shifts = [abs(row["mu"] - row["anchor_mu"]) for row in locked]
    result = {
        "max_anchor_mu_delta": max(shifts, default=None),
        "anchor_mu_violations": sum(shift > 2048 for shift in shifts),
        "anchor_mad_violations": sum(row["mad"] > min(max_mad, 2 * row["anchor_mad"]) for row in locked),
    }
    if any("anchor_locked" in row or "initialized" in row for row in data):
        result["locked_samples"] = len(locked)
        result["unlocked_samples"] = unlocked_cnt
    return result

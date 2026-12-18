"""Compute campaign metrics from measured counters, samples, and labeled decisions."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from statistics import fmean, median, stdev

from experiments.benchmarks import eval_stats


def ratio(numerator, denominator, scale=1):
    return scale * numerator / denominator if denominator else None


def percentile(values, percent):
    if not 0 <= percent <= 100:
        raise ValueError("percentile must be in [0, 100]")
    ordered = sorted(values)
    if not ordered:
        return None
    rank = (len(ordered) - 1) * percent / 100
    lower = math.floor(rank)
    return ordered[lower] + (rank - lower) * (ordered[math.ceil(rank)] - ordered[lower])


def latency_summary(samples):
    data = list(samples)
    return {
        "min": min(data, default=None),
        "mean": fmean(data) if data else None,
        **{f"p{p}": percentile(data, p) for p in (50, 95, 99, 99.9)},
        "jitter": stdev(data) if len(data) > 1 else (0.0 if data else None),
    }


def packet_reconciliation(*, offered, rx, forwarded, dut_dropped, nic_delta,
                          seconds, byte_deltas=None, dut_overload_loss=None, dut_tx=0, target_rx=None):
    counts = dict(offered=offered, rx=rx, forwarded=forwarded, dut_dropped=dut_dropped)
    if seconds <= 0 or not math.isfinite(seconds) or min(*counts.values(), nic_delta, dut_tx) < 0:
        raise ValueError("packet reconciliation requires positive time and nonnegative counters")
    overload = max(0, rx - forwarded - dut_dropped - dut_tx) if dut_overload_loss is None else dut_overload_loss
    if overload < 0 or (target_rx is not None and target_rx < 0):
        raise ValueError("invalid overload loss or target counter")
    result = {
        "packets": counts,
        "dut_dropped_explicit": dut_dropped,
        "dut_overload_loss": overload,
        "dut_tx": dut_tx,
        "target_rx": target_rx,
        "post_dut_difference": forwarded - target_rx if target_rx is not None else None,
        "pps": {key: value / seconds for key, value in counts.items()},
        "nic_delta": nic_delta,
        "offered_residual": offered - forwarded - dut_dropped - dut_tx - overload - nic_delta,
        "pre_dut_difference": offered - rx,
        "dut_difference": rx - forwarded - dut_dropped - dut_tx,
    }
    if byte_deltas is not None:
        if byte_deltas.keys() - counts.keys() or any(value < 0 for value in byte_deltas.values()):
            raise ValueError("invalid byte counters")
        result["mbps"] = {key: value * 8 / seconds / 1e6 for key, value in byte_deltas.items()}
    return result


def generator_loss_pct(*, tx_dropped, qdisc_dropped, tx_attempted):
    if tx_attempted <= 0 or min(tx_dropped, qdisc_dropped) < 0:
        raise ValueError("generator counters require positive attempts and nonnegative drops")
    return ratio(tx_dropped + qdisc_dropped, tx_attempted, 100)


def validity(*, generator_tx_loss_pct, target_saturated_first, preflight_ok,
             lock_acquired=True, unexpected_crash=False):
    reasons = []
    if not math.isfinite(generator_tx_loss_pct) or generator_tx_loss_pct < 0:
        raise ValueError("invalid generator TX loss")
    if generator_tx_loss_pct > 0.1:
        reasons.append("generator_tx_loss")
    if target_saturated_first:
        reasons.append("target_saturated_before_dut")
    if not preflight_ok:
        reasons.append("preflight_failed")
    if not lock_acquired:
        reasons.append("testbed_lock_contested")
    if unexpected_crash:
        reasons.append("unexpected_service_or_daemon_crash")
    return {"status": "invalid" if reasons else "valid", "invalid_reasons": reasons}


def observed_rate_limits(samples):
    """Report maximum sustainable measured rate for each loss threshold."""
    data = list(samples)
    for row in data:
        if row["offered"] <= 0 or not 0 <= row["forwarded"] <= row["offered"]:
            raise ValueError("invalid offered/forwarded counts in frame search")
    result = {}
    for name, threshold in (("ndr", 0), ("pdr_0.1", 0.1), ("pdr_1.0", 1)):
        eligible = [row for row in data
                    if ratio(row["offered"] - row["forwarded"], row["offered"], 100) <= threshold]
        best = max(eligible, key=lambda row: row["pps"], default={})
        result[f"{name}_pps"] = best.get("pps")
        result[f"{name}_mbps"] = best.get("mbps")
    return result


def breaking_point(samples):
    data = list(samples)
    return {
        "msr_pps": max((s["pps"] for s in data if s["bsr_pct"] >= 98 and s["control_stable"]),
                       default=None),
        "collapse_pps": min((s["pps"] for s in data
                             if s["bsr_pct"] < 50 or not s["control_stable"]), default=None),
    }


def daemon_callbacks(lines):
    values = []
    for line in lines:
        if line.strip():
            entry = json.loads(line)
            if "cb_ns" in entry:
                value = entry["cb_ns"]
                if not isinstance(value, (int, float)) or isinstance(value, bool) or not (
                    math.isfinite(value) and value >= 0
                ):
                    raise ValueError("cb_ns must be a finite nonnegative number")
                values.append(value)
    return {"mean_cb_ns": fmean(values) if values else None,
            "max_cb_ns": max(values, default=None), "samples": len(values)}


def xdp_processing(samples):
    data = list(samples)
    return {"mean_ns": fmean(data) if data else None, "p99_ns": percentile(data, 99)}


def iperf_metrics(report):
    if "error" in report:
        raise ValueError(f"iperf3 failed: {report['error']}")
    sent = report["end"]["sum_sent"]
    received = report["end"]["sum_received"]
    retransmits = sent["retransmits"]
    tx_bytes = sent.get("bytes")
    segments = sent.get("segments_sent")
    mss = report.get("start", {}).get("tcp_mss_default")
    if not segments and tx_bytes and mss and mss > 0:
        segments = math.ceil(tx_bytes / mss)
    return {"goodput_mbps": received["bits_per_second"] / 1e6,
            "retransmits": retransmits,
            "retransmits_per_mb": ratio(retransmits, tx_bytes, 1e6),
            "retransmit_pct": ratio(retransmits, segments, 100)}


def security_rates(*, pure_benign, cgnat_benign, attack, collateral):
    return {
        "pure_benign_bsr_pct": ratio(*pure_benign, 100),
        "cgnat_benign_bsr_pct": ratio(*cgnat_benign, 100),
        "adr_pct": ratio(*attack, 100),
        "collateral_false_block_pct": ratio(*collateral, 100),
    }


def security_timing(samples, *, attack_onset_s, attack_stop_s):
    if attack_stop_s < attack_onset_s:
        raise ValueError("attack stop precedes onset")
    rows = sorted(samples, key=lambda row: row["time_s"])

    def first_after(start, stop, condition):
        return next((row["time_s"] - start for row in rows
                     if row["time_s"] >= start and (stop is None or row["time_s"] < stop)
                     and condition(row)), None)

    return {
        "ttd_s": first_after(attack_onset_s, attack_stop_s,
                             lambda r: r["state"] in {"SUSPECT", "ATTACK"}),
        "ttm_s": first_after(attack_onset_s, attack_stop_s,
                             lambda r: r["adr_pct"] is not None and r["adr_pct"] >= 90 and r["bsr_pct"] >= 95),
        "ttr_s": first_after(attack_stop_s, None,
                             lambda r: (r["state"] in {None, "NORMAL"}) and r["bsr_pct"] >= 98),
    }


def parse_proc_stat(text):
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if fields and (fields[0] == "cpu" or
                       (fields[0].startswith("cpu") and fields[0][3:].isdigit())):
            result[fields[0]] = tuple(map(int, fields[1:9]))
    return result


def cpu_utilization(before, after):
    result = {}
    for core in sorted(before.keys() & after.keys()):
        previous, current = before[core], after[core]
        if len(previous) != 8 or len(current) != 8:
            raise ValueError("expected eight Linux CPU counters")
        user, nice, system, idle, iowait, irq, softirq, steal = delta = [
            b - a for a, b in zip(previous, current)
        ]
        if min(delta) < 0:
            raise ValueError(f"CPU counter reset on {core}")
        total = sum(delta)
        used = user + nice + system + irq + softirq + steal
        result[core] = {
            key: ratio(value, total, 100)
            for key, value in {"total": used, "user": user + nice, "sys": system,
                               "softirq": softirq, "steal": steal}.items()
        }
    return result


def slope_per_hour(samples):
    rows = list(samples)
    if len(rows) < 2:
        return None
    ts, values = zip(*rows)
    center_t, center_x = fmean(ts), fmean(values)
    offsets = [t - center_t for t in ts]
    return ratio(sum(dt * (value - center_x) for dt, value in zip(offsets, values)),
                 sum(dt * dt for dt in offsets), 3600)


def process_resources(samples):
    rows = list(samples)
    rss = [(row["time_s"], row["rss_bytes"] / 2**20) for row in rows]
    fds = [(row["time_s"], row["fds"]) for row in rows]
    return {"rss_peak_mib": max((value for _, value in rss), default=None),
            "fd_peak": max((value for _, value in fds), default=None),
            "rss_mib_per_hour": slope_per_hour(rss), "fd_per_hour": slope_per_hour(fds)}


def map_health(*, entries, max_entries, evictions, seconds, occupancy_samples=(), per_map=None):
    if not 0 <= entries <= max_entries or max_entries <= 0 or seconds <= 0 or evictions < 0:
        raise ValueError("invalid map usage or interval")
    result = {"occupancy_pct": ratio(entries, max_entries, 100), "evictions_per_s": evictions / seconds,
              "occupancy_pct_per_hour": slope_per_hour(
                  (t, ratio(count, max_entries, 100)) for t, count in occupancy_samples)}
    if per_map:
        fractions = {}
        for name, sample in per_map.items():
            used, capacity = sample["entries"], sample["max_entries"]
            if not 0 <= used <= capacity or capacity <= 0:
                raise ValueError(f"invalid occupancy for map {name}")
            fractions[name] = ratio(used, capacity, 100)
        result["per_map_occupancy_pct"] = fractions
        result["max_map_occupancy_pct"] = max(fractions.values())
    return result


def oob_latency(samples_ms, *, timeouts=0):
    data = list(samples_ms)
    return {"p95_ms": percentile(data, 95), "p99_ms": percentile(data, 99),
            "timeout_pct": ratio(timeouts, len(data) + timeouts, 100)}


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
    """Integrate ROC and precision–recall curves at each distinct score."""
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


def classification(labels, predictions, scores=None):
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
        "roc_auc": None, "pr_auc": None,
    }
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": ratio(tp + tn, len(labels)), "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn), "specificity": ratio(tn, tn + fp),
        "macro_average_recall": macro_average_recall(labels, predictions),
        "fpr": ratio(fp, fp + tn), "f1": f1,
        "macro_f1": macro_f1, **areas,
    }


def classification_levels(*, macro_epoch, micro_source):
    return {"macro_epoch": classification(**macro_epoch),
            "micro_source": classification(**micro_source)}


def macro_drift(baseline, *, post_ramp_tpr=None, in_domain_recall=None, ood_recall=None):
    data = list(baseline)
    steps = [current - prior for prior, current in zip(data, data[1:])]
    return {
        "max_step_up": max([0, *steps]), "max_step_down": max([0, *(-s for s in steps)]),
        "step_cap_violations": sum(step > 8 or step < -16 for step in steps),
        "post_ramp_tpr": post_ramp_tpr,
        "ood_recall_delta": ood_recall - in_domain_recall
        if ood_recall is not None and in_domain_recall is not None else None,
    }


def micro_drift(samples, *, max_mad):
    data = list(samples)
    shifts = [abs(row["mu"] - row["anchor_mu"]) for row in data]
    return {
        "max_anchor_mu_delta": max(shifts, default=None),
        "anchor_mu_violations": sum(shift > 2048 for shift in shifts),
        "anchor_mad_violations": sum(row["mad"] > min(max_mad, 2 * row["anchor_mad"]) for row in data),
    }


def paired_comparisons(rows, *, ref_engine, metric, protocol):
    """One Holm family per profile, scenario and variant at a fixed metric/reference."""
    families = defaultdict(lambda: defaultdict(dict))
    policy = protocol["statistics"]
    for row in rows:
        if row["status"] != "valid":
            continue
        key = (row["profile"], row["scenario"], row["variant"], row.get("family"))
        value = row
        for field in metric.split("."):
            value = value.get(field) if isinstance(value, dict) else None
        if value is None:
            continue
        seed = row["seed"]
        engine = row["engine"]
        bucket = families[key][engine]
        if seed in bucket:
            raise ValueError(f"duplicate paired observation: {key}, {engine}, {seed}")
        bucket[seed] = (row, value)

    result = []
    for key, engines in sorted(families.items(), key=lambda item: tuple(str(part) for part in item[0])):
        reference = engines.get(ref_engine, {})
        qualifying = {
            engine: sorted(reference.keys() & values.keys()) for engine, values in engines.items()
            if engine != ref_engine and
            len(reference.keys() & values.keys()) >= policy["minimum_paired_repeats"]
        }
        reference_seeds = sorted({seed for seeds in qualifying.values() for seed in seeds})
        family_rows = [reference[seed][0] for seed in reference_seeds]
        for engine, seeds in sorted(qualifying.items()):
            family_rows.extend(engines[engine][seed][0] for seed in seeds)
        # compare_engines owns the signed-rank, Holm, Cliff, and paired bootstrap calculations.
        for row in eval_stats.compare_engines(family_rows, ref_engine, metric, protocol):
            engine = row["cmp_engine"]
            for label, values in (("ref", reference), ("cmp", engines[engine])):
                samples = [values[seed][1] for seed in qualifying[engine]]
                row[f"{label}_median"] = median(samples)
                row[f"{label}_iqr"] = percentile(samples, 75) - percentile(samples, 25)
            result.append({"holm_family": [*(part for part in key if part is not None), metric, ref_engine], **row})
    return result

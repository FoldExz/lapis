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


def latency_summary(samples, *, censored_ms=None, attempted=None, completed=None, timeouts=None):
    """Summarize successful RTT samples alongside censoring and attempt coverage (S07)."""
    if isinstance(samples, dict):
        data = [float(v) for v in (samples.get("samples_ms") or ())]
        censored = [float(v) for v in (samples.get("censored_latency_ms") or ())]
        if attempted is None:
            attempted = samples.get("attempted")
        if completed is None:
            completed = samples.get("completed")
        if timeouts is None:
            timeouts = samples.get("timeouts")
    else:
        data = [float(v) for v in samples]
        censored = [float(v) for v in (censored_ms or ())]

    n_completed = len(data) if completed is None else int(completed)
    n_timeouts = len(censored) if timeouts is None else int(timeouts)
    n_attempted = (n_completed + n_timeouts) if attempted is None else int(attempted)
    if min(n_completed, n_timeouts, n_attempted) < 0:
        raise ValueError("latency counts must be nonnegative")
    restricted = data + censored
    result = {
        "min": min(data, default=None),
        "mean": fmean(data) if data else None,
        **{f"p{p}": percentile(data, p) for p in (50, 95, 99, 99.9)},
        "jitter": stdev(data) if len(data) > 1 else (0.0 if data else None),
        "n_attempted": n_attempted,
        "n_completed": n_completed,
        "n_timeouts": n_timeouts,
        "n_failed_non_timeout": max(0, n_attempted - n_completed - n_timeouts),
        "censored_count": len(censored),
        "success_coverage_pct": ratio(n_completed, n_attempted, 100),
        "timeout_pct": ratio(n_timeouts, n_attempted, 100),
        "restricted_mean_ms": fmean(restricted) if restricted else None,
        "restricted_p95_ms": percentile(restricted, 95),
        "restricted_p99_ms": percentile(restricted, 99),
    }
    return result


def packet_reconciliation(*, offered, rx, forwarded, dut_dropped, nic_delta,
                          seconds, byte_deltas=None, dut_overload_loss=None, dut_tx=0, target_rx=None,
                          snapshot_errors=None, counter_provenance=None, layer_comparable=True,
                          nic_drop_attributed=None, l2_local_offered=None, l2_dropped_explicit=None):
    if snapshot_errors:
        raise ValueError("invalid packet snapshot: " + "; ".join(str(e) for e in snapshot_errors))
    counts = dict(offered=offered, rx=rx, forwarded=forwarded, dut_dropped=dut_dropped)
    if seconds <= 0 or not math.isfinite(seconds) or min(*counts.values(), nic_delta, dut_tx) < 0:
        raise ValueError("packet reconciliation requires positive time and nonnegative counters")
    if dut_dropped + dut_tx > rx:
        raise ValueError(
            f"inconsistent DUT counters: dut_dropped ({dut_dropped}) + dut_tx ({dut_tx}) exceeds rx ({rx})"
        )
    if layer_comparable and offered > 0 and rx > offered + max(100, int(offered * 0.01)):
        raise ValueError(
            f"inconsistent pre-DUT counters: rx ({rx}) exceeds offered ({offered}) beyond L2 tolerance"
        )
    if not layer_comparable and byte_deltas is not None:
        off_b = byte_deltas.get("offered", 0)
        rx_b = byte_deltas.get("rx", 0)
        if off_b > 0 and rx_b <= 0:
            raise ValueError("inconsistent byte counters: rx bytes is zero despite non-zero offered bytes")
        if off_b > 0 and (rx_b < off_b * 0.85 or rx_b > off_b * 1.35):
            raise ValueError(
                f"inconsistent byte conservation under TSO/GSO: rx_bytes ({rx_b}) outside [0.85x, 1.35x] of offered_bytes ({off_b})"
            )
    overload = max(0, rx - forwarded - dut_dropped - dut_tx) if dut_overload_loss is None else dut_overload_loss
    if overload < 0 or (target_rx is not None and target_rx < 0):
        raise ValueError("invalid overload loss or target counter")
    result = {
        "layer_comparable": bool(layer_comparable),
        "packets": counts,
        "dut_dropped_explicit": dut_dropped,
        "dut_overload_loss": overload,
        "dut_tx": dut_tx,
        "target_rx": target_rx,
        "post_dut_difference": forwarded - target_rx if target_rx is not None else None,
        "pps": {key: value / seconds for key, value in counts.items()},
        "nic_delta": nic_delta if layer_comparable else None,
        "offered_residual": (offered - forwarded - dut_dropped - dut_tx - overload - nic_delta) if layer_comparable else None,
        "pre_dut_difference": (offered - rx) if layer_comparable else None,
        "dut_difference": rx - forwarded - dut_dropped - dut_tx,
    }
    if l2_local_offered is not None:
        if l2_local_offered < 0:
            raise ValueError("l2_local_offered must be nonnegative")
        if l2_dropped_explicit is not None:
            if l2_dropped_explicit < 0 or l2_dropped_explicit > dut_dropped:
                raise ValueError("l2_dropped_explicit must be in [0, dut_dropped]")
            # Only L2 drops (e.g., XDP ARP drops) reduce locally-terminated L2 frames; L3/L4 drops (e.g., nftables inet) do not.
            local = min(overload, max(0, l2_local_offered - l2_dropped_explicit))
            result["l2_dropped_explicit"] = l2_dropped_explicit
        else:
            # Frames already dropped explicitly by the DUT are not "local"; capping prevents hiding benign loss.
            local = min(overload, max(0, l2_local_offered - dut_dropped))
        result["l2_local_terminated"] = local
        result["dut_overload_loss_excl_l2"] = overload - local
    if nic_drop_attributed is not None:
        result["nic_drop_attributed"] = nic_drop_attributed
        if layer_comparable:
            # nic_delta is offered-rx by construction, so offered_residual is always 0. This field is the
            # honest check: pre-DUT loss that no NIC counter explains.
            unattr = max(0, (offered - rx) - nic_drop_attributed)
            result["pre_dut_unattributed"] = unattr
            result["pre_dut_unattributed_pct"] = ratio(unattr, offered, 100)
        else:
            result["pre_dut_unattributed"] = None
            result["pre_dut_unattributed_pct"] = None
    if counter_provenance is not None:
        result["counter_provenance"] = counter_provenance
    if byte_deltas is not None:
        if byte_deltas.keys() - counts.keys() or any(value < 0 for value in byte_deltas.values()):
            raise ValueError("invalid byte counters")
        result["mbps"] = {key: value * 8 / seconds / 1e6 for key, value in byte_deltas.items()}
    return result


def generator_loss_pct(*, tx_dropped, qdisc_dropped, tx_attempted):
    if tx_attempted <= 0 or min(tx_dropped, qdisc_dropped) < 0:
        raise ValueError("generator counters require positive attempts and nonnegative drops")
    return ratio(tx_dropped + qdisc_dropped, tx_attempted, 100)


MAX_WINDOW_STEAL_PCT = 5.0  # same bound as the pre-run quiescence check
GENERATOR_MAX_DRIFT_PCT = 5.0  # same bound the generator unit test asserts
GENERATOR_MAX_SEND_ERROR_FRAC = 0.001
MAX_PRE_DUT_UNATTRIBUTED_PCT = 5.0  # temporary Tier-1 calibration threshold (B12)


def validity(*, generator_tx_loss_pct, target_saturated_first, preflight_ok,
             lock_acquired=True, unexpected_crash=False, quiescence_ok=None, generator_reports=None, max_steal_pct=None,
             cpu_observable=None, topology=None,
             pre_dut_unattributed_pct=None, max_pre_dut_unattributed_pct=MAX_PRE_DUT_UNATTRIBUTED_PCT,
             probe_client_config_errors=0, parasitic_arp_leak=False, ml_not_ready=False):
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
    # None = no cooldown evidence (offline/legacy); False = testbed never settled before the run.
    if quiescence_ok is False:
        reasons.append("testbed_not_quiescent")
    # Audit F19: hypervisor steal during the measured window invalidates DUT/target capacity numbers.
    if max_steal_pct is not None and max_steal_pct > MAX_WINDOW_STEAL_PCT:
        reasons.append("hypervisor_steal")
    # Audit F22 / B03: topology-aware CPU observability (inline: node2+node3, host: node2, offline: skip).
    if topology != "offline" and cpu_observable is False:
        reasons.append("cpu_unobservable")
    # Audit F4' / B12: unexplained pre-DUT packet loss above threshold invalidates the run.
    if (pre_dut_unattributed_pct is not None
            and math.isfinite(pre_dut_unattributed_pct)
            and pre_dut_unattributed_pct > float(max_pre_dut_unattributed_pct)):
        reasons.append("pre_dut_unattributed_loss")
    # Audit F26 / WP-1: local client misconfiguration (missing SSH key, missing tool) invalidates the run.
    if int(probe_client_config_errors or 0) > 0:
        reasons.append("probe_client_misconfigured")
    # WP-0B: parasitic ARP storm on non-ARP scenarios corrupts packet conservation and drop accounting.
    if parasitic_arp_leak:
        reasons.append("parasitic_arp_leak")
    # WP-3: fail-closed when a scenario requiring warmed Tier-2B ML finishes without ml_ready==1.
    if ml_not_ready:
        reasons.append("ml_not_ready")
    # Generator self-report (audit F13 / B10): fail-closed on missing/non-JSON report, zero TX with send_errors,
    # or rate/error violations beyond the generator's declared pacing contract.
    for rep in generator_reports or ():
        if rep.get("report_missing") or rep.get("parse_error"):
            reasons.append("generator_underdelivery")
            break
        tx = int(rep.get("tx_packets", 0) or 0)
        err = int(rep.get("send_errors", 0) or 0)
        if err > 0 and tx <= 0:
            reasons.append("generator_underdelivery")
            break
        if rep.get("gated", True) is False:
            continue
        if tx <= 0 and float(rep.get("target_pps", 0) or 0) > 0:
            reasons.append("generator_underdelivery")
            break
        if rep.get("require_target_pps") and float(rep.get("target_pps", 0) or 0) <= 0:
            reasons.append("generator_underdelivery")
            break
        max_drift = float(rep.get("max_drift_pct", GENERATOR_MAX_DRIFT_PCT))
        max_err_frac = float(rep.get("max_send_error_frac", GENERATOR_MAX_SEND_ERROR_FRAC))
        is_wire_max = ("target_pps" in rep and float(rep.get("target_pps") or 0) == 0)
        # In explicit wire_max saturation runs (target_pps == 0), MSG_DONTWAIT TX backpressure is expected.
        planned_err = (not is_wire_max) and err > 0 and tx > 0 and (err / (tx + err)) > max_err_frac
        if abs(float(rep.get("offered_pps_drift_pct", 0.0) or 0.0)) > max_drift or planned_err:
            reasons.append("generator_underdelivery")
            break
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


def security_rates(*, pure_benign, cgnat_benign, attack, collateral,
                   attack_attribution="cohort_verified",
                   cohort_delivery=None, enforced_disposition=None,
                   cgnat_degraded=None, challenged_tx=0):
    if attack_attribution not in {"cohort_verified", "pooled_diagnostic", "end_to_end_loss", "unattributable"}:
        raise ValueError(f"unsupported attack_attribution: {attack_attribution!r}")
    adr = ratio(*attack, 100) if (attack is not None and attack_attribution == "cohort_verified") else None
    result = {
        "pure_benign_bsr_pct": ratio(*pure_benign, 100),
        "cgnat_benign_bsr_pct": ratio(*cgnat_benign, 100),
        "adr_pct": adr,
        "collateral_false_block_pct": ratio(*collateral, 100),
    }
    if attack_attribution != "cohort_verified":
        result["attack_attribution"] = attack_attribution
        if attack is not None:
            key = (
                "pooled_drop_upper_bound_pct"
                if attack_attribution == "pooled_diagnostic"
                else "attack_delivery_loss_pct"
            )
            result[key] = ratio(*attack, 100)
            if attack_attribution == "pooled_diagnostic":
                ch_tx = max(0, int(challenged_tx or 0))
                mitigated = min(attack[1], attack[0] + ch_tx)
                result["dut_challenged_tx"] = ch_tx
                result["pooled_mitigation_upper_bound_pct"] = ratio(mitigated, attack[1], 100)
    if cgnat_degraded is not None:
        result["cgnat_degraded_ips_pct"] = ratio(*cgnat_degraded, 100)
    elif isinstance(cohort_delivery, dict) and isinstance(cohort_delivery.get("cgnat_benign"), dict):
        cb = cohort_delivery["cgnat_benign"]
        if "degraded_ips" in cb and "total_ips" in cb:
            result["cgnat_degraded_ips_pct"] = ratio(cb["degraded_ips"], cb["total_ips"], 100)
    if cohort_delivery is not None:
        result["cohort_delivery"] = cohort_delivery
    if enforced_disposition is not None:
        result["enforced_disposition"] = enforced_disposition
    return result


def security_timing(samples, *, attack_onset_s, attack_stop_s, stateful=None):
    if attack_stop_s < attack_onset_s:
        raise ValueError("attack stop precedes onset")
    rows = sorted(samples, key=lambda row: row["time_s"])
    is_stateful = any(r.get("state") is not None for r in rows) if stateful is None else bool(stateful)

    def first_after(start, stop, condition):
        return next((row["time_s"] - start for row in rows
                     if row["time_s"] >= start and (stop is None or row["time_s"] < stop)
                     and condition(row)), None)

    def _fresh(row):
        return bool(row.get("state_fresh", True))

    ttd_s = first_after(
        attack_onset_s, attack_stop_s,
        lambda r: _fresh(r) and r.get("state") in {"SUSPECT", "ATTACK"},
    )
    ttm_s = first_after(
        attack_onset_s, attack_stop_s,
        lambda r: (
            r.get("adr_pct") is not None
            and r["adr_pct"] >= 90
            and r["bsr_pct"] >= 95
            and (not is_stateful or (_fresh(r) and r.get("state") in {"SUSPECT", "ATTACK"}))
        ),
    )
    if is_stateful:
        ttr_s = first_after(
            attack_stop_s, None,
            lambda r: _fresh(r) and r.get("state") == "NORMAL" and r["bsr_pct"] >= 98,
        )
    else:
        ttr_s = None

    # B17: report service_ttr_s symmetrically for both stateful (LAPIS) and stateless baselines.
    service_ttr_s = first_after(attack_stop_s, None, lambda r: r["bsr_pct"] >= 98)
    return {"ttd_s": ttd_s, "ttm_s": ttm_s, "ttr_s": ttr_s, "service_ttr_s": service_ttr_s}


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

    tail_end = last_pos + 1
    cap_end = min(len(labels), last_pos + 1 + max(0, int(max_hysteresis_epochs)))
    while tail_end < cap_end and labels[tail_end] == 0 and predictions[tail_end] == 1:
        tail_end += 1
    # Check whether the detector actually returned to NORMAL within the post-attack recovery window.
    recovery_completed = any(labels[i] == 0 and predictions[i] == 0 for i in range(last_pos + 1, len(labels)))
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
        core = {k: entry[k] for k in ("labels", "predictions", "scores") if k in entry}
        out = classification(**core)
        if include_phase_decomp:
            decomp = macro_phase_decomposition(entry["labels"], entry["predictions"])
            if decomp is not None:
                out.update(decomp)
        for meta_key in ("coverage", "truncated", "eligible_sources", "observed_sources",
                         "unknown_due_to_truncation", "unattributed_sources",
                         "invalid_windows_excluded", "override_windows"):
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
        if p_cnt < 5 or c_cnt <= 5:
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
                # Count independent blocks when block_id is declared (S03).
                matched_blocks = {
                    _row_block_id(reference[s][0]) or _row_block_id(compat_bucket[s][0])
                    for s in matched_seeds
                }
                has_blocks = any(b is not None for b in matched_blocks)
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
                for label, values in (("ref", reference), ("cmp", engine_valid_maps[eng])):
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

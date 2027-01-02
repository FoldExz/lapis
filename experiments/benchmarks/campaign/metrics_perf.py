"""Throughput, breaking-point, security rate/timing, CPU, resource, and map health metrics."""

from __future__ import annotations

import json
import math
from statistics import fmean

from .metrics_core import percentile, ratio


def observed_rate_limits(samples):
    """Report maximum sustainable measured rate for each loss threshold (monotonic) plus raw trial diagnostics."""
    data = sorted(list(samples), key=lambda row: (row.get("target_pps", row["offered"]), row["offered"]))
    raw_trials = []
    for row in data:
        if row["offered"] <= 0 or not 0 <= row["forwarded"] <= row["offered"]:
            raise ValueError("invalid offered/forwarded counts in frame search")
        loss_pct = ratio(row["offered"] - row["forwarded"], row["offered"], 100)
        raw_trials.append({
            "target_pps": row.get("target_pps"),
            "offered_pps": row.get("offered_pps"),
            "pps": row["pps"],
            "mbps": row.get("mbps"),
            "offered": row["offered"],
            "forwarded": row["forwarded"],
            "raw_n3_rx_delta": row.get("raw_n3_rx_delta"),
            "loss_pct": round(loss_pct, 4) if loss_pct is not None else None,
        })
    result = {}
    for name, threshold in (("ndr", 0), ("pdr_0.1", 0.1), ("pdr_1.0", 1)):
        best = {}
        for row, trial in zip(data, raw_trials):
            if trial["loss_pct"] is not None and trial["loss_pct"] <= threshold:
                best = row
            else:
                break
        result[f"{name}_pps"] = best.get("pps")
        result[f"{name}_mbps"] = best.get("mbps")
    result["max_achieved_pps"] = max((r["pps"] for r in data), default=None)
    result["samples"] = raw_trials
    return result


def breaking_point(samples):
    data = sorted(list(samples), key=lambda s: s["pps"])
    msr = None
    collapse = None
    for s in data:
        healthy = s["bsr_pct"] >= 98 and s["control_stable"]
        if healthy and collapse is None:
            msr = s["pps"]
        if (s["bsr_pct"] < 50 or not s["control_stable"]) and collapse is None:
            collapse = s["pps"]
    return {
        "msr_pps": msr,
        "collapse_pps": collapse,
    }


def daemon_callbacks(lines):
    """Summarize telemetry `cb_ns` samples.

    Note: the BPF dataplane records `cb_max_ns` as a sticky cumulative session
    high-water mark (HWM) per timer start / daemon instance, not per-epoch
    callback latency. When a restart or HWM drop occurs (different `instance_id`
    or `cb_ns < prev_cb_ns`), segment samples per instance so cross-restart means
    and jumps are never mixed.
    """
    segments: list[list[float]] = []
    values: list[float] = []
    prev_val: float | None = None
    prev_inst: str | None = None
    for line in lines:
        if line.strip():
            entry = json.loads(line)
            if "cb_ns" in entry:
                value = entry["cb_ns"]
                if not isinstance(value, (int, float)) or isinstance(value, bool) or not (
                    math.isfinite(value) and value >= 0
                ):
                    raise ValueError("cb_ns must be a finite nonnegative number")
                raw_inst = entry.get("instance_id")
                inst = str(raw_inst) if isinstance(raw_inst, str) and raw_inst else None
                new_seg = (
                    not segments
                    or (inst is not None and prev_inst is not None and inst != prev_inst)
                    or (prev_val is not None and value < prev_val)
                )
                if new_seg:
                    segments.append([])
                segments[-1].append(value)
                values.append(value)
                prev_val = value
                prev_inst = inst if inst is not None else prev_inst
    reset_count = max(0, len(segments) - 1)
    jumps = sum(
        1 for seg in segments for i in range(1, len(seg)) if seg[i] > seg[i - 1]
    )
    if reset_count == 0:
        mean_hwm = fmean(values) if values else None
        return {
            "cb_ns_semantics": "cumulative_session_hwm",
            "mean_hwm_cb_ns": mean_hwm,
            "hwm_final_cb_ns": values[-1] if values else None,
            "hwm_jump_count": jumps,
            "mean_cb_ns": mean_hwm,
            "max_cb_ns": max(values, default=None),
            "samples": len(values),
        }
    return {
        "cb_ns_semantics": "per_instance_hwm_segmented",
        "hwm_reset_count": reset_count,
        "hwm_segments_max_cb_ns": [max(seg) for seg in segments],
        "hwm_segments_final_cb_ns": [seg[-1] for seg in segments],
        "hwm_segments_counts": [len(seg) for seg in segments],
        "mean_hwm_cb_ns": None,
        "hwm_final_cb_ns": segments[-1][-1],
        "hwm_jump_count": jumps,
        "mean_cb_ns": None,
        "max_cb_ns": max(values),
        "samples": len(values),
    }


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
                   cgnat_degraded=None, challenged_tx=0, sustain_benign=None):
    if attack_attribution not in {"cohort_verified", "pooled_diagnostic", "end_to_end_loss", "unattributable"}:
        raise ValueError(f"unsupported attack_attribution: {attack_attribution!r}")
    adr = ratio(*attack, 100) if (attack is not None and attack_attribution == "cohort_verified") else None
    result = {
        "pure_benign_bsr_pct": ratio(*pure_benign, 100),
        "cgnat_benign_bsr_pct": ratio(*cgnat_benign, 100),
        "adr_pct": adr,
        "collateral_false_block_pct": ratio(*collateral, 100),
    }
    if sustain_benign is not None:
        result["sustain_only_bsr_pct"] = ratio(*sustain_benign, 100)
    if attack_attribution != "cohort_verified":
        result["attack_attribution"] = attack_attribution
        if attack is not None and attack_attribution != "unattributable":
            key = (
                "pooled_drop_upper_bound_pct"
                if attack_attribution == "pooled_diagnostic"
                else "attack_delivery_loss_pct"
            )
            drop_num = min(attack[1], attack[0]) if attack_attribution == "pooled_diagnostic" else attack[0]
            result[key] = ratio(drop_num, attack[1], 100)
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
        ttr_s = (
            first_after(
                attack_stop_s, None,
                lambda r: _fresh(r) and r.get("state") == "NORMAL" and r["bsr_pct"] >= 98,
            )
            if ttd_s is not None
            else None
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


def cpu_utilization(before, after, *, seconds=None, hz=100):
    result = {}
    common = sorted(before.keys() & after.keys())
    n_cores = sum(1 for k in common if k.startswith("cpu") and k[3:].isdigit()) or 1
    for core in common:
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
        raw_entry = {
            key: ratio(value, total, 100)
            for key, value in {"total": used, "user": user + nice, "sys": system,
                               "softirq": softirq, "steal": steal}.items()
        }
        # AUD-CPU-01 / AUD-CPU-CLIFF: On Linux KVM NO_HZ_IDLE + IRQ_TIME_ACCOUNTING, NAPI/XDP softirq
        # can deduct idle jiffies without advancing /proc/stat total_jiffies (5x-20x underreporting!).
        # Apply continuous wall-clock busy correction whenever jif_ratio < 1.0 (eliminates the 0.95
        # step cliff while keeping total == raw_total whenever jif_ratio >= 1.0).
        if seconds is not None and isinstance(seconds, (int, float)) and seconds > 0.5:
            core_mult = n_cores if core == "cpu" else 1
            expected_jiffies = float(core_mult) * float(hz) * float(seconds)
            jif_ratio = total / expected_jiffies if expected_jiffies > 0 else 1.0
            wall_busy = max(0.0, min(100.0, 100.0 * (1.0 - (idle + iowait) / expected_jiffies)))
            raw_total = raw_entry["total"]
            raw_entry["jiffy_conservation_ratio"] = round(jif_ratio, 4)
            raw_entry["wall_total"] = round(wall_busy, 3)
            if jif_ratio < 1.0 and raw_total is not None and wall_busy > raw_total:
                raw_entry["raw_total"] = raw_total
                raw_entry["unaccounted_irq_softirq_pct"] = round(wall_busy - raw_total, 3)
                raw_entry["total"] = round(wall_busy, 3)
        result[core] = raw_entry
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


def oob_latency(samples_ms, *, timeouts=0, probe_method=None,
                lapisctl_samples_ms=None, lapisctl_timeouts=None):
    data = list(samples_ms)
    out = {
        "p95_ms": percentile(data, 95),
        "p99_ms": percentile(data, 99),
        "timeout_pct": ratio(timeouts, len(data) + timeouts, 100),
    }
    if probe_method is not None:
        out["probe_method"] = str(probe_method)
    if lapisctl_samples_ms is not None or lapisctl_timeouts is not None:
        ldata = list(lapisctl_samples_ms or ())
        lto = int(lapisctl_timeouts or 0)
        out["lapisctl"] = {
            "p95_ms": percentile(ldata, 95),
            "p99_ms": percentile(ldata, 99),
            "timeout_pct": ratio(lto, len(ldata) + lto, 100),
        }
    return out

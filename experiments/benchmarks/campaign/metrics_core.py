"""Core numeric helpers, latency summaries, packet reconciliation, and generator loss metrics."""

from __future__ import annotations

import math
from statistics import fmean, stdev

from experiments.testbed.common.node1_util import linear_percentile


def ratio(numerator, denominator, scale=1):
    return scale * numerator / denominator if denominator else None


def percentile(values, percent):
    return linear_percentile(values, percent)


def latency_summary(samples, *, censored_ms=None, attempted=None, completed=None, timeouts=None):
    """Summarize successful RTT samples alongside timeout censoring and attempt coverage (S07).

    `jitter` reports the sample standard deviation of successful RTTs (not RFC 3393 IPDV).
    `restricted_*_ms` pools completed RTTs with timeout-censored deadlines (`censored_ms`);
    any non-timeout failures (`n_failed_non_timeout`) are surfaced via `restricted_coverage_pct`.
    """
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
        "restricted_coverage_pct": ratio(len(restricted), n_attempted, 100),
        "restricted_mean_ms": fmean(restricted) if restricted else None,
        "restricted_p95_ms": percentile(restricted, 95),
        "restricted_p99_ms": percentile(restricted, 99),
    }
    return result


def packet_reconciliation(*, offered, rx, forwarded, dut_dropped, nic_delta,
                          seconds, byte_deltas=None, dut_overload_loss=None, dut_tx=0, dut_redirect=0, target_rx=None,
                          snapshot_errors=None, counter_provenance=None, layer_comparable=True,
                          nic_drop_attributed=None, l2_local_offered=None, l2_dropped_explicit=None,
                          rfc_kernel_drops=None):
    if snapshot_errors:
        raise ValueError("invalid packet snapshot: " + "; ".join(str(e) for e in snapshot_errors))
    counts = dict(offered=offered, rx=rx, forwarded=forwarded, dut_dropped=dut_dropped)
    numeric_counts = [value for value in counts.values() if value is not None]
    if seconds <= 0 or not math.isfinite(seconds) or min(*numeric_counts, nic_delta, dut_tx, dut_redirect) < 0:
        raise ValueError("packet reconciliation requires positive time and nonnegative counters")
    if dut_dropped + dut_tx > rx:
        raise ValueError(
            f"inconsistent DUT counters: dut_dropped ({dut_dropped}) + dut_tx ({dut_tx}) exceeds rx ({rx})"
        )
    if (forwarded is not None and layer_comparable and rx > 0
            and forwarded + dut_dropped + dut_tx > rx + max(100, int(rx * 0.01))):
        raise ValueError(
            f"inconsistent DUT conservation: forwarded ({forwarded}) + dut_dropped ({dut_dropped}) + "
            f"dut_tx ({dut_tx}) exceeds rx ({rx}) beyond tolerance"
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
    if target_rx is not None and target_rx < 0:
        raise ValueError("invalid overload loss or target counter")
    if l2_local_offered is not None and l2_local_offered < 0:
        raise ValueError("l2_local_offered must be nonnegative")
    if l2_dropped_explicit is not None and (l2_dropped_explicit < 0 or l2_dropped_explicit > dut_dropped):
        raise ValueError("l2_dropped_explicit must be in [0, dut_dropped]")
    if rfc_kernel_drops is not None and rfc_kernel_drops < 0:
        raise ValueError("rfc_kernel_drops must be nonnegative")

    if forwarded is None:
        redir_uncounted = 0
        fwd_eff = None
        overload = None
    else:
        # AUD-S61-XDP-REDIRECT: virtio_net inside sysfs tx_packets can omit XDP_REDIRECT frames until
        # __free_old_xmit(VIRTNET_XMIT_TYPE_XDP); only credit redirected frames confirmed received by target_rx.
        redir_uncounted = (
            min(dut_redirect, max(0, target_rx - forwarded))
            if dut_redirect > 0 and target_rx is not None else 0
        )
        fwd_eff = forwarded + redir_uncounted
        overload = max(0, rx - fwd_eff - dut_dropped - dut_tx) if dut_overload_loss is None else dut_overload_loss
        if overload < 0:
            raise ValueError("invalid overload loss or target counter")

    result = {
        "layer_comparable": bool(layer_comparable),
        "forwarded_observable": forwarded is not None,
        "packets": counts,
        "dut_dropped_explicit": dut_dropped,
        "dut_overload_loss": overload,
        "dut_overload_loss_excl_l2": overload,
        "dut_tx": dut_tx,
        "target_rx": target_rx,
        "post_dut_difference": (fwd_eff - target_rx) if (fwd_eff is not None and target_rx is not None) else None,
        "pps": {key: (value / seconds if value is not None else None) for key, value in counts.items()},
        "nic_delta": nic_delta if layer_comparable else None,
        "offered_residual": (
            (offered - fwd_eff - dut_dropped - dut_tx - overload - nic_delta)
            if (layer_comparable and fwd_eff is not None and overload is not None) else None
        ),
        "pre_dut_difference": (offered - rx) if layer_comparable else None,
        "dut_difference": (rx - fwd_eff - dut_dropped - dut_tx) if fwd_eff is not None else None,
    }
    if dut_redirect > 0:
        result["dut_redirect"] = dut_redirect
        result["dut_redirect_uncounted_sysfs"] = redir_uncounted
    if overload is not None:
        remaining_overload = overload
        if l2_local_offered is not None:
            if l2_dropped_explicit is not None:
                # Only L2 drops (e.g., XDP ARP drops) reduce locally-terminated L2 frames; L3/L4 drops (e.g., nftables inet) do not.
                local = min(remaining_overload, max(0, l2_local_offered - l2_dropped_explicit))
                result["l2_dropped_explicit"] = l2_dropped_explicit
            else:
                # Frames already dropped explicitly by the DUT are not "local"; capping prevents hiding benign loss.
                local = min(remaining_overload, max(0, l2_local_offered - dut_dropped))
            result["l2_local_terminated"] = local
            remaining_overload -= local
        if rfc_kernel_drops is not None:
            rfc_attr = min(remaining_overload, int(rfc_kernel_drops))
            result["rfc_kernel_drops"] = rfc_attr
            remaining_overload -= rfc_attr
        result["dut_overload_loss_excl_l2"] = remaining_overload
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


def generator_loss_pct(*, tx_dropped, qdisc_dropped, tx_attempted, wire_rx=None, layer_comparable=True):
    if tx_attempted <= 0 or min(tx_dropped, qdisc_dropped) < 0:
        raise ValueError("generator counters require positive attempts and nonnegative drops")
    denom = tx_attempted
    if not layer_comparable and isinstance(wire_rx, (int, float)) and wire_rx > tx_attempted:
        denom = wire_rx + tx_dropped + qdisc_dropped
    return ratio(tx_dropped + qdisc_dropped, denom, 100)

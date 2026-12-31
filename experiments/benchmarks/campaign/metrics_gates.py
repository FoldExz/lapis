"""Campaign validity gates, pre-DUT unattributed loss, and virtio saturation checks."""

from __future__ import annotations

import math
import re


MAX_WINDOW_STEAL_PCT = 5.0  # same bound as the pre-run quiescence check
GENERATOR_MAX_DRIFT_PCT = 5.0  # same bound the generator unit test asserts
GENERATOR_MAX_SEND_ERROR_FRAC = 0.001
MAX_PRE_DUT_UNATTRIBUTED_PCT = 5.0  # temporary Tier-1 calibration threshold (B12)
VIRTIO_SATURATION_MIN_RX_PPS = 50_000.0
VIRTIO_SATURATION_MIN_RX_FRAC = 0.20
VIRTIO_SATURATION_CPU_PCT = 85.0
VIRTIO_SATURATION_SWEEP_CPU_PCT = 50.0
VIRTIO_SATURATION_BSR_PCT = 98.0
VIRTIO_SATURATION_MIN_IN_DUT_OVERLOAD = 1_000
VIRTIO_SATURATION_MIN_IN_DUT_OVERLOAD_FRAC = 0.001
VIRTIO_SATURATION_S13_VARIANTS = frozenset({"msr_confirmation", "wire_max", "wire_max_finalist"})


def _is_finite_num(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _nic_config_is_non_virtio_dut(nic_configuration) -> bool:
    """Return True if archived node2 NIC provenance explicitly reports a non-virtio_net driver."""
    if not isinstance(nic_configuration, dict):
        return False
    for port, entry in nic_configuration.items():
        if not isinstance(port, str) or not port.startswith("node2:"):
            continue
        if isinstance(entry, dict):
            drv = entry.get("driver")
            if isinstance(drv, str) and drv.strip():
                is_virtio = (
                    drv.strip() == "virtio_net"
                    or bool(re.search(r"(?m)^driver:\s*virtio_net\s*$", drv))
                )
                if not is_virtio:
                    return True
    return False


def _rate_monotonic_bsr_collapse(breaking_point_samples) -> tuple[bool, float | None]:
    """Detect strict high-rate tail collapse: every healthy step (>=98% BSR) is below every degraded step (<98%)."""
    parsed = []
    for sample in (breaking_point_samples or ()):
        if not isinstance(sample, dict):
            continue
        pps = sample.get("pps")
        bsr = sample.get("bsr_pct")
        if _is_finite_num(pps) and pps > 0 and _is_finite_num(bsr) and 0.0 <= float(bsr) <= 100.0:
            parsed.append((float(pps), float(bsr)))
    if not parsed:
        return False, None
    min_bsr = min(bsr for _, bsr in parsed)
    if len(parsed) < 2:
        return False, min_bsr
    healthy_pps = [pps for pps, bsr in parsed if bsr >= VIRTIO_SATURATION_BSR_PCT]
    degraded_pps = [pps for pps, bsr in parsed if bsr < VIRTIO_SATURATION_BSR_PCT]
    if not healthy_pps or not degraded_pps:
        return False, min_bsr
    # Strict tail collapse: all healthy steps occur strictly below all degraded steps (rejects transient dips/oscillation).
    return max(healthy_pps) < min(degraded_pps), min_bsr


def virtio_breaking_point_saturation(pkt_metrics, *, scenario, variant=None, hardware_spec,
                                     calibration=None, breaking_point_samples=None,
                                     nic_configuration=None):
    """Verify whether unattributed pre-DUT loss in S1.3 on virtio_net is host-TAP RX-ring saturation.

    Guest virtio_net drivers lack hardware rx_missed_errors and do not count KVM host TAP
    tun_net_xmit drops in guest rx_dropped when the DUT RX virtqueue or bidirectional virtio
    fabric saturates under S1.3 breaking-point / wire_max stress. Fail closed unless ALL hold:
      1. Scenario is S1.3 with a high-rate saturation variant (msr_confirmation / wire_max*)
         on a virtio_net profile, and node2 NIC provenance does not contradict virtio_net.
      2. Comparable, finite, nonnegative packet counters with positive pre-DUT unattributed loss.
      3. Substantial traffic actually reached node2: rx_pps >= max(50 kpps, 20% of offered_pps).
         (Rejects broken links, wrong MACs, and severe pre-DUT fabric blackholes.)
      4. Independent non-circular saturation evidence:
         - dut_max_core_pct >= 85% (DUT CPU saturation), OR
         - non-trivial in-DUT overload loss (>= 1,000 pkts AND >= 0.1% of rx; rejects 1-pkt skew), OR
         - multi-step rate-monotonic BSR collapse (healthy low step >= 98% -> degraded higher step < 98%)
           corroborated by non-idle DUT CPU (>= 50%; rejects idle-DUT ML false-positive BSR drops).
    """
    if scenario != "S1.3" or not isinstance(pkt_metrics, dict):
        return None
    var_s = str(variant or "")
    if var_s not in VIRTIO_SATURATION_S13_VARIANTS and not var_s.startswith("wire_max"):
        return None
    if not isinstance(hardware_spec, dict) or hardware_spec.get("nic") != "virtio_net":
        return None
    if _nic_config_is_non_virtio_dut(nic_configuration):
        return None
    if pkt_metrics.get("layer_comparable") is not True:
        return None
    unattr_pct = pkt_metrics.get("pre_dut_unattributed_pct")
    unattr_pkts = pkt_metrics.get("pre_dut_unattributed")
    if (not _is_finite_num(unattr_pct) or float(unattr_pct) <= 0.0
            or not _is_finite_num(unattr_pkts) or float(unattr_pkts) <= 0.0):
        return None
    pkts = pkt_metrics.get("packets") if isinstance(pkt_metrics.get("packets"), dict) else {}
    pps = pkt_metrics.get("pps") if isinstance(pkt_metrics.get("pps"), dict) else {}
    offered = pkts.get("offered")
    rx = pkts.get("rx")
    offered_pps = pps.get("offered")
    rx_pps = pps.get("rx")
    if (not _is_finite_num(offered) or float(offered) <= 0.0
            or not _is_finite_num(rx) or float(rx) <= 0.0
            or not _is_finite_num(offered_pps) or float(offered_pps) <= 0.0
            or not _is_finite_num(rx_pps) or float(rx_pps) <= 0.0):
        return None
    min_rx_pps = max(VIRTIO_SATURATION_MIN_RX_PPS, VIRTIO_SATURATION_MIN_RX_FRAC * float(offered_pps))
    if float(rx_pps) < min_rx_pps:
        return None
    cal = calibration if isinstance(calibration, dict) else {}
    dut_max_core = cal.get("dut_max_core_pct")
    active_dut_core = cal.get("active_dut_max_core_pct")
    dut_core_valid = _is_finite_num(dut_max_core) and float(dut_max_core) >= 0.0
    eff_dut_core = (
        max(float(dut_max_core), float(active_dut_core))
        if (dut_core_valid and _is_finite_num(active_dut_core))
        else (float(dut_max_core) if dut_core_valid else None)
    )
    cpu_saturated = eff_dut_core is not None and eff_dut_core >= VIRTIO_SATURATION_CPU_PCT
    monotonic_bsr, min_bsr = _rate_monotonic_bsr_collapse(breaking_point_samples)
    sweep_bsr_collapse = (
        monotonic_bsr and eff_dut_core is not None and eff_dut_core >= VIRTIO_SATURATION_SWEEP_CPU_PCT
    )
    ovl_excl_l2 = pkt_metrics.get("dut_overload_loss_excl_l2")
    ovl_valid = _is_finite_num(ovl_excl_l2) and float(ovl_excl_l2) >= 0.0
    in_dut_overload = (
        ovl_valid
        and float(ovl_excl_l2) >= VIRTIO_SATURATION_MIN_IN_DUT_OVERLOAD
        and (float(ovl_excl_l2) / float(rx)) >= VIRTIO_SATURATION_MIN_IN_DUT_OVERLOAD_FRAC
    )
    if not (cpu_saturated or sweep_bsr_collapse or in_dut_overload):
        return None
    return {
        "nic": "virtio_net",
        "variant": var_s,
        "rx_pps": float(rx_pps),
        "rx_frac_of_offered": float(rx) / float(offered),
        "dut_max_core_pct": float(dut_max_core) if dut_core_valid else None,
        "min_bsr_pct": min_bsr,
        "dut_overload_loss_excl_l2": int(ovl_excl_l2) if ovl_valid else 0,
        "signals": [
            name for name, active in (
                ("dut_cpu_saturated", cpu_saturated),
                ("rate_monotonic_bsr_collapse", sweep_bsr_collapse),
                ("in_dut_overload", in_dut_overload),
            ) if active
        ],
    }


def evaluate_pre_dut_loss_gate(pkt_metrics, *, max_pre_dut_unattributed_pct=MAX_PRE_DUT_UNATTRIBUTED_PCT,
                               pre_dut_loss_attributed=False,
                               scenario=None, variant=None, hardware_spec=None,
                               calibration=None, breaking_point_samples=None,
                               nic_configuration=None):
    """Single authoritative pre_dut_unattributed_loss gate used by both validity() and orchestrator.

    Returns (is_invalid: bool, saturation_evidence: dict | None).
    """
    if not isinstance(pkt_metrics, dict):
        return False, None
    unattr_pct = pkt_metrics.get("pre_dut_unattributed_pct")
    if unattr_pct is None:
        return False, None
    if (not _is_finite_num(unattr_pct) or float(unattr_pct) < 0.0
            or not _is_finite_num(max_pre_dut_unattributed_pct)
            or float(max_pre_dut_unattributed_pct) < 0.0):
        return True, None
    if float(unattr_pct) <= float(max_pre_dut_unattributed_pct):
        return False, None
    if pre_dut_loss_attributed:
        return False, None
    sat = virtio_breaking_point_saturation(
        pkt_metrics,
        scenario=scenario,
        variant=variant,
        hardware_spec=hardware_spec,
        calibration=calibration,
        breaking_point_samples=breaking_point_samples,
        nic_configuration=nic_configuration,
    )
    if sat is not None:
        return False, sat
    return True, None


def validity(*, generator_tx_loss_pct, target_saturated_first, preflight_ok,
             lock_acquired=True, unexpected_crash=False, quiescence_ok=None, generator_reports=None, max_steal_pct=None,
             cpu_observable=None, topology=None,
             pre_dut_unattributed_pct=None, max_pre_dut_unattributed_pct=MAX_PRE_DUT_UNATTRIBUTED_PCT,
             pre_dut_loss_attributed=False,
             probe_client_config_errors=0, probe_generator_misses=0,
             parasitic_arp_leak=False, ml_not_ready=False):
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
    # Audit F19 & STAT-AUD-06: fail-closed on non-finite, negative, bool, or excessive hypervisor steal.
    if (max_steal_pct is not None
            and (not _is_finite_num(max_steal_pct)
                 or float(max_steal_pct) < 0.0
                 or float(max_steal_pct) > MAX_WINDOW_STEAL_PCT)):
        reasons.append("hypervisor_steal")
    # Audit F22 / B03: topology-aware CPU observability (inline: node2+node3, host: node2, offline: skip).
    if topology != "offline" and cpu_observable is False:
        reasons.append("cpu_unobservable")
    # Audit F4' / B12 & STAT-AUD-06: fail-closed on non-finite, negative, bool, or excessive unexplained pre-DUT loss.
    pre_dut_invalid, _ = evaluate_pre_dut_loss_gate(
        {"pre_dut_unattributed_pct": pre_dut_unattributed_pct},
        max_pre_dut_unattributed_pct=max_pre_dut_unattributed_pct,
        pre_dut_loss_attributed=bool(pre_dut_loss_attributed),
    )
    if pre_dut_invalid:
        reasons.append("pre_dut_unattributed_loss")
    # Audit F26 / WP-1: local client misconfiguration (missing SSH key, missing tool) invalidates the run.
    if int(probe_client_config_errors or 0) > 0:
        reasons.append("probe_client_misconfigured")
    if int(probe_generator_misses or 0) > 0:
        reasons.append("probe_generator_miss")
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
        is_wire_max = bool(rep.get("is_wire_max")) or ("target_pps" in rep and float(rep.get("target_pps") or 0) == 0)
        if tx <= 0 and (float(rep.get("target_pps", 0) or 0) > 0 or is_wire_max):
            reasons.append("generator_underdelivery")
            break
        if rep.get("require_target_pps") and float(rep.get("target_pps", 0) or 0) <= 0:
            reasons.append("generator_underdelivery")
            break
        max_drift = float(rep.get("max_drift_pct", GENERATOR_MAX_DRIFT_PCT))
        max_err_frac = float(rep.get("max_send_error_frac", GENERATOR_MAX_SEND_ERROR_FRAC))
        # In explicit wire_max saturation/ceiling runs, TX backpressure and sub-target fabric ceiling are expected.
        planned_err = (not is_wire_max) and err > 0 and tx > 0 and (err / (tx + err)) > max_err_frac
        drift_violation = (not is_wire_max) and abs(float(rep.get("offered_pps_drift_pct", 0.0) or 0.0)) > max_drift
        if drift_violation or planned_err:
            reasons.append("generator_underdelivery")
            break
    return {"status": "invalid" if reasons else "valid", "invalid_reasons": reasons}

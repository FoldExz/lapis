"""Plan LAPIS campaigns and evaluate recorded measurements."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from . import live_exec, manifest, metrics, scenarios, traffic

COMPARISON_METRICS = (
    "security.pure_benign_bsr_pct",
    "security.sustain_only_bsr_pct",
    "security.cgnat_benign_bsr_pct",
    "security.adr_pct",
    "security.pooled_drop_upper_bound_pct",
    "security.pooled_mitigation_upper_bound_pct",
    "security.attack_delivery_loss_pct",
    "security.collateral_false_block_pct",
    "security.cgnat_degraded_ips_pct",
    "security_timing.service_ttr_s",
    "rate_search.ipv4.64.ndr_pps",
    "rate_search.ipv6.64.ndr_pps",
    "packet.dut_overload_loss_excl_l2",
    "packet.effective_overload_loss_excl_l2",
    "cpu.node2.cpu.total",
    "cpu.node3.cpu.total",
    "service_latency.https.p99",
    "service_latency.https.restricted_p99_ms",
    "classification.macro_epoch.macro_average_recall",
    "classification.micro_source.macro_average_recall",
)

# STAT-AUD-02 & STAT-AUD-04: Preregister one primary confirmatory metric per scenario and
# mark pooled upper bounds as diagnostic-only (never primary confirmatory attack drop rate).
DIAGNOSTIC_UPPER_BOUND_METRICS = frozenset({
    "security.pooled_drop_upper_bound_pct",
    "security.pooled_mitigation_upper_bound_pct",
})
PRIMARY_CONFIRMATORY_METRIC = {
    "S1.1": "security.pure_benign_bsr_pct",
    "S1.2": "rate_search.ipv4.64.ndr_pps",
    "S1.3": "packet.effective_overload_loss_excl_l2",
    "S2.1": "security.pure_benign_bsr_pct",
    "S2.2": "security.pure_benign_bsr_pct",
    "S2.3": "security.pure_benign_bsr_pct",
    "S2.4": "security.pure_benign_bsr_pct",
    "S2.4b": "security.pure_benign_bsr_pct",
    "S2.5": "security.pure_benign_bsr_pct",
    "S2.6": "security.pure_benign_bsr_pct",
    "S3.1": "security.pure_benign_bsr_pct",
    "S3.2": "security.pure_benign_bsr_pct",
    "S3.3": "security.pure_benign_bsr_pct",
    "S4.1": "security.collateral_false_block_pct",
    "S7.1": "security.cgnat_benign_bsr_pct",
    "S7.2": "security.cgnat_benign_bsr_pct",
    "S8.1": "classification.macro_epoch.macro_average_recall",
    "S8.3": "classification.macro_epoch.macro_average_recall",
    "S9.2": "security.pure_benign_bsr_pct",
}


def metric_tier_for(scenario: str, metric: str) -> str:
    """Classify a comparison metric as primary, diagnostic_upper_bound, or exploratory."""
    clean = metric.removeprefix("metrics.")
    if clean in DIAGNOSTIC_UPPER_BOUND_METRICS:
        return "diagnostic_upper_bound"
    if PRIMARY_CONFIRMATORY_METRIC.get(str(scenario)) == clean:
        return "primary"
    return "exploratory"


def expected_pairs_for_plan(protocol: dict, planned_runs: list[dict] | None) -> int:
    """STAT-AUD-06: Derive expected paired repeats from planned runs (>= minimum_paired_repeats)."""
    minimum = int(protocol["statistics"]["minimum_paired_repeats"])
    if not planned_runs:
        return minimum
    by_stratum: dict[tuple, set] = {}
    for row in planned_runs:
        key = (row.get("profile"), row.get("scenario"), row.get("variant"), row.get("engine"))
        by_stratum.setdefault(key, set()).add(row.get("seed"))
    max_planned = max((len(seeds) for seeds in by_stratum.values()), default=0)
    return max(minimum, max_planned) if max_planned >= minimum else minimum


def build_comparisons(rows: list[dict], *, protocol: dict, planned_runs: list[dict] | None,
                      expected_pairs: int) -> list[dict]:
    """Run paired comparisons and annotate metric_tier + marginal CI multiplicity metadata."""
    out: list[dict] = []
    for metric in COMPARISON_METRICS:
        for row in metrics.paired_comparisons(
            rows, ref_engine="lapis-two-tier-rule", metric=f"metrics.{metric}",
            protocol=protocol, planned_runs=planned_runs, expected_pairs=expected_pairs,
        ):
            fam = row.get("holm_family") or []
            scenario = fam[1] if len(fam) >= 2 else ""
            row["metric_tier"] = metric_tier_for(scenario, metric)
            row["ci_multiplicity"] = "marginal_unadjusted"
            out.append(row)
    return out


resolve_binary = live_exec.resolve_binary


def expected_ports(cfg, topology):
    if topology == "offline":
        return set()
    ports = {f"node1:{cfg['node1_if']}", f"node2:{cfg['outside_if']}"}
    if topology == "inline":
        ports.update((f"node2:{cfg['inside_if']}", f"node3:{cfg['node3_if']}"))
    return ports


def protocol_digest(protocol):
    payload = json.dumps(protocol, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def resume_result(path, run, digest, *, hardware_profile=None, expected_git_head=None,
                  expected_analyzer_version=None, expected_fingerprint=None):
    if not path.is_file():
        return None
    try:
        recorded = manifest.read_json(path)
        if not (recorded.get("status") == "valid" and recorded.get("run") == run
                and recorded.get("protocol_sha256") == digest and isinstance(recorded["metrics"], dict)):
            return None
        if hardware_profile is not None and recorded.get("hardware_profile") != hardware_profile:
            return None
        if expected_git_head is not None and recorded.get("git_head") != expected_git_head:
            return None
        if expected_analyzer_version is not None and recorded.get("analyzer_version") != expected_analyzer_version:
            return None
        if expected_fingerprint is not None and recorded.get("acquisition_fingerprint") != expected_fingerprint:
            return None
        return recorded
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def analyze_run(protocol, run, archived, cfg=None):
    manifest.require(archived["run_id"] == run["run_id"] and archived["seed"] == run["seed"]
                     and archived["engine"] == run["engine"], "evidence does not identify this run")
    evidence_head = archived["git_head"]
    manifest.require(isinstance(evidence_head, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}",
                                                                     evidence_head),
                     "invalid evidence Git HEAD")
    hardware = archived["hardware_profile"]
    manifest.require(hardware in protocol["hardware_profiles"], "unknown evidence hardware profile")
    preflight = archived["preflight"]
    manifest.require(type(preflight["ok"]) is bool, "preflight must state its result")
    ethtool = archived.get("ethtool_k", {})
    expected = expected_ports(cfg or live_exec.load_testbed_config(), run["topology"])
    if preflight["ok"]:
        manifest.require(expected <= ethtool.keys() and
                         all(isinstance(ethtool[port], str) and ethtool[port].strip()
                             for port in expected), "missing ethtool -k snapshot")
    result = {
        "git_head": evidence_head,
        "analyzer_version": manifest.ANALYZER_VERSION,
        "hardware_profile": hardware,
        "hardware_profile_spec": protocol["hardware_profiles"][hardware],
        "ethtool_k": ethtool,
        "preflight": preflight,
    }
    for key in ("provenance", "nic_configuration", "xdp_attach_mode", "cooldown",
                "block_id", "block_order", "family", "workload_fingerprint", "executed_schedule"):
        if key in archived:
            result[key] = archived[key]
        elif key in run:
            result[key] = run[key]
    if "family" not in result and "family_status" in run:
        result["family"] = scenarios.family_stratum(run)
    run_for_fp = dict(run)
    if "workload_fingerprint" in result:
        run_for_fp["workload_fingerprint"] = result["workload_fingerprint"]
    if isinstance(result.get("executed_schedule"), dict):
        run_for_fp["schedule"] = result["executed_schedule"]
    result["acquisition_fingerprint"] = manifest.acquisition_fingerprint(
        run_for_fp,
        hardware_profile=hardware,
        protocol_sha256=protocol_digest(protocol),
        git_head_sha=evidence_head,
        provenance=archived.get("provenance"),
        xdp_attach_mode=archived.get("xdp_attach_mode"),
        nic_configuration=archived.get("nic_configuration"),
        cooldown=archived.get("cooldown"),
    )
    if not preflight["ok"]:
        return {**result, "status": "invalid", "invalid_reasons": ["preflight_failed"], "metrics": {}}
    if archived.get("invalid_reasons"):
        reasons = [str(r) for r in archived["invalid_reasons"]]
        out = {**result, "status": "invalid", "invalid_reasons": reasons, "metrics": {}}
        if archived.get("evidence_error"):
            out["evidence_error"] = str(archived["evidence_error"])
        return out
    calibration = archived["calibration"]
    for flag in ("target_saturated_first", "unexpected_crash"):
        manifest.require(type(calibration[flag]) is bool, f"calibration must state {flag}")
    generator_tx_loss_pct = (None if run["topology"] == "offline"
                             else metrics.generator_loss_pct(**calibration["generator"]))
    validity = metrics.validity(
        generator_tx_loss_pct=0 if generator_tx_loss_pct is None else generator_tx_loss_pct,
        target_saturated_first=calibration["target_saturated_first"], preflight_ok=True,
        unexpected_crash=calibration["unexpected_crash"],
        quiescence_ok=(archived.get("cooldown") or {}).get("quiescence_ok"),
        generator_reports=calibration.get("generator_reports"),
        cpu_observable=None if run["topology"] == "offline" else calibration.get("cpu_observable"),
        topology=run["topology"],
        max_steal_pct=max((v for v in (
            calibration.get("dut_max_steal_pct"),
            calibration.get("target_max_steal_pct"),
            calibration.get("node1_max_steal_pct"),
        ) if isinstance(v, (int, float))), default=None),
        probe_client_config_errors=int(calibration.get("probe_client_config_errors", 0) or 0),
        probe_generator_misses=int(calibration.get("probe_generator_misses", 0) or 0),
        parasitic_arp_leak=bool(calibration.get("parasitic_arp_leak", False)),
        ml_not_ready=bool(calibration.get("ml_not_ready", False)),
    )
    result = {
        **result,
        **validity,
        "generator_tx_loss_pct": generator_tx_loss_pct,
        "generator_reports": list(calibration.get("generator_reports") or ()),
        "metrics": {},
    }
    if validity["status"] == "valid":
        try:
            result["metrics"] = scenarios.evaluate_measurements(protocol, run, archived)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            result.update(status="invalid", invalid_reasons=["unusable_measurements"],
                          evidence_error=str(exc))
        else:
            # Expose per-family bulk iperf3 metrics alongside primary metrics["iperf"] (dual-stack parity).
            bulk_by_fam = (archived.get("observations") or {}).get("iperf_bulk_reports_by_family")
            if isinstance(bulk_by_fam, dict) and bulk_by_fam:
                per_fam = {}
                for fam, rep in sorted(bulk_by_fam.items()):
                    if isinstance(rep, dict) and "end" in rep and "error" not in rep:
                        per_fam[str(fam)] = metrics.iperf_metrics(rep)
                if per_fam:
                    result["metrics"]["iperf_by_family"] = per_fam
            # Audit F4' / B12: activate pre_dut_unattributed validity gate (calibrated at Tier 1).
            pkt_m = result["metrics"].get("packet")
            if isinstance(pkt_m, dict):
                ovl_excl_l2 = pkt_m.get("dut_overload_loss_excl_l2")
                unattr_pkts = pkt_m.get("pre_dut_unattributed")
                if metrics._is_finite_num(ovl_excl_l2) and float(ovl_excl_l2) >= 0.0:
                    # Continuous, cliff-free effective overload loss: on virtio_net comparable runs,
                    # include host-TAP RX-ring backpressure drops (pre_dut_unattributed) unconditionally
                    # so paired inference on S1.3 has no discontinuity at the 5% validity boundary.
                    if (result["hardware_profile_spec"].get("nic") == "virtio_net"
                            and not metrics._nic_config_is_non_virtio_dut(archived.get("nic_configuration"))
                            and pkt_m.get("layer_comparable") is True
                            and metrics._is_finite_num(unattr_pkts)
                            and float(unattr_pkts) >= 0.0):
                        pkt_m["effective_overload_loss_excl_l2"] = int(ovl_excl_l2) + int(unattr_pkts)
                    else:
                        pkt_m["effective_overload_loss_excl_l2"] = int(ovl_excl_l2)
                max_unattr = float(
                    protocol.get("statistics", {}).get(
                        "max_pre_dut_unattributed_pct", metrics.MAX_PRE_DUT_UNATTRIBUTED_PCT
                    )
                )
                bp_samples = ((archived.get("measurements") or {}).get("breaking_point") or {}).get("samples")
                pre_dut_invalid, sat = metrics.evaluate_pre_dut_loss_gate(
                    pkt_m,
                    max_pre_dut_unattributed_pct=max_unattr,
                    scenario=run.get("scenario"),
                    variant=run.get("variant"),
                    hardware_spec=result["hardware_profile_spec"],
                    calibration=calibration,
                    breaking_point_samples=bp_samples,
                    nic_configuration=archived.get("nic_configuration"),
                )
                if sat is not None:
                    pkt_m["pre_dut_loss_attribution"] = "virtio_host_tap_saturation"
                    pkt_m["pre_dut_loss_saturation_evidence"] = sat
                elif pre_dut_invalid:
                    result["status"] = "invalid"
                    result["invalid_reasons"] = [*result["invalid_reasons"], "pre_dut_unattributed_loss"]
    return result


def comparison_rows(rows, full_plan, *, out_dir, digest, hardware_profile=None,
                    expected_git_head=None):
    by_id = {}
    for row in rows:
        if hardware_profile and row.get("hardware_profile") and row.get("hardware_profile") != hardware_profile:
            continue
        if expected_git_head and row.get("git_head") and row.get("git_head") != expected_git_head:
            continue
        by_id[row["run_id"]] = row
    for run in full_plan or ():
        if run["run_id"] in by_id or run["status"] != "ready":
            continue
        path = out_dir / run["run_id"] / "run_manifest.json"
        existing = resume_result(
            path, run, digest,
            hardware_profile=hardware_profile,
            expected_analyzer_version=manifest.ANALYZER_VERSION,
            expected_git_head=expected_git_head,
        )
        if existing is not None:
            by_id[run["run_id"]] = {**run, **existing}
        elif path.is_file():
            try:
                recorded = manifest.read_json(path)
                if (recorded.get("status") == "invalid" and recorded.get("run") == run
                        and recorded.get("protocol_sha256") == digest
                        and recorded.get("analyzer_version") in (None, manifest.ANALYZER_VERSION)
                        and (hardware_profile is None or recorded.get("hardware_profile") in (None, hardware_profile))
                        and (expected_git_head is None or recorded.get("git_head") in (None, expected_git_head))):
                    by_id[run["run_id"]] = {**run, **recorded}
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                pass
    return list(by_id.values())


def run_evidence(protocol, plans, *, evidence_dir, out_dir, resume, cfg=None, comparison_plan=None,
                 hardware_profile=None):
    digest = protocol_digest(protocol)
    analyzer_head = manifest.git_head()
    rows = []
    invalid = skipped = completed = 0
    for run in plans:
        if run["status"] != "ready":
            continue
        target = out_dir / run["run_id"] / "run_manifest.json"
        existing = (
            resume_result(
                target, run, digest,
                hardware_profile=hardware_profile,
                expected_analyzer_version=manifest.ANALYZER_VERSION,
            )
            if resume
            else None
        )
        if existing is not None:
            skipped += 1
            rows.append({**run, **existing})
            continue
        source = evidence_dir / f"{run['run_id']}.json"
        provenance = {
            "run": run, "analyzer_git_head": analyzer_head, "prng_seed": run["seed"],
            "allow_supervised_engines": run["allow_supervised_engines"], "protocol_sha256": digest,
        }
        try:
            archived = manifest.read_json(source)
            result = analyze_run(protocol, run, archived, cfg=cfg)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            result = {"status": "invalid", "invalid_reasons": ["unusable_evidence"],
                      "evidence_error": str(exc), "metrics": {}}
        manifest.write_json(target, {**provenance, **result})
        rows.append({**run, **result})
        invalid += result["status"] == "invalid"
        completed += result["status"] == "valid"

    rows = comparison_rows(rows, comparison_plan, out_dir=out_dir, digest=digest,
                           hardware_profile=hardware_profile)
    expected_pairs = expected_pairs_for_plan(protocol, comparison_plan or plans)
    comparisons = build_comparisons(
        rows, protocol=protocol, planned_runs=comparison_plan or plans, expected_pairs=expected_pairs,
    )
    manifest.write_json(out_dir / "analysis.json", {"completed": completed, "resumed": skipped,
                                                    "invalid": invalid, "comparisons": comparisons})
    print(f"Evidence analyzed: {completed} valid, {skipped} resumed, {invalid} invalid.")
    return int(bool(invalid))


def _parse_repeat_indices(spec: str, max_repeat: int) -> set[int]:
    selected: set[int] = set()
    for part in (spec or "").split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            lo_s, hi_s = tok.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi < lo or hi > max_repeat:
                raise ValueError(f"repeat index range {tok!r} out of 1..{max_repeat}")
            selected.update(range(lo, hi + 1))
        else:
            idx = int(tok)
            if idx < 1 or idx > max_repeat:
                raise ValueError(f"repeat index {idx} out of 1..{max_repeat}")
            selected.add(idx)
    if not selected:
        raise ValueError("empty --repeat-indices selection")
    return selected


def run_contract_preflight(protocol, runs, *, hardware_profile, config_path=None,
                           ssh_key=None, benign_ssh_key=None, require_benign_ssh_key=False,
                           check_remote_benign_key=False, runner=None):
    """Validate protocol, testbed config, RFC 2544/5180/6598 CIDRs, reflector /30s, and 10GbE readiness."""
    common_dir = manifest.ROOT / "experiments" / "testbed" / "common"
    node1_dir = manifest.ROOT / "experiments" / "testbed" / "node1"
    for p in (common_dir, node1_dir):
        if str(p) not in sys.path:
            sys.path.insert(0, str(p))
    import node1_util  # noqa: E402
    import reflector_lifecycle  # noqa: E402

    checks: dict[str, dict] = {}
    errors: list[str] = []

    hw_spec = protocol["hardware_profiles"][hardware_profile]
    search_rates = hw_spec.get("search_rates_pps") or []
    attack_pps = hw_spec.get("attack_pps")
    if not search_rates or not all(isinstance(r, int) and r > 0 for r in search_rates):
        errors.append(f"hardware_profile {hardware_profile!r} missing positive search_rates_pps")
    if not isinstance(attack_pps, int) or attack_pps <= 0:
        errors.append(f"hardware_profile {hardware_profile!r} missing positive attack_pps")
    checks["hardware_profile"] = {
        "name": hardware_profile,
        "search_rates_pps": list(search_rates),
        "attack_pps": attack_pps,
        "require_native_xdp": bool(hw_spec.get("require_native_xdp", False)),
        "combined_queues": hw_spec.get("combined_queues"),
        "xdp_tx_spare_queues": hw_spec.get("xdp_tx_spare_queues"),
        "nfq_queues": hw_spec.get("nfq_queues", "auto"),
        "tx_threads": hw_spec.get("tx_threads", 0),
    }

    cfg = live_exec.load_testbed_config(config_path, ssh_key=ssh_key, benign_ssh_key=benign_ssh_key)
    checks["interfaces"] = {
        "node1_if": cfg["node1_if"],
        "outside_if": cfg["outside_if"],
        "inside_if": cfg["inside_if"],
        "node3_if": cfg["node3_if"],
    }
    benign_key = Path(cfg.get("benign_ssh_key") or cfg["ssh_key"])
    benign_key_ok = benign_key.is_file()
    benign_key_location = "local" if benign_key_ok else "missing"
    if not benign_key_ok and (check_remote_benign_key or runner is not None):
        probe_runner = runner if runner is not None else live_exec.Runner()
        key_str = shlex.quote(str(benign_key))
        try:
            remote_chk = probe_runner.ssh(
                cfg["node1_ssh"],
                ["bash", "-lc", f"test -f {key_str} && test -r {key_str}"],
                timeout=10,
            )
            if remote_chk.returncode == 0:
                benign_key_ok = True
                benign_key_location = f"remote:{cfg['node1_ssh']}"
        except (OSError, subprocess.SubprocessError):
            benign_key_location = f"remote_unreachable:{cfg['node1_ssh']}"
    checks["benign_ssh_key"] = {
        "path": str(benign_key),
        "exists": benign_key_ok,
        "location": benign_key_location,
        "required": bool(require_benign_ssh_key),
    }
    if require_benign_ssh_key and not benign_key_ok:
        errors.append(
            f"LAPIS_BENIGN_SSH_KEY does not exist locally or on {cfg['node1_ssh']}: {benign_key}"
        )

    try:
        pairs = reflector_lifecycle.validate_reflector_ips(cfg["reflector_ips"])
        checks["reflector_subnets"] = {
            "ok": True,
            "reflectors": [{"ip": r_ip, "host_ip": h_ip, "cidr": str(net)} for r_ip, h_ip, net in pairs],
        }
    except ValueError as exc:
        errors.append(f"reflector /30 contract violation: {exc}")
        checks["reflector_subnets"] = {"ok": False, "error": str(exc)}

    dst_candidates = [
        cfg["vip_v4"], cfg["vip_v6"], cfg["benign_primary_v4"], cfg["benign_primary_v6"],
        cfg["gateway_inline"], cfg["gateway_host"], cfg["node2_inside_ip"], *cfg["reflector_ips"],
    ]
    try:
        node1_util.assert_lab_dst_ips(dst_candidates, allow_reflectors=True)
        checks["lab_cidrs"] = {"ok": True, "checked": len(dst_candidates)}
    except ValueError as exc:
        errors.append(f"lab destination CIDR contract violation: {exc}")
        checks["lab_cidrs"] = {"ok": False, "error": str(exc)}

    txgen_bin = traffic.resolve_txgen_binary()
    txgen_needed = hardware_profile in ("virtio_multi_queue", "bare_metal_multi_queue")
    checks["txgen"] = {
        "path": str(txgen_bin) if txgen_bin else None,
        "available": txgen_bin is not None,
        "recommended_for_profile": txgen_needed,
    }
    checks["planned_runs"] = {"total": len(runs), "ready": sum(r["status"] == "ready" for r in runs)}
    return {
        "ok": not errors,
        "hardware_profile": hardware_profile,
        "errors": errors,
        "checks": checks,
    }


def parser():
    cli = argparse.ArgumentParser(
        description=__doc__,
        epilog=(
            "Each evidence record uses the plan run_id, seed and engine, the measured git_head, "
            "hardware_profile, preflight.ok, ethtool_k keyed by node:interface, calibration, "
            "scenario observations, and measurement samples keyed by metric."
        ),
    )
    cli.add_argument("--profile", choices=("smoke", "core", "extended", "soak"), default="smoke")
    cli.add_argument("--groups", help="comma-separated scenario groups")
    cli.add_argument("--scenarios", help="comma-separated scenario IDs (e.g. S1.1,S1.3)")
    cli.add_argument("--engines", help="comma-separated engine names (e.g. none,nftables,lapis-two-tier-rule)")
    cli.add_argument("--repeats", type=int)
    cli.add_argument("--repeat-indices",
                     help="slice 1-based repeat indices from the full plan without changing run_id/seed (e.g. 1 or 2-5)")
    cli.add_argument("--seed", type=int, default=2026)
    cli.add_argument("--allow-supervised-engines", action="store_true")
    cli.add_argument("--finalist-wire-max", help="comma-separated finalists for the 600-second case")
    cli.add_argument("--soak-seconds", type=int)
    cli.add_argument("--in-domain-retrain", action="store_true")
    cli.add_argument("--in-domain-manifest", type=Path, help="labeled capture manifest for S8.1b")
    cli.add_argument("--ood-pcap-manifest", type=Path, help="external bidirectional OOD PCAP manifest for S8.2")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--run", action="store_true", help="evaluate archived evidence or execute live campaign")
    mode.add_argument("--validate-only", action="store_true")
    cli.add_argument("--live", action="store_true", help="execute live 3-VM/2-VM scenarios S1-S11 (requires --run)")
    cli.add_argument("--preflight", action="store_true",
                     help="validate protocol, config, RFC 2544/5180/6598 CIDRs, and reflector /30 contracts")
    cli.add_argument("--resume", action="store_true")
    cli.add_argument("--evidence-dir", type=Path, help="directory of recorded <run_id>.json files")
    cli.add_argument("--config", type=Path, default=live_exec.DEFAULT_CONFIG_PATH,
                     help="path to testbed config.env for --live execution")
    cli.add_argument("--hardware-profile", default="virtio_single_queue",
                     help="declared hardware profile for --live manifests")
    cli.add_argument("--ssh-user", default=None, help="SSH user for benign probes on node1")
    cli.add_argument("--ssh-key", type=Path, default=None, help="OOB management SSH key (legacy fallback)")
    cli.add_argument("--benign-ssh-key", type=Path, default=None,
                     help="SSH key on node1 for data-plane benign probes to node3 (default: LAPIS_BENIGN_SSH_KEY)")
    cli.add_argument("--out-dir", type=Path,
                     default=manifest.ROOT / "experiments/results/campaign")
    return cli


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    if args.resume and not args.run:
        cli.error("--resume requires --run")
    if args.live and not args.run:
        cli.error("--live requires --run")
    if args.run and not args.live and (args.evidence_dir is None or not args.evidence_dir.is_dir()):
        cli.error("--run requires --live or an existing --evidence-dir")
    try:
        protocol = manifest.load_protocol()
        if args.validate_only:
            print(f"Protocol valid: {len(protocol['engines'])} configurations, "
                  f"{len(manifest.GROUPS)} groups, {len(protocol['profiles'])} profiles.")
            return 0
        if args.hardware_profile not in protocol["hardware_profiles"]:
            cli.error(f"unknown --hardware-profile {args.hardware_profile!r}")
        repeats = protocol["profiles"][args.profile]["repeats"] if args.repeats is None else args.repeats
        full_plan = scenarios.build_plan(
            protocol, args.profile, groups=None if args.resume else (args.groups.split(",") if args.groups else None),
            repeats=repeats, seed=args.seed, allow_supervised_engines=args.allow_supervised_engines,
            finalist_engines=args.finalist_wire_max.split(",") if args.finalist_wire_max else (),
            soak_seconds=args.soak_seconds, in_domain_retrain=args.in_domain_retrain,
            hardware_profile=args.hardware_profile,
        )
        runs = list(full_plan)
        if args.groups:
            wanted_groups = {g.strip() for g in args.groups.split(",") if g.strip()}
            unknown_groups = sorted(wanted_groups - set(manifest.GROUPS))
            if unknown_groups:
                raise ValueError(f"unknown scenario group: {unknown_groups}")
            runs = [r for r in runs if r["group"] in wanted_groups]
            if not runs:
                raise ValueError("profile and group selection has no scheduled runs")
        if args.scenarios:
            wanted_scenarios = {s.strip() for s in args.scenarios.split(",") if s.strip()}
            unknown = sorted(wanted_scenarios - set(protocol["scenarios"]))
            if unknown:
                raise ValueError(f"unknown scenarios: {unknown}")
            runs = [r for r in runs if r["scenario"] in wanted_scenarios]
        if args.engines:
            wanted_engines = {e.strip() for e in args.engines.split(",") if e.strip()}
            unknown_engines = sorted(wanted_engines - set(protocol["engines"]))
            if unknown_engines:
                raise ValueError(f"unknown engines: {unknown_engines}")
            runs = [r for r in runs if r["engine"] in wanted_engines]
            if not runs:
                raise ValueError("profile and engine selection has no scheduled runs")
        sliced = bool(args.repeat_indices or args.scenarios or args.engines or (args.groups and args.resume))
        comparison_plan = full_plan if sliced else None
        if args.repeat_indices:
            max_rep = max((r["repeat"] for r in runs), default=repeats)
            wanted_reps = _parse_repeat_indices(args.repeat_indices, max(max_rep, repeats))
            runs = [r for r in runs if r["repeat"] in wanted_reps]
        budget = scenarios.plan_budget(protocol, args.profile, runs, repeats)
        plan = {"profile": args.profile, "seed": args.seed, "repeats": repeats,
                "hardware_profile": args.hardware_profile,
                "hardware_profile_spec": protocol["hardware_profiles"][args.hardware_profile], **budget,
                "binaries": {binary: str(resolve_binary(binary)) for binary in ("lapis_run", "lapisctl")},
                "runs": runs}
        preflight_report = None
        if args.preflight:
            preflight_report = run_contract_preflight(
                protocol, runs, hardware_profile=args.hardware_profile, config_path=args.config,
                ssh_key=args.ssh_key, benign_ssh_key=args.benign_ssh_key,
                require_benign_ssh_key=bool(args.live),
                check_remote_benign_key=bool(args.live),
            )
            plan["preflight"] = preflight_report
            if not preflight_report["ok"]:
                print(json.dumps(preflight_report, indent=2), file=sys.stderr)
                return 1
        if args.run:
            if args.live:
                import signal

                def _sigterm_to_exit(signum, _frame):
                    raise SystemExit(128 + int(signum))

                signal.signal(signal.SIGTERM, _sigterm_to_exit)
                if hasattr(signal, "SIGHUP"):
                    signal.signal(signal.SIGHUP, _sigterm_to_exit)
            if args.live and any(run["scenario"] == "S8.1b" for run in runs) and not args.in_domain_manifest:
                cli.error("--in-domain-manifest is required to execute S8.1b")
            with manifest.testbed_lock(out_dir=args.out_dir):
                manifest.write_json(args.out_dir / "plan.json", plan)
                if args.live:
                    return live_exec.run_live_campaign(
                        protocol, runs,
                        out_dir=args.out_dir,
                        resume=args.resume,
                        config_path=args.config,
                        hardware_profile=args.hardware_profile,
                        ssh_user=args.ssh_user,
                        ssh_key=args.ssh_key,
                        benign_ssh_key=args.benign_ssh_key,
                        evidence_dir=args.evidence_dir,
                        in_domain_manifest=args.in_domain_manifest,
                        ood_pcap_manifest=args.ood_pcap_manifest,
                        comparison_plan=comparison_plan,
                    )
                return run_evidence(protocol, runs, evidence_dir=args.evidence_dir,
                                    out_dir=args.out_dir, resume=args.resume,
                                    cfg=live_exec.load_testbed_config(args.config),
                                    comparison_plan=comparison_plan, hardware_profile=args.hardware_profile)
        manifest.write_json(args.out_dir / "plan.json", plan)
    except BlockingIOError as exc:
        print(f"Campaign invalid: testbed lock contested ({exc}).", file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Campaign error: {exc}", file=sys.stderr)
        return 1

    name = protocol["profiles"][args.profile]["name"]
    if "reference_budget_hours" in budget:
        duration = f"~{budget['reference_budget_hours']:.1f} hr reference budget"
    else:
        divisor, unit = (60, "min") if args.profile in {"smoke", "soak"} else (3600, "hr")
        duration = f"~{budget['scheduled_seconds'] / divisor:.1f} {unit} scheduled"
    counts = ", ".join(f"{count} {status}" for status, count in sorted(budget["status_counts"].items()))
    print(f"Profile {name} ({args.profile}): {len(runs)} runs, {duration} ({counts}).")
    sustain = sorted({run["schedule"]["sustain_s"] for run in runs
                      if run["variant"].startswith("wire_max")})
    if sustain:
        print("S1.3 Extended Wire-Max sustain: " + ", ".join(f"{period}s" for period in sustain) + ".")
    if "full_matrix_budget_hours_range" in budget:
        low, high = budget["full_matrix_budget_hours_range"]
        print(f"Full Extended matrix reference budget: ~{low}–{high} hr.")
    if preflight_report is not None:
        print(f"Preflight OK ({args.hardware_profile}): "
              f"reflectors={len(preflight_report['checks']['reflector_subnets']['reflectors'])}, "
              f"txgen={'ready' if preflight_report['checks']['txgen']['available'] else 'python-fallback'}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

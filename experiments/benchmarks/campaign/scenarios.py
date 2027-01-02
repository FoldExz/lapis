"""Expand the campaign matrix and analyze recorded scenario measurements."""

from __future__ import annotations

import hashlib
import random
from collections import Counter

from . import metrics as metrics
from .manifest import GROUPS, capability_contract, engine_contract, require

# Each evidence file stores the raw samples under these measurement names.
MEASUREMENTS = {
    "packet": metrics.packet_reconciliation,
    "security": metrics.security_rates,
    "security_timing": metrics.security_timing,
    "breaking_point": metrics.breaking_point,
    "callbacks": metrics.daemon_callbacks,
    "xdp_processing": metrics.xdp_processing,
    "iperf": metrics.iperf_metrics,
    "classification": metrics.classification_levels,
    "macro_drift": metrics.macro_drift,
    "micro_drift": metrics.micro_drift,
    "process": metrics.process_resources,
    "map": metrics.map_health,
    "oob": metrics.oob_latency,
}
GROUP_MEASUREMENTS = {
    "S1": {"packet", "security", "service_latency"},
    "S2": {"packet", "security", "security_timing"},
    "S3": {"packet", "security", "security_timing"},
    "S4": {"packet", "security"},
    "S5": {"packet", "security"},
    "S6": {"packet", "service_latency"},
    "S7": {"security", "classification"},
    "S8": {"classification"},
    "S9": {"packet", "security", "oob"},
    "S10": {"packet", "security", "oob"},
    "S11": {"security", "callbacks", "process", "map", "oob"},
}
# The measurement scope is different for these standalone cases.
CASE_MEASUREMENTS = {
    "S1.1": {"packet", "security", "service_latency", "iperf"},
    "S1.2": {"rate_search", "service_latency"},
    "S1.3": {"packet", "security", "breaking_point"},
    "S8.3": {"classification", "macro_drift"},
}
FRAME_SWEEP_RATES = (25000, 50000, 100000)


def profile_search_rates(protocol, hardware_profile="virtio_single_queue"):
    hw = protocol.get("hardware_profiles", {}).get(hardware_profile or "virtio_single_queue", {})
    rates = hw.get("search_rates_pps")
    if rates:
        return tuple(int(r) for r in rates)
    return FRAME_SWEEP_RATES


def frame_sweep_trial_seconds(spec, families, profile, sustain_s, *, rates=None):
    active_rates = tuple(rates) if rates else FRAME_SWEEP_RATES
    trials = len(active_rates) * sum(len(spec["frames"][family]) for family in families)
    minimum = 2 if profile == "smoke" else 60
    return max(minimum, -(-sustain_s // trials)), trials


def family_stratum(run_or_family_status):
    """Canonical eligibility stratum: 'ipv4', 'ipv6', 'dual_stack', or 'none' (S01)."""
    if isinstance(run_or_family_status, dict) and "family_status" in run_or_family_status:
        supported = set(supported_families(run_or_family_status))
    elif isinstance(run_or_family_status, dict):
        supported = {fam for fam, st in run_or_family_status.items() if st == "supported"}
    else:
        supported = set(run_or_family_status)
    if supported == {"ipv4", "ipv6"}:
        return "dual_stack"
    if supported == {"ipv4"}:
        return "ipv4"
    if supported == {"ipv6"}:
        return "ipv6"
    return "none"


def workload_fingerprint(*, scenario, variant, family, seed, target_pps, schedule,
                         cooldown_s=None, quiescence_thresholds=None):
    """Deterministic SHA-256 fingerprint over planned workload, schedule, cooldown, and quiescence parameters (S03)."""
    base = (scenario, variant, family, int(seed), target_pps, sorted((schedule or {}).items()))
    if cooldown_s is not None or quiescence_thresholds is not None:
        q_norm = (
            sorted((str(k), v) for k, v in quiescence_thresholds.items())
            if isinstance(quiescence_thresholds, dict)
            else quiescence_thresholds
        )
        payload = repr((*base, None if cooldown_s is None else float(cooldown_s), q_norm))
    else:
        payload = repr(base)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def shared_seed(*keys):
    return int.from_bytes(hashlib.sha256(repr(keys).encode()).digest()[:8], "big")


def cases(protocol, profile_name, selected_groups, repeats, *, finalist_engines, in_domain_retrain):
    profile = protocol["profiles"][profile_name]
    if profile_name == "smoke":
        for row in profile["runs"]:
            yield row["scenario"], row["variant"], [row["engine"]], row["schedule"], repeats
        return
    if profile_name == "soak":
        yield profile["scenario"], "default", profile["engines"], "soak", repeats
        return
    for batch in profile["batches"]:
        count = repeats if batch["repeats"] == "paired" else batch["repeats"]
        for scenario in batch["scenarios"]:
            for variant in batch.get("variants", protocol["scenarios"][scenario]["variants"]):
                yield scenario, variant, batch.get("engines", list(protocol["engines"])), batch["schedule"], count
    if "S1" in selected_groups and finalist_engines:
        yield "S1.3", "wire_max_finalist", finalist_engines, "finalist_wire_max", repeats
    if "S8" in selected_groups and in_domain_retrain:
        _, supervised = engine_contract(protocol)
        yield "S8.1b", "default", sorted(e for e in supervised if e.startswith("lapis-macro-only-")), "offline", 1


def build_plan(protocol, profile_name, *, groups=None, repeats=None, seed=2026,
               allow_supervised_engines=False, finalist_engines=(), soak_seconds=None,
               in_domain_retrain=False, hardware_profile=None):
    selected_groups = tuple(groups) if groups is not None else GROUPS
    require(selected_groups and set(selected_groups).issubset(GROUPS), "unknown scenario group")
    profile = protocol["profiles"][profile_name]
    repeats = profile["repeats"] if repeats is None else repeats
    require(type(repeats) is int and repeats >= 1, "repeats must be a positive integer")
    if profile_name in {"core", "extended"}:
        require(repeats >= protocol["statistics"]["minimum_paired_repeats"],
                f"confirmatory profiles require at least {protocol['statistics']['minimum_paired_repeats']} pairs")
    if finalist_engines:
        require(profile_name in {"core", "extended"} and
                set(finalist_engines).issubset(protocol["engines"]) and
                len(set(finalist_engines)) == len(finalist_engines), "invalid Wire-Max finalists")
    if in_domain_retrain:
        require(profile_name in {"core", "extended"}, "S8.1b requires core or extended")
    if soak_seconds is not None:
        minimum, maximum = protocol["profiles"]["soak"]["release_s"]
        require(profile_name == "soak" and
                (soak_seconds == profile["nightly_s"] or minimum <= soak_seconds <= maximum),
                "soak must be 30 minutes or 4–24 hours")
    capabilities = capability_contract(protocol)
    tracks, supervised = engine_contract(protocol)
    grouped = {}
    for scenario, variant, engines, schedule, count in cases(
        protocol, profile_name, selected_groups, repeats, finalist_engines=finalist_engines,
        in_domain_retrain=in_domain_retrain,
    ):
        group = scenario.split(".")[0]
        if group not in selected_groups:
            continue
        for index in range(1, count + 1):
            grouped.setdefault((scenario, variant, index, schedule), []).extend(engines)
    require(grouped, "profile and group selection has no scheduled runs")

    rows = []
    # Interleave all competing engines for a case before advancing to the next pair.
    for (scenario, variant, index, schedule), engines in grouped.items():
        pair_seed = shared_seed(seed, scenario, variant, index)
        block_id = f"{profile_name}:{scenario}:{variant}:r{index}:{pair_seed:016x}"
        engines = sorted(engines)
        random.Random(pair_seed).shuffle(engines)
        spec = protocol["scenarios"][scenario]
        timing = dict(protocol["schedules"][schedule])
        if soak_seconds is not None:
            timing["sustain_s"] = soak_seconds
        for block_order, engine in enumerate(engines):
            flags = capabilities.get(engine, dict.fromkeys(("inline", "host", "ipv4", "ipv6"), True))
            family_status = {
                family: "supported" if flags[family] and flags.get(spec["topology"], True) else "unsupported"
                for family in spec["families"]
            }
            if spec["topology"] == "offline" and engine in capabilities:
                family_status = dict.fromkeys(family_status, "unsupported")
            status = "ready"
            if "supported" not in family_status.values():
                status = "unsupported"
            elif engine in supervised and not allow_supervised_engines:
                status = "opt_in_required"
            engine_timing = dict(timing)
            if scenario == "S1.2" and status != "unsupported":
                families = [family for family, support in family_status.items() if support == "supported"]
                rates = profile_search_rates(protocol, hardware_profile) if hardware_profile else FRAME_SWEEP_RATES
                trial_s, trials = frame_sweep_trial_seconds(spec, families, profile_name, timing["sustain_s"], rates=rates)
                engine_timing["sustain_s"] = trial_s * trials
            labels = spec.get("supervised_labels", {})
            macro = protocol["engines"][engine].get("macro_engine")
            fam_stratum = family_stratum(family_status)
            if scenario == "S1.3" and variant.startswith("wire_max"):
                hw_wm = (
                    (protocol.get("hardware_profiles") or {}).get(hardware_profile, {}).get("wire_max_pps")
                    if hardware_profile else None
                )
                target_pps = int(hw_wm) if hw_wm is not None else protocol["wire_max"]["target_pps"]
            else:
                target_pps = None
            run = {
                "run_id": f"{scenario}-{shared_seed(profile_name, pair_seed, engine, schedule, soak_seconds):016x}",
                "profile": profile_name, "scenario": scenario, "group": scenario.split(".")[0],
                "variant": variant, "engine": engine, "track": tracks.get(engine, "comparator"),
                "topology": spec["topology"], "family_status": family_status,
                "family": fam_stratum, "status": status,
                "repeat": index, "seed": pair_seed,
                "block_id": block_id, "block_order": block_order,
                "workload_fingerprint": workload_fingerprint(
                    scenario=scenario, variant=variant, family=fam_stratum,
                    seed=pair_seed, target_pps=target_pps, schedule=engine_timing,
                ),
                "schedule": engine_timing,
                "allow_supervised_engines": allow_supervised_engines,
                "requires_supervised_engines": engine in supervised,
            }
            if macro in labels:
                run["model_evaluation"] = labels[macro]
            if target_pps is not None:
                run["target_pps"] = target_pps
            rows.append(run)
    return rows


def plan_budget(protocol, profile_name, runs, repeats):
    result = {
        "status_counts": dict(Counter(row["status"] for row in runs)),
        "scheduled_seconds": sum(sum(row["schedule"].values()) for row in runs
                                 if row["status"] != "unsupported"),
    }
    if profile_name == "core":
        result["reference_budget_hours"] = round(result["scheduled_seconds"] / 3600, 1)
        result["eligible_scheduled_seconds"] = sum(
            sum(run["schedule"].values()) for run in runs if run["status"] == "ready"
        )
    elif profile_name == "extended":
        result["full_matrix_budget_hours_range"] = protocol["profiles"]["extended"]["budget_hours"]
    return result


def evaluate_measurements(protocol, run, evidence):
    scenario = run["scenario"]
    raw = evidence["measurements"]
    required = CASE_MEASUREMENTS.get(scenario, GROUP_MEASUREMENTS[run["group"]])
    if run["group"] == "S7" and not run["engine"].startswith("lapis-"):
        required = required - {"classification"}
    if scenario == "S8.3" and run["engine"].startswith("lapis-two-tier-"):
        required = required | {"micro_drift"}
    require(required <= raw.keys(), f"missing measurements: {sorted(required - raw.keys())}")
    require(raw.keys() <= MEASUREMENTS.keys() | {"cpu", "rate_search", "service_latency"}, "unknown measurement")
    spec = protocol["scenarios"][scenario]
    observations = evidence.get("observations", {})
    if scenario == "S4.4":
        require(observations.get("gro") is True, "S4.4 requires GRO-enabled observation")
        if run["engine"].startswith("lapis-"):
            require(observations.get("acl_path") == spec["acl_path"]
                    and observations.get("non_linear_frames", 0) > 0, "non-linear ACL evidence is required")
            gro_on = observations.get("gro_on_pass")
            if isinstance(gro_on, dict) and isinstance(gro_on.get("families"), dict):
                max_oversized = max(
                    (int(fam_data.get("oversized_skb_samples", 0) or 0)
                     for fam_data in gro_on["families"].values() if isinstance(fam_data, dict)),
                    default=0,
                )
                require(max_oversized > 0, "S4.4 gro_on_pass observed zero oversized_skb_samples (GRO inactive)")
        else:
            supported = {family for family, status in run["family_status"].items() if status == "supported"}
            for pass_key in ("gro_off_pass", "gro_on_pass"):
                phase = observations.get(pass_key)
                require(isinstance(phase, dict) and isinstance(phase.get("families"), dict)
                        and supported <= phase["families"].keys(),
                        f"S4.4 comparator missing {pass_key} coverage")
                for fam in supported:
                    sample = phase["families"][fam]
                    require(int(sample.get("sent_bytes", 0)) > 0 and int(sample.get("received_bytes", 0)) > 0,
                            f"S4.4 comparator reported no delivered bytes in {pass_key}/{fam}")
    if scenario == "S6.1" and run["engine"].startswith("lapis-"):
        hits = observations.get("rule_hit_deltas", {})
        post_hits = observations.get("post_stage_hit_deltas", {})
        outcomes = observations.get("service_probe_outcomes", {})
        expected_seqs = {str(seq) for seq in range(10, 101, 10)}
        require(set(observations.get("actions", ())) == set(spec["actions"])
                and hits.keys() == outcomes.keys() == expected_seqs
                and all(type(n) is int and n > 0 for n in hits.values()), "missing per-rule ACL hit evidence")
        require(all(outcomes[seq] == result for seq, result in {
                    "10": "delivered", "20": "delivered", "30": "timeout", "40": "refused",
                    "60": "delivered", "70": "delivered", "80": "timeout", "90": "refused",
                }.items())
                and outcomes["50"] in {"timeout", "delivered"}
                and outcomes["100"] in {"timeout", "delivered"}
                and observations.get("redirect_verdict_delta", 0) >= (hits["50"] + hits["100"]),
                "ACL socket outcomes disagree with the tested policy")
        require(post_hits.get("110", 0) > 0 and post_hits.get("160", 0) > 0
                and post_hits.get("120", -1) == 0 and post_hits.get("170", -1) == 0,
                "S6.1 failed to causally discriminate permit-inspect vs permit-bypass at stage=post")
    if scenario == "S6.2" and (run["engine"].startswith("lapis-") or run["engine"] in {"nftables", "nftables-tuned"}):
        require(observations.get("loaded_rules") == int(run["variant"]), "running ACL policy differs from the planned scale")
    if scenario in {"S7.1", "S7.2"} and run["engine"].startswith("lapis-"):
        require(observations.get("verified_sources", 0) > 0, "missing verified source evidence")
        if run["engine"].startswith("lapis-two-tier-"):
            require(observations.get("population_observations", 0) >= spec["micro_readiness"]["observations"]
                    and observations.get("ml_ready") is True, "micro warm-up evidence is required")
    if scenario == "S8.2":
        require(observations.get("kernel_evidence") is True, "kernel evidence is required")
        scope = observations.get("evaluation_scope")
        if scope is not None:
            require(
                scope in {"synthetic_unseen_attacks", "cross_dataset_ood_pcap"},
                f"invalid S8.2 evaluation_scope: {scope!r}",
            )
            if scope == "cross_dataset_ood_pcap":
                require(
                    bool(observations.get("ood_manifest_sha256")),
                    "cross_dataset_ood_pcap requires digested external OOD PCAP manifest",
                )
    if scenario == "S8.1b":
        require(observations.get("model_evaluation") == "in_domain_retrained_offline"
                and observations.get("model_bundle_sha256"), "in-domain training evidence is required")
    if scenario == "S9.2":
        require(observations.get("topology") == "host-2vm", "host topology evidence is required")
        if (run["engine"].startswith("lapis-") and run.get("variant") == "H2_H3"
                and "sk_established_cnt_delta" in observations):
            require(int(observations.get("sk_established_cnt_delta") or 0) > 0,
                    "S9.2 H2_H3 requires positive sock_ops sk_established_cnt_delta")
    result = {}
    if scenario == "S4.4":
        if run["engine"].startswith("lapis-"):
            compared = observations.get("comparable_acl_frames")
            mismatches = observations.get("acl_verdict_mismatches")
            require(compared is not None and mismatches is not None, "missing paired linear and non-linear ACL verdicts")
            require(type(compared) is int and type(mismatches) is int and 0 <= mismatches <= compared
                    and compared >= observations["non_linear_frames"], "invalid ACL parity counts")
            result["acl_parity"] = {
                "non_linear_frames": observations["non_linear_frames"],
                "comparable_acl_frames": compared, "mismatches": mismatches,
                "identical_verdicts": mismatches == 0,
            }
        else:
            supported = sorted(family for family, status in run["family_status"].items() if status == "supported")
            result["gro_delivery_parity"] = {
                "families": supported,
                "gro_off_received_bytes": {
                    fam: int(observations["gro_off_pass"]["families"][fam]["received_bytes"]) for fam in supported
                },
                "gro_on_received_bytes": {
                    fam: int(observations["gro_on_pass"]["families"][fam]["received_bytes"]) for fam in supported
                },
                "delivered_both_passes": True,
            }
    if scenario == "S10":
        recovery = observations["link_adoption_recovery_s"]
        lost = observations["lost_active_rules"]
        spike = observations["benign_drop_spike"]
        require(recovery >= 0 and type(lost) is int and lost >= 0 and type(spike) is bool,
                "invalid link adoption evidence")
        result["adoption"] = {"recovery_s": recovery, "lost_active_rules": lost, "benign_drop_spike": spike,
                              "meets_target": recovery < 5 and lost == 0 and not spike}
    for key, arguments in raw.items():
        if key == "rate_search":
            supported = {family for family, status in run["family_status"].items()
                         if status == "supported"}
            require(arguments.keys() == supported, "frame search coverage differs from the plan")
            result[key] = {}
            for family, searches in arguments.items():
                require(searches.keys() == {str(size) for size in spec["frames"][family]},
                        f"incomplete frame-size sweep for {family}")
                result[key][family] = {
                    size: metrics.observed_rate_limits(samples) for size, samples in searches.items()
                }
        elif key == "service_latency":
            def _has_latency_data(entry):
                if isinstance(entry, dict):
                    return bool(entry.get("samples_ms") or entry.get("censored_latency_ms") or (entry.get("attempted") or 0) > 0)
                return bool(entry)

            require(isinstance(arguments, dict) and bool(arguments)
                    and any(_has_latency_data(samples) for samples in arguments.values()),
                    "empty service latency measurements")
            result[key] = {
                service: metrics.latency_summary(samples) for service, samples in arguments.items()
            }
        elif key == "cpu":
            result[key] = {
                node: metrics.cpu_utilization(
                    metrics.parse_proc_stat(pair["before"]),
                    metrics.parse_proc_stat(pair["after"]),
                    seconds=pair.get("seconds"),
                )
                for node, pair in arguments.items()
            }
        else:
            if key == "security":
                require(arguments["pure_benign"][1] > 0 or arguments["cgnat_benign"][1] > 0,
                        "empty benign security measurements")
            elif key == "classification":
                require(len(arguments["macro_epoch"]["labels"]) > 0,
                        "empty macro classification observations")
            elif key == "macro_drift":
                sample_count = (
                    len(arguments["samples"]) if "samples" in arguments and arguments["samples"] is not None
                    else len(arguments.get("baseline") or ())
                )
                require(sample_count >= 2,
                        "insufficient macro_drift baseline samples")
            elif key == "micro_drift":
                require(len(arguments["samples"]) > 0,
                        "empty micro_drift samples")
            computed = MEASUREMENTS[key](**arguments)
            if key == "callbacks":
                require(computed["samples"] > 0, "missing daemon cb_ns telemetry samples")
            elif key == "macro_drift" and scenario == "S8.3" and arguments.get("samples") is not None:
                require(
                    bool(computed.get("any_initialized")) and int(computed.get("eval_delta", 0)) > 0,
                    "S8.3 macro_drift vacuous target_class (never initialized or eval_delta == 0)",
                )
            result[key] = computed
    return result


def supported_families(run):
    """Return ordered list of IP families supported for this planned run."""
    return [family for family, status in run["family_status"].items() if status == "supported"]


def scenario_execution_spec(protocol, run):
    """Describe the concrete live execution routing for any planned S1-S11 run."""
    scenario = run["scenario"]
    group = run["group"]
    spec = protocol["scenarios"][scenario]
    families = supported_families(run)
    topology = run["topology"]
    setup_mode = "host-2vm" if topology == "host" else ("inline-3vm" if topology == "inline" else None)
    return {
        "scenario": scenario,
        "group": group,
        "variant": run["variant"],
        "engine": run["engine"],
        "topology": topology,
        "setup_mode": setup_mode,
        "families": families,
        "schedule": dict(run["schedule"]),
        "spec": spec,
        "required_measurements": sorted(CASE_MEASUREMENTS.get(scenario, GROUP_MEASUREMENTS[group])),
    }

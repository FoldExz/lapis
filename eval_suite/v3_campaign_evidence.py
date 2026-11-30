#!/usr/bin/env python3
"""Validate recorded 600-second runs and report paired deltas without sending traffic."""

import argparse
import hashlib
import json
import math
import random
import re
import sys
from bisect import bisect_left
from collections import Counter
from pathlib import Path
from statistics import mean, stdev

try:
    from .audit_multi_attack_archive import audit_run, json_lines
    from .v3_shadow_evidence import ARMS, NS, load_pilot_identity, summarize
except ImportError:  # Direct CLI invocation.
    from audit_multi_attack_archive import audit_run, json_lines
    from v3_shadow_evidence import ARMS, NS, load_pilot_identity, summarize

BASELINES = {"none", "nftables", "suricata", "snort3"}
CLASSES = ("arp", "icmp", "tcp", "udp", "dns")
PHASES = ("warmup", "sustain", "recovery")
COUNTERS = ("forwarded_packets", "forwarded_bytes", "nic_rx_drops", "softnet_drops", "softnet_squeezes")
CPU = ("n2_cpu_pct", "n2_softirq_pct", "n3_cpu_pct")
FROZEN = ("collector", "generator", "service_config", "source")
PLAN_SCHEMA = "lapis-v3-campaign-v2"
DIAGNOSTIC_SCHEMA = "lapis-v3-diagnostic-v2"
DIAGNOSTIC_SUSTAIN_RANGE = (10, 120)
NATIVE_FILES = ("collection.json", "commands.jsonl", "links-active.json", "links-end-active.json",
                "ingress.log", "reverse.log", "forwarded.log", "ingress.pcap", "reverse.pcap",
                "forwarded.pcap", "node2-counters.jsonl", "node3-cpu.jsonl", "transactions-node1.jsonl",
                "node2-addresses-before.json",
                "node2-addresses-after.json")

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from eval_suite.v3_capture_evidence import counter_report, local_ipv4, packet_totals, validate_native_bundle
from scripts.export_bundle_bank import load_v3_shadow


def read(path):
    return json.loads(path.read_text())


def lines(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if line.strip()]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(base, spec):
    path = base / spec["path"]
    if spec["sha256"] != digest(path):
        raise ValueError(f"{path}: artifact SHA-256 differs")
    return path


def integer(value):
    if type(value) is not int or value < 0:
        raise ValueError("expected a nonnegative integer counter or timestamp")
    return value


def fraction(value, upper=1):
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= upper:
        raise ValueError(f"expected a finite value between 0 and {upper}")
    return value


def schedule(seeds, order_seed, arms=None):
    rng = random.Random(order_seed)
    order = []
    pool = sorted(arms) if arms is not None else sorted(set(ARMS) | BASELINES)
    for seed in seeds:
        selected = list(pool)
        rng.shuffle(selected)
        order.extend((seed, arm) for arm in selected)
    return order


def samples_report(path, boundaries, max_sample_ns):
    rows = lines(path)
    if not rows or rows[0]["start_ns"] != boundaries[0] or rows[-1]["end_ns"] != boundaries[-1]:
        raise ValueError("sample stream does not cover all phases")
    pending = iter(rows)
    results = {}
    cursor = boundaries[0]
    for phase, stop in zip(PHASES, boundaries[1:]):
        counts = Counter()
        cpu_ns = Counter()
        start = cursor
        quiet_ns = longest_quiet_ns = 0
        while cursor < stop:
            row = next(pending, None)
            if row is None:
                raise ValueError(f"{phase}: missing samples")
            end = integer(row["end_ns"])
            if (integer(row["start_ns"]) != cursor or not cursor < end <= min(stop, cursor + max_sample_ns)
                    or integer(row["observations_lost"]) or integer(row["counter_resets"])):
                raise ValueError(f"{phase}: sample gap, phase overlap, loss or reset")
            arriving = 0
            for cls in CLASSES:
                for metric in ("packets", "bytes"):
                    counts[f"offered_{cls}_{metric}"] += integer(row["arrival"][cls][metric])
                arriving += row["arrival"][cls]["packets"]
            quiet_ns = 0 if arriving else quiet_ns + end - cursor
            longest_quiet_ns = max(longest_quiet_ns, quiet_ns)
            for metric in COUNTERS:
                counts[metric] += integer(row[metric])
            for metric in CPU:
                cpu_ns[metric] += fraction(row[metric], 100) * (end - cursor)
            cursor = end
        results[phase] = dict(counts, **{k: cpu_ns[k] / (stop - start) for k in CPU},
                              no_arrival_buckets_max_ns=longest_quiet_ns)
    if next(pending, None) is not None:
        raise ValueError("extra samples after recovery")
    return results


def transactions_report(path, boundaries, services, expected, max_gap_ns):
    observed = {(phase, service): [] for phase in PHASES for service in services}
    dispatched = {(phase, service): [] for phase in PHASES for service in services}
    delivered = Counter()
    ids = set()

    def phase_at(stamp):
        return next((p for p, lo, hi in zip(PHASES, boundaries, boundaries[1:]) if lo <= stamp < hi), None)

    for row in lines(path):
        identity = row["id"]
        start, end = integer(row["scheduled_ns"]), integer(row["end_ns"])
        phase = phase_at(start)
        if (not identity or identity in ids or phase is None or start > end
                or row["service"] not in services or row["outcome"] not in ("success", "failure", "missed")):
            raise ValueError("invalid, duplicate or unplaced transaction")
        ids.add(identity)
        size, latency = integer(row["response_bytes"]), integer(row["latency_ns"])
        if row["outcome"] != "missed":
            dispatch = integer(row["start_ns"])
            if not start <= dispatch <= end or latency > end - dispatch:
                raise ValueError("invalid transaction dispatch or latency")
            dispatch_phase = phase_at(dispatch)
            if dispatch_phase is not None:
                dispatched[dispatch_phase, row["service"]].append(dispatch)
        elif row["start_ns"] is not None or size or latency:
            raise ValueError("missed transaction contains dispatch, response or latency")
        observed[phase, row["service"]].append((start, end, row["outcome"], latency))
        if row["outcome"] == "success":
            completed = phase_at(end)
            delivered[completed, row["service"]] += size
    results = {phase: {} for phase in PHASES}
    for (phase, service), rows in observed.items():
        phase_index = PHASES.index(phase)
        duration = (boundaries[phase_index + 1] - boundaries[phase_index]) / NS
        if len(rows) != integer(expected[phase][service]) or not rows:
            raise ValueError(f"{phase}/{service}: incomplete transaction accounting")
        phase_start, phase_end = boundaries[phase_index:phase_index + 2]
        scheduled = [phase_start, *sorted(start for start, _, _, _ in rows), phase_end]
        attempted = [phase_start, *sorted(dispatched[phase, service]), phase_end]
        scheduled_gap = max(b - a for a, b in zip(scheduled, scheduled[1:]))
        attempted_gap = max(b - a for a, b in zip(attempted, attempted[1:]))
        if max(scheduled_gap, attempted_gap) > max_gap_ns[service]:
            raise ValueError(f"{phase}/{service}: service observation gap exceeds frozen limit")
        success = [(end, latency) for _, end, outcome, latency in rows if outcome == "success"]
        latencies = sorted(latency / 1e6 for _, latency in success)
        first = min((end for end, _ in success if end < boundaries[phase_index + 1]), default=None)
        results[phase][service] = {
            "scheduled": len(rows), "success": len(success), "success_rate": len(success) / len(rows),
            "missed": sum(outcome == "missed" for _, _, outcome, _ in rows),
            "max_scheduled_gap_ns": scheduled_gap, "max_attempted_gap_ns": attempted_gap,
            "goodput_bytes_s": delivered[phase, service] / duration,
            "p95_ms": latencies[math.ceil(0.95 * len(latencies)) - 1] if latencies else None,
            "p99_ms": latencies[math.ceil(0.99 * len(latencies)) - 1] if latencies else None,
            "first_success_s": (first - boundaries[phase_index]) / NS if first is not None else None,
        }
    return results


def cpu_usage(before, after):
    if len(before) != 8 or len(after) != 8:
        raise ValueError("missing raw /proc/stat CPU fields")
    delta = [integer(b) - integer(a) for a, b in zip(before, after)]
    total = sum(delta)
    if min(delta) < 0 or total <= 0:
        raise ValueError("raw CPU counter reset or non-progress")
    return 100 * (total - delta[3] - delta[4]) / total, 100 * delta[6] / total


def raw_transactions(raw_path, sample_path, clock, boundaries):
    recorded = lines(raw_path)
    normalized = lines(sample_path)
    if len(recorded) != len(normalized):
        raise ValueError("raw transaction observations missing")
    offset, bound = clock["offset_ns"], clock["bound_ns"]
    for source, row in zip(recorded, normalized):
        for key in ("scheduled_ns", "start_ns", "end_ns"):
            if key == "start_ns" and row["outcome"] == "missed":
                continue
            if integer(source[key]) - offset != row[key]:
                raise ValueError("normalized transaction clock differs from raw Node 1 log")
        if any(source[k] != row[k] for k in ("id", "service", "outcome", "response_bytes")):
            raise ValueError("normalized transaction differs from raw Node 1 log")
        if row["outcome"] != "missed" and source["latency_ns"] != row["latency_ns"]:
            raise ValueError("normalized latency differs from raw Node 1 log")
        if any(abs(row["scheduled_ns"] - boundary) <= bound for boundary in boundaries):
            raise ValueError("transaction schedule is ambiguous at a phase boundary")


def native_run_evidence(path, spec, plan, arm, boundaries, samples, sample_path, transactions_path):
    root = path.parent / spec["directory"]
    if set(spec["sha256"]) != set(NATIVE_FILES) or any(digest(root / name) != h for name, h in spec["sha256"].items()):
        raise ValueError("missing or mismatched raw capture artifacts")
    scope = plan["capture_scope"]
    interfaces = [(item["ifname"], item["ifindex"]) for item in scope["interfaces"]]
    function = "lapis_in" if arm in ARMS else "xdp_pass"
    raw = validate_native_bundle(root, interfaces, boundaries[0], boundaries[-1], function,
                                 qualification=True, clock_contract=plan["clock_contract"])
    if arm in BASELINES and read(root / "collection.json").get("probe_object_sha256") != plan["frozen"]["capture_pass_object"]["sha256"]:
        raise ValueError("baseline capture object differs from the frozen XDP pass-through object")
    if any(clock["bound_ns"] > plan["max_clock_bound_ns"] for clock in raw["clocks"].values()):
        raise ValueError("raw clock bound exceeds the frozen limit")
    local = local_ipv4(read(root / "node2-addresses-before.json"))
    if not local or local != local_ipv4(read(root / "node2-addresses-after.json")):
        raise ValueError("node2 local delivery filter addresses changed")
    measured = packet_totals(root, raw, boundaries, scope, local, CLASSES)
    if measured["excluded"]["ingress_unclassified"] or measured["excluded"]["forwarded_unclassified"]:
        raise ValueError("capture has unclassified protocol frames within the measured phases")
    for i, phase in enumerate(PHASES):
        scope_fields = [key for key in samples[phase] if key.startswith(("offered_", "forwarded_"))]
        if any(measured["totals"][i][key] != samples[phase][key] for key in scope_fields):
            raise ValueError(f"{phase}: normalized arrival or forwarding differs from raw PCAP")
    records = lines(root / "node2-counters.jsonl")
    counters = counter_report(records, [name for name, _ in interfaces])
    normalized = lines(sample_path)
    if len(normalized) != len(counters):
        raise ValueError("counter observations missing from normalized samples")
    points = [(r["start_ns"] + r["end_ns"]) // 2 for r in records]
    node3 = raw["clocks"]["node3"]
    cpu3 = []
    for start, end, stat in lines(root / "node3-cpu.jsonl"):
        stamp = (integer(start) + integer(end)) // 2 - node3["offset_ns"]
        if start > end or cpu3 and cpu3[-1][0] >= stamp:
            raise ValueError("raw Node 3 CPU timestamps are out of order")
        cpu3.append((stamp, (end - start + 1) // 2, stat))
    if not cpu3:
        raise ValueError("missing raw Node 3 CPU samples")
    ticks = [r[0] for r in cpu3]
    matched = []
    for point in points:
        index = bisect_left(ticks, point)
        choices = cpu3[max(0, index - 1):index + 1]
        nearest = min(choices, key=lambda row: abs(row[0] - point))
        if abs(nearest[0] - point) + nearest[1] + node3["bound_ns"] > plan["max_cpu_alignment_ns"]:
            raise ValueError("Node 3 CPU sample missing within the frozen alignment limit")
        matched.append(nearest[2])
    for i, (row, values) in enumerate(zip(normalized, counters)):
        n2, softirq = cpu_usage(records[i]["cpu"], records[i + 1]["cpu"])
        n3, _ = cpu_usage(matched[i], matched[i + 1])
        if (points[i:i + 2] != [row["start_ns"], row["end_ns"]]
                or row["nic_rx_drops"] != sum(nic["rx_dropped"] for nic in values["nic"].values())
                or [row["softnet_drops"], row["softnet_squeezes"]] != values["softnet"][1:]
                or [row[key] for key in CPU] != [n2, softirq, n3]):
            raise ValueError("normalized CPU or loss counters differ from raw observations")
    raw_transactions(root / "transactions-node1.jsonl", transactions_path, raw["clocks"]["node1"], boundaries)
    return {"hooks": raw["capture"], "clocks": raw["clocks"], "phase_packet_counts": measured,
            "nic_softnet_deltas": counters}


def verify_effective(path, run, plan, arm):
    snapshots = run["effective"]
    fields = set(plan["arms"][arm]["effective"])
    common = plan["frozen"]["service_config"]["sha256"]
    for stage in ("before", "after"):
        snapshot = snapshots[stage]
        service = snapshot["service_config"]
        if digest(artifact(path.parent, service)) != common:
            raise ValueError(f"{stage}: effective service configuration differs from frozen plan")
        if set(snapshot["arm"]) != fields:
            raise ValueError(f"{stage}: missing effective arm identity")
        for key, spec in snapshot["arm"].items():
            if digest(artifact(path.parent, spec)) != plan["arms"][arm]["artifacts"][key]["sha256"]:
                raise ValueError(f"{stage}: effective {arm}/{key} differs from frozen plan")


def check_run(path, plan, plan_hash, bank_hash, expected_order):
    run = read(path)
    if run["plan_sha256"] != plan_hash:
        raise ValueError("run references a different frozen plan")
    slot = integer(run["slot"])
    seed, arm = expected_order[slot]
    if (run["seed"], run["arm"]) != (seed, arm):
        raise ValueError("run does not match its frozen order slot")
    frozen_keys = plan["frozen"] if plan.get("schema") in (PLAN_SCHEMA, DIAGNOSTIC_SCHEMA) else FROZEN
    if run["frozen_sha256"] != {key: plan["frozen"][key]["sha256"] for key in frozen_keys}:
        raise ValueError("run references different campaign artifacts")
    if run["arm_sha256"] != {key: spec["sha256"] for key, spec in plan["arms"][arm]["artifacts"].items()}:
        raise ValueError("run references different arm artifacts")
    artifacts = {key: artifact(path.parent, spec) for key, spec in run["evidence"].items()}
    start = integer(run["warmup_start_ns"])
    boundaries = [start, integer(run["sustain_start_ns"]), integer(run["sustain_end_ns"]), integer(run["recovery_end_ns"])]
    phase_ns = [b - a for a, b in zip(boundaries, boundaries[1:])]
    sustain_target = plan["sustain_s"] if plan.get("schema") in (PLAN_SCHEMA, DIAGNOSTIC_SCHEMA) else 600
    planned_s = (plan["warmup_s"], sustain_target, plan["recovery_s"])
    if any(not 0 <= measured - requested * NS <= plan["max_phase_overrun_ns"]
           for measured, requested in zip(phase_ns, planned_s)):
        raise ValueError(f"measured phases differ from plan or sustain is shorter than {sustain_target} seconds")
    sustain_s = phase_ns[1] / NS
    clock = read(artifacts["clock"])
    if (integer(clock["bound_ns"]) > plan["max_clock_bound_ns"]
            or integer(clock["start_ns"]) > boundaries[0] or integer(clock["end_ns"]) < boundaries[-1]):
        raise ValueError("clock mapping exceeds planned error bound")
    samples = samples_report(artifacts["samples"], boundaries, plan["max_sample_ns"])
    raw = None
    if plan.get("schema") in (PLAN_SCHEMA, DIAGNOSTIC_SCHEMA):
        verify_effective(path, run, plan, arm)
        raw = native_run_evidence(path, run["capture"], plan, arm, boundaries, samples, artifacts["samples"],
                                  artifacts["transactions"])
        if clock["bound_ns"] < max(value["bound_ns"] for value in raw["clocks"].values()):
            raise ValueError("reported campaign clock understates its measured uncertainty")
    sustain = samples["sustain"]
    if not all(sustain[f"offered_{cls}_packets"] and sustain[f"offered_{cls}_bytes"] for cls in CLASSES):
        raise ValueError("missing per-class pre-verdict arrival evidence")
    if sustain["no_arrival_buckets_max_ns"] > plan["max_arrival_gap_ns"]:
        raise ValueError("sustain contains a longer arrival gap than the frozen plan permits")
    transactions = transactions_report(artifacts["transactions"], boundaries, plan["services"],
                                       plan["transaction_counts"][str(seed)], plan["max_service_gap_ns"])
    if arm in ARMS:
        evidence = summarize(artifacts["events"], arm, boundaries[1], sustain_s,
                             bank_hash if arm == "lapis-v3-shadow" else None,
                             read(artifacts["labels"]) if "labels" in artifacts else ())
        actual_mode = evidence["model"]["decision_mode"]
        if evidence["xdp"] != plan["arms"][arm]["xdp"]:
            raise ValueError("effective XDP attachment differs from frozen arm")
    else:
        evidence = read(artifacts["engine_status"])
        if evidence["engine"] != arm or evidence["confirmed"] is not True:
            raise ValueError("baseline effective engine has not been confirmed")
        actual_mode = evidence["mode"]
    if actual_mode != plan["arms"][arm]["mode"]:
        raise ValueError("effective decision mode differs from frozen arm")
    offered = {key: value / sustain_s for key, value in sustain.items() if key.startswith("offered_")}
    metrics = {k: sustain[k] for k in (*COUNTERS, *CPU)}
    for key in ("forwarded_packets", "forwarded_bytes"):
        metrics[f"{key}_s"] = sustain[key] / sustain_s
    for service in plan["services"]:
        for metric in ("success", "success_rate", "goodput_bytes_s", "p95_ms", "p99_ms"):
            metrics[f"{service}.{metric}"] = transactions["sustain"][service][metric]
        metrics[f"{service}.recovery_first_success_s"] = transactions["recovery"][service]["first_success_s"]
    error = raw["phase_packet_counts"]["max_boundary_error"][1] if raw else {}
    error_rate = {key: error.get(key, 0) / sustain_s for key in offered}
    if raw:
        targets = plan["planned_arrival"][str(seed)]
        for cls, class_targets in targets.items():
            for metric, target in class_targets.items():
                key = f"offered_{cls}_{metric}"
                delta = relative_arrival((target, 0), (offered[key], error_rate[key]))
                if delta > plan["offered_relative_tolerance"][cls][metric]:
                    raise ValueError(f"{cls}/{metric}: arrival outside the frozen traffic profile")
    return {"path": str(path), "slot": slot, "seed": seed, "arm": arm, "status": "valid",
            "offered_per_s": offered, "offered_error_per_s": error_rate,
            "chronology": [boundaries[0] + raw["clocks"]["wall"]["offset_ns"],
                           boundaries[-1] + raw["clocks"]["wall"]["offset_ns"]] if raw else None,
            "metrics": metrics, "samples": samples, "transactions": transactions, "engine": evidence,
            "raw_evidence": raw}


def plan_order(plan):
    schema = plan.get("schema")
    is_diag = schema == DIAGNOSTIC_SCHEMA
    is_v2 = schema in (PLAN_SCHEMA, DIAGNOSTIC_SCHEMA)
    seeds = plan["seeds"]
    min_seeds = 1 if is_diag else 3
    if (len(seeds) < min_seeds or len(set(seeds)) != len(seeds) or any(integer(seed) != seed for seed in seeds)
            or not integer(plan["warmup_s"]) or not integer(plan["recovery_s"])):
        raise ValueError("plan needs independent seed values and nonzero warmup and recovery")
    all_arms = set(ARMS) | BASELINES
    if is_diag:
        if not plan["arms"] or not set(plan["arms"]) <= all_arms:
            raise ValueError("diagnostic plan contains unknown or empty arms")
    elif set(plan["arms"]) != all_arms or not plan["services"]:
        raise ValueError("frozen plan does not contain all arms and expected services")
    if not plan["services"] or len(set(plan["services"])) != len(plan["services"]):
        raise ValueError("duplicate or empty service in plan")
    integer(plan["max_clock_bound_ns"])
    integer(plan["max_phase_overrun_ns"])
    integer(plan["max_arrival_gap_ns"])
    if not integer(plan["max_sample_ns"]):
        raise ValueError("planned sample interval must be positive")
    sustain_limit = integer(plan["sustain_s"]) if is_v2 else 600
    gaps = plan["max_service_gap_ns"]
    if set(gaps) != set(plan["services"]) or any(not 0 < integer(gap) < sustain_limit * NS for gap in gaps.values()):
        raise ValueError("each service needs a positive observation gap limit below the sustain duration")
    tolerance = plan["offered_relative_tolerance"]
    if is_v2:
        if is_diag:
            if not DIAGNOSTIC_SUSTAIN_RANGE[0] <= sustain_limit <= DIAGNOSTIC_SUSTAIN_RANGE[1]:
                raise ValueError(
                    f"diagnostic profile sustain_s must be in {DIAGNOSTIC_SUSTAIN_RANGE[0]}..{DIAGNOSTIC_SUSTAIN_RANGE[1]} seconds"
                )
        elif sustain_limit != 600:
            raise ValueError("the campaign requires a 600-second sustain and tolerance for each traffic class")
        if set(tolerance) != set(CLASSES):
            raise ValueError("the campaign requires tolerance for each traffic class")
        clock_contract = plan["clock_contract"]
        if (not 0 < integer(clock_contract["max_gap_ns"]) <= sustain_limit * NS
                or not 0 < integer(clock_contract["drift_ppm"]) <= 1_000
                or clock_contract["max_gap_ns"] * clock_contract["drift_ppm"] > 2_000_000 * plan["max_clock_bound_ns"]):
            raise ValueError("periodic clock contract exceeds the frozen error budget")
        integer(plan["max_cpu_alignment_ns"])
        if len(plan["capture_scope"]["interfaces"]) != 2:
            raise ValueError("campaign needs separate outside and inside interfaces")
        for values in tolerance.values():
            if set(values) != {"packets", "bytes"}:
                raise ValueError("freeze packet and byte tolerances per class")
            for value in values.values():
                fraction(value)
    else:
        fraction(tolerance)
    for seed in seeds:
        counts = plan["transaction_counts"][str(seed)]
        for phase in PHASES:
            if set(counts[phase]) != set(plan["services"]) or any(not integer(n) for n in counts[phase].values()):
                raise ValueError("every phase and service needs a positive planned transaction count")
    order = schedule(seeds, integer(plan["order_seed"]), plan["arms"] if is_diag else None)
    if plan["order"] != [list(item) for item in order]:
        raise ValueError("frozen schedule does not match its randomization seed")
    return order


def required_arm_artifacts(name):
    if name == "none":
        return {"effective_config"}
    if name in BASELINES:
        return {"effective_config", "binary", "ruleset"}
    selector, _, shadow = ARMS[name]
    keys = {"effective_config", "bpf_object", "daemon"}
    if 1 <= selector <= 3:
        keys.add("e13_bank")
    elif selector >= 4:
        keys.add("proposal_bank")
    if shadow:
        keys.update(("bank", "pilot_parity"))
    return keys


def freeze_report(plan_path):
    plan = read(plan_path)
    order = plan_order(plan)
    if plan.get("schema") != PLAN_SCHEMA:
        raise ValueError("campaign needs the v2 evidence plan schema")
    missing = []
    if plan.get("state") != "frozen":
        missing.append("plan state is not frozen")
    for key in (*FROZEN, "arrival_profile", "collection_qualification", "capture_pass_object"):
        try:
            path = artifact(plan_path.parent, plan["frozen"][key])
            if key == "source":
                source = read(path)
                if not re.fullmatch(r"[0-9a-f]{40}", source["revision"]):
                    raise ValueError("source needs a full Git revision")
                for item in source["worktree_files"]:
                    artifact(path.parent, item)
            elif key == "service_config":
                service = read(path)
                if (service.get("state") != "frozen" or set(service.get("services", {})) != set(plan["services"])
                        or not service.get("deployed") or not service.get("probe_contract")):
                    raise ValueError("effective deployed services and probe contract are still unfrozen")
                for item in service["deployed"]:
                    artifact(path.parent, item)
            elif key == "arrival_profile":
                targets = read(path)
                if set(targets) != {str(seed) for seed in plan["seeds"]}:
                    raise ValueError("arrival profile needs one rate target per seed")
                for target in targets.values():
                    if set(target) != set(CLASSES) or any(set(values) != {"packets", "bytes"}
                                                            for values in target.values()):
                        raise ValueError("freeze packet/s and L2 byte/s per class")
                    if any(not fraction(n, math.inf) for values in target.values() for n in values.values()):
                        raise ValueError("arrival rate targets must be positive")
            elif key == "collection_qualification":
                proof = read(path)
                if (proof["method"] != "native-xdp-fentry" or set(proof["arms"]) != set(plan["arms"])
                        or proof["scope"] != plan["capture_scope"]):
                    raise ValueError("qualification must cover the frozen scope and every arm")
                for arm, record in proof["arms"].items():
                    outcome = read(artifact(path.parent, record))
                    if (outcome["arm"] != arm or outcome["pre_verdict"] is not True
                            or outcome["target_load_validated"] is not True
                            or outcome["capture_lost"] != 0):
                        raise ValueError(f"{arm}: missing target-load capture qualification")
                    artifact(path.parent, outcome["raw_run"])
                    artifact(path.parent, outcome["overhead_comparison"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            missing.append(f"{key}: {exc}")
    for name, arm in sorted(plan["arms"].items()):
        required = required_arm_artifacts(name)
        for key in sorted(required | set(arm["artifacts"])):
            try:
                item = artifact(plan_path.parent, arm["artifacts"][key])
                if key == "bank":
                    load_v3_shadow(item)
                    load_pilot_identity(item, artifact(plan_path.parent, arm["artifacts"]["pilot_parity"]))
            except (OSError, ValueError, KeyError, TypeError) as exc:
                missing.append(f"{name}/{key}: {exc}")
        expected = required - {"pilot_parity"}
        if set(arm["effective"]) != expected:
            missing.append(f"{name}: freeze effective evidence fields {sorted(expected)}")
        configured = ARMS.get(name)
        if configured and configured[0] in (1, 2, 3) and arm["mode"] != "model-enforcement":
            missing.append(f"{name}: historical E13 arm requires effective enforcement")
    return {"plan_sha256": digest(plan_path), "slots": len(order), "ready": not missing, "blockers": missing}


def relative_arrival(a, b):
    endpoint = []
    for reference in (a[0] - a[1], a[0] + a[1]):
        if reference <= 0:
            if b[0] or b[1]:
                return None
            continue
        endpoint.extend(abs(reference - value) / reference for value in (b[0] - b[1], b[0] + b[1]))
    return max(endpoint, default=0)


def campaign(plan_path, attempts):
    plan = read(plan_path)
    schema = plan.get("schema")
    is_diag = schema == DIAGNOSTIC_SCHEMA
    order = plan_order(plan)
    seeds = plan["seeds"]
    tolerance = plan["offered_relative_tolerance"]
    if schema in (PLAN_SCHEMA, DIAGNOSTIC_SCHEMA):
        if not is_diag:
            frozen = freeze_report(plan_path)
            if not frozen["ready"]:
                raise ValueError("campaign inputs remain unfrozen: " + "; ".join(frozen["blockers"]))
        else:
            if plan.get("state") != "frozen":
                raise ValueError("diagnostic plan state is not frozen")
            for key in (*FROZEN, "arrival_profile"):
                artifact(plan_path.parent, plan["frozen"][key])
            if any(arm in BASELINES for arm in plan["arms"]):
                artifact(plan_path.parent, plan["frozen"]["capture_pass_object"])
        tolerance = {f"offered_{cls}_{metric}": value
                     for cls, metrics in tolerance.items() for metric, value in metrics.items()}
        plan["planned_arrival"] = read(artifact(plan_path.parent, plan["frozen"]["arrival_profile"]))
    for key in FROZEN:
        artifact(plan_path.parent, plan["frozen"][key])
    for name, arm in plan["arms"].items():
        if not arm["artifacts"]:
            raise ValueError("arm has no frozen artifacts")
        if is_diag:
            required = required_arm_artifacts(name)
            if not required <= set(arm["artifacts"]) or set(arm["effective"]) != (required - {"pilot_parity"}):
                raise ValueError(f"{name}: missing frozen or effective diagnostic artifacts")
        for spec in arm["artifacts"].values():
            artifact(plan_path.parent, spec)
    for name in (set(ARMS) & set(plan["arms"])):
        xdp = plan["arms"][name]["xdp"]
        if not isinstance(xdp, list) or len(xdp) != 2 or any(mode not in ("native", "generic") for mode in xdp):
            raise ValueError("invalid frozen XDP attachment mode")
    core_present = [name for name in ("lapis-r", "lapis-r-observer", "lapis-v3-shadow") if name in plan["arms"]]
    if len(core_present) > 1:
        core_arms = [plan["arms"][name] for name in core_present]
        if (any(arm["xdp"] != core_arms[0]["xdp"] for arm in core_arms[1:])
                or any(len({arm["artifacts"][key]["sha256"] for arm in core_arms}) != 1
                       for key in ("bpf_object", "daemon"))):
            raise ValueError("observer and scorer comparisons require the same XDP mode, object and daemon")
    bank_hash = None
    if "lapis-v3-shadow" in plan["arms"]:
        shadow = plan["arms"]["lapis-v3-shadow"]["artifacts"]
        bank_hash = load_pilot_identity(artifact(plan_path.parent, shadow["bank"]),
                                        artifact(plan_path.parent, shadow["pilot_parity"]))
    plan_hash = digest(plan_path)
    reports = []
    candidates = {}
    for path in attempts:
        try:
            run = check_run(path, plan, plan_hash, bank_hash, order)
            candidates.setdefault((run["seed"], run["arm"]), []).append(run)
        except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
            run = {"path": str(path), "status": "invalid", "reason": str(exc)}
        reports.append(run)

    if schema in (PLAN_SCHEMA, DIAGNOSTIC_SCHEMA):
        last_slot, last_end = -1, -1
        for run in sorted((r for r in reports if r["status"] == "valid"), key=lambda r: r["chronology"]):
            start, end = run["chronology"]
            if run["slot"] < last_slot or start < last_end:
                run.update(status="invalid", reason="overlapping or out-of-order execution of frozen slots")
                candidates[run["seed"], run["arm"]].remove(run)
            else:
                last_slot, last_end = run["slot"], end

    pairs = []
    plan_arm_set = set(plan["arms"]) if is_diag else (set(ARMS) | BASELINES)
    compare_targets = sorted(plan_arm_set - {"lapis-r"})
    if not is_diag or "lapis-r" in plan_arm_set:
        pair_arms = (["lapis-r-observer"] if "lapis-r-observer" in plan_arm_set else []) + sorted(
            plan_arm_set - {"lapis-r", "lapis-r-observer"}
        )
        for seed in seeds:
            reference_runs = candidates.get((seed, "lapis-r"), [])
            selected = {"lapis-r": reference_runs[0]} if reference_runs else {}
            for arm in pair_arms:
                reference = "lapis-r-observer" if arm == "lapis-v3-shadow" else "lapis-r"
                rows = candidates.get((seed, arm), [])
                a = selected.get(reference)
                pair = {"seed": seed, "reference": reference, "arm": arm}
                if not a or not rows:
                    pairs.append(dict(pair, status="missing"))
                    continue
                b = None
                for candidate in rows:
                    differences = {key: relative_arrival((value, a["offered_error_per_s"][key]),
                                                         (candidate["offered_per_s"][key],
                                                          candidate["offered_error_per_s"][key]))
                                   for key, value in a["offered_per_s"].items()}
                    if any(value is None or value > (tolerance[key] if isinstance(tolerance, dict) else tolerance)
                           for key, value in differences.items()):
                        candidate["status"] = "offered_load_mismatch"
                        candidate["offered_relative_delta"] = differences
                    elif b is None:
                        b, selected[arm] = candidate, candidate
                        matched = differences
                if b is None:
                    pairs.append(dict(pair, status="offered_load_mismatch"))
                    continue
                delta = {key: b["metrics"][key] - value for key, value in a["metrics"].items()
                         if value is not None and b["metrics"][key] is not None}
                delta.update({f"{key}_s": b["offered_per_s"][key] - value
                              for key, value in a["offered_per_s"].items()})
                pairs.append(dict(pair, status="valid", offered_relative_delta=matched, arm_minus_reference=delta,
                                  reference_attempt=a["path"], arm_attempt=b["path"]))
    aggregates = {}
    for arm in compare_targets:
        values = {}
        for pair in pairs:
            if pair["arm"] == arm and pair["status"] == "valid":
                for key, value in pair["arm_minus_reference"].items():
                    values.setdefault(key, []).append(value)
        aggregates[arm] = {k: {"n": len(v), "mean": mean(v), "sd": stdev(v) if len(v) > 1 else None}
                           for k, v in values.items()}
    complete = (all(r["status"] == "valid" for r in reports) and len(reports) == len(order)
                and (not pairs or all(p["status"] == "valid" for p in pairs))) if is_diag else all(
        p["status"] == "valid" for p in pairs
    )
    return {"plan_sha256": plan_hash, "order": order, "attempts": reports, "pairs": pairs,
            "complete": complete, "aggregates": aggregates}


def historical_campaign(directory):
    """Preserve the evidence limits of the archived pre-manifest recordings."""
    attempts = []
    log = directory / "bench.log"
    for record in json_lines(log):
        source = directory / "runs" / record["run_id"]
        row = audit_run(source)
        probe_seconds = row["benign"]["duration_s"]
        problems = ["no measured common warmup/sustain/recovery boundaries or cross-node clock mapping",
                    "no validated per-class pre-verdict arrival samples",
                    "no frozen model and effective service configuration hashes"]
        if probe_seconds < 600:
            problems.insert(0, "service observations shorter than 600 seconds")
        attempts.append({"path": str(source), "arm": row["engine"], "seed": row["generator"]["seed"],
                         "status": "invalid", "reasons": problems, "probe_observed_s": probe_seconds,
                         "generator_observed_s": row["generator"]["duration_s"],
                         "node2_rx_pps_aggregate": row["measurement_summary"]["n2_rx_pps_avg"],
                         "sha256": row["sha256"]})
    return {"archive_log_sha256": digest(log), "attempts": attempts, "pairs": [], "complete": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("attempts", type=Path, nargs="*")
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument("--schedule-only", action="store_true", help="Check plan structure without evidence")
    checks.add_argument("--historical-archive", action="store_true", help="Audit a pre-manifest archive directory")
    checks.add_argument("--check-freeze", action="store_true", help="List missing campaign freeze evidence")
    args = parser.parse_args()
    try:
        if args.attempts and (args.schedule_only or args.historical_archive or args.check_freeze):
            raise ValueError("attempt manifests require full campaign validation")
        if args.schedule_only:
            report = {"plan_sha256": digest(args.plan), "order": plan_order(read(args.plan))}
        elif args.historical_archive:
            report = historical_campaign(args.plan)
        elif args.check_freeze:
            report = freeze_report(args.plan)
        else:
            if read(args.plan).get("schema") not in (PLAN_SCHEMA, DIAGNOSTIC_SCHEMA):
                raise ValueError("campaign needs the v2 evidence plan schema")
            report = campaign(args.plan, args.attempts)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2))
    return 0 if args.schedule_only or report.get("complete") or report.get("ready") else 1


if __name__ == "__main__":
    raise SystemExit(main())

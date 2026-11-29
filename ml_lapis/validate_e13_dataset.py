#!/usr/bin/env python3
"""Audit the serialized E13 format-5 corpus and golden fixtures."""

from __future__ import annotations

import argparse
import json
from bisect import bisect_right
from collections import Counter, defaultdict
from itertools import combinations, product
from pathlib import Path

from e13_format5 import (
    ACTIVE_SLOTS, CLASSES, DATA_DIR, FORMAT, MASKED_SLOTS, OBSERVER, Q14, SECOND, SPLITS,
    abstain_reason, baseline, corpus_lock, encode, file_digest, read_split, validate_input,
)
from generate_scale_invariant_dataset import (
    BUSY_MATCH, GOLDEN_RATES, HELD_OUT_WORKLOAD, MAX_PPS, MIN_PPS, NORMAL_WORKLOADS,
    PARENTS_PER_BIN, PRIMARY_INCIDENTS, RATE_EDGES, WINDOWS, dump_json,
)

REPORT = Path(__file__).resolve().parent / "results" / "dataset_e13_scale_invariant_report.json"
NETWORK_SLOTS = (2, 3, 6, 7, 8)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_features(obs, enc):
    validate_input(enc)
    p, h = obs["P"], obs["H"]
    a, k = obs["U"] * SECOND, obs["l3_rate"] * obs["D"]
    fractions = [
        (obs["U"], p), (obs["V"], p), (obs["S1"], p), (obs["S8"], p),
        (obs["Bc"], Q14 * p), (max(Q14 * p - h, 0), max(Q14 * p, h)),
        (a, a + k),
    ]
    # Check each integer quotient using bounds, independently of the encoder.
    for i, (numerator, denominator) in zip(ACTIVE_SLOTS, fractions):
        require(enc[i] * denominator <= Q14 * numerator < (enc[i] + 1) * denominator,
                f"incorrect Q14 quotient in slot {i}")
    require(encode(obs) == enc, "encoder disagrees with serialized vector")


def check_counters(obs, history, sources, frames, state_required):
    p = obs["P"]
    require(baseline(history) == obs["H"], "EWMA differs from offered history")
    require(0 <= obs["U"] <= state_required <= obs["V"] <= p, "invalid evidence partition")
    require(all(type(n) is int and type(count) is int and n > 0 and count > 0
                for n, count in sources + frames), "invalid histogram")
    require(len(dict(sources)) == len(sources) and len(dict(frames)) == len(frames),
            "duplicate histogram bucket")
    require(sum(packets * n for packets, n in sources) == p, "source histogram is incomplete")
    require(sum(count for _, count in frames) == p, "frame histogram is incomplete")
    require(sum(min(length, Q14) * count for length, count in frames) == obs["Bc"],
            "frame histogram does not reproduce Bc")
    heavy = [packets for packets, n in sorted(sources, reverse=True)[:8] for _ in range(min(n, 8))]
    require(heavy[0] == obs["S1"] and sum(heavy[:8]) == obs["S8"],
            "exact source histogram does not reproduce S1/S8")


def check_row(row):
    require(row["format"] == FORMAT and row["observer"] == OBSERVER, "wrong dataset provenance")
    require(type(row["cls"]) is int and 0 <= row["cls"] < len(CLASSES)
            and CLASSES[row["cls"]] == row["class"], "invalid class encoding")
    require(row["abstain"] is None, "abstention in scoreable rows")
    obs, coverage, truth = row["observation"], row["coverage"], row["ground_truth"]
    p, u = obs["P"], obs["U"]
    require(obs["D"] == SECOND and row["rate_pps"] == p, "offered PPS differs from count and grid")
    require(coverage["attributed"] == p and coverage["unattributed"] == 0
            and coverage["state_matched"] == coverage["state_required"] - u,
            "observation coverage is inconsistent")
    require(truth["source"] == "synthetic_episode_schedule"
            and type(truth["y"]) is int and truth["y"] == int(truth["incident_packets"] > 0)
            and truth["label"] == ("ATTACK" if truth["y"] else "NORMAL")
            and 0 <= truth["incident_packets"] <= p
            and truth["incident_packets"] + truth["background_packets"] == p,
            "label disagrees with scenario schedule")
    require(0 <= coverage["background_state_required"] <=
            min(truth["background_packets"], coverage["state_required"]), "background coverage is inconsistent")
    if row["subtype"] == "tcp_syn_flood" and truth["y"]:
        require(coverage["state_required"] == coverage["background_state_required"],
                "structurally legal initial SYNs incorrectly require prior state")
    require("raw" not in row and "raw" not in obs and "F_DROP" not in row,
            "raw telemetry is present in training records")
    check_counters(obs, row["history_P"], row["source_histogram"], row["frame_histogram"],
                   coverage["state_required"])
    check_features(obs, row["enc"])


def check_benign(row):
    obs = row["observation"]
    p, u, h = obs["P"], obs["U"], obs["H"]
    name = row["workload"]
    require(row["ground_truth"]["y"] == 0, f"worst-case benign workload labelled ATTACK: {name}")
    if name in BUSY_MATCH:
        lo, hi = BUSY_MATCH[name]
        required = row["coverage"]["state_required"]
        matched = row["coverage"]["state_matched"]
        require(required == p and lo * required <= 10_000 * matched <= hi * required,
                f"verified rate outside range: {name}")
    if name == "tcp_bulk_10g_profile":
        require(100_000 <= p <= MAX_PPS, "TCP bulk PPS outside stratum")
    if name == "flash_crowd":
        require(3 * h <= Q14 * p <= 10 * h and 20 * u <= p, "flash crowd lost its benign profile")
    if name == "shared_nat":
        require(5 * obs["S1"] >= 2 * p and 5 * obs["S8"] >= 2 * p and 20 * u <= p,
                "NAT regression lacks healthy concentrated traffic")
    if name in {"quic_busy", "game_server_busy"}:
        require(obs["Bc"] >= 900 * p and sum(n for _, n in row["source_histogram"]) >= 100,
                "busy QUIC/UDP workload lacks large packets or source diversity")


def check_manifest(directory, manifest, splits=SPLITS, golden=True):
    require(manifest["format"] == FORMAT and manifest["abi"] == 10 and manifest["classes"] == list(CLASSES)
            and manifest["model_type"] == "per_class_binary"
            and manifest["active_slots"] == list(ACTIVE_SLOTS)
            and manifest["masked_slots"] == sorted(MASKED_SLOTS)
            and manifest["label_mapping"] == {"ATTACK": 1, "NORMAL": 0}
            and manifest["grid"]["duration_ns"] == SECOND
            and manifest["grid"]["baseline_history_windows"] == 31
            and manifest["scale"]["rate_bin_edges_pps"] == list(RATE_EDGES)
            and manifest["observer"]["version"] == OBSERVER, "wrong format-5 manifest contract")
    filenames = [f"{s}.jsonl.gz" for s in splits]
    if golden:
        filenames.append("golden_vectors.json")
    for filename in filenames:
        require(file_digest(directory / filename) == manifest["files"][filename]["sha256"],
                f"SHA-256 mismatch for {filename}")


def audit_golden(golden):
    require(golden["format"] == FORMAT, "wrong golden vector format")
    groups = defaultdict(dict)
    for fixture in golden["scale"]:
        obs, enc = fixture["observation"], fixture["expected_enc"]
        check_counters(obs, fixture["history_P"], fixture["source_histogram"],
                       fixture["frame_histogram"], fixture["state_required"])
        check_features(obs, enc)
        key = fixture["class"], fixture["case"]
        require(obs["P"] == fixture["rate_pps"] and fixture["rate_pps"] not in groups[key],
                "incorrect or duplicate golden rate")
        groups[key][fixture["rate_pps"]] = fixture
    cases = {"joint", "baseline_fixed", "capacity_fixed", "both_fixed"}
    require(set(groups) == {(c, case) for c in CLASSES for case in cases}, "missing golden class or case")
    for (cls, case), fixtures in groups.items():
        require(set(fixtures) == set(GOLDEN_RATES), f"incomplete golden rates for {cls}/{case}")
        anchor = groups[cls, "joint"][1000]
        anchor_obs, anchor_enc = anchor["observation"], anchor["expected_enc"]
        require(anchor_obs["H"] == 500 * Q14 and anchor_enc[11] == 8192,
                "golden baseline did not reproduce the expected 2x excess")
        for rate, f in fixtures.items():
            n = rate // 1000
            obs, enc = f["observation"], f["expected_enc"]
            baseline_factor = 1 if case in {"baseline_fixed", "both_fixed"} else n
            capacity_factor = 1 if case in {"capacity_fixed", "both_fixed"} else n
            require(obs["D"] == anchor_obs["D"] and all(
                obs[k] == n * anchor_obs[k] for k in ("P", "U", "V", "S1", "S8", "Bc")
            ), "golden offered counters did not scale jointly")
            require(f["state_required"] == n * anchor["state_required"]
                    and f["source_histogram"] == [[p * n, freq] for p, freq in anchor["source_histogram"]]
                    and f["frame_histogram"] == [[size, freq * n] for size, freq in anchor["frame_histogram"]],
                    "golden offered distributions or state coverage changed")
            require(f["history_P"] == [p * baseline_factor for p in anchor["history_P"]]
                    and obs["H"] == baseline_factor * anchor_obs["H"]
                    and obs["l3_rate"] == capacity_factor * anchor_obs["l3_rate"],
                    "golden baseline history, snapshot, or capacity not scaled as specified")
            require(all(enc[i] == anchor_enc[i] for i in NETWORK_SLOTS)
                    and (baseline_factor != n or enc[11] == anchor_enc[11])
                    and (capacity_factor != n or enc[12] == anchor_enc[12]),
                    "golden scale invariance failed")

    pairs = golden["pre_action_pairs"]
    require(Counter(f["class"] for f in pairs) == Counter(CLASSES), "missing pre-action pair")
    for pair in pairs:
        obs, enc = pair["observation"], pair["expected_enc"]
        require(baseline(pair["history_P"]) == obs["H"], "pre-action history does not reproduce H")
        check_features(obs, enc)
        first, second = pair["variants"]
        require(first["policy"] != second["policy"] and first["challenge"] != second["challenge"]
                and pair["expected_event_slot_13"] == 0, "ineffective pre-action mutation")
        for slot in MASKED_SLOTS | {13}:
            require(first["raw_masked"][str(slot)] != second["raw_masked"][str(slot)],
                    "missing masked raw-slot mutation")
        for variant in (first, second):
            require(encode(obs | variant) == enc, "policy or telemetry affected feature encoding")

    worst = Counter()
    for row in golden["worst_case_benign"]:
        check_row(row)
        check_benign(row)
        obs = row["observation"]
        require(row["pressure"] == ("overload" if obs["U"] > obs["l3_rate"] else "below_capacity"),
                "golden capacity label is inconsistent")
        require(Q14 * obs["P"] == row["baseline_fold"] * obs["H"], "incorrect golden baseline fold")
        if "target_wire_bps" in row:
            require(row["modeled_wire_bps"] == row["target_wire_bps"] == 10**10
                    and (obs["Bc"] + 24 * obs["P"]) * 8 == 10**10, "10 Gb/s wire rate is incorrect")
        worst[row["class"], row["workload"], row["rate_pps"], row["baseline_fold"], row["pressure"]] += 1
    for cls in CLASSES:
        for workload in (*NORMAL_WORKLOADS[cls], HELD_OUT_WORKLOAD[cls], "flash_crowd", "shared_nat", "state_churn"):
            rates = (100_000, 1_000_000, MAX_PPS) if workload == "tcp_bulk_10g_profile" else (100_000,)
            folds = (1,)
            if workload == "flash_crowd":
                rates, folds = (120_000,), (3, 5, 10)
            for rate, fold, pressure in product(rates, folds, ("below_capacity", "overload")):
                require(worst[cls, workload, rate, fold, pressure] == 1,
                        f"missing benign fixture: {cls}/{workload}/{fold}x/{pressure}")

    boundary = Counter()
    for fixture in golden["boundaries"]:
        obs = fixture["observation"]
        require(abstain_reason(obs) == fixture["expected_abstain"]
                and encode(obs) == fixture["expected_enc"], f"boundary regression: {fixture['case']}")
        if fixture["expected_abstain"] is None:
            check_features(obs, fixture["expected_enc"])
        boundary[fixture["class"], fixture["case"]] += 1
    for cls in CLASSES:
        for case in ("blind_egress", "state_eviction", "partial_window", "mixed_epoch", "missing_source_id",
                     "mismatched_scope", "cold_baseline", "unconfigured_capacity", "empty_window",
                     "127_packets", "128_packets", "bad_partition", "wide_quotient"):
            require(boundary[cls, case] == 1, f"missing boundary fixture: {cls}/{case}")

    pulses = defaultdict(dict)
    for row in golden["pulse_timeline"]:
        check_row(row)
        pulses[row["class"]][row["window"]] = row["ground_truth"]["incident_packets"]
    require(set(pulses) == set(CLASSES)
            and all(p == dict(enumerate((0, 20, 0, 55, 0))) for p in pulses.values()),
            "missing pulse off/on timeline")
    by_window = {(r["trace_id"], r["window"]): r for k in ("pulse_timeline", "worst_case_benign")
                 for r in golden[k]}
    cap_counts = Counter()
    for fixture in golden["legacy_cap_contexts"]:
        row = by_window[fixture["trace_id"], fixture["window"]]
        scalars = fixture["legacy_cap_inputs"]
        obs = row["observation"]
        require(scalars["pps"] == row["rate_pps"] and scalars["l3_rate"] == obs["l3_rate"]
                and scalars["unvr_permille"] == 1000 * obs["U"] // obs["P"]
                and scalars["pool_permille"] == 1000 * obs["U"] // obs["l3_rate"],
                "legacy cap fixture counters disagree with episode")
        healthy = scalars["vs_permille"] >= (800 if row["class"] == "C_DNS" else 700)
        safe = scalars["pool_permille"] < 600 and not scalars["l4_pressure"]
        caps_attack = scalars["pps"] >= scalars["floor_pps"] and not (
            healthy and safe and scalars["unvr_permille"] <= 150)
        maximum = "ATTACK" if caps_attack else "NORMAL_OR_SUSPECT"
        label = row["ground_truth"]["label"]
        require(fixture["class"] == row["class"] and fixture["ground_truth"] == label
                and fixture["expected_maximum"] == maximum, "unexpected legacy cap result")
        cap_counts[row["class"], label, maximum] += 1
    require(cap_counts == Counter((cls, label, cap) for cls in CLASSES for label, cap in (
        ("NORMAL", "ATTACK"), ("ATTACK", "NORMAL_OR_SUSPECT")
    )), "missing benign-open or capped-positive legacy cap fixture")

    ambiguity, = golden["ambiguous_observations"]
    require(ambiguity["class"] == "C_TCP" and ambiguity["excluded_from_training"] is True
            and ambiguity["state_required"] == ambiguity["observation"]["U"] == 0
            and set(ambiguity["labels"].values()) == {"NORMAL", "ATTACK"}
            and baseline(ambiguity["history_P"]) == ambiguity["observation"]["H"],
            "invalid ambiguous opener fixture")
    check_features(ambiguity["observation"], ambiguity["expected_enc"])
    return {key: len(value) for key, value in golden.items() if key != "format"}


def audit(directory: Path) -> dict:
    with corpus_lock(directory):
        return audit_published_corpus(directory)


def audit_published_corpus(directory: Path) -> dict:
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    check_manifest(directory, manifest)
    splits_by_key = defaultdict(lambda: defaultdict(set))
    vectors = {}
    summaries = {}
    known_workloads = defaultdict(set)

    for split in SPLITS:
        label_rates = defaultdict(Counter)
        scenario_counts = defaultdict(Counter)
        subtype_counts = defaultdict(Counter)
        parents = defaultdict(set)
        multi_vectors = defaultdict(set)
        pulse_traces = defaultdict(dict)
        peers = defaultdict(dict)
        frozen = {}
        total = 0
        for row in read_split(directory, split):
            cls, parent, trace, epoch = (row[key] for key in ("class", "parent_id", "trace_id", "window"))
            location = f"{split}/{trace}/{cls}/{epoch}"
            try:
                check_row(row)
                require(row["split"] == split and type(epoch) is int and 0 <= epoch < WINDOWS,
                        "row does not belong to its serialized split/window")
                y, p = row["ground_truth"]["y"], row["rate_pps"]
                require(MIN_PPS <= p <= MAX_PPS, "PPS outside corpus scope")
                bin_id = min(len(RATE_EDGES) - 2, bisect_right(RATE_EDGES, p) - 1)
                for key, value in (("parent", parent), ("trace", trace), ("site", row["site"]), ("rate", p),
                                   ("snapshot", row["snapshot_id"]), ("capacity", row["capacity_generation"])):
                    splits_by_key[key][split].add(value)

                obs = row["observation"]
                deployment = (row["site"], tuple(row["history_P"]), obs["H"], obs["l3_rate"],
                              row["snapshot_id"], row["capacity_generation"], row["workload"])
                require(frozen.setdefault((parent, cls), deployment) == deployment,
                        "parent baseline, workload, or capacity changed during the episode")
                key = parent, cls, epoch
                require(y not in peers[key], "duplicate label in paired parent window")
                peers[key][y] = p, trace
                if row["episode_scenario"] == "low_rate_pulsing":
                    pulse_traces[cls, trace][epoch] = y
                parents[bin_id].add(parent)

                vector = cls, tuple(row["enc"])
                require(vectors.setdefault(vector, y) == y, "identical model vector has opposite labels")
                if y:
                    subtype_counts[cls][row["subtype"]] += 1
                    require(row["ground_truth"]["background_packets"] > 0
                            and row["subtype"] in PRIMARY_INCIDENTS[cls], "missing background or protocol incident")
                    if row["scenario"] == "low_rate_pulsing":
                        require(row["ground_truth"]["incident_packets"] * 10 <= p,
                                "pulse is not a low-share incident")
                    if row["scenario"] == "pool_exhaustion":
                        require(obs["U"] > obs["l3_rate"] and obs["U"] * 5 > p,
                                "pool exhaustion lacks both pressure and anomalous contextual evidence")
                    if row["scenario"] == "multi_vector":
                        multi_vectors[parent, trace, epoch].add(cls)
                else:
                    require(row["scenario"] == row["workload"] and row["subtype"] is None,
                            "normal label conflicts with schedule")
                    known_workloads[cls, split].add(row["workload"])
                    check_benign(row)
                label_rates[cls, y][p] += 1
                scenario_counts[cls][row["scenario"]] += 1
                total += 1
            except ValueError as error:
                raise ValueError(f"{location}: {error}") from error

        require(total == manifest["files"][f"{split}.jsonl.gz"]["rows"], f"wrong row count: {split}")
        require(all(set(pair) == {0, 1} and pair[0][0] == pair[1][0] and pair[0][1] != pair[1][1]
                    for pair in peers.values()), f"unmatched parent/class/windows: {split}")
        parent_ids = splits_by_key["parent"][split]
        require(set(frozen) == {(p, cls) for p in parent_ids for cls in CLASSES}
                and set(peers) == {(p, cls, epoch) for p, cls in frozen for epoch in range(WINDOWS)},
                f"incomplete parent windows: {split}")
        require(all(len(parents[i]) == PARENTS_PER_BIN[split] for i in range(len(RATE_EDGES) - 1)),
                f"unbalanced parent count across logarithmic bins: {split}")
        require(multi_vectors and all(classes == set(CLASSES) for classes in multi_vectors.values()),
                f"multi-vector incidents are missing simultaneous protocol classes: {split}")
        require({cls for cls, _ in pulse_traces} == set(CLASSES) and all(
            set(labels) == set(range(WINDOWS)) and all(
                labels[i] != labels[i - 1] for i in range(1, WINDOWS))
            for labels in pulse_traces.values()
        ), f"pulsing traces did not alternate between ON and OFF: {split}")

        classes = {}
        for cls in CLASSES:
            dist = label_rates[cls, 0]
            require(dist == label_rates[cls, 1] and all(n == 1 for n in dist.values()),
                    f"offered PPS predicts label or is reused across parents: {split}/{cls}")
            require(set(subtype_counts[cls]) == set(PRIMARY_INCIDENTS[cls]), f"incomplete incident types: {split}/{cls}")
            require(all(scenario_counts[cls][key] > 0 for key in (
                *PRIMARY_INCIDENTS[cls], "pool_exhaustion", "low_rate_pulsing", "multi_vector")),
                f"incomplete incident scenarios: {split}/{cls}")
            require(all(w in known_workloads[cls, split] for w in (
                *NORMAL_WORKLOADS[cls], "flash_crowd", "shared_nat")),
                f"incomplete benign workloads: {split}/{cls}")
            histogram = [sum(n for p, n in dist.items() if lo <= p < hi + int(hi == MAX_PPS))
                         for lo, hi in zip(RATE_EDGES, RATE_EDGES[1:])]
            require(histogram == [WINDOWS * PARENTS_PER_BIN[split]] * (len(RATE_EDGES) - 1),
                    f"rate-bin counts differ: {split}/{cls}")
            classes[cls] = {
                "NORMAL": sum(dist.values()), "ATTACK": sum(dist.values()),
                "pps_by_label": {"min": min(dist), "max": max(dist), "per_log_bin": histogram},
                "rate_label_pearson_r": 0.0, "rate_only_roc_auc": 0.5,
                "scenarios": dict(scenario_counts[cls]), "incident_subtypes": dict(subtype_counts[cls]),
            }
        summaries[split] = {
            "rows": total, "parents": len(parent_ids), "traces": len(splits_by_key["trace"][split]),
            "sites": len(splits_by_key["site"][split]), "rates": len(splits_by_key["rate"][split]),
            "per_class": classes,
        }

    for key, partitions in splits_by_key.items():
        for a, b in combinations(SPLITS, 2):
            require(not partitions[a] & partitions[b], f"{key} leakage across {a} and {b}")
    for cls, workload in HELD_OUT_WORKLOAD.items():
        require(workload in known_workloads[cls, "holdout"] and all(
            workload not in known_workloads[cls, s] for s in ("train", "validation")),
            f"held-out workload leakage or absence: {cls}")
        dist = summaries["holdout"]["per_class"][cls]["pps_by_label"]
        require((dist["min"], dist["max"]) == (MIN_PPS, MAX_PPS), f"missing range endpoints: {cls}")

    fixtures = json.loads((directory / "golden_vectors.json").read_text(encoding="utf-8"))
    golden = audit_golden(fixtures)
    return {
        "format": FORMAT, "status": "pass", "active_slots": list(ACTIVE_SLOTS),
        "masked_slots": sorted(MASKED_SLOTS), "rows": sum(s["rows"] for s in summaries.values()),
        "contradictory_vectors": 0, "split_leakage": {key: 0 for key in splits_by_key}, "splits": summaries,
        "rate_label_balance": "exact identical empirical rate distribution between labels within each class and split",
        "golden": golden, "coverage": {
            "training_eligible_abstentions": 0,
            "golden_expected_abstentions": sum(f["expected_abstain"] is not None for f in fixtures["boundaries"]),
            "sample_kind": "synthetic aggregate fixtures", "gaps": manifest["observer"]["coverage_gaps"],
        },
        "manifest_sha256": file_digest(directory / "manifest.json"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--report", type=Path, default=REPORT)
    args = parser.parse_args()
    try:
        report = audit(args.dataset_dir)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.exit(1, f"E13 dataset audit failed: {error}\n")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    dump_json(args.report, report)
    print(f"PASS: {report['rows']:,} windows, {sum(report['golden'].values())} golden fixtures; {args.report}")


if __name__ == "__main__":
    main()

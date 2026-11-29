#!/usr/bin/env python3
"""Generate offline offered-counter fixtures for five binary LAPIS classifiers."""

from __future__ import annotations

import argparse
import gzip
import json
import math
import random
from collections import Counter
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from e13_format5 import (
    CLASSES, DATA_DIR, FORMAT, MASKED_SLOTS, OBSERVER, Q14, SECOND, SPLITS,
    UINT32_MAX, abstain_reason, baseline, corpus_lock, encode, file_digest,
)

MIN_PPS, MAX_PPS = 500, 10_000_000
RATE_EDGES = tuple(round(MIN_PPS * (MAX_PPS / MIN_PPS) ** (i / 10)) for i in range(11))
GOLDEN_RATES = (1_000, 10_000, 100_000, 1_000_000, 10_000_000)
WINDOWS = 6
PARENTS_PER_BIN = dict(zip(SPLITS, (30, 15, 20)))
FRAME_BASE = dict(zip(CLASSES, (60, 208, 760, 680, 530)))

NORMAL_WORKLOADS = {
    "C_ARP": ("arp_probe_announcement", "arp_failover"),
    "C_ICMP": ("icmp_echo", "icmp_pmtud"),
    "C_TCP": ("tcp_short_high_cps", "tcp_syn_retransmit_restart", "tcp_bulk_10g_profile"),
    "C_UDP": ("udp_client", "quic_busy", "game_server_busy", "quic_initial_retry_migration"),
    "C_DNS": ("dns_resolver_busy", "dns_cache_burst", "dns_retransmit_large_truncated"),
}
HELD_OUT_WORKLOAD = dict(zip(CLASSES, (
    "arp_route_permission_change", "icmp_route_change", "tcp_restart_cold",
    "quic_cold_migration", "dns_cold_truncation",
)))
COMMON_NORMAL = ("steady_service", "flash_crowd", "shared_nat", "state_churn")
PRIMARY_INCIDENTS = {
    "C_ARP": ("arp_spoof", "arp_flood"),
    "C_ICMP": ("icmp_flood",),
    "C_TCP": ("tcp_syn_flood", "tcp_ack_flood", "tcp_rst_flood"),
    "C_UDP": ("udp_amplification", "udp_reflection"),
    "C_DNS": ("dns_unmatched_flood",),
}
INCIDENT_FRAME_RANGES = {
    "arp_spoof": (60, 84), "arp_flood": (60, 82),
    "icmp_flood": (64, 900),
    "tcp_syn_flood": (60, 104), "tcp_ack_flood": (60, 220), "tcp_rst_flood": (60, 112),
    "udp_amplification": (420, 1480), "udp_reflection": (90, 1260),
    "dns_unmatched_flood": (80, 1450),
}
COMMON_INCIDENTS = ("low_rate_pulsing", "pool_exhaustion", "multi_vector")
OPENERS = {"arp_probe_announcement", "tcp_short_high_cps", "tcp_syn_retransmit_restart",
           "tcp_restart_cold", "quic_initial_retry_migration", "quic_cold_migration", "icmp_echo"}
BUSY_MATCH = {
    "tcp_bulk_10g_profile": (9500, 9950),
    "quic_busy": (8500, 9500),
    "game_server_busy": (8500, 9500),
    "dns_resolver_busy": (9800, 9980),
}


def dump_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def split_rates(rng: random.Random) -> dict:
    result = {}
    assignments = [split for split in SPLITS for _ in range(PARENTS_PER_BIN[split])]
    for bin_id, (lo, edge) in enumerate(zip(RATE_EDGES, RATE_EDGES[1:])):
        splits = rng.sample(assignments, len(assignments))
        boundary = 0 if lo == MIN_PPS else len(splits) - 1 if edge == MAX_PPS else None
        if boundary is not None:
            hold = splits.index("holdout")
            splits[boundary], splits[hold] = splits[hold], splits[boundary]
        edges = [lo] + [
            round(lo * (edge / lo) ** (i / len(splits))) for i in range(1, len(splits))
        ] + [edge + int(edge == MAX_PPS)]
        reps = Counter()
        for i, split in enumerate(splits):
            segment = range(edges[i], edges[i + 1])
            rates = rng.sample(segment, WINDOWS)
            if i == boundary:
                endpoint = MIN_PPS if i == 0 else MAX_PPS
                if endpoint not in rates:
                    rates[0] = endpoint
            result[split, bin_id, reps[split]] = rates
            reps[split] += 1
    return result


def source_histogram(p: int, clients: int, top1: int, top8: int) -> Counter:
    """Histogram of exact offered packet counts per synthetic IPv4 ID or sender MAC."""
    histogram = Counter()

    def add_equal(total, sources):
        low, extra = divmod(total, sources)
        if low and sources > extra:
            histogram[low] += sources - extra
        if extra:
            histogram[low + 1] += extra

    if p:
        first, eight = p * top1 // 10_000, p * top8 // 10_000
        if first:
            histogram[first] += 1
        add_equal(eight - first, 7)
        add_equal(p - eight, max(1, clients - 8))
    return histogram


def frame_histogram(p: int, center: int, width: int) -> Counter:
    tail = p // 4
    bins = Counter()
    for size, count in ((center - width, tail), (center, p - 2 * tail), (center + width, tail)):
        if count:
            bins[size] += count
    return bins


def aggregate(p: int, cls: str, workload: str, rng: random.Random) -> dict:
    # E counts structurally valid packets that require contextual evidence.
    # Packet openers have no required predecessor and are excluded from E.
    good = rng.randint(9600, 10_000)
    required = rng.randint(6500, 9800)
    match = rng.randint(9050, 9980)
    clients = rng.randint(20, 600)
    top1 = rng.randint(50, 1600)
    top8 = rng.randint(top1 + 100, min(8 * top1, top1 + 2500))
    center = max(60, FRAME_BASE[cls] + rng.randint(-FRAME_BASE[cls] // 3, FRAME_BASE[cls] // 3))

    if workload in OPENERS:
        required = rng.randint(0, 7500)
    if workload in BUSY_MATCH:
        good = required = 10_000
        match = rng.randint(*BUSY_MATCH[workload])
    if workload == "tcp_bulk_10g_profile":
        center = rng.randint(960, 1470)
    if workload in {"tcp_short_high_cps", "tcp_syn_retransmit_restart", "tcp_restart_cold"}:
        center = rng.randint(60, 820)
    if workload in {"quic_busy", "game_server_busy", "quic_initial_retry_migration",
                    "quic_cold_migration"}:
        clients, top1, top8 = rng.randint(256, 2048), rng.randint(20, 70), rng.randint(80, 150)
        top8 = max(top1, top8)
        center = rng.randint(1200, 1420) if workload.startswith("quic") else rng.randint(900, 1380)
    if workload in {"dns_retransmit_large_truncated", "dns_cold_truncation"}:
        center = rng.randint(900, 1450)
    if workload == "shared_nat":
        top1 = rng.randint(4200, 7300)
        top8 = rng.randint(top1 + 300, 9900)
        match = rng.randint(9650, 10_000)
    if workload == "flash_crowd":
        match = rng.randint(9550, 10_000)
    if workload in {"state_churn", "arp_failover", "arp_route_permission_change", "icmp_route_change"}:
        match = rng.randint(6000, 9900)

    v = (p * good + 5000) // 10_000
    e = (v * required + 5000) // 10_000
    # Use a conservative integer interval for the requested verified strata.
    if workload in BUSY_MATCH and e:
        lo, hi = BUSY_MATCH[workload]
        verified = min(e * hi // 10_000, max((e * lo + 9999) // 10_000, (e * match + 5000) // 10_000))
    else:
        verified = (e * match + 5000) // 10_000
    width = rng.randint(0, min(center - 60, 1514 - center, max(6, center // 3)))
    return {
        "V": v, "E": e, "U": e - verified,
        "sources": source_histogram(p, clients, top1, top8),
        "frames": frame_histogram(p, center, width),
    }


def incident_component(p: int, cls: str, subtype: str, rng: random.Random) -> dict:
    lump = aggregate(p, cls, "steady_service", rng)
    center = rng.randint(*INCIDENT_FRAME_RANGES[subtype])
    width = rng.randint(0, min(center - 60, 1514 - center, max(6, center // 3)))
    lump["frames"] = frame_histogram(p, center, width)
    v = p * rng.randint(8500, 10_000) // 10_000
    if subtype == "tcp_syn_flood":
        # Initial SYNs can be valid openers. No synthetic mismatch is assigned
        # to a packet solely because the episode is labelled ATTACK.
        lump.update(V=p, E=0, U=0)
    else:
        e = v * rng.randint(6800, 10_000) // 10_000
        lump.update(V=v, E=e, U=e * rng.randint(7000, 10_000) // 10_000)
    return lump


def observation(p: int, lump: dict, history: list[int], capacity: int) -> dict:
    counts = []
    for count, multiplicity in sorted(lump["sources"].items(), reverse=True):
        counts.extend([count] * min(8 - len(counts), multiplicity))
        if len(counts) == 8:
            break
    return {
        "P": p, "U": lump["U"], "V": lump["V"], "S1": counts[0] if counts else 0,
        "S8": sum(counts), "Bc": sum(min(n, Q14) * count for n, count in lump["frames"].items()),
        "D": SECOND, "H": baseline(history), "l3_rate": capacity,
        "complete_window": True, "single_epoch": True, "complete_state": True,
        "complete_sources": True, "capacity_scope_matches": True,
    }


def record(parent: str, trace: str, split: str, cls: str, epoch: int, workload: str,
           scenario: str, subtype: str | None, pps: int, incident_pps: int,
           history: list[int], capacity: int, rng: random.Random) -> dict:
    # The episode schedule determines the label before constructing the observation.
    y = int(incident_pps > 0)
    lump = aggregate(pps - incident_pps, cls, workload, rng)
    background_required = lump["E"]
    if y:
        incident = incident_component(incident_pps, cls, subtype, rng)
        for key in ("V", "E", "U"):
            lump[key] += incident[key]
        for key in ("sources", "frames"):
            lump[key].update(incident[key])
    obs = observation(pps, lump, history, capacity)
    return {
        "format": FORMAT, "cls": CLASSES.index(cls), "class": cls,
        "split": split, "parent_id": parent, "trace_id": trace, "window": epoch,
        "workload": workload, "scenario": scenario, "subtype": subtype,
        "site": f"{split}-site-{int(parent.split('-')[1 if split == 'golden' else 2]) % 5}",
        "observer": OBSERVER, "coverage": {"attributed": pps, "unattributed": 0,
            "state_required": lump["E"], "state_matched": lump["E"] - lump["U"],
            "background_state_required": background_required},
        "ground_truth": {"source": "synthetic_episode_schedule", "y": y,
            "label": "ATTACK" if y else "NORMAL", "incident_packets": incident_pps,
            "background_packets": pps - incident_pps},
        "rate_pps": pps, "observation": obs, "history_P": history,
        "snapshot_id": f"{parent}/{cls}/baseline", "capacity_generation": f"{parent}/{cls}/capacity",
        "source_histogram": sorted(lump["sources"].items()),
        "frame_histogram": sorted(lump["frames"].items()),
        "enc": encode(obs), "abstain": abstain_reason(obs),
    }


def generate(seed: int):
    rng = random.Random(seed)
    assigned_rates = split_rates(rng)
    for split in SPLITS:
        for bin_id in range(len(RATE_EDGES) - 1):
            for rep in range(PARENTS_PER_BIN[split]):
                parent = f"{split}-{bin_id:02}-{rep:03}"
                rates = assigned_rates[split, bin_id, rep]
                center = sum(rates) // WINDOWS
                shared_multi = rep % 8 == 0
                for cls in CLASSES:
                    workload_options = COMMON_NORMAL + NORMAL_WORKLOADS[cls]
                    if split == "holdout":
                        workload_options += (HELD_OUT_WORKLOAD[cls],)
                    workload = workload_options[(rep + bin_id) % len(workload_options)]
                    if workload == "tcp_bulk_10g_profile" and min(rates) < 100_000:
                        workload = "tcp_short_high_cps"
                    incident_options = PRIMARY_INCIDENTS[cls] + COMMON_INCIDENTS[:-1]
                    scenario = "multi_vector" if shared_multi else incident_options[(rep + bin_id) % len(incident_options)]
                    subtype = scenario if scenario in PRIMARY_INCIDENTS[cls] else rng.choice(PRIMARY_INCIDENTS[cls])
                    if scenario == "pool_exhaustion":
                        subtype = rng.choice(tuple(s for s in PRIMARY_INCIDENTS[cls] if s != "tcp_syn_flood"))
                    ratio = rng.uniform(3.35, 9.2) if workload == "flash_crowd" else rng.uniform(0.55, 3.8)
                    history = [max(1, round(center / ratio * rng.uniform(0.90, 1.10))) for _ in range(31)]
                    capacity_ratio = rng.uniform(0.018, 0.06) if scenario == "pool_exhaustion" else math.exp(
                        rng.uniform(math.log(0.035), math.log(2.8)))
                    capacity = max(1, round(center * capacity_ratio))
                    # Use one matched counterfactual at each rate. Fit one model
                    # per protocol; a deployment links simultaneous class windows.
                    for epoch, p in enumerate(rates):
                        if scenario == "low_rate_pulsing":
                            fraction = rng.uniform(0.01, 0.035) if epoch % 2 == 0 else rng.uniform(0.045, 0.09)
                        elif scenario == "pool_exhaustion":
                            fraction = rng.uniform(0.62, 0.92)
                        elif scenario == "multi_vector":
                            fraction = rng.uniform(0.06, 0.8)
                        else:
                            fraction = rng.uniform(0.16, 0.96)
                        incident_count = max(1, round(p * fraction))
                        pulsing = scenario == "low_rate_pulsing"
                        arms = ("phase_a", "phase_b") if pulsing else ("control", "incident")
                        active_arm = arms[epoch % 2] if pulsing else "incident"
                        for arm in arms:
                            injected = incident_count if arm == active_arm else 0
                            trace = f"{parent}/{arm}" if shared_multi else f"{parent}/{cls}/{arm}"
                            row = record(parent, trace, split, cls, epoch, workload,
                                scenario if injected else workload,
                                subtype if injected else None, p, injected, history, capacity, rng)
                            row["episode_scenario"] = scenario if pulsing or injected else workload
                            yield row


def golden_history() -> list[int]:
    h_packets = 500
    history = [h_packets]
    for i in range(30):
        delta = 4 if i % 2 == 0 else -4
        history.append(h_packets + 8 * delta)
        h_packets += delta
    return history


def golden_vectors() -> dict:
    rng = random.Random(521958)
    scales = []
    paired = []
    worst = []
    boundaries = []
    pulse = []
    cap_contexts = []
    history = golden_history()
    for cls in CLASSES:
        anchor = {
            "V": 996, "U": 90, "E": 950,
            "sources": Counter({250: 1, 70: 7, 13: 20}),
            "frames": frame_histogram(1000, max(64, FRAME_BASE[cls]), 4),
        }
        for case in ("joint", "baseline_fixed", "capacity_fixed", "both_fixed"):
            for p in GOLDEN_RATES:
                scale = p // 1000
                h = history if case in {"baseline_fixed", "both_fixed"} else [n * scale for n in history]
                cap = 150 if case in {"capacity_fixed", "both_fixed"} else 150 * scale
                lump = {
                    "V": anchor["V"] * scale, "U": anchor["U"] * scale, "E": anchor["E"] * scale,
                    "sources": {n * scale: count for n, count in anchor["sources"].items()},
                    "frames": {n: count * scale for n, count in anchor["frames"].items()},
                }
                obs = observation(p, lump, h, cap)
                scales.append({
                    "class": cls, "case": case, "rate_pps": p, "observation": obs, "history_P": h,
                    "state_required": lump["E"], "source_histogram": sorted(lump["sources"].items()),
                    "frame_histogram": sorted(lump["frames"].items()), "expected_enc": encode(obs),
                })

        # Exogenous policy and raw telemetry are varied by the replay consumer.
        # Nothing from those objects is passed to the encoder.
        obs = observation(1000, anchor, history, 150)
        paired.append({
            "class": cls, "observation": obs, "history_P": history,
            "expected_enc": encode(obs), "expected_event_slot_13": 0,
            "variants": [
                {"policy": {"S2": 0, "S4": 0, "S5": 0, "mode": 0, "effective_budget": 150},
                 "challenge": False, "raw_masked": {str(i): 0 for i in sorted(MASKED_SLOTS | {13})}},
                {"policy": {"S2": 1, "S4": 1, "S5": 1, "mode": 2, "effective_budget": 12},
                 "challenge": True, "raw_masked": {str(i): 1000 - i for i in sorted(MASKED_SLOTS | {13})}},
            ],
        })

        workloads = NORMAL_WORKLOADS[cls] + ("flash_crowd", "shared_nat", "state_churn", HELD_OUT_WORKLOAD[cls])
        for workload in workloads:
            rates = (100_000, 1_000_000, 10_000_000) if workload == "tcp_bulk_10g_profile" else (100_000,)
            folds = (1,)
            if workload == "flash_crowd":
                rates, folds = (120_000,), (3, 5, 10)
            for p, fold, pressure in product(rates, folds, ("below_capacity", "overload")):
                group = f"golden-{CLASSES.index(cls)}-{len(worst):03}"
                history_p = [p // fold] * 31
                row = record(group, group, "golden", cls, 0, workload, workload, None,
                             p, 0, history_p, p, rng)
                obs = row["observation"]
                if workload == "tcp_bulk_10g_profile" and p == 1_000_000:
                    row["frame_histogram"] = [[1226, p]]
                    obs["Bc"] = 1226 * p
                    row["target_wire_bps"] = 10_000_000_000
                row["modeled_wire_bps"] = 8 * (obs["Bc"] + 24 * p)
                obs["l3_rate"] = max(1, obs["U"] // 2) if pressure == "overload" else p
                row["enc"] = encode(obs)
                row["pressure"] = pressure
                row["baseline_fold"] = fold
                worst.append(row)

        base = observation(1000, anchor, history, 150)
        for name, override, reason in (
            ("partial_window", {"complete_window": False}, "partial_window"),
            ("mixed_epoch", {"single_epoch": False}, "mixed_epoch"),
            ("blind_egress", {"complete_state": False}, "missing_required_state"),
            ("state_eviction", {"complete_state": False}, "missing_required_state"),
            ("missing_source_id", {"complete_sources": False}, "missing_source_id"),
            ("mismatched_scope", {"capacity_scope_matches": False}, "capacity_scope_mismatch"),
            ("cold_baseline", {"H": 0}, "cold_baseline"),
            ("unconfigured_capacity", {"l3_rate": 0}, "unconfigured_capacity"),
            ("empty_window", {"P": 0, "U": 0, "V": 0, "S1": 0, "S8": 0, "Bc": 0}, "too_few_packets"),
            ("127_packets", {"P": 127, "U": 12, "V": 121, "S1": 20, "S8": 70,
                             "Bc": 60 * 127}, "too_few_packets"),
            ("128_packets", {"P": 128, "U": 12, "V": 122, "S1": 20, "S8": 70, "Bc": 60 * 128}, None),
            ("bad_partition", {"U": 997}, "invalid_arithmetic"),
            ("wide_quotient", {"P": UINT32_MAX, "U": UINT32_MAX - 1, "V": UINT32_MAX,
                               "S1": UINT32_MAX, "S8": UINT32_MAX, "Bc": Q14 * UINT32_MAX,
                               "D": SECOND, "l3_rate": UINT32_MAX}, None),
        ):
            obs = base | override
            boundaries.append({"class": cls, "case": name, "observation": obs,
                               "expected_abstain": reason, "expected_enc": encode(obs)})
        group = f"golden-{CLASSES.index(cls)}-pulse"
        for epoch, injected in enumerate((0, 20, 0, 55, 0)):
            pulse.append(record(group, group, "golden", cls, epoch, "steady_service",
                "low_rate_pulsing", PRIMARY_INCIDENTS[cls][0], 1000, injected, history, 500, rng))
        for row, maximum in (
            (next(r for r in worst if r["class"] == cls and r["pressure"] == "overload"), "ATTACK"),
            (pulse[-4], "NORMAL_OR_SUSPECT"),
        ):
            obs = row["observation"]
            cap_contexts.append({
                "class": cls, "trace_id": row["trace_id"], "window": row["window"],
                "ground_truth": row["ground_truth"]["label"], "expected_maximum": maximum,
                "legacy_cap_inputs": {
                    "pps": row["rate_pps"], "floor_pps": 128, "l3_rate": obs["l3_rate"],
                    "unvr_permille": 1000 * obs["U"] // obs["P"],
                    "pool_permille": 1000 * obs["U"] // obs["l3_rate"],
                    "vs_permille": 1000, "l4_pressure": False,
                },
            })

    syn_only = next(f for f in scales if f["class"] == "C_TCP" and f["case"] == "joint")
    syn_only_obs = syn_only["observation"] | {"U": 0, "V": 1000}
    ambiguity = {
        "class": "C_TCP", "case": "legal_initial_syn_only",
        "observation": syn_only_obs, "history_P": syn_only["history_P"], "state_required": 0,
        "expected_enc": encode(syn_only_obs), "excluded_from_training": True,
        "labels": {"flash_crowd": "NORMAL", "tcp_syn_flood": "ATTACK"},
    }

    return {
        "format": FORMAT, "scale": scales, "pre_action_pairs": paired,
        "worst_case_benign": worst, "boundaries": boundaries, "pulse_timeline": pulse,
        "legacy_cap_contexts": cap_contexts, "ambiguous_observations": [ambiguity],
    }


def write_corpus(directory: Path, seed: int) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory) as stage:
        staging = Path(stage)
        outputs = {}
        rows = generate(seed)
        row = next(rows, None)
        for split in SPLITS:
            filename = f"{split}.jsonl.gz"
            path = staging / filename
            count = 0
            with path.open("wb") as destination:
                with gzip.GzipFile(filename="", fileobj=destination, mode="wb", mtime=0) as archive:
                    while row is not None and row["split"] == split:
                        archive.write((json.dumps(row, separators=(",", ":")) + "\n").encode("utf-8"))
                        count += 1
                        row = next(rows, None)
            outputs[filename] = {"sha256": file_digest(path), "rows": count}
        if row is not None:
            raise ValueError("corpus has rows outside the declared split order")

        golden = "golden_vectors.json"
        dump_json(staging / golden, golden_vectors())
        outputs[golden] = {"sha256": file_digest(staging / golden)}
        manifest = {
            "format": FORMAT, "abi": 10, "classes": list(CLASSES), "model_type": "per_class_binary",
            "active_slots": [i for i in range(13) if i not in MASKED_SLOTS],
            "masked_slots": sorted(MASKED_SLOTS), "seed": seed,
            "label_mapping": {"NORMAL": 0, "ATTACK": 1}, "ground_truth": "synthetic_episode_schedule",
            "grid": {"duration_ns": SECOND, "origin": "parent-relative", "windows_per_trace": WINDOWS,
                     "baseline_history_windows": 31, "freeze": "before episode"},
            "scale": {"rate_bin_edges_pps": RATE_EDGES, "parents_per_bin": PARENTS_PER_BIN,
                      "rate_matching": "exact per class, split, parent window and label"},
            "split": {"key": "parent_id", "trace_key": "trace_id", "unseen_sites": True,
                      "unseen_rates": True, "holdout_only_workloads": HELD_OUT_WORKLOAD},
            "observer": {
                "version": OBSERVER, "kind": "synthetic aggregate fixtures",
                "scope": "offered Ethernet ingress IPv4 and ARP, per site, class and service cohort",
                "attribution": "scenario protocol and service cohort fixed before policy, including "
                    "attributable invalid structure; IPv4 source, ARP sender MAC; DNS distinct from UDP",
                "state": "fixtures declare outcomes of complete contextual lookup independently of policy; "
                    "synthetic partitions model opener, matched, unmatched and malformed counts",
                "context": {
                    "C_ARP": "authoritative IPv4/MAC binding where required; probe may open",
                    "C_ICMP": "echo request/reply match; PMTUD cohort presumes authoritative quoted-packet evidence",
                    "C_TCP": "observed stream or handshake progression for packets that require it; initial SYN opens",
                    "C_UDP": "observed association for client traffic; application state for server traffic",
                    "C_DNS": "outstanding query with source/destination address and port, ID and question per RFC 5452",
                },
                "lifecycle": "supplied by synthetic ground truth; no timer, packet parser, duplicate resolution, "
                    "TTL, cross-window state recovery or eviction implementation",
                "visibility": "complete bidirectional evidence or authoritative binding stipulated for eligible rows; "
                    "missing sources, state and incompatible capacity illustrated in abstain fixtures",
                "frame_length": "Ethernet L2 bytes without FCS; synthetic padding through 60 bytes, no offloads, "
                    "no VLAN tags in this corpus; wire-rate illustration adds FCS, preamble/SFD and IFG (24 bytes)",
                "capacity": "nominal packets/s, pinned per parent/class; same cohort as offered counters",
                "coverage_gaps": ["real trace parser and authoritative transaction evidence", "IPv6 outside E13",
                    "fragments and DNS TCP fallback", "non-echo ICMP without authoritative context",
                    "opaque UDP-server state", "live partial observability, RSS, sampling and sketch error",
                    "closed-loop behavior and live 10 Gb/s or 10 Mpps"],
            },
            "files": outputs,
        }
        dump_json(staging / "manifest.json", manifest)
        with corpus_lock(directory, exclusive=True):
            for name in (*outputs, "manifest.json"):
                (staging / name).replace(directory / name)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--seed", type=int, default=521957)
    args = parser.parse_args()
    manifest = write_corpus(args.out_dir, args.seed)
    print(f"Wrote {sum(f.get('rows', 0) for f in manifest['files'].values()):,} windows to {args.out_dir}")


if __name__ == "__main__":
    main()

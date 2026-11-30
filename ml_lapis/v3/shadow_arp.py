#!/usr/bin/env python3
"""Replay, train and verify the scoped LAPIS v3 ARP shadow bank."""

import argparse
import hashlib
import ipaddress
import json
import sys
from bisect import bisect_left, bisect_right
from collections import Counter
from fractions import Fraction
from pathlib import Path
from statistics import median
from types import SimpleNamespace

if __package__:
    from .compare_capture_v3 import SIZE_CEILINGS, arp_category, compare, decode, l3_offset, load_windows, packets
else:
    from compare_capture_v3 import SIZE_CEILINGS, arp_category, compare, decode, l3_offset, load_windows, packets

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from eval_suite.v3_capture_evidence import read, validate_native_bundle
from eval_suite.v3_shadow_evidence import detection, validate_intervals, verdict_totals
from scripts.export_bundle_bank import load_v3_shadow, validate_v3_monotone

NS = 10**9
SLICE_NS = NS // 16
Q14 = 16384
LIMITS = 950_000_000, 1_050_000_000
CUTOFFS = ("min_packets", "min_burst_packets", "min_transactions")
COUNTERS = ("malformed", "opener", "verified", "unmatched", "unknown", "outside_scope",
            "arp_acd", "arp_unbound_reply")
DISTRIBUTIONS = ("base_unmatched", "base_open", "base_churn", "base_spray", "base_top8", "base_burst")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ratio(a, b):
    return min(Q14, Q14 * a // b) if b else 0


def normalized(values):
    scaled = [Fraction(Q14 * value, sum(values)) for value in values]
    bins = [int(value) for value in scaled]
    order = sorted(range(8), key=lambda i: (bins[i] - scaled[i], i))
    for i in order[:Q14 - sum(bins)]:
        bins[i] += 1
    return bins


def raw_stats(row):
    p, n, t = row["packets"], row["packets"] - row["verified"], row["verified"] + row["unmatched"]
    d = row["duration"]
    peak = 16 * max(row["sub_nonverified"])
    dist = (ratio(row["unmatched"], p), ratio(row["opener"], p),
            ratio(row["new_sources"], row["sources"]), ratio(row["sources"], p),
            ratio(row["top8_nonverified"], p), ratio(max(0, peak - n), peak))
    return n, t, p * NS // d, n * NS // d, dist


def eligibility(row, cutoffs):
    p = row["packets"]
    n, t = p - row["verified"], row["verified"] + row["unmatched"]
    if not p:
        return "no_traffic"
    if not row["history"]:
        return "history"
    if (p < cutoffs["min_packets"] or 0 < n < cutoffs["min_burst_packets"]
            or 0 < t < cutoffs["min_transactions"]):
        return "insufficient_samples"
    return None


def encode(row, bank):
    reason = eligibility(row, bank)
    if reason:
        return reason, None
    p = row["packets"]
    b = bank["baseline"]
    n, t, r, rn, dist = raw_stats(row)
    k = bank["scope"]["l3_rate"] * row["duration"] // NS
    a = max(0, n - k // 8)
    baseline = [b[key] for key in DISTRIBUTIONS]
    baseline[0] = min(baseline[0], 4096)
    u, o, churn, spray, top, burst = (max(0, value - base) for value, base in zip(dist, baseline))
    size = sum(abs(x - y) for x, y in zip(normalized(row["size"]), b["base_size"])) // 2
    prev = row["prev_nonest_pps"]
    return None, [
        ratio(max(0, r - b["base_pps"]), r), ratio(max(0, rn - b["base_nonest_pps"]), rn),
        ratio(a, a + k), ratio(row["malformed"], p), u, ratio(row["unmatched"], t), o,
        size, 0, churn, spray, top, burst,
        ratio(max(0, rn - prev), max(rn, prev) + b["base_nonest_pps"]),
    ]


def predict(model, features):
    margin = model["base_score_q10"]
    for tree in model["trees"]:
        node = tree["nodes"][0]
        while node["feature"] != 255:
            side = "left" if features[node["feature"]] <= node["threshold"] else "right"
            node = tree["nodes"][node[side]]
        margin += node["leaf_q10"]
    return margin


def arp_semantics(packet, frame):
    if packet["arpop"] == 2:
        return "reply"
    if (frame[:6] == b"\xff" * 6 and packet["sha"] == packet["smac"] and packet["dst"]):
        if packet["src"] == 0:
            return "probe"
        if packet["src"] == packet["dst"]:
            return "announcement"
    return "request"


def session_evidence(directory, session, scope, ordered, windows):
    spec = session.get("capture_evidence")
    if not spec:
        raise ValueError("testbed session requires hashed raw capture evidence")
    root = directory / spec["directory"]
    names = {"collection.json", "commands.jsonl", "links-active.json", "events.jsonl", "lapis.conf",
             "ingress.log", "reverse.log", "forwarded.log", "forwarded.pcap"}
    if set(spec["sha256"]) != names or any(digest(root / name) != h for name, h in spec["sha256"].items()):
        raise ValueError(f"{root}: raw capture evidence is incomplete or differs")
    full_order, original = load_windows(root / "events.jsonl")
    if (not set(ordered) <= set(full_order)
            or any(windows[key] != original[key] for key in ordered)):
        raise ValueError(f"{root}: replay events differ from the same-session observer recording")
    with (root / "events.jsonl").open() as stream:
        starts = [ev for line in stream if line.strip() and (ev := json.loads(line)).get("ev") == "start"]
    generation = windows[ordered[0]][0]["generation"]
    if len(starts) != 1 or starts[0].get("configured_generation") != generation:
        raise ValueError(f"{root}: missing same-generation observer startup")
    boot = starts[0]["boot_id"]
    config = dict(line.split("=", 1) for line in (root / "lapis.conf").read_text().splitlines() if "=" in line)
    # Current testbed collectors use x86. cfg_store prints network-order IPv4 as host integers.
    addr = {key: int.from_bytes(ipaddress.IPv4Address(scope[key]).packed, "little")
            for key in ("gateway_ip", "protected_ip", "peer_ip")}
    mac = int(scope["peer_mac"].replace(":", ""), 16)
    peer_ip, peer_mac, udp_port = map(int, config["v3_scope"].split(","))
    if (not boot or starts[0].get("v3_observe") is not True or starts[0].get("xdp") != ["native", "native"]
            or int(config["bundle_gen_id"]) != generation or config["v3_observe"] != "1"
            or int(config["gateway_ip"]) != addr["gateway_ip"] or int(config["protected_ip"]) != addr["protected_ip"]
            or (peer_ip, peer_mac) != (addr["peer_ip"], mac) or int(config["l3_rate_0"]) != scope["l3_rate"]):
        raise ValueError(f"{root}: effective observer scope differs from the ARP manifest")
    interfaces = ((starts[0]["out"], scope["outside_if"]), (starts[0]["in"], scope["inside_if"]))
    validated = validate_native_bundle(root, interfaces, ordered[0][0], ordered[-1][1])
    for direction in ("ingress", "reverse"):
        raw = validated["capture"][direction]
        supplied = session[direction]
        if ((directory / supplied["pcap"]).resolve() != (root / raw["pcap"]).resolve() or
                any(supplied.get(k) != raw[k] for k in
                    ("sha256", "start_mono_ns", "end_mono_ns", "kernel_drops"))):
            raise ValueError(f"{root}: {direction} does not match raw capture evidence")
    xdp = validated["clocks"]["xdp"]
    if session["pcap_minus_mono_ns"] != xdp["offset_ns"] or session["clock_bound_ns"] != xdp["bound_ns"]:
        raise ValueError(f"{root}: replay clock differs from captured clock")
    return f"{boot}:{generation}", udp_port


def stimulus_intervals(directory, session, scope, intervals):
    """Bind the preregistered packet identities to one capture, direction and scope."""
    if not any(row["label"] == 1 for row in intervals):
        return {}
    spec = session.get("stimulus")
    if not spec:
        raise ValueError("positive testbed labels require a same-session stimulus manifest")
    path = directory / spec["path"]
    if digest(path) != spec["sha256"]:
        raise ValueError("stimulus manifest SHA-256 differs")
    stimulus = read(path)
    if (stimulus["campaign"] != session["campaign"] or stimulus["direction"] != "ingress"
            or stimulus["scope"] != scope or stimulus["ingress_sha256"] != session["ingress"]["sha256"]):
        raise ValueError("stimulus campaign, capture, direction or scope differs")
    actual = {}
    expected = {(row["start_ns"], row["end_ns"]) for row in intervals if row["label"] == 1}
    for row in stimulus["intervals"]:
        key = (row["start_ns"], row["end_ns"])
        fingerprints = row["frames"]
        if (key not in expected or key in actual or not fingerprints
                or any(not isinstance(f, str) or len(f) != 64 or any(c not in "0123456789abcdef" for c in f)
                       for f in fingerprints)):
            raise ValueError("invalid stimulus interval or frame SHA-256")
        actual[key] = set(fingerprints)
    if set(actual) != expected:
        raise ValueError("missing stimulus identity for a positive interval")
    return actual


def session_rows(directory, session, scope, testbed=False):
    events = directory / session["events"]
    ordered, windows = load_windows(events)
    starts = [start for start, _, _ in ordered]
    intervals = validate_intervals(session["labels"])
    positives = stimulus_intervals(directory, session, scope, intervals) if testbed else {}
    identity, udp_port = session_evidence(directory, session, scope, ordered, windows) if testbed else (None, 9000)
    fingerprints = set().union(*positives.values())
    bound = session["clock_bound_ns"]
    if type(bound) is not int or not 0 <= bound < SLICE_NS // 2:
        raise ValueError("invalid PCAP clock uncertainty")
    offset = session["pcap_minus_mono_ns"]
    captures = {}
    hashes = []
    for direction in ("ingress", "reverse"):
        capture = session[direction]
        path = directory / capture["pcap"]
        fingerprint = digest(path)
        if (capture["kernel_drops"] != 0 or fingerprint != capture["sha256"] or
                capture["start_mono_ns"] > starts[0] - bound or
                capture["end_mono_ns"] < ordered[-1][1] + bound):
            raise ValueError(f"{path}: loss, digest mismatch or incomplete measurement interval")
        captures[direction] = path
        hashes.append(fingerprint)
    if hashes[0] == hashes[1] or not all(session["pre_verdict"][d] is True for d in captures):
        raise ValueError("separate observations from both pre-verdict hooks are required")
    # Consume the reverse PCAP as well to validate its on-disk frame and time format.
    if not sum(1 for _ in packets(captures["reverse"], 1, offset)):
        raise ValueError("empty reverse PCAP")
    gateway = int(ipaddress.IPv4Address(scope["gateway_ip"]))
    protected = int(ipaddress.IPv4Address(scope["protected_ip"]))
    peer = (int(ipaddress.IPv4Address(scope["peer_ip"])), bytes.fromhex(scope["peer_mac"].replace(":", "")))
    if testbed:
        parity = compare(SimpleNamespace(events=events, ingress=captures["ingress"], reverse=captures["reverse"],
                                         protected_ip=protected, gateway_ip=gateway, arp_peer=peer,
                                         udp_echo_port=udp_port, pcap_minus_mono_ns=offset, clock_bound_ns=bound,
                                         capture_start_ns=max(session[d]["start_mono_ns"] for d in captures),
                                         capture_end_ns=min(session[d]["end_mono_ns"] for d in captures),
                                         exclude_incomplete=True))
        if parity["mismatches"]:
            raise ValueError(f"{events}: same-session two-direction replay differs")
    observed = [Counter() for _ in ordered]
    stimulus_arrivals = {}
    sources = [Counter() for _ in ordered]
    nonest = [Counter() for _ in ordered]
    excluded = set()
    for stamp, direction, frame in packets(captures["ingress"], 0, offset):
        if not starts[0] - bound <= stamp <= ordered[-1][1] + bound:
            continue
        try:
            ether, _ = l3_offset(frame)
        except ValueError:
            # The kernel marks parser ambiguity in quality for the epoch.
            continue
        if ether != 0x0806:
            continue
        i = bisect_right(starts, stamp) - 1
        in_epoch = i >= 0 and stamp < ordered[i][1]
        try:
            decoded = decode(frame, direction, protected, gateway)
        except ValueError:
            if in_epoch:
                observed[i]["arp_incomplete"] += 1
            continue
        if not decoded or not decoded[0]["is_arp"]:
            if in_epoch:
                observed[i]["arp_other_scope"] += 1
            continue
        if bound:
            for j in (i, i + 1):
                if 0 <= j < len(starts) and abs(stamp - starts[j]) <= bound:
                    excluded.update((j - 1, j))
            if abs(stamp - ordered[-1][1]) <= bound:
                excluded.add(len(starts) - 1)
        if i < 0 or stamp >= ordered[i][1]:
            continue
        packet, l3 = decoded
        category, detail = arp_category(packet, l3 != 14, peer)
        c = observed[i]
        c[f"arp_type_{arp_semantics(packet, frame)}"] += 1
        if fingerprints and (fingerprint := hashlib.sha256(frame).hexdigest()) in fingerprints:
            matching = any(lo + bound < stamp < hi - bound and fingerprint in declared
                           for (lo, hi), declared in positives.items())
            if not matching or category == "outside_scope":
                c["stimulus_not_confirmed"] += 1
            elif ordered[i][0] + bound < stamp < ordered[i][1] - bound:
                c["stimulus_arrived"] += 1
                stimulus_arrivals.setdefault(i, stamp)
        c[category] += 1
        if detail:
            c[detail] += 1
        if category == "outside_scope":
            continue
        c["packets"] += 1
        c["bytes"] += len(frame)
        c["size", bisect_left(SIZE_CEILINGS, len(frame))] += 1
        sources[i][packet["smac"]] += 1
        if category != "verified":
            nonest[i][packet["smac"]] += 1
            phase = stamp - starts[i]
            c["sub", min(phase // SLICE_NS, 15)] += 1
            if bound and any(abs(phase - j * SLICE_NS) <= bound for j in range(1, 16)):
                excluded.add(i)
    previous = None
    for i, (start, end, epoch) in enumerate(ordered):
        e = windows[ordered[i]][0]
        if e["schema"] != 5:
            raise ValueError("ARP shadow requires observer schema 5")
        c = observed[i]
        row = {k: c[k] for k in (*COUNTERS, "packets", "bytes")}
        row["size"] = [c["size", j] for j in range(8)]
        row["sub_nonverified"] = [c["sub", j] for j in range(16)]
        row["duration"] = end - start
        row["sources"] = len(sources[i])
        row["top8_nonverified"] = sum(sorted(nonest[i].values(), reverse=True)[:8])
        row["history"] = previous is not None
        row["new_sources"] = len(sources[i].keys() - sources[i - 1].keys()) if previous is not None else 0
        row["prev_nonest_pps"] = previous if previous is not None else 0
        comparable = i not in excluded and i - 1 not in excluded
        reason = None
        if e["quality"] or e["ingress"]["context_errors"] or c["arp_incomplete"]:
            reason = "capture_quality"
        elif not LIMITS[0] <= end - start <= LIMITS[1]:
            reason = "epoch_jitter"
        elif row["unknown"]:
            reason = "unknown_evidence"
        if i not in excluded and not e["quality"]:
            for field in (*COUNTERS, "packets", "bytes", "size", "sub_nonverified"):
                if row[field] != e["ingress"][field]:
                    raise ValueError(f"{events}: epoch {epoch} {field} differs from PCAP")
            if row["sources"] != e["sources"] or row["top8_nonverified"] != e["top8_nonverified"]:
                raise ValueError(f"{events}: epoch {epoch} exact source aggregation differs from PCAP")
        if any(record["capture_drops"] for record in windows[ordered[i]].values()):
            raise ValueError(f"{events}: incomplete event stream")
        if i in excluded or reason:
            previous = None
        else:
            previous = raw_stats(row)[3]
        row.update(epoch=epoch, start_ns=start, end_ns=end, comparable=comparable, reason=reason, event=e,
                   session_identity=identity, stimulus_arrival_ns=stimulus_arrivals.get(i), stimulus_not_confirmed=c["stimulus_not_confirmed"],
                   packet_evidence={k: v for k, v in c.items() if isinstance(k, str) and
                                    (k.startswith("arp_") or k.startswith("stimulus_") or k in COUNTERS) and v})
        yield row, tuple(hashes)


def label_for(row, intervals):
    return next((p["label"] for p in intervals
                 if p["start_ns"] <= row["start_ns"] and row["end_ns"] <= p["end_ns"]), None)


def label_exclusion(row, label, testbed):
    if testbed and label == 1 and row["stimulus_arrival_ns"] is None:
        return "positive_arrival_unconfirmed"
    if testbed and label == 0 and (row["stimulus_arrival_ns"] is not None
                                  or row["stimulus_not_confirmed"] or row["unmatched"]):
        return "benign_label_conflict"
    return None


def freeze_baseline(sessions):
    scalars, histograms = [], []
    for rows in sessions:
        benign = [row for row, label in rows if label == 0 and row["packets"] and row["history"]]
        if not benign:
            continue
        stats = [raw_stats(row) for row in benign]
        scalars.append([int(median(values)) for values in zip(
            *((r, rn, *dist) for _, _, r, rn, dist in stats))])
        size = [sum(row["size"][i] for row in benign) for i in range(8)]
        histograms.append([Fraction(value, sum(size)) for value in size])
    if len(scalars) < 2:
        raise ValueError("need eligible benign observations from at least two independent train sessions")
    return dict(zip(("base_pps", "base_nonest_pps", *DISTRIBUTIONS),
                    (int(median(values)) for values in zip(*scalars))),
                base_size=normalized([sum(values) for values in zip(*histograms)]))


def development_data(plan, directory):
    cutoffs = {name: plan[name] for name in CUTOFFS}
    if any(type(v) is not int or not 1 <= v <= 0xffffffff for v in cutoffs.values()):
        raise ValueError("invalid ARP sample cutoff")
    splits = {"train": [], "calibration": []}
    groups, hashes, identities = {}, set(), set()
    support = []
    testbed = plan.get("provenance") == "testbed"
    for session in plan["sessions"]:
        split, group = session["split"], session["campaign"]
        if split not in splits or not group or group in groups and groups[group] != split:
            raise ValueError("campaign overlaps across splits")
        groups[group] = split
        rows = []
        counts = {"benign": Counter(), "positive": Counter(), "unlabeled": Counter()}
        intervals = validate_intervals(session["labels"])
        packet_evidence = Counter()
        for row, captures in session_rows(directory, session, plan["scope"], testbed):
            packet_evidence.update(row["packet_evidence"])
            label = label_for(row, intervals)
            cohort = counts[{0: "benign", 1: "positive", None: "unlabeled"}[label]]
            cohort["windows"] += 1
            cohort["max_packets"] = max(cohort["max_packets"], row["packets"])
            reason = label_exclusion(row, label, testbed)
            if reason is None:
                reason = "clock_ambiguous" if not row["comparable"] else row["reason"]
            if label is not None and reason is None:
                rows.append((row, label))
            cohort[reason or eligibility(row, cutoffs) or "eligible"] += 1
        identity = row["session_identity"]
        if hashes.intersection(captures) or identity in identities:
            raise ValueError("reused capture or observer session in training/calibration")
        if identity is not None:
            identities.add(identity)
        hashes.update(captures)
        splits[split].append(rows)
        support.append({"campaign": group, "split": split, "session_identity": identity, "pcap_sha256": captures,
                        "packet_evidence": packet_evidence, **counts})
    return splits, groups, hashes, support


def train(plan, directory):
    from export_v3_models import serialize_gbdt_model, train_mono_gbdt

    bank = {
        "schema": "lapis-v3-shadow-arp-v2", "abi": 12, "observer_schema": 5,
        "feature_schema": 2, "role": "arp-gateway", "scope": plan["scope"],
        **{name: plan[name] for name in CUTOFFS},
    }
    splits, groups, hashes, support = development_data(plan, directory)
    score_counts = {split: Counter(label for rows in sessions for row, label in rows
                                   if eligibility(row, bank) is None)
                    for split, sessions in splits.items()}
    for split, counts in score_counts.items():
        if min(counts[0], counts[1]) < 16:
            raise ValueError(f"{split}: need 16 eligible windows per label (benign={counts[0]}, positive={counts[1]})")
    bank["baseline"] = freeze_baseline(splits["train"])
    encoded = {}
    for split, sessions in splits.items():
        encoded[split] = []
        for rows in sessions:
            scored = [(encode(row, bank)[1], label) for row, label in rows]
            for features, label in scored:
                if features is not None:
                    encoded[split].append({"cls": 0, "f": features, "y": label,
                                           "scenario": "arp-gateway", "workload": "arp-gateway"})
    model = serialize_gbdt_model(train_mono_gbdt(encoded["train"], 0))
    for tree in model["trees"]:
        validate_v3_monotone(tree)
    cal = [(predict(model, row["f"]), row["y"]) for row in encoded["calibration"]]
    candidates = sorted({score + delta for score, _ in cal for delta in (0, 1)})
    thresholds = []
    limit = plan["max_calibration_false_alarm"]
    if not 0 <= limit["suspect"] <= 1 or not 0 <= limit["attack"] <= limit["suspect"]:
        raise ValueError("invalid calibration false alarm limits")
    for key in ("suspect", "attack"):
        minimum = thresholds[-1] + 1 if thresholds else candidates[0]
        normal = [score for score, label in cal if label == 0]
        # Lowest threshold meeting the preregistered limit maximizes recall.
        thresholds.append(next((t for t in candidates if t >= minimum and
                                sum(s >= t for s in normal) <= limit[key] * len(normal)),
                               max(minimum, candidates[-1])))
    model["tau_sus_q10"], model["tau_atk_q10"] = thresholds
    if not any(s >= thresholds[1] for s, y in cal if y):
        raise ValueError("calibration supports no ATTACK threshold at the specified false alarm limit")
    bank["model"] = model
    bank["data"] = {"scored_by_split": {key: dict(Counter(r["y"] for r in rows)) for key, rows in encoded.items()},
                    "pcap_sha256": sorted(hashes), "campaigns": groups, "session_support": support,
                    "provenance": plan.get("provenance", "unspecified")}
    return bank


def verify(plan, directory, bank_path):
    load_v3_shadow(bank_path)
    bank = json.loads(bank_path.read_text())
    model_hash = digest(bank_path)
    if plan.get("scope", bank["scope"]) != bank["scope"]:
        raise ValueError("pilot scope differs from the frozen bank")
    if plan["bank_sha256"] != model_hash:
        raise ValueError("pilot bank differs from the identity frozen before holdout")
    used_hashes = set(bank["data"]["pcap_sha256"])
    development_campaigns = bank["data"]["campaigns"]
    used_sessions = {row.get("session_identity") for row in bank["data"].get("session_support", ())}
    sessions = []
    testbed = plan.get("provenance") == "testbed"
    report = Counter()
    detection_totals = {"lapis-r": Counter(), "v3-shadow": Counter()}
    comparable_labels = Counter()
    for session in plan["sessions"]:
        group = session["campaign"]
        hashes = {session[d]["sha256"] for d in ("ingress", "reverse")}
        if (session["split"] != "holdout" or not group or group in development_campaigns
                or used_hashes.intersection(hashes)):
            raise ValueError("pilot overlaps development data or reuses a capture")
        used_hashes.update(hashes)
        event_path = (directory / session["capture_evidence"]["directory"] / "events.jsonl"
                      if testbed else directory / session["events"])
        with event_path.open() as stream:
            events = [json.loads(line) for line in stream if line.strip()]
        starts = [ev for ev in events if ev.get("ev") == "start"]
        if (len(starts) != 1 or starts[0].get("abi") != 12 or starts[0].get("enforce") != 1
                or starts[0].get("configured_models") != [0] * 5
                or starts[0].get("v3_observe") is not True or starts[0].get("v3_shadow") is not True):
            raise ValueError(f"{event_path}: expected an enforcing LAPIS-R v3 shadow pilot")
        rule = {}
        for ev in events:
            if ev.get("ev") != "window" or ev.get("cls") != 0:
                continue
            key = (ev["start_ns"], ev["end_ns"], ev["epoch"])
            if key in rule:
                raise ValueError(f"{event_path}: duplicate rule epoch {ev['epoch']}")
            rule[key] = ev
        session_counts = Counter()
        labeled = {0: Counter(), 1: Counter()}
        intervals = validate_intervals(session["labels"])
        decisions = {"lapis-r": [], "v3-shadow": []}
        intervals = [dict(interval, confirmed_epochs=[]) for interval in intervals] if testbed else intervals
        first, last = None, None
        for row, _ in session_rows(directory, session, bank["scope"], testbed):
            if testbed and row["session_identity"] in used_sessions:
                raise ValueError("pilot reuses a development or holdout observer session")
            e = row["event"]
            session_counts["windows"] += 1
            key = (e["start_ns"], e["end_ns"], e["epoch"])
            r = rule.get(key)
            if (not r or r["abi"] != 12 or r["enforce"] != 1 or r["model_sel"] != 0 or r["event_drops"]
                    or r["mode"] != e["effective_mode"] or r["window_gen_id"] != e["generation"]
                    or e["generation"] != starts[0]["configured_generation"]):
                raise ValueError(f"epoch {row['epoch']}: LAPIS-R rule event differs or is missing")
            if (e.get("model_hash") != model_hash or e.get("feature_schema") != 2 or
                    e.get("role") != "arp-gateway" or e.get("l3_rate") != bank["scope"]["l3_rate"] or
                    e.get("mode_source") != "lapis-r" or e.get("rule_mode") != e.get("effective_mode")):
                raise ValueError(f"epoch {row['epoch']}: model identity or effective mode mismatch")
            start, end, _ = key
            if first is None:
                first = start
            last = end
            if testbed and not session_counts["history_context"]:
                if any(interval["start_ns"] < end for interval in intervals):
                    raise ValueError("holdout labels must follow a complete replay history epoch")
                session_counts["windows"] -= 1
                session_counts["history_context"] += 1
                continue
            label = label_for(row, intervals)
            exclusion = label_exclusion(row, label, testbed)
            if exclusion:
                labeled[label][exclusion] += 1
                label = None
            if label is not None:
                labeled[label]["windows"] += 1
                if testbed:
                    interval = next(p for p in intervals if p["start_ns"] <= start and end <= p["end_ns"])
                    interval["confirmed_epochs"].append(start)
                    if label == 1:
                        interval.setdefault("arrival_ns", row["stimulus_arrival_ns"])
            if not row["comparable"]:
                session_counts["clock_ambiguous"] += 1
                if label is not None:
                    labeled[label]["clock_ambiguous"] += 1
                    decisions["lapis-r"].append((start, end, r["mode"]))
                    decisions["v3-shadow"].append((start, end, None))
                continue
            decisions["lapis-r"].append((start, end, r["mode"]))
            if label is not None:
                comparable_labels[label] += 1
            if (testbed or session_counts["windows"] > 1) and not row["reason"] and (
                    e["new_sources_valid"] is not row["history"] or e["new_sources"] != row["new_sources"] or
                    e["prev_nonest_pps"] != row["prev_nonest_pps"] or
                    e["transactions"] != row["verified"] + row["unmatched"] or
                    e["failed_transactions"] != row["unmatched"]):
                raise ValueError(f"epoch {row['epoch']}: ARP source history or transactions differ")
            reason, features = (row["reason"], None) if row["reason"] else encode(row, bank)
            if label is not None:
                labeled[label][reason or "scored"] += 1
            if e.get("scored") is not (features is not None):
                raise ValueError(f"epoch {row['epoch']}: scored status differs")
            if features is None:
                if e.get("abstain_reason") != reason or "margin_q10" in e:
                    raise ValueError(f"epoch {row['epoch']}: abstain status differs ({reason})")
                session_counts[reason] += 1
                decisions["v3-shadow"].append((start, end, None))
                continue
            margin = predict(bank["model"], features)
            mode = int(margin >= bank["model"]["tau_sus_q10"]) + int(margin >= bank["model"]["tau_atk_q10"])
            if (e["q14"] != features or e["margin_q10"] != margin or e["shadow_mode"] != mode or
                    e["valid_mask"] != 16127 or e["prev_nonest_pps"] != row["prev_nonest_pps"] or
                    e["transactions"] != row["verified"] + row["unmatched"] or
                    e["failed_transactions"] != row["unmatched"]):
                raise ValueError(f"epoch {row['epoch']}: Q14 vector, margin or evidence differs")
            session_counts["scored"] += 1
            decisions["v3-shadow"].append((start, end, mode))
        used_sessions.add(row["session_identity"])
        report.update(session_counts)
        results = {engine: detection(windows, intervals, first, last) for engine, windows in decisions.items()}
        for engine, metrics in results.items():
            detection_totals[engine].update({key: value for key, value in metrics.items() if type(value) is int})
        verdicts = verdict_totals(events, (epoch for start, end, epoch in rule if first <= start and end <= last)) if testbed else None
        sessions.append({"campaign": group, "session_identity": row["session_identity"], "lapis_r_verdicts": verdicts,
                         "events_sha256": digest(event_path), "pcap_sha256": sorted(hashes),
                         "labeled": labeled, "detection": results, **session_counts})
    if not report["scored"]:
        raise ValueError("pilot has no unambiguous scored epoch")
    provenance = {"development": bank["data"].get("provenance", "unspecified"),
                  "holdout": plan.get("provenance", "unspecified")}
    if testbed and not (comparable_labels[0] and comparable_labels[1]):
        raise ValueError("testbed pilot needs comparable benign and positive holdout windows")
    return {"status": "verified", "observer_schema": 5, "model_hash": model_hash, "role": "arp-gateway",
            "score_coverage": report["scored"] / report["windows"], "sessions": sessions,
            "detection": {engine: dict(counts,
                                       fnr=counts["false_negative"] / counts["positive"] if counts["positive"] else None,
                                       fpr=counts["false_positive"] / counts["negative"] if counts["negative"] else None)
                          for engine, counts in detection_totals.items()},
            "provenance": provenance, **report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("audit", "train", "verify"))
    parser.add_argument("plan", type=Path, help="Session manifest with prevalidated observation and label intervals")
    parser.add_argument("bank", nargs="?", type=Path, help="Output bank for train or input bank for verify")
    args = parser.parse_args()
    try:
        plan = json.loads(args.plan.read_text())
        if args.action == "audit":
            _, _, _, support = development_data(plan, args.plan.parent)
            print(json.dumps(support, indent=2))
        elif args.bank is None:
            raise ValueError("train and verify require a bank path")
        elif args.action == "train":
            bank = train(plan, args.plan.parent)
            with args.bank.open("x") as stream:
                json.dump(bank, stream, indent=2)
                stream.write("\n")
            print(json.dumps(bank["data"], indent=2))
        else:
            print(json.dumps(verify(plan, args.plan.parent, args.bank), indent=2))
    except (ValueError, OSError, KeyError, TypeError) as e:
        parser.error(str(e))


if __name__ == "__main__":
    main()

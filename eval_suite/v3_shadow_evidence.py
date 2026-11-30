#!/usr/bin/env python3
"""Validate effective modes and compute v3 coverage from collected benchmark telemetry."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

ARMS = {
    "lapis-r": (0, False, False),
    "lapis-r-observer": (0, True, False),
    "lapis-v3-shadow": (0, True, True),
    "lapis-dt": (1, False, False),
    "lapis-rf": (2, False, False),
    "lapis-mlp": (3, False, False),
    "lapis-prop-dt": (4, False, False),
    "lapis-prop-rf": (5, False, False),
    "lapis-prop-mlp": (6, False, False),
}
NS = 10**9


def effective_model(windows, requested):
    selectors = Counter(row["model_sel"] for row in windows)
    valid_selectors = {row["model_sel"] for row in windows if row["valid"] == 1}
    enc = [row["enc"] for row in windows]
    if any(len(vec) != 16 or type(vec[15]) is not int or not 0 <= vec[15] <= 1001 for vec in enc):
        raise ValueError("invalid model telemetry encoding")
    fmt5 = sum(vec[14] == 5 for vec in enc)
    scored = sum(vec[14] == 5 and vec[15] > 0 for vec in enc)
    if requested and not scored and fmt5 == len(windows) and 0 < requested <= 3:
        raise ValueError("E13 format 5 telemetry contains no shadow predictions")
    if requested in (1, 2, 3) and fmt5 == len(windows) and set(selectors) == {0} and valid_selectors:
        mode = "e13-format5-shadow"
    elif requested == 0 and set(selectors) == {0} and valid_selectors:
        mode = "lapis-r"
    elif requested and set(selectors) <= {0, requested} and valid_selectors == {requested}:
        if requested <= 3 and fmt5:
            raise ValueError("E13 enforcement arm contains format 5 shadow telemetry")
        mode = "model-enforcement"
    else:
        raise ValueError(f"effective model selectors {dict(selectors)} differ from requested arm")
    return {"decision_mode": mode, "selectors": dict(selectors), "format5_scores": scored}


def load_pilot_identity(bank, parity):
    if not bank or not parity:
        raise ValueError("shadow benchmark requires bank and a matching scored pilot replay")
    with bank.open("rb") as stream:
        bank_hash = hashlib.file_digest(stream, "sha256").hexdigest()
    pilot = json.loads(parity.read_text())
    if (pilot.get("model_hash") != bank_hash or pilot.get("role") != "arp-gateway"
            or pilot.get("observer_schema") != 5 or pilot.get("status") != "verified"
            or pilot.get("provenance") != {"development": "testbed", "holdout": "testbed"}
            or type(pilot.get("scored")) is not int or pilot["scored"] <= 0):
        raise ValueError("no parity evidence for the selected bank")
    return bank_hash


def detection(windows, intervals, start_ns, end_ns):
    result = Counter(positive=0, negative=0, false_negative=0, false_positive=0,
                     positive_abstentions=0, negative_abstentions=0, unlabeled=0)
    episodes = []
    for interval in intervals:
        s, e, label = (interval[k] for k in ("start_ns", "end_ns", "label"))
        confirmed = interval.get("confirmed_epochs")
        confirmed = None if confirmed is None else set(confirmed)
        contained = [(end, mode) for start, end, mode in windows
                     if s <= start and end <= e and (confirmed is None or start in confirmed)]
        cohort = "positive" if label else "negative"
        result[cohort] += len(contained)
        result[f"{cohort}_abstentions"] += sum(mode is None for _, mode in contained)
        if label:
            result["false_negative"] += sum(mode != 2 for _, mode in contained)
            previous = next((mode for _, end, mode in reversed(windows) if end <= s), None)
            first = next((end for end, mode in contained if mode == 2), None)
            status = "detected" if first is not None else "missed"
            if not contained:
                status = "no_complete_window"
            elif s < start_ns or previous == 2:
                status = "left_censored"
            elif first is None and e > end_ns:
                status = "right_censored"
            onset = interval.get("arrival_ns", s)
            episodes.append({"start_ns": s, "end_ns": e, "arrival_ns": onset if contained else None,
                             "windows": len(contained), "status": status,
                             "delay_s": (first - onset) / NS if status == "detected" else None})
        else:
            result["false_positive"] += sum(mode == 2 for _, mode in contained)
    result["unlabeled"] = len(windows) - result["positive"] - result["negative"]
    return dict(result, positive_intervals=episodes,
                fnr=result["false_negative"] / result["positive"] if result["positive"] else None,
                fpr=result["false_positive"] / result["negative"] if result["negative"] else None)


def validate_intervals(intervals):
    intervals = sorted(intervals, key=lambda interval: interval["start_ns"])
    for n, interval in enumerate(intervals):
        s, e, label = (interval[k] for k in ("start_ns", "end_ns", "label"))
        if (type(s) is not int or type(e) is not int or type(label) is not int or label not in (0, 1)
                or s < 0 or e <= s or n and intervals[n - 1]["end_ns"] > s):
            raise ValueError("invalid or overlapping benchmark label intervals")
    return intervals


XDP_ACTIONS = ("pass", "drop", "tx", "aborted", "redirect")


def verdict_totals(events, required_epochs):
    """Report actual XDP verdicts for one complete attach lifetime."""
    previous = dict.fromkeys(XDP_ACTIONS, 0)
    epoch_set = set()
    ended = False
    for event in events:
        if event.get("ev") != "verdict":
            continue
        epoch = event["epoch"]
        if ended or epoch in epoch_set:
            raise ValueError("unexpected verdict sample after shutdown or duplicate epoch")
        counts = {action: event[action] for action in XDP_ACTIONS}
        if (sum(counts.values()) != event["rx"] or
                any(type(counts[action]) is not int or counts[action] < previous[action]
                    or counts[action] - previous[action] != event[f"d_{action}"] for action in XDP_ACTIONS)):
            raise ValueError("XDP verdict totals, deltas or counter continuity differ")
        previous = counts
        if epoch == 0:
            ended = True
        else:
            epoch_set.add(epoch)
    if not ended or not set(required_epochs) <= epoch_set:
        raise ValueError("incomplete actual XDP verdict telemetry")
    return {"scope": "attachment-lifetime/all-ingress", "totals": previous, "epochs": len(epoch_set)}


def summarize(path, arm, start_ns, duration_s, bank_hash=None, intervals=()):
    if duration_s <= 0 or start_ns < 0:
        raise ValueError("invalid sustain interval")
    end_ns = start_ns + round(duration_s * NS)
    intervals = validate_intervals(intervals)
    with path.open() as stream:
        rows = [json.loads(line) for line in stream if line.strip()]
    starts = [row for row in rows if row.get("ev") == "start"]
    model, observer, shadow = ARMS[arm]
    if shadow and not bank_hash:
        raise ValueError("shadow arm requires a verified bank identity")
    if (len(starts) != 1 or starts[0].get("abi") != 12 or not starts[0].get("enforce")
            or starts[0].get("v3_observe") is not observer or starts[0].get("v3_shadow") is not shadow
            or starts[0].get("configured_models") != [model] * 5):
        raise ValueError(f"{arm}: effective startup configuration does not match the declared arm")

    def key(row):
        return row["start_ns"], row["end_ns"], row["epoch"], row["cls"]

    def select(event):
        selected = {}
        for row in rows:
            if row.get("ev") != event or row["end_ns"] <= start_ns or row["start_ns"] >= end_ns:
                continue
            k = key(row)
            if k in selected:
                raise ValueError(f"{event}: duplicate epoch/class {k[2:]}")
            selected[k] = row
        return selected

    rule, capture = select("window"), select("v3_capture")
    arps = sorted(k for k in rule if k[3] == 0)
    if (not arps or arps[0][0] > start_ns or arps[-1][1] < end_ns or any(e <= s for s, e, _, _ in arps)
            or any(a[1] != b[0] or a[2] + 1 != b[2] for a, b in zip(arps, arps[1:]))):
        raise ValueError("rule telemetry does not span the whole sustain interval")
    if set(rule) != {(s, e, ep, cls) for s, e, ep, _ in arps for cls in range(5)}:
        raise ValueError("incomplete per-class rule telemetry")
    if ({r["window_gen_id"] for r in rule.values()} != {starts[0]["configured_generation"]}
            or any(r["abi"] != 12 or not r["enforce"] or r["event_drops"] or r["mode"] not in (0, 1, 2)
                   for r in rule.values())):
        raise ValueError("rule generation, effective mode or event coverage invalid")
    model_summary = effective_model(list(rule.values()), model)
    health = [row for row in rows if row.get("ev") == "health" and row["sample_ns"] >= start_ns]
    if any(row.get(k) for row in health for k in ("log_dropped_records", "log_write_errors", "event_drops")):
        raise ValueError("LAPIS health reports telemetry loss")
    if (observer and set(rule) != set(capture)) or (not observer and capture):
        raise ValueError("observer epochs do not match the declared arm")
    for k, row in capture.items():
        if (row["abi"] != 12 or row["schema"] != 5 or row["capture_drops"]
                or row["generation"] != rule[k]["window_gen_id"] or row["effective_mode"] != rule[k]["mode"]):
            raise ValueError("observer generation, effective mode or event coverage invalid")
        if (not shadow or k[3] != 0) and row.get("scored") is not False:
            raise ValueError("unexpected score outside the declared arm or role")
        if shadow and k[3] == 0 and (
                row.get("role") != "arp-gateway" or row.get("model_hash") != bank_hash
                or row.get("feature_schema") != 2 or row.get("mode_source") != "lapis-r"
                or row.get("rule_mode") != rule[k]["mode"]):
            raise ValueError("missing or mismatched v3 bank identity")
    counts = Counter()
    engine = arm if model_summary["decision_mode"] == "model-enforcement" else "lapis-r"
    results = {engine: [], **({"v3-shadow": []} if shadow else {})}
    e13_shadow = model_summary["decision_mode"] == "e13-format5-shadow"
    if e13_shadow:
        results["e13-format5-shadow"] = []
    for k in arps:
        s, e, _, _ = k
        if s < start_ns or e > end_ns:
            continue
        counts["target_windows"] += 1
        modes = {engine: rule[k]["mode"]}
        if e13_shadow:
            # Encoded value is score + 1. Use the entry thresholds from lapis_e13_level().
            score = rule[k]["enc"][15] - 1
            modes["e13-format5-shadow"] = int(score >= 450) + int(score >= 650) if score >= 0 else None
            counts["e13_scored"] += score >= 0
        if shadow:
            row = capture[k]
            if row.get("scored") is True:
                if (row["quality"] or row.get("shadow_mode") not in (0, 1, 2)
                        or row.get("valid_mask") != 16127 or type(row.get("margin_q10")) is not int
                        or len(row.get("q14", [])) != 14
                        or any(type(x) is not int or not 0 <= x <= 16384 for x in row["q14"])):
                    raise ValueError("invalid v3 score event")
                counts["scored"] += 1
                modes["v3-shadow"] = row["shadow_mode"]
            elif row.get("scored") is False:
                reason = row.get("abstain_reason")
                if reason not in ("capture_quality", "epoch_jitter", "unknown_evidence", "history",
                                  "no_traffic", "insufficient_samples", "counter_invariant") or "margin_q10" in row:
                    raise ValueError("missing or invalid v3 abstention")
                counts[f"abstain_{reason}"] += 1
                modes["v3-shadow"] = None
            else:
                raise ValueError("missing v3 scoring status")
        for engine, mode in modes.items():
            results[engine].append((s, e, mode))
    if not counts["target_windows"] or shadow and not counts["scored"]:
        raise ValueError("benchmark arm did not provide evidence of live scoring")
    return {"arm": arm, "role": "arp-gateway", "model_hash": bank_hash, "duration_s": duration_s,
            "model": model_summary,
            "xdp": starts[0].get("xdp"), "windows": dict(counts),
            "score_coverage": counts["scored"] / counts["target_windows"] if shadow else None,
            "e13_arp_score_coverage": counts["e13_scored"] / counts["target_windows"] if e13_shadow else None,
            "detection": {engine: detection(windows, intervals, start_ns, end_ns)
                          for engine, windows in results.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("--arm", required=True, choices=ARMS)
    parser.add_argument("--sustain-start-ns", required=True, type=int)
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--bank", type=Path)
    parser.add_argument("--pilot-parity", type=Path, help="Output from shadow_arp.py verify")
    parser.add_argument("--labels", type=Path, help="JSON array of independently validated monotonic intervals")
    args = parser.parse_args()
    try:
        bank_hash = load_pilot_identity(args.bank, args.pilot_parity) if args.arm == "lapis-v3-shadow" else None
        labels = json.loads(args.labels.read_text()) if args.labels else ()
        result = summarize(args.events, args.arm, args.sustain_start_ns, args.seconds, bank_hash, labels)
    except (OSError, KeyError, TypeError, ValueError) as e:
        parser.error(str(e))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

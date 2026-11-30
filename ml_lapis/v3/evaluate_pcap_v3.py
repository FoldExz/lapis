#!/usr/bin/env python3
"""Fit and evaluate v3 on separate campaigns of passive bidirectional captures."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import platform
from collections import Counter
from pathlib import Path

import sklearn

from train_and_eval_v3 import (
    C_V3BaselineState, C_V3GBDTModel, C_V3Obs, _to_c_model, _to_c_obs,
    calibrate_model_on_split, step_rules_reference, train_mono_gbdt, train_monotone_mlp,
    train_plain_dt, train_plain_mlp, train_plain_rf, train_quantized_ga2m,
)
from v3_corpus import PcapV3Extractor
from ml_schedule import schedule_overlap, scheduled_intervals
from pcap_to_e13 import PROFILE_TO_CLS
from v3_spec import (
    CLS_NAMES, C_N, L_NS, M_ATTACK, M_NORMAL, M_SUSPECT, ML_LEAF, N_V3_FEATS, MonoGBDTModel,
    V3BaselineState, feat_calc_v3, lapis_r_eval, ml_safety_cap_v3, mode_step_v3,
    proof_gate_attack_v3, update_baseline_v3,
)

TRAINERS = {
    "Plain-DT": train_plain_dt,
    "Plain-RF": train_plain_rf,
    "Plain-MLP": train_plain_mlp,
    "Mono-GBDT": train_mono_gbdt,
    "Monotone-MLP": train_monotone_mlp,
    "Quantized-GA2M": train_quantized_ga2m,
}


def read_json(path):
    return json.loads(path.read_text())


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def load_run(run):
    job = read_json(run / "job.json")
    result = read_json(run / "result.json")
    capture = run / "calibrate"
    manifest = read_json(capture / "manifest.json")
    if (manifest["phase"] != "calibrate" or not manifest["complete"] or manifest["interrupted"]
            or manifest["errors"] or not manifest["xdp_attached"]
            or any(manifest["xdp_attached"].values())):
        raise ValueError("incomplete or non-passive capture")
    hashes = {}
    extents = []
    for direction in ("ingress", "egress"):
        info = manifest["captures"][direction]
        if info["kernel_drops"] != 0 or info["packet_count"] <= 0:
            raise ValueError(f"{direction}: empty capture or capture drops")
        hashes[direction] = digest(capture / f"{direction}.pcap")
        if hashes[direction] != info["sha256"]:
            raise ValueError(f"{direction}: capture hash mismatch")
        extents.append((info["first_ts_ns"], info["last_ts_ns"]))

    client = read_json(run / "calibrate-client.json")
    label_inputs = [run / "job.json", capture / "manifest.json", run / "calibrate-client.json"]
    profile = job["profile"]
    target = PROFILE_TO_CLS.get(profile)
    if (target is None or profile != manifest["profile"] or profile != result["profile"]
            or (target < 0) != (result["kind"] == "control")):
        raise ValueError("unknown or inconsistent observation class")
    if target >= 0:
        arrival = read_json(capture / "arrival-report.json")
        if (arrival["status"] != "PASS" or arrival["profile"] != profile
                or arrival["capture_drops"] != 0 or arrival["in_time"] <= 0):
            raise ValueError("stimulus arrival is unverified")
        clock = arrival["clock"]
        intervals = scheduled_intervals(client, clock["offset_ns"])
        if not intervals:
            raise ValueError("missing stimulus timeline")
        if intervals[0][0] < extents[0][0] or intervals[-1][1] > extents[0][1]:
            raise ValueError("stimulus timeline falls outside ingress capture")
        benign = read_json(run / "calibrate-benign.json")
        label_inputs.extend((capture / "arrival-report.json", run / "calibrate-benign.json"))
    else:
        clock = result["clock"]
        intervals = []
        benign = client
        label_inputs.append(run / "result.json")
    if not benign["complete"] or not benign["timing_ok"]:
        raise ValueError("unverified benign timeline")
    bound = clock["bound_ns"]
    if not 0 <= bound < L_NS // 2:
        raise ValueError("clock uncertainty too large")
    b0 = benign["start_ns"] - clock["offset_ns"] + bound
    b1 = benign["end_ns"] - clock["offset_ns"] - bound
    possible = [(a - bound, b + bound) for a, b in intervals]
    certain = [(a + bound, b - bound) for a, b in intervals if b - a > 2 * bound]

    windows = PcapV3Extractor().replay_timed_pair(capture / "ingress.pcap", capture / "egress.pcap")
    episodes = [[] for _ in range(C_N)]
    for start, end, classes in windows:
        # Require coverage of the full scored window by both capture directions.
        covered = all(a <= start and end <= b for a, b in extents)
        active = schedule_overlap(start, end, certain) > 0
        quiet = schedule_overlap(start, end, possible) == 0
        if not possible:
            period = "control"
        elif end <= possible[0][0]:
            period = "before_stimulus"
        elif start >= possible[-1][1]:
            period = "after_stimulus"
        else:
            period = "during_stimulus"
        for cls, obs in classes.items():
            label = None
            if covered and b0 <= start and end <= b1 and obs.off_pkts:
                if cls == target and active:
                    label = 1
                elif quiet:
                    label = 0
            meta = {"phase": "eval" if label is not None else "ignored",
                    "period": period, "workload": job["arm"], "scenario": job["arm"]}
            episodes[cls].append((obs, label, meta))
    counts = Counter((CLS_NAMES[obs.cls], y) for ep in episodes for obs, y, _ in ep if y is not None)
    return episodes, {
        "seed": job["seed"], "arm": job["arm"], "profile": profile, "pcap_sha256": hashes,
        "label_input_sha256": {p.relative_to(run).as_posix(): digest(p) for p in label_inputs},
        "clock_bound_ns": bound, "window_count": len(windows),
        "observed_ingress_seconds": round((extents[0][1] - extents[0][0]) / L_NS, 3),
        "labeled_windows": {f"{cls}/{y}": n for (cls, y), n in sorted(counts.items())},
    }


def load_split(campaigns, arms):
    episodes, accepted, excluded = [], {}, {}
    for campaign in campaigns:
        if not campaign.is_dir():
            raise ValueError(f"campaign directory missing: {campaign}")
        for run in sorted(campaign.iterdir()):
            if not (run / "job.json").is_file() or (campaign.name == "compare_v2" and not run.name.endswith("-none")):
                continue
            if arms and read_json(run / "job.json")["arm"] not in arms:
                continue
            key = f"{campaign.name}/{run.name}"
            if key in accepted or key in excluded:
                raise ValueError(f"duplicate run ID: {key}")
            try:
                episode, evidence = load_run(run)
            except (ValueError, KeyError, OSError) as exc:
                excluded[key] = str(exc)
                print(f"Skip {key}: {exc}", flush=True)
                continue
            accepted[key] = evidence
            episodes.append((key, episode))
            print(f"Read {key}: {evidence['window_count']} windows", flush=True)
    if not episodes:
        raise ValueError("split has no admissible captures")
    return episodes, {"accepted": accepted, "excluded": excluded}


def feature_rows(runs):
    rows = []
    for _, episodes in runs:
        for ep in episodes:
            state = V3BaselineState()
            for obs, y, meta in ep:
                features, aux = feat_calc_v3(obs, state)
                rule = lapis_r_eval(obs, state, False)
                if y is not None:
                    rows.append({**meta, "cls": obs.cls, "y": y, "f": features,
                                 "cap": ml_safety_cap_v3(obs, features, aux),
                                 "pg": proof_gate_attack_v3(obs, features)})
                if y == 0:
                    update_baseline_v3(state, obs, features, aux, M_NORMAL, rule)
                state.prev_nv_rate = aux["nv_rate"]
                state.prev_srv_syn_resp = obs.rev_synack_tx + obs.rev_rst_tx
                state.prev_hs_ack_matched = obs.hs_ack_matched
    return rows


def live_packet_support(train, calibration):
    """Check the minimum packet domain before attempting live calibration."""
    min_packets = 32
    cutoff_candidates = (1, 2, 4, 8, 16, min_packets)
    support = {}
    missing = []
    for split, runs, labels in (("train", train, (0, 1)), ("calibration", calibration, (0,))):
        support[split] = {}
        for cls, name in enumerate(CLS_NAMES):
            for label in labels:
                windows = [(key, obs) for key, classes in runs for obs, y, _ in classes[cls]
                           if y == label]
                visible = [(key, obs.off_pkts) for key, obs in windows
                           if obs.valid and not obs.blind_egress]
                by_cutoff = {}
                for cutoff in cutoff_candidates:
                    matching = [key for key, packets in visible if packets >= cutoff]
                    by_cutoff[str(cutoff)] = {"windows": len(matching), "runs": len(set(matching))}
                eligible = by_cutoff[str(min_packets)]
                cohort = f"{name}/{label}"
                support[split][cohort] = {
                    "windows": len(windows), "eligible_windows": eligible["windows"],
                    "eligible_runs": eligible["runs"], "coverage_by_cutoff": by_cutoff,
                    "max_packets": max((obs.off_pkts for _, obs in windows), default=0),
                }
                if not eligible["windows"]:
                    missing.append(f"{split}/{cohort}")
    return {"min_packets_per_window": min_packets, "cohorts": support, "missing": missing}


def bank_models(path):
    entries = read_json(path)["v3_gbdt"]
    result = {}
    for entry in entries:
        trees = [[(node["feature"], node["leaf_q10"] if node["feature"] == ML_LEAF else node["threshold"],
                   node["left"], node["right"]) for node in tree["nodes"]] for tree in entry["trees"]]
        params = {k: v for k, v in entry.items() if k not in ("class_name", "n_trees", "trees")}
        model = MonoGBDTModel(trees=trees, **params)
        result[model.cls] = model
    if set(result) != set(range(C_N)):
        raise ValueError("model bank must cover every protocol class")
    return result


def score(runs, models):
    totals = Counter()
    negatives = Counter()
    false_attacks = Counter()
    per_run = {}
    for key, episodes in runs:
        counts = Counter()
        first_attacks = {}
        for cls, ep in enumerate(episodes):
            state = V3BaselineState()
            started_at = None
            stable = 0
            for index, (obs, label, meta) in enumerate(ep):
                if models is None:
                    mode, stable = step_rules_reference(obs, state, stable)
                else:
                    mode = mode_step_v3(obs, state, models[cls], index)["mode"]
                if label is None:
                    continue
                counts[f"{CLS_NAMES[cls]}/{label}/{mode}"] += 1
                if label == 0:
                    negatives[meta["period"]] += 1
                    if mode == M_ATTACK:
                        false_attacks[meta["period"]] += 1
                if label == 1:
                    if started_at is None:
                        started_at = index
                        first_attacks[CLS_NAMES[cls]] = None
                    if mode == M_ATTACK and first_attacks[CLS_NAMES[cls]] is None:
                        first_attacks[CLS_NAMES[cls]] = index - started_at
        per_run[key] = {"class_label_mode_counts": dict(counts),
                        "first_attack_windows_after_first_positive": first_attacks}
        totals.update(counts)
    return {
        "negative_windows": sum(v for k, v in totals.items() if k.split("/")[1] == "0"),
        "positive_windows": sum(v for k, v in totals.items() if k.split("/")[1] == "1"),
        "false_attack_windows": sum(totals[f"{cls}/0/{M_ATTACK}"] for cls in CLS_NAMES),
        "true_attack_windows": sum(totals[f"{cls}/1/{M_ATTACK}"] for cls in CLS_NAMES),
        "true_suspect_or_attack_windows": sum(totals[f"{cls}/1/{mode}"]
                                              for cls in CLS_NAMES for mode in (M_SUSPECT, M_ATTACK)),
        "runs_with_false_attack": sum(any(k.endswith(f"/0/{M_ATTACK}") for k in r["class_label_mode_counts"])
                                      for r in per_run.values()),
        "negative_periods": {period: {"windows": n, "false_attacks": false_attacks[period]}
                             for period, n in sorted(negatives.items())},
        "runs": per_run,
    }


def host_parity(runs, models, library):
    step = ctypes.CDLL(str(library.resolve())).v3_mode_step
    step.argtypes = [ctypes.POINTER(C_V3Obs), ctypes.POINTER(C_V3BaselineState),
                     ctypes.POINTER(C_V3GBDTModel), ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint16)]
    step.restype = ctypes.c_int32
    converted = {cls: _to_c_model(model) for cls, model in models.items()}
    checked = 0
    for key, episodes in runs:
        for cls, ep in enumerate(episodes):
            c_state, py_state = C_V3BaselineState(), V3BaselineState()
            features = (ctypes.c_uint16 * 16)()
            for index, (obs, _, _) in enumerate(ep):
                c_obs = _to_c_obs(obs)
                margin = step(ctypes.byref(c_obs), ctypes.byref(c_state), ctypes.byref(converted[cls]), index, features)
                py = mode_step_v3(obs, py_state, models[cls], index)
                if (margin != py["margin_q10"] or features[:N_V3_FEATS] != py["f"]
                        or c_state.mode != py_state.mode or c_state.cusum != py_state.cusum
                        or c_state.base_pps != py_state.base_pps or c_state.ncold != py_state.ncold):
                    raise ValueError(f"Python/host C mismatch: {key}/{CLS_NAMES[cls]}/{index}")
                checked += 1
    return {"checked": checked, "mismatches": 0, "library_sha256": digest(library)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for split in ("train", "calibration", "holdout"):
        parser.add_argument(f"--{split}", type=Path, nargs="+", required=True)
    parser.add_argument("--arms", nargs="+", help="fixed subset of campaign arms to read")
    parser.add_argument("--bank", required=True, type=Path, help="frozen synthetic Mono-GBDT comparator")
    parser.add_argument("--host-reference", type=Path, help="host shared library built from v3_ref.c")
    parser.add_argument("--require-live-support", action="store_true",
                        help="reject splits without baseline and attack windows in the live packet domain")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    runs, evidence, seeds, hashes = {}, {}, set(), set()
    def read_split(split):
        runs[split], evidence[split] = load_split(getattr(args, split), args.arms)
        entries = evidence[split]["accepted"].values()
        split_seeds = {entry["seed"] for entry in entries}
        split_hashes = {h for entry in entries for h in entry["pcap_sha256"].values()}
        if seeds & split_seeds or hashes & split_hashes:
            raise ValueError(f"{split}: campaign seed or capture hash overlaps another split")
        seeds.update(split_seeds)
        hashes.update(split_hashes)
    for split in ("train", "calibration"):
        read_split(split)
    support = live_packet_support(runs["train"], runs["calibration"])
    if args.require_live_support and support["missing"]:
        args.out.write_text(json.dumps({"method": "live_packet_support", "status": "insufficient",
                                        "support": support, "splits": evidence}, indent=2) + "\n")
        raise SystemExit("insufficient live packet support: " + ", ".join(support["missing"]))
    train_rows = feature_rows(runs["train"])
    cal_rows = [row for row in feature_rows(runs["calibration"]) if row["y"] == 0]
    for cls in range(C_N):
        if {row["y"] for row in train_rows if row["cls"] == cls} != {0, 1}:
            raise ValueError(f"missing positive or negative training windows: {CLS_NAMES[cls]}")
        if not any(row["cls"] == cls for row in cal_rows):
            raise ValueError(f"missing benign calibration windows: {CLS_NAMES[cls]}")
    # The reusable calibrator takes whole benign episodes for its sequential check.
    benign_eps = [ep for key, episodes in runs["calibration"] for ep in episodes
                  if evidence["calibration"]["accepted"][key]["profile"] == "control"
                  and any(y == 0 for _, y, _ in ep)]
    fitted = {"v3 rules reference": None, "Synthetic Mono-GBDT": bank_models(args.bank)}
    for name, train in TRAINERS.items():
        models = {cls: train(train_rows, cls) for cls in range(C_N)}
        for model in models.values():
            calibrate_model_on_split(model, cal_rows, benign_eps)
        fitted[name] = models
    read_split("holdout")
    results = {name: score(runs["holdout"], models) for name, models in fitted.items()}
    parity = (host_parity(runs["holdout"], fitted["Mono-GBDT"], args.host_reference)
              if args.host_reference else None)
    report = {
        "method": "passive_pcap_offline_v1",
        "scope": "Python replay decision modes. No packet verdicts, kernel measurements or live mitigation.",
        "label_policy": "per class; nonempty full window within benign-client time and both capture directions; "
                        "positive if verified stimulus overlaps the window despite clock uncertainty; "
                        "negative if no possible stimulus overlap; other windows still advance replay state",
        "arms": args.arms, "splits": evidence, "synthetic_bank_sha256": digest(args.bank),
        "python": platform.python_version(), "scikit_learn": sklearn.__version__,
        "python_host_c_parity": parity,
        "live_packet_support": support,
        "results": results,
    }
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    for name, stats in results.items():
        print(f"{name}: {stats['true_attack_windows']}/{stats['positive_windows']} true ATTACK, "
              f"{stats['false_attack_windows']}/{stats['negative_windows']} false ATTACK")


if __name__ == "__main__":
    main()

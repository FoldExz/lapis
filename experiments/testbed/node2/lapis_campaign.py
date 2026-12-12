#!/usr/bin/env python3
"""LAPIS ABI 10 campaign-plan builder, JSONL evidence validator, and E13 dataset extractor.

`plan` writes a declarative 36-job campaign plan (executed live via `lapis_controller.py`);
`verify-log`, `counter-delta`, and `extract-dataset` operate on JSONL evidence from `user/lapis_run.c`.

Standards, Kernel & Enterprise Firewall Grounding:
1. Linux BPF Ring Buffer & Per-CPU Accounting (https://docs.kernel.org/bpf/ringbuf.html,
   https://docs.kernel.org/bpf/map_array.html):
   Reads `ev="window"` (per-class Evidence Vector E: raw[14], enc[16], off_pkts, would_drop),
   `ev="verdict"` (cumulative rx, pass, drop, tx, aborted, redirect, challenge_tx, challenge_ok),
   `ev="mode"`, `ev="block"`, and `ev="health"` directly from `user/lapis_run.c` JSONL output.
2. Project telemetry semantics:
   Distinguishes policy intent (`would_drop` in observe & enforce) from actual XDP actions
   (`d_drop` = XDP_DROP, `d_pass` = XDP_PASS, `d_tx` = XDP_TX challenge).
3. RFC 5452 (DNS forgery resistance):
   Its Section 9.1 requires matching response/query addresses, port, transaction ID, name, class, and type.
   ABI 8+ matches the canonical 132-byte question (`struct dnsq_key`) and consumes entries atomically via CAS.
4. ML Anti-Artifact Dataset Extraction (see `docs/ARSITEKTUR-DUAL-MODE-DAN-ADAPTIVE-ML.md`):
   Extracts `enc[0..12]` per class, excludes boundary transition windows at phase edges, supports both
   `observe` (default) and `enforce` (closed-loop) extraction modes (`--mode observe|enforce|any`), and
   supports optional ablation of generator-sensitive features (`F_SZMODE` idx 9 and `F_BURST` idx 10).
"""
from pathlib import Path as _Path
import sys as _sys

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "common"))
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "node1"))
import env as _env  # noqa: E402
from ml_schedule import schedule_overlap
import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attack_profiles as suite

CLS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")
SUPPORTED_ABIS = (7, 8, 10)
SCOPED_COUNTER_ABIS = (8, 10)
PROFILE_TO_CLS = {
    "control": None,
    "arp": 0,
    "icmp": 1,
    "syn": 2,
    "udp": 3,
    "dns-amp": 4,
    "dns-response": 4,
}
FEAT_NAMES = (
    "F_PPS", "F_PPSU", "F_UNVR", "F_VS", "F_NEWSRC", "F_UNIQ",
    "F_TOP1", "F_TOP8", "F_AVG", "F_SZMODE", "F_BURST", "F_BASE", "F_POOL", "F_DROP"
)


def parse_lapis_jsonl(jsonl_path, *, include_action_records=False):
    """Parse supported telemetry and reject incomplete or internally inconsistent runs."""
    path = Path(jsonl_path)
    windows = []
    verdicts = []
    modes = []
    blocks = []
    healths = []
    start_records = []
    stop_records = []
    events = []
    kernel_records = []

    with path.open() as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if not isinstance(rec, dict):
                raise ValueError(f"{path}:{line_no}: JSONL event must be an object")
            ev = rec.get("ev")
            events.append(ev)
            if ev == "start":
                start_records.append(rec)
            elif ev == "stop":
                stop_records.append(rec)
            elif ev == "window":
                windows.append(rec)
            elif ev == "verdict":
                verdicts.append(rec)
            elif ev == "mode":
                modes.append(rec)
            elif ev == "block":
                blocks.append(rec)
            elif ev == "health":
                healths.append(rec)
            if ev in ("window", "mode", "block", "summary"):
                kernel_records.append(rec)

    allowed_events = {"start", "window", "mode", "block", "summary", "verdict", "health", "stop"}
    unknown_events = sorted({str(ev) for ev in events if ev not in allowed_events})
    start_rec = start_records[0] if len(start_records) == 1 else None
    stop_rec = stop_records[0] if len(stop_records) == 1 else None
    event_order_valid = (
        len(start_records) == 1 and len(stop_records) == 1 and bool(events)
        and events[0] == "start" and events[-1] == "stop"
        and events.count("start") == 1 and events.count("stop") == 1
        and "verdict" in events and "health" in events and not unknown_events
        and len(events) - 1 - events[::-1].index("verdict") < len(events) - 1 - events[::-1].index("health") < len(events) - 1
    )

    for index, window in enumerate(windows):
        if type(window.get("valid")) is not int or window["valid"] not in (0, 1):
            raise ValueError(f"{path}: window {index} has a non-binary valid flag")
        if type(window.get("cls")) is not int or not 0 <= window["cls"] < len(CLS_NAMES):
            raise ValueError(f"{path}: window {index} has an invalid class id")
    valid_windows = [w for w in windows if w.get("valid") == 1]
    invalid_windows = [w for w in windows if w.get("valid") == 0]
    by_class = defaultdict(list)
    for w in valid_windows:
        by_class[w["cls"]].append(w)

    final_verdict = verdicts[-1] if verdicts else {}
    required_counters = ("rx", "pass", "drop", "tx", "aborted", "redirect")
    counters_valid = all(
        type(final_verdict.get(key)) is int and final_verdict[key] >= 0
        for key in required_counters
    ) and all(
        type(final_verdict.get(key)) is int and final_verdict[key] >= 0
        for key in ("challenge_tx", "challenge_ok")
    )
    all_counters = required_counters + ("challenge_tx", "challenge_ok")
    monotonic_counters = all(
        all(type(record.get(key)) is int and record[key] >= 0 for key in all_counters)
        for record in verdicts
    )
    for previous, current in zip(verdicts, verdicts[1:]) if monotonic_counters else ():
        monotonic_counters = monotonic_counters and all(
            current[key] >= previous[key] for key in all_counters
        )
    final_verdict_valid = bool(verdicts) and final_verdict.get("epoch") == 0 and counters_valid and monotonic_counters
    rx = final_verdict.get("rx", 0) if counters_valid else 0
    passed = final_verdict.get("pass", 0) if counters_valid else 0
    dropped = final_verdict.get("drop", 0) if counters_valid else 0
    tx = final_verdict.get("tx", 0) if counters_valid else 0
    aborted = final_verdict.get("aborted", 0) if counters_valid else 0
    redirected = final_verdict.get("redirect", 0) if counters_valid else 0
    verdict_conserved = final_verdict_valid and (rx == passed + dropped + tx + aborted + redirected)
    no_unexpected_redirect = redirected == 0

    class_totals = {}
    for cls_idx, cls_name in enumerate(CLS_NAMES):
        recs = by_class.get(cls_idx, [])
        class_totals[cls_name] = {
            "valid_windows": len(recs),
            "off_pkts": sum(r.get("off_pkts", 0) for r in recs),
            "off_unver": sum(r.get("off_unver", 0) for r in recs),
            "would_drop": sum(r.get("would_drop", 0) for r in recs),
            "max_mode": max((r.get("mode", 0) for r in recs), default=0),
            "attack_windows": sum(1 for r in recs if r.get("mode", 0) == 2),
            "suspect_windows": sum(1 for r in recs if r.get("mode", 0) == 1),
        }

    health_ok = bool(healths) and all(h.get("state") == "OK" for h in healths)
    native_xdp = (start_rec is not None and start_rec.get("xdp") == ["native", "native"])
    abi = start_rec.get("abi") if start_rec else None
    enforce_value = start_rec.get("enforce") if start_rec else None
    start_valid = (
        start_rec is not None and type(abi) is int and abi in SUPPORTED_ABIS
        and type(enforce_value) in (int, bool) and enforce_value in (0, 1)
    )
    abi_events_valid = (
        start_valid and all(
            type(record.get("abi")) is int and record["abi"] == abi
            and type(record.get("enforce")) is int and record["enforce"] in (0, 1)
            and record["enforce"] == int(bool(enforce_value))
            for record in kernel_records
        )
    )
    if abi in SCOPED_COUNTER_ABIS:
        health_ok = health_ok and all(
            type(h.get(key)) is int and h[key] == 0
            for h in healths for key in ("event_drops", "state_update_failures")
        )
        start_valid = start_valid and start_rec.get("counter_scope") == "attachment_all_ingress"
    health_ok = health_ok and all(
        type(h.get(key, 0)) is int and h.get(key, 0) == 0
        for h in healths for key in ("log_write_errors", "audit_write_errors", "log_dropped_records", "audit_dropped_records")
    )
    stop_valid = (
        stop_rec is not None
        and stop_rec.get("active_tail_excluded") is True
        and type(stop_rec.get("verdict_read_errors")) is int
        and stop_rec["verdict_read_errors"] == 0
        and type(stop_rec.get("runtime_error")) is int
        and stop_rec["runtime_error"] == 0
    )
    evidence_valid = (event_order_valid and start_valid and abi_events_valid and stop_valid and native_xdp
                      and verdict_conserved and no_unexpected_redirect and health_ok)

    result = {
        "abi": abi,
        "native_xdp": native_xdp,
        "enforce": bool(enforce_value) if start_valid else None,
        "verdict_conserved": verdict_conserved,
        "no_unexpected_redirect": no_unexpected_redirect,
        "health_ok": health_ok,
        "start_valid": start_valid,
        "abi_events_valid": abi_events_valid,
        "unknown_events": unknown_events,
        "stop_valid": stop_valid,
        "event_order_valid": event_order_valid,
        "evidence_valid": evidence_valid,
        "counter_scope": "attachment_all_ingress",
        "workload_attribution_proven": False,
        "verdict_samples": verdicts,
        "total_window_records": len(windows),
        "valid_window_records": len(valid_windows),
        "invalid_window_records": len(invalid_windows),
        "verdict_totals": {
            "rx": rx,
            "pass": passed,
            "drop": dropped,
            "tx": tx,
            "aborted": aborted,
            "redirect": redirected,
            "challenge_tx": final_verdict.get("challenge_tx", 0),
            "challenge_ok": final_verdict.get("challenge_ok", 0),
        },
        "class_totals": class_totals,
        "mode_transitions": len(modes),
        "block_events": len(blocks),
        "windows": valid_windows,
    }
    if include_action_records:
        result.update(mode_records=modes, block_records=blocks)
    return result


def verdict_delta(jsonl_path, first, last):
    """Subtract two samples from ONE validated attach. This does not isolate traffic."""
    parsed = parse_lapis_jsonl(jsonl_path)
    if not parsed['evidence_valid']:
        raise ValueError('Counter delta requires one complete, validated attachment log')
    records = parsed['verdict_samples']
    if type(first) is not int or type(last) is not int or not 0 <= first < last < len(records):
        raise ValueError('Use two ordered, non-negative verdict sample indices within the same log')
    keys = ('rx', 'pass', 'drop', 'tx', 'aborted', 'redirect', 'challenge_tx', 'challenge_ok')
    return dict(counter_scope='attachment_all_ingress_interval', workload_attribution_proven=False,
                first_sample=first, last_sample=last,
                counters={k: records[last][k] - records[first][k] for k in keys})


def extract_dataset_from_runs(runs_manifest, out_csv, out_json=None, ablate_generator_features=False,
                              boundary_pad_ns=0, mode="observe"):
    """Build a labeled Evidence Vector E dataset (13 model features enc[0..12]) from LAPIS runs.

    Follows the E13 pre-action feature contract (`docs/ARSITEKTUR-DUAL-MODE-DAN-ADAPTIVE-ML.md`):
    - Uses `enc[0..12]` (u16 integer features) emitted directly by the kernel in `EV_WINDOW`.
    - Accepts legacy and P2 encodings and enforces `enc[F_DROP] == 0`.
    - Uses schedule overlaps when the manifest contains generator intervals.
      Legacy manifests retain their boundary padding and use the declared span.
    - `mode="observe"` (default) enforces observe-only logs; `mode="enforce"` enforces closed-loop enforce logs;
      `mode="any"` accepts either and records `enforce` and `mode_at_window` per row.
    """
    if type(boundary_pad_ns) is not int or boundary_pad_ns < 0:
        raise ValueError("boundary_pad_ns must be a non-negative integer")
    if mode not in ("observe", "enforce", "any"):
        raise ValueError("mode must be 'observe', 'enforce', or 'any'")

    rows = []
    for item in runs_manifest:
        jsonl_path = Path(item["jsonl"])
        run_id = item.get("run_id", jsonl_path.stem)
        profile = "control" if (item.get("arm") == "ipproto" or "-ipproto" in str(run_id)) else item["profile"]
        target_cls = PROFILE_TO_CLS.get(profile)
        attack_start_ns = item.get("attack_start_ns")
        attack_end_ns = item.get("attack_end_ns")
        intervals = item.get("attack_intervals_ns")
        seed = int(item.get("seed", 0))

        if profile not in PROFILE_TO_CLS:
            raise ValueError(f"Unsupported dataset profile: {profile!r}")
        if profile != "control":
            if (type(attack_start_ns) is not int or type(attack_end_ns) is not int
                    or attack_start_ns < 0 or attack_end_ns <= attack_start_ns):
                raise ValueError(f"{run_id}: attack_start_ns/end_ns must define a valid interval")
            if intervals is not None and (
                not intervals or any(not attack_start_ns <= start < end <= attack_end_ns for start, end in intervals)
            ):
                raise ValueError(f"{run_id}: invalid generator intervals")

        parsed = parse_lapis_jsonl(jsonl_path)
        if not parsed["evidence_valid"]:
            raise ValueError(f"{run_id}: refusing dataset extraction from incomplete/invalid log evidence")
        if parsed["abi"] not in SUPPORTED_ABIS:
            raise ValueError(f"{run_id}: dataset input must be a supported ABI ({SUPPORTED_ABIS})")
        if mode == "observe" and parsed["enforce"] is not False:
            raise ValueError(f"{run_id}: dataset input must be supported ABI observe mode")
        if mode == "enforce" and parsed["enforce"] is not True:
            raise ValueError(f"{run_id}: dataset input must be supported ABI enforce mode")
        if not parsed["native_xdp"]:
            raise ValueError(f"{run_id}: dataset input must record native XDP on both interfaces")

        by_epoch = defaultdict(list)
        for w in parsed["windows"]:
            if type(w.get("epoch")) is not int or w["epoch"] < 0:
                raise ValueError(f"{run_id}: window has an invalid epoch")
            if type(w.get("cls")) is not int or not 0 <= w["cls"] < 5:
                raise ValueError(f"{run_id}: window has an invalid class id")
            by_epoch[w["epoch"]].append(w)

        sorted_epochs = sorted(by_epoch.keys())
        for ep in sorted_epochs:
            w_list = by_epoch[ep]
            if len(w_list) < 5:
                continue  # Only use complete 5-class synchronized windows
            if len(w_list) != 5 or {w.get("cls") for w in w_list} != set(range(5)):
                raise ValueError(f"{run_id}: epoch {ep} does not contain exactly one window per class")
            w0 = w_list[0]
            s_ns, e_ns = w0["start_ns"], w0["end_ns"]
            if (type(s_ns) is not int or type(e_ns) is not int or e_ns <= s_ns
                    or any(w.get("start_ns") != s_ns or w.get("end_ns") != e_ns for w in w_list)):
                raise ValueError(f"{run_id}: epoch {ep} windows are not synchronized")
            if any(w.get("sketch_factor", 1) != 1 or w.get("sketch_history_sampled", 0) != 0 or
                   w.get("sketch_history_invalid", 0) != 0 for w in w_list):
                continue  # Training consumes complete E13 sketches and one complete predecessor.

            if profile == "control" or attack_start_ns is None or attack_end_ns is None:
                in_attack = False
                near_boundary = False
            elif intervals is not None:
                in_attack = schedule_overlap(s_ns, e_ns, intervals) > 0
                near_boundary = False
            else:
                near_start = (s_ns - boundary_pad_ns <= attack_start_ns <= e_ns + boundary_pad_ns)
                near_end = (s_ns - boundary_pad_ns <= attack_end_ns <= e_ns + boundary_pad_ns)
                near_boundary = near_start or near_end
                in_attack = (s_ns >= attack_start_ns and e_ns <= attack_end_ns)

            if near_boundary:
                continue

            for w in sorted(w_list, key=lambda x: x["cls"]):
                cls_id = w["cls"]
                enc_all = w.get("enc")
                raw = w.get("raw")
                if (not isinstance(enc_all, list) or len(enc_all) != 16
                        or any(type(value) is not int or not 0 <= value <= 65535 for value in enc_all)
                        or enc_all[13] or enc_all[14] not in (0, 1) or enc_all[15]):
                    raise ValueError(f"{run_id}: epoch {ep} class {cls_id} has an invalid encoded feature vector")
                if (not isinstance(raw, list) or len(raw) != 14
                        or any(type(value) is not int or value < 0 for value in raw)):
                    raise ValueError(f"{run_id}: epoch {ep} class {cls_id} has an invalid raw vector")
                enc = list(enc_all[:13])
                if cls_id == 2 and not enc_all[14]:
                    enc[3] = 0
                if ablate_generator_features:
                    enc[9] = 0   # F_SZMODE
                    enc[10] = 0  # F_BURST
                label = 1 if (in_attack and cls_id == target_cls) else 0
                row = {
                    "run_id": run_id,
                    "seed": seed,
                    "profile": profile,
                    "epoch": ep,
                    "cls": cls_id,
                    "cls_name": CLS_NAMES[cls_id],
                    "label": label,
                    "enforce": int(bool(parsed["enforce"])),
                    "mode_at_window": w.get("mode", 0),
                    "enc": enc,
                    "raw": raw,
                }
                rows.append(row)

    if not rows:
        raise ValueError("No complete, validated five-class epochs were available for dataset extraction")

    out_csv_path = Path(out_csv)
    out_csv_path.parent.mkdir(parents=True, exist_ok=True)
    header = ["run_id", "seed", "profile", "epoch", "cls", "cls_name", "label"] + [f"enc_{name}" for name in FEAT_NAMES[:13]]
    with out_csv_path.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        for r in rows:
            writer.writerow([r["run_id"], r["seed"], r["profile"], r["epoch"], r["cls"], r["cls_name"], r["label"], *r["enc"]])

    if out_json:
        Path(out_json).write_text(json.dumps({"ablate_generator_features": ablate_generator_features,
                                              "mode": mode, "samples": len(rows), "rows": rows}, indent=2) + "\n")

    return {"samples": len(rows), "csv": str(out_csv_path)}


def build_supplemental_jobs(seed=1001, enforce=False):
    """Build the 5 opt-in supplemental jobs (single-source floods and realistic benign diversity)."""
    specs = {
        "single_arp": dict(profile="arp", sources=1, pps=16000, size=60),
        "single_icmp": dict(profile="icmp", sources=1, pps=16000, size=60),
        "single_syn": dict(profile="syn", sources=1, pps=2400, size=60),
        "benign_crowd": dict(
            profile="control", sources=8, pps=0, size=60,
            benign_rates={"arp": 10.0},
            benign_crowd_sources=list(suite.CROWD_BENIGN_SOURCES),
        ),
        "benign_imperfect": dict(
            profile="control", sources=8, pps=0, size=60,
            benign_rates={"arp": 3.0},
            benign_crowd_sources=list(suite.CROWD_BENIGN_SOURCES[:2]),
            benign_http_choices=[
                ["/tiny.bin", 64], ["/tiny.bin", 64], ["/tiny.bin", 64],
                ["/tiny.bin", 64], ["/small.bin", 1024],
            ],
            benign_imperfect={"dns_miss_every": 10, "udp_miss_every": 10, "tcp_miss_every": 8},
        ),
    }
    jobs = []
    for arm in suite.SUPPLEMENTAL_ARMS:
        job = dict(
            id=f"lapis-{seed}-{arm}",
            arm=arm,
            profile=specs[arm]["profile"],
            enforce=enforce,
            seed=seed,
            phase_seconds=suite.PHASE,
            sources=8,
            pps=16000,
            size=60,
            pattern="steady",
            benign_sources=8,
            benign_scale=1,
            benign_pattern="steady",
            http_bytes=1024,
            udp_bytes=32,
            icmp_bytes=56,
        )
        job.update(specs[arm])
        jobs.append(job)
    return jobs


def build_challenge_jobs(seed=3003, enforce=False):
    """Build the 6 opt-in Challenge Set jobs (never used for training or tuning)."""
    specs = {
        "chal_benign_busy": dict(
            profile="control", sources=8, pps=0, size=60,
            benign_rates={"http": 10.0, "https": 4.0, "dns": 20.0, "udp": 60.0, "icmp": 20.0, "arp": 12.0},
            benign_crowd_sources=list(suite.CROWD_BENIGN_SOURCES[:6]),
            benign_http_choices=[
                ["/tiny.bin", 64], ["/tiny.bin", 64], ["/small.bin", 1024], ["/medium.bin", 16384],
            ],
            benign_imperfect={"dns_miss_every": 10, "udp_miss_every": 10, "tcp_miss_every": 8},
        ),
        "chal_arp_ramp": dict(profile="arp", sources=2, pps=16000, size=60),
        "chal_icmp_ramp": dict(profile="icmp", sources=2, pps=16000, size=64),
        "chal_syn_ramp": dict(profile="syn", sources=2, pps=2400, size=60),
        "chal_udp_ramp": dict(profile="udp", sources=2, pps=16000, size=512),
        "chal_dns_ramp": dict(profile="dns-amp", sources=1, pps=160, size=128),
    }
    jobs = []
    for arm in suite.CHALLENGE_ARMS:
        job = dict(
            id=f"lapis-{seed}-{arm}",
            arm=arm,
            profile=specs[arm]["profile"],
            enforce=enforce,
            seed=seed,
            phase_seconds=suite.PHASE,
            sources=8,
            pps=16000,
            size=60,
            pattern="steady",
            benign_sources=8,
            benign_scale=1,
            benign_pattern="steady",
            http_bytes=1024,
            udp_bytes=32,
            icmp_bytes=56,
        )
        job.update(specs[arm])
        jobs.append(job)
    return jobs


def build_lapis_jobs(seed=1001, enforce=False, include_extended=True, include_supplemental=False):
    """Build the complete job list for LAPIS ABI 8 evaluation (30 baseline + 6 extended arms [+ 5 supplemental if opt-in])."""
    arms = list(suite.CAMPAIGN_ARMS)
    if include_extended:
        arms.extend(suite.EXTENDED_LAPIS_ARMS)
    jobs = []
    for case_arm in arms:
        arm = suite.MORE_ARMS.get(case_arm, case_arm)
        if arm in suite.CONTROLS:
            profile = "control"
        elif arm in suite.DNS_ARMS:
            profile = "dns-amp"
        elif arm in (*suite.ARP_ARMS, *suite.EXTENDED_ARP_ARMS):
            profile = "arp"
        elif arm in suite.ICMP_ARMS:
            profile = "icmp"
        elif arm in (*suite.SYN_ARMS, *suite.EXTENDED_SYN_ARMS):
            profile = "syn"
        else:
            profile = "udp"
        job = dict(
            id=f"lapis-{seed}-{case_arm}",
            arm=case_arm,
            profile=profile,
            enforce=enforce,
            seed=seed,
            phase_seconds=suite.PHASE,
            sources=8,
            pps=16000,
            size=512 if profile == "udp" else 60,
            pattern="steady",
            benign_sources=8,
            benign_scale=2 if (case_arm == "matched" or case_arm in suite.MORE_ARMS) else 1,
            benign_pattern="steady",
            http_bytes=1024,
            udp_bytes=32,
            icmp_bytes=56,
        )
        if arm in suite.CONTROLS:
            job.update(pps=0, benign_scale=4 if arm == "flash" else 1,
                       benign_pattern="burst" if arm == "flash" else "steady")
            if arm == "flash":
                # RFC 792/1122 (ICMP) & RFC 826/5227 + Cisco DAI (15 pps): exercise elevated
                # valid control-plane bursts safely below floor_pps=200 & Cisco DAI limits.
                job["benign_rates"] = {"icmp": 16.0, "arp": 10.0}
        elif arm in (*suite.SYN_ARMS, *suite.EXTENDED_SYN_ARMS):
            job.update(pps={"syn": 3200, "synpulse": 4800, "synsweep": 6400,
                            "synfin": 3200, "synopts": 3200, "tcpack": 4000, "synjitter": 3200}[arm],
                       sources=8, size=60, pattern="burst" if arm == "synpulse" else "steady")
        elif arm in suite.DNS_ARMS:
            job.update(pps={"dns": 320, "dnsa": 320, "dnshigh": 1000, "dnspulse": 800, "dnsramp": 800}[arm],
                       sources=len(suite.reflector_indices(arm)), pattern="steady", size=128)
        jobs.append(job)
    if include_supplemental:
        jobs.extend(build_supplemental_jobs(seed=seed, enforce=enforce))
    return jobs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_parse = sub.add_parser("verify-log", help="Parse and verify a LAPIS JSONL event log")
    p_parse.add_argument("jsonl", type=Path)
    p_delta = sub.add_parser("counter-delta", help="Subtract attachment-wide samples; never labels the result workload-specific")
    p_delta.add_argument("jsonl", type=Path)
    p_delta.add_argument("--first", type=int, required=True)
    p_delta.add_argument("--last", type=int, required=True)

    p_ds = sub.add_parser("extract-dataset", help="Extract E13 training dataset from runs manifest")
    p_ds.add_argument("manifest", type=Path, help="JSON file listing runs and phase timestamps")
    p_ds.add_argument("--out-csv", type=Path, required=True)
    p_ds.add_argument("--out-json", type=Path, default=None)
    p_ds.add_argument("--mode", choices=("observe", "enforce", "any"), default="observe",
                      help="Require observe logs (default), closed-loop enforce logs, or allow any")
    p_ds.add_argument("--ablate-generator-features", action="store_true",
                      help="Zero F_SZMODE (idx 9) and F_BURST (idx 10) to prevent generator artifact overfitting")

    p_plan = sub.add_parser("plan", help="Generate a LAPIS ABI 10 campaign plan JSON (including extended arms)")
    p_plan.add_argument("--seed", type=int, default=1001)
    p_plan.add_argument("--enforce", action="store_true")
    p_plan.add_argument("--model", choices=("r", "dt", "rf", "mlp", "prop-dt", "prop-rf", "prop-mlp"), default=None,
                        help="Optional model selector embedded in plan metadata")
    p_plan.add_argument("--window-ms", type=int, default=None,
                        help="Optional detection window_ns in milliseconds (100..60000)")
    p_plan.add_argument("--include-supplemental", action="store_true",
                        help="Append the 5 supplemental arms (36 + 5 = 41 jobs)")
    p_plan.add_argument("--only-supplemental", action="store_true",
                        help="Emit only the 5 supplemental arms for incremental recording")
    p_plan.add_argument("--only-challenge", action="store_true",
                        help="Emit only the 6 Challenge Set arms for frozen-model testing")
    p_plan.add_argument("--benign-diversity", action="store_true",
                        help="Cross each arm with 4, 8, 32, 128 and 500 provisioned benign client IPs")
    p_plan.add_argument("--out", type=Path, required=True)

    args = parser.parse_args()
    if args.cmd == "counter-delta":
        print(json.dumps(verdict_delta(args.jsonl, args.first, args.last), indent=2))
        return 0
    if args.cmd == "verify-log":
        summary = parse_lapis_jsonl(args.jsonl)
        print(json.dumps({k: v for k, v in summary.items() if k not in ("windows", "verdict_samples")}, indent=2))
        return 0 if summary["evidence_valid"] else 1
    if args.cmd == "extract-dataset":
        manifest = json.loads(args.manifest.read_text())
        res = extract_dataset_from_runs(
            manifest["runs"],
            args.out_csv,
            args.out_json,
            ablate_generator_features=args.ablate_generator_features,
            mode=args.mode,
        )
        print(json.dumps(res, indent=2))
        return 0
    if args.cmd == "plan":
        if args.window_ms is not None and not 100 <= args.window_ms <= 60000:
            parser.error("--window-ms must be 100..60000")
        if args.only_challenge:
            jobs = build_challenge_jobs(seed=args.seed, enforce=args.enforce)
        elif args.only_supplemental:
            jobs = build_supplemental_jobs(seed=args.seed, enforce=args.enforce)
        else:
            jobs = build_lapis_jobs(
                seed=args.seed,
                enforce=args.enforce,
                include_extended=True,
                include_supplemental=args.include_supplemental,
            )
        if args.benign_diversity:
            jobs = [
                {**job, "id": f"{job['id']}-benign{count}",
                 "benign_sources": count, "benign_diversity": True}
                for job in jobs for count in (4, 8, 32, 128, 500)
            ]
        plan_obj = {"abi": 10, "seed": args.seed, "enforce": args.enforce, "jobs": jobs}
        if args.model:
            plan_obj["model"] = args.model
        if args.window_ms is not None:
            plan_obj["window_ms"] = args.window_ms
        args.out.write_text(json.dumps(plan_obj, indent=2) + "\n")
        print(f"Wrote {len(jobs)} LAPIS ABI 10 jobs to {args.out}")
        return 0


if __name__ == "__main__":
    sys.exit(main())

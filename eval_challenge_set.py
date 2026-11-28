#!/usr/bin/env python3
"""
LAPIS ABI 10 — Frozen-Model Challenge Set Evaluator (seed=3003)

Strict scientific safeguards:
  1. Verifies frozen hashes of models/models.h, models/models_prop.h, and
     challenge_preregistration.json (models are NEVER retrained or tuned).
  2. Labels every 1-second window strictly from the Node-1 generator schedule
     (lapis-client.json variable_schedule / reflection.segments + start_ns),
     bypassing STIM_ACTIVE_MIN_PPS and floor_by_label so low-rate attacks
     (16..140 pps) are never silently dropped or mislabeled y=0.
  3. Evaluates the actual frozen C headers (models/models.h & models/models_prop.h)
     and frozen seed=1001 Thresh-PPS baselines per-arm AND per-rate-step with
     exact k/n counts and 95% Wilson confidence intervals against pre-registered
     criteria.
"""

from __future__ import annotations

import hashlib
import argparse
import json
import math
import pathlib
import subprocess
import sys
import tempfile
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

ROOT = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / "ml_lapis"), str(ROOT / "ml_proposal")]

import pcap_to_e13 as e13  # noqa: E402
import pcap_to_9feat as p9  # noqa: E402

L_NS = 1_000_000_000


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> List[Optional[float]]:
    if n <= 0:
        return [None, None]
    p = k / n
    den = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / den
    half = z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n) / den
    return [round(max(0.0, center - half), 6), round(min(1.0, center + half), 6)]


def verify_frozen_artifacts(prereg: dict) -> None:
    for rel, exp_sha in prereg["frozen_artifacts_sha256"].items():
        actual = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
        if actual != exp_sha:
            raise RuntimeError(f"Frozen artifact modified ({rel}): {actual} != {exp_sha}")


def build_active_intervals(cli: dict, offset_ns: int, arm: str) -> Tuple[List[Tuple[int, int, int]], int]:
    """Return list of (start_wall_ns, end_wall_ns, scheduled_pps) and stim_end_wall_ns."""
    if "reflection" in cli:
        refl = cli["reflection"]
        parts = refl.get("segments", [refl])
        intervals = []
        max_end = 0
        # Match actual segment target rates cleanly (chal_dns_ramp = 24/48/96/160)
        for seg in parts:
            s_ns = int(seg["start_ns"]) - offset_ns
            e_ns = int(seg["end_ns"]) - offset_ns
            dur_s = max(1, round((e_ns - s_ns) / L_NS))
            rate = int(round(int(seg["scheduled_queries"]) / dur_s))
            # Divide integer 1s slices inside segment
            for sec_i in range(dur_s):
                w0 = s_ns + sec_i * L_NS
                w1 = min(e_ns, w0 + L_NS)
                if w1 > w0:
                    intervals.append((w0, w1, rate))
            max_end = max(max_end, e_ns)
        return intervals, max_end

    # Non-DNS: variable_schedule items relative to start_ns (rel=0)
    if "variable_schedule" not in cli or "start_ns" not in cli:
        return [], 0
    base_wall = int(cli["start_ns"]) - offset_ns
    by_sec: Dict[int, int] = defaultdict(int)
    for it in cli["variable_schedule"]:
        by_sec[int(it["second"])] += int(it["packets"])
    intervals = []
    max_end = base_wall
    for sec in sorted(by_sec):
        pps = by_sec[sec]
        if pps > 0:
            w0 = base_wall + sec * L_NS
            w1 = w0 + L_NS
            intervals.append((w0, w1, pps))
            max_end = max(max_end, w1)
    return intervals, max_end


def match_window_to_schedule(ws_wall: int, we_wall: int, intervals: List[Tuple[int, int, int]], stim_end: int) -> Tuple[str, Optional[int]]:
    """
    Classify 1s window [ws_wall, we_wall) strictly from generator active intervals:
      - ('post', None) if ws_wall >= stim_end
      - ('active', pps) if total active overlap >= 0.5s (assigned to dominant overlapping step's pps)
      - ('straddle', None) if 0 < overlap < 0.5s
      - ('calm', 0) if overlap == 0 before stim_end
    """
    if not intervals:
        return "calm", 0
    if ws_wall >= stim_end:
        return "post", None
    ov_by_pps: Dict[int, int] = defaultdict(int)
    tot_ov = 0
    for s_ns, e_ns, pps in intervals:
        ov = min(we_wall, e_ns) - max(ws_wall, s_ns)
        if ov > 0:
            ov_by_pps[pps] += ov
            tot_ov += ov
    if tot_ov >= L_NS // 2:
        dom_pps = max(ov_by_pps.items(), key=lambda kv: kv[1])[0]
        return "active", dom_pps
    if tot_ov > 0:
        return "straddle", None
    return "calm", 0


def extract_challenge_windows(runs_dir: pathlib.Path, *, p2: bool = False) -> Tuple[List[dict], List[dict], dict]:
    rows_9: List[dict] = []
    rows_13: List[dict] = []
    counts_summary: dict = {}

    for jdir in sorted(runs_dir.iterdir()):
        if not jdir.is_dir():
            continue
        job_p = jdir / "job.json"
        res_p = jdir / "result.json"
        cli_p = jdir / "lapis-client.json"
        ev_p = jdir / "lapis-events.jsonl"
        man_p = jdir / "lapis" / "manifest.json"
        ing_p = jdir / "lapis" / "ingress.pcap"
        if not (job_p.exists() and res_p.exists() and cli_p.exists() and ev_p.exists() and man_p.exists() and ing_p.exists()):
            continue

        job = json.loads(job_p.read_text())
        res = json.loads(res_p.read_text())
        if res.get("status") not in ("PASS", "PARTIAL"):
            continue
        cli = json.loads(cli_p.read_text())
        man = json.loads(man_p.read_text())
        arm = str(job["arm"])
        profile = str(job["profile"])
        if res.get("kind") == "control":
            profile = "control"
        target_lbl = p9.PROFILE_TO_PROPOSAL_LABEL.get(profile, 0)
        atk_cls = e13.PROFILE_TO_CLS.get(profile, -1)
        offset_ns = int((res.get("clock") or {}).get("offset_ns", 0))

        intervals, stim_end_wall = build_active_intervals(cli, offset_ns, arm)

        # ---- 1. Extract 9-feat windows from lapis/ingress.pcap ----
        frames = list(p9.read_pcap_frames(ing_p))
        if frames:
            prot_int = p9.ipaddress.IPv4Address(p9.DEFAULT_PROTECTED_IP).__int__()
            gw_int = p9.ipaddress.IPv4Address(p9.DEFAULT_GATEWAY_IP).__int__()
            t0, t_end = frames[0][0], frames[-1][0]
            n_w = int((t_end - t0) // L_NS) + 1
            pkt_rate = [0] * n_w
            byte_rate = [0] * n_w
            arp_cnt = [0] * n_w
            syn_cnt = [0] * n_w
            udp_cnt = [0] * n_w
            icmp_cnt = [0] * n_w
            dns_cnt = [0] * n_w
            hlls = [p9.HLL1024() for _ in range(n_w)]
            for ts_ns, wlen, buf in frames:
                wi = int((ts_ns - t0) // L_NS)
                if not (0 <= wi < n_w):
                    continue
                parsed = p9.classify_packet_9feat(buf, prot_int, gw_int)
                if parsed is None:
                    continue
                ptype, src_id = parsed
                pkt_rate[wi] += 1
                byte_rate[wi] += wlen
                hlls[wi].add(src_id)
                if ptype == "arp": arp_cnt[wi] += 1
                elif ptype == "syn": syn_cnt[wi] += 1
                elif ptype == "udp": udp_cnt[wi] += 1
                elif ptype == "icmp": icmp_cnt[wi] += 1
                elif ptype == "dns": dns_cnt[wi] += 1

            max_w = n_w - 1 if (n_w > 1 and (t_end - (t0 + (n_w - 1) * L_NS)) < L_NS // 2) else n_w
            for w in range(max_w):
                ws_w = t0 + w * L_NS
                we_w = ws_w + L_NS
                if target_lbl == 0:
                    lbl, sched_pps = 0, 0
                else:
                    kind_w, sched_pps = match_window_to_schedule(ws_w, we_w, intervals, stim_end_wall)
                    if kind_w in ("post", "straddle"):
                        continue
                    lbl = target_lbl if kind_w == "active" else 0
                pr = pkt_rate[w]
                br = byte_rate[w]
                rows_9.append({
                    "arm": arm,
                    "epoch": w,
                    "label": lbl,
                    "scheduled_pps": int(sched_pps or 0),
                    "features": [
                        pr, br, arp_cnt[w], syn_cnt[w], udp_cnt[w], icmp_cnt[w], dns_cnt[w],
                        (br // pr) if pr > 0 else 0, hlls[w].estimate(),
                    ],
                })

        # ---- 2. Extract E13 in-kernel windows from lapis-events.jsonl ----
        events = [json.loads(line) for line in ev_p.read_text().splitlines() if line.strip()]
        win_events = [e for e in events if e.get("ev") == "window" and e.get("valid") == 1]
        if win_events:
            w1_start_mono = min(int(e["start_ns"]) for e in events if e.get("ev") == "window")
            wall_minus_mono = int(man["host_stats"]["before"]["wall_ns"]) - w1_start_mono
            legacy_tcp = sorted({
                (int(e["start_ns"]) + wall_minus_mono, int(e["end_ns"]) + wall_minus_mono)
                for e in win_events if int(e["cls"]) == e13.C_TCP and not (e["enc"] + [0] * 15)[14]
            })
            if p2 and legacy_tcp and res.get("enforce", False):
                raise ValueError(f"{jdir}: legacy enforced capture cannot reconstruct offered SYN ratio")
            syn_ratios = dict(zip(legacy_tcp, e13.captured_syn_ratios(
                ing_p, legacy_tcp, p9.DEFAULT_PROTECTED_IP,
            ))) if p2 and legacy_tcp else {}
            for e in win_events:
                k = int(e["cls"])
                ws_w = int(e["start_ns"]) + wall_minus_mono
                we_w = int(e["end_ns"]) + wall_minus_mono
                raw = [int(x) for x in e["raw"]]
                enc = [int(x) for x in e["enc"][:13]]
                if p2 and not (e["enc"] + [0] * 15)[14]:
                    e13.migrate_legacy_encoding(raw, enc, k, we_w - ws_w, syn_ratios.get((ws_w, we_w), 0))
                elif not p2 and k == e13.C_TCP:
                    enc[e13.F_VS] = 0

                if k != atk_cls:
                    y, sched_pps = 0, 0
                else:
                    kind_w, sched_pps = match_window_to_schedule(ws_w, we_w, intervals, stim_end_wall)
                    if kind_w in ("post", "straddle"):
                        continue
                    y = 1 if kind_w == "active" else 0

                rows_13.append({
                    "arm": arm,
                    "epoch": int(e["epoch"]),
                    "cls": k,
                    "cls_name": e13.CLS_NAMES[k],
                    "y": y,
                    "scheduled_pps": int(sched_pps or 0),
                    "enc": enc,
                    "raw": raw,
                })

        # Window verification counts per arm
        r9_a = [r for r in rows_9 if r["arm"] == arm]
        r13_a = [r for r in rows_13 if r["arm"] == arm and (atk_cls < 0 or r["cls"] == atk_cls)]
        step_9 = defaultdict(int)
        for r in r9_a:
            if r["label"] > 0:
                step_9[r["scheduled_pps"]] += 1
        step_13 = defaultdict(int)
        for r in r13_a:
            if r["y"] == 1:
                step_13[r["scheduled_pps"]] += 1
        counts_summary[arm] = {
            "9feat_total": len(r9_a),
            "9feat_pos": sum(1 for r in r9_a if r["label"] > 0),
            "9feat_neg": sum(1 for r in r9_a if r["label"] == 0),
            "9feat_by_step_pps": dict(sorted(step_9.items())),
            "e13_target_cls_total": len(r13_a),
            "e13_pos": sum(1 for r in r13_a if r["y"] == 1),
            "e13_neg": sum(1 for r in r13_a if r["y"] == 0),
            "e13_by_step_pps": dict(sorted(step_13.items())),
        }

    return rows_9, rows_13, counts_summary


def eval_frozen_c_9feat(rows_9: List[dict]) -> List[Tuple[int, int, int]]:
    c_code = rf"""
#include <stdio.h>
#include <linux/types.h>
#include "{ROOT / 'models' / 'models_prop.h'}"
int main(void) {{
    unsigned long long f[9];
    while (scanf("%llu %llu %llu %llu %llu %llu %llu %llu %llu",
                 &f[0], &f[1], &f[2], &f[3], &f[4], &f[5], &f[6], &f[7], &f[8]) == 9) {{
        printf("%d %d %d\n", prop_dt_predict(f), prop_rf_predict(f), prop_mlp_predict(f));
    }}
    return 0;
}}
"""
    with tempfile.TemporaryDirectory() as td:
        cf = pathlib.Path(td) / "eval9.c"
        bf = pathlib.Path(td) / "eval9"
        cf.write_text(c_code)
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", f"-I{ROOT / 'include'}",
                        str(cf), "-o", str(bf)], check=True)
        inp = "".join(" ".join(str(v) for v in r["features"]) + "\n" for r in rows_9)
        out = subprocess.check_output([str(bf)], input=inp, text=True)
        return [tuple(int(x) for x in line.split()) for line in out.splitlines() if line.strip()]


def eval_frozen_c_e13(rows_13: List[dict]) -> List[Tuple[int, int, int]]:
    c_code = rf"""
#include <stdio.h>
#include "lapis.h"
#include "models.h"
int main(void) {{
    unsigned int cls, f[13];
    while (scanf("%u %u %u %u %u %u %u %u %u %u %u %u %u %u",
                 &cls, &f[0], &f[1], &f[2], &f[3], &f[4], &f[5], &f[6],
                 &f[7], &f[8], &f[9], &f[10], &f[11], &f[12]) == 14) {{
        struct feat x = {{{{0}}}};
        for (int i = 0; i < 13; i++) x.f[i] = (__u16)f[i];
        printf("%d %d %d\n", lapis_predict(cls, 1, &x), lapis_predict(cls, 2, &x), lapis_predict(cls, 3, &x));
    }}
    return 0;
}}
"""
    with tempfile.TemporaryDirectory() as td:
        cf = pathlib.Path(td) / "eval13.c"
        bf = pathlib.Path(td) / "eval13"
        cf.write_text(c_code)
        subprocess.run(
            ["cc", "-O2", "-Wall", "-Wextra", f"-I{ROOT / 'include'}", f"-I{ROOT / 'models'}", str(cf), "-o", str(bf)],
            check=True,
        )
        inp = "".join(f"{r['cls']} " + " ".join(str(v) for v in r["enc"]) + "\n" for r in rows_13)
        out = subprocess.check_output([str(bf)], input=inp, text=True)
        return [tuple(int(x) for x in line.split()) for line in out.splitlines() if line.strip()]


def retrospective_gates(prereg: dict, proposal: dict, e13_report: dict) -> list[dict]:
    criteria = prereg.get("retrospective_gates")
    if not criteria:
        return []
    model = criteria["model"]
    gates = []

    def add(name, statistic, limit, minimum):
        rate = statistic.get("rate")
        passed = rate is not None and (rate >= limit if minimum else rate <= limit)
        gates.append({"name": name, "threshold": limit, **statistic, "passed": passed})

    busy = "chal_benign_busy"
    max_fpr = criteria["busy_fpr_max"]
    add("proposal_busy_fpr", proposal.get(busy, {}).get("fpr", {}).get(model, {}), max_fpr, False)
    for cls in e13.CLS_NAMES:
        fpr = e13_report.get(busy, {}).get("y0_fpr_by_cls", {}).get(cls, {}).get(model, {})
        add(f"e13_busy_fpr_{cls}", fpr, max_fpr, False)
    for arm, rates in criteria["primary_rates_pps"].items():
        for rate in rates:
            p9_step = proposal.get(arm, {}).get("by_rate_step_pps", {}).get(str(rate), {})
            p13_step = e13_report.get(arm, {}).get("by_rate_step_pps", {}).get(str(rate), {})
            for name, stats in (
                ("proposal", p9_step.get("models", {}).get(model, {}).get("exact_cls", {})),
                ("e13", p13_step.get("models", {}).get(model, {})),
            ):
                add(f"{name}_{arm}_{rate}", stats, criteria["step_recall_min"], True)
    return gates


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prereg", type=pathlib.Path, default=ROOT / "challenge_preregistration_p2.json")
    parser.add_argument("--runs-dir", type=pathlib.Path, default=ROOT / "runs-challenge-3003")
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "ml_lapis/results/challenge_set_eval_p2.json")
    args = parser.parse_args()
    prereg = json.loads(args.prereg.read_text())
    verify_frozen_artifacts(prereg)
    print("[1/4] Verified frozen model & preregistration hashes (zero retraining).")

    thresh_info = json.loads((ROOT / "ml_lapis/results/holdout_per_arm_and_thresh_baseline.json").read_text())
    th9 = thresh_info["proposal_9feat_thresholds"]
    th13 = {c: v["threshold_raw_pps_gt"] for c, v in thresh_info["lapis_e13_holdout_2002_with_thresh"].items()}

    rows_9, rows_13, counts_summary = extract_challenge_windows(
        args.runs_dir, p2=prereg.get("feature_encoding") == "e13-p2",
    )
    print("[2/4] Schedule-extracted window counts (verifying y=1 / y=0 per arm & step):")
    print(json.dumps(counts_summary, indent=2))

    # Predict 9-feat C frozen + Thresh-PPS
    c9_preds = eval_frozen_c_9feat(rows_9)
    thr9_map = [
        (2, th9["arp_count"]["threshold_gt"], 1),
        (5, th9["icmp_count"]["threshold_gt"], 2),
        (3, th9["syn_count"]["threshold_gt"], 3),
        (4, th9["udp_count"]["threshold_gt"], 4),
        (6, th9["dns_count"]["threshold_gt"], 5),
    ]
    for r, (pdt, prf, pmlp) in zip(rows_9, c9_preds):
        feat = r["features"]
        cands = [(feat[ci] / max(1, tv), cid) for ci, tv, cid in thr9_map if feat[ci] > tv]
        pthr = max(cands)[1] if cands else 0
        r["preds"] = {"Thresh-PPS": pthr, "DT": pdt, "RF": prf, "MLP": pmlp}

    # Predict E13 C frozen + Thresh-F_PPS
    c13_preds = eval_frozen_c_e13(rows_13)
    for r, (pdt, prf, pmlp) in zip(rows_13, c13_preds):
        pthr = 1 if r["raw"][0] > th13[r["cls_name"]] else 0
        r["preds"] = {"Thresh-PPS": pthr, "DT": pdt, "RF": prf, "MLP": pmlp}

    print("[3/4] Evaluating frozen C models + Thresh-PPS per arm & per rate step (95% Wilson CI)...")
    report_9 = {}
    for arm in sorted({r["arm"] for r in rows_9}):
        sub = [r for r in rows_9 if r["arm"] == arm]
        arm_res = {"n_total": len(sub)}
        if arm == "chal_benign_busy":
            arm_res["fpr"] = {}
            for m in ("Thresh-PPS", "DT", "RF", "MLP"):
                fp = sum(1 for r in sub if r["preds"][m] != 0)
                arm_res["fpr"][m] = {"fp": fp, "n": len(sub), "rate": round(fp / len(sub), 6), "wilson95": wilson_ci(fp, len(sub))}
        else:
            calm = [r for r in sub if r["label"] == 0]
            atk = [r for r in sub if r["label"] > 0]
            arm_res["calm_fpr"] = {}
            arm_res["overall_attack_recall"] = {}
            arm_res["by_rate_step_pps"] = {}
            for m in ("Thresh-PPS", "DT", "RF", "MLP"):
                fp = sum(1 for r in calm if r["preds"][m] != 0)
                tp_any = sum(1 for r in atk if r["preds"][m] > 0)
                tp_cls = sum(1 for r in atk if r["preds"][m] == r["label"])
                arm_res["calm_fpr"][m] = {"fp": fp, "n": len(calm), "rate": round(fp / len(calm), 6) if calm else None, "wilson95": wilson_ci(fp, len(calm))}
                arm_res["overall_attack_recall"][m] = {
                    "exact_cls": {"k": tp_cls, "n": len(atk), "rate": round(tp_cls / len(atk), 6), "wilson95": wilson_ci(tp_cls, len(atk))},
                    "binary_atk": {"k": tp_any, "n": len(atk), "rate": round(tp_any / len(atk), 6), "wilson95": wilson_ci(tp_any, len(atk))},
                }
            for step_pps in sorted({r["scheduled_pps"] for r in atk}):
                ss = [r for r in atk if r["scheduled_pps"] == step_pps]
                mean_wire = round(sum(r["features"][0] for r in ss) / len(ss), 1)
                step_d = {"n": len(ss), "mean_pkt_rate": mean_wire, "models": {}}
                for m in ("Thresh-PPS", "DT", "RF", "MLP"):
                    k_cls = sum(1 for r in ss if r["preds"][m] == r["label"])
                    k_any = sum(1 for r in ss if r["preds"][m] > 0)
                    step_d["models"][m] = {
                        "exact_cls": {"k": k_cls, "n": len(ss), "rate": round(k_cls / len(ss), 6), "wilson95": wilson_ci(k_cls, len(ss))},
                        "binary_atk": {"k": k_any, "n": len(ss), "rate": round(k_any / len(ss), 6), "wilson95": wilson_ci(k_any, len(ss))},
                    }
                arm_res["by_rate_step_pps"][str(step_pps)] = step_d
        report_9[arm] = arm_res

    report_13 = {}
    arm_target_cls = {
        "chal_benign_busy": -1,
        "chal_arp_ramp": e13.C_ARP,
        "chal_icmp_ramp": e13.C_ICMP,
        "chal_syn_ramp": e13.C_TCP,
        "chal_udp_ramp": e13.C_UDP,
        "chal_dns_ramp": e13.C_DNS,
    }
    for arm in sorted({r["arm"] for r in rows_13}):
        sub = [r for r in rows_13 if r["arm"] == arm]
        tcls = arm_target_cls[arm]
        # Aggregate FPR over all y==0 rows across all 5 classes (per-class & pooled)
        arm_res = {"target_cls": e13.CLS_NAMES[tcls] if tcls >= 0 else "ALL_NORMAL"}
        arm_res["y0_fpr_by_cls"] = {}
        for k, cname in enumerate(e13.CLS_NAMES):
            y0s = [r for r in sub if r["cls"] == k and r["y"] == 0]
            if not y0s:
                continue
            arm_res["y0_fpr_by_cls"][cname] = {
                m: {
                    "fp": sum(1 for r in y0s if r["preds"][m] == 1),
                    "n": len(y0s),
                    "rate": round(sum(1 for r in y0s if r["preds"][m] == 1) / len(y0s), 6),
                    "wilson95": wilson_ci(sum(1 for r in y0s if r["preds"][m] == 1), len(y0s)),
                }
                for m in ("Thresh-PPS", "DT", "RF", "MLP")
            }
        if tcls >= 0:
            y1s = [r for r in sub if r["cls"] == tcls and r["y"] == 1]
            arm_res["y1_overall_recall"] = {
                m: {
                    "k": sum(1 for r in y1s if r["preds"][m] == 1),
                    "n": len(y1s),
                    "rate": round(sum(1 for r in y1s if r["preds"][m] == 1) / len(y1s), 6) if y1s else None,
                    "wilson95": wilson_ci(sum(1 for r in y1s if r["preds"][m] == 1), len(y1s)),
                }
                for m in ("Thresh-PPS", "DT", "RF", "MLP")
            }
            arm_res["by_rate_step_pps"] = {}
            for step_pps in sorted({r["scheduled_pps"] for r in y1s}):
                ss = [r for r in y1s if r["scheduled_pps"] == step_pps]
                mean_raw_pps = round(sum(r["raw"][0] for r in ss) / len(ss), 1)
                arm_res["by_rate_step_pps"][str(step_pps)] = {
                    "n": len(ss),
                    "mean_in_kernel_pps": mean_raw_pps,
                    "models": {
                        m: {
                            "k": sum(1 for r in ss if r["preds"][m] == 1),
                            "n": len(ss),
                            "rate": round(sum(1 for r in ss if r["preds"][m] == 1) / len(ss), 6),
                            "wilson95": wilson_ci(sum(1 for r in ss if r["preds"][m] == 1), len(ss)),
                        }
                        for m in ("Thresh-PPS", "DT", "RF", "MLP")
                    },
                }
        report_13[arm] = arm_res

    out_path = args.out
    out_path.write_text(json.dumps({
        "preregistration_sha256": hashlib.sha256(args.prereg.read_bytes()).hexdigest(),
        "interpretation": prereg.get("interpretation", "historical"),
        "frozen_artifacts_sha256": prereg["frozen_artifacts_sha256"],
        "window_counts": counts_summary,
        "proposal_9feat_c": report_9,
        "lapis_e13_c": report_13,
        "retrospective_gates": retrospective_gates(prereg, report_9, report_13),
    }, indent=2))
    print(f"[4/4] Wrote challenge evaluation report -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

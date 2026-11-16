#!/usr/bin/env python3
"""Unified analyzer and figure generator for LAPIS evaluation datasets (Bab 4 & Lampiran)."""
import csv
import ctypes
import json
import math
import pathlib
import statistics
import subprocess
import sys
import tempfile

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

EVAL_ROOT = pathlib.Path("/home/fxz/lapis/eval_results")
CMP_DIR = EVAL_ROOT / "eval_cmp_v6"
ACAD_CMP_DIR = EVAL_ROOT / "eval_cmp_acad_v6"
SWEEP_DIR = EVAL_ROOT / "eval_pps_stress"
BP_DIR = EVAL_ROOT / "eval_breaking_point"
BACKUP_ARP_DIR = EVAL_ROOT / "backup_cmp_v6_arp_2nic"
OUT_DIR = EVAL_ROOT / "analysis_pa"

LAPIS_ENGINES = [
    "lapis-r",
    "lapis-dt",
    "lapis-rf",
    "lapis-mlp",
    "lapis-prop-dt",
    "lapis-prop-rf",
    "lapis-prop-mlp",
]
ALL_CMP_ENGINES = ["none", "observe"] + LAPIS_ENGINES + ["nftables", "suricata", "snort3"]
ALL_BP_ENGINES = ["none"] + LAPIS_ENGINES + ["nftables", "suricata", "snort3"]
CLS_NAMES = {0: "arp", 1: "icmp", 2: "tcp", 3: "udp", 4: "dns"}

# Canonical academic / paper naming (maps raw CLI IDs -> concise thesis/paper labels)
ENGINE_DISPLAY = {
    "none": "None",
    "observe": "Observe",
    "lapis-r": "LAPIS-Rule",
    "lapis-dt": "E13-DT",
    "lapis-rf": "E13-RF",
    "lapis-mlp": "E13-MLP",
    "lapis-prop-dt": "ModelA-DT",
    "lapis-prop-rf": "ModelA-RF",
    "lapis-prop-mlp": "ModelA-MLP",
    "nftables": "nftables",
    "suricata": "Suricata",
    "snort3": "Snort 3",
}


def load_json(path):
    return json.loads(path.read_text())


def parse_lapis_events_detail(run_dir):
    """Extract per-class mode stability, flapping, and false-alarm stats from lapis-events.jsonl."""
    ev_path = pathlib.Path(run_dir) / "lapis-events.jsonl"
    if not ev_path.exists():
        return None
    modes_by_cls = {c: [] for c in range(5)}
    health = None
    for line in ev_path.read_text().splitlines():
        if not line.strip():
            continue
        ev = json.loads(line)
        kind = ev.get("ev")
        if kind == "window":
            c = ev.get("cls")
            if c in modes_by_cls:
                modes_by_cls[c].append(ev.get("mode", 0))
        elif kind == "health":
            health = ev
    cls_summary = {}
    for c, seq in modes_by_cls.items():
        if not seq:
            continue
        flaps = sum(1 for a, b in zip(seq, seq[1:]) if a != b)
        cls_summary[CLS_NAMES[c]] = {
            "windows": len(seq),
            "max_mode": max(seq),
            "mode1_windows": sum(1 for m in seq if m == 1),
            "mode2_windows": sum(1 for m in seq if m == 2),
            "flaps": flaps,
        }
    return {"per_class": cls_summary, "health": health}


def compute_mitigation_pct(r):
    """Compute exact end-to-end mitigation rate matching summarize_enforce.py."""
    if r.get("profile") == "arp" and isinstance(r.get("xdp_removed_ratio"), (int, float)):
        return round(r["xdp_removed_ratio"] * 100.0, 2)
    fwd_r = r.get("forwarded_ratio")
    if isinstance(fwd_r, (int, float)):
        return round((1.0 - fwd_r) * 100.0, 2)
    return None


def summarize_cmp_v6():
    """Aggregate metrics across all 84 runs in eval_cmp_v6."""
    cmp_data = load_json(CMP_DIR / "comparison_summary.json")
    runs = cmp_data["runs"]
    rows = []
    for r in runs:
        run_dir = pathlib.Path(r["run_dir"])
        cmp_file = run_dir / "compare.json"
        cmp_obj = load_json(cmp_file) if cmp_file.exists() else {}
        ev_detail = parse_lapis_events_detail(run_dir) if r["engine"].startswith("lapis-") or r["engine"] == "observe" else None
        ep = r.get("engine_proc") or {}
        rows.append({
            "run_id": r["run_id"],
            "arm": r["arm"],
            "profile": r["profile"],
            "engine": r["engine"],
            "status": r["status"],
            "offered": r.get("offered"),
            "forwarded": r.get("forwarded"),
            "mitigation_pct": compute_mitigation_pct(r),
            "ttm_ms": (r.get("lapis_events") or {}).get("ttm_ms"),
            "benign_min_sr_pct": round(r["benign_impact"]["min_target_success_rate"] * 100.0, 2),
            "benign_mean_dp95_ms": r["benign_impact"].get("mean_p95_delta_ms"),
            "cal_cpu_pct": r.get("cal_cpu_util_pct"),
            "target_cpu_pct": r.get("target_cpu_util_pct"),
            "steal_pct": r.get("target_steal_pct"),
            "eng_rss_mb": ep.get("hwm_mb") if ep.get("hwm_mb") is not None else ep.get("rss_mb"),
            "cb_ns_p95": (r.get("lapis_events") or {}).get("cb_ns_p95"),
            "ids_alerts": r.get("ids_alerts"),
            "offered_matches_plan": cmp_obj.get("offered_matches_plan"),
            "ev_detail": ev_detail,
        })
    return rows


def summarize_pps_stress():
    """Aggregate all 96 runs in eval_pps_stress."""
    swp_data = load_json(SWEEP_DIR / "sweep_summary.json")
    runs = swp_data["runs"]
    rows = []
    for r in runs:
        run_dir = pathlib.Path(r["run_dir"])
        cmp_file = run_dir / "compare.json"
        cmp_block = load_json(cmp_file) if cmp_file.exists() else {}
        # Parse target pps from run_id e.g. lapis-1001-syn-pps16000-...
        target_pps = None
        for part in r["run_id"].split("-"):
            if part.startswith("pps") and part[3:].isdigit():
                target_pps = int(part[3:])
                break
        ep = r.get("engine_proc") or {}
        rows.append({
            "run_id": r["run_id"],
            "arm": r["arm"],
            "target_pps": target_pps,
            "engine": r["engine"],
            "status": r["status"],
            "offered": r.get("offered"),
            "planned": cmp_block.get("planned"),
            "offered_matches_plan": cmp_block.get("offered_matches_plan"),
            "forwarded": r.get("forwarded"),
            "mitigation_pct": compute_mitigation_pct(r),
            "ttm_ms": (r.get("lapis_events") or {}).get("ttm_ms"),
            "benign_min_sr_pct": round(r["benign_impact"]["min_target_success_rate"] * 100.0, 2),
            "benign_mean_dp95_ms": r["benign_impact"].get("mean_p95_delta_ms"),
            "target_cpu_pct": r.get("target_cpu_util_pct"),
            "steal_pct": r.get("target_steal_pct"),
            "eng_rss_mb": ep.get("hwm_mb") if ep.get("hwm_mb") is not None else ep.get("rss_mb"),
            "cb_ns_p95": (r.get("lapis_events") or {}).get("cb_ns_p95"),
        })
    return rows


def summarize_breaking_point():
    """Aggregate all 55 runs in eval_breaking_point including L1/L2 Mbps and 203-probe SR."""
    bp_rows = load_json(BP_DIR / "breaking_summary.json")
    out = []
    for r in bp_rows:
        rid = r["run_id"]
        run_dir = BP_DIR / rid
        ben = r.get("benign") or {}
        per_p = ben.get("per_proto") or {}
        tot_req = sum(v.get("requested", 0) for v in per_p.values())
        tot_ok = sum(v.get("success", 0) for v in per_p.values())
        agg_sr = round(tot_ok * 100.0 / tot_req, 2) if tot_req > 0 else None
        rx_pps = r.get("n2_rx_pps_avg") or 0.0
        ev_detail = parse_lapis_events_detail(run_dir) if r["engine"].startswith("lapis-") else None
        out.append({
            "run_id": rid,
            "engine": r["engine"],
            "target_pps": r["target_pps"],
            "tx_pps": r.get("tx_achieved_pps"),
            "rx_pps": r.get("n2_rx_pps_avg"),
            "fwd_pps": r.get("n2_fwd_pps_avg"),
            "l2_mbps_rx": round(rx_pps * 60 * 8 / 1e6, 2),
            "l1_mbps_rx": round(rx_pps * 84 * 8 / 1e6, 2),
            "rx_drop_tot": r.get("n2_rx_drop_tot"),
            "softnet_drop": r.get("n2_softnet_drop_tot"),
            "softnet_squeeze": r.get("n2_softnet_squeeze_tot"),
            "n2_cpu_avg": r.get("n2_cpu_avg"),
            "n2_cpu_peak": r.get("n2_cpu_peak"),
            "softirq_peak": r.get("n2_softirq_peak"),
            "steal_peak": r.get("n2_steal_peak"),
            "eng_rss_mb": r.get("eng_rss_mb"),
            "n3_cpu_pct": r.get("n3_cpu_pct"),
            "benign_min_sr_pct": ben.get("min_sr_pct"),
            "benign_agg_sr_pct": agg_sr,
            "benign_tot_ok": tot_ok,
            "benign_tot_req": tot_req,
            "benign_max_p95_ms": ben.get("max_p95_ms"),
            "cb_ns_p95": (r.get("lapis") or {}).get("cb_ns_p95"),
            "xdp_drop": (r.get("lapis") or {}).get("xdp_drop"),
            "ev_detail": ev_detail,
        })
    return out


def summarize_arp_case_study():
    """Compare backup_cmp_v6_arp_2nic vs eval_cmp_v6 ARP benign results across 7 LAPIS engines."""
    pairs = []
    for eng in LAPIS_ENGINES:
        old_d = BACKUP_ARP_DIR / f"lapis-1001-arp-{eng}-r1"
        new_d = CMP_DIR / f"lapis-1001-arp-{eng}-r1"
        old_b = load_json(old_d / "lapis-benign.json")
        new_b = load_json(new_d / "lapis-benign.json")
        old_c = load_json(old_d / "compare.json")
        new_c = load_json(new_d / "compare.json")
        old_arp = old_b["protocols"]["arp"]["during"]["outcomes"]
        new_arp = new_b["protocols"]["arp"]["during"]["outcomes"]
        pairs.append({
            "engine": eng,
            "pre_fix_ok": old_arp.get("success", 0),
            "pre_fix_err": old_arp.get("error", 0),
            "pre_fix_mitigation_pct": round(old_c["xdp_removed_ratio"] * 100.0, 2),
            "post_fix_ok": new_arp.get("success", 0),
            "post_fix_err": new_arp.get("error", 0),
            "post_fix_mitigation_pct": round(new_c["xdp_removed_ratio"] * 100.0, 2),
        })
    return pairs


def summarize_ml_evaluation():
    """Load offline E13 & ModelA-9F ML metrics, C-parity, verifier status, and runtime window stats."""
    ml_e13_path = pathlib.Path("/home/fxz/lapis/ml_lapis/results/metrics_e13.json")
    parity_e13_path = pathlib.Path("/home/fxz/lapis/ml_lapis/results/parity_report_e13.json")
    ml_9f_path = pathlib.Path("/home/fxz/lapis/ml_proposal/results/metrics_9feat_proposal.json")
    cv_acad_path = pathlib.Path("/home/fxz/lapis/academic_resource/models/cv_selection_constrained.json")

    prof_to_cls = {"arp": 0, "icmp": 1, "syn": 2, "udp": 3, "dns": 4}
    runtime = {}
    for eng in LAPIS_ENGINES:
        fp_ctrl, tot_ctrl = 0, 0
        fp_cross, tot_cross = 0, 0
        cross_detail = {}
        det = {}
        for arm in ["control", "flash", "arp", "icmp", "syn", "udp", "dns"]:
            evf = CMP_DIR / f"lapis-1001-{arm}-{eng}-r1" / "lapis-events.jsonl"
            wins = [json.loads(l) for l in evf.read_text().splitlines() if '"window"' in l]
            if arm in ("control", "flash"):
                tot_ctrl += len(wins)
                fp_ctrl += sum(1 for w in wins if w.get("mode", 0) > 0)
            else:
                tc = prof_to_cls[arm]
                tw = [w for w in wins if w.get("cls") == tc]
                ow = [w for w in wins if w.get("cls") != tc]
                tot_cross += len(ow)
                for w in ow:
                    if w.get("mode", 0) > 0:
                        fp_cross += 1
                        k = f"{arm}->cls{w['cls']}"
                        cross_detail[k] = cross_detail.get(k, 0) + 1
                det[arm] = {"detected": sum(1 for w in tw if w.get("mode", 0) > 0), "total": len(tw)}
        runtime[eng] = {
            "display": ENGINE_DISPLAY[eng],
            "ctrl_flash_fp": fp_ctrl,
            "ctrl_flash_tot": tot_ctrl,
            "cross_cls_fp": fp_cross,
            "cross_cls_tot": tot_cross,
            "cross_detail": cross_detail,
            "per_attack_windows": det,
        }

    return {
        "e13": load_json(ml_e13_path),
        "e13_parity": load_json(parity_e13_path),
        "model_a_9f": load_json(ml_9f_path),
        "acad_cv_selection": load_json(cv_acad_path),
        "runtime_eval_cmp_v6": runtime,
    }


def _eval_acad_c_on_campaign_csv():
    """Run exact compiled C models from build_acad/include/models_prop.h on campaign 9-feat CSV."""
    hdr_dir = pathlib.Path("/home/fxz/lapis/build_acad/include")
    csv_path = pathlib.Path("/home/fxz/lapis/ml_proposal/data/dataset_campaign_9feat_1s.csv")
    feat_cols = [
        "packet_rate", "byte_rate", "arp_count", "syn_count", "udp_count",
        "icmp_count", "dns_count", "avg_packet_size", "unique_src_ip",
    ]
    cls_names = ["Normal", "ARP", "ICMP", "SYN", "UDP", "DNS"]
    with csv_path.open("r", newline="") as f:
        rows = list(csv.DictReader(f))
    n = len(rows)
    buf = (ctypes.c_uint64 * (n * 9))()
    y_true = [int(r["label"]) for r in rows]
    for i, r in enumerate(rows):
        for j, c in enumerate(feat_cols):
            buf[i * 9 + j] = int(float(r[c]))

    out3 = (ctypes.c_int * (n * 3))()
    c_src = (
        "#include <stddef.h>\n#include <linux/types.h>\n#include \"models_prop.h\"\n"
        "void pred_batch(const __u64 *rows, int n, int *out3) {\n"
        "  for (int i = 0; i < n; i++) {\n"
        "    const __u64 *u = rows + (size_t)i * 9;\n"
        "    out3[i*3 + 0] = prop_dt_predict(u);\n"
        "    out3[i*3 + 1] = prop_rf_predict(u);\n"
        "    out3[i*3 + 2] = prop_mlp_predict(u);\n"
        "  }\n}\n"
    )
    with tempfile.TemporaryDirectory() as td:
        cp, sp = pathlib.Path(td) / "b.c", pathlib.Path(td) / "b.so"
        cp.write_text(c_src)
        subprocess.check_call([
            "cc", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unknown-pragmas",
            "-shared", "-fPIC", f"-I{hdr_dir}", str(cp), "-o", str(sp),
        ])
        lib = ctypes.CDLL(str(sp))
        lib.pred_batch.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
        lib.pred_batch(buf, n, out3)

    metrics = {}
    for idx, mod in enumerate(["DT", "RF", "MLP"]):
        preds = [out3[i * 3 + idx] for i in range(n)]
        acc = sum(p == t for p, t in zip(preds, y_true)) / n
        precs, recs, f1s, per_cls = [], [], [], {}
        for c in range(6):
            tp = sum(p == c and t == c for p, t in zip(preds, y_true))
            fp = sum(p == c and t != c for p, t in zip(preds, y_true))
            fn = sum(p != c and t == c for p, t in zip(preds, y_true))
            pr = tp / (tp + fp) if (tp + fp) else 0.0
            rc = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = 2 * pr * rc / (pr + rc) if (pr + rc) else 0.0
            precs.append(pr); recs.append(rc); f1s.append(f1)
            per_cls[cls_names[c]] = {"precision": pr, "recall": rc, "f1": f1}
        norm_fp = sum(1 for p, t in zip(preds, y_true) if t == 0 and p != 0)
        norm_tot = sum(1 for t in y_true if t == 0)
        atk_tp = sum(1 for p, t in zip(preds, y_true) if t != 0 and p != 0)
        atk_tot = sum(1 for t in y_true if t != 0)
        metrics[mod] = {
            "accuracy": acc,
            "macro_precision": sum(precs) / 6.0,
            "macro_recall": sum(recs) / 6.0,
            "macro_f1": sum(f1s) / 6.0,
            "fpr": norm_fp / norm_tot,
            "adr": atk_tp / atk_tot,
            "normal_fp": norm_fp,
            "normal_total": norm_tot,
            "per_class": per_cls,
        }
    return {"total_rows": n, "models": metrics}


def _extract_mode_transitions(run_dir):
    evf = pathlib.Path(run_dir) / "lapis-events.jsonl"
    if not evf.exists():
        return []
    out = []
    for line in evf.read_text().splitlines():
        if not line.strip():
            continue
        o = json.loads(line)
        if o.get("ev") == "mode":
            out.append([o.get("epoch"), o.get("cls"), o.get("prev_mode"), o.get("mode")])
    return out


def summarize_acad_cross_domain():
    """Summarize Matrix 2: academic_resource in-domain, cross-domain CSV, and 21 live runs."""
    eval_rep = load_json(pathlib.Path("/home/fxz/lapis/academic_resource/models/evaluation_report.json"))
    cross_csv = _eval_acad_c_on_campaign_csv()
    acad_data = load_json(ACAD_CMP_DIR / "comparison_summary.json")
    live_rows = []
    for r in acad_data["runs"]:
        rd = pathlib.Path(r["run_dir"])
        res_obj = load_json(rd / "result.json")
        ep = r.get("engine_proc") or {}
        vt = res_obj.get("lapis_verdict_totals") or {}
        live_rows.append({
            "run_id": r["run_id"],
            "arm": r["arm"],
            "profile": r["profile"],
            "engine": r["engine"],
            "status": r["status"],
            "offered": r.get("offered"),
            "forwarded": r.get("forwarded"),
            "mitigation_pct": compute_mitigation_pct(r),
            "ttm_ms": (r.get("lapis_events") or {}).get("ttm_ms"),
            "benign_min_sr_pct": round(r["benign_impact"]["min_target_success_rate"] * 100.0, 2),
            "benign_mean_dp95_ms": r["benign_impact"].get("mean_p95_delta_ms"),
            "target_cpu_pct": r.get("target_cpu_util_pct"),
            "eng_rss_mb": ep.get("hwm_mb") if ep.get("hwm_mb") is not None else ep.get("rss_mb"),
            "cb_ns_p95": (r.get("lapis_events") or {}).get("cb_ns_p95"),
            "rx_pkts": vt.get("rx"),
            "drop_pkts": vt.get("drop"),
            "pass_pkts": vt.get("pass"),
            "mode_transitions": _extract_mode_transitions(rd),
        })
    return {
        "in_domain_report": {
            m: eval_rep["models"][m]["metrics"] for m in ("DT", "RF", "MLP")
        },
        "cross_domain_campaign_csv": cross_csv,
        "live_runs": live_rows,
    }


def make_figures(cmp_rows, swp_rows, bp_rows, ml_eval, acad_m2=None):
    """Generate unified, calm-palette Gambar 4.1..4.6 (ML-first, consistent X=entity / Y=metric)."""
    plt.rcParams.update({
        "font.size": 9.3,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "figure.facecolor": "white",
    })

    # Clean up legacy pre-reorder PNG names if present
    for legacy in [
        "fig4_1_breaking_cpu.png",
        "fig4_2_breaking_leakage.png",
        "fig4_4_overhead_rss_cbns.png",
        "fig4_5_ml_evaluation.png",
    ]:
        lp = OUT_DIR / legacy
        if lp.exists():
            lp.unlink()

    # Unified calm muted academic palette (reused across all 5 figures)
    C_NAVY = "#1F4E79"       # LAPIS-Rule / Macro-F1 / Wire-Max
    C_TEAL = "#2E7D6B"       # E13 family / Macro-Precision / Agg SR / cmp_v6
    C_STEEL = "#3B75AF"      # ModelA family / Accuracy
    C_STEEL_LT = "#7FA8D1"   # MLP secondary / ModelA lighter
    C_LAV = "#6D597A"        # Macro-Recall / ADR
    C_OCHRE = "#C48B28"      # nftables / Min SR
    C_RUST = "#C86432"       # Suricata / Stress-BP RSS / Alert
    C_CRIMSON = "#9E2A2B"    # Snort 3 / False Positives
    C_SLATE = "#6C757D"      # None baseline

    # =========================================================================
    # Gambar 4.1: Evaluasi Offline ML (Multi-Metrik + Domain Shift & Ablasi)
    # =========================================================================
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.9), gridspec_kw={"width_ratios": [1.12, 1.05]})

    m9 = ml_eval["model_a_9f"]
    me_abl = ml_eval["e13"]["ablated_e13_production"]["multiclass_window_derivation"]
    me_full = ml_eval["e13"]["full_e13_comparison"]["multiclass_window_derivation"]

    ml_variants = [
        ("E13-DT", me_abl["DT"]),
        ("E13-RF", me_abl["RF"]),
        ("E13-MLP", me_abl["MLP"]),
        ("ModelA-DT", m9["combined_dataset"]["cv_5fold_grouped"]["DT"]),
        ("ModelA-RF", m9["combined_dataset"]["cv_5fold_grouped"]["RF"]),
        ("ModelA-MLP", m9["combined_dataset"]["cv_5fold_grouped"]["MLP"]),
    ]
    x_v = list(range(len(ml_variants)))
    w_m = 0.19
    acc_v = [d["accuracy"] * 100.0 for _, d in ml_variants]
    prec_v = [d["macro_precision"] * 100.0 for _, d in ml_variants]
    rec_v = [d["adr"] * 100.0 for _, d in ml_variants]
    f1_v = [d["macro_f1"] * 100.0 for _, d in ml_variants]
    fpr_v = [d["fpr"] * 100.0 for _, d in ml_variants]

    ax1.bar([x - 1.5 * w_m for x in x_v], acc_v, width=w_m, color=C_STEEL, label="Accuracy (%)")
    ax1.bar([x - 0.5 * w_m for x in x_v], prec_v, width=w_m, color=C_TEAL, label="Macro-Precision (%)")
    ax1.bar([x + 0.5 * w_m for x in x_v], rec_v, width=w_m, color=C_LAV, label="ADR / Recall (%)")
    ax1.bar([x + 1.5 * w_m for x in x_v], f1_v, width=w_m, color=C_NAVY, label="Macro-F1 (%)")

    ax1.set_xticks(x_v)
    ax1.set_xticklabels([name for name, _ in ml_variants], fontsize=8.8)
    ax1.set_ylim(74, 110.5)
    ax1.set_ylabel("Skor Evaluasi Offline (%)")
    ax1.set_title("Perbandingan Multi-Metrik (E13 Multiclass vs ModelA Combined CV)")
    ax1.axvline(2.5, color=C_SLATE, linestyle="--", linewidth=0.9, alpha=0.6)
    ax1.legend(loc="upper left", ncol=2, fontsize=7.8, frameon=True)
    for i, (f1s, fprs) in enumerate(zip(f1_v, fpr_v)):
        ax1.text(i + 1.5 * w_m, f1s + 0.45, f"{f1s:.1f}", ha="center", va="bottom", fontsize=7.0, fontweight="bold", color=C_NAVY)
        ax1.text(i, 75.1, f"FPR {fprs:.2f}%", ha="center", va="bottom", fontsize=7.0,
                 color=C_CRIMSON if fprs > 2.0 else C_SLATE,
                 bbox=dict(boxstyle="round,pad=0.16", fc="#fff8f6" if fprs > 2.0 else "#f6f8fa", ec="#d0d7de", lw=0.5, alpha=0.95))

    # Panel B: Domain Shift (CIC+TRex vs Live-Only vs Combined) & E13 Ablation
    regimes = [
        ("ModelA\nCIC+TRex", m9["academic_resource_dataset"]["cv_5fold_grouped"], (0.0, 0.80)),
        ("ModelA\nLive-Only", m9["campaign_pcap_dataset"]["cv_5fold_grouped"], (60.6, 74.8)),
        ("ModelA\nCombined", m9["combined_dataset"]["cv_5fold_grouped"], (1.24, 2.15)),
        ("E13-Full\n(13+2 Fitur)", me_full, (4.44, 5.92)),
        ("E13-Ablated\n(Produksi)", me_abl, (5.03, 5.92)),
    ]
    x_reg = list(range(len(regimes)))
    w_r3 = 0.24
    dt_f1 = [r["DT"]["macro_f1"] * 100.0 for _, r, _ in regimes]
    rf_f1 = [r["RF"]["macro_f1"] * 100.0 for _, r, _ in regimes]
    mlp_f1 = [r["MLP"]["macro_f1"] * 100.0 for _, r, _ in regimes]

    ax2.bar([x - w_r3 for x in x_reg], dt_f1, width=w_r3, color=C_NAVY, label="Decision Tree (DT)")
    ax2.bar(x_reg, rf_f1, width=w_r3, color=C_TEAL, label="Random Forest (RF)")
    ax2.bar([x + w_r3 for x in x_reg], mlp_f1, width=w_r3, color=C_STEEL_LT, label="Quantized MLP")

    ax2.set_xticks(x_reg)
    ax2.set_xticklabels([lbl for lbl, _, _ in regimes], fontsize=8.6)
    ax2.set_ylim(0, 117)
    ax2.set_ylabel("Macro F1-Score (%)")
    ax2.set_title("Dampak Domain Shift & Ablasi Fitur Shortcut (FPR tercatat di atas batang)")
    ax2.legend(loc="lower right", fontsize=7.8, frameon=True)
    for i, ((_, _, (fpr_lo, fpr_hi)), d_v, r_v, m_v) in enumerate(zip(regimes, dt_f1, rf_f1, mlp_f1)):
        for off, val in [(-w_r3, d_v), (0.0, r_v), (w_r3, m_v)]:
            ax2.text(i + off, val + 1.0, f"{val:.1f}", ha="center", va="bottom", fontsize=6.9)
        top_y = max(d_v, r_v, m_v) + 6.5
        fpr_lbl = f"FPR {fpr_lo:.1f}–{fpr_hi:.1f}%" if fpr_hi >= 1.0 else f"FPR ≤{fpr_hi:.2f}%"
        ax2.text(i, top_y, fpr_lbl, ha="center", va="bottom", fontsize=7.2,
                 color=C_CRIMSON if fpr_hi > 10.0 else C_SLATE, fontweight="bold" if fpr_hi > 10.0 else "normal")

    fig.suptitle("Gambar 4.1 Evaluasi Offline Machine Learning: Multi-Metrik, Domain Shift & Ablasi Fitur", y=1.01, fontsize=11)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_1_ml_offline_eval.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # =========================================================================
    # Gambar 4.2: Analisis Per-Kelas (Heatmap F1) & Konsistensi Runtime
    # =========================================================================
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.9), gridspec_kw={"width_ratios": [1.02, 1.12]})

    e13_pc = ml_eval["e13"]["ablated_e13_production"]["per_class"]
    cls_cols = ["ARP", "ICMP", "TCP/SYN", "UDP", "DNS"]
    e13_keys = ["ARP", "ICMP", "TCP", "UDP", "DNS"]
    ma_keys = ["ARP Flood", "ICMP Flood", "SYN Flood", "UDP Flood", "DNS Amplification"]

    row_labels = [
        "E13-DT (CV Biner)",
        "E13-RF (CV Biner)",
        "E13-MLP (CV Biner)",
        "ModelA-DT (Combined)",
        "ModelA-RF (Combined)",
        "ModelA-MLP (Combined)",
    ]
    mat_ml = []
    for mod in ["DT", "RF", "MLP"]:
        mat_ml.append([e13_pc[k]["grouped_5fold_cv"][mod]["f1"] * 100.0 for k in e13_keys])
    for mod in ["DT", "RF", "MLP"]:
        pcf = m9["combined_dataset"]["cv_5fold_grouped"][mod]["per_class_f1"]
        mat_ml.append([pcf[k] * 100.0 for k in ma_keys])

    im1 = ax1.imshow(mat_ml, cmap="YlGnBu", aspect="auto", vmin=60, vmax=100)
    ax1.set_xticks(range(len(cls_cols)))
    ax1.set_xticklabels(cls_cols, fontsize=9)
    ax1.set_yticks(range(len(row_labels)))
    ax1.set_yticklabels(row_labels, fontsize=8.6)
    ax1.axhline(2.5, color="white", linewidth=2.0)
    ax1.set_title("F1-Score Per-Kelas Serangan Offline (%)")
    ax1.grid(False)
    for i in range(len(row_labels)):
        for j in range(len(cls_cols)):
            v = mat_ml[i][j]
            ax1.text(j, i, f"{v:.1f}%", ha="center", va="center", fontsize=8.0,
                     color="white" if v >= 84 else "black", fontweight="bold" if v >= 95 else "normal")
    cbar1 = fig.colorbar(im1, ax=ax1, fraction=0.046, pad=0.03)
    cbar1.set_label("F1-Score (%)", fontsize=8.3)

    # Panel B: Runtime detection coverage (%) & False-Positive windows across 7 LAPIS engines
    rt = ml_eval["runtime_eval_cmp_v6"]
    r_engs = LAPIS_ENGINES
    xr = list(range(len(r_engs)))
    det_pcts, fp_counts = [], []
    for eng in r_engs:
        pa = rt[eng]["per_attack_windows"]
        tot_det = sum(v["detected"] for v in pa.values())
        tot_w = sum(v["total"] for v in pa.values())
        det_pcts.append(100.0 * tot_det / tot_w)
        fp_counts.append(rt[eng]["ctrl_flash_fp"] + rt[eng]["cross_cls_fp"])

    ax2_r = ax2.twinx()
    ax2_r.spines["top"].set_visible(False)
    b_det = ax2.bar(xr, det_pcts, width=0.52, color=C_TEAL, alpha=0.88, label="Cakupan Deteksi Serangan (%)")
    l_fp = ax2_r.plot(xr, fp_counts, color=C_CRIMSON, marker="o", linewidth=2.0, markersize=5.5, label="Window False Positive (Ctrl+Cross)")
    ax2.set_xticks(xr)
    ax2.set_xticklabels([ENGINE_DISPLAY[e] for e in r_engs], rotation=24, ha="right", fontsize=8.4)
    ax2.set_ylim(0, 116)
    ax2_r.set_ylim(-1.2, 28)
    ax2.set_ylabel("Window Serangan Terdeteksi (% dari 195–196 epoch)")
    ax2_r.set_ylabel("Jumlah Window False Positive (dari ~1.170)")
    ax2.set_title("Konsistensi Klasifikasi Runtime (eval_cmp_v6, 7/7 Varian)\nVerifier 6.8 ≤7.139/1M insn (<0,72%) | C-parity: 0 mismatch", fontsize=9.1)
    ax2_r.grid(False)
    ax2.legend([b_det, l_fp[0]], [b_det.get_label(), l_fp[0].get_label()], loc="upper left", fontsize=7.8, frameon=True)
    for i, (dp, fp) in enumerate(zip(det_pcts, fp_counts)):
        ax2.text(i, dp - 8.0, f"{dp:.1f}%", ha="center", va="center", fontsize=7.5, color="white", fontweight="bold")
        if fp > 0:
            ax2_r.annotate(f"FP={fp}\n(ICMP→UDP)", xy=(i, fp), xytext=(i - 2.0, fp - 1.5),
                           arrowprops=dict(arrowstyle="->", color=C_CRIMSON, lw=1.2), fontsize=7.7, color=C_CRIMSON, fontweight="bold")
        else:
            ax2_r.text(i, 1.1, "FP=0", ha="center", fontsize=7.1, color=C_CRIMSON)

    fig.suptitle("Gambar 4.2 Performa Per-Kelas Offline & Konsistensi Klasifikasi In-Kernel Runtime", y=1.01, fontsize=11)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_2_ml_perclass_runtime_verifier.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # =========================================================================
    # Gambar 4.3: Kinerja Data-Plane (Benign Wire-Max Vertikal + Heatmap Mitigasi)
    # =========================================================================
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.2), gridspec_kw={"width_ratios": [1.14, 1.04]})

    levels = [64000, 100000, 150000, 200000, 0]
    def bp_lookup(eng):
        m = {r["target_pps"]: r for r in bp_rows if r["engine"] == eng}
        return [m.get(lv) for lv in levels]

    # Panel A (LEFT): Strictly vertical bars (X = all 11 engines, Y = Benign SR %)
    bp_order = ["lapis-prop-mlp", "lapis-prop-rf", "lapis-prop-dt",
                "lapis-mlp", "lapis-rf", "lapis-dt", "lapis-r",
                "none", "suricata", "nftables", "snort3"]
    x_pos = list(range(len(bp_order)))
    min_srs, agg_srs = [], []
    for eng in bp_order:
        r = bp_lookup(eng)[-1]
        min_srs.append(r["benign_min_sr_pct"] if r and r["benign_min_sr_pct"] is not None else 0.0)
        agg_srs.append(r["benign_agg_sr_pct"] if r and r["benign_agg_sr_pct"] is not None else 0.0)
    w_b = 0.36
    ax1.bar([x - w_b / 2 for x in x_pos], min_srs, width=w_b, label="Min SR (Protokol Terburuk)", color=C_OCHRE)
    ax1.bar([x + w_b / 2 for x in x_pos], agg_srs, width=w_b, label="Aggregate SR (203 Probe)", color=C_TEAL)
    ax1.set_xticks(x_pos)
    ax1.set_xticklabels([ENGINE_DISPLAY[e] for e in bp_order], rotation=28, ha="right", fontsize=8.4)
    ax1.set_ylim(0, 114)
    ax1.set_ylabel("Benign Success Rate (%)")
    ax1.set_title("Wire-Max Benign SR (Seluruh 11 Engine)")
    ax1.legend(loc="upper right", fontsize=8.0, frameon=True)
    for i, (eng, m_sr, a_sr) in enumerate(zip(bp_order, min_srs, agg_srs)):
        if eng == "snort3":
            ax1.text(i, 6.0, "N/A\n(CPU 100%,\ntimeout)", ha="center", va="bottom", fontsize=7.1, color=C_CRIMSON, fontweight="bold")
        else:
            ax1.text(i - w_b / 2 - 0.03, m_sr + 1.2, f"{m_sr:.1f}", ha="center", va="bottom", fontsize=6.6, rotation=90)
            ax1.text(i + w_b / 2 + 0.03, a_sr + 1.2, f"{a_sr:.1f}", ha="center", va="bottom", fontsize=6.6, rotation=90)

    # Panel B (RIGHT): Kept exact YlGnBu heatmap design, removing Observe and None (10 mitigating engines x 5 attacks)
    atk_arms = ["arp", "syn", "dns", "icmp", "udp"]
    cmp_order = ["lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp",
                 "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp",
                 "nftables", "suricata", "snort3"]
    mat = []
    for eng in cmp_order:
        row_v = []
        for arm in atk_arms:
            match = [r for r in cmp_rows if r["arm"] == arm and r["engine"] == eng]
            v = match[0]["mitigation_pct"] if match and match[0]["mitigation_pct"] is not None else 0.0
            row_v.append(v)
        mat.append(row_v)

    im2 = ax2.imshow(mat, cmap="YlGnBu", aspect="auto", vmin=0, vmax=100)
    ax2.set_xticks(range(len(atk_arms)))
    ax2.set_xticklabels([a.upper() for a in atk_arms], fontsize=9)
    ax2.set_yticks(range(len(cmp_order)))
    ax2.set_yticklabels([ENGINE_DISPLAY[e] for e in cmp_order], fontsize=8.8)
    ax2.set_title("Mitigasi 5 Serangan pada eval_cmp_v6 (10 Engine Mitigasi, %)")
    ax2.grid(False)
    for i in range(len(cmp_order)):
        for j in range(len(atk_arms)):
            val = mat[i][j]
            txt_col = "white" if val >= 55 else "black"
            ax2.text(j, i, f"{val:.2f}%", ha="center", va="center", fontsize=7.6, color=txt_col, fontweight="bold" if val >= 90 else "normal")
    cbar2 = fig.colorbar(im2, ax=ax2, fraction=0.046, pad=0.03)
    cbar2.set_label("Mitigasi (%)", fontsize=8.5)

    fig.suptitle("Gambar 4.3 Kinerja Data-Plane: Ketahanan Benign Wire-Max & Mitigasi Lintas 5 Serangan", y=1.01, fontsize=11)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_3_mitigation_and_wiremax_benign.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # =========================================================================
    # Gambar 4.4: Skalabilitas Breaking Point (Clean lines + family min-max bands)
    # =========================================================================
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.9))
    x_idx = list(range(len(levels)))
    x_labels = ["64k", "100k", "150k", "200k", "Wire-Max\n(~644–756k)"]

    def band_series(eng_list, key, clamp_min=None):
        means, mins, maxs = [], [], []
        for idx_l in range(len(levels)):
            vals = []
            for eng in eng_list:
                r = bp_lookup(eng)[idx_l]
                if r and r.get(key) is not None:
                    v = max(r[key], clamp_min) if clamp_min is not None else r[key]
                    vals.append(v)
            means.append(statistics.mean(vals))
            mins.append(min(vals))
            maxs.append(max(vals))
        return means, mins, maxs

    e13_engs = ["lapis-dt", "lapis-rf", "lapis-mlp"]
    ma_engs = ["lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp"]

    # Panel A: CPU Avg (%) vs Target PPS
    for eng, label, col, ls, lw in [
        ("snort3", "Snort 3 (NFQ)", C_CRIMSON, "-", 2.3),
        ("suricata", "Suricata (NFQ)", C_RUST, "-", 2.3),
        ("none", "None (Tanpa Firewall)", C_SLATE, "--", 2.0),
        ("nftables", "nftables (Netfilter)", C_OCHRE, "-.", 2.1),
        ("lapis-r", "LAPIS-Rule", C_NAVY, "-", 2.3),
    ]:
        pts = bp_lookup(eng)
        ys = [p["n2_cpu_avg"] if p else None for p in pts]
        ax1.plot(x_idx, ys, label=label, color=col, linestyle=ls, linewidth=lw)

    e13_c_m, e13_c_lo, e13_c_hi = band_series(e13_engs, "n2_cpu_avg")
    ma_c_m, ma_c_lo, ma_c_hi = band_series(ma_engs, "n2_cpu_avg")
    ax1.fill_between(x_idx, e13_c_lo, e13_c_hi, color=C_TEAL, alpha=0.20)
    ax1.plot(x_idx, e13_c_m, color=C_TEAL, linestyle="-", linewidth=2.2, label="E13 (DT/RF/MLP, min–max)")
    ax1.fill_between(x_idx, ma_c_lo, ma_c_hi, color=C_STEEL_LT, alpha=0.24)
    ax1.plot(x_idx, ma_c_m, color=C_STEEL_LT, linestyle="--", linewidth=2.1, label="ModelA (DT/RF/MLP, min–max)")

    ax1.set_xticks(x_idx)
    ax1.set_xticklabels(x_labels)
    ax1.set_xlabel("Beban Target SYN Flood (PPS)")
    ax1.set_ylabel("Rata-rata Utilisasi CPU Node 2 (%)")
    ax1.set_ylim(0, 108)
    ax1.set_title("Utilisasi CPU Node 2 (Seluruh 11 Engine)")
    ax1.annotate("Seluruh 7 varian LAPIS:\nAvg 26,7–30,0% di Wire-Max", xy=(4, 28.4), xytext=(1.55, 25.5),
                 arrowprops=dict(arrowstyle="->", color=C_NAVY, lw=1.1),
                 fontsize=7.7, bbox=dict(boxstyle="round,pad=0.25", fc="#f4f7fa", ec=C_NAVY, lw=0.8))

    # Panel B: Fwd Leakage (log PPS) vs Target PPS
    for eng, label, col, ls, lw in [
        ("snort3", "Snort 3 (NFQ)", C_CRIMSON, "-", 2.3),
        ("suricata", "Suricata (NFQ)", C_RUST, "-", 2.3),
        ("none", "None (Tanpa Firewall)", C_SLATE, "--", 2.0),
        ("nftables", "nftables (Netfilter)", C_OCHRE, "-.", 2.1),
        ("lapis-r", "LAPIS-Rule", C_NAVY, "-", 2.3),
    ]:
        pts = bp_lookup(eng)
        ys = [max(p["fwd_pps"], 1.0) if p and p["fwd_pps"] is not None else None for p in pts]
        ax2.plot(x_idx, ys, label=label, color=col, linestyle=ls, linewidth=lw)

    e13_f_m, e13_f_lo, e13_f_hi = band_series(e13_engs, "fwd_pps", clamp_min=1.0)
    ma_f_m, ma_f_lo, ma_f_hi = band_series(ma_engs, "fwd_pps", clamp_min=1.0)
    ax2.fill_between(x_idx, e13_f_lo, e13_f_hi, color=C_TEAL, alpha=0.20)
    ax2.plot(x_idx, e13_f_m, color=C_TEAL, linestyle="-", linewidth=2.2, label="E13 (DT/RF/MLP, min–max)")
    ax2.fill_between(x_idx, ma_f_lo, ma_f_hi, color=C_STEEL_LT, alpha=0.24)
    ax2.plot(x_idx, ma_f_m, color=C_STEEL_LT, linestyle="--", linewidth=2.1, label="ModelA (DT/RF/MLP, min–max)")

    ax2.set_yscale("log")
    ax2.set_xticks(x_idx)
    ax2.set_xticklabels(x_labels)
    ax2.set_xlabel("Beban Target SYN Flood (PPS)")
    ax2.set_ylabel("Trafik Lolos ke Node 3 (PPS, skala log)")
    ax2.set_title("Kebocoran Paket ke Node 3 (NFQ Fail-Open vs XDP/Netfilter)")
    ax2.annotate("7/7 varian LAPIS:\n56,4–63,6 PPS konsisten", xy=(4, 61.0), xytext=(2.15, 520.0),
                 arrowprops=dict(arrowstyle="->", color=C_NAVY, lw=1.1),
                 fontsize=7.7, bbox=dict(boxstyle="round,pad=0.25", fc="#f4f7fa", ec=C_NAVY, lw=0.8))

    handles, labels = ax1.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", bbox_to_anchor=(0.5, -0.06), ncol=4, fontsize=8.3, frameon=True)
    fig.suptitle("Gambar 4.4 Skalabilitas Breaking Point: Utilisasi CPU & Kebocoran Paket Seluruh 11 Engine", y=1.01, fontsize=11)
    fig.tight_layout(rect=[0, 0.06, 1, 1])
    fig.savefig(OUT_DIR / "fig4_4_breaking_point_curves.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # =========================================================================
    # Gambar 4.5: Efisiensi Memori User-Space & Anggaran Callback bpf_timer
    # =========================================================================
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.0, 4.7))
    rss_engs = ["lapis-r", "lapis-dt", "lapis-rf", "lapis-mlp",
                "lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp", "observe", "suricata", "snort3"]
    rss_cmp, rss_peak = [], []
    for eng in rss_engs:
        c_vals = [r["eng_rss_mb"] for r in cmp_rows if r["engine"] == eng and r["eng_rss_mb"] is not None]
        s_vals = [r["eng_rss_mb"] for r in swp_rows if r["engine"] == eng and r["eng_rss_mb"] is not None]
        b_vals = [r["eng_rss_mb"] for r in bp_rows if r["engine"] == eng and r["eng_rss_mb"] is not None]
        rss_cmp.append(max(c_vals) if c_vals else 0.0)
        hi_vals = s_vals + b_vals
        rss_peak.append(max(hi_vals) if hi_vals else (max(c_vals) if c_vals else 0.0))

    x_r = list(range(len(rss_engs)))
    w_r = 0.36
    ax1.bar([x - w_r / 2 for x in x_r], rss_cmp, width=w_r, label="Max RSS di eval_cmp_v6", color=C_STEEL)
    ax1.bar([x + w_r / 2 for x in x_r], rss_peak, width=w_r, label="Max RSS di Stress / Breaking Point", color=C_RUST)
    ax1.set_xticks(x_r)
    ax1.set_xticklabels([ENGINE_DISPLAY[e] for e in rss_engs], rotation=28, ha="right", fontsize=8.3)
    ax1.set_ylabel("Peak Memory RSS / HWM (MB)")
    ax1.set_ylim(0, 1140)
    ax1.set_title("Jejak Memori Seluruh 10 Engine Berproses User-Space\n(None & nftables murni in-kernel)")
    ax1.legend(fontsize=8.0, loc="upper left", frameon=True)
    for i, (eng, vc, vb) in enumerate(zip(rss_engs, rss_cmp, rss_peak)):
        if eng == "suricata":
            ax1.text(i - w_r / 2 - 0.04, vc + 14, f"{vc:.1f}", ha="right", fontsize=6.9)
            ax1.text(i + w_r / 2 + 0.04, vb + 14, f"{vb:.1f}", ha="left", fontsize=6.9, fontweight="bold")
        elif eng == "snort3":
            ax1.text(i - w_r / 2, vc + 14, f"{vc:.1f}", ha="center", fontsize=6.9)
            ax1.text(i + w_r / 2, vb + 14, f"{vb:.1f}", ha="center", fontsize=6.9, fontweight="bold")
        else:
            ax1.text(i, max(vc, vb) + 14, f"{max(vc, vb):.1f}", ha="center", fontsize=7.1)

    ebpf_engs = LAPIS_ENGINES + ["observe"]
    cb_cmp_us, cb_max_us = [], []
    for eng in ebpf_engs:
        vals_c = [r["cb_ns_p95"] / 1000.0 for r in cmp_rows if r["engine"] == eng and r["cb_ns_p95"] is not None]
        vals_m = [r["cb_ns_p95"] / 1000.0 for r in bp_rows if r["engine"] == eng and r["target_pps"] == 0 and r["cb_ns_p95"] is not None]
        cb_cmp_us.append(statistics.median(vals_c) if vals_c else 0.0)
        cb_max_us.append(vals_m[0] if vals_m else 0.0)
    x_c = list(range(len(ebpf_engs)))
    ax2.bar([x - w_r / 2 for x in x_c], cb_cmp_us, width=w_r, label="Median eval_cmp_v6 (7 skenario)", color=C_TEAL)
    ax2.bar([x + w_r / 2 for x in x_c], cb_max_us, width=w_r, label="Wire-Max (~644–752k RX PPS)", color=C_NAVY)
    ax2.set_xticks(x_c)
    ax2.set_xticklabels([ENGINE_DISPLAY[e] for e in ebpf_engs], rotation=28, ha="right", fontsize=8.3)
    ax2.set_ylabel("Timer Callback Latency P95 (µs)")
    ax2.set_ylim(0, 118)
    ax2.set_title("Biaya Eksekusi Callback bpf_timer In-Kernel\n(Seluruh 8 Varian eBPF)")
    ax2.legend(fontsize=8.0, loc="upper left", frameon=True)
    for i, (eng, vc, vm) in enumerate(zip(ebpf_engs, cb_cmp_us, cb_max_us)):
        ax2.text(i - w_r / 2, vc + 1.5, f"{vc:.1f}", ha="center", fontsize=6.9)
        if vm > 0:
            ax2.text(i + w_r / 2, vm + 1.5, f"{vm:.1f}", ha="center", fontsize=6.9)
        elif eng == "observe":
            ax2.text(i + w_r / 2, 4.0, "N/A*", ha="center", fontsize=6.7, color=C_SLATE)

    fig.suptitle("Gambar 4.5 Efisiensi Memori & Anggaran Callback eBPF Seluruh Varian (*Observe tidak diuji di breaking point)", y=1.01, fontsize=10.8)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "fig4_5_overhead_rss_cbns.png", dpi=300, bbox_inches="tight")
    plt.close(fig)

    # =========================================================================
    # Gambar 4.6: Matriks 2 — Generalisasi Lintas-Domain vs Resiliensi Guard Live
    # =========================================================================
    if acad_m2 is not None:
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 4.9), gridspec_kw={"width_ratios": [1.05, 1.12]})

        # Panel A: Offline Macro-F1 & Normal FPR across Matrix 2 & Matrix 1
        in_rep = acad_m2["in_domain_report"]
        cr_rep = acad_m2["cross_domain_campaign_csv"]["models"]
        comb_rep = m9["combined_dataset"]["cv_5fold_grouped"]
        e13_rep = me_abl

        reg_m2 = [
            ("Acad 9F\n(In-Domain\nCIC+TRex)", [in_rep[m]["f1"] * 100.0 for m in ("DT", "RF", "MLP")], (0.00, 0.02)),
            ("Acad 9F\n(Cross-Domain\nLive PCAP)", [cr_rep[m]["macro_f1"] * 100.0 for m in ("DT", "RF", "MLP")], (17.7, 44.7)),
            ("ModelA 9F\n(Combined\nMatriks 1)", [comb_rep[m]["macro_f1"] * 100.0 for m in ("DT", "RF", "MLP")], (1.24, 2.15)),
            ("E13-Ablated\n(Multikelas\nMatriks 1)", [e13_rep[m]["macro_f1"] * 100.0 for m in ("DT", "RF", "MLP")], (5.03, 5.92)),
        ]
        xr2 = list(range(len(reg_m2)))
        w2 = 0.24
        ax1.bar([x - w2 for x in xr2], [r[1][0] for r in reg_m2], width=w2, color=C_NAVY, label="Decision Tree (DT)")
        ax1.bar(xr2, [r[1][1] for r in reg_m2], width=w2, color=C_TEAL, label="Random Forest (RF)")
        ax1.bar([x + w2 for x in xr2], [r[1][2] for r in reg_m2], width=w2, color=C_STEEL_LT, label="Quantized MLP")
        ax1.set_xticks(xr2)
        ax1.set_xticklabels([r[0] for r in reg_m2], fontsize=8.4)
        ax1.set_ylim(0, 118)
        ax1.set_ylabel("Macro F1-Score Offline (%)")
        ax1.set_title("Keruntuhan Lintas-Domain Model CIC+TRex (Offline, 3.776 Window)")
        ax1.legend(loc="lower right", fontsize=7.8, frameon=True)
        for i, (_, vals, (flo, fhi)) in enumerate(reg_m2):
            for off, v in zip((-w2, 0.0, w2), vals):
                ax1.text(i + off, v + 1.0, f"{v:.1f}", ha="center", va="bottom", fontsize=7.0)
            lbl = f"FPR ≤{fhi:.2f}%" if fhi < 0.1 else f"FPR {flo:.1f}–{fhi:.1f}%"
            ax1.text(i, max(vals) + 6.5, lbl, ha="center", va="bottom", fontsize=7.2,
                     color=C_CRIMSON if fhi > 10.0 else C_SLATE,
                     fontweight="bold" if fhi > 10.0 else "normal")

        # Panel B: Live Testbed Mitigation (Acad 9F Live vs ModelA-Combined Live, average across DT/RF/MLP)
        arms_m2 = ["arp", "syn", "dns", "icmp", "udp"]
        live_ac = acad_m2["live_runs"]
        acad_means, acad_mins, acad_maxs = [], [], []
        v6_means, v6_mins, v6_maxs = [], [], []
        for arm in arms_m2:
            av = [r["mitigation_pct"] for r in live_ac if r["arm"] == arm and r["mitigation_pct"] is not None]
            vv = [r["mitigation_pct"] for r in cmp_rows if r["arm"] == arm and r["engine"] in ("lapis-prop-dt", "lapis-prop-rf", "lapis-prop-mlp") and r["mitigation_pct"] is not None]
            acad_means.append(statistics.mean(av)); acad_mins.append(min(av)); acad_maxs.append(max(av))
            v6_means.append(statistics.mean(vv)); v6_mins.append(min(vv)); v6_maxs.append(max(vv))

        xa2 = list(range(len(arms_m2)))
        w_l = 0.34
        ax2.bar([x - w_l / 2 for x in xa2], acad_means, width=w_l, color=C_OCHRE, label="Acad 9F Live (eval_cmp_acad_v6: DT/RF/MLP)")
        ax2.bar([x + w_l / 2 for x in xa2], v6_means, width=w_l, color=C_TEAL, label="ModelA-Combined Live (eval_cmp_v6: DT/RF/MLP)")
        ax2.set_xticks(xa2)
        ax2.set_xticklabels([a.upper() for a in arms_m2], fontsize=9)
        ax2.set_ylim(75, 107.5)
        ax2.set_ylabel("Mitigasi Live Testbed (%, Mean DT/RF/MLP)")
        ax2.set_title("Kompensasi Guard eBPF Live (Benign SR 100%, 0 FP Drop)")
        ax2.legend(loc="lower left", fontsize=7.6, frameon=True)
        for i, (am, vm) in enumerate(zip(acad_means, v6_means)):
            ax2.text(i - w_l / 2, am + 0.35, f"{am:.2f}", ha="center", va="bottom", fontsize=7.2)
            ax2.text(i + w_l / 2, vm + 0.35, f"{vm:.2f}", ha="center", va="bottom", fontsize=7.2)
        ax2.annotate(
            "Tanpa sinyal dini ML (0→1) di ICMP/UDP:\n"
            "• ICMP/UDP melompat 0→2 via G4 R_hard\n"
            "• L1u/L2/L3 + G2 menahan FP & banjir",
            xy=(3 - w_l / 2, acad_means[3]), xytext=(1.55, 81.5),
            arrowprops=dict(arrowstyle="->", color=C_NAVY, lw=1.0),
            fontsize=7.5, bbox=dict(boxstyle="round,pad=0.28", fc="#f6f8fa", ec=C_NAVY, lw=0.8),
        )

        fig.suptitle("Gambar 4.6 Matriks 2: Pergeseran Domain Model CIC+TRex vs Kompensasi Fail-Safe LAPIS Live", y=1.01, fontsize=10.8)
        fig.tight_layout()
        fig.savefig(OUT_DIR / "fig4_6_matriks2_cross_domain_guard.png", dpi=300, bbox_inches="tight")
        plt.close(fig)


def write_appendix_markdown(cmp_rows, swp_rows, bp_rows, arp_pairs, acad_m2=None):
    """Write complete raw Appendix tables (Lampiran A, B, C, D, E) so Bab 4 remains concise."""
    lines = ["# LAMPIRAN DATA EKSPERIMEN LENGKAP (235 + 7 + 21 RUN)\n"]
    lines.append("## Lampiran A: Hasil Lengkap `eval_cmp_v6` (84 Run, 30 Detik, Zero-Loss PCAP)\n")
    lines.append("| Run ID | Engine | Profile | Status | Mitigation (%) | TTM (ms) | Benign Min SR (%) | dP95 (ms) | N2 CPU (%) | Steal (%) | RSS (MB) | cb_ns P95 |")
    lines.append("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in sorted(cmp_rows, key=lambda x: (x["arm"], x["engine"])):
        mit = f"{r['mitigation_pct']:.2f}" if r["mitigation_pct"] is not None else "-"
        ttm = f"{r['ttm_ms']:.1f}" if r["ttm_ms"] is not None else "-"
        dp = f"{r['benign_mean_dp95_ms']:+.2f}" if r["benign_mean_dp95_ms"] is not None else "-"
        cpu = f"{r['target_cpu_pct']:.2f}" if r["target_cpu_pct"] is not None else "-"
        stl = f"{r['steal_pct']:.2f}" if r["steal_pct"] is not None else "-"
        rss = f"{r['eng_rss_mb']:.1f}" if r["eng_rss_mb"] is not None else "-"
        cb = f"{int(r['cb_ns_p95'])}" if r["cb_ns_p95"] is not None else "-"
        lines.append(f"| {r['run_id']} | {r['engine']} | {r['arm']} | {r['status']} | {mit} | {ttm} | {r['benign_min_sr_pct']:.1f} | {dp} | {cpu} | {stl} | {rss} | {cb} |")

    lines.append("\n## Lampiran B: Hasil Lengkap `eval_pps_stress` (96 Run)\n")
    lines.append("| Run ID | Engine | Arm | Target PPS | Offered Match | Status | Mitigation (%) | Benign Min SR (%) | dP95 (ms) | N2 CPU (%) | RSS (MB) |")
    lines.append("|---|---|---|---:|---|---|---:|---:|---:|---:|---:|")
    for r in sorted(swp_rows, key=lambda x: (x["arm"], x["target_pps"] or 0, x["engine"])):
        mit = f"{r['mitigation_pct']:.2f}" if r["mitigation_pct"] is not None else "-"
        dp = f"{r['benign_mean_dp95_ms']:+.2f}" if r["benign_mean_dp95_ms"] is not None else "-"
        cpu = f"{r['target_cpu_pct']:.2f}" if r["target_cpu_pct"] is not None else "-"
        rss = f"{r['eng_rss_mb']:.1f}" if r["eng_rss_mb"] is not None else "-"
        lines.append(f"| {r['run_id']} | {r['engine']} | {r['arm']} | {r['target_pps']} | {r['offered_matches_plan']} | {r['status']} | {mit} | {r['benign_min_sr_pct']:.1f} | {dp} | {cpu} | {rss} |")

    lines.append("\n## Lampiran C: Hasil Lengkap `eval_breaking_point` (55 Run, Zero-PCAP)\n")
    lines.append("| Run ID | Engine | Target | TX PPS | N2 RX PPS | L1 Mbps | Fwd PPS | N2 CPU Avg/Peak (%) | Steal Peak (%) | RSS (MB) | Min SR (%) | Agg 203-Probe (%) |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|")
    for r in sorted(bp_rows, key=lambda x: (10**9 if x["target_pps"] <= 0 else x["target_pps"], x["engine"])):
        tgt = "wire-max" if r["target_pps"] <= 0 else str(r["target_pps"])
        rss = f"{r['eng_rss_mb']:.1f}" if r["eng_rss_mb"] is not None else "-"
        msr = f"{r['benign_min_sr_pct']:.1f}" if r["benign_min_sr_pct"] is not None else "-"
        asr = f"{r['benign_agg_sr_pct']:.2f}" if r["benign_agg_sr_pct"] is not None else "-"
        lines.append(f"| {r['run_id']} | {r['engine']} | {tgt} | {r['tx_pps']:.1f} | {r['rx_pps']:.1f} | {r['l1_mbps_rx']:.1f} | {r['fwd_pps']:.1f} | {r['n2_cpu_avg']:.2f}/{r['n2_cpu_peak']:.2f} | {r['steal_peak']:.2f} | {rss} | {msr} | {asr} |")

    lines.append("\n## Lampiran D: Audit Pra-Fix vs Pasca-Fix Kasus ARP `arping` (`backup_cmp_v6_arp_2nic` vs `eval_cmp_v6`)\n")
    lines.append("| Engine | Pra-Fix `arping` OK/15 | Pra-Fix Mitigasi (%) | Pasca-Fix `arping` OK/15 | Pasca-Fix Mitigasi (%) |")
    lines.append("|---|---:|---:|---:|---:|")
    for p in arp_pairs:
        lines.append(f"| {p['engine']} | {p['pre_fix_ok']}/15 (err {p['pre_fix_err']}) | {p['pre_fix_mitigation_pct']:.2f}% | {p['post_fix_ok']}/15 (err {p['post_fix_err']}) | {p['post_fix_mitigation_pct']:.2f}% |")

    if acad_m2 is not None:
        lines.append("\n## Lampiran E: Hasil Lengkap Matriks 2 `eval_cmp_acad_v6` (21 Run — Model `academic_resource` CIC+TRex Live)\n")
        lines.append("| Run ID | Engine | Arm | Status | Mitigation (%) | TTM (ms) | Benign Min SR (%) | dP95 (ms) | N2 CPU (%) | RSS (MB) | cb_ns P95 | Mode Transitions |")
        lines.append("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|")
        for r in sorted(acad_m2["live_runs"], key=lambda x: (x["arm"], x["engine"])):
            mit = f"{r['mitigation_pct']:.2f}" if r["mitigation_pct"] is not None else "-"
            ttm = f"{r['ttm_ms']:.1f}" if r["ttm_ms"] is not None else "-"
            dp = f"{r['benign_mean_dp95_ms']:+.2f}" if r["benign_mean_dp95_ms"] is not None else "-"
            cpu = f"{r['target_cpu_pct']:.2f}" if r["target_cpu_pct"] is not None else "-"
            rss = f"{r['eng_rss_mb']:.1f}" if r["eng_rss_mb"] is not None else "-"
            cb = f"{int(r['cb_ns_p95'])}" if r["cb_ns_p95"] is not None else "-"
            mt = str(r["mode_transitions"])
            lines.append(f"| {r['run_id']} | {r['engine']} | {r['arm']} | {r['status']} | {mit} | {ttm} | {r['benign_min_sr_pct']:.1f} | {dp} | {cpu} | {rss} | {cb} | `{mt}` |")

    (OUT_DIR / "appendix_tables.md").write_text("\n".join(lines) + "\n")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cmp_rows = summarize_cmp_v6()
    swp_rows = summarize_pps_stress()
    bp_rows = summarize_breaking_point()
    arp_pairs = summarize_arp_case_study()
    ml_eval = summarize_ml_evaluation()
    acad_m2 = summarize_acad_cross_domain()

    make_figures(cmp_rows, swp_rows, bp_rows, ml_eval, acad_m2=acad_m2)
    write_appendix_markdown(cmp_rows, swp_rows, bp_rows, arp_pairs, acad_m2=acad_m2)

    bundle = {
        "counts": {
            "cmp_v6": len(cmp_rows),
            "pps_stress": len(swp_rows),
            "breaking_point": len(bp_rows),
            "backup_arp": len(arp_pairs),
            "acad_m2": len(acad_m2["live_runs"]),
        },
        "engine_display": ENGINE_DISPLAY,
        "cmp_v6": cmp_rows,
        "pps_stress": swp_rows,
        "breaking_point": bp_rows,
        "arp_case_study": arp_pairs,
        "ml_evaluation": ml_eval,
        "acad_matriks2": acad_m2,
    }
    (OUT_DIR / "computed_metrics.json").write_text(json.dumps(bundle, indent=2))
    print(f"Done: cmp_v6={len(cmp_rows)}, pps_stress={len(swp_rows)}, breaking_point={len(bp_rows)}, acad_m2={len(acad_m2['live_runs'])}, figures=6 -> {OUT_DIR}")


if __name__ == "__main__":
    main()

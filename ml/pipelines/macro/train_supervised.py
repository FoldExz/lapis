#!/usr/bin/env python3
"""Zero-leakage training & pure-integer C/JSON export for LAPIS v4 supervised engines.

Trains per-class (C_ARP..C_DNS) models on the EXACT canonical integer 10-feature
contract z10[0..9] (produced by v4_extract_shared10_int + CanonicalNorm with the
identical poison-safe update gate):
  - v4-DT  : DecisionTreeClassifier (max_depth <= 6, <= 63 nodes, leaf score 0..1000)
  - v4-RF  : RandomForestClassifier (7 trees x max_depth <= 6, leaf score 0..1000)
  - v4-MLP : MLPClassifier (10 -> 16 ReLU -> 1, Q10 weights s16, Q14 bias s32)

Strict Anti-Leakage Contract:
  - Uses ONLY build_split_episodes("train", 1001) for fitting and
    build_split_episodes("calibration", 2002) for hyperparameter selection.
  - NEVER reads holdout (seed_base=3003), held-out attack strata
    (subtle_multi_feat_10g, pulsing_rt3, multi_dport_rt1), Stress Audit,
    or any real testbed PCAPs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import pathlib
import sys
from collections import Counter
from typing import Any, Dict, List, Tuple

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, f1_score, roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.tree import DecisionTreeClassifier

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "macro"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))

from workload_corpus import build_split_episodes  # type: ignore
from observation_spec import CLS_NAMES, C_ARP, C_N  # type: ignore
from verify_parity import (  # type: ignore
    CanonicalNorm,
    Q14,
    V4_ARP_MIN_FLOOR_PPS,
    V4_MIN_PKTS,
    obs_dict_from_v3,
    v4_extract_shared10_int,
    v4_protocol_risk_score_int,
)

V4_DT_MAX_NODES = 63
V4_DT_MAX_DEPTH = 6
V4_RF_TREES = 7
V4_MLP_IN = 10
V4_MLP_HIDDEN = 16

# Exact integer sigmoid LUT: round(1000 / (1 + exp(-x))) for x in [-8.0, +8.0] step 0.25
V4_SIGMOID_TAB = [
    int(round(1000.0 / (1.0 + math.exp(-(-8.0 + 0.25 * i))))) for i in range(65)
]


def v4_sigmoid_0_1000(x_q10: int) -> int:
    if x_q10 <= -8192:
        return 0
    if x_q10 >= 8192:
        return 1000
    u = x_q10 + 8192
    idx = u >> 8
    frac = u & 255
    y0 = V4_SIGMOID_TAB[idx]
    y1 = V4_SIGMOID_TAB[idx + 1]
    return y0 + (((y1 - y0) * frac) >> 8)


def extract_z10_dataset(
    split: str, seed_base: int
) -> Dict[int, Tuple[np.ndarray, np.ndarray, List[str]]]:
    """Replay split episodes through canonical integer normalizer to collect post-warmup z10."""
    episodes = build_split_episodes(split, seed_base=seed_base)
    by_cls_x: Dict[int, List[List[int]]] = {c: [] for c in range(C_N)}
    by_cls_y: Dict[int, List[int]] = {c: [] for c in range(C_N)}
    by_cls_sc: Dict[int, List[str]] = {c: [] for c in range(C_N)}

    for ep in episodes:
        norm = CanonicalNorm()
        mode = 0   # M_NORMAL=0, M_SUSPECT=1, M_ATTACK=2 (strictly causal)
        cusum = 0
        calm = 0
        for obs, lbl, meta in ep:
            if not obs.valid or obs.off_pkts < V4_MIN_PKTS:
                continue
            od = obs_dict_from_v3(obs)
            raw10, sz_q14, _rp, pool_tot = v4_extract_shared10_int(od)
            z10 = norm.transform(raw10, sz_q14)
            r_score, ver_ov, allow_attack = v4_protocol_risk_score_int(z10, pool_tot, od["cls"])

            # Collect post-warmup samples (ready_wins >= 3 matches kernel inference gate)
            if norm.ready_wins >= 3:
                by_cls_x[od["cls"]].append(z10)
                by_cls_y[od["cls"]].append(int(lbl))
                by_cls_sc[od["cls"]].append(str(meta.get("scenario", "unknown")))

            # Causal CUSUM + mode + calm tracking (matches kernel macro_detector.h without oracle lbl == 0)
            fused = r_score
            if ver_ov and fused < 700:
                fused = 700
            if not allow_attack and fused > 520:
                fused = 520
            delta = max(-130, fused - 260)
            cusum = max(0, min(2000, cusum + delta))
            if (fused >= 620 or cusum >= 850) and allow_attack:
                cand = 2
            elif fused >= 360 or cusum >= 380:
                cand = 1
            else:
                cand = 0
            # Match include/lapis/ml/macro_detector.h:922-929 floor_pps & V4_ARP_MIN_FLOOR_PPS guard
            atk_floor = int(obs.floor_pps)
            if od["cls"] == C_ARP and atk_floor < V4_ARP_MIN_FLOOR_PPS:
                atk_floor = V4_ARP_MIN_FLOOR_PPS
            if cand == 2 and _rp < atk_floor and (od["cls"] == C_ARP or (r_score < 450 and not ver_ov)):
                cand = 1
            if cand > mode:
                mode = min(2, mode + 1)
                calm = 0
            elif cand < mode:
                calm += 1
                if calm >= 3:
                    mode = max(0, mode - 1)
                    calm = 0
            else:
                calm = 0
            if obs.l3_rate > 0 and _rp >= obs.floor_pps and z10[3] >= 13107:
                mode = 2
                calm = 0
                if cusum < 850:
                    cusum = 850

            # Strictly causal poison-safe normalizer update gate (no oracle lbl == 0; matches kernel macro_detector.h)
            if mode == 0 and cusum == 0 and r_score < 180 and not ver_ov and z10[3] < 4096:
                norm.update(raw10, sz_q14)

    out: Dict[int, Tuple[np.ndarray, np.ndarray, List[str]]] = {}
    for c in range(C_N):
        X = np.asarray(by_cls_x[c], dtype=np.int64)
        y = np.asarray(by_cls_y[c], dtype=np.int64)
        out[c] = (X, y, by_cls_sc[c])
    return out


def export_sklearn_tree(clf_tree) -> Dict[str, Any]:
    """Export a fitted sklearn DecisionTree to forward-only integer node array (<= 63 nodes)."""
    t = clf_tree.tree_
    nodes: List[Dict[str, int]] = []
    # BFS / pre-order remap guaranteeing child_idx > parent_idx
    mapping: Dict[int, int] = {}
    order: List[int] = []

    def dfs(u: int) -> None:
        idx = len(order)
        mapping[u] = idx
        order.append(u)
        if t.children_left[u] != -1:
            dfs(int(t.children_left[u]))
            dfs(int(t.children_right[u]))

    dfs(0)
    assert len(order) <= V4_DT_MAX_NODES, f"tree has {len(order)} nodes > {V4_DT_MAX_NODES}"

    for u in order:
        left = int(t.children_left[u])
        right = int(t.children_right[u])
        vals = t.value[u][0]
        tot = float(vals.sum()) or 1.0
        p_atk = float(vals[1]) / tot if len(vals) > 1 else 0.0
        score = max(0, min(1000, int(round(p_atk * 1000.0))))
        if left == -1 or right == -1:
            nodes.append({
                "thr": 0, "feat": 0, "left": 0, "right": 0, "is_leaf": 1, "score": score,
            })
        else:
            # sklearn rule: x[f] <= threshold -> left; since x[f] is integer, floor(thr) is exact!
            thr_int = int(math.floor(float(t.threshold[u])))
            thr_int = max(0, min(Q14, thr_int))
            nodes.append({
                "thr": thr_int,
                "feat": int(t.feature[u]),
                "left": mapping[left],
                "right": mapping[right],
                "is_leaf": 0,
                "score": score,
            })
    return {"n_nodes": len(nodes), "nodes": nodes}


def eval_int_tree(tree_d: Dict[str, Any], X: np.ndarray) -> np.ndarray:
    nodes = tree_d["nodes"]
    out = np.zeros(len(X), dtype=np.int64)
    for row_i, row in enumerate(X):
        idx = 0
        for _ in range(7):
            n = nodes[idx]
            if n["is_leaf"]:
                out[row_i] = n["score"]
                break
            idx = n["left"] if int(row[n["feat"]]) <= n["thr"] else n["right"]
    return out


def eval_int_rf(trees: List[Dict[str, Any]], X: np.ndarray) -> np.ndarray:
    acc = np.zeros(len(X), dtype=np.int64)
    for td in trees:
        acc += eval_int_tree(td, X)
    return acc // len(trees)


def quantize_mlp(mlp: MLPClassifier) -> Dict[str, Any]:
    """Quantize 10->16->1 ReLU MLP trained on X/16384 to Q10 s16 weights and Q14 s32 biases."""
    W1 = mlp.coefs_[0]       # shape (10, 16)
    B1 = mlp.intercepts_[0]  # shape (16,)
    W2 = mlp.coefs_[1][:, 0] # shape (16,)
    B2 = float(mlp.intercepts_[1][0])

    def q10_s16(v: float) -> int:
        iv = int(round(v * 1024.0))
        return max(-32767, min(32767, iv))

    def q14_s32(v: float) -> int:
        iv = int(round(v * 16384.0))
        return max(-2_000_000_000, min(2_000_000_000, iv))

    w1_q = [[q10_s16(float(W1[f, h])) for f in range(V4_MLP_IN)] for h in range(V4_MLP_HIDDEN)]
    b1_q = [q14_s32(float(B1[h])) for h in range(V4_MLP_HIDDEN)]
    w2_q = [q10_s16(float(W2[h])) for h in range(V4_MLP_HIDDEN)]
    b2_q = q14_s32(B2)
    return {"w1": w1_q, "b1": b1_q, "w2": w2_q, "b2": b2_q}


def eval_int_mlp(m: Dict[str, Any], X: np.ndarray) -> np.ndarray:
    w1 = m["w1"]
    b1 = m["b1"]
    w2 = m["w2"]
    b2 = m["b2"]
    out = np.zeros(len(X), dtype=np.int64)
    for row_i, row in enumerate(X):
        logit_q24 = b2 * 1024
        for h in range(V4_MLP_HIDDEN):
            acc = b1[h] * 1024
            wh = w1[h]
            for f in range(V4_MLP_IN):
                acc += int(row[f]) * wh[f]
            if acc > 0:
                h_q14 = acc >> 10
                logit_q24 += h_q14 * w2[h]
        logit_q10 = logit_q24 >> 14
        out[row_i] = v4_sigmoid_0_1000(logit_q10)
    return out


def val_objective(y_true: np.ndarray, scores: np.ndarray) -> Tuple[float, Dict[str, float]]:
    """Select best model on calibration split balancing high F1/PR-AUC and low FPR (>=620)."""
    preds = (scores >= 620).astype(np.int64)
    ben = y_true == 0
    atk = y_true == 1
    fpr = float(preds[ben].mean()) if ben.any() else 0.0
    rec = float(preds[atk].mean()) if atk.any() else 0.0
    f1 = float(f1_score(y_true, preds, zero_division=0))
    pr = float(average_precision_score(y_true, scores / 1000.0)) if (ben.any() and atk.any()) else 0.0
    roc = float(roc_auc_score(y_true, scores / 1000.0)) if (ben.any() and atk.any()) else 0.0
    # Penalize benign FP heavily (security base-rate discipline)
    obj = f1 + 0.25 * pr - 4.0 * fpr
    return obj, {"f1": round(f1, 4), "fpr": round(fpr, 4), "rec": round(rec, 4),
                 "pr_auc": round(pr, 4), "roc_auc": round(roc, 4)}


def build_loda_projections() -> List[Dict[str, Any]]:
    """Deterministic 16 sparse/oblique Q8 projections over 4-D shape subspace z10[6..9].

    4 axis-aligned + 6 positive pairwise diagonals + 6 negative pairwise diagonals.
    All unit-norm scaled to Q8 (~256). Active shape domain: z_i in [0, 12288]
    (matching HST's [1536, 12288] split range; values beyond domain clamp to edge bins).
    """
    raw_vecs = [
        # 4 axis projections
        (256, 0, 0, 0), (0, 256, 0, 0), (0, 0, 256, 0), (0, 0, 0, 256),
        # 6 positive pairwise diagonals (round(256/sqrt(2)) = 181)
        (181, 181, 0, 0), (181, 0, 181, 0), (181, 0, 0, 181),
        (0, 181, 181, 0), (0, 181, 0, 181), (0, 0, 181, 181),
        # 6 negative pairwise diagonals
        (181, -181, 0, 0), (181, 0, -181, 0), (181, 0, 0, -181),
        (0, 181, -181, 0), (0, 181, 0, -181), (0, 0, 181, -181),
    ]
    z_hi = 12288
    out = []
    for w in raw_vecs:
        p_min = sum(min(0, wi * z_hi) for wi in w)
        p_max = sum(max(0, wi * z_hi) for wi in w)
        span = max(1, p_max - p_min)
        # bin = clamp(((p - p_min) * inv_step) >> 32, 0, 7)
        # where inv_step = floor((8 * 2^32) / span)
        inv_step = (8 * (1 << 32)) // span
        out.append({"w": list(w), "p_min": int(p_min), "inv_step": int(inv_step)})
    return out


def render_c_header(bundle: Dict[str, Any]) -> str:
    lines = [
        "/* AUTO-GENERATED by ml/pipelines/macro/train_supervised.py — DO NOT EDIT BY HAND.",
        " * Pure-integer fixed-point LAPIS v4 models (v4-DT, v4-RF, v4-MLP, v4A-LODA).",
        f" * Train split: seed_base=1001 | Val split: seed_base=2002 | SHA256: {bundle['sha256']}",
        " */",
        "#ifndef LAPIS_V4_MODELS_H",
        "#define LAPIS_V4_MODELS_H",
        "",
        "#include <linux/types.h>",
        "",
        f"#define V4_DT_MAX_NODES {V4_DT_MAX_NODES}U",
        f"#define V4_DT_MAX_DEPTH {V4_DT_MAX_DEPTH}U",
        f"#define V4_RF_TREES     {V4_RF_TREES}U",
        f"#define V4_MLP_IN       {V4_MLP_IN}U",
        f"#define V4_MLP_HIDDEN   {V4_MLP_HIDDEN}U",
        "#define V4_LODA_PROJS   16U",
        "#define V4_LODA_BINS    8U",
        "#define V4_LODA_WIN_SIZE 32U",
        "",
        "struct v4_dt_node {",
        "\t__u16 thr;",
        "\t__u8  feat;",
        "\t__u8  left;",
        "\t__u8  right;",
        "\t__u8  is_leaf;",
        "\t__u16 score;",
        "};",
        "",
        "struct v4_dt_tree {",
        "\t__u16 n_nodes;",
        "\t__u16 pad;",
        "\tstruct v4_dt_node nodes[V4_DT_MAX_NODES];",
        "};",
        "",
        "struct v4_mlp_cls {",
        "\t__s16 w1[V4_MLP_HIDDEN][V4_MLP_IN];",
        "\t__s32 b1[V4_MLP_HIDDEN];",
        "\t__s16 w2[V4_MLP_HIDDEN];",
        "\t__s32 b2;",
        "};",
        "",
        "struct v4_loda_proj {",
        "\t__s16 w[4];",
        "\t__s32 p_min;",
        "\t__u32 inv_step;",
        "};",
        "",
        "static const __u16 V4_SIGMOID_TAB[65] = {",
    ]
    for i in range(0, 65, 16):
        chunk = ", ".join(str(v) for v in V4_SIGMOID_TAB[i:i + 16])
        lines.append(f"\t{chunk}" + ("," if i + 16 < 65 else ""))
    lines += ["};", ""]

    lines.append("static const struct v4_loda_proj V4_LODA_PROJS_CFG[V4_LODA_PROJS] = {")
    for p in bundle["loda_projs"]:
        w = p["w"]
        lines.append(f"\t{{{{{w[0]}, {w[1]}, {w[2]}, {w[3]}}}, {p['p_min']}, {p['inv_step']}U}},")
    lines += ["};", ""]

    def fmt_tree(td: Dict[str, Any], indent: str = "\t") -> List[str]:
        out = [f"{indent}{{.n_nodes = {td['n_nodes']}U, .pad = 0U, .nodes = {{"]
        for nd in td["nodes"]:
            out.append(
                f"{indent}\t{{{nd['thr']}U, {nd['feat']}U, {nd['left']}U, {nd['right']}U, {nd['is_leaf']}U, {nd['score']}U}},"
            )
        out.append(f"{indent}}}}},")
        return out

    lines.append("static const struct v4_dt_tree V4_DT_MODELS[5] = {")
    for c in range(C_N):
        lines.append(f"\t/* {CLS_NAMES[c]} */")
        lines.extend(fmt_tree(bundle["dt"][c], "\t"))
    lines += ["};", ""]

    lines.append("static const struct v4_dt_tree V4_RF_MODELS[5][V4_RF_TREES] = {")
    for c in range(C_N):
        lines.append(f"\t{{ /* {CLS_NAMES[c]} */")
        for td in bundle["rf"][c]:
            lines.extend(fmt_tree(td, "\t\t"))
        lines.append("\t},")
    lines += ["};", ""]

    lines.append("static const struct v4_mlp_cls V4_MLP_MODELS[5] = {")
    for c in range(C_N):
        m = bundle["mlp"][c]
        lines.append(f"\t{{ /* {CLS_NAMES[c]} */")
        lines.append("\t\t.w1 = {")
        for row in m["w1"]:
            lines.append("\t\t\t{" + ", ".join(str(v) for v in row) + "},")
        lines.append("\t\t},")
        lines.append("\t\t.b1 = {" + ", ".join(str(v) for v in m["b1"]) + "},")
        lines.append("\t\t.w2 = {" + ", ".join(str(v) for v in m["w2"]) + "},")
        lines.append(f"\t\t.b2 = {m['b2']},")
        lines.append("\t},")
    lines += ["};", "", "#endif", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-h", type=pathlib.Path, default=ROOT / "src" / "models" / "macro_models.h")
    ap.add_argument("--out-json", type=pathlib.Path, default=ROOT / "src" / "models" / "macro_models.json")
    args = ap.parse_args()

    print("[v4-train] Extracting canonical integer z10 features (train=1001, val=2002)...")
    tr = extract_z10_dataset("train", 1001)
    va = extract_z10_dataset("calibration", 2002)

    dt_models: List[Dict[str, Any]] = []
    rf_models: List[List[Dict[str, Any]]] = []
    mlp_models: List[Dict[str, Any]] = []
    val_report: Dict[str, Any] = {}

    for c in range(C_N):
        X_tr, y_tr, _ = tr[c]
        X_va, y_va, _ = va[c]
        cname = CLS_NAMES[c]
        print(f"  Class {cname}: train={len(X_tr)} (pos={int(y_tr.sum())}), val={len(X_va)} (pos={int(y_va.sum())})")

        # 1. Decision Tree (select best hyperparams on val using exact integer evaluator)
        best_dt = (-1e9, None, None, None)
        for depth in (4, 5, 6):
            for msl in (5, 15, 30):
                for cw in (None, {0: 2.0, 1: 1.0}, {0: 4.0, 1: 1.0}):
                    clf = DecisionTreeClassifier(
                        max_depth=depth, min_samples_leaf=msl, class_weight=cw, random_state=42 + c
                    )
                    clf.fit(X_tr, y_tr)
                    td = export_sklearn_tree(clf)
                    # Reject degenerate depth-1 stumps (<= 3 nodes) when deeper splits are available
                    if len(td["nodes"]) <= 3 and best_dt[1] is not None and len(best_dt[1]["nodes"]) > 3:
                        continue
                    sc = eval_int_tree(td, X_va)
                    obj, met = val_objective(y_va, sc)
                    if (best_dt[1] is not None and len(best_dt[1]["nodes"]) <= 3 and len(td["nodes"]) > 3) or obj > best_dt[0]:
                        best_dt = (obj, td, met, {"depth": depth, "msl": msl, "cw": str(cw)})
        dt_models.append(best_dt[1])

        # 2. Random Forest (7 trees, depth <= 6)
        best_rf = (-1e9, None, None, None)
        for depth in (5, 6):
            for msl in (4, 12, 25):
                for cw in (None, {0: 2.0, 1: 1.0}, {0: 4.0, 1: 1.0}):
                    clf = RandomForestClassifier(
                        n_estimators=V4_RF_TREES, max_depth=depth, min_samples_leaf=msl,
                        class_weight=cw, random_state=142 + c, n_jobs=1,
                    )
                    clf.fit(X_tr, y_tr)
                    tds = [export_sklearn_tree(est) for est in clf.estimators_]
                    sc = eval_int_rf(tds, X_va)
                    obj, met = val_objective(y_va, sc)
                    if obj > best_rf[0]:
                        best_rf = (obj, tds, met, {"depth": depth, "msl": msl, "cw": str(cw)})
        rf_models.append(best_rf[1])

        # 3. MLP (10 -> 16 ReLU -> 1, trained on X / 16384.0)
        X_tr_f = X_tr.astype(np.float64) / float(Q14)
        best_mlp = (-1e9, None, None, None)
        for alpha in (1e-4, 1e-3, 1e-2):
            for ben_rep in (1, 2):
                if ben_rep > 1:
                    ben_idx = np.where(y_tr == 0)[0]
                    X_fit = np.vstack([X_tr_f, np.repeat(X_tr_f[ben_idx], ben_rep - 1, axis=0)])
                    y_fit = np.concatenate([y_tr, np.repeat(y_tr[ben_idx], ben_rep - 1, axis=0)])
                else:
                    X_fit, y_fit = X_tr_f, y_tr
                clf = MLPClassifier(
                    hidden_layer_sizes=(V4_MLP_HIDDEN,), activation="relu",
                    solver="adam", learning_rate_init=0.01, alpha=alpha,
                    max_iter=600, early_stopping=False, tol=1e-4,
                    random_state=242 + c,
                )
                clf.fit(X_fit, y_fit)
                mq = quantize_mlp(clf)
                sc = eval_int_mlp(mq, X_va)
                obj, met = val_objective(y_va, sc)
                if obj > best_mlp[0]:
                    best_mlp = (obj, mq, met, {"alpha": alpha, "ben_rep": ben_rep})
        mlp_models.append(best_mlp[1])

        val_report[cname] = {
            "train_n": int(len(X_tr)), "train_pos": int(y_tr.sum()),
            "val_n": int(len(X_va)), "val_pos": int(y_va.sum()),
            "dt": {"metrics": best_dt[2], "params": best_dt[3]},
            "rf": {"metrics": best_rf[2], "params": best_rf[3]},
            "mlp": {"metrics": best_mlp[2], "params": best_mlp[3]},
        }
        print(f"    DT  val={best_dt[2]} | RF val={best_rf[2]} | MLP val={best_mlp[2]}")

    loda_projs = build_loda_projections()
    payload = {
        "schema": "lapis_v4_models_v1",
        "anti_leakage": {
            "train_split": "build_split_episodes('train', seed_base=1001)",
            "val_split": "build_split_episodes('calibration', seed_base=2002)",
            "excluded": ["holdout(3003)", "subtle_multi_feat_10g", "pulsing_rt3",
                         "multi_dport_rt1", "stress_audit", "real_testbed_pcaps"],
        },
        "sigmoid_tab": V4_SIGMOID_TAB,
        "loda_projs": loda_projs,
        "dt": dt_models,
        "rf": rf_models,
        "mlp": mlp_models,
        "val_report": val_report,
    }
    raw_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]
    payload["sha256"] = raw_hash

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    args.out_h.write_text(render_c_header(payload), encoding="utf-8")
    print(f"[v4-train] Exported {args.out_h} and {args.out_json} (sha256={raw_hash})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

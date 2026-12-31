#!/usr/bin/env python3
"""Fit and export four-feature supervised residual models for LAPIS.

The host C controller supplies features and replays candidate scores in order.
Training and calibration use separate episode seeds. Holdout is read only for
the optional offline feature-set ablation, after model selection.
"""
from __future__ import annotations

import argparse
import ctypes
import functools
import hashlib
import json
import math
import pathlib
import sys
import tempfile
from typing import Any, Dict, List, Tuple

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "macro"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))

from workload_corpus import HELD_OUT_ATTACK_STRATA, PcapV3Extractor, build_split_episodes  # type: ignore
from observation_spec import CLS_NAMES, C_N, M_ATTACK  # type: ignore
from verify_parity import (  # type: ignore
    CMacroClsState,
    CMacroObs,
    Q14,
    MacroCandidateScore,
    MACRO_ENG_DT,
    MACRO_ENG_MLP,
    MACRO_ENG_R_PLUS,
    MACRO_ENG_RF,
    compile_host_lib,
    fill_c_obs,
    obs_dict_from_v3,
)

MACRO_DT_MAX_NODES = 63
MACRO_DT_MAX_DEPTH = 5
MACRO_RF_TREES = 7
MACRO_MLP_IN = 4
MACRO_MLP_HIDDEN = 16

# Exact integer sigmoid LUT: round(1000 / (1 + exp(-x))) for x in [-8.0, +8.0] step 0.25
MACRO_SIGMOID_TAB = [
    int(round(1000.0 / (1.0 + math.exp(-(-8.0 + 0.25 * i))))) for i in range(65)
]


def macro_sigmoid_0_1000(x_q10: int) -> int:
    if x_q10 <= -8192:
        return 0
    if x_q10 >= 8192:
        return 1000
    u = x_q10 + 8192
    idx = u >> 8
    frac = u & 255
    y0 = MACRO_SIGMOID_TAB[idx]
    y1 = MACRO_SIGMOID_TAB[idx + 1]
    return y0 + (((y1 - y0) * frac) >> 8)


def prepare_episodes(episodes):
    by_class = [[] for _ in range(C_N)]
    for episode in episodes:
        records = []
        for obs, label, meta in episode:
            native = CMacroObs()
            fill_c_obs(native, obs_dict_from_v3(obs))
            records.append((native, label, meta))
        if records:
            by_class[records[0][0].cls].append(records)
    return by_class


def replay(lib, episodes, engine=MACRO_ENG_R_PLUS, candidate=None):
    """Replay every window. Collect scores from ready windows and decisions from all evaluation windows."""
    import numpy as np

    features, labels, scores = [], [], []
    decision_labels, decisions = [], []
    candidate_score = None
    if candidate is not None:
        @functools.lru_cache(maxsize=32768)
        def cached(values):
            return candidate(values)

        candidate_score = MacroCandidateScore(lambda p: cached(tuple(p[:10])))
    lib.macro_host_set_candidate(candidate_score)
    try:
        for episode in episodes:
            state = CMacroClsState()
            for obs, label, meta in episode:
                ready = state.norm.ready_wins >= 3
                mode = lib.macro_host_step(ctypes.byref(state), ctypes.byref(obs), engine)
                if meta["phase"] == "eval":
                    decision_labels.append(label)
                    decisions.append(mode == M_ATTACK)
                if ready and not state.diag.abstained and meta["phase"] == "eval":
                    features.append(tuple(state.diag.z10))
                    labels.append(label)
                    scores.append(state.diag.a_score)
    finally:
        lib.macro_host_set_candidate(None)
    return (
        np.asarray(features, dtype=np.int64).reshape(-1, 10),
        np.asarray(labels), np.asarray(scores),
        np.asarray(decision_labels), np.asarray(decisions),
    )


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
    assert len(order) <= MACRO_DT_MAX_NODES, f"tree has {len(order)} nodes > {MACRO_DT_MAX_NODES}"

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


def score_tree(tree, row):
    nodes = tree["nodes"]
    idx = 0
    for _ in range(MACRO_DT_MAX_DEPTH + 1):
        node = nodes[idx]
        if node["is_leaf"]:
            return node["score"]
        idx = node["left"] if row[node["feat"]] <= node["thr"] else node["right"]
    raise ValueError("tree exceeds the export depth limit")


def quantize_mlp(mlp: MLPClassifier, training_features: np.ndarray) -> Dict[str, Any]:
    """Quantize ReLU MLP weights to Q10 and biases to Q14."""
    import numpy as np

    W1 = mlp.coefs_[0]
    B1 = mlp.intercepts_[0]  # shape (16,)
    W2 = mlp.coefs_[1][:, 0] # shape (16,)
    B2 = float(mlp.intercepts_[1][0])

    def q10_s16(v: float) -> int:
        iv = int(round(v * 1024.0))
        return max(-32767, min(32767, iv))

    def q14_s32(v: float) -> int:
        iv = int(round(v * 16384.0))
        return max(-2_000_000_000, min(2_000_000_000, iv))

    w1_q = [[q10_s16(float(W1[f, h])) for f in range(W1.shape[0])] for h in range(MACRO_MLP_HIDDEN)]
    b1_q = [q14_s32(float(B1[h])) for h in range(MACRO_MLP_HIDDEN)]
    w2_q = [q10_s16(float(W2[h])) for h in range(MACRO_MLP_HIDDEN)]
    b2_q = q14_s32(B2)
    # Recycle units inactive across the fitting data by splitting the outgoing
    # weight of an active unit. This preserves the integer logit on the fit set.
    active = (training_features @ np.asarray(w1_q).T + np.asarray(b1_q) * 1024 > 0).any(axis=0)
    usable = list(np.flatnonzero(active))
    recycled = 0
    if usable:
        for dead in np.flatnonzero(~active):
            donor = max(usable, key=lambda unit: abs(w2_q[unit]))
            share = w2_q[donor] // 2
            if not share or share == w2_q[donor]:
                break
            w1_q[dead] = w1_q[donor].copy()
            b1_q[dead] = b1_q[donor]
            w2_q[dead] = share
            w2_q[donor] -= share
            usable.append(dead)
            recycled += 1
    return {"w1": w1_q, "b1": b1_q, "w2": w2_q, "b2": b2_q, "recycled_units": recycled}


def score_mlp(model, row):
    logit_q24 = model["b2"] * 1024
    for weights, bias, out_weight in zip(model["w1"], model["b1"], model["w2"]):
        acc = bias * 1024 + sum(z * weight for z, weight in zip(row, weights))
        logit_q24 += (max(0, acc) >> 10) * out_weight
    return macro_sigmoid_0_1000(logit_q24 >> 14)


def make_scorer(engine, model, feature_start):
    def score(z10):
        row = z10[feature_start:]
        if engine == MACRO_ENG_DT:
            return score_tree(model, row)
        if engine == MACRO_ENG_RF:
            return sum(score_tree(tree, row) for tree in model) // len(model)
        return score_mlp(model, row)

    return score


REALISTIC_DEPLOYMENT_PRIORS = (0.001, 0.01, 0.05, 0.10)


def bayes_ppv(tpr: float, fpr: float, prior: float) -> Optional[float]:
    """Compute Bayes positive predictive value at a specified attack prevalence prior (S12)."""
    if not (0.0 <= prior <= 1.0):
        raise ValueError(f"prior must lie in [0, 1]: {prior!r}")
    num = tpr * prior
    den = num + fpr * (1.0 - prior)
    if den <= 0.0:
        return None
    return round(num / den, 6)


def validation_metrics(replayed):
    import numpy as np
    from sklearn.metrics import average_precision_score, brier_score_loss, f1_score

    _, labels, scores, decision_labels, decisions = replayed
    if len(np.unique(labels)) != 2 or len(np.unique(decision_labels)) != 2:
        raise ValueError("calibration requires both benign and anomalous windows")
    probabilities = scores / 1000.0
    fpr = float(decisions[decision_labels == 0].mean())
    tpr = float(decisions[decision_labels == 1].mean())
    eval_total = int(len(decision_labels))
    usable_ready = int(len(labels))
    return {
        "causal_f1": float(f1_score(decision_labels, decisions, zero_division=0)),
        "causal_tpr": tpr,
        "causal_fpr": fpr,
        "pr_auc": float(average_precision_score(labels, probabilities)),
        "brier": float(brier_score_loss(labels, probabilities)),
        "eval_total_windows": eval_total,
        "usable_ready_windows": usable_ready,
        "abstained_or_warmup_windows": max(0, eval_total - usable_ready),
        "usable_coverage_pct": round(100.0 * usable_ready / max(1, eval_total), 2),
        "empirical_prevalence": round(float(decision_labels.mean()), 6),
        "ppv_at_priors": {
            f"{prior:g}": bayes_ppv(tpr, fpr, prior) for prior in REALISTIC_DEPLOYMENT_PRIORS
        },
    }


def validation_objective(metrics):
    return metrics["causal_f1"] - 2 * metrics["causal_fpr"] + 0.25 * (metrics["pr_auc"] - metrics["brier"])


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
        " * Pure-integer fixed-point LAPIS 0.x macro models (DT, RF, MLP, LODA).",
        " */",
        "#ifndef LAPIS_MACRO_MODELS_H",
        "#define LAPIS_MACRO_MODELS_H",
        "",
        "#include <linux/types.h>",
        "",
        f'#define LAPIS_MACRO_MODELS_SHA256 "{bundle["sha256"]}"',
        f"#define MACRO_DT_MAX_NODES {MACRO_DT_MAX_NODES}U",
        f"#define MACRO_DT_MAX_DEPTH {MACRO_DT_MAX_DEPTH}U",
        f"#define MACRO_RF_TREES     {MACRO_RF_TREES}U",
        f"#define MACRO_MLP_IN       {MACRO_MLP_IN}U",
        f"#define MACRO_MLP_HIDDEN   {MACRO_MLP_HIDDEN}U",
        "#define MACRO_LODA_PROJS   16U",
        "#define MACRO_LODA_BINS    8U",
        "#define MACRO_LODA_WIN_SIZE 32U",
        "",
        "struct macro_dt_node {",
        "\t__u16 thr;",
        "\t__u8  feat;",
        "\t__u8  left;",
        "\t__u8  right;",
        "\t__u8  is_leaf;",
        "\t__u16 score;",
        "};",
        "",
        "struct macro_dt_tree {",
        "\t__u16 n_nodes;",
        "\t__u16 pad;",
        "\tstruct macro_dt_node nodes[MACRO_DT_MAX_NODES];",
        "};",
        "",
        "struct macro_mlp_cls {",
        "\t__s16 w1[MACRO_MLP_HIDDEN][MACRO_MLP_IN];",
        "\t__s32 b1[MACRO_MLP_HIDDEN];",
        "\t__s16 w2[MACRO_MLP_HIDDEN];",
        "\t__s32 b2;",
        "};",
        "",
        "struct macro_loda_proj {",
        "\t__s16 w[4];",
        "\t__s32 p_min;",
        "\t__u32 inv_step;",
        "};",
        "",
        "static const __u16 MACRO_SIGMOID_TAB[65] = {",
    ]
    for i in range(0, 65, 16):
        chunk = ", ".join(str(v) for v in MACRO_SIGMOID_TAB[i:i + 16])
        lines.append(f"\t{chunk}" + ("," if i + 16 < 65 else ""))
    lines += ["};", ""]

    lines.append("static const struct macro_loda_proj MACRO_LODA_PROJS_CFG[MACRO_LODA_PROJS] = {")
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

    lines.append("static const struct macro_dt_tree MACRO_DT_MODELS[5] = {")
    for c in range(C_N):
        lines.append(f"\t/* {CLS_NAMES[c]} */")
        lines.extend(fmt_tree(bundle["dt"][c], "\t"))
    lines += ["};", ""]

    lines.append("static const struct macro_dt_tree MACRO_RF_MODELS[5][MACRO_RF_TREES] = {")
    for c in range(C_N):
        lines.append(f"\t{{ /* {CLS_NAMES[c]} */")
        for td in bundle["rf"][c]:
            lines.extend(fmt_tree(td, "\t\t"))
        lines.append("\t},")
    lines += ["};", ""]

    lines.append("static const struct macro_mlp_cls MACRO_MLP_MODELS[5] = {")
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


ENGINES = {"dt": MACRO_ENG_DT, "rf": MACRO_ENG_RF, "mlp": MACRO_ENG_MLP}


def fit_candidates(engine, c, X, y):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.neural_network import MLPClassifier
    from sklearn.tree import DecisionTreeClassifier

    if engine == MACRO_ENG_MLP:
        for alpha in (0.01, 0.001, 0.0001):
            for seed in (242, 1042, 2042):
                params = {"alpha": alpha, "seed": seed + c}
                clf = MLPClassifier(hidden_layer_sizes=(MACRO_MLP_HIDDEN,), activation="relu",
                                    learning_rate_init=0.01, max_iter=400,
                                    random_state=params["seed"], alpha=alpha)
                clf.fit(X / Q14, y)
                yield clf, quantize_mlp(clf, X), params
        return

    for depth in (3, 4, 5):
        for min_leaf in (30, 15, 5):
            params = {"max_depth": depth, "min_samples_leaf": min_leaf}
            if engine == MACRO_ENG_DT:
                clf = DecisionTreeClassifier(random_state=42 + c, **params)
                clf.fit(X, y)
                yield clf, export_sklearn_tree(clf), params
            else:
                clf = RandomForestClassifier(n_estimators=MACRO_RF_TREES, random_state=142 + c, **params)
                clf.fit(X, y)
                yield clf, [export_sklearn_tree(t) for t in clf.estimators_], params


def quantization_metrics(engine, estimator, model, features, scores):
    import numpy as np

    scaled = features / Q14 if engine == MACRO_ENG_MLP else features
    probability = estimator.predict_proba(scaled)[:, 1]
    # Compare the deployed thousandth-score boundary to the floating model.
    metrics = {"classification_agreement": float(((probability >= 0.5) == (scores >= 500)).mean())}
    if engine == MACRO_ENG_MLP:
        active = (features @ np.asarray(model["w1"]).T + np.asarray(model["b1"]) * 1024 > 0)
        metrics["dead_relu_fraction"] = float((~active.any(axis=0)).mean())
    return metrics


def fit_bundle(lib, training, calibration, feature_start, *, classes=range(C_N), minimum_tree_nodes=4):
    import numpy as np

    payload = {
        "schema": "lapis_v4_models_v2",
        "supervised_features": list(range(feature_start, 10)),
        "residual_weight": {"numerator": 45, "denominator": 100},
        "sigmoid_tab": MACRO_SIGMOID_TAB,
        "loda_projs": build_loda_projections(),
        "val_report": {},
        **{name: [None] * C_N for name in ENGINES},
    }
    for c in classes:
        class_name = CLS_NAMES[c]
        X, y, *_ = replay(lib, training[c])
        X = X[:, feature_start:]
        if len(np.unique(y)) != 2:
            positives = int(y.sum())
            raise ValueError(f"{class_name}: training requires both labels among usable windows "
                             f"after normalizer warm-up (benign={len(y) - positives}, attack={positives})")
        report = payload["val_report"][class_name] = {"train_n": len(X), "train_pos": int(y.sum())}
        for name, engine in ENGINES.items():
            best = None
            for clf, model, params in fit_candidates(engine, c, X, y):
                trees = [model] if engine == MACRO_ENG_DT else model if engine == MACRO_ENG_RF else []
                if any(tree["n_nodes"] < minimum_tree_nodes for tree in trees):
                    continue
                result = replay(lib, calibration[c], engine, make_scorer(engine, model, feature_start))
                features, _, scores, *_ = result
                quant = quantization_metrics(engine, clf, model, features[:, feature_start:], scores)
                if quant["classification_agreement"] < 0.995 or quant.get("dead_relu_fraction", 0) >= 0.05:
                    continue
                metrics = validation_metrics(result)
                objective = validation_objective(metrics)
                # Candidates are ordered by stronger regularization within a fixed depth.
                if best is None or objective > best[0] + 1e-4:
                    best = objective, model, {"metrics": metrics, "params": params, "quantization": quant}
            if best is None:
                raise RuntimeError(f"{class_name}/{name}: no candidate passed the quantization and complexity gates")
            payload[name][c] = best[1]
            report[name] = best[2]
            print(f"[v4-train] {class_name}/{name} selected {best[2]}", flush=True)
    return payload


def verify_export(bundle, calibration, work):
    header = work / "macro_models.h"
    header.write_text(render_c_header(bundle), encoding="utf-8")
    native = compile_host_lib(work, work)
    for c, class_name in enumerate(CLS_NAMES):
        for name, engine in ENGINES.items():
            features, _, scores, *_ = replay(native, calibration[c], engine)
            reference = make_scorer(engine, bundle[name][c], 6)
            for row, native_score in zip(features.tolist(), scores):
                if reference(row) != native_score:
                    raise RuntimeError(f"{class_name}/{name}: C/Python quantized score mismatch")


def bundle_hash(payload):
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def check_artifacts(header, model_json):
    payload = json.loads(model_json.read_text(encoding="utf-8"))
    digest = payload.pop("sha256")
    if (digest != bundle_hash(payload) or payload["supervised_features"] != [6, 7, 8, 9]
            or header.read_text(encoding="utf-8") != render_c_header({**payload, "sha256": digest})):
        raise ValueError("macro model header and JSON differ from the verified export")


def _standalone_metrics(features, labels, scorer, threshold=500):
    """Evaluate a supervised scorer standalone (without LAPIS rule-gate fusion) to avoid strawman bias."""
    import numpy as np
    from sklearn.metrics import average_precision_score

    scores = np.array([scorer(row) for row in features.tolist()], dtype=np.int64)
    preds = (scores >= threshold).astype(np.int64)
    y = np.asarray(labels, dtype=np.int64)
    tp = int(np.sum((y == 1) & (preds == 1)))
    fp = int(np.sum((y == 0) & (preds == 1)))
    fn = int(np.sum((y == 1) & (preds == 0)))
    tn = int(np.sum((y == 0) & (preds == 0)))
    tpr = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    return {
        "tpr": round(tpr, 4),
        "fpr": round(fpr, 4),
        "macro_recall": round(0.5 * (tpr + (1.0 - fpr)), 4),
        "pr_auc": round(float(average_precision_score(y, scores)), 4) if len(np.unique(y)) == 2 else None,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


def evaluate_ablation(lib, ablation_path, holdout, shape_bundle, full_bundle):
    import numpy as np

    permanent_shift_workloads = {"flash_crowd", "state_churn_and_failover"}
    report = {}
    for feature_set, start, bundle in (("shape_4f", 6, shape_bundle), ("full_10f", 0, full_bundle)):
        report[feature_set] = {}
        for domain in ("in_distribution", "held_out_strata", "permanent_shift"):
            report[feature_set][domain] = {}
            for name, engine in ENGINES.items():
                by_class = {}
                for c, class_name in enumerate(CLS_NAMES):
                    episodes = []
                    for ep in holdout[c]:
                        held_out = any(meta["scenario"] in HELD_OUT_ATTACK_STRATA for _, _, meta in ep)
                        perm_shift = any(meta.get("workload") in permanent_shift_workloads for _, _, meta in ep)
                        benign = not any(label for _, label, _ in ep)
                        if domain == "permanent_shift":
                            if perm_shift:
                                episodes.append(ep)
                        elif benign or held_out == (domain == "held_out_strata"):
                            episodes.append(ep)
                    if not episodes:
                        continue
                    scorer = make_scorer(engine, bundle[name][c], start)
                    result = replay(lib, episodes, engine, scorer)
                    if len(np.unique(result[1])) == 2 and len(np.unique(result[3])) == 2:
                        entry = validation_metrics(result)
                        if feature_set == "full_10f":
                            entry["standalone"] = _standalone_metrics(result[0], result[1], scorer)
                        by_class[class_name] = entry
                    elif domain == "permanent_shift" and len(result[3]) > 0:
                        # Pure benign permanent-shift episodes report benign FPR for both fused and standalone
                        y_arr = np.asarray(result[3], dtype=np.int64)
                        p_arr = np.asarray(result[4], dtype=np.int64)
                        fp = int(np.sum((y_arr == 0) & (p_arr == 1)))
                        tn = int(np.sum((y_arr == 0) & (p_arr == 0)))
                        entry = {"benign_fpr": round(fp / max(1, fp + tn), 4), "fp": fp, "tn": tn}
                        if feature_set == "full_10f" and len(result[1]) > 0:
                            entry["standalone"] = _standalone_metrics(result[0], result[1], scorer)
                        by_class[class_name] = entry
                report[feature_set][domain][name] = by_class
    ablation_path.parent.mkdir(parents=True, exist_ok=True)
    ablation_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def _validate_target_lineage(captures):
    """Validate optional site/time/flow lineage disjointness across train/calibration/test splits (S12)."""
    seen_flows = {}
    seen_site_time = {}
    lineage_declared = 0
    for cap in captures:
        cid = cap["id"]
        split = cap["split"]
        lineage = cap.get("lineage")
        if lineage is None:
            continue
        if not isinstance(lineage, dict):
            raise ValueError(f"{cid}: lineage must be a mapping")
        lineage_declared += 1
        site = lineage.get("site")
        time_bucket = lineage.get("time_bucket")
        if site is not None and time_bucket is not None:
            st_key = (str(site), str(time_bucket))
            prev = seen_site_time.get(st_key)
            if prev is not None and prev[0] != split:
                raise ValueError(
                    f"{cid}: site/time_bucket {st_key} overlaps split {prev[0]!r} ({prev[1]})"
                )
            seen_site_time[st_key] = (split, cid)
        for flow_id in lineage.get("flow_ids") or ():
            fkey = str(flow_id)
            prev = seen_flows.get(fkey)
            if prev is not None and prev[0] != split:
                raise ValueError(
                    f"{cid}: flow_id {fkey!r} overlaps split {prev[0]!r} ({prev[1]})"
                )
            seen_flows[fkey] = (split, cid)
    return {
        "captures_total": len(captures),
        "captures_with_lineage": lineage_declared,
        "lineage_verified_disjoint": lineage_declared == len(captures) and len(captures) > 0,
    }


def load_target_domain(manifest_path):
    """Load independently labeled dual-direction recordings with disjoint capture identities.

    Each capture declares its split, SHA-256 values, and half-open attack
    windows in one-second indices relative to the first captured packet. A
    capture can declare a separately recorded benign prefix with the same
    topology under preceding_benign. Those windows update the controller
    before the capture begins and are excluded from fitting and evaluation.
    """
    manifest_path = manifest_path.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    domain = manifest.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("target domain must have a name")
    class_names = manifest.get("classes")
    if not isinstance(class_names, list) or not class_names or set(class_names) - set(CLS_NAMES):
        raise ValueError("target domain must declare its protocol classes")
    classes = sorted({CLS_NAMES.index(name) for name in class_names})
    splits = {key: [] for key in ("train", "calibration", "test")}
    capture_ids, capture_hashes = set(), set()
    _validate_target_lineage(manifest["captures"])

    def replay_pair(capture_id, recording, testbed):
        paths = {}
        for direction in ("ingress", "egress"):
            ref = recording[direction]
            path = (manifest_path.parent / ref["path"]).resolve()
            if not path.is_relative_to(manifest_path.parent):
                raise ValueError(f"{capture_id}: path escapes target-domain manifest directory")
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if ref["sha256"] != digest:
                raise ValueError(f"{capture_id}: {direction} digest mismatch")
            if digest in capture_hashes:
                raise ValueError(f"{capture_id}: {direction} PCAP reused in another capture or warm-up")
            capture_hashes.add(digest)
            paths[direction] = path
        return PcapV3Extractor(**testbed).replay_timed_pair(paths["ingress"], paths["egress"])

    for capture in manifest["captures"]:
        capture_id = capture["id"]
        if not isinstance(capture_id, str) or not capture_id or capture_id in capture_ids:
            raise ValueError("duplicate or missing target-domain capture ID")
        capture_ids.add(capture_id)
        split = capture["split"]
        if split not in splits:
            raise ValueError(f"{capture_id}: invalid target-domain split")
        replay_config = capture.get("testbed", {})
        windows = replay_pair(capture_id, capture, replay_config)
        prefix = capture.get("preceding_benign")
        benign_windows = []
        if prefix is not None:
            benign_recording = replay_pair(f"{capture_id} preceding benign", prefix, replay_config)
            begin, end = prefix["windows"]
            if not (type(begin) is type(end) is int and 0 <= begin < end <= len(benign_recording)
                    and end - begin >= 3):
                raise ValueError(f"{capture_id}: invalid preceding benign window range")
            benign_windows = benign_recording[begin:end]
        warmup = capture["warmup_windows"]
        if type(warmup) is not int or not 0 <= warmup < len(windows) or warmup + len(benign_windows) < 3:
            raise ValueError(f"{capture_id}: insufficient labeled windows after warmup")
        attacks = capture["attack_windows"]
        if not isinstance(attacks, dict) or set(attacks) != set(class_names):
            raise ValueError(f"{capture_id}: declare attack windows for every selected class")
        for c in classes:
            active = set()
            for start, end in attacks[CLS_NAMES[c]]:
                if not (type(start) is type(end) is int and warmup <= start < end <= len(windows)):
                    raise ValueError(f"{capture_id}: invalid attack window range")
                active.update(range(start, end))
            prior = [(obs[c], 0, {"phase": "conditioning", "scenario": capture_id})
                     for _, _, obs in benign_windows]
            splits[split].append(prior + [
                (obs[c], int(index in active), {
                    "phase": "conditioning" if index < warmup else "eval",
                    "scenario": capture_id,
                })
                for index, (_, _, obs) in enumerate(windows)
            ])
    for split, episodes in splits.items():
        for c in classes:
            labels = {label for ep in episodes for obs, label, meta in ep
                      if obs.cls == c and obs.off_pkts >= 4 and meta["phase"] == "eval"}
            if labels != {0, 1}:
                raise ValueError(f"{split}/{CLS_NAMES[c]}: need benign and attack windows with packets")
    return domain, classes, {name: prepare_episodes(episodes) for name, episodes in splits.items()}


def retrain_target_domain(dataset_path, report_path):
    domain, classes, splits = load_target_domain(dataset_path)
    with tempfile.TemporaryDirectory(prefix="lapis-in-domain-") as directory:
        native = compile_host_lib(pathlib.Path(directory))
        # An independently held-out domain may support a single split. Allow
        # that calibration result in this offline arm and still reject constants.
        bundle = fit_bundle(native, splits["train"], splits["calibration"], 6, classes=classes,
                            minimum_tree_nodes=3)
        report = {
            "evaluation": "in_domain_retrained_offline",
            "domain": domain,
            "manifest_sha256": hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
            "model_bundle_sha256": bundle_hash(bundle),
            "minimum_tree_nodes": 3,
            "calibration": bundle["val_report"],
            "models": {name: bundle[name] for name in ENGINES},
            "test": {name: {"labels": [], "predictions": [], "scores": []} for name in ENGINES},
        }
        for name, engine in ENGINES.items():
            for c in classes:
                target = report["test"][name]
                score = make_scorer(engine, bundle[name][c], 6)
                native_cb = MacroCandidateScore(lambda p: score(tuple(p[:10])))
                native.macro_host_set_candidate(native_cb)
                try:
                    for episode in splits["test"][c]:
                        state = CMacroClsState()
                        for obs, label, meta in episode:
                            mode = native.macro_host_step(ctypes.byref(state), ctypes.byref(obs), engine)
                            if meta["phase"] == "eval":
                                target["labels"].append(int(label))
                                target["predictions"].append(int(mode == M_ATTACK))
                                target["scores"].append(int(state.diag.fused))
                finally:
                    native.macro_host_set_candidate(None)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-h", type=pathlib.Path, default=ROOT / "src/models/macro_models.h")
    parser.add_argument("--out-json", type=pathlib.Path, default=ROOT / "src/models/macro_models.json")
    parser.add_argument("--check", action="store_true", help="Verify the committed JSON and header without training")
    parser.add_argument("--verify-quantization", action="store_true", help="Verify the compiled export against Python")
    parser.add_argument("--offline-10f-ablation", action="store_true")
    parser.add_argument("--ablation-output", type=pathlib.Path,
                        default=ROOT / "ml/results/supervised_10f_vs_4f_ablation.json")
    parser.add_argument("--in-domain-manifest", type=pathlib.Path)
    parser.add_argument("--in-domain-report", type=pathlib.Path)
    args = parser.parse_args()
    if args.in_domain_manifest:
        if not args.in_domain_report or args.check or args.offline_10f_ablation:
            parser.error("--in-domain-manifest requires --in-domain-report and a separate invocation")
        return retrain_target_domain(args.in_domain_manifest, args.in_domain_report)
    if args.check:
        check_artifacts(args.out_h, args.out_json)
        return 0

    training = prepare_episodes(build_split_episodes("train", 1001))
    calibration = prepare_episodes(build_split_episodes("calibration", 2002))
    with tempfile.TemporaryDirectory(prefix="lapis-macro-train-") as directory:
        work = pathlib.Path(directory)
        native = compile_host_lib(work)
        payload = fit_bundle(native, training, calibration, 6)
        payload["anti_leakage"] = {
            "train_split": "build_split_episodes('train', seed_base=1001)",
            "validation_split": "build_split_episodes('calibration', seed_base=2002)",
            "excluded_from_fit": sorted(HELD_OUT_ATTACK_STRATA),
        }
        payload["sha256"] = bundle_hash(payload)
        if args.verify_quantization:
            export_dir = work / "export"
            export_dir.mkdir()
            verify_export(payload, calibration, export_dir)
        if args.offline_10f_ablation:
            full = fit_bundle(native, training, calibration, 0)
            holdout = prepare_episodes(build_split_episodes("holdout", 3003))
            evaluate_ablation(native, args.ablation_output, holdout, payload, full)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_h.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    args.out_h.write_text(render_c_header(payload), encoding="utf-8")
    print(f"[v4-train] Exported {args.out_h} and {args.out_json} (sha256={payload['sha256']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

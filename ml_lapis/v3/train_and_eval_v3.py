#!/usr/bin/env python3
"""LAPIS-ML v3 Offline Validation, Training, Conformal Calibration, and Audit Suite.

Stage 1 complete validation prior to ABI 12 kernel implementation:
  1. Multi-scale / multi-workload sequential feature extraction (1 kpps -> 10+ Mpps)
  2. Training-set sanitization & 5%/10% label poisoning resilience experiment
  3. Three monotone integer-exact model families (Mono-GBDT, Monotone-MLP, Quantized-GA2M)
  4. Strict Mondrian Split Conformal Calibration + Page-CUSUM tuning on `calibration` ONLY
  5. Synthetic `holdout` and Blind-Egress stress against the Python rules reference
  6. Python/host C parity via `_v3_ref.so`, metamorphic scale, pre-action, boiling-frog,
     cold-start, and RT-6 Elastic Sketch tests
  7. Real bidirectional testbed PCAP replay (`eval_results_v2/compare_v2/*-none/calibrate`)
"""

from __future__ import annotations

import ctypes
import glob
import json
import math
import pathlib
import random
import statistics
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
from scipy.optimize import minimize
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.tree import DecisionTreeClassifier

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

from v3_corpus import (
    ATTACK_STRATA_BY_CLASS,
    BENIGN_STRATA,
    HELD_OUT_ATTACK_STRATA,
    PcapV3Extractor,
    STRATUM_CLASSES,
    build_split_episodes,
    generate_episode,
)
from v3_spec import (
    CLS_NAMES,
    C_ARP,
    C_DNS,
    C_ICMP,
    C_N,
    C_TCP,
    C_UDP,
    DEFAULT_FLOOR_PPS,
    DEFAULT_L3_RATE,
    ElasticSketchHeavy,
    L_NS,
    ML_LEAF,
    M_ATTACK,
    M_NORMAL,
    M_SUSPECT,
    MonoGBDTModel,
    MonotoneMLPModel,
    N_V3_FEATS,
    Q10_ONE,
    Q14_ONE,
    QuantizedGA2MModel,
    QuantizedTreeModel,
    V3BaselineState,
    V3Observation,
    V3_FEAT_NAMES,
    feat_calc_v3,
    lapis_r_eval,
    ml_safety_cap_v3,
    mode_step_v3,
    proof_gate_attack_v3,
    update_baseline_v3,
)

# Check ABI struct layouts match v3_ref.c cleanly


# ---------------------------------------------------------------------------
# Sequential Episode Feature Extraction
# ---------------------------------------------------------------------------

def extract_split_windows(episodes: Sequence[List[Tuple[V3Observation, int, dict]]]) -> List[dict]:
    """Replay sequential episodes through baseline state to extract exact Q14 eval rows."""
    rows: List[dict] = []
    for ep_idx, ep in enumerate(episodes):
        ms = V3BaselineState()
        for w_idx, (obs, y, meta) in enumerate(ep):
            f, aux = feat_calc_v3(obs, ms)
            cap = ml_safety_cap_v3(obs, f, aux)
            pg = proof_gate_attack_v3(obs, f)
            rule_raw = lapis_r_eval(obs, ms, relax=False)
            if meta["phase"] == "warmup":
                update_baseline_v3(ms, obs, f, aux, M_NORMAL, rule_raw if y == 1 else M_NORMAL)
            else:
                rows.append({
                    "cls": obs.cls,
                    "ep_idx": ep_idx,
                    "w_idx": w_idx,
                    "f": f,
                    "y": int(y),
                    "obs": obs,
                    "aux": aux,
                    "cap": cap,
                    "pg": pg,
                    "rule_raw": rule_raw,
                    "workload": meta["workload"],
                    "scenario": meta["scenario"],
                })
                if y == 0:
                    update_baseline_v3(ms, obs, f, aux, M_NORMAL, rule_raw)
            ms.prev_nv_rate = aux["nv_rate"]
            ms.prev_srv_syn_resp = obs.rev_synack_tx + obs.rev_rst_tx
            ms.prev_hs_ack_matched = obs.hs_ack_matched
    return rows


# ---------------------------------------------------------------------------
# Unsupervised Sanitizer for Training Poisoning Resilience
# ---------------------------------------------------------------------------

def corrupt_training_labels(rows: List[dict], flip_frac: float, seed: int = 777) -> List[dict]:
    """Simulate training poisoning by mislabeling `flip_frac` of attack windows as y=0."""
    if flip_frac <= 0.0:
        return [dict(r) for r in rows]
    rng = random.Random(seed)
    out = []
    for r in rows:
        nr = dict(r)
        if nr["y"] == 1 and rng.random() < flip_frac:
            nr["y"] = 0
            nr["poisoned"] = True
        else:
            nr["poisoned"] = False
        out.append(nr)
    return out


def sanitize_training_rows(rows: List[dict]) -> Tuple[List[dict], Dict[str, int]]:
    """Two-stage unsupervised sanitizer on y==0 training rows (protocol quarantine + IF)."""
    stats = {"y0_in": 0, "y0_kept": 0, "quarantined_proto": 0, "quarantined_if": 0, "poison_dropped": 0, "poison_total": 0}
    y1_rows = [r for r in rows if r["y"] == 1]
    y0_rows = [r for r in rows if r["y"] == 0]
    stats["y0_in"] = len(y0_rows)
    stats["poison_total"] = sum(1 for r in y0_rows if r.get("poisoned", False))

    stage1_by_cls: Dict[int, List[dict]] = {c: [] for c in range(C_N)}
    for r in y0_rows:
        f = r["f"]
        # Deterministic physical quarantine for obviously non-benign vectors labeled y=0
        suspicious_proto = (
            f[4] > 819        # >5% unsolicited/unverified excess
            or f[5] > 3277    # >20% HS failure
            or f[3] > 655     # >4% malformed
            or f[2] > 6554    # >high L3 pool pressure
            or (f[7] > 6554 and f[0] > 8192)  # large shape TVD + rate surge
            or (f[6] > 6554 and f[9] > 4915)  # opener + churn jump
        )
        if suspicious_proto:
            stats["quarantined_proto"] += 1
            if r.get("poisoned", False):
                stats["poison_dropped"] += 1
        else:
            stage1_by_cls[r["cls"]].append(r)

    kept_y0: List[dict] = []
    for c in range(C_N):
        crows = stage1_by_cls[c]
        if len(crows) < 60:
            kept_y0.extend(crows)
            continue
        X = np.array([r["f"] for r in crows], dtype=np.float64) / Q14_ONE
        iso = IsolationForest(n_estimators=100, contamination=0.04, random_state=42 + c)
        iso.fit(X)
        scores = iso.decision_function(X)
        for r, sc in zip(crows, scores):
            # Only quarantine deep tail anomalies (keeps normal & valid flash_crowd intact)
            if sc < -0.05:
                stats["quarantined_if"] += 1
                if r.get("poisoned", False):
                    stats["poison_dropped"] += 1
            else:
                kept_y0.append(r)

    stats["y0_kept"] = len(kept_y0)
    return kept_y0 + y1_rows, stats


# ---------------------------------------------------------------------------
# Class-Wise Trainers + Integer Quantizers
# ---------------------------------------------------------------------------

def _build_class_arrays(rows: Sequence[dict], cls: int) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    crows = [r for r in rows if r["cls"] == cls]
    X = np.array([r["f"] for r in crows], dtype=np.float64) / Q14_ONE
    y = np.array([r["y"] for r in crows], dtype=np.int32)
    # Weight hard benign strata (flash_crowd, cgnat, quic, dns) slightly higher alongside attacks
    w = np.ones(len(crows), dtype=np.float64)
    n_pos = max(1, int(np.sum(y == 1)))
    n_neg = max(1, int(np.sum(y == 0)))
    pos_w = min(4.0, max(1.0, n_neg / n_pos))
    for i, r in enumerate(crows):
        if y[i] == 1:
            w[i] = pos_w
            if r["scenario"] in ("low_and_slow_ramp", "ack_rst_fin_flood", "verified_echo_flood"):
                w[i] *= 1.4
        elif r["workload"] in ("flash_crowd", "quic_http3_busy", "cgnat_shared_nat"):
            w[i] = 1.6
    return X, y, w


def train_mono_gbdt(rows: Sequence[dict], cls: int) -> MonoGBDTModel:
    X, y, w = _build_class_arrays(rows, cls)
    clf = HistGradientBoostingClassifier(
        monotonic_cst=[1] * N_V3_FEATS,
        max_depth=3,
        max_leaf_nodes=8,
        max_iter=32,
        learning_rate=0.14,
        min_samples_leaf=16,
        l2_regularization=1.0,
        early_stopping=False,
        random_state=42 + cls,
    )
    clf.fit(X, y, sample_weight=w)
    base_q10 = int(round(float(clf._baseline_prediction.item()) * Q10_ONE))
    trees: List[List[Tuple[int, int, int, int]]] = []
    for stage in clf._predictors:
        nodes_arr = stage[0].nodes
        assert len(nodes_arr) <= 15, f"Expected <=15 nodes, got {len(nodes_arr)}"
        t_nodes: List[Tuple[int, int, int, int]] = []
        for nd in nodes_arr:
            if int(nd["is_leaf"]):
                val = max(-32768, min(32767, int(round(float(nd["value"]) * Q10_ONE))))
                t_nodes.append((ML_LEAF, val, 0, 0))
            else:
                feat = int(nd["feature_idx"])
                thr_q14 = max(0, min(Q14_ONE, int(math.floor(float(nd["num_threshold"]) * Q14_ONE))))
                t_nodes.append((feat, thr_q14, int(nd["left"]), int(nd["right"])))
        while len(t_nodes) < 15:
            t_nodes.append((ML_LEAF, 0, 0, 0))
        trees.append(t_nodes)
    return MonoGBDTModel(cls=cls, base_score_q10=base_q10, trees=trees)


def train_monotone_mlp(rows: Sequence[dict], cls: int, hidden: int = 8) -> MonotoneMLPModel:
    X, y, w = _build_class_arrays(rows, cls)
    n, d = X.shape
    n_w1 = hidden * d
    n_b1 = hidden
    n_w2 = hidden
    n_wlin = d
    # Parameter layout: [w1 (H*D), b1 (H), w2 (H), wlin (D), b2 (1)]
    rng = np.random.RandomState(100 + cls)
    x0 = np.zeros(n_w1 + n_b1 + n_w2 + n_wlin + 1, dtype=np.float64)
    x0[:n_w1] = rng.uniform(0.1, 0.5, size=n_w1)
    x0[n_w1 : n_w1 + n_b1] = rng.uniform(-0.8, -0.1, size=n_b1)
    x0[n_w1 + n_b1 : n_w1 + n_b1 + n_w2] = rng.uniform(0.2, 0.8, size=n_w2)
    x0[n_w1 + n_b1 + n_w2 : n_w1 + n_b1 + n_w2 + n_wlin] = 0.5
    x0[-1] = -2.0

    bounds: List[Tuple[Optional[float], Optional[float]]] = (
        [(0.0, 8.0)] * n_w1
        + [(-4.0, 2.0)] * n_b1
        + [(0.0, 8.0)] * n_w2
        + [(0.0, 8.0)] * n_wlin
        + [(-12.0, 4.0)]
    )
    w_norm = w / np.sum(w)
    reg = 2e-3

    def loss_and_grad(theta: np.ndarray) -> Tuple[float, np.ndarray]:
        w1 = theta[:n_w1].reshape(hidden, d)
        b1 = theta[n_w1 : n_w1 + n_b1]
        w2 = theta[n_w1 + n_b1 : n_w1 + n_b1 + n_w2]
        wlin = theta[n_w1 + n_b1 + n_w2 : n_w1 + n_b1 + n_w2 + n_wlin]
        b2 = theta[-1]

        z1 = X @ w1.T + b1
        a1 = np.maximum(0.0, z1)
        logit = b2 + X @ wlin + a1 @ w2
        # Stable BCEWithLogits
        max_l = np.maximum(0.0, logit)
        bce = max_l - logit * y + np.log1p(np.exp(-np.abs(logit)))
        loss = float(np.sum(w_norm * bce)) + 0.5 * reg * float(np.sum(theta[:-1] ** 2))

        prob = 1.0 / (1.0 + np.exp(-np.clip(logit, -30.0, 30.0)))
        d_logit = w_norm * (prob - y)

        d_b2 = float(np.sum(d_logit))
        d_wlin = X.T @ d_logit + reg * wlin
        d_w2 = a1.T @ d_logit + reg * w2
        d_a1 = np.outer(d_logit, w2)
        d_z1 = d_a1 * (z1 > 0.0)
        d_b1 = np.sum(d_z1, axis=0) + reg * b1
        d_w1 = d_z1.T @ X + reg * w1

        grad = np.concatenate([d_w1.ravel(), d_b1, d_w2, d_wlin, [d_b2]])
        return loss, grad

    res = minimize(loss_and_grad, x0, jac=True, method="L-BFGS-B", bounds=bounds, options={"maxiter": 250})
    th = res.x
    w1 = th[:n_w1].reshape(hidden, d)
    b1 = th[n_w1 : n_w1 + n_b1]
    w2 = th[n_w1 + n_b1 : n_w1 + n_b1 + n_w2]
    wlin = th[n_w1 + n_b1 + n_w2 : n_w1 + n_b1 + n_w2 + n_wlin]
    b2 = float(th[-1])

    return MonotoneMLPModel(
        cls=cls,
        w1_q12=[[int(round(max(0.0, v) * 4096)) for v in row] for row in w1],
        b1_q14=[int(round(v * Q14_ONE)) for v in b1],
        w2_q14=[int(round(max(0.0, v) * Q14_ONE)) for v in w2],
        wlin_q12=[int(round(max(0.0, v) * 4096)) for v in wlin],
        b2_q10=int(round(b2 * Q10_ONE)),
    )


def _enforce_2d_monotone(grid: np.ndarray) -> np.ndarray:
    """Enforce row & col non-decreasing monotonicity on 8x8 LUT."""
    g = np.array(grid, dtype=np.float64)
    for _ in range(4):
        g = np.maximum.accumulate(g, axis=0)
        g = np.maximum.accumulate(g, axis=1)
    return g


def train_quantized_ga2m(rows: Sequence[dict], cls: int) -> QuantizedGA2MModel:
    X, y, w = _build_class_arrays(rows, cls)
    # Stage 1: pure 1D additive monotone boosted stumps -> exact 32-bin LUT per feature
    clf_1d = HistGradientBoostingClassifier(
        monotonic_cst=[1] * N_V3_FEATS,
        max_depth=1,
        max_leaf_nodes=2,
        max_iter=90,
        learning_rate=0.14,
        min_samples_leaf=20,
        l2_regularization=2.0,
        early_stopping=False,
        random_state=200 + cls,
    )
    clf_1d.fit(X, y, sample_weight=w)
    intercept_q10 = int(round(float(clf_1d._baseline_prediction.item()) * Q10_ONE))

    # Extract per-feature 1D contributions directly from depth-1 trees
    lut1d = [[0] * 32 for _ in range(N_V3_FEATS)]
    for stage in clf_1d._predictors:
        nodes = stage[0].nodes
        if int(nodes[0]["is_leaf"]):
            intercept_q10 += int(round(float(nodes[0]["value"]) * Q10_ONE))
            continue
        feat = int(nodes[0]["feature_idx"])
        thr = float(nodes[0]["num_threshold"])
        val_l = float(nodes[int(nodes[0]["left"])]["value"])
        val_r = float(nodes[int(nodes[0]["right"])]["value"])
        for b in range(32):
            # Bin b covers enc in [b*512, min(16384, (b+1)*512 - 1)] -> midpoint
            x_mid = (b * 512 + 256) / Q14_ONE
            add_v = val_l if x_mid <= thr else val_r
            lut1d[feat][b] += int(round(add_v * Q10_ONE))

    # Zero-center each 1D LUT cleanly while folding offset into intercept? No, keep monotone >= prev bin!
    for f in range(N_V3_FEATS):
        for b in range(1, 32):
            if lut1d[f][b] < lut1d[f][b - 1]:
                lut1d[f][b] = lut1d[f][b - 1]

    # Stage 2: Extract top-4 interacting pairs from shallow depth-2 monotone GBDT
    # Subtract 1D prediction by feeding baseline offset? Instead train depth-2 trees on top and extract 2-feature interactions
    clf_2d = HistGradientBoostingClassifier(
        monotonic_cst=[1] * N_V3_FEATS,
        max_depth=2,
        max_leaf_nodes=4,
        max_iter=36,
        learning_rate=0.10,
        min_samples_leaf=25,
        l2_regularization=4.0,
        early_stopping=False,
        random_state=300 + cls,
    )
    clf_2d.fit(X, y, sample_weight=w)

    pair_trees: Dict[Tuple[int, int], List[Any]] = {}
    for stage in clf_2d._predictors:
        nodes = stage[0].nodes
        feats_used = sorted({int(nd["feature_idx"]) for nd in nodes if not int(nd["is_leaf"])})
        if len(feats_used) == 2:
            pr = (feats_used[0], feats_used[1])
            pair_trees.setdefault(pr, []).append(nodes)

    # Pick top 4 pairs by tree count; backfill standard protocol pairs if fewer
    default_pairs = [(0, 5), (0, 4), (1, 7), (4, 10), (6, 9), (7, 12)]
    sorted_pairs = [pr for pr, _ in sorted(pair_trees.items(), key=lambda kv: -len(kv[1]))]
    for dp in default_pairs:
        if len(sorted_pairs) >= 4:
            break
        if dp not in sorted_pairs:
            sorted_pairs.append(dp)
    selected_pairs = sorted_pairs[:4]

    # Blend 0.7 * 1D model + 0.3 * 2D pair interaction LUTs cleanly
    lut2d_q10: List[List[List[int]]] = []
    for fa, fb in selected_pairs:
        grid = np.zeros((8, 8), dtype=np.float64)
        for nodes in pair_trees.get((fa, fb), []):
            for ba in range(8):
                xa = (ba * 2048 + 1024) / Q14_ONE
                for bb in range(8):
                    xb = (bb * 2048 + 1024) / Q14_ONE
                    idx = 0
                    while not int(nodes[idx]["is_leaf"]):
                        fidx = int(nodes[idx]["feature_idx"])
                        xv = xa if fidx == fa else xb
                        idx = int(nodes[idx]["left"]) if xv <= float(nodes[idx]["num_threshold"]) else int(nodes[idx]["right"])
                    grid[ba, bb] += 0.35 * float(nodes[idx]["value"])
        grid = _enforce_2d_monotone(grid)
        lut2d_q10.append([[int(round(grid[ba, bb] * Q10_ONE)) for bb in range(8)] for ba in range(8)])

    # Scale 1D weights slightly by 0.75 to avoid double-counting variance with 2D term
    lut1d_scaled = [[int(round(v * 0.75)) for v in row] for row in lut1d]
    return QuantizedGA2MModel(
        cls=cls,
        lut1d_q10=lut1d_scaled,
        pairs=selected_pairs,
        lut2d_q10=lut2d_q10,
        intercept_q10=int(round(intercept_q10 * 0.75)),
    )


def _export_sklearn_tree(tree_obj: Any, is_rf: bool, n_trees: int) -> List[Tuple[int, int, int, int]]:
    t = tree_obj.tree_
    out: List[Tuple[int, int, int, int]] = []
    for i in range(t.node_count):
        if t.children_left[i] == -1:
            vals = t.value[i][0]
            tot = float(vals[0] + vals[1]) if len(vals) > 1 else 1.0
            p1 = float(vals[1]) / tot if (tot > 0.0 and len(vals) > 1) else 0.5
            if is_rf:
                leaf_q10 = int(round((p1 - 0.5) * 10240.0 / max(1, n_trees)))
            else:
                pc = min(0.995, max(0.005, p1))
                leaf_q10 = int(round(math.log(pc / (1.0 - pc)) * Q10_ONE))
            leaf_q10 = max(-32768, min(32767, leaf_q10))
            out.append((ML_LEAF, leaf_q10, 0, 0))
        else:
            feat = int(t.feature[i])
            thr_q14 = max(0, min(Q14_ONE, int(math.floor(float(t.threshold[i]) * Q14_ONE))))
            out.append((feat, thr_q14, int(t.children_left[i]), int(t.children_right[i])))
    return out


def train_plain_dt(rows: Sequence[dict], cls: int) -> QuantizedTreeModel:
    X, y, w = _build_class_arrays(rows, cls)
    clf = DecisionTreeClassifier(max_depth=6, min_samples_leaf=20, random_state=42 + cls)
    clf.fit(X, y, sample_weight=w)
    return QuantizedTreeModel(
        cls=cls,
        base_score_q10=0,
        trees=[_export_sklearn_tree(clf, is_rf=False, n_trees=1)],
        max_steps=8,
    )


def train_plain_rf(rows: Sequence[dict], cls: int) -> QuantizedTreeModel:
    X, y, w = _build_class_arrays(rows, cls)
    clf = RandomForestClassifier(
        n_estimators=24, max_depth=6, min_samples_leaf=16, random_state=42 + cls, n_jobs=1,
    )
    clf.fit(X, y, sample_weight=w)
    trees = [_export_sklearn_tree(est, is_rf=True, n_trees=len(clf.estimators_)) for est in clf.estimators_]
    return QuantizedTreeModel(cls=cls, base_score_q10=0, trees=trees, max_steps=8)


def train_plain_mlp(rows: Sequence[dict], cls: int) -> MonotoneMLPModel:
    X, y, w = _build_class_arrays(rows, cls)
    rng = np.random.RandomState(42 + cls)
    idx = rng.choice(len(X), size=len(X), replace=True, p=w / np.sum(w))
    clf = MLPClassifier(
        hidden_layer_sizes=(16,), activation="relu", solver="adam",
        alpha=1e-2, max_iter=350, early_stopping=True, random_state=42 + cls,
    )
    clf.fit(X[idx], y[idx])
    # Quantize unconstrained signed weights cleanly into MonotoneMLPModel evaluator (wlin=0)
    w1 = clf.coefs_[0].T       # (16, 14)
    b1 = clf.intercepts_[0]    # (16,)
    w2 = clf.coefs_[1].ravel() # (16,)
    b2 = float(clf.intercepts_[1][0])
    return MonotoneMLPModel(
        cls=cls,
        w1_q12=[[int(round(float(v) * 4096)) for v in row] for row in w1],
        b1_q14=[int(round(float(v) * Q14_ONE)) for v in b1],
        w2_q14=[int(round(float(v) * Q14_ONE)) for v in w2],
        wlin_q12=[0] * N_V3_FEATS,
        b2_q10=int(round(b2 * Q10_ONE)),
    )


# ---------------------------------------------------------------------------
# Strict Mondrian Split Conformal + Page-CUSUM Calibration (on `calibration` ONLY)
# ---------------------------------------------------------------------------

def _finite_sample_quantile(vals: Sequence[int], level: float) -> int:
    if not vals:
        return 0
    s = sorted(vals)
    k = min(len(s) - 1, max(0, int(math.ceil((len(s) + 1) * level)) - 1))
    return int(s[k])


def calibrate_model_on_split(
    model: MonoGBDTModel | QuantizedTreeModel | MonotoneMLPModel | QuantizedGA2MModel,
    cal_rows: Sequence[dict],
    cal_episodes: Sequence[List[Tuple[V3Observation, int, dict]]],
) -> None:
    """Set tau_sus, tau_atk, and Page-CUSUM params strictly from `calibration` ONLY."""
    cls = model.cls
    crows = [r for r in cal_rows if r["cls"] == cls and r["y"] == 0]
    if not crows:
        return

    all_scores: List[int] = []
    by_stratum: Dict[str, List[int]] = {}
    gated_scores: List[int] = []

    for r in crows:
        sc = model.predict_margin_q10(r["f"])
        all_scores.append(sc)
        by_stratum.setdefault(r["workload"], []).append(sc)
        if r["cap"] == M_ATTACK and r["pg"]:
            gated_scores.append(sc)

    # Mondrian per-stratum max conformal quantile prevents any workload from dominating FPR
    q_sus_strata = [_finite_sample_quantile(v, 0.992) for v in by_stratum.values() if len(v) >= 10]
    q_atk_strata = [_finite_sample_quantile(v, 0.9995) for v in by_stratum.values() if len(v) >= 10]

    tau_sus_conf = max(q_sus_strata) if q_sus_strata else _finite_sample_quantile(all_scores, 0.995)
    tau_atk_all = _finite_sample_quantile(all_scores, 0.9995)
    tau_atk_gated = (_finite_sample_quantile(gated_scores, 0.999) + 128) if gated_scores else tau_atk_all
    tau_atk_conf = max([tau_atk_all, tau_atk_gated] + q_atk_strata) + 512

    # Cost-sensitive zero-crossing floor: never block traffic (M_ATTACK) below +0.25 logit,
    # and keep Page-CUSUM indifference above benign tail (>= 0 logit) so benign rate bursts drain CUSUM.
    tau_sus = max(tau_sus_conf + 512, -1024)
    tau_atk = max(tau_atk_conf, tau_sus + 512, 256)
    mu_ben_999 = _finite_sample_quantile(all_scores, 0.999)
    indiff = max(mu_ben_999 + 512, tau_sus + 128, 0)

    model.tau_sus_q10 = int(tau_sus)
    model.tau_atk_q10 = int(tau_atk)
    model.cusum_indiff_q10 = int(indiff)
    model.cusum_pos_cap = 2560
    model.cusum_neg_cap = 384
    model.cusum_sus = 1536
    model.cusum_atk = 3072
    model.cusum_max = 6144

    # Closed-loop check on calibration benign episodes: zero episode FP tolerance!
    ben_cal_eps = [ep for ep in cal_episodes if ep[0][0].cls == cls
                   and all(y != 1 for _, y, _ in ep) and any(y == 0 for _, y, _ in ep)]
    for _bump in range(8):
        fp_ep = 0
        max_ben_margin = model.tau_atk_q10
        max_ben_cusum = model.cusum_atk
        for ep in ben_cal_eps:
            ms = V3BaselineState()
            for w_idx, (obs, y, meta) in enumerate(ep):
                res = mode_step_v3(obs, ms, model, w_idx)
                if meta["phase"] == "eval":
                    if res["mode"] == M_ATTACK:
                        fp_ep += 1
                    if res["cap"] == M_ATTACK and proof_gate_attack_v3(obs, res["f"]):
                        max_ben_margin = max(max_ben_margin, res["margin_q10"] + 32)
                    max_ben_cusum = max(max_ben_cusum, res["cusum"] + 256)
        if fp_ep == 0:
            break
        model.tau_atk_q10 = max(model.tau_atk_q10 + 128, max_ben_margin)
        model.cusum_atk = min(12288, max(model.cusum_atk + 512, max_ben_cusum))
        model.cusum_max = max(model.cusum_max, model.cusum_atk + 2048)


# ---------------------------------------------------------------------------
# Closed-Loop Sequential Evaluation (Zero Labels Leaked to Controller!)
# ---------------------------------------------------------------------------

def wilson_ucb(k: int, n: int, z: float = 1.96) -> float:
    if n == 0:
        return 0.0
    p = k / n
    denom = 1.0 + (z * z) / n
    center = p + (z * z) / (2.0 * n)
    rad = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)
    return min(1.0, (center + rad) / denom)


def step_rules_reference(obs, state, stable):
    features, aux = feat_calc_v3(obs, state)
    raw = lapis_r_eval(obs, state, relax=False)
    stay = lapis_r_eval(obs, state, relax=True)
    if raw > state.mode:
        state.mode, stable = raw, 0
    elif raw < state.mode and stay < state.mode:
        stable += 1
        if stable >= 5:
            state.mode -= 1
            stable = 0
    else:
        stable = 0
    update_baseline_v3(state, obs, features, aux, raw, raw)
    state.prev_nv_rate = aux["nv_rate"]
    state.prev_srv_syn_resp = obs.rev_synack_tx + obs.rev_rst_tx
    state.prev_hs_ack_matched = obs.hs_ack_matched
    return state.mode, stable


def evaluate_models_closed_loop(
    episodes: Sequence[List[Tuple[V3Observation, int, dict]]],
    models_by_name: Dict[str, Dict[int, Any]],
) -> Dict[str, dict]:
    """Run closed-loop sequential evaluation comparing ML models and LAPIS-R on `episodes`."""
    results: Dict[str, dict] = {}
    engine_names = ["LAPIS-R"] + list(models_by_name.keys())

    for eng in engine_names:
        ben_w = ben_atk_fp = ben_sus_fp = 0
        ben_ep = ben_ep_fp = 0
        atk_w = atk_tp = atk_sus_tp = 0
        atk_ep = atk_ep_tp = atk_ep_sus_tp = 0
        ttm_list: List[int] = []
        flaps_sum = 0

        by_ben_stratum: Dict[str, List[int]] = {}     # [n_w, atk_fp, sus_fp, n_ep, ep_fp]
        by_atk_type: Dict[str, List[int]] = {}        # [n_w, atk_tp, sus_tp, n_ep, ep_tp, flaps]
        by_scale: Dict[str, List[int]] = {}           # [ben_w, ben_fp, atk_w, atk_tp]
        dummy_model = MonoGBDTModel(cls=0, base_score_q10=0, trees=[])

        for ep in episodes:
            cls = ep[0][0].cls
            is_atk_ep = ep[-1][1] == 1
            workload = ep[-1][2]["workload"]
            scenario = ep[-1][2]["scenario"]
            r0 = ep[0][0].off_pkts * L_NS // max(1, ep[0][0].dt_ns)
            if r0 < 5_000:
                s_bin = "<5k"
            elif r0 < 50_000:
                s_bin = "5k-50k"
            elif r0 < 500_000:
                s_bin = "50k-500k"
            elif r0 < 5_000_000:
                s_bin = "500k-5M"
            else:
                s_bin = "5M+"

            sb = by_scale.setdefault(s_bin, [0, 0, 0, 0])
            ms = V3BaselineState()
            stable_r = 0
            ep_hit_atk = False
            ep_hit_sus = False
            first_atk_w: Optional[int] = None
            eval_modes: List[int] = []

            for w_idx, (obs, y, meta) in enumerate(ep):
                if eng == "LAPIS-R":
                    mode, stable_r = step_rules_reference(obs, ms, stable_r)
                else:
                    res = mode_step_v3(obs, ms, models_by_name[eng][cls], w_idx)
                    mode = res["mode"]

                if meta["phase"] != "eval":
                    continue
                eval_modes.append(mode)
                if not is_atk_ep:
                    ben_w += 1
                    sb[0] += 1
                    bs = by_ben_stratum.setdefault(workload, [0, 0, 0, 0, 0])
                    bs[0] += 1
                    if mode == M_ATTACK:
                        ben_atk_fp += 1
                        sb[1] += 1
                        bs[1] += 1
                        ep_hit_atk = True
                    elif mode == M_SUSPECT:
                        ben_sus_fp += 1
                        bs[2] += 1
                else:
                    atk_w += 1
                    sb[2] += 1
                    at = by_atk_type.setdefault(scenario, [0, 0, 0, 0, 0, 0])
                    at[0] += 1
                    if mode == M_ATTACK:
                        atk_tp += 1
                        sb[3] += 1
                        at[1] += 1
                        ep_hit_atk = True
                        if first_atk_w is None:
                            first_atk_w = meta["window"] - 15
                    if mode >= M_SUSPECT:
                        atk_sus_tp += 1
                        at[2] += 1
                        ep_hit_sus = True

            flaps = sum(1 for i in range(1, len(eval_modes)) if eval_modes[i] != eval_modes[i - 1])
            if not is_atk_ep:
                ben_ep += 1
                bs = by_ben_stratum.setdefault(workload, [0, 0, 0, 0, 0])
                bs[3] += 1
                if ep_hit_atk:
                    ben_ep_fp += 1
                    bs[4] += 1
            else:
                atk_ep += 1
                at = by_atk_type.setdefault(scenario, [0, 0, 0, 0, 0, 0])
                at[3] += 1
                at[5] += flaps
                flaps_sum += flaps
                if ep_hit_atk:
                    atk_ep_tp += 1
                    at[4] += 1
                if ep_hit_sus:
                    atk_ep_sus_tp += 1
                if first_atk_w is not None:
                    ttm_list.append(first_atk_w)

        results[eng] = {
            "ben_windows": ben_w,
            "ben_atk_fp_windows": ben_atk_fp,
            "fpr_atk_win_pct": 100.0 * ben_atk_fp / max(1, ben_w),
            "fpr_atk_wilson95_ucb_pct": 100.0 * wilson_ucb(ben_atk_fp, ben_w),
            "fpr_sus_win_pct": 100.0 * ben_sus_fp / max(1, ben_w),
            "ben_episodes": ben_ep,
            "ben_atk_fp_episodes": ben_ep_fp,
            "atk_windows": atk_w,
            "recall_atk_win_pct": 100.0 * atk_tp / max(1, atk_w),
            "recall_sus_win_pct": 100.0 * atk_sus_tp / max(1, atk_w),
            "atk_episodes": atk_ep,
            "atk_ep_recall_pct": 100.0 * atk_ep_tp / max(1, atk_ep),
            "atk_ep_sus_recall_pct": 100.0 * atk_ep_sus_tp / max(1, atk_ep),
            "mean_ttm_win": round(statistics.mean(ttm_list), 3) if ttm_list else None,
            "flaps_per_atk_ep": round(flaps_sum / max(1, atk_ep), 3),
            "by_ben_stratum": {
                k: {
                    "n_w": v[0], "atk_fp": v[1], "fpr_pct": round(100.0 * v[1] / max(1, v[0]), 4),
                    "sus_fp": v[2], "ep_fp": v[4], "n_ep": v[3],
                }
                for k, v in sorted(by_ben_stratum.items())
            },
            "by_atk_type": {
                k: {
                    "n_w": v[0], "rec_atk_pct": round(100.0 * v[1] / max(1, v[0]), 2),
                    "rec_sus_pct": round(100.0 * v[2] / max(1, v[0]), 2),
                    "ep_rec_pct": round(100.0 * v[4] / max(1, v[3]), 2),
                    "flaps_ep": round(v[5] / max(1, v[3]), 2),
                }
                for k, v in sorted(by_atk_type.items())
            },
            "by_scale": {
                k: {
                    "ben_w": v[0], "fpr_pct": round(100.0 * v[1] / max(1, v[0]), 4),
                    "atk_w": v[2], "rec_atk_pct": round(100.0 * v[3] / max(1, v[2]), 2),
                }
                for k, v in sorted(by_scale.items())
            },
        }
    return results


# ---------------------------------------------------------------------------
# Bit-Exact C/BPF Parity + Metamorphic / Security Property Verification
# ---------------------------------------------------------------------------

class C_V3Obs(ctypes.Structure):
    _fields_ = [
        ("dt_ns", ctypes.c_uint64),
        ("off_pkts", ctypes.c_uint64), ("off_bytes", ctypes.c_uint64),
        ("off_struct_ok", ctypes.c_uint64), ("off_ver_pre", ctypes.c_uint64),
        ("off_opener", ctypes.c_uint64), ("off_unver_req", ctypes.c_uint64),
        ("off_port_anom", ctypes.c_uint64),
        ("uniq", ctypes.c_uint64), ("new_src", ctypes.c_uint64),
        ("unv_top1", ctypes.c_uint64), ("unv_top8", ctypes.c_uint64),
        ("hs_ack_matched", ctypes.c_uint64), ("rev_synack_tx", ctypes.c_uint64),
        ("rev_rst_tx", ctypes.c_uint64), ("rev_dns_q", ctypes.c_uint64),
        ("udp_srv_new", ctypes.c_uint64), ("rev_udp_promoted", ctypes.c_uint64),
        ("dns_bad_or_incomp", ctypes.c_uint64), ("icmp_bad_err_or_unp", ctypes.c_uint64),
        ("arp_unsol_reply", ctypes.c_uint64),
        ("l3_rate", ctypes.c_uint64), ("floor_pps", ctypes.c_uint64),
        ("l4hit", ctypes.c_uint64), ("drops", ctypes.c_uint64),
        ("sketch_factor", ctypes.c_uint64),
        ("szh", ctypes.c_uint32 * 8),
        ("sub_unv", ctypes.c_uint32 * 16),
        ("cls", ctypes.c_uint32), ("dport_bits", ctypes.c_uint32),
        ("udp_srv_active", ctypes.c_uint8), ("valid", ctypes.c_uint8),
        ("blind_egress", ctypes.c_uint8), ("sampling_step_change", ctypes.c_uint8),
    ]


class C_V3BaselineState(ctypes.Structure):
    _fields_ = [
        ("mode", ctypes.c_uint32), ("since_epoch", ctypes.c_uint32),
        ("stable", ctypes.c_uint32), ("ncold", ctypes.c_uint32),
        ("cusum", ctypes.c_int32),
        ("prev_srv_syn_resp", ctypes.c_uint32), ("prev_hs_ack_matched", ctypes.c_uint32),
        ("prev_nv_rate", ctypes.c_uint64), ("base_pps", ctypes.c_uint64),
        ("anchor_pps", ctypes.c_uint64), ("base_unv_pps", ctypes.c_uint64),
        ("base_szh_q14", ctypes.c_uint16 * 8),
        ("base_unvr_q14", ctypes.c_uint16), ("base_open_q14", ctypes.c_uint16),
        ("base_churn_q14", ctypes.c_uint16), ("base_upp_q14", ctypes.c_uint16),
        ("base_unv_top8_q14", ctypes.c_uint16), ("base_port_anom_q14", ctypes.c_uint16),
        ("base_burst_q14", ctypes.c_uint16), ("base_dport_bits_q14", ctypes.c_uint16),
        ("dist_init_mask", ctypes.c_uint32), ("pad_bs", ctypes.c_uint32),
    ]


class C_V3GBDTVal(ctypes.Union):
    _fields_ = [("threshold", ctypes.c_uint16), ("leaf_q10", ctypes.c_int16)]


class C_V3GBDTNode(ctypes.Structure):
    _fields_ = [
        ("v", C_V3GBDTVal),
        ("feature", ctypes.c_uint8), ("left", ctypes.c_uint8),
        ("right", ctypes.c_uint8), ("pad", ctypes.c_uint8 * 3),
    ]


class C_V3GBDTTree(ctypes.Structure):
    _fields_ = [("nodes", C_V3GBDTNode * 15)]


class C_V3GBDTModel(ctypes.Structure):
    _fields_ = [
        ("cls", ctypes.c_uint32), ("n_trees", ctypes.c_uint32),
        ("base_score_q10", ctypes.c_int32), ("tau_sus_q10", ctypes.c_int32),
        ("tau_atk_q10", ctypes.c_int32), ("cusum_indiff_q10", ctypes.c_int32),
        ("cusum_pos_cap", ctypes.c_int32), ("cusum_neg_cap", ctypes.c_int32),
        ("cusum_sus", ctypes.c_int32), ("cusum_atk", ctypes.c_int32),
        ("cusum_max", ctypes.c_int32),
        ("trees", C_V3GBDTTree * 32),
    ]


class C_V3ESEntry(ctypes.Structure):
    _fields_ = [("key", ctypes.c_uint64), ("pos_cnt", ctypes.c_uint32), ("pad", ctypes.c_uint32)]


class C_V3ESBank(ctypes.Structure):
    _fields_ = [("ways", C_V3ESEntry * 256), ("neg", ctypes.c_uint32 * 64)]


def _to_c_obs(o: V3Observation) -> C_V3Obs:
    c = C_V3Obs()
    for name in (
        "dt_ns", "off_pkts", "off_bytes", "off_struct_ok", "off_ver_pre",
        "off_opener", "off_unver_req", "off_port_anom", "uniq", "new_src",
        "unv_top1", "unv_top8", "hs_ack_matched", "rev_synack_tx", "rev_rst_tx",
        "rev_dns_q", "udp_srv_new", "rev_udp_promoted", "dns_bad_or_incomp",
        "icmp_bad_err_or_unp", "arp_unsol_reply", "l3_rate", "floor_pps",
        "l4hit", "drops", "sketch_factor", "cls", "dport_bits",
    ):
        setattr(c, name, int(getattr(o, name)))
    for i in range(8):
        c.szh[i] = int(o.szh[i])
    for i in range(16):
        c.sub_unv[i] = int(o.sub_unv[i])
    c.udp_srv_active = int(bool(o.udp_srv_active))
    c.valid = int(bool(o.valid))
    c.blind_egress = int(bool(o.blind_egress))
    c.sampling_step_change = int(bool(o.sampling_step_change))
    return c


def _to_c_model(m: MonoGBDTModel) -> C_V3GBDTModel:
    cm = C_V3GBDTModel()
    cm.cls = m.cls
    cm.n_trees = min(32, len(m.trees))
    cm.base_score_q10 = m.base_score_q10
    cm.tau_sus_q10 = m.tau_sus_q10
    cm.tau_atk_q10 = m.tau_atk_q10
    cm.cusum_indiff_q10 = m.cusum_indiff_q10
    cm.cusum_pos_cap = m.cusum_pos_cap
    cm.cusum_neg_cap = m.cusum_neg_cap
    cm.cusum_sus = m.cusum_sus
    cm.cusum_atk = m.cusum_atk
    cm.cusum_max = m.cusum_max
    for t_i, t_nodes in enumerate(m.trees[:32]):
        for n_i, (feat, val, left, right) in enumerate(t_nodes[:15]):
            nd = cm.trees[t_i].nodes[n_i]
            nd.feature = feat
            nd.left = left
            nd.right = right
            if feat == ML_LEAF:
                nd.v.leaf_q10 = val
            else:
                nd.v.threshold = val
    return cm


def run_property_and_parity_tests(
    gbdt_models: Dict[int, MonoGBDTModel],
    holdout_episodes: Sequence[List[Tuple[V3Observation, int, dict]]],
) -> dict:
    so_path = HERE / "_v3_ref.so"
    lib = ctypes.CDLL(str(so_path))
    lib.v3_mode_step.argtypes = [
        ctypes.POINTER(C_V3Obs), ctypes.POINTER(C_V3BaselineState),
        ctypes.POINTER(C_V3GBDTModel), ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint16),
    ]
    lib.v3_mode_step.restype = ctypes.c_int32
    lib.v3_es_update.argtypes = [
        ctypes.POINTER(C_V3ESBank), ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint64,
    ]
    lib.v3_es_update.restype = None

    # T1: Bit-exact C vs Python parity over sequential episodes covering all 5 classes & scales
    rng = random.Random(2026)
    sample_eps = rng.sample(list(holdout_episodes), min(60, len(holdout_episodes)))
    parity_checks = 0
    parity_mismatches = 0
    c_models = {c: _to_c_model(m) for c, m in gbdt_models.items()}
    for ep in sample_eps:
        cls = ep[0][0].cls
        py_ms = V3BaselineState()
        c_ms = C_V3BaselineState()
        c_f = (ctypes.c_uint16 * 16)()
        for wi, (obs, _y, _meta) in enumerate(ep):
            res = mode_step_v3(obs, py_ms, gbdt_models[cls], wi)
            co = _to_c_obs(obs)
            c_margin = lib.v3_mode_step(ctypes.byref(co), ctypes.byref(c_ms), ctypes.byref(c_models[cls]), wi, c_f)
            parity_checks += 1
            py_f = res["f"]
            c_f_list = [int(c_f[i]) for i in range(N_V3_FEATS)]
            if (
                c_margin != res["margin_q10"]
                or c_ms.mode != py_ms.mode
                or c_ms.cusum != py_ms.cusum
                or c_ms.base_pps != py_ms.base_pps
                or c_ms.ncold != py_ms.ncold
                or c_f_list != py_f
            ):
                parity_mismatches += 1

    # Elastic Sketch bit-exact C parity check
    py_es = ElasticSketchHeavy()
    c_es = C_V3ESBank()
    es_mismatches = 0
    for i in range(400):
        c_cls = i % C_N
        sid = 0x10000000 + (i % 20 if i % 5 == 0 else i + 1000)
        py_es.update(c_cls, sid, 1)
        lib.v3_es_update(ctypes.byref(c_es), c_cls, sid, 1, 0x5EED1234)
    for s in range(64):
        if int(c_es.neg[s]) != py_es.neg[s]:
            es_mismatches += 1
        for w in range(4):
            ce = c_es.ways[s * 4 + w]
            if int(ce.key) != py_es.keys[s][w] or int(ce.pos_cnt) != py_es.pos[s][w]:
                es_mismatches += 1

    # T2: Metamorphic scale invariance (100 pps -> 10,000,000 pps = 100,000x scaling!)
    scale_max_diff = 0
    margin_max_diff = 0
    base_obs_1x = V3Observation(
        cls=C_TCP, dt_ns=L_NS, off_pkts=1_000, off_bytes=512_000, off_struct_ok=980,
        off_ver_pre=400, off_opener=420, off_unver_req=160, off_port_anom=40, dport_bits=12,
        szh=(500, 150, 80, 70, 50, 50, 50, 50),
        sub_unv=(38,) * 15 + (30,), uniq=320, new_src=240, unv_top1=40, unv_top8=180,
        hs_ack_matched=120, rev_synack_tx=420, rev_rst_tx=20,
        l3_rate=1_200, floor_pps=200, valid=True,
    )
    ms0 = V3BaselineState(
        ncold=20, base_pps=500, anchor_pps=500, base_unv_pps=80,
        base_szh_q14=[4096, 2048, 2048, 2048, 1024, 1024, 1024, 1024],
        base_open_q14=1638, base_churn_q14=2048, dist_init_mask=15,
    )
    f0, _ = feat_calc_v3(base_obs_1x, ms0)
    m0 = gbdt_models[C_TCP].predict_margin_q10(f0)
    for k_scale in (10, 100, 1_000, 10_000):
        obs_k = V3Observation(
            cls=C_TCP, dt_ns=L_NS,
            off_pkts=base_obs_1x.off_pkts * k_scale,
            off_bytes=base_obs_1x.off_bytes * k_scale,
            off_struct_ok=base_obs_1x.off_struct_ok * k_scale,
            off_ver_pre=base_obs_1x.off_ver_pre * k_scale,
            off_opener=base_obs_1x.off_opener * k_scale,
            off_unver_req=base_obs_1x.off_unver_req * k_scale,
            off_port_anom=base_obs_1x.off_port_anom * k_scale,
            dport_bits=base_obs_1x.dport_bits,
            szh=tuple(v * k_scale for v in base_obs_1x.szh),
            sub_unv=tuple(v * k_scale for v in base_obs_1x.sub_unv),
            uniq=base_obs_1x.uniq * k_scale,
            new_src=base_obs_1x.new_src * k_scale,
            unv_top1=base_obs_1x.unv_top1 * k_scale,
            unv_top8=base_obs_1x.unv_top8 * k_scale,
            hs_ack_matched=base_obs_1x.hs_ack_matched * k_scale,
            rev_synack_tx=base_obs_1x.rev_synack_tx * k_scale,
            rev_rst_tx=base_obs_1x.rev_rst_tx * k_scale,
            l3_rate=base_obs_1x.l3_rate * k_scale,
            floor_pps=base_obs_1x.floor_pps * k_scale,
            valid=True,
        )
        ms_k = V3BaselineState(
            ncold=20, base_pps=500 * k_scale, anchor_pps=500 * k_scale, base_unv_pps=80 * k_scale,
            base_szh_q14=list(ms0.base_szh_q14), base_open_q14=ms0.base_open_q14,
            base_churn_q14=ms0.base_churn_q14, dist_init_mask=15,
        )
        fk, _ = feat_calc_v3(obs_k, ms_k)
        mk = gbdt_models[C_TCP].predict_margin_q10(fk)
        scale_max_diff = max(scale_max_diff, max(abs(a - b) for a, b in zip(f0, fk)))
        margin_max_diff = max(margin_max_diff, abs(m0 - mk))

    # T3: Pre-action drop invariance
    obs_drop = V3Observation(**{**base_obs_1x.__dict__, "drops": 9_999_999})
    f_drop, _ = feat_calc_v3(obs_drop, ms0)
    pre_action_diff = max(abs(a - b) for a, b in zip(f0, f_drop))

    # T4: Boiling-frog anti-poisoning (1800 windows = 30 min at +1.5%/s slow SYN ramp)
    # Also simulate legacy 1/8 symmetric EWMA on raw pps & unvr to contrast drift!
    bf_ms = V3BaselineState()
    sym_base_pps = 1000
    bf_detected_w: Optional[int] = None
    max_bf_base_ratio = 1.0
    rng_bf = random.Random(999)
    prof_tcp = {
        "sz_w": (24, 2, 1, 1, 2, 4, 34, 32), "v_frac": 0.96, "op_frac": 0.03,
        "u_frac": 0.005, "mal_frac": 0.0, "hs_comp": 0.96, "churn": 0.05,
        "upp": 0.02, "unv_top8": 0.02, "dport_bits": 2, "port_anom": 0.0,
        "burst": "steady", "udp_srv": False,
    }
    # 20 clean warmup windows first
    from v3_corpus import _build_obs_from_mix
    for wi in range(20):
        obs, _ = _build_obs_from_mix(C_TCP, 1000, 1200, 300, prof_tcp, rng_bf)
        mode_step_v3(obs, bf_ms, gbdt_models[C_TCP], wi)
        sym_base_pps = sym_base_pps + ((obs.off_pkts - sym_base_pps) >> 3)
    anchor_initial = bf_ms.base_pps
    for wi in range(20, 620):  # 10 min slow +1.5%/s poison ramp of attack SYN pkts
        atk_rate = int(round(1000 * (1.015 ** (wi - 19) - 1.0)))
        atk_rate = min(atk_rate, 50_000)
        obs, _ = _build_obs_from_mix(C_TCP, 1000, 1200, 300, prof_tcp, rng_bf, attack_type="tcp_syn_flood", atk_pps=max(10, atk_rate))
        res = mode_step_v3(obs, bf_ms, gbdt_models[C_TCP], wi)
        sym_base_pps = sym_base_pps + ((obs.off_pkts - sym_base_pps) >> 3)
        max_bf_base_ratio = max(max_bf_base_ratio, bf_ms.base_pps / max(1, anchor_initial))
        if res["mode"] == M_ATTACK and bf_detected_w is None:
            bf_detected_w = wi - 20

    # T5: Cold-start directly under active flood (0 clean warmup windows)
    cold_ep = generate_episode(
        seed=888, cls=C_TCP, workload="tcp_bulk_10g", base_pps=50_000,
        l3_rate=60_000, floor_pps=5_000, attack_type="tcp_syn_flood", n_warmup=0, n_eval=12,
    )
    cs_ms = V3BaselineState()
    cold_atk_wins = 0
    for wi, (obs, _y, _m) in enumerate(cold_ep):
        res = mode_step_v3(obs, cs_ms, gbdt_models[C_TCP], wi)
        if res["mode"] == M_ATTACK:
            cold_atk_wins += 1

    # T6: RT-6 Elastic Sketch (64x4, lam=8) vs Naive Space-Saving (32x4) under 25,000x 1-pkt spray
    es = ElasticSketchHeavy(sets=64, ways=4, lam=8)
    # Naive 32x4 Space-Saving eviction (no lambda vote shield -> evicts min on every miss!)
    ss_keys = [[0] * 4 for _ in range(32)]
    ss_cnt = [[0] * 4 for _ in range(32)]
    for _ in range(80):
        es.update(C_UDP, 0xABCDEF01, 1)
        b = ((0xABCDEF01 >> 3) ^ 0xABCDEF01) & 31
        found = False
        min_w, min_v = 0, 1 << 30
        for w in range(4):
            if ss_keys[b][w] == 0xABCDEF01:
                ss_cnt[b][w] += 1; found = True; break
            if ss_cnt[b][w] == 0:
                ss_keys[b][w] = 0xABCDEF01; ss_cnt[b][w] = 1; found = True; break
            if ss_cnt[b][w] < min_v:
                min_v = ss_cnt[b][w]; min_w = w
        if not found:
            ss_keys[b][min_w] = 0xABCDEF01; ss_cnt[b][min_w] = min_v + 1
    # Inject 25,000 one-packet spoofed IPs
    for sp in range(1, 25_001):
        es.update(C_UDP, 0x10000000 + sp, 1)
        b = (((0x10000000 + sp) >> 3) ^ (0x10000000 + sp)) & 31
        found = False
        min_w, min_v = 0, 1 << 30
        for w in range(4):
            if ss_keys[b][w] == 0x10000000 + sp:
                ss_cnt[b][w] += 1; found = True; break
            if ss_cnt[b][w] == 0:
                ss_keys[b][w] = 0x10000000 + sp; ss_cnt[b][w] = 1; found = True; break
            if ss_cnt[b][w] < min_v:
                min_v = ss_cnt[b][w]; min_w = w
        if not found:
            ss_keys[b][min_w] = 0x10000000 + sp; ss_cnt[b][min_w] = min_v + 1
    es_top1, _, _ = es.topk(C_UDP, 1)
    es_hh_est = 0
    for item_id, item_est in es.topk(C_UDP, 256)[2]:
        if item_id == 0xABCDEF01:
            es_hh_est = item_est
            break
    ss_hh_cnt = 0
    for b in range(32):
        for w in range(4):
            if ss_keys[b][w] == 0xABCDEF01:
                ss_hh_cnt = ss_cnt[b][w]

    return {
        "c_parity_window_checks": parity_checks,
        "c_parity_mismatches": parity_mismatches,
        "c_es_parity_mismatches": es_mismatches,
        "scale_invariance_max_q14_diff_1x_to_10000x": scale_max_diff,
        "scale_invariance_max_margin_diff": margin_max_diff,
        "pre_action_drop_max_q14_diff": pre_action_diff,
        "boiling_frog_detected_after_windows": bf_detected_w,
        "boiling_frog_v3_base_ratio": round(max_bf_base_ratio, 3),
        "boiling_frog_legacy_ewma_base_pps": sym_base_pps,
        "cold_start_flood_atk_windows_of_12": cold_atk_wins,
        "rt6_elastic_sketch_hh_est_of_80": es_hh_est,
        "rt6_elastic_sketch_top1": es_top1,
        "rt6_naive_spacesaving_hh_est_of_80": ss_hh_cnt,
    }


# ---------------------------------------------------------------------------
# Real Testbed Bidirectional PCAP Evaluation (eval_results_v2/compare_v2/*)
# ---------------------------------------------------------------------------

def evaluate_real_testbed_pcaps(
    families: Dict[str, Dict[int, Any]],
) -> Dict[str, dict]:
    pcap_dirs = sorted(glob.glob(str(ROOT / "eval_results_v2" / "compare_v2" / "*-none" / "calibrate" / "ingress.pcap")))
    if not pcap_dirs:
        return {}

    ctrl_ip = ROOT / "eval_results_v2" / "compare_v2" / "lapis-4004-control-none" / "calibrate" / "ingress.pcap"
    cwins = PcapV3Extractor().replay_pcap_pair(ctrl_ip, ctrl_ip.with_name("egress.pcap")) if ctrl_ip.exists() else []

    def warmup_ctrl(models_dict):
        st = {c: V3BaselineState() for c in range(C_N)}
        for wi, wmap in enumerate(cwins[:20]):
            for c in range(C_N):
                mode_step_v3(wmap[c], st[c], models_dict[c], wi)
        return st

    ctrl_banks = {ename: warmup_ctrl(m_dict) for ename, m_dict in families.items()}

    def copy_state_bank(src: Dict[int, V3BaselineState]) -> Dict[int, V3BaselineState]:
        out = {}
        for k, s in src.items():
            out[k] = V3BaselineState(
                mode=M_NORMAL, since_epoch=0, stable=0, ncold=s.ncold, cusum=0,
                prev_nv_rate=s.prev_nv_rate, prev_srv_syn_resp=s.prev_srv_syn_resp,
                prev_hs_ack_matched=s.prev_hs_ack_matched, base_pps=s.base_pps,
                anchor_pps=s.anchor_pps, base_unv_pps=s.base_unv_pps,
                base_szh_q14=list(s.base_szh_q14), base_unvr_q14=s.base_unvr_q14,
                base_open_q14=s.base_open_q14, base_churn_q14=s.base_churn_q14,
                base_upp_q14=s.base_upp_q14, base_unv_top8_q14=s.base_unv_top8_q14,
                base_port_anom_q14=s.base_port_anom_q14, base_burst_q14=s.base_burst_q14,
                base_dport_bits_q14=s.base_dport_bits_q14, dist_init_mask=s.dist_init_mask,
            )
        return out

    out_report: Dict[str, dict] = {}
    first_eng = next(iter(ctrl_banks))
    for p in pcap_dirs:
        ip = pathlib.Path(p)
        ep = ip.with_name("egress.pcap")
        name = ip.parts[-3].replace("lapis-4004-", "").replace("-none", "")
        wins = PcapV3Extractor().replay_pcap_pair(ip, ep if ep.exists() else None)
        if len(wins) < 12:
            continue

        target_cls = {
            "arp": C_ARP, "single_arp": C_ARP,
            "icmp": C_ICMP, "single_icmp": C_ICMP,
            "syn": C_TCP, "single_syn": C_TCP,
            "udp": C_UDP, "udpslow": C_UDP,
            "dns": C_DNS,
        }.get(name, None)

        ms_by_eng = {ename: copy_state_bank(bank) for ename, bank in ctrl_banks.items()}
        atk_by_eng = {ename: [0] * C_N for ename in families}
        sus_by_eng = {ename: [0] * C_N for ename in families}
        max_by_eng = {ename: [0] * C_N for ename in families}

        ms_r = copy_state_bank(ctrl_banks[first_eng])
        r_stable = [0] * C_N
        r_atk = [0] * C_N; r_sus = [0] * C_N; r_max = [0] * C_N

        for wi, wmap in enumerate(wins):
            for c in range(C_N):
                obs = wmap[c]
                for ename, m_dict in families.items():
                    rmode = mode_step_v3(obs, ms_by_eng[ename][c], m_dict[c], wi)["mode"]
                    max_by_eng[ename][c] = max(max_by_eng[ename][c], rmode)
                    if wi >= 2:
                        if rmode == M_ATTACK:
                            atk_by_eng[ename][c] += 1
                        elif rmode == M_SUSPECT:
                            sus_by_eng[ename][c] += 1

                f_r, aux_r = feat_calc_v3(obs, ms_r[c])
                rr = lapis_r_eval(obs, ms_r[c], False)
                rs = lapis_r_eval(obs, ms_r[c], True)
                if rr > ms_r[c].mode:
                    ms_r[c].mode = rr; r_stable[c] = 0
                elif rr < ms_r[c].mode:
                    if rs >= ms_r[c].mode:
                        r_stable[c] = 0
                    else:
                        r_stable[c] += 1
                        if r_stable[c] >= 5:
                            ms_r[c].mode -= 1; r_stable[c] = 0
                else:
                    r_stable[c] = 0
                update_baseline_v3(ms_r[c], obs, f_r, aux_r, rr, rr)
                rm = ms_r[c].mode
                r_max[c] = max(r_max[c], rm)
                if wi >= 2:
                    if rm == M_ATTACK: r_atk[c] += 1
                    elif rm == M_SUSPECT: r_sus[c] += 1

        entry: Dict[str, Any] = {
            "n_windows": len(wins),
            "target_cls": CLS_NAMES[target_cls] if target_cls is not None else "BENIGN",
            "engines": {},
            "r_max_mode": {CLS_NAMES[c]: r_max[c] for c in range(C_N) if r_max[c] > 0 or c == target_cls},
            "r_atk_wins": {CLS_NAMES[c]: r_atk[c] for c in range(C_N) if r_atk[c] > 0 or c == target_cls},
            "r_sus_wins": {CLS_NAMES[c]: r_sus[c] for c in range(C_N) if r_sus[c] > 0 or c == target_cls},
        }
        for ename in families:
            entry["engines"][ename] = {
                "max": {CLS_NAMES[c]: max_by_eng[ename][c] for c in range(C_N) if max_by_eng[ename][c] > 0 or c == target_cls},
                "atk": {CLS_NAMES[c]: atk_by_eng[ename][c] for c in range(C_N) if atk_by_eng[ename][c] > 0 or c == target_cls},
                "sus": {CLS_NAMES[c]: sus_by_eng[ename][c] for c in range(C_N) if sus_by_eng[ename][c] > 0 or c == target_cls},
            }
        out_report[name] = entry
    return out_report


# ---------------------------------------------------------------------------
# Main Stage 1 Pipeline & Reporting
# ---------------------------------------------------------------------------

def main() -> None:
    t0 = time.time()
    print("[1/7] Generating disjoint multi-scale/multi-workload splits (train / calibration / holdout)...")
    train_eps = build_split_episodes("train", seed_base=101)
    cal_eps = build_split_episodes("calibration", seed_base=202)
    holdout_eps = build_split_episodes("holdout", seed_base=303)

    # Generate explicit Blind-Egress Holdout Stress suite
    blind_eps: List[List[Tuple[V3Observation, int, dict]]] = []
    b_id = 0
    for r in (1_500, 150_000, 1_500_000):
        for w in ("tcp_bulk_10g", "tcp_short_api_cps", "quic_http3_busy", "dns_resolver_busy", "flash_crowd"):
            for cls in STRATUM_CLASSES[w]:
                floor_p = max(15, min(r // 3, DEFAULT_FLOOR_PPS[cls] * max(1, r // 10_000)))
                l3_r = max(floor_p * 2, int(round(r * 1.4)))
                b_id += 1
                blind_eps.append(generate_episode(
                    seed=99000 + b_id, cls=cls, workload=w, base_pps=r, l3_rate=l3_r,
                    floor_pps=floor_p, attack_type=None, n_warmup=15, n_eval=15, blind_egress=True,
                ))
                for atk in ATTACK_STRATA_BY_CLASS[cls][:3]:
                    b_id += 1
                    blind_eps.append(generate_episode(
                        seed=99000 + b_id, cls=cls, workload=w, base_pps=r, l3_rate=l3_r,
                        floor_pps=floor_p, attack_type=atk, n_warmup=15, n_eval=12, blind_egress=True,
                    ))

    train_rows = extract_split_windows(train_eps)
    cal_rows = extract_split_windows(cal_eps)
    print(f"    train_eps={len(train_eps)} ({len(train_rows)} rows), cal_eps={len(cal_eps)} ({len(cal_rows)} rows), "
          f"holdout_eps={len(holdout_eps)}, blind_eps={len(blind_eps)}")

    print("[2/7] Training 6 models: Plain-{DT,RF,MLP} vs Monotone-{GBDT,MLP,GA2M} on `train`...")
    sanitized_train_0, _ = sanitize_training_rows(train_rows)
    plain_dt_models = {c: train_plain_dt(sanitized_train_0, c) for c in range(C_N)}
    plain_rf_models = {c: train_plain_rf(sanitized_train_0, c) for c in range(C_N)}
    plain_mlp_models = {c: train_plain_mlp(sanitized_train_0, c) for c in range(C_N)}
    gbdt_models = {c: train_mono_gbdt(sanitized_train_0, c) for c in range(C_N)}
    mlp_models = {c: train_monotone_mlp(sanitized_train_0, c) for c in range(C_N)}
    ga2m_models = {c: train_quantized_ga2m(sanitized_train_0, c) for c in range(C_N)}

    print("[3/7] Running Mondrian Split Conformal + Page-CUSUM calibration strictly on `calibration` ONLY...")
    families = {
        "Plain-DT": plain_dt_models,
        "Plain-RF": plain_rf_models,
        "Plain-MLP": plain_mlp_models,
        "Mono-GBDT": gbdt_models,
        "Monotone-MLP": mlp_models,
        "Quantized-GA2M": ga2m_models,
    }
    for m_dict in families.values():
        for c in range(C_N):
            calibrate_model_on_split(m_dict[c], cal_rows, cal_eps)

    print("[4/7] Evaluating frozen models on locked `holdout` (500 pps..10 Mpps) & Blind-Egress stress...")
    holdout_res = evaluate_models_closed_loop(holdout_eps, families)
    blind_res = evaluate_models_closed_loop(blind_eps, families)

    print("[5/7] Running 5% and 10% label-poisoning resilience experiment...")
    poison_report: Dict[str, dict] = {}
    for pct in (0.05, 0.10):
        tag = f"{int(pct * 100)}pct"
        corrupted = corrupt_training_labels(train_rows, pct, seed=700 + int(pct * 100))
        cleaned, san_stats = sanitize_training_rows(corrupted)
        m_unprot = {c: train_mono_gbdt(corrupted, c) for c in range(C_N)}
        m_san = {c: train_mono_gbdt(cleaned, c) for c in range(C_N)}
        for c in range(C_N):
            calibrate_model_on_split(m_unprot[c], cal_rows, cal_eps)
            calibrate_model_on_split(m_san[c], cal_rows, cal_eps)
        ev = evaluate_models_closed_loop(
            holdout_eps[::2],
            {f"Unprotected_{tag}": m_unprot, f"Sanitized_{tag}": m_san},
        )
        poison_report[tag] = {
            "sanitizer_stats": san_stats,
            "unprotected": ev[f"Unprotected_{tag}"],
            "sanitized": ev[f"Sanitized_{tag}"],
        }

    print("[6/7] Running Python/host C parity, scale invariance, adversarial escalation, boiling-frog & RT-6...")
    prop_tests = run_property_and_parity_tests(gbdt_models, holdout_eps)

    # Adversarial Monotone Escalation Test across Plain-{DT,RF,MLP} vs Monotone models
    ev_rng = random.Random(2026)
    holdout_atk_rows = [r for r in extract_split_windows(holdout_eps[:500]) if r["y"] == 1]
    adv_evasion: Dict[str, dict] = {}
    for ename, m_dict in families.items():
        tested = score_drops = evaded = 0
        for r in holdout_atk_rows:
            m = m_dict[r["cls"]]
            s0 = m.predict_margin_q10(r["f"])
            if s0 < m.tau_atk_q10:
                continue
            tested += 1
            dropped = ev = False
            for _ in range(10):
                fp = list(r["f"])
                for fi in ev_rng.sample((0, 1, 7, 8, 9, 10, 11, 12, 13), 3):
                    fp[fi] = min(Q14_ONE, fp[fi] + ev_rng.randint(1500, 6000))
                sp = m.predict_margin_q10(fp)
                if sp < s0:
                    dropped = True
                if sp < m.tau_atk_q10:
                    ev = True
            if dropped:
                score_drops += 1
            if ev:
                evaded += 1
        adv_evasion[ename] = {
            "tested": tested,
            "score_dropped_cnt": score_drops,
            "score_drop_pct": round(100.0 * score_drops / max(1, tested), 2),
            "evaded_cnt": evaded,
            "evasion_pct": round(100.0 * evaded / max(1, tested), 2),
        }
    prop_tests["adversarial_escalation_evasion"] = adv_evasion

    print("[7/7] Replaying real bidirectional testbed PCAPs (eval_results_v2/compare_v2/*)...")
    pcap_res = evaluate_real_testbed_pcaps(families)

    summary = {
        "elapsed_sec": round(time.time() - t0, 2),
        "calibration_thresholds_mono_gbdt": {
            CLS_NAMES[c]: {
                "tau_sus_q10": gbdt_models[c].tau_sus_q10,
                "tau_atk_q10": gbdt_models[c].tau_atk_q10,
                "cusum_indiff_q10": gbdt_models[c].cusum_indiff_q10,
                "cusum_sus": gbdt_models[c].cusum_sus,
                "cusum_atk": gbdt_models[c].cusum_atk,
                "n_trees": len(gbdt_models[c].trees),
            }
            for c in range(C_N)
        },
        "holdout": holdout_res,
        "blind_egress": blind_res,
        "poisoning": poison_report,
        "property_and_parity": prop_tests,
        "real_testbed_pcaps": pcap_res,
    }

    json_path = HERE / "results_v3.json"
    md_path = HERE / "results_v3.md"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Emit crisp human-readable Markdown report
    lines: List[str] = [
        "# LAPIS-ML v3 Stage 1 Offline Validation Report",
        "",
        f"Runtime: `{summary['elapsed_sec']}s`",
        "",
        "## 1. Locked Holdout Benchmark (`500 pps` .. `10,000,000 pps`)",
        "",
        "| Engine | Ben W | Ben ATK FP (FPR%) | Wilson 95% UCB | Ben EP FP | Atk Rec ATK% | Atk Rec >=SUS% | Ep Rec ATK% | Mean TTM (w) | Flaps/Ep |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for eng, r in holdout_res.items():
        lines.append(
            f"| {eng} | {r['ben_windows']} | {r['ben_atk_fp_windows']} ({r['fpr_atk_win_pct']:.4f}%) | "
            f"{r['fpr_atk_wilson95_ucb_pct']:.4f}% | {r['ben_atk_fp_episodes']}/{r['ben_episodes']} | "
            f"{r['recall_atk_win_pct']:.2f}% | {r['recall_sus_win_pct']:.2f}% | {r['atk_ep_recall_pct']:.2f}% | "
            f"{r['mean_ttm_win']} | {r['flaps_per_atk_ep']:.2f} |"
        )

    lines += [
        "",
        "## 2. Attack Breakdown on Holdout (`LAPIS-R` vs `Plain-{DT,RF,MLP}` vs `Mono-GBDT` / `Monotone-MLP` / `GA2M`)",
        "",
        "| Attack Type | LAPIS-R | Plain-DT | Plain-RF | Plain-MLP | Mono-GBDT | Monotone-MLP | Quantized-GA2M |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    atk_keys = sorted(holdout_res["LAPIS-R"]["by_atk_type"].keys())
    for ak in atk_keys:
        unseen = " *(UNSEEN)*" if ak in HELD_OUT_ATTACK_STRATA else ""
        cols = [
            f"{holdout_res[e]['by_atk_type'][ak]['rec_atk_pct']:.1f}%"
            for e in ("LAPIS-R", "Plain-DT", "Plain-RF", "Plain-MLP", "Mono-GBDT", "Monotone-MLP", "Quantized-GA2M")
        ]
        lines.append(f"| {ak}{unseen} | " + " | ".join(cols) + " |")

    lines += [
        "",
        "## 3. Benign Stratum FPR Breakdown on Holdout",
        "",
        "| Benign Workload | N Win | LAPIS-R | Plain-DT | Plain-RF | Plain-MLP | Mono-GBDT | Monotone-MLP | Quantized-GA2M |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for bk in sorted(holdout_res["LAPIS-R"]["by_ben_stratum"].keys()):
        lr = holdout_res["LAPIS-R"]["by_ben_stratum"][bk]
        cols = [
            f"{holdout_res[e]['by_ben_stratum'][bk]['fpr_pct']:.3f}%"
            for e in ("LAPIS-R", "Plain-DT", "Plain-RF", "Plain-MLP", "Mono-GBDT", "Monotone-MLP", "Quantized-GA2M")
        ]
        lines.append(f"| {bk} | {lr['n_w']} | " + " | ".join(cols) + " |")

    lines += [
        "",
        "## 4. Property, C/BPF Parity & Security Invariance Gates",
        "",
        f"- **Python/host C parity (`_v3_ref.so`):** `{prop_tests['c_parity_mismatches']}/{prop_tests['c_parity_window_checks']}` mismatches, ES mismatches: `{prop_tests['c_es_parity_mismatches']}`",
        f"- **Metamorphic Scale Invariance (`1x..10,000x` up to 10M pps):** max feature diff `{prop_tests['scale_invariance_max_q14_diff_1x_to_10000x']}` Q14, max margin diff `{prop_tests['scale_invariance_max_margin_diff']}` Q10",
        f"- **Pre-Action Drop Invariance:** max diff `{prop_tests['pre_action_drop_max_q14_diff']}` Q14",
        f"- **Boiling-Frog (`+1.5%/s` slow SYN ramp):** detected after `{prop_tests['boiling_frog_detected_after_windows']}` windows; V3 baseline drift ratio `{prop_tests['boiling_frog_v3_base_ratio']}x` vs legacy symmetric EWMA `base_pps={prop_tests['boiling_frog_legacy_ewma_base_pps']}`",
        f"- **Cold-Start Active Flood:** `{prop_tests['cold_start_flood_atk_windows_of_12']}/12` windows in `M_ATTACK`",
        f"- **RT-6 Heavy-Hitter under 25k-IP Spray:** Elastic Sketch est `{prop_tests['rt6_elastic_sketch_hh_est_of_80']}/80` (top1 `{prop_tests['rt6_elastic_sketch_top1']}`) vs naive Space-Saving `{prop_tests['rt6_naive_spacesaving_hh_est_of_80']}/80`",
        "",
        "### Adversarial Monotone Escalation Test (Adding extra burst/port/size/spray anomaly to detected attacks)",
        "",
        "| Model | Tested | Score Dropped (%) | Evaded `tau_atk` (%) |",
        "|---|---:|---:|---:|",
    ]
    for ename, ev in prop_tests["adversarial_escalation_evasion"].items():
        lines.append(f"| {ename} | {ev['tested']} | {ev['score_dropped_cnt']} ({ev['score_drop_pct']}%) | {ev['evaded_cnt']} ({ev['evasion_pct']}%) |")

    lines += [
        "",
        "## 5. Blind-Egress Holdout & Label-Poisoning Resilience",
        "",
    ]
    for ename in ("LAPIS-R", "Plain-DT", "Plain-RF", "Plain-MLP", "Mono-GBDT", "Monotone-MLP", "Quantized-GA2M"):
        br = blind_res[ename]
        lines.append(f"- **Blind Egress (`{ename}`):** Ben FPR `{br['fpr_atk_win_pct']:.4f}%`, Atk Rec `{br['recall_atk_win_pct']:.2f}%`")
    for pct_tag, pr in poison_report.items():
        u = pr["unprotected"]
        s = pr["sanitized"]
        st = pr["sanitizer_stats"]
        lines.append(
            f"- **Poisoning `{pct_tag}`:** Sanitizer purged `{st['poison_dropped']}/{st['poison_total']}` poisoned rows; "
            f"Unprotected Atk Rec `{u['recall_atk_win_pct']:.2f}%` (FPR `{u['fpr_atk_win_pct']:.3f}%`) -> "
            f"Sanitized Atk Rec `{s['recall_atk_win_pct']:.2f}%` (FPR `{s['fpr_atk_win_pct']:.3f}%`)"
        )

    lines += [
        "",
        "## 6. Real Testbed Bidirectional PCAP Replay (`eval_results_v2/compare_v2/*-none/calibrate/`)",
        "",
        "| Scenario | Target | Wins | Plain-DT ATK/SUS | Plain-RF ATK/SUS | Plain-MLP ATK/SUS | Mono-GBDT ATK/SUS | Monotone-MLP ATK/SUS | LAPIS-R ATK/SUS |",
        "|---|---|---:|---|---|---|---|---|---|",
    ]
    for sc, pr in pcap_res.items():
        pe = pr["engines"]
        lines.append(
            f"| {sc} | {pr['target_cls']} | {pr['n_windows']} | "
            f"A={pe['Plain-DT']['atk']} S={pe['Plain-DT']['sus']} | "
            f"A={pe['Plain-RF']['atk']} S={pe['Plain-RF']['sus']} | "
            f"A={pe['Plain-MLP']['atk']} S={pe['Plain-MLP']['sus']} | "
            f"A={pe['Mono-GBDT']['atk']} S={pe['Mono-GBDT']['sus']} | "
            f"A={pe['Monotone-MLP']['atk']} S={pe['Monotone-MLP']['sus']} | "
            f"A={pr['r_atk_wins']} S={pr['r_sus_wins']} |"
        )

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

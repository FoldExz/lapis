#!/usr/bin/env python3
"""
LAPIS ABI 10 — Pipeline 1: E13 Model Training, Grouped CV, Ablation & C Header Export
Trains per-class (`C_ARP=0..C_DNS=4`) binary classifiers across 3 model families:
  - sel = 1: Decision Tree (DT, max_depth <= 6)
  - sel = 2: Random Forest (RF, 5 trees, max_depth <= 5)
  - sel = 3: Quantized Q14 Multi-Layer Perceptron (MLP, 13 -> 8 -> 1, ReLU, int32_t)

Grounded in:
  - Sommer & Paxson (IEEE S&P 2010), "Outside the Closed World":
      Strict separation of training/validation contexts via StratifiedGroupKFold
      grouped by scenario arm, plus generator-feature ablation (F_SZMODE, F_BURST).
  - Arp et al. (USENIX Security 2022), "Dos and Don'ts of Machine Learning in Computer Security":
      Eliminating spurious shortcut features (shortcut learning) and temporal leakage.
  - RFC 9411 / Mirkovic & Reiher (CCR 2004):
      Low false-positive rate (FPR) priority to preserve collateral benign traffic.
  - Zhang et al. (2021) / Su et al. (2024):
      Fixed-point Q14 integer quantization (`>> 14`) for eBPF verifier compliance
      (zero floating-point instructions, bounded stack, zero loop unroll explosion).

Outputs:
  - `models/models.h`: Production C/eBPF header (`LAPIS_MODELS_READY 1`)
  - `ml_lapis/results/metrics_e13.json`: Full & ablated CV + holdout metrics
"""

from __future__ import annotations
import argparse
import csv
import hashlib
import json
import math
import pathlib
import sys
from typing import Dict, List, Tuple

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.neural_network import MLPClassifier
from sklearn.tree import DecisionTreeClassifier

C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N = 0, 1, 2, 3, 4, 5
CLS_NAMES = ["ARP", "ICMP", "TCP", "UDP", "DNS"]
FEAT_NAMES = [
    "F_PPS", "F_PPSU", "F_UNVR", "F_VS", "F_NEWSRC", "F_UNIQ",
    "F_TOP1", "F_TOP8", "F_AVG", "F_SZMODE", "F_BURST", "F_BASE", "F_POOL"
]
Q14_ONE = 1 << 14  # 16384


def load_e13_csv(csv_path: pathlib.Path, source_filter: str = "all") -> List[dict]:
    rows = []
    with csv_path.open("r", newline="") as f:
        rdr = csv.DictReader(f)
        for r in rdr:
            if source_filter != "all" and r["source"] != source_filter:
                continue
            enc = [int(r[f"f{i}"]) for i in range(13)]
            raw = [int(r[f"raw{i}"]) for i in range(14)]
            rows.append({
                "run_id": r["run_id"],
                "campaign": r["campaign"],
                "job": r["job"],
                "arm": r["arm"],
                "seed": int(r["seed"]),
                "epoch": int(r["epoch"]),
                "cls": int(r["cls"]),
                "cls_name": r["cls_name"],
                "y": int(r["y"]),
                "source": r["source"],
                "off_pkts": int(r["off_pkts"]),
                "enc": enc,
                "raw": raw,
            })
    return rows


# Q14 Fixed-Point MLP Quantizer & Integer-Exact Forward Pass
class QuantizedMLP:
    """
    2-layer MLP (13 -> H -> 1) quantized to Q14 fixed-point integers so that Python
    and C/eBPF execute the exact same integer arithmetic with 100.0000% parity.

    Input pre-scaling:
      x_q[i] = (int64(x[i]) * scale_q14[i]) >> 14
    Hidden layer (ReLU):
      acc_h = b1_q14[h] + sum_i (x_q[i] * w1_q14[h][i]) >> 14
      h_out[h] = max(0, acc_h)
    Output layer:
      score = b2_q14 + sum_h (h_out[h] * w2_q14[h]) >> 14
      pred = 1 if score > 0 else 0
    """

    def __init__(
        self,
        scale_q14: List[int],
        w1_q14: List[List[int]],
        b1_q14: List[int],
        w2_q14: List[int],
        b2_q14: int,
        ablate_mask: bool = True,
    ):
        self.scale_q14 = list(scale_q14)
        self.w1_q14 = [list(row) for row in w1_q14]
        self.b1_q14 = list(b1_q14)
        self.w2_q14 = list(w2_q14)
        self.b2_q14 = int(b2_q14)
        self.ablate_mask = ablate_mask

    @classmethod
    def from_sklearn(
        cls,
        X_train: np.ndarray,
        y_train: np.ndarray,
        ablate_mask: bool = True,
        seed: int = 42,
        hidden: int = 8,
        alpha: float = 1e-2,
        learning_rate_init: float = 0.01,
        zero_feats: Optional[set] = None,
    ) -> "QuantizedMLP":
        zero_set = set(zero_feats) if zero_feats is not None else ({9, 10} if ablate_mask else set())
        X = X_train.astype(np.float64).copy()
        for zi in zero_set:
            X[:, zi] = 0.0

        # Per-feature max scaling into [0, 1] represented in Q14:
        # x_q14 = (x * scale_q14[i]) >> 14, where scale_q14[i] = round(16384 * 1024 / max_val)
        # so x_q14 is in [0, 1024] (Q10 range), avoiding any int32 overflow.
        max_vals = np.max(X, axis=0)
        scale_q14 = []
        for i in range(13):
            if i in zero_set:
                scale_q14.append(0)
            elif max_vals[i] <= 0:
                scale_q14.append(0)
            else:
                s = max(1, int(round((Q14_ONE * 1024.0) / float(max_vals[i]))))
                scale_q14.append(min(s, Q14_ONE * 1024))

        # Compute exact integer-scaled training matrix X_q in float units (x_q / 1024.0)
        X_q_int = np.zeros_like(X, dtype=np.int64)
        for i in range(13):
            X_q_int[:, i] = (X.astype(np.int64)[:, i] * scale_q14[i]) >> 14
        X_norm = X_q_int.astype(np.float64) / 1024.0

        # Balance class weights via oversampling minority class for MLP stability
        pos_idx = np.where(y_train == 1)[0]
        neg_idx = np.where(y_train == 0)[0]
        if len(pos_idx) > 0 and len(neg_idx) > len(pos_idx):
            rng = np.random.RandomState(seed)
            rep_pos = rng.choice(pos_idx, size=len(neg_idx), replace=True)
            bal_idx = np.concatenate([neg_idx, rep_pos])
            X_fit = X_norm[bal_idx]
            y_fit = y_train[bal_idx]
        else:
            X_fit = X_norm
            y_fit = y_train

        mlp = MLPClassifier(
            hidden_layer_sizes=(hidden,),
            activation="relu",
            solver="adam",
            alpha=alpha,
            learning_rate_init=learning_rate_init,
            max_iter=600,
            random_state=seed,
        )
        mlp.fit(X_fit, y_fit)

        # Convert weights to Q14 fixed-point operating directly on X_q_int (which is 1024 * X_norm):
        # In float: h = ReLU( (X_q_int / 1024) @ W1 + b1 )
        # Let W1_q14 = round(W1 * 16), B1_q14 = round(b1 * 16384):
        # Then X_q_int @ W1_q14 = (1024 * X_norm) @ (16 * W1) = 16384 * (X_norm @ W1)!
        W1 = mlp.coefs_[0]   # shape (13, hidden)
        b1 = mlp.intercepts_[0]  # shape (hidden,)
        W2 = mlp.coefs_[1][:, 0]  # shape (hidden,)
        b2 = mlp.intercepts_[1][0]

        w1_q14 = []
        b1_q14 = []
        for h in range(hidden):
            row = []
            for i in range(13):
                if i in zero_set:
                    row.append(0)
                else:
                    row.append(int(round(float(W1[i, h]) * 16.0)))
            w1_q14.append(row)
            b1_q14.append(int(round(float(b1[h]) * float(Q14_ONE))))

        w2_q14 = [int(round(float(W2[h]) * float(Q14_ONE))) for h in range(hidden)]
        b2_q14 = int(round(float(b2) * float(Q14_ONE)))

        qmlp = cls(scale_q14, w1_q14, b1_q14, w2_q14, b2_q14, ablate_mask=ablate_mask)
        # Calibrate b2_q14 threshold on training data to maximize F1 while strictly penalizing FPR (RFC 9411),
        # centering the chosen threshold on the optimal-score plateau so the hyperplane maximizes normal margin.
        scores = qmlp.decision_scores(X_train)
        cands = {int(np.percentile(scores, pct)) for pct in np.linspace(1, 99, 197)}
        if np.any(y_train == 0) and np.any(y_train == 1):
            max_neg = int(np.max(scores[y_train == 0]))
            min_pos = int(np.min(scores[y_train == 1]))
            cands.add((max_neg + min_pos) // 2)
        best_score = -1e9
        best_thrs: List[int] = [0]
        for thr in sorted(cands):
            preds = (scores > thr).astype(int)
            f1 = f1_score(y_train, preds, zero_division=0)
            fpr = np.mean(preds[y_train == 0] == 1) if np.any(y_train == 0) else 0.0
            score_metric = f1 - 2.0 * fpr
            if score_metric > best_score + 1e-9:
                best_score = score_metric
                best_thrs = [thr]
            elif abs(score_metric - best_score) <= 1e-9:
                best_thrs.append(thr)
        best_thr = (min(best_thrs) + max(best_thrs)) // 2
        qmlp.b2_q14 -= best_thr
        return qmlp

    def decision_scores(self, X: np.ndarray) -> np.ndarray:
        N = X.shape[0]
        out = np.zeros(N, dtype=np.int64)
        for idx in range(N):
            out[idx] = self.score_one(X[idx])
        return out

    def score_one(self, x: np.ndarray) -> int:
        xq = [0] * 13
        for i in range(13):
            val = int(x[i]) & 0xFFFF
            xq[i] = (val * self.scale_q14[i]) >> 14

        score = self.b2_q14
        for h in range(len(self.w2_q14)):
            acc = self.b1_q14[h]
            w_row = self.w1_q14[h]
            for i in range(13):
                acc += xq[i] * w_row[i]
            if acc > 0:
                score += (acc * self.w2_q14[h]) >> 14
        return int(score)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.decision_scores(X) > 0).astype(int)


# Integer-Exact Decision Tree & Random Forest Evaluators (Matching C Export)
def eval_sklearn_tree_int(tree_model: DecisionTreeClassifier, X: np.ndarray) -> np.ndarray:
    """Evaluates a sklearn DecisionTreeClassifier using exact floor(threshold) integer comparisons."""
    t = tree_model.tree_
    feat_map = getattr(tree_model, "_feat_map", list(range(13)))
    feat = t.feature
    thr = np.floor(t.threshold).astype(np.int64)
    left = t.children_left
    right = t.children_right
    val = t.value

    N = X.shape[0]
    preds = np.zeros(N, dtype=int)
    for i in range(N):
        node = 0
        while left[node] != right[node]:
            f_idx = feat_map[int(feat[node])]
            if int(X[i, f_idx]) <= thr[node]:
                node = left[node]
            else:
                node = right[node]
        preds[i] = int(np.argmax(val[node][0]))
    return preds


def eval_sklearn_rf_int(rf_model: RandomForestClassifier, X: np.ndarray) -> np.ndarray:
    feat_map = getattr(rf_model, "_feat_map", list(range(13)))
    votes = np.zeros(X.shape[0], dtype=int)
    for est in rf_model.estimators_:
        est._feat_map = feat_map
        votes += eval_sklearn_tree_int(est, X)
    maj = (len(rf_model.estimators_) // 2) + 1
    return (votes >= maj).astype(int)


# Training & Grouped Cross-Validation Suite
def compute_binary_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    tnr = tn / (fp + tn) if (fp + tn) > 0 else 1.0
    return {
        "accuracy": round(float(acc), 6),
        "precision": round(float(prec), 6),
        "recall_adr": round(float(rec), 6),
        "f1": round(float(f1), 6),
        "fpr": round(float(fpr), 6),
        "tnr": round(float(tnr), 6),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def train_decision_tree(X_sub, y, feat_map, seed=42, params=None):
    config = {"max_depth": 5, "min_samples_leaf": 5, "class_weight": {0: 1, 1: 2}}
    if params:
        config.update(params)
    tree = DecisionTreeClassifier(**config, random_state=seed)
    tree.fit(X_sub, y)
    tree._feat_map = feat_map
    return tree


def train_models_for_class(
    X: np.ndarray,
    y: np.ndarray,
    ablate: bool = True,
    seed: int = 42,
    dt_params: Optional[dict] = None,
    rf_params: Optional[dict] = None,
    mlp_params: Optional[dict] = None,
    zero_feats: Optional[set] = None,
) -> Tuple[DecisionTreeClassifier, RandomForestClassifier, QuantizedMLP]:
    zero_set = set(zero_feats) if zero_feats is not None else ({9, 10} if ablate else set())
    feat_map = [i for i in range(13) if i not in zero_set]
    X_sub = X[:, feat_map]

    dt = train_decision_tree(X_sub, y, feat_map, seed, dt_params)

    rf_cfg = {"n_estimators": 5, "max_depth": 5, "min_samples_leaf": 4, "class_weight": {0: 1, 1: 2}}
    if rf_params:
        rf_cfg.update(rf_params)
    rf = RandomForestClassifier(**rf_cfg, random_state=seed)
    rf.fit(X_sub, y)
    rf._feat_map = feat_map
    for est in rf.estimators_:
        est._feat_map = feat_map

    mlp_cfg = {"hidden": 8, "alpha": 1e-2, "learning_rate_init": 0.01}
    if mlp_params:
        mlp_cfg.update(mlp_params)
    mlp = QuantizedMLP.from_sklearn(
        X, y,
        ablate_mask=ablate,
        seed=seed,
        hidden=int(mlp_cfg["hidden"]),
        alpha=float(mlp_cfg["alpha"]),
        learning_rate_init=float(mlp_cfg["learning_rate_init"]),
        zero_feats=zero_set,
    )
    return dt, rf, mlp


def campaign_seeds(rows):
    seeds = sorted({row.get("seed", 0) for row in rows})
    if not seeds:
        raise ValueError("empty E13 dataset")
    train, holdout = seeds[0], seeds[-1] if len(seeds) > 1 else None
    training_runs = {row["run_id"] for row in rows if row.get("seed", 0) == train}
    holdout_runs = {row["run_id"] for row in rows if row.get("seed", 0) == holdout}
    if training_runs & holdout_runs:
        raise ValueError("a run appears in both the training and holdout campaigns")
    return train, holdout


def evaluate_cv_and_holdout(
    rows: List[dict],
    ablate: bool,
    dt_params: Optional[dict] = None,
    rf_params: Optional[dict] = None,
    mlp_params: Optional[dict] = None,
    zero_feats: Optional[set] = None,
) -> Tuple[dict, dict]:
    """
    Runs:
      1. Grouped CV (StratifiedGroupKFold grouped by base arm) strictly on train seed (1001)
      2. Locked cross-seed holdout evaluation (train on seed 1001 -> test on seed 2002)
      3. Final exported model training strictly on train seed (1001) so holdout stays uncontaminated
    """
    cv_summary = {}
    final_models = {}
    zero_set = set(zero_feats) if zero_feats is not None else ({9, 10} if ablate else set())
    train_seed, holdout_seed = campaign_seeds(rows)

    for k in range(C_N):
        k_rows = [r for r in rows if r["cls"] == k]
        if not k_rows:
            raise ValueError(f"class {CLS_NAMES[k]} is absent from training campaign {train_seed}")
        X = np.array([r["enc"] for r in k_rows], dtype=np.int64)
        y = np.array([r["y"] for r in k_rows], dtype=int)
        groups = np.array([r["arm"] for r in k_rows])
        seeds = np.array([r.get("seed", 0) for r in k_rows])

        for zi in zero_set:
            X[:, zi] = 0

        tr_mask = seeds == train_seed
        te_mask = seeds == holdout_seed if holdout_seed is not None else np.zeros(len(y), dtype=bool)
        if not np.any(tr_mask):
            raise ValueError(f"class {CLS_NAMES[k]} is absent from training campaign {train_seed}")

        X_tr, y_tr, g_tr = X[tr_mask], y[tr_mask], groups[tr_mask]

        # 1. Grouped CV strictly within train split (grouped by arm)
        n_pos_groups = len(set(g_tr[y_tr == 1].tolist()))
        n_neg_groups = len(set(g_tr[y_tr == 0].tolist()))
        if n_pos_groups < 2 or n_neg_groups < 2:
            raise ValueError(f"class {CLS_NAMES[k]} requires at least 2 independent arms per label")
        n_splits = min(5, n_pos_groups, n_neg_groups)
        sgkf = StratifiedGroupKFold(n_splits=n_splits)
        oof_preds = {"DT": np.zeros_like(y_tr), "RF": np.zeros_like(y_tr), "MLP": np.zeros_like(y_tr)}
        for train_idx, val_idx in sgkf.split(X_tr, y_tr, g_tr):
            dt, rf, mlp = train_models_for_class(
                X_tr[train_idx], y_tr[train_idx],
                ablate=ablate, dt_params=dt_params, rf_params=rf_params, mlp_params=mlp_params, zero_feats=zero_set,
            )
            oof_preds["DT"][val_idx] = eval_sklearn_tree_int(dt, X_tr[val_idx])
            oof_preds["RF"][val_idx] = eval_sklearn_rf_int(rf, X_tr[val_idx])
            oof_preds["MLP"][val_idx] = mlp.predict(X_tr[val_idx])

        # 2. Train once on seed 1001 and evaluate on locked seed 2002 holdout
        dt_f, rf_f, mlp_f = train_models_for_class(
            X_tr, y_tr,
            ablate=ablate, dt_params=dt_params, rf_params=rf_params, mlp_params=mlp_params, zero_feats=zero_set,
        )
        holdout_metrics = {}
        if np.any(te_mask):
            holdout_metrics["DT"] = compute_binary_metrics(y[te_mask], eval_sklearn_tree_int(dt_f, X[te_mask]))
            holdout_metrics["RF"] = compute_binary_metrics(y[te_mask], eval_sklearn_rf_int(rf_f, X[te_mask]))
            holdout_metrics["MLP"] = compute_binary_metrics(y[te_mask], mlp_f.predict(X[te_mask]))

        final_models[k] = {"DT": dt_f, "RF": rf_f, "MLP": mlp_f}

        cv_summary[CLS_NAMES[k]] = {
            "samples": int(len(y)),
            "train_samples": int(np.sum(tr_mask)),
            "holdout_samples": int(np.sum(te_mask)),
            "attack_samples": int(np.sum(y == 1)),
            "normal_samples": int(np.sum(y == 0)),
            "cv_splits": int(n_splits),
            "grouped_5fold_cv": {
                m: compute_binary_metrics(y_tr, oof_preds[m]) for m in ("DT", "RF", "MLP")
            },
            "cross_campaign_holdout_1001_to_2002": holdout_metrics,
            "full_fit": {
                "DT": compute_binary_metrics(y_tr, eval_sklearn_tree_int(dt_f, X_tr)),
                "RF": compute_binary_metrics(y_tr, eval_sklearn_rf_int(rf_f, X_tr)),
                "MLP": compute_binary_metrics(y_tr, mlp_f.predict(X_tr)),
            },
        }

    return cv_summary, final_models


def evaluate_multiclass_window_derivation(rows: List[dict], final_models: dict, ablate: bool) -> dict:
    """
    Evaluates the 6-class window-level multiclass derivation:
      0 = Normal, 1 = ARP, 2 = ICMP, 3 = TCP/SYN, 4 = UDP, 5 = DNS
    Across all synchronized 5-class kernel windows.
    """
    by_win: Dict[Tuple[str, int], Dict[int, dict]] = {}
    for r in rows:
        if r["source"] != "kernel_ev_window":
            continue
        key = (r["run_id"], r["epoch"])
        by_win.setdefault(key, {})[r["cls"]] = r

    sync_windows = [w for w in by_win.values() if len(w) == C_N]
    if not sync_windows:
        return {}
    results = {}

    for m_name in ("DT", "RF", "MLP"):
        y_true_mc = []
        y_pred_mc = []
        for w in sync_windows:
            # Ground-truth window class: 0 if all classes y==0, else k+1
            true_c = 0
            for k in range(C_N):
                if w[k]["y"] == 1:
                    true_c = k + 1
                    break

            # Predict per class; if multiple classes trigger, pick highest relative volume / priority
            pred_c = 0
            best_ratio = -1
            for k in range(C_N):
                enc = np.array([w[k]["enc"]], dtype=np.int64)
                if ablate:
                    enc[:, 9] = 0
                    enc[:, 10] = 0
                mod = final_models[k][m_name]
                if m_name == "DT":
                    p = int(eval_sklearn_tree_int(mod, enc)[0])
                elif m_name == "RF":
                    p = int(eval_sklearn_rf_int(mod, enc)[0])
                else:
                    p = int(mod.predict(enc)[0])
                if p == 1:
                    ratio = int(w[k]["enc"][11])  # F_BASE
                    if ratio > best_ratio:
                        best_ratio = ratio
                        pred_c = k + 1

            y_true_mc.append(true_c)
            y_pred_mc.append(pred_c)

        yt = np.array(y_true_mc)
        yp = np.array(y_pred_mc)
        acc = accuracy_score(yt, yp)
        mp = precision_score(yt, yp, average="macro", zero_division=0)
        mr = recall_score(yt, yp, average="macro", zero_division=0)
        mf1 = f1_score(yt, yp, average="macro", zero_division=0)
        norm_mask = yt == 0
        atk_mask = yt > 0
        fpr = float(np.mean(yp[norm_mask] != 0)) if np.any(norm_mask) else 0.0
        tnr = 1.0 - fpr
        adr = float(np.mean(yp[atk_mask] == yt[atk_mask])) if np.any(atk_mask) else 0.0

        results[m_name] = {
            "synchronized_epochs": len(sync_windows),
            "accuracy": round(float(acc), 6),
            "macro_precision": round(float(mp), 6),
            "macro_recall": round(float(mr), 6),
            "macro_f1": round(float(mf1), 6),
            "fpr": round(fpr, 6),
            "tnr": round(tnr, 6),
            "adr": round(adr, 6),
        }

    return results


# C Code Generator for models/models.h
def render_sklearn_tree_c(tree_model: DecisionTreeClassifier, func_name: str, indent: str = "\t") -> str:
    t = tree_model.tree_
    feat_map = getattr(tree_model, "_feat_map", list(range(13)))
    feat = t.feature
    thr = np.floor(t.threshold).astype(np.int64)
    left = t.children_left
    right = t.children_right
    val = t.value

    def emit_node(node: int, depth: int) -> List[str]:
        pad = indent * depth
        if left[node] == right[node]:
            pred = int(np.argmax(val[node][0]))
            return [f"{pad}return {pred};"]
        if int(thr[node]) < 0:
            # Unsigned u16 feature cannot be <= negative threshold: right branch always taken.
            return emit_node(int(right[node]), depth)
        f_idx = feat_map[int(feat[node])]
        t_val = min(65535, int(thr[node]))
        lines = [f"{pad}if (x->f[{f_idx}] <= {t_val}U) {{"]
        lines.extend(emit_node(int(left[node]), depth + 1))
        lines.append(f"{pad}}} else {{")
        lines.extend(emit_node(int(right[node]), depth + 1))
        lines.append(f"{pad}}}")
        return lines

    body = "\n".join(emit_node(0, 1))
    return (
        f"static __inline__ __attribute__((always_inline)) int {func_name}(const struct feat *x)\n"
        f"{{\n"
        f"\t(void)x;\n"
        f"{body}\n"
        f"}}\n"
    )


def render_rf_c(rf_model: RandomForestClassifier, cls_idx: int) -> str:
    parts = []
    n_est = len(rf_model.estimators_)
    for i, est in enumerate(rf_model.estimators_):
        parts.append(render_sklearn_tree_c(est, f"lapis_rf_c{cls_idx}_t{i}"))
    sum_expr = " + ".join(f"lapis_rf_c{cls_idx}_t{i}(x)" for i in range(n_est))
    maj = (n_est // 2) + 1
    parts.append(
        f"static __inline__ __attribute__((always_inline)) int lapis_rf_c{cls_idx}(const struct feat *x)\n"
        f"{{\n"
        f"\treturn ({sum_expr}) >= {maj} ? 1 : 0;\n"
        f"}}\n"
    )
    return "\n".join(parts)


def render_mlp_c(mlp: QuantizedMLP, cls_idx: int) -> str:
    lines = [
        f"static __inline__ __attribute__((always_inline)) int lapis_mlp_c{cls_idx}(const struct feat *x)",
        "{",
    ]
    # Emit active scaled inputs that actually appear with non-zero weight in at least one active neuron
    hidden = len(mlp.w2_q14)
    active_feats = [
        i for i in range(13)
        if mlp.scale_q14[i] != 0
        and any(mlp.w2_q14[h] != 0 and mlp.w1_q14[h][i] != 0 for h in range(hidden))
    ]
    if not active_feats:
        lines.append("\t(void)x;")
        lines.append(f"\treturn {1 if mlp.b2_q14 > 0 else 0};")
        lines.append("}\n")
        return "\n".join(lines)

    for i in active_feats:
        lines.append(f"\t__s64 x{i} = ((__s64)x->f[{i}] * {mlp.scale_q14[i]}LL) >> 14;")

    lines.append(f"\t__s64 score = {mlp.b2_q14}LL;")
    for h in range(hidden):
        if mlp.w2_q14[h] == 0:
            continue
        terms = [f"{mlp.b1_q14[h]}LL"]
        for i in active_feats:
            w = mlp.w1_q14[h][i]
            if w != 0:
                terms.append(f"(x{i} * {w}LL)")
        acc_expr = " + ".join(terms)
        lines.append(f"\t{{ __s64 h{h} = {acc_expr}; if (h{h} > 0) score += (h{h} * {mlp.w2_q14[h]}LL) >> 14; }}")

    lines.append("\treturn score > 0 ? 1 : 0;")
    lines.append("}\n")
    return "\n".join(lines)


def generate_models_h(final_models: dict, out_path: pathlib.Path, model_a_body: str = None) -> str:
    sections = []
    for k in range(C_N):
        cls_tag = CLS_NAMES[k]
        sections.append(f"/* Class {k}: C_{cls_tag} */")
        sections.append(render_sklearn_tree_c(final_models[k]["DT"], f"lapis_dt_c{k}"))
        sections.append(render_rf_c(final_models[k]["RF"], k))
        sections.append(render_mlp_c(final_models[k]["MLP"], k))

    body_code = "\n".join(sections)
    sha = hashlib.sha256(body_code.encode("utf-8")).hexdigest()[:16]

    if model_a_body is None:
        # Default verifier-safe 9-feature multiclass decision tree for lapis_model_a
        # (Will be updated with trained 9-feature tree by Pipeline 2 train_and_export_9feat.py)
        model_a_body = (
            "static __inline__ __attribute__((always_inline)) __u32 lapis_model_a(const __u64 *f)\n"
            "{\n"
            "\tif (!f) return LAPIS_MODE_UNK;\n"
            "\t/* 9-feature vector: 0=pkt_rate, 1=byte_rate, 2=arp, 3=syn, 4=udp, 5=icmp, 6=dns, 7=avg_sz, 8=uniq_ip */\n"
            "\tif (f[2] >= 15 && f[2] * 2 >= f[0]) return 1; /* ARP flood */\n"
            "\tif (f[6] >= 100 && f[6] * 2 >= f[0]) return 5; /* DNS amplification */\n"
            "\tif (f[3] >= 200 && f[3] * 2 >= f[0]) return 3; /* SYN flood */\n"
            "\tif (f[5] >= 50 && f[5] * 2 >= f[0]) return 2;  /* ICMP flood */\n"
            "\tif (f[4] >= 200 && f[4] * 2 >= f[0]) return 4; /* UDP flood */\n"
            "\treturn 0; /* Normal */\n"
            "}\n"
        )

    header = f"""/* AUTO-GENERATED BY ml_lapis/train_and_export.py -- DO NOT EDIT MANUALLY.
 * LAPIS ABI 10 In-Kernel Model Header (E13 Per-Class DT/RF/MLP + 9-Feature Model-A).
 *
 * Contract (include/lapis.h & bpf/timer.h):
 *   - Input x->f[0..12]: u16 in 0..32767 (enc[F_VS]==0 for C_TCP; enc[F_DROP]==0 always).
 *   - Generator-sensitive features F_SZMODE (f[9]) and F_BURST (f[10]) are ablated (weight 0).
 *   - Zero floating-point operations; all arithmetic is bounded integer / Q14 fixed-point.
 *   - Returns 0 (Normal), 1 (Attack), or -1 (unimplemented selector -> fallback to LAPIS-R).
 */
#ifndef LAPIS_MODELS_H
#define LAPIS_MODELS_H
#include "lapis.h"

#define LAPIS_MODELS_READY 1
#define LAPIS_MODELS_SHA   "{sha}"

{body_code}
static __inline__ __attribute__((always_inline)) int lapis_predict(__u32 cls, __u32 sel, const struct feat *x)
{{
	if (!x) return -1;
	switch (cls) {{
	case C_ARP:
		if (sel == 1) return lapis_dt_c0(x);
		if (sel == 2) return lapis_rf_c0(x);
		if (sel == 3) return lapis_mlp_c0(x);
		return -1;
	case C_ICMP:
		if (sel == 1) return lapis_dt_c1(x);
		if (sel == 2) return lapis_rf_c1(x);
		if (sel == 3) return lapis_mlp_c1(x);
		return -1;
	case C_TCP:
		if (sel == 1) return lapis_dt_c2(x);
		if (sel == 2) return lapis_rf_c2(x);
		if (sel == 3) return lapis_mlp_c2(x);
		return -1;
	case C_UDP:
		if (sel == 1) return lapis_dt_c3(x);
		if (sel == 2) return lapis_rf_c3(x);
		if (sel == 3) return lapis_mlp_c3(x);
		return -1;
	case C_DNS:
		if (sel == 1) return lapis_dt_c4(x);
		if (sel == 2) return lapis_rf_c4(x);
		if (sel == 3) return lapis_mlp_c4(x);
		return -1;
	default:
		return -1;
	}}
}}

/* LAPIS+A: 9-feature single-head multiclass model (0=normal, 1=ARP, 2=ICMP, 3=SYN, 4=UDP, 5=DNS). */
#define LAPIS_A_READY 1
{model_a_body}
#endif
"""
    out_path.write_text(header)
    return sha


def export_tree_json(tree_model: DecisionTreeClassifier) -> dict:
    t = tree_model.tree_
    feat_map = getattr(tree_model, "_feat_map", list(range(13)))
    feat = t.feature
    thr = np.floor(t.threshold).astype(np.int64)
    left = t.children_left
    right = t.children_right
    val = t.value

    def build_node(node_id: int):
        if left[node_id] == right[node_id]:
            return (255, 0, int(np.argmax(val[node_id][0])), 0, 0)
        lc = build_node(int(left[node_id]))
        rc = build_node(int(right[node_id]))
        if lc == rc:
            return lc
        f_idx = int(feat_map[int(feat[node_id])])
        t_val = max(0, int(thr[node_id]))
        return (f_idx, t_val, 0, lc, rc)

    root = build_node(0)
    nodes = []

    def flatten(node):
        idx = len(nodes)
        nodes.append(None)
        f_idx, t_val, label, lc, rc = node
        if f_idx != 255:
            l_idx = flatten(lc)
            r_idx = flatten(rc)
        else:
            l_idx, r_idx = 0, 0
        nodes[idx] = {
            "threshold": int(t_val),
            "feature": int(f_idx),
            "left": int(l_idx),
            "right": int(r_idx),
            "label": int(label),
        }
        return idx

    flatten(root)
    return {"count": len(nodes), "nodes": nodes}


def generate_models_json(final_models: dict, out_path: pathlib.Path, sha: str) -> None:
    per_class = []
    for k in range(C_N):
        dt_dict = export_tree_json(final_models[k]["DT"])
        rf_model = final_models[k]["RF"]
        feat_map = getattr(rf_model, "_feat_map", list(range(13)))
        rf_list = []
        for est in rf_model.estimators_:
            est._feat_map = feat_map
            rf_list.append(export_tree_json(est))
        mlp: QuantizedMLP = final_models[k]["MLP"]
        hidden = len(mlp.w2_q14)
        active_feats = [
            i for i in range(13)
            if mlp.scale_q14[i] != 0
            and any(mlp.w2_q14[h] != 0 and mlp.w1_q14[h][i] != 0 for h in range(hidden))
        ]
        scale = [int(mlp.scale_q14[i]) if i in active_feats else 0 for i in range(13)]
        bias = [0] * 16
        output = [0] * 16
        weight = [[0] * 13 for _ in range(16)]
        for h in range(min(hidden, 16)):
            if mlp.w2_q14[h] == 0:
                continue
            bias[h] = int(mlp.b1_q14[h])
            output[h] = int(mlp.w2_q14[h])
            for i in active_feats:
                weight[h][i] = int(mlp.w1_q14[h][i])
        intercept = int(mlp.b2_q14) if active_feats else (1 if mlp.b2_q14 > 0 else 0)
        per_class.append({
            "class": CLS_NAMES[k].lower(),
            "dt": dt_dict,
            "rf_count": len(rf_list),
            "rf": rf_list,
            "mlp_ready": 1,
            "mlp": {
                "scale": scale,
                "bias": bias,
                "output": output,
                "intercept": intercept,
                "weight": weight,
            },
        })
    out_path.write_text(json.dumps({
        "schema": "lapis-ml-e13-v10",
        "sha": sha,
        "ready": True,
        "per_class": per_class,
    }, indent=2) + "\n")


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description="LAPIS ABI 10 E13 Trainer & C Exporter")
    ap.add_argument(
        "--csv",
        default=str(repo_root / "ml_lapis/data/dataset_e13_full.csv"),
        help="Path to dataset_e13_full.csv",
    )
    ap.add_argument(
        "--out-header",
        default=str(repo_root / "models/models.h"),
        help="Output C header path",
    )
    ap.add_argument(
        "--out-metrics",
        default=str(repo_root / "ml_lapis/results/metrics_e13.json"),
        help="Output JSON metrics report",
    )
    args = ap.parse_args()

    rows = load_e13_csv(pathlib.Path(args.csv), source_filter="all")
    train_seed, holdout_seed = campaign_seeds(rows)
    holdout_rows = [row for row in rows if row["seed"] == holdout_seed]
    print(f"[train_and_export] Loaded {len(rows)} E13 rows from {args.csv}")

    print("[train_and_export] Evaluating Full E13 (13 features) vs Ablated E13 (F_SZMODE=0, F_BURST=0)...")
    cv_full, models_full = evaluate_cv_and_holdout(rows, ablate=False)
    mc_full = evaluate_multiclass_window_derivation(holdout_rows, models_full, ablate=False)

    cv_abl, models_abl = evaluate_cv_and_holdout(rows, ablate=True)
    mc_abl = evaluate_multiclass_window_derivation(holdout_rows, models_abl, ablate=True)

    # Export the ablated (generator-invariant) models to models/models.h
    # so that even when the kernel passes live F_SZMODE and F_BURST at runtime,
    # the deployed models never depend on traffic-generator artifacts!
    out_hdr = pathlib.Path(args.out_header)
    sha = generate_models_h(models_abl, out_hdr)
    out_json = out_hdr.with_suffix(".json")
    generate_models_json(models_abl, out_json, sha)
    print(f"[train_and_export] Exported C header -> {out_hdr} and canonical JSON -> {out_json} (SHA={sha})")

    # Save exact model predictions on all rows for C-vs-Python parity verification
    parity_vec_path = pathlib.Path(args.out_metrics).parent / "parity_vectors_e13.json"
    parity_vec_path.parent.mkdir(parents=True, exist_ok=True)
    parity_records = []
    for r in rows:
        k = r["cls"]
        enc_arr = np.array([r["enc"]], dtype=np.int64)
        p_dt = int(eval_sklearn_tree_int(models_abl[k]["DT"], enc_arr)[0])
        p_rf = int(eval_sklearn_rf_int(models_abl[k]["RF"], enc_arr)[0])
        p_mlp = int(models_abl[k]["MLP"].predict(enc_arr)[0])
        parity_records.append({
            "cls": k,
            "enc": r["enc"],
            "dt": p_dt,
            "rf": p_rf,
            "mlp": p_mlp,
        })
    parity_vec_path.write_text(json.dumps(parity_records))

    report = {
        "sha": sha,
        "total_rows": len(rows),
        "dataset_sha256": hashlib.sha256(pathlib.Path(args.csv).read_bytes()).hexdigest(),
        "train_seed": train_seed,
        "multiclass_holdout_seed": holdout_seed,
        "ablated_e13_production": {
            "per_class": cv_abl,
            "multiclass_window_derivation": mc_abl,
        },
        "full_e13_comparison": {
            "per_class": cv_full,
            "multiclass_window_derivation": mc_full,
        },
    }
    out_met = pathlib.Path(args.out_metrics)
    out_met.parent.mkdir(parents=True, exist_ok=True)
    out_met.write_text(json.dumps(report, indent=2))
    print(f"[train_and_export] Saved full metrics report -> {out_met}")

    print("\n=== Per-Class 5-Fold Grouped CV Summary (Ablated E13 Production Models) ===")
    for cls_name, info in cv_abl.items():
        print(f"Class C_{cls_name:<4} (N={info['samples']}, Atk={info['attack_samples']}):")
        for m in ("DT", "RF", "MLP"):
            c = info["grouped_5fold_cv"][m]
            h = info["cross_campaign_holdout_1001_to_2002"].get(m)
            holdout_result = (f"F1={h['f1']:.4f} | FPR={h['fpr']:.4f}" if h else "unavailable")
            print(
                f"  [{m:<3}] CV  F1={c['f1']:.4f} | ADR(Rec)={c['recall_adr']:.4f} | Prec={c['precision']:.4f} | FPR={c['fpr']:.4f} "
                f"|| Holdout {holdout_result}"
            )

    print("\n=== 6-Class Synchronized Holdout Windows ===")
    if not mc_abl:
        print("No complete holdout windows available.")
    for m, w in mc_abl.items():
        wf = mc_full[m]
        print(
            f"  [{m:<3}] Ablated: Acc={w['accuracy']:.4f} | Macro-F1={w['macro_f1']:.4f} | ADR={w['adr']:.4f} | FPR={w['fpr']:.4f} "
            f"(Full E13 Macro-F1={wf['macro_f1']:.4f})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

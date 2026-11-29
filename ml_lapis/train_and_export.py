#!/usr/bin/env python3
"""
LAPIS ABI 10 E13 format-5 dataset preparation and legacy model export.

The default path validates the selected format-5 split and constructs five
binary training matrices. Use --train-format5 to fit the ABI 10 bank and
--csv to reproduce historical models in a separate output directory.
The legacy path trains per-class classifiers across 3 model families:
  - sel = 1: Decision Tree (DT, max_depth <= 6)
  - sel = 2: Random Forest (RF, 5 trees, max_depth <= 5)
  - sel = 3: Quantized Q14 Multi-Layer Perceptron (MLP, 13 -> 8 -> 1, ReLU, int32_t)

Grounded in:
  - Sommer & Paxson (IEEE S&P 2010), "Outside the Closed World":
      Strict separation of training/validation contexts via StratifiedGroupKFold
      grouped by base arm, with a comparison against the deployed feature set.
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
import copy
import hashlib
import itertools
import json
import math
import pathlib
import sys
import tempfile
from typing import Dict, List, Optional, Tuple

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

from e13_format5 import ACTIVE_SLOTS, CLASSES, DATA_DIR, FORMAT, MASKED_SLOTS, SPLITS, corpus_lock, read_split
from pcap_to_e13 import base_arm
from validate_e13_dataset import check_manifest, check_row

C_ARP, C_ICMP, C_TCP, C_UDP, C_DNS, C_N = 0, 1, 2, 3, 4, 5
CLS_NAMES = ["ARP", "ICMP", "TCP", "UDP", "DNS"]
FEAT_NAMES = [
    "F_PPS", "F_PPSU", "F_UNVR", "F_VS", "F_NEWSRC", "F_UNIQ",
    "F_TOP1", "F_TOP8", "F_AVG", "F_SZMODE", "F_BURST", "F_BASE", "F_POOL"
]
Q14_ONE = 1 << 14  # 16384
LEGACY_DEPLOY_ABLATIONS = {4, 5, 9, 10}
SCALE_INVARIANT_ABLATIONS = MASKED_SLOTS
DEPLOY_ABLATIONS = SCALE_INVARIANT_ABLATIONS
ACTIVE_E13_FEATURES = list(ACTIVE_SLOTS)


def checked_format5_rows(directory, split, manifest):
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}")
    check_manifest(directory, manifest, splits=(split,), golden=False)
    rows = list(read_split(directory, split))
    if len(rows) != manifest["files"][f"{split}.jsonl.gz"]["rows"]:
        raise ValueError(f"{split} row count differs from manifest")
    for row in rows:
        check_row(row)
        if row["split"] != split:
            raise ValueError(f"{split} file contains a row from {row['split']}")
    return rows


def format5_matrices(rows, split):
    vectors = [[] for _ in range(C_N)]
    labels = [[] for _ in range(C_N)]
    groups = [[] for _ in range(C_N)]
    for row in rows:
        k = row["cls"]
        vectors[k].append(row["enc"])
        labels[k].append(row["ground_truth"]["y"])
        groups[k].append(row["parent_id"])
    result = {}
    for k in range(C_N):
        if set(labels[k]) != {0, 1}:
            raise ValueError(f"C_{CLS_NAMES[k]} lacks a binary label in {split}")
        x = np.asarray(vectors[k], dtype=np.int64)
        if np.any(x[:, sorted(DEPLOY_ABLATIONS)]):
            raise ValueError(f"masked feature nonzero in C_{CLS_NAMES[k]} matrix")
        result[k] = x, np.asarray(labels[k], dtype=np.int8), np.asarray(groups[k])
    return result


def load_format5_training_data(directory: pathlib.Path = DATA_DIR, split: str = "train") -> dict:
    """Return per-class (X, y, parent_groups) for exactly one serialized split."""
    with corpus_lock(directory):
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        return format5_matrices(checked_format5_rows(directory, split, manifest), split)


def load_e13_csv(csv_path: pathlib.Path, source_filter: str = "all") -> List[dict]:
    rows = []
    with csv_path.open("r", newline="") as f:
        rdr = csv.DictReader(f)
        for r in rdr:
            if r["source"] == "synthetic_domain_rand":
                raise ValueError("superseded synthetic CSV; use the format-5 dataset directory")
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
    """Bit-exact 13 -> H -> 1 MLP. Inputs use Q10, first-layer weights use Q12,
    and biases and output weights use Q14. The hidden accumulator starts in
    Q22 and shifts by eight before ReLU. The Q14 score has a zero decision boundary.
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
        format5: bool = False,
        sample_weight: Optional[np.ndarray] = None,
    ) -> "QuantizedMLP":
        zero_set = set(zero_feats) if zero_feats is not None else (DEPLOY_ABLATIONS if ablate_mask else set())
        if format5:
            zero_set |= MASKED_SLOTS
        X = X_train.astype(np.float64).copy()
        for zi in zero_set:
            X[:, zi] = 0.0

        # Scale to Q10 using a denominator that covers both the training
        # maximum and a minimum encoding range for each feature.
        max_vals = np.maximum(np.max(X, axis=0),
                              [180, 180, 1000, 1000, 120, 120, 1000, 1000, 1500, 1000, 32767, 220, 220])
        scale_q14 = []
        for i in range(13):
            if i in zero_set:
                scale_q14.append(0)
            elif format5:
                scale_q14.append(1024)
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
        if sample_weight is not None:
            # Integer weights work with older scikit-learn MLP versions too.
            # Replication applies the weight to the training loss only.
            fit_idx = np.repeat(np.arange(len(y_train)), sample_weight)
            X_fit, y_fit = X_norm[fit_idx], y_train[fit_idx]
        elif len(pos_idx) > 0 and len(neg_idx) > len(pos_idx):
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

        # First-layer weights use Q12. Q10 inputs times Q12 weights are
        # accumulated in Q22, then shifted back to Q14 before the output layer.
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
                    weight_q12 = round(float(W1[i, h]) * 4096.0)
                    row.append(max(-32768, min(32767, weight_q12)))
            w1_q14.append(row)
            b1_q14.append(int(round(float(b1[h]) * float(Q14_ONE))))

        w2_q14 = [int(round(float(W2[h]) * float(Q14_ONE))) for h in range(hidden)]
        b2_q14 = int(round(float(b2) * float(Q14_ONE)))

        qmlp = cls(scale_q14, w1_q14, b1_q14, w2_q14, b2_q14, ablate_mask=ablate_mask)
        if format5:
            return qmlp
        # Calibrate b2_q14 threshold on training data to maximize F1 with an explicit false-positive penalty,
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
        xq = ((X.astype(np.int64) & 0xFFFF) * self.scale_q14) >> 14
        acc = xq @ np.array(self.w1_q14, dtype=np.int64).T
        hidden = np.maximum(0, (acc + np.asarray(self.b1_q14, dtype=np.int64) * 256) >> 8)
        return self.b2_q14 + np.sum((hidden * self.w2_q14) >> 14, axis=1)

    def score_one(self, x: np.ndarray) -> int:
        xq = [0] * 13
        for i in range(13):
            val = int(x[i]) & 0xFFFF
            xq[i] = (val * self.scale_q14[i]) >> 14

        score = self.b2_q14
        for h in range(len(self.w2_q14)):
            acc = self.b1_q14[h] * 256
            w_row = self.w1_q14[h]
            for i in range(13):
                acc += xq[i] * w_row[i]
            acc >>= 8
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
    format5: bool = False,
    qmlp: Optional[QuantizedMLP] = None,
) -> Tuple[DecisionTreeClassifier, RandomForestClassifier, QuantizedMLP]:
    zero_set = set(zero_feats) if zero_feats is not None else (DEPLOY_ABLATIONS if ablate else set())
    if format5:
        zero_set |= MASKED_SLOTS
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
    mlp = qmlp if qmlp is not None else QuantizedMLP.from_sklearn(
        X, y,
        ablate_mask=ablate,
        seed=seed,
        hidden=int(mlp_cfg["hidden"]),
        alpha=float(mlp_cfg["alpha"]),
        learning_rate_init=float(mlp_cfg["learning_rate_init"]),
        zero_feats=zero_set,
        format5=format5,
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
    zero_set = set(zero_feats) if zero_feats is not None else (DEPLOY_ABLATIONS if ablate else set())
    train_seed, holdout_seed = campaign_seeds(rows)

    for k in range(C_N):
        k_rows = [r for r in rows if r["cls"] == k]
        if not k_rows:
            raise ValueError(f"class {CLS_NAMES[k]} is absent from training campaign {train_seed}")
        X = np.array([r["enc"] for r in k_rows], dtype=np.int64)
        y = np.array([r["y"] for r in k_rows], dtype=int)
        groups = np.array([base_arm(r["arm"]) for r in k_rows])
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


def evaluate_multiclass_window_derivation(
    rows: List[dict],
    final_models: dict,
    ablate: bool,
    zero_feats: Optional[set] = None,
) -> dict:
    """
    Evaluates the 6-class window-level multiclass derivation:
      0 = Normal, 1 = ARP, 2 = ICMP, 3 = TCP/SYN, 4 = UDP, 5 = DNS
    Across all synchronized 5-class kernel or domain-randomized windows.
    """
    zero_set = set(zero_feats) if zero_feats is not None else (DEPLOY_ABLATIONS if ablate else set())
    by_win: Dict[Tuple[str, int], Dict[int, dict]] = {}
    for r in rows:
        if r["source"] not in ("kernel_ev_window", "synthetic_domain_rand"):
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
                for zi in zero_set:
                    enc[:, zi] = 0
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
        terms = [f"{mlp.b1_q14[h] * 256}LL"]
        for i in active_feats:
            w = mlp.w1_q14[h][i]
            if w != 0:
                terms.append(f"(x{i} * {w}LL)")
        acc_expr = " + ".join(terms)
        lines.append(f"\t{{ __s64 h{h} = ({acc_expr}) >> 8; if (h{h} > 0) score += (h{h} * {mlp.w2_q14[h]}LL) >> 14; }}")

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
 *   - Input x->f[0..12]: u16 in 0..32767 (TCP F_VS is offered SYN fraction; F_DROP excluded).
 *   - Deployment excludes source cardinality and generator-sensitive size and timing features.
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


def generate_models_json(final_models: dict, out_path: pathlib.Path, sha: str, *, format5=False) -> None:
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
        dt_dict["format"] = FORMAT if format5 else 3 if mlp.ablate_mask else 1
        hidden = len(mlp.w2_q14)
        active_feats = [
            i for i in range(13)
            if mlp.scale_q14[i] != 0
            and any(mlp.w2_q14[h] != 0 and mlp.w1_q14[h][i] != 0 for h in range(hidden))
        ]
        if format5:
            active_feats = ACTIVE_SLOTS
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
                weight[h][i] = max(-32768, min(32767, int(mlp.w1_q14[h][i])))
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


HARD_BENIGN = {
    "flash_crowd", "shared_nat", "state_churn", "tcp_bulk_10g_profile",
    "tcp_short_high_cps", "tcp_syn_retransmit_restart", "quic_busy",
    "quic_initial_retry_migration", "game_server_busy", "dns_resolver_busy",
    "dns_cache_burst", "dns_retransmit_large_truncated",
}
SUSPECT_MAX_NORMAL_MARGIN = -3201
ATTACK_MAX_BENIGN_MARGIN = 9536
# One packet at minimum support contributes 128 Q14 units. Use a
# one-percent envelope for ratios (including the source-estimation contract)
# and one Q10 bin for average frame size.
BENIGN_RADIUS_Q14 = np.asarray([0, 0, 164, 164, 0, 0, 164, 164, 16, 0, 0, 164, 164])


def format5_envelope_mlp(x, y, hidden):
    """Initialize one-sided ReLUs at the training benign feature envelope."""
    scaled = x >> 4
    benign, attack = scaled[y == 0], scaled[y == 1]
    directions = []
    for f in ACTIVE_SLOTS:
        for sign in (1, -1):
            threshold = int((sign * benign[:, f]).max())
            detected = int(np.count_nonzero(sign * attack[:, f] > threshold + 12))
            directions.append((detected, f, sign, threshold))
    directions.sort(reverse=True)
    units = (directions + directions[:2])[:hidden]
    w1, b1, w2 = [], [], []
    for _, f, sign, threshold in units:
        row = [0] * 13
        row[f] = sign * 32767
        w1.append(row)
        b1.append(-round(16 * threshold * 32767 / 4096))
        w2.append(8 * Q14_ONE)
    return QuantizedMLP([1024 if f in ACTIVE_SLOTS else 0 for f in range(13)],
                        w1, b1, w2, SUSPECT_MAX_NORMAL_MARGIN)


def refit_format5_margin(fitted, x, y, weights, alpha):
    """Optimize the gap between the benign and attack margins on train."""
    from scipy.optimize import minimize
    from scipy.special import expit

    active = list(ACTIVE_SLOTS)
    features = (x[:, active] >> 4) / 1024.0
    hidden = len(fitted.w2_q14)
    n = hidden * len(active)
    initial = np.concatenate((np.asarray(fitted.w1_q14)[:, active].ravel() / 4096,
                              np.asarray(fitted.b1_q14) / Q14_ONE,
                              np.asarray(fitted.w2_q14) / Q14_ONE, [fitted.b2_q14 / Q14_ONE]))
    weights = weights / weights.sum()
    attack = y == 1

    def objective(theta):
        w = theta[:n].reshape(hidden, -1)
        bias, output = theta[n:n + hidden], theta[n + hidden:-1]
        pre = features @ w.T + bias
        act = np.maximum(pre, 0)
        margin = act @ output + theta[-1]
        error = np.where(attack, 1.0 - margin, margin + 0.5)
        softness = 0.125
        gap = softness * np.logaddexp(0, error / softness)
        loss = np.where(attack, gap, 15 * gap ** 2)
        d_margin = weights * expit(error / softness) * np.where(attack, -1, 30 * gap)
        d_pre = (d_margin[:, None] * output) * (pre > 0)
        reg = alpha * 0.05
        gradient = np.concatenate(((d_pre.T @ features + reg * w).ravel(),
                                   d_pre.sum(axis=0), d_margin @ act + reg * output, [d_margin.sum()]))
        return weights @ loss + reg / 2 * (np.square(w).sum() + output @ output), gradient

    bounds = [(-8, 32767 / 4096)] * n + [(-32, 32)] * hidden + [(-8, 8)] * hidden + [(-64, 64)]
    fitted_params = minimize(objective, initial, jac=True, method="L-BFGS-B", bounds=bounds,
                             options={"maxiter": 350}).x
    w1 = np.zeros((hidden, 13), dtype=np.int64)
    w1[:, active] = np.rint(fitted_params[:n].reshape(hidden, -1) * 4096).astype(np.int64)
    return QuantizedMLP(fitted.scale_q14, w1.tolist(),
                        np.rint(fitted_params[n:n + hidden] * Q14_ONE).astype(int).tolist(),
                        np.rint(fitted_params[n + hidden:-1] * Q14_ONE).astype(int).tolist(),
                        round(fitted_params[-1] * Q14_ONE))


def select_format5_mlp(x, y, hard, train_benign, validation, golden, overrides):
    from e13_evaluation import ATTACK, NORMAL, context, ml_levels, safety_cap, replay, transitions

    vctx = [(r["cls"], context(r)) for r in validation]
    vx = np.asarray([r["enc"] for r in validation])
    vy = np.asarray([r["ground_truth"]["y"] for r in validation], dtype=bool)
    benign = train_benign + [r for r in validation if not r["ground_truth"]["y"]] + golden
    bx = np.asarray([r["enc"] for r in benign])
    benign_lo = np.maximum(bx - BENIGN_RADIUS_Q14, 0) >> 4
    benign_hi = np.minimum(bx + BENIGN_RADIUS_Q14, Q14_ONE) >> 4
    cap_open = np.asarray([
        safety_cap(r["cls"], context(r, overrides.get((r["trace_id"], r["window"])))) > NORMAL
        for r in benign
    ])
    if not cap_open.any():
        raise ValueError("missing cap-open calibration windows")
    traces = {}
    for i, row in enumerate(validation):
        traces.setdefault(row["trace_id"], []).append(i)
    mixed = [sorted(indices, key=lambda i: validation[i]["window"]) for indices in traces.values()
             if vy[indices].any() and not vy[indices].all()]
    best = None
    best_key = None
    configs = itertools.product((8, 12, 16), (0.002, 0.02), (11, 42))

    def candidates():
        for hidden, alpha, seed in configs:
            penalty = 5
            weights = np.where(y == 1, 2, np.where(hard, penalty, 1))
            fitted = QuantizedMLP.from_sklearn(x, y, format5=True, seed=seed,
                                              hidden=hidden, alpha=alpha, sample_weight=weights)
            yield hidden, alpha, seed, penalty, "weighted_adam", fitted
            yield hidden, alpha, seed, penalty, "margin_refit", refit_format5_margin(fitted, x, y, weights, alpha)
        for hidden in (8, 12, 16):
            fitted = format5_envelope_mlp(x, y, hidden)
            for penalty in (2, 5):
                weights = np.where(y == 1, 2, np.where(hard, penalty, 1))
                yield hidden, 0.002, None, penalty, "envelope_margin_refit", refit_format5_margin(
                    fitted, x, y, weights, 0.002)

    positive = np.flatnonzero(vy)
    attack_capable = [i for i in positive if ml_levels(*vctx[i], 1000, NORMAL, 3)[0] == ATTACK]
    for hidden, alpha, seed, penalty, method, fitted in candidates():
        max_output = max(abs(w) for w in fitted.w2_q14)
        if max_output == 0 or max_output > (1 << 17):
            continue
        for gain in sorted({1.0, min(2.0, (1 << 17) / max_output), (1 << 17) / max_output}):
            mlp = copy.copy(fitted)
            mlp.w2_q14 = [round(w * gain) for w in fitted.w2_q14]
            mlp.b2_q14 = round(fitted.b2_q14 * gain)
            # Interval bound of the integer evaluator over each benign
            # neighborhood. Negative output weights use the lower ReLU bound.
            w = np.asarray(mlp.w1_q14, dtype=np.int64).T
            bias = 256 * np.asarray(mlp.b1_q14, dtype=np.int64)
            pos_w, neg_w = np.maximum(w, 0), np.minimum(w, 0)
            lo = np.maximum((benign_lo @ pos_w + benign_hi @ neg_w + bias) >> 8, 0)
            hi = np.maximum((benign_hi @ pos_w + benign_lo @ neg_w + bias) >> 8, 0)
            output = np.asarray(mlp.w2_q14, dtype=np.int64)
            margins = mlp.b2_q14 + ((np.where(output >= 0, hi, lo) * output) >> 14).sum(axis=1)
            shift = max(int(margins[cap_open].max()) - SUSPECT_MAX_NORMAL_MARGIN,
                        int(margins.max()) - ATTACK_MAX_BENIGN_MARGIN)
            mlp.b2_q14 -= shift
            margins = np.clip(mlp.decision_scores(vx), -32000, 32000)
            scores = (500 + ((margins + 63 * (margins > 0)) >> 6)).tolist()
            if any(transitions(replay([(*vctx[i], scores[i]) for i in indices], True))[1]
                   for indices in mixed):
                continue
            detected = sum(scores[i] >= 650 for i in attack_capable)
            proposed = sum(scores[i] >= 650 for i in positive)
            suspect = sum(scores[i] >= 450 for i in np.flatnonzero(~vy))
            key = (detected, -suspect, proposed, -hidden)
            if best_key is None or key > best_key:
                best_key = key
                best = mlp, dict(hidden=hidden, alpha=alpha, seed=seed, hard_benign_weight=penalty,
                                 attack_weight=2, method=method, output_gain=gain, margin_shift_q14=shift,
                                 validation_detected=detected, validation_proposed=proposed,
                                 validation_positives=int(vy.sum()), validation_raw_suspect=suspect)
    if best is None:
        raise ValueError("no MLP satisfies the format-5 validation gates")
    return best


def train_format5(directory, header, metrics, baseline_json):
    from threadpoolctl import threadpool_limits

    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
    from scripts.export_bundle_bank import generate_header, load_and_validate

    seed = 42
    with corpus_lock(directory):
        manifest = json.loads((directory / "manifest.json").read_text())
        check_manifest(directory, manifest, splits=(), golden=True)
        golden = json.loads((directory / "golden_vectors.json").read_text())
        training_rows = checked_format5_rows(directory, "train", manifest)
        validation = checked_format5_rows(directory, "validation", manifest)
    train = format5_matrices(training_rows, "train")
    format5_matrices(validation, "validation")
    worst = golden["worst_case_benign"]
    overrides = {(f["trace_id"], f["window"]): f["legacy_cap_inputs"] for f in golden["legacy_cap_contexts"]}
    hard = [[] for _ in range(C_N)]
    for row in training_rows:
        hard[row["cls"]].append(row["scenario"] in HARD_BENIGN)
    final_models, selection = {}, {}
    for k, (x, y, _) in train.items():
        with threadpool_limits(limits=1, user_api="blas"):
            mlp, selection[CLS_NAMES[k]] = select_format5_mlp(
                x, y, np.asarray(hard[k]),
                [r for r in training_rows if r["cls"] == k and not r["ground_truth"]["y"]],
                [r for r in validation if r["cls"] == k],
                [r for r in worst if r["cls"] == k], overrides)
        print(f"{CLS_NAMES[k]} {selection[CLS_NAMES[k]]}", flush=True)
        dt, rf, _ = train_models_for_class(x, y, seed=seed, format5=True, qmlp=mlp)
        final_models[k] = {"DT": dt, "RF": rf, "MLP": mlp}

    model_json = header.with_suffix(".json")
    header.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=header.parent) as staging:
        staged_json = pathlib.Path(staging) / model_json.name
        staged_header = pathlib.Path(staging) / header.name
        generate_models_json(final_models, staged_json, "", format5=True)
        validated, _ = load_and_validate(staged_json, None)
        block = generate_header(validated, None, name="lapis_format5_ml")
        sha = hashlib.sha256(block.encode()).hexdigest()[:16]
        generate_models_json(final_models, staged_json, sha, format5=True)
        staged_header.write_text(f"""/* Generated by ml_lapis/train_and_export.py. ABI 10 E13 format 5. */
#ifndef LAPIS_MODELS_H
#define LAPIS_MODELS_H
#include "lapis_ml.h"

#define LAPIS_MODELS_READY 1
#define LAPIS_MODELS_SHA "{sha}"

{block}
static inline int lapis_predict(__u32 cls, __u32 sel, const struct feat *enc)
{{
	int score = lapis_ml_predict(&lapis_format5_ml, cls, sel, enc);
	return score < 0 ? score : score > 500;
}}
#endif
""")
        # Freeze the serialized candidate before the first holdout read and
        # leave the deployed files in place if an acceptance check fails.
        with corpus_lock(directory):
            holdout = checked_format5_rows(directory, "holdout", manifest)
        report = evaluate_format5(validated["per_class"], holdout, golden, overrides, baseline_json)
        report.update(bank_sha=sha, training_seed=seed,
                      dataset_sha256={name: info["sha256"] for name, info in manifest["files"].items()},
                      calibration=["train benign", "validation benign", "golden worst-case benign"],
                      benign_radius_q14=BENIGN_RADIUS_Q14.tolist(), mlp_selection=selection)
        metrics.parent.mkdir(parents=True, exist_ok=True)
        metrics.write_text(json.dumps(report, indent=2) + "\n")
        if (any(r["raw_attack"] for split in report["benign"].values() for r in split.values())
                or any(r["after_suspect"] for r in report["benign"]["golden"].values())):
            raise ValueError("format-5 MLP exceeded the benign score gates")
        if any(r["mlp_flaps"] for r in report["mixed_near_threshold_replay"].values()):
            raise ValueError("format-5 MLP flapped on the near-threshold replay")
        if any(r["mismatches"] for r in report["scale_joint"].values()):
            raise ValueError("joint scale invariance failed")
        for staged, target in ((staged_json, model_json), (staged_header, header)):
            if not target.exists() or staged.read_bytes() != target.read_bytes():
                staged.replace(target)
    print(f"Exported format-5 bank {sha} and replay metrics to {metrics}")


def evaluate_format5(bank, holdout, golden, overrides, baseline_json):
    from e13_evaluation import (
        ATTACK, NORMAL, attack_counts, bank_scores, context, legacy_encoding,
        ml_levels, near_threshold_replay, replay,
    )

    baseline = json.loads(baseline_json.read_text())["per_class"]
    all_benign = {
        "golden": golden["worst_case_benign"],
        "holdout": [r for r in holdout if not r["ground_truth"]["y"]],
    }
    benign_metrics = {}
    for split, rows in all_benign.items():
        benign_metrics[split] = {}
        for row in rows:
            scenario = benign_metrics[split].setdefault(
                row["scenario"], dict(windows=0, before_suspect=0, before_attack=0, after_suspect=0,
                                      after_attack=0, after_dt_attack=0, after_rf_attack=0,
                                      raw_suspect=0, raw_attack=0,
                                      hard_override=0))
            k = row["cls"]
            c = context(row, overrides.get((row["trace_id"], row["window"])))
            before = bank_scores(baseline[k], legacy_encoding(row, c))[2]
            dt, rf, after = bank_scores(bank[k], row["enc"])
            scenario["raw_suspect"] += after >= 450
            scenario["raw_attack"] += after >= 650
            for name, score in (("before", before), ("after", after)):
                level, _ = ml_levels(k, c, score, NORMAL, 3)
                scenario[name + "_suspect"] += level > NORMAL
                scenario[name + "_attack"] += level == ATTACK
            scenario["after_dt_attack"] += ml_levels(k, c, dt, NORMAL, 3)[0] == ATTACK
            scenario["after_rf_attack"] += ml_levels(k, c, rf, NORMAL, 3)[0] == ATTACK
            scenario["hard_override"] += replay([(k, c, after)], True)[0] == ATTACK
            scenario["windows"] += 1
    scale = {}
    reference = {}
    for row in golden["scale"]:
        if row["case"] != "joint":
            continue
        k = CLASSES.index(row["class"])
        scores = bank_scores(bank[k], row["expected_enc"])
        original = reference.setdefault(k, scores)
        result = scale.setdefault(row["rate_pps"], dict(comparisons=0, mismatches=0))
        result["comparisons"] += len(scores)
        result["mismatches"] += sum(x != y for x, y in zip(scores, original))
    return dict(
        baseline_sha256=hashlib.sha256(baseline_json.read_bytes()).hexdigest(),
        benign=benign_metrics, holdout_recall=attack_counts(bank, holdout),
        scale_joint=scale, mixed_near_threshold_replay=near_threshold_replay(bank, holdout),
    )


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description="Prepare E13 format-5 matrices or explicitly export legacy models")
    sources = ap.add_mutually_exclusive_group()
    sources.add_argument("--dataset-dir", type=pathlib.Path, help=f"Format-5 dataset directory (default: {DATA_DIR})")
    sources.add_argument(
        "--csv",
        help="Historical pre-format-5 CSV for legacy training and export",
    )
    ap.add_argument("--train-format5", action="store_true", help="Fit and export the format-5 candidate bank")
    ap.add_argument("--baseline-json", type=pathlib.Path, help="Format-3 bank for the paired proxy replay")
    ap.add_argument("--split", choices=SPLITS, help="Format-5 split to prepare (default: train)")
    ap.add_argument("--out-header", help="C header output path")
    ap.add_argument(
        "--out-metrics",
        help="Metrics output path",
    )
    args = ap.parse_args()

    if args.train_format5:
        if args.csv or args.split or not args.baseline_json:
            ap.error("--train-format5 requires --baseline-json and uses the predefined dataset splits")
        train_format5(args.dataset_dir or DATA_DIR,
                      pathlib.Path(args.out_header or repo_root / "models/models.h"),
                      pathlib.Path(args.out_metrics or repo_root / "ml_lapis/results/metrics_e13_format5.json"),
                      args.baseline_json)
        return 0
    if args.baseline_json:
        ap.error("--baseline-json requires --train-format5")
    if args.csv is None:
        if args.out_header is not None or args.out_metrics is not None:
            ap.error("--out-header and --out-metrics require --train-format5 or --csv")
        split = args.split or "train"
        try:
            matrices = load_format5_training_data(args.dataset_dir or DATA_DIR, split)
        except (ValueError, OSError, KeyError, TypeError) as error:
            ap.exit(1, f"E13 format-5 preparation failed: {error}\n")
        for k, (x, y, groups) in matrices.items():
            print(f"{split} C_{CLS_NAMES[k]}: {x.shape[0]} x {x.shape[1]}, "
                  f"NORMAL={np.count_nonzero(y == 0)}, ATTACK={np.count_nonzero(y == 1)}, "
                  f"parents={len(np.unique(groups))}")
        return 0

    if args.split is not None:
        ap.error("--split is only available for format-5 datasets")
    args.out_header = pathlib.Path(args.out_header or repo_root / "ml_lapis/results/legacy/models.h")
    if args.out_header.with_suffix(".json").resolve() == (repo_root / "models/models.json").resolve():
        ap.error("choose a separate legacy output path for --csv")
    args.out_header.parent.mkdir(parents=True, exist_ok=True)
    args.out_metrics = args.out_metrics or repo_root / "ml_lapis/results/metrics_e13.json"
    rows = load_e13_csv(pathlib.Path(args.csv), source_filter="all")
    train_seed, holdout_seed = campaign_seeds(rows)
    holdout_rows = [row for row in rows if row["seed"] == holdout_seed]
    print(f"[train_and_export] Loaded {len(rows)} E13 rows from {args.csv}")

    print(f"[train_and_export] Comparing full E13 and deployed E13 (zero features {sorted(DEPLOY_ABLATIONS)})")
    cv_full, models_full = evaluate_cv_and_holdout(rows, ablate=False)
    mc_full = evaluate_multiclass_window_derivation(holdout_rows, models_full, ablate=False)

    cv_abl, models_abl = evaluate_cv_and_holdout(rows, ablate=True)
    mc_abl = evaluate_multiclass_window_derivation(holdout_rows, models_abl, ablate=True)

    # Export the deployed feature set and preserve full-feature models for comparison.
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
            "zero_features": sorted(DEPLOY_ABLATIONS),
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

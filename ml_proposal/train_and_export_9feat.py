#!/usr/bin/env python3
"""
LAPIS — Pipeline 2: 9-Feature Multiclass Training, C Export & eBPF Certification
Implements the 9-feature 6-class multiclass ML pipeline matching `bpf/amod.h` counters:

  Features (9):
    [0] packet_rate, [1] byte_rate, [2] arp_count, [3] syn_count, [4] udp_count,
    [5] icmp_count, [6] dns_count, [7] avg_packet_size, [8] unique_src_ip (HLL m=1024, b=10 matching bpf/amod.h)
  Classes (6):
    0=Normal, 1=ARP Flood, 2=ICMP Flood, 3=SYN Flood, 4=UDP Flood, 5=DNS Amplification

Trains and evaluates the demo models using the LAPIS campaign dataset
(`ml_proposal/data/dataset_campaign_9feat_1s.csv`).

Exports:
  - `ml_proposal/models/{dt_final.h, rf_final.h, mlp_final.h}`
  - Updates `lapis_model_a(const __u64 *f)` in `models/models.h`
  - Verifies 100.0000% C-vs-Python numerical parity across all 3 exported headers
  - Compiles & loads `ml_proposal/xdp_verifier_stub.c` with `clang-18 -O2 -target bpf` to certify
    Linux 6.8 eBPF verifier acceptance and instruction complexity.
"""

from __future__ import annotations
import argparse
import json
import math
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd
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

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "testbed" / "common"))
from ml_schedule import base_arm

FEATURE_COLS = [
    "packet_rate", "byte_rate", "arp_count", "syn_count", "udp_count",
    "icmp_count", "dns_count", "avg_packet_size", "unique_src_ip"
]
CLASS_NAMES = [
    "Normal", "ARP Flood", "ICMP Flood", "SYN Flood", "UDP Flood", "DNS Amplification"
]
Q14_ONE = 1 << 14
MAX_INPUT = (600_000_000, 50_000_000_000, 600_000_000, 600_000_000, 600_000_000,
             600_000_000, 600_000_000, 65_535, 0xFFFFFFFF)


def log_input(value: int, feature: int) -> int:
    if feature == 7 or value < 8:
        return value
    bit = value.bit_length() - 1
    return (bit - 2) * 8 + ((value >> (bit - 3)) & 7)


def encode_inputs(X: np.ndarray) -> np.ndarray:
    return np.array([[log_input(int(v), i) for i, v in enumerate(row)] for row in X],
                    dtype=np.int64).reshape(-1, len(FEATURE_COLS))


# Integer-Exact Multiclass Evaluators & Q14 Multiclass MLP
def eval_tree_mc_int(tree_model: DecisionTreeClassifier, X: np.ndarray) -> np.ndarray:
    # For integer X, x <= threshold is mathematically identical to x <= floor(threshold)
    return tree_model.predict(X).astype(int)


def eval_rf_mc_int(rf_model: RandomForestClassifier, X: np.ndarray) -> np.ndarray:
    N = X.shape[0]
    votes = np.zeros((N, 6), dtype=int)
    for est in rf_model.estimators_:
        p = eval_tree_mc_int(est, X)
        votes[np.arange(N), p] += 1
    return np.argmax(votes, axis=1).astype(int)


class QuantizedMulticlassMLP:
    """Bit-exact 9 -> H -> 6 LAPIS+A MLP. Log-encode rates and source count,
    then center and scale the clipped features to Q10. Q12 weights and Q14
    biases produce Q14 output scores. Ties select the first class.
    """

    def __init__(
        self,
        clip_max: List[int],
        mean_int: List[int],
        scale_q14: List[int],
        w0_q14: List[List[int]],
        b0_q14: List[int],
        w1_q14: List[List[int]],
        b1_q14: List[int],
    ):
        self.clip_max = list(clip_max)
        self.mean_int = list(mean_int)
        self.scale_q14 = list(scale_q14)
        self.w0_q14 = [list(r) for r in w0_q14]
        self.b0_q14 = list(b0_q14)
        self.w1_q14 = [list(r) for r in w1_q14]
        self.b1_q14 = list(b1_q14)

    @classmethod
    def from_sklearn(
        cls,
        X_train: np.ndarray,
        y_train: np.ndarray,
        hidden: int = 16,
        alpha: float = 1e-3,
        learning_rate_init: float = 0.008,
        zero_feats: set = None,
        seed: int = 42,
    ) -> "QuantizedMulticlassMLP":
        zero_set = set(zero_feats) if zero_feats else set()
        X_use = encode_inputs(X_train)
        for zi in zero_set:
            X_use[:, zi] = 0

        # Bound the fixed-point input over the declared operating envelope,
        # including 400 Gbit/s and cardinalities well beyond the lab corpus.
        clip_max, mean_int, scale_q14 = [], [], []
        X_clamped = np.empty_like(X_use)
        for i, maximum in enumerate(MAX_INPUT):
            cmax = log_input(maximum, i)
            col = np.clip(X_use[:, i], 0, cmax)
            X_clamped[:, i] = col
            mean = int(round(float(np.mean(col))))
            std = max(1.0, float(np.std(col)))
            scale = min(round(Q14_ONE * 1024 / std), 32767 * Q14_ONE // max(mean, cmax - mean))
            clip_max.append(cmax)
            mean_int.append(mean)
            scale_q14.append(max(1, scale) if i not in zero_set else 0)

        X_q = np.zeros_like(X_clamped, dtype=np.int64)
        for i in range(9):
            X_q[:, i] = np.clip(((X_clamped[:, i] - mean_int[i]) * scale_q14[i]), -32768 * Q14_ONE, 32767 * Q14_ONE) >> 14

        X_float = X_q.astype(np.float64) / 1024.0

        # Class-balanced sampling for MLP training
        rng = np.random.RandomState(seed)
        counts = [np.sum(y_train == c) for c in range(6)]
        target_n = min(max(counts), 8000)
        bal_indices = []
        for c in range(6):
            idx_c = np.where(y_train == c)[0]
            if len(idx_c) == 0:
                continue
            replace = len(idx_c) < target_n
            chosen = rng.choice(idx_c, size=target_n if replace else min(len(idx_c), target_n), replace=replace)
            bal_indices.append(chosen)
        bal_idx = np.concatenate(bal_indices)
        rng.shuffle(bal_idx)

        mlp = MLPClassifier(
            hidden_layer_sizes=(hidden,),
            activation="relu",
            solver="adam",
            alpha=alpha,
            learning_rate_init=learning_rate_init,
            max_iter=200,
            # The outer group split is the validation boundary. An internal
            # row split would put oversampled duplicates on both sides.
            early_stopping=False,
            n_iter_no_change=10,
            random_state=seed,
        )
        mlp.fit(X_float[bal_idx], y_train[bal_idx])

        W0 = mlp.coefs_[0]       # (9, H)
        b0 = mlp.intercepts_[0]  # (H,)
        W1_raw = mlp.coefs_[1]       # (H, n_classes)
        b1_raw = mlp.intercepts_[1]  # (n_classes,)
        W1 = np.zeros((hidden, 6), dtype=np.float64)
        b1 = np.full(6, -10.0, dtype=np.float64)
        for idx_c, cls_val in enumerate(mlp.classes_):
            W1[:, int(cls_val)] = W1_raw[:, idx_c]
            b1[int(cls_val)] = b1_raw[idx_c]

        w0_q14 = [[int(round(float(W0[i, j]) * 4096.0)) for i in range(9)] for j in range(hidden)]
        b0_q14 = [int(round(float(b0[j]) * float(Q14_ONE))) for j in range(hidden)]
        w1_q14 = [[int(round(float(W1[j, c]) * 4096.0)) for j in range(hidden)] for c in range(6)]
        b1_q14 = [int(round(float(b1[c]) * float(Q14_ONE))) for c in range(6)]

        return cls(clip_max, mean_int, scale_q14, w0_q14, b0_q14, w1_q14, b1_q14)

    def predict_one(self, x: np.ndarray) -> int:
        xq = [0] * 9
        for i in range(9):
            v = log_input(int(x[i]), i)
            if v > self.clip_max[i]:
                v = self.clip_max[i]
            diff = v - self.mean_int[i]
            prod = diff * self.scale_q14[i]
            if prod > 32767 * Q14_ONE:
                prod = 32767 * Q14_ONE
            elif prod < -32768 * Q14_ONE:
                prod = -32768 * Q14_ONE
            xq[i] = prod >> 14

        H = len(self.b0_q14)
        h_out = [0] * H
        for j in range(H):
            acc = self.b0_q14[j] * 256
            row = self.w0_q14[j]
            for i in range(9):
                acc += xq[i] * row[i]
            h_out[j] = max(0, acc >> 8)

        best_c = 0
        best_score = -0x7FFFFFFFFFFFFFFF
        for c in range(6):
            acc = self.b1_q14[c]
            row = self.w1_q14[c]
            for j in range(H):
                acc += (h_out[j] * row[j]) >> 12
            if c == 0 or acc > best_score:
                best_score = acc
                best_c = c
        return best_c

    def predict(self, X: np.ndarray) -> np.ndarray:
        cmax = np.array(self.clip_max, dtype=np.int64)
        mean = np.array(self.mean_int, dtype=np.int64)
        scale = np.array(self.scale_q14, dtype=np.int64)
        w0 = np.array(self.w0_q14, dtype=np.int64)  # (H, 9)
        b0 = np.array(self.b0_q14, dtype=np.int64)  # (H,)
        w1 = np.array(self.w1_q14, dtype=np.int64)  # (6, H)
        b1 = np.array(self.b1_q14, dtype=np.int64)  # (6,)

        v = np.minimum(encode_inputs(X), cmax)
        diff = v - mean
        prod = np.clip(diff * scale, -32768 * Q14_ONE, 32767 * Q14_ONE)
        xq = prod >> 14  # (N, 9)

        h = np.maximum(0, (b0 * 256 + xq @ w0.T) >> 8)  # (N, H)
        N = X.shape[0]
        scores = np.zeros((N, 6), dtype=np.int64)
        for c in range(6):
            scores[:, c] = b1[c] + np.sum((h * w1[c]) >> 12, axis=1)
        return np.argmax(scores, axis=1).astype(int)


# C Header Code Generators (ml_proposal/xdp_verifier_stub.c & models/models.h Compatible)
def render_9feat_dt_header(dt: DecisionTreeClassifier, func_name: str = "predict_ddos", ret_type: str = "int", arg_name: str = "features") -> str:
    t = dt.tree_
    feat = t.feature
    thr = np.floor(t.threshold).astype(np.int64)
    left = t.children_left
    right = t.children_right
    val = t.value
    classes = dt.classes_

    def emit(node: int, depth: int) -> List[str]:
        pad = "    " * depth
        if left[node] == right[node]:
            c = int(classes[int(np.argmax(val[node][0]))])
            return [f"{pad}return {c};"]
        if int(thr[node]) < 0:
            # Unsigned u64 feature cannot be <= negative threshold: right branch always taken.
            return emit(int(right[node]), depth)
        f_idx = int(feat[node])
        t_val = int(thr[node])
        lines = [f"{pad}if ({arg_name}[{f_idx}] <= {t_val}ULL) {{"]
        lines.extend(emit(int(left[node]), depth + 1))
        lines.append(f"{pad}}} else {{")
        lines.extend(emit(int(right[node]), depth + 1))
        lines.append(f"{pad}}}")
        return lines

    body = "\n".join(emit(0, 1))
    return (
        f"static __inline__ __attribute__((always_inline)) {ret_type} {func_name}(const __u64 *{arg_name})\n"
        f"{{\n"
        f"    if (!{arg_name}) return 0;\n"
        f"{body}\n"
        f"}}\n"
    )


def render_9feat_rf_header(rf: RandomForestClassifier) -> str:
    parts = [
        "/* AUTO-GENERATED 9-Feature Random Forest Header (LAPIS+A, bpf/amod.h) */",
        "#ifndef RF_FINAL_H",
        "#define RF_FINAL_H",
        "#include <linux/types.h>",
        "",
    ]
    n_est = len(rf.estimators_)
    for i, est in enumerate(rf.estimators_):
        parts.append(render_9feat_dt_header(est, func_name=f"rf_tree_{i}", ret_type="int", arg_name="features"))
    parts.append("static __inline__ __attribute__((always_inline)) int predict_ddos(const __u64 *features)")
    parts.append("{")
    parts.append("    int votes[6] = {0, 0, 0, 0, 0, 0};")
    for i in range(n_est):
        parts.append(f"    {{ int p = rf_tree_{i}(features); if (p >= 0 && p < 6) votes[p]++; }}")
    parts.append("    int best_c = 0, best_v = votes[0];")
    parts.append("    #pragma unroll")
    parts.append("    for (int c = 1; c < 6; c++) {")
    parts.append("        if (votes[c] > best_v) { best_v = votes[c]; best_c = c; }")
    parts.append("    }")
    parts.append("    return best_c;")
    parts.append("}")
    parts.append("static __inline__ __attribute__((always_inline)) int rf_final_predict(const int *f, int n)")
    parts.append("{")
    parts.append("    (void)n; __u64 u[9];")
    parts.append("    #pragma unroll")
    parts.append("    for (int i = 0; i < 9; i++) u[i] = f[i] > 0 ? (__u64)f[i] : 0ULL;")
    parts.append("    return predict_ddos(u);")
    parts.append("}")
    parts.append("#endif")
    return "\n".join(parts) + "\n"


def render_9feat_mlp_header(mlp: QuantizedMulticlassMLP) -> str:
    H = len(mlp.b0_q14)
    cmax_str = ", ".join(f"{v}ULL" for v in mlp.clip_max)
    mean_str = ", ".join(f"{v}LL" for v in mlp.mean_int)
    scale_str = ", ".join(f"{v}LL" for v in mlp.scale_q14)
    b0_str = ", ".join(f"{v}LL" for v in mlp.b0_q14)
    b1_str = ", ".join(f"{v}LL" for v in mlp.b1_q14)
    w0_rows = [", ".join(f"{v}LL" for v in row) for row in mlp.w0_q14]
    w1_rows = [", ".join(f"{v}LL" for v in row) for row in mlp.w1_q14]
    w0_str = ",\n    ".join(f"{{{r}}}" for r in w0_rows)
    w1_str = ",\n    ".join(f"{{{r}}}" for r in w1_rows)

    return f"""/* AUTO-GENERATED 9-Feature Q14 Fixed-Point MLP Header (LAPIS+A, bpf/amod.h) */
#ifndef MLP_FINAL_H
#define MLP_FINAL_H
#include <linux/types.h>
#include "lapis_prim.h"

static const __u64 MLP_CLIP_MAX[9] = {{{cmax_str}}};
static const __s64 MLP_MEAN[9]     = {{{mean_str}}};
static const __s64 MLP_SCALE[9]    = {{{scale_str}}};
static const __s64 MLP_B0[{H}]     = {{{b0_str}}};
static const __s64 MLP_W0[{H}][9]  = {{
    {w0_str}
}};
static const __s64 MLP_B1[6]       = {{{b1_str}}};
static const __s64 MLP_W1[6][{H}]  = {{
    {w1_str}
}};

static __inline__ __attribute__((always_inline)) int predict_ddos(const __u64 *features)
{{
    __s64 xq[9];
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int i = 0; i < 9; i++) {{
        __u64 v = i == 7 ? features[i] : q_log2(features[i]);
        if (v > MLP_CLIP_MAX[i]) v = MLP_CLIP_MAX[i];
        __s64 diff = (__s64)v - MLP_MEAN[i];
        __s64 prod = diff * MLP_SCALE[i];
        if (prod > 536854528LL) prod = 536854528LL;
        else if (prod < -536870912LL) prod = -536870912LL;
        xq[i] = prod >> 14;
    }}

    __s64 h[{H}];
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int j = 0; j < {H}; j++) {{
        __s64 acc = MLP_B0[j] * 256;
#ifdef __clang__
        #pragma clang loop unroll(disable)
#endif
        for (int i = 0; i < 9; i++) acc += xq[i] * MLP_W0[j][i];
        h[j] = acc > 0 ? acc >> 8 : 0;
    }}

    int best_c = 0;
    __s64 best_s = 0;
#ifdef __clang__
    #pragma clang loop unroll(disable)
#endif
    for (int c = 0; c < 6; c++) {{
        __s64 acc = MLP_B1[c];
#ifdef __clang__
        #pragma clang loop unroll(disable)
#endif
        for (int j = 0; j < {H}; j++) acc += (h[j] * MLP_W1[c][j]) >> 12;
        if (c == 0 || acc > best_s) {{ best_s = acc; best_c = c; }}
    }}
    return best_c;
}}

static __inline__ __attribute__((always_inline)) int mlp_final_predict(const int *f)
{{
    __u64 u[9];
    #pragma unroll
    for (int i = 0; i < 9; i++) u[i] = f[i] > 0 ? (__u64)f[i] : 0ULL;
    return predict_ddos(u);
}}
#endif
"""


def export_prop_tree_json(tree_model: DecisionTreeClassifier) -> dict:
    """Export a 9-feature sklearn DecisionTreeClassifier as an ABI 10 DAG dict."""
    t = tree_model.tree_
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
        f_idx = int(feat[node_id])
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


def generate_models_prop_json(
    dt_model: DecisionTreeClassifier,
    rf_model: RandomForestClassifier,
    mlp_model: QuantizedMulticlassMLP,
    out_path: pathlib.Path,
    sha: str = None,
) -> None:
    """Write canonical ABI 10 LAPIS+A model metadata (`models/models_prop.json`)."""
    hidden_cap = 12
    h_actual = len(mlp_model.b0_q14)
    if h_actual > hidden_cap:
        raise ValueError(f"Proposal MLP hidden size {h_actual} exceeds ABI 10 ML_PROP_HIDDEN={hidden_cap}")
    bias = [int(mlp_model.b0_q14[h]) if h < h_actual else 0 for h in range(hidden_cap)]
    weight = [
        [int(mlp_model.w0_q14[h][i]) for i in range(9)] if h < h_actual else [0] * 9
        for h in range(hidden_cap)
    ]
    output = [
        [int(mlp_model.w1_q14[c][h]) if h < h_actual else 0 for h in range(hidden_cap)]
        for c in range(6)
    ]
    if any(not -32768 <= value <= 32767 for matrix in (weight, output) for row in matrix for value in row):
        raise ValueError("Q12 weight outside ABI 10 signed 16-bit storage")
    prop_rf = [export_prop_tree_json(est) for est in rf_model.estimators_]
    payload = {
        "schema": "lapis-ml-proposal-v10",
        "ready": True,
        "prop_dt": {**export_prop_tree_json(dt_model), "format": 1},
        "prop_rf_count": len(prop_rf),
        "prop_rf": prop_rf,
        "prop_mlp_ready": 1,
        "prop_mlp": {
            "clip": [int(v) for v in mlp_model.clip_max],
            "mean": [int(v) for v in mlp_model.mean_int],
            "scale": [int(v) for v in mlp_model.scale_q14],
            "bias": bias,
            "weight": weight,
            "intercept": [int(v) for v in mlp_model.b1_q14],
            "output": output,
        },
    }
    if sha is not None:
        payload["sha"] = sha
    out_path.write_text(json.dumps(payload, indent=2) + "\n")


# Metrics, Parity & Linux 6.8 eBPF Verifier Certification
def compute_mc_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    acc = accuracy_score(y_true, y_pred)
    mp = precision_score(y_true, y_pred, average="macro", zero_division=0)
    mr = recall_score(y_true, y_pred, average="macro", zero_division=0)
    mf1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
    per_cls_f1 = f1_score(y_true, y_pred, labels=list(range(6)), average=None, zero_division=0)

    norm_mask = y_true == 0
    atk_mask = y_true > 0
    fpr = float(np.mean(y_pred[norm_mask] != 0)) if np.any(norm_mask) else 0.0
    tnr = 1.0 - fpr
    adr = float(np.mean(y_pred[atk_mask] == y_true[atk_mask])) if np.any(atk_mask) else 0.0

    return {
        "accuracy": round(float(acc), 6),
        "macro_precision": round(float(mp), 6),
        "macro_recall": round(float(mr), 6),
        "macro_f1": round(float(mf1), 6),
        "fpr": round(fpr, 6),
        "tnr": round(tnr, 6),
        "adr": round(adr, 6),
        "per_class_f1": {CLASS_NAMES[c]: round(float(per_cls_f1[c]), 6) for c in range(6)},
    }


def verify_9feat_c_parity(hdr_path: pathlib.Path, X: np.ndarray, py_preds: np.ndarray) -> dict:
    harness_code = f"""
#include <stdio.h>
#include <linux/types.h>
#include "{hdr_path.resolve()}"

int main(void) {{
    unsigned long long f[9];
    int exp;
    unsigned long total = 0, mism = 0;
    while (scanf("%llu %llu %llu %llu %llu %llu %llu %llu %llu %d",
                 &f[0], &f[1], &f[2], &f[3], &f[4], &f[5], &f[6], &f[7], &f[8], &exp) == 10) {{
        __u64 feat[9];
        for (int i = 0; i < 9; i++) feat[i] = (__u64)f[i];
        int c_pred = predict_ddos(feat);
        if (c_pred != exp) mism++;
        total++;
    }}
    printf("{{\\"total\\": %lu, \\"mismatches\\": %lu}}\\n", total, mism);
    return mism == 0 ? 0 : 1;
}}
"""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = pathlib.Path(tmpdir)
        c_file = tmp / "p9.c"
        bin_file = tmp / "p9"
        c_file.write_text(harness_code)
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unknown-pragmas", f"-I{pathlib.Path(__file__).resolve().parents[1] / 'include'}", str(c_file), "-o", str(bin_file)], check=True)
        lines = [
            f"{int(X[i,0])} {int(X[i,1])} {int(X[i,2])} {int(X[i,3])} {int(X[i,4])} {int(X[i,5])} {int(X[i,6])} {int(X[i,7])} {int(X[i,8])} {int(py_preds[i])}\n"
            for i in range(len(py_preds))
        ]
        proc = subprocess.run([str(bin_file)], input="".join(lines), text=True, capture_output=True, check=True)
        return json.loads(proc.stdout.strip())


def certify_ebpf_verifier(hdr_path: pathlib.Path, model_tag: str) -> dict:
    """Compile ml_proposal/xdp_verifier_stub.c with hdr_path and load it into the Linux eBPF verifier."""
    stub = pathlib.Path(__file__).resolve().parent / "xdp_verifier_stub.c"
    type_macro = {
        "dt": "-DMODEL_TYPE_DT=1",
        "rf": "-DMODEL_TYPE_RF=1",
        "mlp": "-DMODEL_TYPE_MLP=1",
    }[model_tag]
    pred_fn = f"{model_tag}_final_predict"
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = pathlib.Path(tmpdir)
        obj = tmp / f"xdp_{model_tag}.bpf.o"
        cmd_compile = [
            "clang-18", "-O2", "-g", "-target", "bpf", "-mcpu=v3",
            "-I/usr/include/x86_64-linux-gnu",
            f"-I{hdr_path.parent}",
            f"-I{stub.parents[1] / 'include'}",
            f"-DMODEL_H=\"{hdr_path.name}\"",
            type_macro,
            f"-DMODEL_PREDICT_FN={pred_fn}",
            "-c", str(stub), "-o", str(obj),
        ]
        subprocess.run(cmd_compile, check=True)

        has_sudo = subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
        if not has_sudo:
            return {
                "bpf_compile_pass": True,
                "verifier_pass": "SKIPPED_NO_SUDO",
                "note": "BPF object compiled cleanly; run with passwordless sudo to execute bpftool prog load",
            }

        pin_path = f"/sys/fs/bpf/test_proposal_{model_tag}"
        subprocess.run(["sudo", "-n", "rm", "-f", pin_path], check=False)
        proc = subprocess.run(
            ["sudo", "-n", "bpftool", "-d", "prog", "load", str(obj), pin_path, "type", "xdp"],
            text=True,
            capture_output=True,
        )
        subprocess.run(["sudo", "-n", "rm", "-f", pin_path], check=False)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"processed (\d+) insns \(limit (\d+)\) max_states_per_insn (\d+) total_states (\d+) peak_states (\d+)", combined)
        if proc.returncode == 0 and m:
            return {
                "bpf_compile_pass": True,
                "verifier_pass": True,
                "insns_processed": int(m.group(1)),
                "insn_limit": int(m.group(2)),
                "max_states_per_insn": int(m.group(3)),
                "total_states": int(m.group(4)),
                "peak_states": int(m.group(5)),
            }
        return {"bpf_compile_pass": True, "verifier_pass": proc.returncode == 0, "raw_output": combined[-500:]}


def evaluate_dataset_suite(
    df: pd.DataFrame,
    name: str,
    split_npz_path: pathlib.Path = None,
    dt_params: dict = None,
    rf_params: dict = None,
    mlp_params: dict = None,
    zero_feats: set = None,
) -> Tuple[dict, dict]:
    zero_set = set(zero_feats) if zero_feats else set()
    X = np.round(df[FEATURE_COLS].values).astype(np.int64)
    for zi in zero_set:
        X[:, zi] = 0
    y = df["label"].values.astype(int)

    if "arm" in df.columns:
        groups = df["arm"].astype(str).map(base_arm).values
    elif "scenario_id" in df.columns:
        t_col = df["timestamp_sec"].values.astype(int) if "timestamp_sec" in df.columns else np.arange(len(df))
        s_col = df["scenario_id"].astype(str).values
        groups = np.array([f"{s}_{t // 60}" for s, t in zip(s_col, t_col)])
    elif "pcap_source" in df.columns and "window_id" in df.columns:
        w_col = df["window_id"].values.astype(int)
        p_col = df["pcap_source"].astype(str).values
        groups = np.array([f"{p}_{w // 60}" for p, w in zip(p_col, w_col)])
    else:
        groups = np.array([f"c{y[i]}_{i // 60}" for i in range(len(df))])

    # Locked split:
    # - Academic dataset: use split_locked_temporal.npz
    # - Testbed campaign dataset: train on seed 1001, lock holdout on seed 2002
    train_mask = np.zeros(len(df), dtype=bool)
    multi_seed = False
    if split_npz_path is not None and split_npz_path.exists():
        sp = np.load(split_npz_path)
        train_mask[sp["train_idx"]] = True
    elif "seed" in df.columns and df["seed"].nunique() >= 2:
        seeds = df["seed"].values
        uniq_seeds = sorted(df["seed"].unique().tolist())
        train_mask = seeds == uniq_seeds[0]
        multi_seed = True
    else:
        grp_col = "scenario_id" if "scenario_id" in df.columns else ("pcap_source" if "pcap_source" in df.columns else "label")
        for _, grp in df.groupby(["label", grp_col], sort=False):
            n_g = len(grp)
            cut = max(1, int(0.8 * n_g))
            train_mask[grp.index[:cut]] = True
    test_mask = ~train_mask

    X_tr, y_tr, g_tr = X[train_mask], y[train_mask], groups[train_mask]
    X_te, y_te = X[test_mask], y[test_mask]

    dt_cfg = {"max_depth": 8, "min_samples_leaf": 5, "class_weight": "balanced"}
    if dt_params:
        dt_cfg.update(dt_params)
    rf_cfg = {"n_estimators": 5, "max_depth": 8, "min_samples_leaf": 5, "class_weight": "balanced"}
    if rf_params:
        rf_cfg.update(rf_params)
    mlp_cfg = {"hidden": 12, "alpha": 1e-3, "learning_rate_init": 0.008}
    if mlp_params:
        mlp_cfg.update(mlp_params)

    # Grouped CV strictly on train split
    min_cls_arms = min(len(set(g_tr[y_tr == c].tolist())) for c in range(6) if np.any(y_tr == c))
    n_splits = max(2, min(5, min_cls_arms))
    sgkf = StratifiedGroupKFold(n_splits=n_splits)
    oof = {"DT": np.zeros_like(y_tr), "RF": np.zeros_like(y_tr), "MLP": np.zeros_like(y_tr)}
    for tr_i, val_i in sgkf.split(X_tr, y_tr, g_tr):
        dt = DecisionTreeClassifier(**dt_cfg, random_state=42)
        dt.fit(X_tr[tr_i], y_tr[tr_i])
        oof["DT"][val_i] = eval_tree_mc_int(dt, X_tr[val_i])

        rf = RandomForestClassifier(**rf_cfg, random_state=42)
        rf.fit(X_tr[tr_i], y_tr[tr_i])
        oof["RF"][val_i] = eval_rf_mc_int(rf, X_tr[val_i])

        mlp = QuantizedMulticlassMLP.from_sklearn(
            X_tr[tr_i], y_tr[tr_i],
            hidden=int(mlp_cfg["hidden"]),
            alpha=float(mlp_cfg["alpha"]),
            learning_rate_init=float(mlp_cfg["learning_rate_init"]),
            zero_feats=zero_set,
            seed=42,
        )
        oof["MLP"][val_i] = mlp.predict(X_tr[val_i])

    # Fit on train split and evaluate once on locked holdout
    dt_h = DecisionTreeClassifier(**dt_cfg, random_state=42)
    dt_h.fit(X_tr, y_tr)
    rf_h = RandomForestClassifier(**rf_cfg, random_state=42)
    rf_h.fit(X_tr, y_tr)
    mlp_h = QuantizedMulticlassMLP.from_sklearn(
        X_tr, y_tr,
        hidden=int(mlp_cfg["hidden"]),
        alpha=float(mlp_cfg["alpha"]),
        learning_rate_init=float(mlp_cfg["learning_rate_init"]),
        zero_feats=zero_set,
        seed=42,
    )

    holdout_res = {
        "DT": compute_mc_metrics(y_te, eval_tree_mc_int(dt_h, X_te)),
        "RF": compute_mc_metrics(y_te, eval_rf_mc_int(rf_h, X_te)),
        "MLP": compute_mc_metrics(y_te, mlp_h.predict(X_te)),
    }

    # For multi-seed testbed campaign, export train-seed models so holdout seed 2002 stays uncontaminated.
    if multi_seed:
        dt_f, rf_f, mlp_f = dt_h, rf_h, mlp_h
    else:
        dt_f = DecisionTreeClassifier(**dt_cfg, random_state=42)
        dt_f.fit(X, y)
        rf_f = RandomForestClassifier(**rf_cfg, random_state=42)
        rf_f.fit(X, y)
        mlp_f = QuantizedMulticlassMLP.from_sklearn(
            X, y,
            hidden=int(mlp_cfg["hidden"]),
            alpha=float(mlp_cfg["alpha"]),
            learning_rate_init=float(mlp_cfg["learning_rate_init"]),
            zero_feats=zero_set,
            seed=42,
        )

    summary = {
        "dataset_name": name,
        "total_windows": int(len(df)),
        "train_windows": int(np.sum(train_mask)),
        "test_windows": int(np.sum(test_mask)),
        "cv_splits": int(n_splits),
        "class_distribution": {CLASS_NAMES[c]: int(np.sum(y == c)) for c in range(6)},
        "cv_5fold_grouped": {m: compute_mc_metrics(y_tr, oof[m]) for m in ("DT", "RF", "MLP")},
        "holdout": holdout_res,
    }
    models = {"DT": dt_f, "RF": rf_f, "MLP": mlp_f, "X_sample": X[:min(len(X), 5000)]}
    return summary, models


def update_lapis_model_a_in_models_h(dt_model: DecisionTreeClassifier, models_h_path: pathlib.Path) -> None:
    """Replaces lapis_model_a(const __u64 *f) in models/models.h with the trained 9-feature DT."""
    if not models_h_path.exists():
        return
    content = models_h_path.read_text()
    new_func = render_9feat_dt_header(dt_model, func_name="lapis_model_a", ret_type="__u32", arg_name="f")
    new_func = new_func.replace("if (!f) return 0;", "if (!f) return LAPIS_MODE_UNK;")
    marker = "#define LAPIS_A_READY 1\n"
    idx = content.find(marker)
    if idx != -1:
        updated = content[: idx + len(marker)] + new_func + "#endif\n"
        models_h_path.write_text(updated)


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    camp_csv = root / "ml_proposal" / "data" / "dataset_campaign_9feat_1s.csv"
    out_models_dir = root / "ml_proposal" / "models"
    out_res_dir = root / "ml_proposal" / "results"
    out_models_dir.mkdir(parents=True, exist_ok=True)
    out_res_dir.mkdir(parents=True, exist_ok=True)

    if not camp_csv.exists():
        print(f"ERROR: {camp_csv} not found. Run pcap_to_9feat.py first.", file=sys.stderr)
        return 1

    df_camp = pd.read_csv(camp_csv)
    print(f"[train_9feat] Loaded Live Campaign 9-Feature Dataset: {len(df_camp)} windows")
    sum_camp, mod_camp = evaluate_dataset_suite(df_camp, f"Live Campaign PCAPs ({len(df_camp)} windows)")

    reports = {"campaign_pcap_dataset": sum_camp}

    # Evaluate strict cross-seed (or cross-campaign fallback) holdout (zero run overlap between train & test)
    holdout_mask = None
    split_desc = None
    if "seed" in df_camp.columns and df_camp["seed"].nunique() >= 2:
        seeds = df_camp["seed"].values
        uniq_seeds = sorted(df_camp["seed"].unique().tolist())
        test_seed = uniq_seeds[-1]
        holdout_mask = seeds == test_seed
        split_desc = f"cross_seed (test_seed={test_seed})"
    elif "scenario_id" in df_camp.columns:
        campaigns = df_camp["scenario_id"].astype(str).str.split("/").str[0].values
        uniq_camps = sorted(set(campaigns.tolist()))
        if len(uniq_camps) >= 2:
            test_camp = uniq_camps[-1]
            holdout_mask = campaigns == test_camp
            split_desc = f"cross_campaign (test={test_camp})"
    if holdout_mask is not None and np.any(~holdout_mask) and np.any(holdout_mask):
            Xc = np.round(df_camp[FEATURE_COLS].values).astype(np.int64)
            yc = df_camp["label"].values.astype(int)
            trc = ~holdout_mask
            tec = holdout_mask
            dt_c = DecisionTreeClassifier(max_depth=8, min_samples_leaf=5, class_weight="balanced", random_state=42)
            dt_c.fit(Xc[trc], yc[trc])
            rf_c = RandomForestClassifier(n_estimators=5, max_depth=8, min_samples_leaf=5, class_weight="balanced", random_state=42)
            rf_c.fit(Xc[trc], yc[trc])
            mlp_c = QuantizedMulticlassMLP.from_sklearn(Xc[trc], yc[trc], hidden=12, seed=42)
            reports["campaign_pcap_cross_holdout"] = {
                "split": split_desc,
                "train_windows": int(np.sum(trc)),
                "test_windows": int(np.sum(tec)),
                "DT": compute_mc_metrics(yc[tec], eval_tree_mc_int(dt_c, Xc[tec])),
                "RF": compute_mc_metrics(yc[tec], eval_rf_mc_int(rf_c, Xc[tec])),
                "MLP": compute_mc_metrics(yc[tec], mlp_c.predict(Xc[tec])),
            }

    export_models = mod_camp
    reports["exported_source"] = "campaign_testbed_only"

    # Export C headers (dt_final.h, rf_final.h, mlp_final.h)
    dt_hdr_path = out_models_dir / "dt_final.h"
    rf_hdr_path = out_models_dir / "rf_final.h"
    mlp_hdr_path = out_models_dir / "mlp_final.h"

    dt_code = (
        "/* AUTO-GENERATED 9-Feature Decision Tree Header (LAPIS+A, bpf/amod.h) */\n"
        "#ifndef DT_FINAL_H\n#define DT_FINAL_H\n#include <linux/types.h>\n\n"
        + render_9feat_dt_header(export_models["DT"], func_name="predict_ddos", ret_type="int", arg_name="features")
        + "\nstatic __inline__ __attribute__((always_inline)) int dt_final_predict(const int *f, int n)\n"
        + "{\n    (void)n; __u64 u[9];\n    #pragma unroll\n    for (int i = 0; i < 9; i++) u[i] = f[i] > 0 ? (__u64)f[i] : 0ULL;\n    return predict_ddos(u);\n}\n"
        + "#endif\n"
    )
    dt_hdr_path.write_text(dt_code)
    rf_hdr_path.write_text(render_9feat_rf_header(export_models["RF"]))
    mlp_hdr_path.write_text(render_9feat_mlp_header(export_models["MLP"]))

    # Also update lapis_model_a in models/models.h and sync models/models_prop.json & models/models_prop.h
    update_lapis_model_a_in_models_h(export_models["DT"], root / "models" / "models.h")
    generate_models_prop_json(
        export_models["DT"], export_models["RF"], export_models["MLP"],
        root / "models" / "models_prop.json",
    )
    sys.path.insert(0, str(root / "ml_proposal"))
    import export_kernel_header  # noqa: E402
    export_kernel_header.main()

    # Verify 100% C-vs-Python numerical parity on X_sample
    X_samp = export_models["X_sample"]
    parity_res = {
        "DT": verify_9feat_c_parity(dt_hdr_path, X_samp, eval_tree_mc_int(export_models["DT"], X_samp)),
        "RF": verify_9feat_c_parity(rf_hdr_path, X_samp, eval_rf_mc_int(export_models["RF"], X_samp)),
        "MLP": verify_9feat_c_parity(mlp_hdr_path, X_samp, export_models["MLP"].predict(X_samp)),
    }
    reports["c_vs_python_parity"] = parity_res
    print(f"[train_9feat] C-vs-Python Parity: {json.dumps(parity_res)}")

    # Certify all 3 headers with clang-18 -target bpf and Linux 6.8 eBPF verifier (bpftool prog load)
    verifier_res = {
        "DT": certify_ebpf_verifier(dt_hdr_path, "dt"),
        "RF": certify_ebpf_verifier(rf_hdr_path, "rf"),
        "MLP": certify_ebpf_verifier(mlp_hdr_path, "mlp"),
    }
    reports["ebpf_verifier_certification"] = verifier_res
    print(f"[train_9feat] Linux 6.8 eBPF Verifier Certification: {json.dumps(verifier_res, indent=2)}")

    out_json = out_res_dir / "metrics_9feat_proposal.json"
    out_json.write_text(json.dumps(reports, indent=2))
    print(f"[train_9feat] Saved full Proposal 9-feature report -> {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

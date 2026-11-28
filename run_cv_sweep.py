#!/usr/bin/env python3
"""
LAPIS ABI 10 — Verifier-Constrained Joint CV Sweep, Locked Holdout,
Ablation, Leave-Arm-Out, Parity & Linux 6.8 Verifier Certification.

Strict experimental discipline:
  1. Verifies frozen SHA-256 hashes of datasets and testbed/.
  2. Hyperparameter selection runs ONLY inside Grouped CV on seed=1001
     (StratifiedGroupKFold grouped by base arm), with compiled BPF bytecode
     instruction count as verifier-cost tie-breaker.
  3. Locked holdout seed=2002 is evaluated ONCE after winning configs freeze.
  4. Post-final ablations (without unique_src_ip / F_AVG / F_UNIQ / F_VS)
     and leave-arm-out evaluations (single_*, benign_crowd, benign_imperfect,
     flash) run using the frozen winning configs.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.tree import DecisionTreeClassifier

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "ml_lapis"))
sys.path.insert(0, str(ROOT / "ml_proposal"))

import export_kernel_header  # noqa: E402
import train_and_export as e13t  # noqa: E402
import train_and_export_9feat as p9t  # noqa: E402

FROZEN_SHA256 = {
    "testbed_dir": "3379f99071ec622a97ef6455fd67f065fbe400239133184997333b7336228082",
    "ml_lapis/data/dataset_e13_full.csv": "fcfb17408fca52b90cb7549f1c8bdd93b315d6ab8c0cfb300ba481b62b0b49ea",
    "ml_lapis/data/dataset_e13_ablated.csv": "5f056a61954b762e7ae4563fa283a2668e3bb775df89a290be2179f74023d4d3",
    "ml_lapis/data/manifest_observe.json": "c11b9e539778afe7fbd4ddd4836ffa748668b7713c6dc59f0bce56cce6f2ece9",
    "ml_proposal/data/dataset_campaign_9feat_1s.csv": "dbfede1cbf5a69b595ae00aad2269c06cec6a9c321909ca7863a42d5675f0a8e",
}


def check_frozen_hashes() -> dict:
    actual = {}
    t_files = sorted(
        p for p in (ROOT / "testbed").rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
        and "tests" not in p.relative_to(ROOT / "testbed").parts
    )
    h = hashlib.sha256()
    for p in t_files:
        h.update(str(p.relative_to(ROOT)).encode())
        h.update(hashlib.sha256(p.read_bytes()).digest())
    actual["testbed_dir"] = h.hexdigest()

    for rel in (
        "ml_lapis/data/dataset_e13_full.csv",
        "ml_lapis/data/dataset_e13_ablated.csv",
        "ml_lapis/data/manifest_observe.json",
        "ml_proposal/data/dataset_campaign_9feat_1s.csv",
    ):
        actual[rel] = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()

    for k, exp in FROZEN_SHA256.items():
        if actual[k] != exp:
            raise RuntimeError(f"Frozen artifact mismatch for {k}: got {actual[k]}, expected {exp}")
    return actual


def _count_elf_bpf_insns(obj_path: pathlib.Path) -> int:
    out = subprocess.check_output(["llvm-objdump", "--section-headers", str(obj_path)], text=True)
    total_bytes = 0
    for line in out.splitlines():
        m = re.match(r"^\s*\d+\s+(\.text|xdp)\s+([0-9a-fA-F]+)\s+", line)
        if m:
            total_bytes += int(m.group(2), 16)
    return total_bytes // 8


def measure_9feat_bpf_insns(hdr_text: str, model_tag: str) -> Tuple[bool, int]:
    stub = pathlib.Path(__file__).resolve().parent / "ml_proposal" / "xdp_verifier_stub.c"
    macro = {"dt": "-DMODEL_TYPE_DT=1", "rf": "-DMODEL_TYPE_RF=1", "mlp": "-DMODEL_TYPE_MLP=1"}[model_tag]
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        hdr = tmp / f"{model_tag}_cand.h"
        obj = tmp / f"{model_tag}_cand.bpf.o"
        hdr.write_text(hdr_text)
        cmd = [
            "clang-18", "-O2", "-g", "-target", "bpf", "-mcpu=v3",
            "-I/usr/include/x86_64-linux-gnu", f"-I{tmp}",
            f"-DMODEL_H=\"{hdr.name}\"", macro,
            f"-DMODEL_PREDICT_FN={model_tag}_final_predict",
            "-c", str(stub), "-o", str(obj),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            return False, 10**9
        return True, _count_elf_bpf_insns(obj)


def measure_e13_bpf_insns(models_dict: dict, family: str) -> Tuple[bool, int]:
    sections = []
    for k in range(e13t.C_N):
        if family == "DT":
            sections.append(e13t.render_sklearn_tree_c(models_dict[k]["DT"], f"lapis_dt_c{k}"))
        elif family == "RF":
            sections.append(e13t.render_rf_c(models_dict[k]["RF"], k))
        else:
            sections.append(e13t.render_mlp_c(models_dict[k]["MLP"], k))
    fn_prefix = {"DT": "lapis_dt_c", "RF": "lapis_rf_c", "MLP": "lapis_mlp_c"}[family]
    calls = "\n\t".join(
        f"acc += {fn_prefix}{k}(&x);" for k in range(e13t.C_N)
    )
    stub_src = f"""#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "lapis.h"
{chr(10).join(sections)}
SEC("xdp")
int xdp_e13_cost(struct xdp_md *ctx) {{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + 32 > data_end) return XDP_PASS;
    volatile __u16 *raw = data;
    struct feat x = {{{{0}}}};
    for (int i = 0; i < 13; i++) x.f[i] = raw[i];
    int acc = 0;
    {calls}
    return (acc > 0) ? XDP_DROP : XDP_PASS;
}}
char LICENSE[] SEC("license") = "GPL";
"""
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        c_file = tmp / "e13_cost.c"
        obj = tmp / "e13_cost.bpf.o"
        c_file.write_text(stub_src)
        cmd = [
            "clang-18", "-O2", "-g", "-target", "bpf", "-mcpu=v3",
            "-I/usr/include/x86_64-linux-gnu", f"-I{ROOT / 'include'}",
            "-c", str(c_file), "-o", str(obj),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            return False, 10**9
        return True, _count_elf_bpf_insns(obj)


def _render_9feat_header(model, family: str) -> str:
    if family == "DT":
        return (
            "#ifndef DT_FINAL_H\n#define DT_FINAL_H\n#include <linux/types.h>\n"
            + p9t.render_9feat_dt_header(model, func_name="predict_ddos", ret_type="int", arg_name="features")
            + "\nstatic __inline__ __attribute__((always_inline)) int dt_final_predict(const int *f, int n)\n"
            + "{\n (void)n; __u64 u[9];\n #pragma unroll\n for(int i=0;i<9;i++) u[i]=f[i]>0?(__u64)f[i]:0ULL;\n return predict_ddos(u);\n}\n#endif\n"
        )
    if family == "RF":
        return p9t.render_9feat_rf_header(model)
    return p9t.render_9feat_mlp_header(model)


def sweep_9feat_cv(df_camp: pd.DataFrame) -> dict:
    df_tr = df_camp[df_camp["seed"] == 1001].reset_index(drop=True)
    X_tr = np.round(df_tr[p9t.FEATURE_COLS].values).astype(np.int64)
    y_tr = df_tr["label"].values.astype(int)
    g_tr = df_tr["arm"].astype(str).str.removeprefix("calibrate_").values

    min_arms = min(len(set(g_tr[y_tr == c].tolist())) for c in range(6))
    n_splits = max(2, min(5, min_arms))
    folds = list(StratifiedGroupKFold(n_splits=n_splits).split(X_tr, y_tr, g_tr))

    results = {}

    # --- DT Sweep (48 candidates) ---
    dt_rows = []
    for max_depth, min_leaf, cw in itertools.product([3, 4, 5, 6, 8, 9], [1, 3, 5, 10], ["balanced", None]):
        oof = np.zeros_like(y_tr)
        for tr_i, val_i in folds:
            m = DecisionTreeClassifier(max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42)
            m.fit(X_tr[tr_i], y_tr[tr_i])
            oof[val_i] = p9t.eval_tree_mc_int(m, X_tr[val_i])
        met = p9t.compute_mc_metrics(y_tr, oof)
        full_m = DecisionTreeClassifier(max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42).fit(X_tr, y_tr)
        ok, insns = measure_9feat_bpf_insns(_render_9feat_header(full_m, "DT"), "dt")
        dt_rows.append({
            "params": {"max_depth": max_depth, "min_samples_leaf": min_leaf, "class_weight": cw},
            "macro_f1": met["macro_f1"],
            "accuracy": met["accuracy"],
            "min_class_f1": min(met["per_class_f1"].values()),
            "normal_fpr": met["fpr"],
            "bpf_ok": ok,
            "bpf_insns": insns,
            "node_count": int(full_m.tree_.node_count),
        })
    dt_valid = [r for r in dt_rows if r["bpf_ok"]]
    dt_valid.sort(key=lambda r: (-round(r["macro_f1"], 4), -round(r["min_class_f1"], 4), r["bpf_insns"], r["node_count"]))
    results["DT"] = {"candidates": len(dt_rows), "winner": dt_valid[0], "top5": dt_valid[:5]}

    # --- RF Sweep (72 candidates) ---
    rf_rows = []
    for n_est, max_depth, min_leaf, cw in itertools.product([3, 5, 7], [4, 5, 6, 8], [1, 3, 5], ["balanced", None]):
        oof = np.zeros_like(y_tr)
        for tr_i, val_i in folds:
            m = RandomForestClassifier(n_estimators=n_est, max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42)
            m.fit(X_tr[tr_i], y_tr[tr_i])
            oof[val_i] = p9t.eval_rf_mc_int(m, X_tr[val_i])
        met = p9t.compute_mc_metrics(y_tr, oof)
        full_m = RandomForestClassifier(n_estimators=n_est, max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42).fit(X_tr, y_tr)
        ok, insns = measure_9feat_bpf_insns(_render_9feat_header(full_m, "RF"), "rf")
        rf_rows.append({
            "params": {"n_estimators": n_est, "max_depth": max_depth, "min_samples_leaf": min_leaf, "class_weight": cw},
            "macro_f1": met["macro_f1"],
            "accuracy": met["accuracy"],
            "min_class_f1": min(met["per_class_f1"].values()),
            "normal_fpr": met["fpr"],
            "bpf_ok": ok,
            "bpf_insns": insns,
            "total_nodes": int(sum(e.tree_.node_count for e in full_m.estimators_)),
        })
    rf_valid = [r for r in rf_rows if r["bpf_ok"]]
    rf_valid.sort(key=lambda r: (-round(r["macro_f1"], 4), -round(r["min_class_f1"], 4), r["bpf_insns"], r["total_nodes"]))
    results["RF"] = {"candidates": len(rf_rows), "winner": rf_valid[0], "top5": rf_valid[:5]}

    # --- MLP Sweep (18 candidates) ---
    mlp_rows = []
    for hidden, alpha, lr in itertools.product([8, 12, 16], [1e-4, 1e-3, 1e-2], [0.005, 0.008]):
        oof = np.zeros_like(y_tr)
        for tr_i, val_i in folds:
            m = p9t.QuantizedMulticlassMLP.from_sklearn(X_tr[tr_i], y_tr[tr_i], hidden=hidden, alpha=alpha, learning_rate_init=lr, seed=42)
            oof[val_i] = m.predict(X_tr[val_i])
        met = p9t.compute_mc_metrics(y_tr, oof)
        full_m = p9t.QuantizedMulticlassMLP.from_sklearn(X_tr, y_tr, hidden=hidden, alpha=alpha, learning_rate_init=lr, seed=42)
        ok, insns = measure_9feat_bpf_insns(_render_9feat_header(full_m, "MLP"), "mlp")
        mlp_rows.append({
            "params": {"hidden": hidden, "alpha": alpha, "learning_rate_init": lr},
            "macro_f1": met["macro_f1"],
            "accuracy": met["accuracy"],
            "min_class_f1": min(met["per_class_f1"].values()),
            "normal_fpr": met["fpr"],
            "bpf_ok": ok,
            "bpf_insns": insns,
            "n_params": 9 * hidden + hidden + hidden * 6 + 6,
        })
    mlp_valid = [r for r in mlp_rows if r["bpf_ok"]]
    mlp_valid.sort(key=lambda r: (-round(r["macro_f1"], 4), -round(r["min_class_f1"], 4), r["bpf_insns"], r["n_params"]))
    results["MLP"] = {"candidates": len(mlp_rows), "winner": mlp_valid[0], "top5": mlp_valid[:5]}
    results["cv_splits"] = n_splits
    results["train_windows_seed1001"] = int(len(df_tr))
    return results


def sweep_e13_cv(e13_rows: List[dict]) -> dict:
    # Prepare per-class train (seed=1001) arrays and StratifiedGroupKFold splits (ablated 11 features)
    zero_set = {9, 10}
    feat_map = [i for i in range(13) if i not in zero_set]
    per_cls = {}
    for k in range(e13t.C_N):
        kr = [r for r in e13_rows if r["cls"] == k and r["seed"] == 1001]
        X = np.array([r["enc"] for r in kr], dtype=np.int64)
        X[:, 9] = 0
        X[:, 10] = 0
        y = np.array([r["y"] for r in kr], dtype=int)
        g = np.array([r["arm"] for r in kr])
        n_pos_g = len(set(g[y == 1].tolist()))
        ns = max(2, min(5, n_pos_g))
        folds = list(StratifiedGroupKFold(n_splits=ns).split(X, y, g))
        per_cls[k] = (X, y, folds)

    results = {}

    # --- DT Sweep (45 candidates) ---
    dt_rows = []
    for max_depth, min_leaf, cw in itertools.product([3, 4, 5, 6, 8], [1, 3, 5], [{0: 1, 1: 2}, "balanced", None]):
        cls_mets = {}
        full_models = {}
        for k in range(e13t.C_N):
            X, y, folds = per_cls[k]
            oof = np.zeros_like(y)
            for tr_i, val_i in folds:
                m = DecisionTreeClassifier(max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42)
                m.fit(X[tr_i][:, feat_map], y[tr_i])
                m._feat_map = feat_map
                oof[val_i] = e13t.eval_sklearn_tree_int(m, X[val_i])
            cls_mets[e13t.CLS_NAMES[k]] = e13t.compute_binary_metrics(y, oof)
            fm = DecisionTreeClassifier(max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42)
            fm.fit(X[:, feat_map], y)
            fm._feat_map = feat_map
            full_models[k] = {"DT": fm}
        ok, insns = measure_e13_bpf_insns(full_models, "DT")
        mean_f1 = float(np.mean([v["f1"] for v in cls_mets.values()]))
        mean_fpr = float(np.mean([v["fpr"] for v in cls_mets.values()]))
        score = mean_f1 - 2.0 * mean_fpr
        dt_rows.append({
            "params": {"max_depth": max_depth, "min_samples_leaf": min_leaf, "class_weight": str(cw)},
            "raw_params": {"max_depth": max_depth, "min_samples_leaf": min_leaf, "class_weight": cw},
            "cv_score": round(score, 6),
            "mean_f1": round(mean_f1, 6),
            "mean_fpr": round(mean_fpr, 6),
            "per_class_f1": {c: v["f1"] for c, v in cls_mets.items()},
            "per_class_fpr": {c: v["fpr"] for c, v in cls_mets.items()},
            "bpf_ok": ok,
            "bpf_insns": insns,
            "total_nodes": int(sum(full_models[k]["DT"].tree_.node_count for k in range(e13t.C_N))),
        })
    dt_valid = [r for r in dt_rows if r["bpf_ok"]]
    dt_valid.sort(key=lambda r: (-round(r["cv_score"], 4), r["bpf_insns"], r["total_nodes"]))
    results["DT"] = {"candidates": len(dt_rows), "winner": {k: v for k, v in dt_valid[0].items() if k != "raw_params"},
                     "_raw_winner": dt_valid[0]["raw_params"],
                     "top5": [{k: v for k, v in x.items() if k != "raw_params"} for x in dt_valid[:5]]}

    # --- RF Sweep (72 candidates) ---
    rf_rows = []
    for n_est, max_depth, min_leaf, cw in itertools.product([3, 5, 7], [4, 5, 6, 8], [1, 4], [{0: 1, 1: 2}, "balanced", None]):
        cls_mets = {}
        full_models = {}
        for k in range(e13t.C_N):
            X, y, folds = per_cls[k]
            oof = np.zeros_like(y)
            for tr_i, val_i in folds:
                m = RandomForestClassifier(n_estimators=n_est, max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42)
                m.fit(X[tr_i][:, feat_map], y[tr_i])
                m._feat_map = feat_map
                oof[val_i] = e13t.eval_sklearn_rf_int(m, X[val_i])
            cls_mets[e13t.CLS_NAMES[k]] = e13t.compute_binary_metrics(y, oof)
            fm = RandomForestClassifier(n_estimators=n_est, max_depth=max_depth, min_samples_leaf=min_leaf, class_weight=cw, random_state=42)
            fm.fit(X[:, feat_map], y)
            fm._feat_map = feat_map
            full_models[k] = {"RF": fm}
        ok, insns = measure_e13_bpf_insns(full_models, "RF")
        mean_f1 = float(np.mean([v["f1"] for v in cls_mets.values()]))
        mean_fpr = float(np.mean([v["fpr"] for v in cls_mets.values()]))
        score = mean_f1 - 2.0 * mean_fpr
        rf_rows.append({
            "params": {"n_estimators": n_est, "max_depth": max_depth, "min_samples_leaf": min_leaf, "class_weight": str(cw)},
            "raw_params": {"n_estimators": n_est, "max_depth": max_depth, "min_samples_leaf": min_leaf, "class_weight": cw},
            "cv_score": round(score, 6),
            "mean_f1": round(mean_f1, 6),
            "mean_fpr": round(mean_fpr, 6),
            "per_class_f1": {c: v["f1"] for c, v in cls_mets.items()},
            "per_class_fpr": {c: v["fpr"] for c, v in cls_mets.items()},
            "bpf_ok": ok,
            "bpf_insns": insns,
            "total_nodes": int(sum(e.tree_.node_count for k in range(e13t.C_N) for e in full_models[k]["RF"].estimators_)),
        })
    rf_valid = [r for r in rf_rows if r["bpf_ok"]]
    rf_valid.sort(key=lambda r: (-round(r["cv_score"], 4), r["bpf_insns"], r["total_nodes"]))
    results["RF"] = {"candidates": len(rf_rows), "winner": {k: v for k, v in rf_valid[0].items() if k != "raw_params"},
                     "_raw_winner": rf_valid[0]["raw_params"],
                     "top5": [{k: v for k, v in x.items() if k != "raw_params"} for x in rf_valid[:5]]}

    # --- MLP Sweep (18 candidates) ---
    mlp_rows = []
    for hidden, alpha, lr in itertools.product([4, 8, 12], [1e-3, 1e-2, 1e-1], [0.005, 0.01]):
        cls_mets = {}
        full_models = {}
        for k in range(e13t.C_N):
            X, y, folds = per_cls[k]
            oof = np.zeros_like(y)
            for tr_i, val_i in folds:
                m = e13t.QuantizedMLP.from_sklearn(X[tr_i], y[tr_i], hidden=hidden, alpha=alpha, learning_rate_init=lr, ablate_mask=True, seed=42)
                oof[val_i] = m.predict(X[val_i])
            cls_mets[e13t.CLS_NAMES[k]] = e13t.compute_binary_metrics(y, oof)
            fm = e13t.QuantizedMLP.from_sklearn(X, y, hidden=hidden, alpha=alpha, learning_rate_init=lr, ablate_mask=True, seed=42)
            full_models[k] = {"MLP": fm}
        ok, insns = measure_e13_bpf_insns(full_models, "MLP")
        mean_f1 = float(np.mean([v["f1"] for v in cls_mets.values()]))
        mean_fpr = float(np.mean([v["fpr"] for v in cls_mets.values()]))
        score = mean_f1 - 2.0 * mean_fpr
        mlp_rows.append({
            "params": {"hidden": hidden, "alpha": alpha, "learning_rate_init": lr},
            "raw_params": {"hidden": hidden, "alpha": alpha, "learning_rate_init": lr},
            "cv_score": round(score, 6),
            "mean_f1": round(mean_f1, 6),
            "mean_fpr": round(mean_fpr, 6),
            "per_class_f1": {c: v["f1"] for c, v in cls_mets.items()},
            "per_class_fpr": {c: v["fpr"] for c, v in cls_mets.items()},
            "bpf_ok": ok,
            "bpf_insns": insns,
            "total_params_5cls": 5 * (13 * hidden + hidden + hidden + 1),
        })
    mlp_valid = [r for r in mlp_rows if r["bpf_ok"]]
    mlp_valid.sort(key=lambda r: (-round(r["cv_score"], 4), r["bpf_insns"], r["total_params_5cls"]))
    results["MLP"] = {"candidates": len(mlp_rows), "winner": {k: v for k, v in mlp_valid[0].items() if k != "raw_params"},
                      "_raw_winner": mlp_valid[0]["raw_params"],
                      "top5": [{k: v for k, v in x.items() if k != "raw_params"} for x in mlp_valid[:5]]}
    return results


def run_9feat_leave_arm_out(df_camp: pd.DataFrame, dt_p: dict, rf_p: dict, mlp_p: dict) -> dict:
    df_tr = df_camp[df_camp["seed"] == 1001]
    df_te = df_camp[df_camp["seed"] == 2002]
    arms_tr = df_tr["arm"].astype(str).str.removeprefix("calibrate_")
    arms_te = df_te["arm"].astype(str).str.removeprefix("calibrate_")

    X_tr_all = np.round(df_tr[p9t.FEATURE_COLS].values).astype(np.int64)
    y_tr_all = df_tr["label"].values.astype(int)
    X_te_all = np.round(df_te[p9t.FEATURE_COLS].values).astype(np.int64)
    y_te_all = df_te["label"].values.astype(int)

    groups = {
        "single_floods": {"single_arp", "single_icmp", "single_syn"},
        "benign_crowd": {"benign_crowd"},
        "benign_imperfect": {"benign_imperfect"},
        "flash": {"flash"},
    }
    out = {}
    for gname, arm_set in groups.items():
        tr_keep = ~arms_tr.isin(arm_set).values
        te_fam = arms_te.isin(arm_set).values
        Xtr, ytr = X_tr_all[tr_keep], y_tr_all[tr_keep]
        Xfam, yfam = X_te_all[te_fam], y_te_all[te_fam]

        dt = DecisionTreeClassifier(**dt_p, random_state=42).fit(Xtr, ytr)
        rf = RandomForestClassifier(**rf_p, random_state=42).fit(Xtr, ytr)
        mlp = p9t.QuantizedMulticlassMLP.from_sklearn(Xtr, ytr, **mlp_p, seed=42)

        preds = {
            "DT": p9t.eval_tree_mc_int(dt, Xfam),
            "RF": p9t.eval_rf_mc_int(rf, Xfam),
            "MLP": mlp.predict(Xfam),
        }
        fam_res = {"test_windows": int(len(yfam)), "true_classes": {p9t.CLASS_NAMES[c]: int(np.sum(yfam == c)) for c in range(6) if np.any(yfam == c)}}
        for m, yp in preds.items():
            # Exact accuracy on held-out family + attack detection rate on attack rows / false positive rate on normal rows
            atk_mask = yfam > 0
            nrm_mask = yfam == 0
            fam_res[m] = {
                "accuracy": round(float(accuracy_score(yfam, yp)), 6),
                "binary_attack_recall": round(float(np.mean(yp[atk_mask] > 0)), 6) if np.any(atk_mask) else None,
                "class_exact_recall": round(float(np.mean(yp[atk_mask] == yfam[atk_mask])), 6) if np.any(atk_mask) else None,
                "normal_fpr": round(float(np.mean(yp[nrm_mask] > 0)), 6) if np.any(nrm_mask) else None,
            }
        out[gname] = fam_res
    return out


def run_e13_leave_arm_out(e13_rows: List[dict], dt_p: dict, rf_p: dict, mlp_p: dict) -> dict:
    groups = {
        "single_floods": {"single_arp", "single_icmp", "single_syn"},
        "benign_crowd": {"benign_crowd"},
        "benign_imperfect": {"benign_imperfect"},
        "flash": {"flash"},
    }
    out = {}
    for gname, arm_set in groups.items():
        fam_res = {}
        for k in range(e13t.C_N):
            kr_tr = [r for r in e13_rows if r["cls"] == k and r["seed"] == 1001 and r["arm"] not in arm_set]
            kr_te = [r for r in e13_rows if r["cls"] == k and r["seed"] == 2002 and r["arm"] in arm_set]
            Xtr = np.array([r["enc"] for r in kr_tr], dtype=np.int64)
            ytr = np.array([r["y"] for r in kr_tr], dtype=int)
            Xte = np.array([r["enc"] for r in kr_te], dtype=np.int64)
            yte = np.array([r["y"] for r in kr_te], dtype=int)
            Xtr[:, 9] = 0; Xtr[:, 10] = 0
            Xte[:, 9] = 0; Xte[:, 10] = 0

            dt, rf, mlp = e13t.train_models_for_class(Xtr, ytr, ablate=True, dt_params=dt_p, rf_params=rf_p, mlp_params=mlp_p)
            n_pos = int(np.sum(yte == 1))
            n_neg = int(np.sum(yte == 0))
            preds = {
                "DT": e13t.eval_sklearn_tree_int(dt, Xte),
                "RF": e13t.eval_sklearn_rf_int(rf, Xte),
                "MLP": mlp.predict(Xte),
            }
            cls_entry = {"n": int(len(yte)), "n_pos": n_pos, "n_neg": n_neg}
            for m, yp in preds.items():
                cls_entry[m] = {
                    "recall": round(float(np.mean(yp[yte == 1] == 1)), 6) if n_pos > 0 else None,
                    "fpr": round(float(np.mean(yp[yte == 0] == 1)), 6) if n_neg > 0 else None,
                }
            fam_res[e13t.CLS_NAMES[k]] = cls_entry
        out[gname] = fam_res
    return out


def main() -> int:
    print("[1/6] Verifying frozen dataset & testbed hashes...")
    frozen = check_frozen_hashes()

    df_camp = pd.read_csv(ROOT / "ml_proposal/data/dataset_campaign_9feat_1s.csv")
    e13_rows = e13t.load_e13_csv(ROOT / "ml_lapis/data/dataset_e13_full.csv", source_filter="all")

    print("[2/6] Running seed=1001 Grouped CV sweep + verifier cost tie-break (9-feat Proposal)...")
    sweep9 = sweep_9feat_cv(df_camp)
    w9_dt = sweep9["DT"]["winner"]["params"]
    w9_rf = sweep9["RF"]["winner"]["params"]
    w9_mlp = sweep9["MLP"]["winner"]["params"]
    print(f"  9-feat winners: DT={w9_dt} (insns={sweep9['DT']['winner']['bpf_insns']}), "
          f"RF={w9_rf} (insns={sweep9['RF']['winner']['bpf_insns']}), "
          f"MLP={w9_mlp} (insns={sweep9['MLP']['winner']['bpf_insns']})")

    print("[3/6] Running seed=1001 Grouped CV sweep + verifier cost tie-break (E13 LAPIS-M)...")
    sweep13 = sweep_e13_cv(e13_rows)
    w13_dt = sweep13["DT"].pop("_raw_winner")
    w13_rf = sweep13["RF"].pop("_raw_winner")
    w13_mlp = sweep13["MLP"].pop("_raw_winner")
    print(f"  E13 winners: DT={sweep13['DT']['winner']['params']} (insns={sweep13['DT']['winner']['bpf_insns']}), "
          f"RF={sweep13['RF']['winner']['params']} (insns={sweep13['RF']['winner']['bpf_insns']}), "
          f"MLP={sweep13['MLP']['winner']['params']} (insns={sweep13['MLP']['winner']['bpf_insns']})")

    print("[4/6] Fitting frozen winners strictly on seed=1001, evaluating seed=2002 holdout ONCE, and exporting headers...")
    cv13_sum, models13 = e13t.evaluate_cv_and_holdout(
        e13_rows, ablate=True, dt_params=w13_dt, rf_params=w13_rf, mlp_params=w13_mlp
    )
    mc13_holdout = e13t.evaluate_multiclass_window_derivation(
        [r for r in e13_rows if r["seed"] == 2002], models13, ablate=True
    )
    sha13 = e13t.generate_models_h(models13, ROOT / "models/models.h")
    e13t.generate_models_json(models13, ROOT / "models/models.json", sha13)

    sum9_camp, mod9 = p9t.evaluate_dataset_suite(
        df_camp, "Frozen Campaign 9-feat (seed 1001 train -> seed 2002 holdout)",
        dt_params=w9_dt, rf_params=w9_rf, mlp_params=w9_mlp,
    )
    out9_dir = ROOT / "ml_proposal/models"
    dt9_hdr = out9_dir / "dt_final.h"
    rf9_hdr = out9_dir / "rf_final.h"
    mlp9_hdr = out9_dir / "mlp_final.h"
    dt9_hdr.write_text(_render_9feat_header(mod9["DT"], "DT"))
    rf9_hdr.write_text(_render_9feat_header(mod9["RF"], "RF"))
    mlp9_hdr.write_text(_render_9feat_header(mod9["MLP"], "MLP"))
    p9t.update_lapis_model_a_in_models_h(mod9["DT"], ROOT / "models/models.h")
    p9t.generate_models_prop_json(mod9["DT"], mod9["RF"], mod9["MLP"], ROOT / "models/models_prop.json")
    export_kernel_header.main()

    # Parity verification across ALL rows (E13 + 9-feat)
    parity_records = []
    for r in e13_rows:
        k = r["cls"]
        enc_arr = np.array([r["enc"]], dtype=np.int64)
        parity_records.append({
            "cls": k, "enc": r["enc"],
            "dt": int(e13t.eval_sklearn_tree_int(models13[k]["DT"], enc_arr)[0]),
            "rf": int(e13t.eval_sklearn_rf_int(models13[k]["RF"], enc_arr)[0]),
            "mlp": int(models13[k]["MLP"].predict(enc_arr)[0]),
        })
    (ROOT / "ml_lapis/results/parity_vectors_e13.json").write_text(json.dumps(parity_records))
    subprocess.run([sys.executable, str(ROOT / "ml_lapis/verify_parity_and_kernel.py")], check=True)
    e13_parity = json.loads((ROOT / "ml_lapis/results/parity_report_e13.json").read_text())

    X9_all = np.round(df_camp[p9t.FEATURE_COLS].values).astype(np.int64)
    p9_parity = {
        "DT": p9t.verify_9feat_c_parity(dt9_hdr, X9_all, p9t.eval_tree_mc_int(mod9["DT"], X9_all)),
        "RF": p9t.verify_9feat_c_parity(rf9_hdr, X9_all, p9t.eval_rf_mc_int(mod9["RF"], X9_all)),
        "MLP": p9t.verify_9feat_c_parity(mlp9_hdr, X9_all, mod9["MLP"].predict(X9_all)),
    }

    print("[5/6] Running post-final ablations and leave-arm-out evaluations (seed 1001 -> seed 2002)...")
    ablation_9 = {}
    for aname, zfeats in (
        ("full_9", set()),
        ("no_unique_src_ip", {8}),
        ("no_avg_packet_size", {7}),
        ("no_avg_and_uniq", {7, 8}),
    ):
        s_a, _ = p9t.evaluate_dataset_suite(df_camp, aname, dt_params=w9_dt, rf_params=w9_rf, mlp_params=w9_mlp, zero_feats=zfeats)
        ablation_9[aname] = s_a["holdout"]

    ablation_13 = {}
    for aname, zfeats in (
        ("ablated_11", {9, 10}),
        ("no_F_AVG", {8, 9, 10}),
        ("no_F_UNIQ", {5, 9, 10}),
        ("no_F_AVG_and_F_UNIQ", {5, 8, 9, 10}),
        ("no_F_VS", {3, 9, 10}),
    ):
        c_a, m_a = e13t.evaluate_cv_and_holdout(
            e13_rows, ablate=True, dt_params=w13_dt, rf_params=w13_rf, mlp_params=w13_mlp, zero_feats=zfeats
        )
        mc_a = e13t.evaluate_multiclass_window_derivation(
            [r for r in e13_rows if r["seed"] == 2002], m_a, ablate=True
        )
        ablation_13[aname] = {
            "per_class_holdout": {c: v["cross_campaign_holdout_1001_to_2002"] for c, v in c_a.items()},
            "multiclass_holdout": mc_a,
        }

    lao_9 = run_9feat_leave_arm_out(df_camp, w9_dt, w9_rf, w9_mlp)
    lao_13 = run_e13_leave_arm_out(e13_rows, w13_dt, w13_rf, w13_mlp)

    print("[6/6] Rebuilding BPF/host binaries and running Linux 6.8 verifier + security_host...")
    subprocess.run(["make", "all"], cwd=ROOT, check=True)
    loader_res = subprocess.run(
        ["sudo", "-n", str(ROOT / "build/loader"), "--load-only", str(ROOT / "build/lapis.bpf.o")],
        capture_output=True, text=True,
    )
    sec_res = subprocess.run(["make", "test-host"], cwd=ROOT, capture_output=True, text=True)

    report = {
        "frozen_hashes": frozen,
        "proposal_9feat_cv_sweep_seed1001": sweep9,
        "lapis_e13_cv_sweep_seed1001": sweep13,
        "exported_models_sha13": sha13,
        "holdout_seed2002": {
            "proposal_9feat": sum9_camp,
            "lapis_e13_per_class": {c: v["cross_campaign_holdout_1001_to_2002"] for c, v in cv13_sum.items()},
            "lapis_e13_multiclass": mc13_holdout,
        },
        "c_vs_python_parity": {"e13": e13_parity, "prop_9feat": p9_parity},
        "post_final_ablations": {"proposal_9feat": ablation_9, "lapis_e13": ablation_13},
        "post_final_leave_arm_out": {"proposal_9feat": lao_9, "lapis_e13": lao_13},
        "kernel_loader_verify": {"returncode": loader_res.returncode, "output": (loader_res.stdout + loader_res.stderr).strip()},
        "test_host": {"returncode": sec_res.returncode, "output": (sec_res.stdout + sec_res.stderr).strip()},
    }
    out_path = ROOT / "ml_lapis/results/cv_sweep_and_eval.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2))
    print(f"DONE. Full report written to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

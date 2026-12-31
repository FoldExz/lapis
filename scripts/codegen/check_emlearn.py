#!/usr/bin/env python3
"""
scripts/codegen/check_emlearn.py — Custom Verification Tool: emlearn (Best-Practice) vs LAPIS Custom Exporter
====================================================================================================
Menguji secara langsung dan objektif (tanpa menyentuh src/bpf/, src/models/, atau build/lapis.bpf.o):
  1. Pipeline 1 (legacy `ml_lapis` E13, 13-fitur u16 [0..32767], 5 kelas biner)
  2. Pipeline 2 (legacy `ml_proposal` 9-fitur u64, 6 kelas multikelas)
  3. Model keluarga: DT, RF, dan MLP (termasuk MLP yang dikuantisasi Q14/Q30 & emlearn fixedpoint)

Mengikuti dokumentasi & best practice resmi emlearn:
  - `method='inline'`
  - `save(name=..., include_proba=False)` (mematikan fungsi float `predict_proba`)
  - `dtype='int16_t'` (dengan MinMaxScaler ke [0, 32767] sesuai `examples/trees_feature_quantization.py`)
  - `dtype='int32_t'` & `dtype='int64_t'` (tanpa overflow pada `byte_rate`)
  - `leaf_bits=0` (hard vote) & `leaf_bits=8` (soft vote untuk RF)
  - `use_fixedpoint=True` + `inference=['inline']` untuk MLP fixed-point bawaan emlearn
  - Kuantisasi Q14/Q30 (skema Zhang dkk., identik dengan `academic_resource/pipeline/export.py`)
  - Uji kompilasi BPF dengan `clang-18 -O2 -fno-builtin-memset -target bpf`

Penggunaan:
  /path/to/venv/bin/python scripts/codegen/check_emlearn.py
"""

from __future__ import annotations
import csv
import math
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import List, Tuple

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import MinMaxScaler, StandardScaler
from sklearn.tree import DecisionTreeClassifier

try:
    import emlearn
except ImportError:
    sys.exit("ERROR: package 'emlearn' belum terpasang di environment Python ini.")

ROOT = pathlib.Path(__file__).resolve().parents[2]
Q14 = 1 << 14
Q30 = 1 << 30
ROUND_Q30 = 1 << 29

FEAT9 = [
    "packet_rate", "byte_rate", "arp_count", "syn_count", "udp_count",
    "icmp_count", "dns_count", "avg_packet_size", "unique_src_ip",
]
CLS5 = ["ARP", "ICMP", "TCP", "UDP", "DNS"]


# ---------------------------------------------------------------------------
# Helpers: GCC execution & Clang-18 BPF compilation
# ---------------------------------------------------------------------------
def run_c_predict_int(
    tmp: pathlib.Path,
    header_code: str,
    fn_call: str,
    c_dtype: str,
    X: np.ndarray,
    tag: str,
    extra_inc: str | None = None,
) -> Tuple[bool, np.ndarray | str]:
    n_feat = X.shape[1]
    c_src = f"""
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <math.h>
{header_code}

int main(void) {{
    {c_dtype} f[{n_feat}];
    long long tmp;
    while (1) {{
        for (int i = 0; i < {n_feat}; i++) {{
            if (scanf("%lld", &tmp) != 1) return 0;
            f[i] = ({c_dtype})tmp;
        }}
        printf("%d\\n", (int)({fn_call}));
    }}
    return 0;
}}
"""
    c_file = tmp / f"gcc_{tag}.c"
    bin_file = tmp / f"gcc_{tag}"
    c_file.write_text(c_src)
    cmd = ["gcc", "-O2", "-w", str(c_file), "-o", str(bin_file), "-lm"]
    if extra_inc:
        cmd.insert(2, f"-I{extra_inc}")
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        return False, " | ".join(r.stderr.strip().splitlines()[:3])
    inp = "\n".join(" ".join(str(int(v)) for v in row) for row in X) + "\n"
    r2 = subprocess.run([str(bin_file)], input=inp, capture_output=True, text=True)
    if r2.returncode != 0:
        return False, f"runtime rc={r2.returncode}: {r2.stderr[:200]}"
    out = [int(x) for x in r2.stdout.strip().splitlines() if x.strip()]
    return True, np.array(out, dtype=int)


def run_c_predict_float(
    tmp: pathlib.Path,
    header_code: str,
    fn_call: str,
    X: np.ndarray,
    tag: str,
    extra_inc: str | None = None,
) -> Tuple[bool, np.ndarray | str]:
    n_feat = X.shape[1]
    c_src = f"""
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <math.h>
{header_code}

int main(void) {{
    float f[{n_feat}];
    double tmp;
    while (1) {{
        for (int i = 0; i < {n_feat}; i++) {{
            if (scanf("%lf", &tmp) != 1) return 0;
            f[i] = (float)tmp;
        }}
        printf("%d\\n", (int)({fn_call}));
    }}
    return 0;
}}
"""
    c_file = tmp / f"gccf_{tag}.c"
    bin_file = tmp / f"gccf_{tag}"
    c_file.write_text(c_src)
    cmd = ["gcc", "-O2", "-w", str(c_file), "-o", str(bin_file), "-lm"]
    if extra_inc:
        cmd.insert(2, f"-I{extra_inc}")
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        return False, " | ".join(r.stderr.strip().splitlines()[:3])
    inp = "\n".join(" ".join(f"{float(v):.8g}" for v in row) for row in X) + "\n"
    r2 = subprocess.run([str(bin_file)], input=inp, capture_output=True, text=True)
    if r2.returncode != 0:
        return False, f"runtime rc={r2.returncode}: {r2.stderr[:200]}"
    out = [int(x) for x in r2.stdout.strip().splitlines() if x.strip()]
    return True, np.array(out, dtype=int)


def test_clang_bpf(
    tmp: pathlib.Path,
    header_code: str,
    fn_call: str,
    c_dtype: str,
    n_feat: int,
    tag: str,
    extra_inc: str | None = None,
    force_always_inline: bool = False,
) -> Tuple[bool, str, int]:
    code = header_code
    if force_always_inline:
        code = re.sub(r"\bstatic\s+inline\b", "static __attribute__((always_inline))", code)
    stub = f"""
#include <linux/bpf.h>
#include <linux/types.h>
#include <stdint.h>
{code}

__attribute__((section("xdp"), used))
int xdp_check(struct xdp_md *ctx) {{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    {c_dtype} f[{n_feat}];
    if (data + {n_feat} * (int)sizeof({c_dtype}) > data_end)
        return XDP_PASS;
    #pragma clang loop unroll(full)
    for (int i = 0; i < {n_feat}; i++)
        f[i] = (({c_dtype} *)data)[i];
    int pred = (int)({fn_call});
    return pred ? XDP_DROP : XDP_PASS;
}}
"""
    c_file = tmp / f"bpf_{tag}.c"
    o_file = tmp / f"bpf_{tag}.o"
    c_file.write_text(stub)
    cmd = [
        "clang-18", "-O2", "-fno-builtin-memset", "-target", "bpf",
        "-D__TARGET_ARCH_x86", "-c", str(c_file), "-o", str(o_file),
    ]
    if extra_inc:
        cmd.insert(5, f"-I{extra_inc}")
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        errs = [l.strip() for l in r.stderr.splitlines() if "error:" in l][:2]
        return False, " | ".join(errs) if errs else r.stderr.strip().splitlines()[0], 0
    d = subprocess.run(["llvm-objdump", "-d", str(o_file)], capture_output=True, text=True)
    insns = sum(1 for l in d.stdout.splitlines() if re.match(r"^\s+[0-9a-f]+:\s+[0-9a-f]{2}\s+", l))
    return True, "PASS", insns


# ---------------------------------------------------------------------------
# Custom AST Tree Exporter (<= floor(thr), integer-exact matching sklearn)
# ---------------------------------------------------------------------------
def export_ast_tree(tree_est, fn_name: str, c_dtype: str = "int64_t") -> str:
    t = tree_est.tree_
    lines = [f"static __attribute__((always_inline)) int32_t {fn_name}(const {c_dtype} *f, int32_t n) {{", "    (void)n;"]

    def rec(node: int, depth: int):
        pad = "    " * (depth + 1)
        if t.children_left[node] == -1:
            cls = int(np.argmax(t.value[node][0]))
            lines.append(f"{pad}return {cls};")
            return
        feat = int(t.feature[node])
        ithr = math.floor(float(t.threshold[node]))
        lines.append(f"{pad}if (f[{feat}] <= {ithr}LL) {{")
        rec(int(t.children_left[node]), depth + 1)
        lines.append(f"{pad}}} else {{")
        rec(int(t.children_right[node]), depth + 1)
        lines.append(f"{pad}}}")

    rec(0, 0)
    lines.append("}")
    return "\n".join(lines)


def export_ast_rf(rf_est, fn_name: str, n_classes: int, c_dtype: str = "int64_t") -> str:
    parts = []
    for i, est in enumerate(rf_est.estimators_):
        parts.append(export_ast_tree(est, f"{fn_name}_t{i}", c_dtype))
    body = [
        f"static __attribute__((always_inline)) int32_t {fn_name}(const {c_dtype} *f, int32_t n) {{",
        f"    int32_t votes[{n_classes}] = {{0}};",
    ]
    for i in range(len(rf_est.estimators_)):
        body.append(f"    votes[{fn_name}_t{i}(f, n)] += 1;")
    body.extend([
        "    int32_t best = 0, bv = votes[0];",
        f"    for (int32_t c = 1; c < {n_classes}; c++) {{ if (votes[c] > bv) {{ best = c; bv = votes[c]; }} }}",
        "    return best;",
        "}",
    ])
    parts.append("\n".join(body))
    return "\n\n".join(parts)


# ---------------------------------------------------------------------------
# Quantized Q14/Q30 MLP (Zhang et al. / academic_resource/pipeline/export.py)
# ---------------------------------------------------------------------------
def quantize_and_export_mlp_q14_q30(
    scaler: StandardScaler,
    mlp: MLPClassifier,
    fn_prefix: str,
    c_dtype: str = "int64_t",
) -> Tuple[str, callable]:
    """
    Kuantisasi penuh StandardScaler (Q30) + MLP ReLU 1-hidden-layer (Q14).
    - Input integer x[i] (int64_t) -> norm_q14[i] = ((x[i] * coeff_q[i] + 2^29) >> 30) - mean_off[i]
    - Hidden layer (ReLU): h[j] = max(0, b0_q[j] + sum_i ((norm_q14[i] * w0_q[i][j]) >> 14))
    - Output layer (linear logit): out[c] = b1_q[c] + sum_j ((h[j] * w1_q[j][c]) >> 14)
    - Binary (1 output): pred = 1 if out[0] > 0 else 0
    - Multiclass (K outputs): pred = argmax(out)
    """
    n_in = len(scaler.mean_)
    W0 = mlp.coefs_[0]       # (n_in, H)
    b0 = mlp.intercepts_[0]  # (H,)
    W1 = mlp.coefs_[1]       # (H, n_out)
    b1 = mlp.intercepts_[1]  # (n_out,)
    H, n_out = W1.shape

    coeff_q = [int(round((Q14 / float(s)) * Q30)) for s in scaler.scale_]
    mean_off = [int(round((float(m) * Q14) / float(s))) for m, s in zip(scaler.mean_, scaler.scale_)]
    W0_q = np.round(W0 * Q14).astype(np.int64)
    b0_q = np.round(b0 * Q14).astype(np.int64)
    W1_q = np.round(W1 * Q14).astype(np.int64)
    b1_q = np.round(b1 * Q14).astype(np.int64)

    def py_predict(X_int: np.ndarray) -> np.ndarray:
        preds = np.zeros(len(X_int), dtype=int)
        for r in range(len(X_int)):
            xn = [((int(X_int[r, i]) * coeff_q[i] + ROUND_Q30) >> 30) - mean_off[i] for i in range(n_in)]
            h = []
            for j in range(H):
                acc = int(b0_q[j])
                for i in range(n_in):
                    acc += (xn[i] * int(W0_q[i, j])) >> 14
                h.append(acc if acc > 0 else 0)
            out = []
            for c in range(n_out):
                acc = int(b1_q[c])
                for j in range(H):
                    acc += (h[j] * int(W1_q[j, c])) >> 14
                out.append(acc)
            if n_out == 1:
                preds[r] = 1 if out[0] > 0 else 0
            else:
                preds[r] = int(np.argmax(out))
        return preds

    # Emit standalone, BPF-safe, zero-float, zero-global-mutable-buffer C header
    lines = [
        f"static const int64_t {fn_prefix}_coeff_q[{n_in}] = {{" + ", ".join(f"{v}LL" for v in coeff_q) + "};",
        f"static const int64_t {fn_prefix}_mean_off[{n_in}] = {{" + ", ".join(f"{v}LL" for v in mean_off) + "};",
        f"static const int32_t {fn_prefix}_b0[{H}] = {{" + ", ".join(str(int(v)) for v in b0_q) + "};",
        f"static const int32_t {fn_prefix}_w0[{n_in}][{H}] = {{",
    ]
    for i in range(n_in):
        lines.append("    {" + ", ".join(str(int(W0_q[i, j])) for j in range(H)) + "},")
    lines.append("};")
    lines.append(f"static const int32_t {fn_prefix}_b1[{n_out}] = {{" + ", ".join(str(int(v)) for v in b1_q) + "};")
    lines.append(f"static const int32_t {fn_prefix}_w1[{H}][{n_out}] = {{")
    for j in range(H):
        lines.append("    {" + ", ".join(str(int(W1_q[j, c])) for c in range(n_out)) + "},")
    lines.append("};")
    lines.append(f"static __attribute__((always_inline)) int32_t {fn_prefix}_predict(const {c_dtype} *f, int32_t n) {{")
    lines.append("    (void)n;")
    lines.append(f"    int64_t xn[{n_in}];")
    lines.append("    #pragma clang loop unroll(full)")
    lines.append(f"    for (int i = 0; i < {n_in}; i++) {{")
    lines.append(f"        xn[i] = (((int64_t)f[i] * {fn_prefix}_coeff_q[i] + {ROUND_Q30}LL) >> 30) - {fn_prefix}_mean_off[i];")
    lines.append("    }")
    lines.append(f"    int64_t h[{H}];")
    lines.append("    #pragma clang loop unroll(full)")
    lines.append(f"    for (int j = 0; j < {H}; j++) {{")
    lines.append(f"        int64_t acc = {fn_prefix}_b0[j];")
    lines.append("        #pragma clang loop unroll(full)")
    lines.append(f"        for (int i = 0; i < {n_in}; i++) {{")
    lines.append(f"            acc += (xn[i] * (int64_t){fn_prefix}_w0[i][j]) >> 14;")
    lines.append("        }")
    lines.append("        h[j] = acc > 0 ? acc : 0;")
    lines.append("    }")
    if n_out == 1:
        lines.append(f"    int64_t score = {fn_prefix}_b1[0];")
        lines.append("    #pragma clang loop unroll(full)")
        lines.append(f"    for (int j = 0; j < {H}; j++) {{ score += (h[j] * (int64_t){fn_prefix}_w1[j][0]) >> 14; }}")
        lines.append("    return score > 0 ? 1 : 0;")
    else:
        lines.append("    int32_t best = 0; int64_t best_v = -9223372036854775807LL;")
        lines.append("    #pragma clang loop unroll(full)")
        lines.append(f"    for (int c = 0; c < {n_out}; c++) {{")
        lines.append(f"        int64_t acc = {fn_prefix}_b1[c];")
        lines.append("        #pragma clang loop unroll(full)")
        lines.append(f"        for (int j = 0; j < {H}; j++) {{ acc += (h[j] * (int64_t){fn_prefix}_w1[j][c]) >> 14; }}")
        lines.append("        if (acc > best_v) { best_v = acc; best = c; }")
        lines.append("    }")
        lines.append("    return best;")
    lines.append("}")
    return "\n".join(lines), py_predict


# ---------------------------------------------------------------------------
# Main Benchmark Runner
# ---------------------------------------------------------------------------
def main():
    clang_v = subprocess.run(["clang-18", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    print("=" * 96)
    print("LAPIS Custom Verification: emlearn (Official Best-Practice) vs Quantized/AST Exporter")
    print("=" * 96)
    print(f"emlearn      : {emlearn.__version__} ({pathlib.Path(emlearn.__file__).parent})")
    print(f"scikit-learn : {sklearn.__version__} | numpy: {np.__version__}")
    print(f"clang        : {clang_v}")
    print("=" * 96)

    p9 = ROOT / "ml_proposal/data/dataset_campaign_9feat_1s.csv"
    p13 = ROOT / "ml_lapis/data/dataset_e13_ablated.csv"
    if not p9.is_file() or not p13.is_file():
        print("\n[SKIP] Legacy datasets (ml_proposal/data, ml_lapis/data) removed in clean-slate Phase 1.")
        return

    with tempfile.TemporaryDirectory(prefix="lapis_emlearn_chk_") as td:
        tmp = pathlib.Path(td)

        # ===================================================================
        # SUITE A: Pipeline 2 — 9-Feature 6-Class Multiclass (ml_proposal)
        # ===================================================================
        print("\n[SUITE A] Pipeline 2: 9-Feature 6-Class Multiclass (dataset_campaign_9feat_1s.csv)")
        df9 = pd.read_csv(ROOT / "ml_proposal/data/dataset_campaign_9feat_1s.csv")
        X9 = df9[FEAT9].values.astype(np.int64)
        y9 = df9["label"].values.astype(int)
        N9 = len(X9)
        print(f"  Samples: {N9} | byte_rate max={X9[:,1].max():,} ({(X9[:,1]>32767).sum()} rows > int16_t max)")

        # A1. DT & RF with official emlearn best practices vs LAPIS AST
        dt9 = DecisionTreeClassifier(max_depth=9, min_samples_leaf=5, class_weight="balanced", random_state=42).fit(X9, y9)
        rf9 = RandomForestClassifier(n_estimators=5, max_depth=8, min_samples_leaf=5, class_weight="balanced", random_state=42).fit(X9, y9)
        ref_dt9 = dt9.predict(X9)
        ref_rf9_soft = rf9.predict(X9)
        votes = np.zeros((N9, 6), dtype=int)
        for est in rf9.estimators_:
            votes[np.arange(N9), est.predict(X9).astype(int)] += 1
        ref_rf9_hard = np.argmax(votes, axis=1)

        # Also prepare official emlearn-doc quantized int16_t features via MinMaxScaler * 32767
        mm9 = MinMaxScaler()
        X9_mm16 = np.round(mm9.fit_transform(X9.astype(np.float64)) * 32767.0).astype(np.int64)
        dt9_mm = DecisionTreeClassifier(max_depth=9, min_samples_leaf=5, class_weight="balanced", random_state=42).fit(X9_mm16, y9)
        rf9_mm = RandomForestClassifier(n_estimators=5, max_depth=8, min_samples_leaf=5, class_weight="balanced", random_state=42).fit(X9_mm16, y9)
        ref_dt9_mm = dt9_mm.predict(X9_mm16)
        v_mm = np.zeros((N9, 6), dtype=int)
        for est in rf9_mm.estimators_:
            v_mm[np.arange(N9), est.predict(X9_mm16).astype(int)] += 1
        ref_rf9_mm_hard = np.argmax(v_mm, axis=1)

        # Also test 2x-scaled integer input (workaround to make consecutive integer midpoints exact integers!)
        X9_2x = X9 * 2
        dt9_2x = DecisionTreeClassifier(max_depth=9, min_samples_leaf=5, class_weight="balanced", random_state=42).fit(X9_2x, y9)
        ref_dt9_2x = dt9_2x.predict(X9_2x)

        print("\n  -- A1. Tree Models (DT & RF) --")
        tree_cases = [
            ("DT9 | emlearn inline int32_t (include_proba=False)", dt9, X9, ref_dt9, "int32_t", 0),
            ("DT9 | emlearn inline int16_t + MinMaxScaler[0..32767]", dt9_mm, X9_mm16, ref_dt9_mm, "int16_t", 0),
            ("DT9 | emlearn inline int32_t + X*2 trick", dt9_2x, X9_2x, ref_dt9_2x, "int32_t", 0),
            ("RF9 | emlearn inline int32_t leaf_bits=0 (vs hard)", rf9, X9, ref_rf9_hard, "int32_t", 0),
            ("RF9 | emlearn inline int32_t leaf_bits=8 (vs soft)", rf9, X9, ref_rf9_soft, "int32_t", 8),
            ("RF9 | emlearn inline int16_t + MinMaxScaler[0..32767]", rf9_mm, X9_mm16, ref_rf9_mm_hard, "int16_t", 0),
        ]
        for idx, (label, mod, X_in, ref, dtype, lbits) in enumerate(tree_cases):
            fn = f"a_tree_{idx}"
            cm = emlearn.convert(mod, method="inline", dtype=dtype, leaf_bits=lbits)
            code = cm.save(name=fn, include_proba=False)
            ok_c, pred = run_c_predict_int(tmp, code, f"{fn}_predict(f, 9)", dtype, X_in, fn)
            ok_b_raw, err_b_raw, ins_raw = test_clang_bpf(tmp, code, f"{fn}_predict(f, 9)", dtype, 9, f"{fn}_raw", force_always_inline=False)
            ok_b_inl, err_b_inl, ins_inl = test_clang_bpf(tmp, code, f"{fn}_predict(f, 9)", dtype, 9, f"{fn}_inl", force_always_inline=True)
            if ok_c:
                mism = int(np.sum(pred != ref))
                par = 100.0 * (N9 - mism) / N9
                f1c = f1_score(y9, pred, average="macro")
                f1r = f1_score(y9, ref, average="macro")
                print(f"  {label:56s} | Parity: {par:7.3f}% ({mism:4d}/{N9}) | F1: {f1c:.4f} (sk {f1r:.4f}) | BPF: {'PASS('+str(ins_raw)+')' if ok_b_raw else 'FAIL: '+err_b_raw[:38]}")
            else:
                print(f"  {label:56s} | GCC FAIL: {pred}")

        # LAPIS Custom AST for DT9 & RF9
        for name, hdr, fn, ref in [
            ("DT9 | LAPIS Custom AST (<= floor(thr), int64_t)", export_ast_tree(dt9, "lapis_dt9", "int64_t"), "lapis_dt9", ref_dt9),
            ("RF9 | LAPIS Custom AST (<= floor(thr), int64_t)", export_ast_rf(rf9, "lapis_rf9", 6, "int64_t"), "lapis_rf9", ref_rf9_hard),
        ]:
            ok_c, pred = run_c_predict_int(tmp, hdr, f"{fn}(f, 9)", "int64_t", X9, fn)
            ok_b, err_b, ins = test_clang_bpf(tmp, hdr, f"{fn}(f, 9)", "int64_t", 9, fn)
            mism = int(np.sum(pred != ref))
            print(f"  {name:56s} | Parity: {100*(N9-mism)/N9:7.3f}% ({mism:4d}/{N9}) | F1: {f1_score(y9, pred, average='macro'):.4f} (sk {f1_score(y9, ref, average='macro'):.4f}) | BPF: {'PASS('+str(ins)+')' if ok_b else 'FAIL: '+err_b}")

        # A2. MLP (9 -> 16 -> 6): Float emlearn vs Fixed-Point emlearn vs Pre-Quantized Q14/Q30
        print("\n  -- A2. MLP (9 -> 16 -> 6): emlearn Float vs emlearn Fixed-Point vs Quantized Q14/Q30 --")
        sc9 = StandardScaler().fit(X9.astype(np.float64))
        X9_sc = sc9.transform(X9.astype(np.float64))
        mlp9 = MLPClassifier(hidden_layer_sizes=(16,), activation="relu", max_iter=500, random_state=42).fit(X9_sc, y9)
        ref_mlp9_f = mlp9.predict(X9_sc)

        # (1) emlearn float loadable (userspace reference)
        cm_mf = emlearn.convert(mlp9, method="loadable")
        code_mf = cm_mf.save(name="eml_mlp9_flt", inference=["loadable"])
        ok_c, pred_mf = run_c_predict_float(tmp, code_mf, "eml_mlp9_flt_predict(f, 9)", X9_sc, "eml_mlp9_flt", extra_inc=emlearn.includedir)
        ok_b, err_b, ins = test_clang_bpf(tmp, code_mf, "eml_mlp9_flt_predict(f, 9)", "float", 9, "eml_mlp9_flt", extra_inc=emlearn.includedir)
        mism = int(np.sum(pred_mf != ref_mlp9_f)) if ok_c else -1
        print(f"  {'MLP9 | emlearn float (loadable)':56s} | Parity vs sk-float: {100*(N9-mism)/N9:7.3f}% ({mism}/{N9}) | BPF: {'PASS('+str(ins)+')' if ok_b else 'FAIL: '+err_b[:55]}")

        # (2) emlearn built-in fixedpoint (inline, use_fixedpoint=True)
        try:
            cm_mq = emlearn.convert(mlp9, method="inline", use_fixedpoint=True)
            code_mq = cm_mq.save(name="eml_mlp9_fxp", inference=["inline"])
            X9_q16 = np.round(X9_sc * (1 << 16)).astype(np.int64)
            ok_c, pred_mq = run_c_predict_int(tmp, code_mq, "eml_mlp9_fxp_predict(f, 9)", "eml_q16_t", X9_q16, "eml_mlp9_fxp", extra_inc=emlearn.includedir)
            ok_b, err_b, ins = test_clang_bpf(tmp, code_mq, "eml_mlp9_fxp_predict(f, 9)", "eml_q16_t", 9, "eml_mlp9_fxp", extra_inc=emlearn.includedir)
            if ok_c:
                mism = int(np.sum(pred_mq != ref_mlp9_f))
                uniq = np.unique(pred_mq).tolist()
                print(f"  {'MLP9 | emlearn use_fixedpoint=True (inline)':56s} | Parity vs sk-float: {100*(N9-mism)/N9:7.3f}% ({mism}/{N9}) uniq={uniq} | BPF: {'PASS('+str(ins)+')' if ok_b else 'FAIL: '+err_b[:55]}")
            else:
                print(f"  {'MLP9 | emlearn use_fixedpoint=True (inline)':56s} | GCC FAIL: {pred_mq} | BPF: FAIL: {err_b[:55]}")
        except Exception as e:
            print(f"  {'MLP9 | emlearn use_fixedpoint=True (inline)':56s} | EXCEPTION: {type(e).__name__}: {e}")

        # (3) Pre-Quantized Q14/Q30 MLP (Zhang et al. / LAPIS & academic_resource style)
        hdr_q9, py_q9 = quantize_and_export_mlp_q14_q30(sc9, mlp9, "q14_mlp9", "int64_t")
        pred_q9_py = py_q9(X9)
        ok_c, pred_q9_c = run_c_predict_int(tmp, hdr_q9, "q14_mlp9_predict(f, 9)", "int64_t", X9, "q14_mlp9")
        ok_b, err_b, ins = test_clang_bpf(tmp, hdr_q9, "q14_mlp9_predict(f, 9)", "int64_t", 9, "q14_mlp9")
        m_vs_fl = int(np.sum(pred_q9_c != ref_mlp9_f))
        m_vs_py = int(np.sum(pred_q9_c != pred_q9_py))
        print(f"  {'MLP9 | Pre-Quantized Q14/Q30 C (Zhang/LAPIS)':56s} | vs sk-float: {100*(N9-m_vs_fl)/N9:7.3f}% ({m_vs_fl}/{N9}) | C-vs-PyQ14: {100*(N9-m_vs_py)/N9:7.3f}% | BPF: {'PASS('+str(ins)+' insns)' if ok_b else 'FAIL: '+err_b}")

        # ===================================================================
        # SUITE B: Pipeline 1 — E13 13-Feature u16 Binary (ml_lapis, 5 classes)
        # ===================================================================
        print("\n[SUITE B] Pipeline 1: E13 u16 Binary Per-Class (dataset_e13_ablated.csv, 5 classes)")
        rows_cls = {c: [] for c in range(5)}
        with (ROOT / "ml_lapis/data/dataset_e13_ablated.csv").open() as f:
            for r in csv.DictReader(f):
                rows_cls[int(r["cls"])].append(([int(r[f"f{i}"]) for i in range(13)], int(r["y"])))
        feat_map = [i for i in range(13) if i not in {9, 10}]
        nf = len(feat_map)

        print("\n  -- B1. E13 DT & RF (5 classes combined) --")
        for label, mtype, mode in [
            ("E13 DT | emlearn inline int16_t (raw u16)", "DT", "raw16"),
            ("E13 DT | emlearn inline int32_t (raw u16)", "DT", "raw32"),
            ("E13 DT | emlearn inline int16_t + MinMaxScaler[0..32767]", "DT", "mm16"),
            ("E13 DT | emlearn inline int32_t + X*2 trick", "DT", "x2"),
            ("E13 DT | LAPIS Custom AST (<= floor(thr), int32_t)", "DT", "ast"),
            ("E13 RF | emlearn inline int16_t (leaf_bits=0)", "RF", "raw16"),
            ("E13 RF | emlearn inline int16_t (leaf_bits=8 vs soft)", "RF", "raw16_soft"),
            ("E13 RF | emlearn inline int16_t + MinMaxScaler[0..32767]", "RF", "mm16"),
            ("E13 RF | LAPIS Custom AST (<= floor(thr), int32_t)", "RF", "ast"),
        ]:
            tot_n, tot_m, bpf_ok, tot_ins = 0, 0, 0, 0
            per_cls = []
            for c in range(5):
                X = np.array([r[0] for r in rows_cls[c]], dtype=np.int64)[:, feat_map]
                y = np.array([r[1] for r in rows_cls[c]], dtype=int)
                if mode == "mm16":
                    X_use = np.round(MinMaxScaler().fit_transform(X.astype(np.float64)) * 32767.0).astype(np.int64)
                    dtype = "int16_t"
                elif mode == "x2":
                    X_use = X * 2
                    dtype = "int32_t"
                elif mode in ("raw16", "raw16_soft"):
                    X_use = X
                    dtype = "int16_t"
                else:
                    X_use = X
                    dtype = "int32_t"

                if mtype == "DT":
                    mod = DecisionTreeClassifier(max_depth=5, min_samples_leaf=5, class_weight={0: 1, 1: 2}, random_state=42).fit(X_use, y)
                    ref = mod.predict(X_use)
                else:
                    mod = RandomForestClassifier(n_estimators=5, max_depth=5, min_samples_leaf=4, class_weight={0: 1, 1: 2}, random_state=42).fit(X_use, y)
                    if mode == "raw16_soft":
                        ref = mod.predict(X_use)
                    else:
                        v = np.zeros(len(X_use), dtype=int)
                        for est in mod.estimators_:
                            v += est.predict(X_use).astype(int)
                        ref = (v >= 3).astype(int)

                fn = f"b_{mtype.lower()}_{mode}_{c}"
                if mode == "ast":
                    hdr = export_ast_tree(mod, fn, "int32_t") if mtype == "DT" else export_ast_rf(mod, fn, 2, "int32_t")
                    call = f"{fn}(f, {nf})"
                else:
                    lb = 8 if mode == "raw16_soft" else 0
                    cm = emlearn.convert(mod, method="inline", dtype=dtype, leaf_bits=lb)
                    hdr = cm.save(name=fn, include_proba=False)
                    call = f"{fn}_predict(f, {nf})"

                ok_c, pred = run_c_predict_int(tmp, hdr, call, dtype, X_use, fn)
                ok_b, _, ins = test_clang_bpf(tmp, hdr, call, dtype, nf, fn, force_always_inline=False)
                m = int(np.sum(pred != ref))
                tot_n += len(X_use)
                tot_m += m
                bpf_ok += int(ok_b)
                tot_ins += ins
                per_cls.append(f"{CLS5[c]}:{m}")
            print(f"  {label:56s} | Parity: {100*(tot_n-tot_m)/tot_n:7.3f}% ({tot_m:4d}/{tot_n}) [{', '.join(per_cls)}] | BPF: {bpf_ok}/5 ({tot_ins} insns)")

        # B2. E13 MLP (11 -> 8 -> 1, binary): Quantized Q14/Q30 across all 5 classes
        print("\n  -- B2. E13 MLP (11 -> 8 -> 1, 5 classes): Pre-Quantized Q14/Q30 vs emlearn --")
        tot_n, tot_m_fl, tot_m_py, bpf_ok, tot_ins = 0, 0, 0, 0, 0
        for c in range(5):
            X = np.array([r[0] for r in rows_cls[c]], dtype=np.int64)[:, feat_map]
            y = np.array([r[1] for r in rows_cls[c]], dtype=int)
            sc = StandardScaler().fit(X.astype(np.float64))
            Xs = sc.transform(X.astype(np.float64))
            mlp = MLPClassifier(hidden_layer_sizes=(8,), activation="relu", max_iter=500, random_state=42).fit(Xs, y)
            ref_fl = mlp.predict(Xs)
            hdr_q, py_q = quantize_and_export_mlp_q14_q30(sc, mlp, f"e13_qmlp_{c}", "int64_t")
            p_py = py_q(X)
            ok_c, p_c = run_c_predict_int(tmp, hdr_q, f"e13_qmlp_{c}_predict(f, {nf})", "int64_t", X, f"e13_qmlp_{c}")
            ok_b, _, ins = test_clang_bpf(tmp, hdr_q, f"e13_qmlp_{c}_predict(f, {nf})", "int64_t", nf, f"e13_qmlp_{c}")
            tot_n += len(X)
            tot_m_fl += int(np.sum(p_c != ref_fl))
            tot_m_py += int(np.sum(p_c != p_py))
            bpf_ok += int(ok_b)
            tot_ins += ins
        print(f"  {'E13 MLP | Pre-Quantized Q14/Q30 C (5 classes)':56s} | vs sk-float: {100*(tot_n-tot_m_fl)/tot_n:7.3f}% ({tot_m_fl}/{tot_n}) | C-vs-PyQ14: {100*(tot_n-tot_m_py)/tot_n:7.3f}% | BPF: {bpf_ok}/5 ({tot_ins} insns)")

        # Check emlearn fixedpoint on binary MLP (class 0)
        X0 = np.array([r[0] for r in rows_cls[0]], dtype=np.int64)[:, feat_map]
        y0 = np.array([r[1] for r in rows_cls[0]], dtype=int)
        sc0 = StandardScaler().fit(X0.astype(np.float64))
        mlp0 = MLPClassifier(hidden_layer_sizes=(8,), activation="relu", max_iter=500, random_state=42).fit(sc0.transform(X0.astype(np.float64)), y0)
        try:
            cm0 = emlearn.convert(mlp0, method="inline", use_fixedpoint=True)
            code0 = cm0.save(name="e13_eml_fxp0", inference=["inline"])
            ok_b0, err_b0, _ = test_clang_bpf(tmp, code0, f"e13_eml_fxp0_predict(f, {nf})", "eml_q16_t", nf, "e13_eml_fxp0", extra_inc=emlearn.includedir)
            print(f"  {'E13 MLP | emlearn use_fixedpoint=True (inline)':56s} | BPF: {'PASS' if ok_b0 else 'FAIL: '+err_b0[:65]}")
        except Exception as e:
            print(f"  {'E13 MLP | emlearn use_fixedpoint=True (inline)':56s} | EXCEPTION: {type(e).__name__}: {e}")

        # Also check why RF leaf_bits=8 failed BPF (print exact compiler error)
        cm_lb8 = emlearn.convert(rf9, method="inline", dtype="int32_t", leaf_bits=8)
        ok_lb8, err_lb8, _ = test_clang_bpf(tmp, cm_lb8.save(name="rf9_lb8", include_proba=False), "rf9_lb8_predict(f, 9)", "int32_t", 9, "rf9_lb8_diag")
        if not ok_lb8:
            print(f"\n[DIAG] RF leaf_bits=8 BPF error: {err_lb8}")


if __name__ == "__main__":
    main()

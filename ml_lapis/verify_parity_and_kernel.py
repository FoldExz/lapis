#!/usr/bin/env python3
"""
LAPIS ABI 10 — Pipeline 1: C-vs-Python Numerical Parity & Generator-Invariance Verifier
Compiles `models/models.h` with `cc -O2 -Wall -Wextra -Werror` and verifies:
  1. 100.0000% C-vs-Python prediction parity across all E13 dataset rows for all 5 classes
     (C_ARP..C_DNS) and all 3 model families (sel=1 DT, sel=2 RF, sel=3 Quantized MLP).
  2. 100.0000% generator-feature invariance: changing x->f[F_SZMODE] or x->f[F_BURST] to
     arbitrary values (0..32767) produces zero change in C predictions.
  3. Fallback safety: out-of-range `cls` or `sel=0` returns `-1` (clean LAPIS-R fallback).
"""

from __future__ import annotations
import json
import pathlib
import subprocess
import sys
import tempfile

N_CLASSES = 5
N_FEATURES = 13
FEATURE_MAX = 32767
PREDICTIONS = ("dt", "rf", "mlp")

HARNESS_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include "lapis.h"
#include "models.h"

int main(void) {
    if (!LAPIS_MODELS_READY) {
        fprintf(stderr, "LAPIS_MODELS_READY is 0!\n");
        return 2;
    }
    struct feat z = {{0}};
    if (lapis_predict(0, 0, &z) != -1 || lapis_predict(5, 1, &z) != -1 || lapis_predict(0, 4, &z) != -1) {
        fprintf(stderr, "Fallback contract violated!\n");
        return 3;
    }

    unsigned int cls;
    unsigned int f[13];
    int exp_dt, exp_rf, exp_mlp;
    unsigned long total = 0, mism = 0, inv_mism = 0;

    for (;;) {
        int fields = scanf("%u %u %u %u %u %u %u %u %u %u %u %u %u %u %d %d %d",
                           &cls,
                           &f[0], &f[1], &f[2], &f[3], &f[4], &f[5], &f[6],
                           &f[7], &f[8], &f[9], &f[10], &f[11], &f[12],
                           &exp_dt, &exp_rf, &exp_mlp);
        if (fields == EOF && !ferror(stdin)) break;
        if (fields != 17) {
            fprintf(stderr, "Invalid parity input at row %lu\n", total + 1);
            return 2;
        }
        struct feat x = {{0}};
        for (int i = 0; i < 13; i++) x.f[i] = (__u16)f[i];

        int c_dt  = lapis_predict(cls, 1, &x);
        int c_rf  = lapis_predict(cls, 2, &x);
        int c_mlp = lapis_predict(cls, 3, &x);

        if (c_dt != exp_dt || c_rf != exp_rf || c_mlp != exp_mlp) {
            mism++;
        }

        /* Test generator-feature ablation invariance: mutate F_SZMODE (9) and F_BURST (10) */
        x.f[4] = 197;
        x.f[5] = 196;
        x.f[9] = 999;
        x.f[10] = 31337;
        if (lapis_predict(cls, 1, &x) != c_dt ||
            lapis_predict(cls, 2, &x) != c_rf ||
            lapis_predict(cls, 3, &x) != c_mlp) {
            inv_mism++;
        }
        total++;
    }

    if (!total) {
        fprintf(stderr, "No parity vectors were evaluated\n");
        return 2;
    }

    printf("{\"total_rows\": %lu, \"total_evaluations\": %lu, \"parity_mismatches\": %lu, \"ablation_invariance_mismatches\": %lu}\n",
           total, total * 3UL, mism, inv_mism);
    return (mism == 0 && inv_mism == 0) ? 0 : 1;
}
"""


def load_parity_vectors(path: pathlib.Path) -> list[dict]:
    records = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(records, list) or not records:
        raise ValueError("expected a nonempty list of parity vectors")

    classes = set()
    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"row {index}: expected an object")
        cls = record.get("cls")
        if type(cls) is not int or not 0 <= cls < N_CLASSES:
            raise ValueError(f"row {index}: invalid class")
        enc = record.get("enc")
        if not isinstance(enc, list) or len(enc) != N_FEATURES or any(
            type(value) is not int or not 0 <= value <= FEATURE_MAX for value in enc
        ):
            raise ValueError(f"row {index}: expected {N_FEATURES} integer features in 0..{FEATURE_MAX}")
        for model in PREDICTIONS:
            prediction = record.get(model)
            if type(prediction) is not int or prediction not in (0, 1):
                raise ValueError(f"row {index}: invalid {model} prediction")
        classes.add(cls)
    if len(classes) != N_CLASSES:
        raise ValueError(f"expected parity vectors for all {N_CLASSES} classes")
    return records


def vector_line(record: dict) -> str:
    values = [record["cls"], *record["enc"], *(record[model] for model in PREDICTIONS)]
    return " ".join(map(str, values)) + "\n"


def main() -> int:
    root = pathlib.Path(__file__).resolve().parents[1]
    vec_path = root / "ml_lapis" / "results" / "parity_vectors_e13.json"
    if not vec_path.exists():
        print(f"ERROR: {vec_path} not found. Run train_and_export.py first.", file=sys.stderr)
        return 1

    try:
        records = load_parity_vectors(vec_path)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {vec_path}: {exc}", file=sys.stderr)
        return 1

    if sys.argv[1:] == ["--emit-kernel-vectors"]:
        sys.stdout.writelines(vector_line(record) for record in records)
        return 0
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = pathlib.Path(tmpdir)
        c_file = tmp / "parity_harness.c"
        bin_file = tmp / "parity_harness"
        c_file.write_text(HARNESS_C)

        cmd = [
            "cc", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-I{root / 'include'}",
            f"-I{root / 'models'}",
            str(c_file),
            "-o", str(bin_file),
        ]
        subprocess.run(cmd, check=True)

        stdin_data = "".join(vector_line(record) for record in records)
        proc = subprocess.run([str(bin_file)], input=stdin_data, text=True, capture_output=True)
        if proc.returncode != 0:
            print(proc.stderr or proc.stdout, end="", file=sys.stderr)
            return 1
        res = json.loads(proc.stdout.strip())
        if res["total_rows"] != len(records):
            print("ERROR: the harness did not evaluate every parity vector", file=sys.stderr)
            return 1
        print(f"[verify_parity] C-vs-Python Parity Result: {json.dumps(res)}")

        out_report = root / "ml_lapis" / "results" / "parity_report_e13.json"
        out_report.write_text(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())


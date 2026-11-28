"""Fit the LAPIS per-class models on recorded E13 data and verify the C export."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

import numpy as np

from ml_lapis import train_and_export as pc

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = ("DT", "RF", "MLP")
FEATURES = [i for i in range(13) if i not in (9, 10)]
SHARED_MODEL = "#define LAPIS_A_READY 1\n"

PREDICT_C = r"""
#include <stdio.h>
#include "models.h"

int main(void)
{
    unsigned cls, value;
    while (scanf("%u", &cls) == 1) {
        struct feat x = {{0}};
        for (unsigned i = 0; i < 13; ++i) {
            if (scanf("%u", &value) != 1 || value > 32767)
                return 2;
            x.f[i] = (__u16)value;
        }
        printf("%d %d %d\n", lapis_predict(cls, 1, &x),
               lapis_predict(cls, 2, &x), lapis_predict(cls, 3, &x));
    }
    return 0;
}
"""


def compiled_predictions(header_dir, source, binary, inputs, rows):
    subprocess.run(
        ["cc", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{ROOT / 'include'}",
         f"-I{header_dir}", str(source), "-o", str(binary)],
        check=True,
    )
    output = subprocess.run([binary], input=inputs, capture_output=True, text=True, check=True)
    return np.fromstring(output.stdout, dtype=int, sep=" ").reshape(rows, len(FAMILIES))


def export_dt_only(base_header, models, destination):
    code = base_header
    for cls, tree in models.items():
        name = f"lapis_dt_c{cls}"
        pattern = rf"(?ms)^static [^\n]+ int {name}\(const struct feat \*x\)\n\{{.*?^\}}\n"
        replacement = pc.render_sklearn_tree_c(tree, name)
        code, count = re.subn(pattern, lambda _: replacement, code)
        if count != 1:
            raise ValueError(f"Expected exactly one function named {name} in the original header")
    start = code.index("/* Class 0:")
    end = code.index("static __inline__ __attribute__((always_inline)) int lapis_predict")
    sha = hashlib.sha256(code[start:end].removesuffix("\n").encode()).hexdigest()[:16]
    code, count = re.subn(r'(?m)^(#define LAPIS_MODELS_SHA\s+)"[a-f0-9]+"$',
                         lambda match: f'{match[1]}"{sha}"', code)
    if count != 1:
        raise ValueError("Original header has no unique per-class model hash")
    destination.write_text(code)
    return sha


def retrain(csv, base, destination, dt_only):
    rows = pc.load_e13_csv(csv)
    if not rows:
        raise ValueError("The E13 dataset is empty")
    seeds = sorted({row["seed"] for row in rows})
    inputs = "".join(f'{row["cls"]} {" ".join(map(str, row["enc"]))}\n' for row in rows)
    base_code = base.read_text()
    destination.mkdir(parents=True)
    source = destination / "predict.c"
    source.write_text(PREDICT_C)
    before = compiled_predictions(base.parent, source, destination / "before", inputs, len(rows))
    expected = before.copy()
    models = {}
    families = ("DT",) if dt_only else FAMILIES
    for cls in range(pc.C_N):
        indices = [i for i, row in enumerate(rows) if row["cls"] == cls]
        train = [rows[i] for i in indices if rows[i]["seed"] == seeds[0]]
        X = np.array([row["enc"] for row in train], dtype=np.int64)
        y = np.array([row["y"] for row in train])
        if set(y) != {0, 1}:
            raise ValueError(f"Training seed {seeds[0]} needs both labels for {pc.CLS_NAMES[cls]}")
        vectors = np.array([rows[i]["enc"] for i in indices], dtype=np.int64)
        if dt_only:
            dt = pc.train_decision_tree(X[:, FEATURES], y, FEATURES)
            models[cls] = dt
        else:
            dt, rf, mlp = pc.train_models_for_class(X, y, ablate=True)
            models[cls] = {"DT": dt, "RF": rf, "MLP": mlp}
            expected[indices, 1] = pc.eval_sklearn_rf_int(rf, vectors)
            expected[indices, 2] = mlp.predict(vectors)
        expected[indices, 0] = pc.eval_sklearn_tree_int(dt, vectors)

    header = destination / "models.h"
    if dt_only:
        sha = export_dt_only(base_code, models, header)
    else:
        model_a = base_code.split(SHARED_MODEL, 1)[1].rsplit("\n#endif", 1)[0]
        sha = pc.generate_models_h(models, header, model_a_body=model_a)
    after = compiled_predictions(destination, source, destination / "after", inputs, len(rows))
    if not np.array_equal(after, expected):
        raise RuntimeError("C parity check failed. The trained object will not be loaded.")
    holdout = np.array([row["seed"] == seeds[-1] for row in rows]) if len(seeds) > 1 else None
    report = {
        "trained": list(families),
        "training_seed": seeds[0],
        "holdout_seed": seeds[-1] if holdout is not None else None,
        "rows_checked": len(rows),
        "model_hash": sha,
        "base_header_sha256": hashlib.sha256(base_code.encode()).hexdigest(),
        "dataset_sha256": hashlib.sha256(csv.read_bytes()).hexdigest(),
        "prediction_changes": {},
    }
    for col, family in enumerate(FAMILIES):
        diff = before[:, col] != after[:, col]
        report["prediction_changes"][family] = {
            "all_rows": int(diff.sum()),
            "holdout_rows": int(diff[holdout].sum()) if holdout is not None else None,
        }
    (destination / "comparison.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, default=ROOT / "ml_lapis/data/dataset_e13_full.csv")
    parser.add_argument("--base-header", type=Path, default=ROOT / "models/models.h")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dt-only", action="store_true")
    args = parser.parse_args()
    retrain(args.csv, args.base_header, args.output, args.dt_only)


if __name__ == "__main__":
    main()

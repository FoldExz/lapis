#!/usr/bin/env python3
"""Compare Python and C scores and emit the same vectors for BPF_PROG_TEST_RUN."""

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


def legacy_main() -> int:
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

FORMAT5_HARNESS_C = r"""
#include <stdio.h>
#include "models.h"
#include "lapis_cfg.h"
#include "lapis_e13.h"

static int check_header(void)
{
    struct lapis_ml_bank bank = lapis_format5_ml;
    if (cfg_check_ml_bank(&bank)) return 1;
    if (!cfg_ml_weight_valid(-32768, 1) || !cfg_ml_weight_valid(32767, 1) ||
        cfg_ml_weight_valid(-32769, 1) || cfg_ml_weight_valid(32768, 1)) return 1;
    for (unsigned f = 0; f < ML_INPUTS; f++) {
        if (!(ML_E13_MASKED & (1U << f))) continue;
        struct lapis_ml_class *m = &bank.per_class[0];
        m->mlp.scale[f] = 1;
        if (!cfg_check_ml_bank(&bank)) return 1;
        m->mlp.scale[f] = 0;
        m->mlp.weight[ML_HIDDEN - 1][f] = 1;
        if (!cfg_check_ml_bank(&bank)) return 1;
        m->mlp.weight[ML_HIDDEN - 1][f] = 0;
        __u8 feature = m->dt.nodes[0].feature;
        m->dt.nodes[0].feature = f;
        if (!cfg_check_ml_bank(&bank)) return 1;
        m->dt.nodes[0].feature = feature;
        feature = m->rf[0].nodes[0].feature;
        m->rf[0].nodes[0].feature = f;
        if (!cfg_check_ml_bank(&bank)) return 1;
        m->rf[0].nodes[0].feature = feature;
    }
    bank.per_class[1].dt.reserved = ML_E13_P2;
    if (!cfg_check_ml_bank(&bank)) return 1;
    struct feat zero = {};
    return lapis_ml_predict(&lapis_format5_ml, C_N, 1, &zero) != -1 ||
           lapis_ml_predict(&lapis_format5_ml, 0, 0, &zero) != -1 ||
           lapis_ml_predict(&lapis_format5_ml, 0, 4, &zero) != -1;
}

static int scan_feat(struct feat *enc)
{
    for (unsigned i = 0; i < 16; i++) {
        unsigned value;
        if (scanf("%u", &value) != 1 || value > 65535) return -1;
        enc->f[i] = value;
    }
    return 0;
}

int main(void)
{
    if (check_header()) return 2;
    char kind;
    unsigned scores = 0, observations = 0;
    while (scanf(" %c", &kind) == 1) {
        struct feat input, actual;
        if (kind == 'S') {
            unsigned cls;
            if (scanf("%u", &cls) != 1 || scan_feat(&input)) return 2;
            for (unsigned sel = 1; sel <= 3; sel++) {
                int expected;
                if (scanf("%d", &expected) != 1) return 2;
                if (lapis_ml_predict(&lapis_format5_ml, cls, sel, &input) != expected) {
                    fprintf(stderr, "C score mismatch at row %u selector %u\n", scores, sel);
                    return 1;
                }
            }
            scores++;
        } else if (kind == 'E') {
            struct lapis_e13_observation obs;
            int status;
            if (scanf("%llu %llu %llu %u %u %u %u %u %u %u %d",
                      &obs.bytes_clipped, &obs.duration_ns, &obs.baseline_q14, &obs.offered,
                      &obs.unverified, &obs.structural, &obs.top1, &obs.top8, &obs.l3_rate,
                      &obs.coverage, &status) != 11 || scan_feat(&input)) return 2;
            if (lapis_e13_encode(&actual, &obs) != status || memcmp(&actual, &input, sizeof(actual))) {
                fprintf(stderr, "C encoder mismatch at observation %u\n", observations);
                return 1;
            }
            observations++;
        } else {
            return 2;
        }
    }
    if (!scores || !observations) return 2;
    printf("{\"score_vectors\": %u, \"score_comparisons\": %u, \"encoder_vectors\": %u, \"mismatches\": 0}\n",
           scores, scores * 3, observations);
    return 0;
}
"""


def format5_vectors(bank, directory, counts):
    from e13_evaluation import bank_scores
    from e13_format5 import CLASSES, MASKED_SLOTS, SPLITS, encode, read_split

    def line(kind, fields):
        return f"{kind} " + " ".join(map(str, fields)) + "\n"

    def scores(cls, enc, mutate):
        enc = enc + [0, 0, 0]
        expected = bank_scores(bank[cls], enc)
        counts["base_score_vectors"] += 1
        yield line("S", [cls, *enc, *expected])
        if mutate:
            trial = enc.copy()
            for i in sorted(MASKED_SLOTS | {13}):
                trial[i] = 65535 - i
                single = enc.copy()
                single[i] = trial[i]
                if bank_scores(bank[cls], single) != expected:
                    raise ValueError(f"score depends on masked/post-action slot {i}")
                counts["mutation_vectors"] += 1
                yield line("S", [cls, *single, *expected])
            if bank_scores(bank[cls], trial) != expected:
                raise ValueError("joint masked-slot mutation changed score")
            counts["mutation_vectors"] += 1
            yield line("S", [cls, *trial, *expected])

    def encoding(obs, expected):
        if encode(obs) != expected:
            raise ValueError("fixture violates the Python encoder contract")
        flags = ("complete_window", "single_epoch", "complete_state", "complete_sources",
                 "capacity_scope_matches")
        coverage = sum(1 << i for i, key in enumerate(flags) if obs[key])
        fields = [obs[key] for key in ("Bc", "D", "H", "P", "U", "V", "S1", "S8", "l3_rate")]
        counts["encoder_vectors"] += 1
        return line("E", [*fields, coverage, -1 if expected is None else 0, *(expected or [0] * 13), 0, 0, 0])

    for split in SPLITS:
        seen = set()
        for row in read_split(directory, split):
            cls, enc = row["cls"], row["enc"]
            if encode(row["observation"]) != enc:
                raise ValueError(f"{split} vector differs from its offered counters")
            yield from scores(cls, enc, cls not in seen)
            seen.add(cls)
    golden = json.loads((directory / "golden_vectors.json").read_text())
    for group in ("scale", "worst_case_benign", "boundaries", "pre_action_pairs",
                  "pulse_timeline", "ambiguous_observations"):
        for fixture in golden[group]:
            cls = CLASSES.index(fixture["class"])
            enc = fixture.get("expected_enc", fixture.get("enc"))
            for variant in fixture.get("variants", [{}]):
                yield encoding(fixture["observation"] | variant, enc)
            if enc is not None:
                yield from scores(cls, enc, True)


def format5_main(root, metadata):
    from e13_format5 import DATA_DIR, SPLITS, corpus_lock, file_digest

    counts = dict(base_score_vectors=0, mutation_vectors=0, encoder_vectors=0)
    with corpus_lock(DATA_DIR):
        manifest = json.loads((DATA_DIR / "manifest.json").read_text())
        for name in [*(f"{split}.jsonl.gz" for split in SPLITS), "golden_vectors.json"]:
            if file_digest(DATA_DIR / name) != manifest["files"][name]["sha256"]:
                raise ValueError(f"fixture digest mismatch: {name}")
        records = "".join(format5_vectors(metadata["per_class"], DATA_DIR, counts))
    if sys.argv[1:] == ["--emit-kernel-vectors"]:
        sys.stdout.write(records)
        return 0
    with tempfile.TemporaryDirectory() as tempdir:
        tmp = pathlib.Path(tempdir)
        src, executable = tmp / "parity.c", tmp / "parity"
        src.write_text(FORMAT5_HARNESS_C)
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unknown-pragmas",
                        f"-I{root / 'include'}", f"-I{root / 'models'}", str(src), "-o", str(executable)],
                       check=True)
        proc = subprocess.run([str(executable)], input=records, text=True,
                              capture_output=True, check=True)
    result = json.loads(proc.stdout)
    if (result["score_vectors"] != counts["base_score_vectors"] + counts["mutation_vectors"]
            or result["encoder_vectors"] != counts["encoder_vectors"]):
        raise ValueError("C harness did not consume all parity vectors")
    report = {"bank_sha": metadata["sha"], **counts, "host": result}
    (root / "ml_lapis/results/parity_report_e13.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"Python/C format-5 parity: {json.dumps(report)}")
    return 0


def main():
    root = pathlib.Path(__file__).resolve().parents[1]
    metadata = json.loads((root / "models/models.json").read_text())
    if metadata["per_class"][0]["dt"].get("format") == 5:
        return format5_main(root, metadata)
    return legacy_main()


if __name__ == "__main__":
    sys.exit(main())


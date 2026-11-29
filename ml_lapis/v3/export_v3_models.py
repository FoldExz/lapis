#!/usr/bin/env python3
"""Train and export the calibrated Stage 1 Mono-GBDT v3 models to models/models_v3.json."""

from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from v3_corpus import C_N, build_split_episodes
from v3_spec import ML_LEAF, N_V3_FEATS, MonoGBDTModel

GBDT_MAX_TREES = 32
GBDT_MAX_NODES = 15
CLASS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")
from train_and_eval_v3 import (
    calibrate_model_on_split,
    extract_split_windows,
    train_mono_gbdt,
)


def serialize_gbdt_model(m: MonoGBDTModel) -> dict:
    if len(m.trees) > GBDT_MAX_TREES:
        raise ValueError(f"class {m.cls}: n_trees={len(m.trees)} > {GBDT_MAX_TREES}")
    trees_out = []
    for t_idx, nodes in enumerate(m.trees):
        if not nodes or len(nodes) > GBDT_MAX_NODES:
            raise ValueError(f"class {m.cls} tree {t_idx}: invalid node count {len(nodes)}")
        nodes_out = []
        for idx, (feat, thr_or_leaf, left, right) in enumerate(nodes):
            feat_i = int(feat)
            val_i = int(thr_or_leaf)
            l_i = int(left)
            r_i = int(right)
            if feat_i == ML_LEAF:
                if l_i != 0 or r_i != 0 or not (-32768 <= val_i <= 32767):
                    raise ValueError(f"class {m.cls} tree {t_idx}[{idx}]: bad leaf {(feat_i, val_i, l_i, r_i)}")
                nodes_out.append({"feature": ML_LEAF, "leaf_q10": val_i, "left": 0, "right": 0})
            else:
                if not (0 <= feat_i < N_V3_FEATS) or not (0 <= val_i <= 65535):
                    raise ValueError(f"class {m.cls} tree {t_idx}[{idx}]: bad split {(feat_i, val_i, l_i, r_i)}")
                if l_i <= idx or r_i <= idx or l_i >= len(nodes) or r_i >= len(nodes):
                    raise ValueError(f"class {m.cls} tree {t_idx}[{idx}]: non-forward edge {(l_i, r_i)}")
                nodes_out.append({"feature": feat_i, "threshold": val_i, "left": l_i, "right": r_i})
        trees_out.append({"nodes": nodes_out})

    return {
        "cls": int(m.cls),
        "class_name": CLASS_NAMES[m.cls],
        "n_trees": len(trees_out),
        "base_score_q10": int(m.base_score_q10),
        "tau_sus_q10": int(m.tau_sus_q10),
        "tau_atk_q10": int(m.tau_atk_q10),
        "cusum_indiff_q10": int(m.cusum_indiff_q10),
        "cusum_pos_cap": int(m.cusum_pos_cap),
        "cusum_neg_cap": int(m.cusum_neg_cap),
        "cusum_sus": int(m.cusum_sus),
        "cusum_atk": int(m.cusum_atk),
        "cusum_max": int(m.cusum_max),
        "trees": trees_out,
    }


def main() -> None:
    out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else (REPO / "models" / "models_v3.json")
    train_eps = build_split_episodes("train", seed_base=101)
    cal_eps = build_split_episodes("calibration", seed_base=202)
    train_rows = extract_split_windows(train_eps)
    cal_rows = extract_split_windows(cal_eps)

    models = []
    for c in range(C_N):
        m = train_mono_gbdt(train_rows, c)
        calibrate_model_on_split(m, cal_rows, cal_eps)
        models.append(serialize_gbdt_model(m))

    payload = {
        "schema": "lapis-ml-v3-gbdt-v1",
        "abi": 12,
        "ready": True,
        "v3_gbdt": models,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n")

    # Sanity check against Stage 1 results_v3.json if present.
    ref_json = HERE / "results_v3.json"
    if ref_json.exists():
        ref = json.loads(ref_json.read_text()).get("gbdt_models", {})
        for m in models:
            r = ref.get(CLASS_NAMES[m["cls"]], {})
            if r:
                assert m["n_trees"] == r["n_trees"]
                assert m["base_score_q10"] == r["base_score_q10"]
                assert m["tau_sus_q10"] == r["tau_sus_q10"]
                assert m["tau_atk_q10"] == r["tau_atk_q10"]
                assert m["cusum_indiff_q10"] == r["cusum_indiff_q10"]
                assert m["cusum_sus"] == r["cusum_sus"]
                assert m["cusum_atk"] == r["cusum_atk"]
    print(f"Exported verified v3 Mono-GBDT bank -> {out_path} ({len(models)} classes)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Translate canonical structured JSON model metadata into ABI 10 bank data with full DAG/Q14 validation."""

import argparse
import json
from pathlib import Path
import struct

MAX_NODES = 63
ML_TREE_DEPTH = 8
ML_LEAF = 255
ML_INPUTS = 13
ML_HIDDEN = 16
ML_RF_TREES = 7
ML_PROP_INPUTS = 9
ML_PROP_HIDDEN = 12
ML_PROP_CLASSES = 6
ML_PROP_RF_TREES = 5
C_N = 5
E13_FORMAT5 = 5
E13_MASKED = (0, 1, 4, 5, 9, 10)
V3_N_FEATS = 14
V3_GBDT_MAX_TREES = 32
V3_GBDT_MAX_NODES = 15


def resolve_json_path(path: Path) -> Path:
    if path.suffix == ".json":
        return path
    candidate = path.with_suffix(".json")
    if candidate.exists():
        return candidate
    raise FileNotFoundError(f"canonical JSON metadata not found for {path} (expected {candidate})")


def validate_tree(tree: dict, max_features: int, max_labels: int, ctx: str, masked=()) -> dict:
    if not isinstance(tree, dict):
        raise ValueError(f"{ctx}: tree must be a JSON object")
    count = int(tree.get("count", 0))
    nodes = tree.get("nodes", [])
    if count == 0:
        if nodes:
            raise ValueError(f"{ctx}: count is 0 but nodes is non-empty")
        return {"count": 0, "nodes": []}
    if count < 1 or count > MAX_NODES or len(nodes) != count:
        raise ValueError(f"{ctx}: invalid node count {count} (len={len(nodes)}, max={MAX_NODES})")

    depths = [0] * count
    out_nodes = []
    for idx, node in enumerate(nodes):
        if depths[idx] > ML_TREE_DEPTH:
            raise ValueError(f"{ctx}[{idx}]: depth {depths[idx]} exceeds ML_TREE_DEPTH ({ML_TREE_DEPTH})")
        feature = int(node["feature"])
        threshold = int(node.get("threshold", 0))
        left = int(node.get("left", 0))
        right = int(node.get("right", 0))
        label = int(node.get("label", 0))
        if threshold < 0 or threshold > 0xFFFFFFFFFFFFFFFF:
            raise ValueError(f"{ctx}[{idx}]: threshold out of u64 range")
        if feature == ML_LEAF:
            if left != 0 or right != 0 or threshold != 0 or label < 0 or label >= max_labels:
                raise ValueError(f"{ctx}[{idx}]: invalid leaf node {node}")
        else:
            if feature < 0 or feature >= max_features or feature in masked or label != 0:
                raise ValueError(f"{ctx}[{idx}]: invalid internal node feature/label {node}")
            if left <= idx or right <= idx or left >= count or right >= count:
                raise ValueError(f"{ctx}[{idx}]: non-forward or out-of-bounds DAG edge ({left}, {right})")
            depths[left] = max(depths[left], depths[idx] + 1)
            depths[right] = max(depths[right], depths[idx] + 1)
        out_nodes.append({
            "threshold": threshold,
            "feature": feature,
            "left": left,
            "right": right,
            "label": label,
        })
    return {"count": count, "nodes": out_nodes}


def validate_per_class_mlp(mlp: dict, ctx: str, e13_format: int) -> dict:
    scale, bias, output, intercept, weight = (mlp[key] for key in ("scale", "bias", "output", "intercept", "weight"))
    if len(scale) != ML_INPUTS or len(bias) != ML_HIDDEN or len(output) != ML_HIDDEN or len(weight) != ML_HIDDEN:
        raise ValueError(f"{ctx}: invalid per-class MLP dimensions")
    if type(intercept) is not int or abs(intercept) > (1 << 24):
        raise ValueError(f"{ctx}: invalid intercept")
    masked = E13_MASKED if e13_format == E13_FORMAT5 else ()
    for f, s in enumerate(scale):
        if type(s) is not int or not 0 <= s <= (1 << 24) or (f in masked and s):
            raise ValueError(f"{ctx}: scale[{f}]={s} out of Q14 bounds [0, 1<<24]")
    for i in range(ML_HIDDEN):
        if type(bias[i]) is not int or abs(bias[i]) > (1 << 24):
            raise ValueError(f"{ctx}: invalid bias[{i}]")
        if type(output[i]) is not int or abs(output[i]) > (1 << 17):
            raise ValueError(f"{ctx}: output[{i}]={output[i]} out of Q14 bounds")
        if len(weight[i]) != ML_INPUTS:
            raise ValueError(f"{ctx}: weight[{i}] length mismatch")
        for f, w in enumerate(weight[i]):
            lower, upper = (-32768, 32767) if e13_format & 1 else (-4096, 4096)
            if type(w) is not int or not lower <= w <= upper or (f in masked and w):
                raise ValueError(f"{ctx}: weight[{i}][{f}]={w} out of [{lower}, {upper}]")
    return {"scale": scale, "bias": bias, "output": output, "intercept": intercept, "weight": weight}


def validate_prop_mlp(mlp: dict, ctx: str, prop_format: int) -> dict:
    clip = [int(x) for x in mlp["clip"]]
    mean = [int(x) for x in mlp["mean"]]
    scale = [int(x) for x in mlp["scale"]]
    bias = [int(x) for x in mlp["bias"]]
    intercept = [int(x) for x in mlp["intercept"]]
    weight = [[int(w) for w in row] for row in mlp["weight"]]
    output = [[int(w) for w in row] for row in mlp["output"]]
    if (len(clip) != ML_PROP_INPUTS or len(mean) != ML_PROP_INPUTS or len(scale) != ML_PROP_INPUTS or
            len(bias) != ML_PROP_HIDDEN or len(intercept) != ML_PROP_CLASSES or
            len(weight) != ML_PROP_HIDDEN or len(output) != ML_PROP_CLASSES):
        raise ValueError(f"{ctx}: invalid proposal MLP dimensions")
    for f, s in enumerate(scale):
        if not 0 <= mean[f] <= clip[f] <= 0xFFFFFFFF:
            raise ValueError(f"{ctx}: invalid clip/mean at feature {f}")
        if s < 0 or s > (1 << 24):
            raise ValueError(f"{ctx}: scale[{f}]={s} out of Q14 bounds")
    for i in range(ML_PROP_HIDDEN):
        if len(weight[i]) != ML_PROP_INPUTS:
            raise ValueError(f"{ctx}: weight[{i}] length mismatch")
        for f, w in enumerate(weight[i]):
            lower, upper = (-32768, 32767) if prop_format == 1 else (-4096, 4096)
            if not lower <= w <= upper:
                raise ValueError(f"{ctx}: weight[{i}][{f}]={w} out of [{lower}, {upper}]")
    for k in range(ML_PROP_CLASSES):
        if len(output[k]) != ML_PROP_HIDDEN:
            raise ValueError(f"{ctx}: output[{k}] length mismatch")
        for i, w in enumerate(output[k]):
            if not -32768 <= w <= 32767:
                raise ValueError(f"{ctx}: output[{k}][{i}]={w} out of signed 16-bit bounds")
    return {
        "clip": clip, "mean": mean, "scale": scale,
        "bias": bias, "intercept": intercept, "weight": weight, "output": output,
    }


def c_array(values) -> str:
    return "{" + ", ".join(map(str, values)) + "}"


def render_tree_c(tree: dict) -> str:
    if not tree["count"]:
        return "{.reserved = %d}" % tree.get("format", 0)
    rows = [
        f"\t{{{n['threshold']}ULL, {n['feature']}, {n['left']}, {n['right']}, {n['label']}, 0}}"
        for n in tree["nodes"]
    ]
    return "{.count = %d, .reserved = %d, .nodes = {\n%s\n}}" % (
        tree["count"], tree.get("format", 0), ",\n".join(rows),
    )


def render_pc_mlp_c(mlp: dict) -> str:
    weights = [f"[{i}] = " + c_array(mlp["weight"][i]) for i in range(ML_HIDDEN) if any(mlp["weight"][i])]
    return (
        f"{{.scale = {c_array(mlp['scale'])}, "
        f".bias = {c_array(mlp['bias'])}, "
        f".output = {c_array(mlp['output'])}, "
        f".intercept = {mlp['intercept']}, "
        f".weight = {c_array(weights) if weights else '{0}'}}}"
    )


def render_prop_mlp_c(mlp: dict) -> str:
    lines = ["{"]
    for field in ("clip", "mean", "scale", "bias"):
        lines.append(f".{field} = {c_array(mlp[field])},")
    lines.append(".weight = " + c_array(c_array(row) for row in mlp["weight"]) + ",")
    lines.append(f".intercept = {c_array(mlp['intercept'])},")
    lines.append(".output = " + c_array(c_array(row) for row in mlp["output"]) + ",")
    lines.append("}")
    return "\n".join(lines)


def validate_v3_bank(v3_path: Path) -> list[dict]:
    data = json.loads(resolve_json_path(v3_path).read_text())
    models = data.get("v3_gbdt", [])
    if not data.get("ready", True) or len(models) != C_N:
        raise ValueError(f"{v3_path}: expected {C_N} v3_gbdt models")
    validated = []
    for cls, m in enumerate(models):
        if int(m["cls"]) != cls:
            raise ValueError(f"{v3_path}: expected cls={cls}, got {m['cls']}")
        trees = m["trees"]
        n_trees = int(m.get("n_trees", len(trees)))
        if n_trees != len(trees) or not 1 <= n_trees <= V3_GBDT_MAX_TREES:
            raise ValueError(f"{v3_path}[{cls}]: invalid n_trees {n_trees}")
        for t_idx, t in enumerate(trees):
            nodes = t["nodes"]
            if not 1 <= len(nodes) <= V3_GBDT_MAX_NODES:
                raise ValueError(f"{v3_path}[{cls}].tree[{t_idx}]: bad node count {len(nodes)}")
            for idx, n in enumerate(nodes):
                feat = int(n["feature"])
                left = int(n["left"])
                right = int(n["right"])
                if feat == ML_LEAF:
                    leaf = int(n["leaf_q10"])
                    if left != 0 or right != 0 or not (-32768 <= leaf <= 32767):
                        raise ValueError(f"{v3_path}[{cls}].tree[{t_idx}][{idx}]: bad leaf")
                else:
                    thr = int(n["threshold"])
                    if not (0 <= feat < V3_N_FEATS) or not (0 <= thr <= 65535):
                        raise ValueError(f"{v3_path}[{cls}].tree[{t_idx}][{idx}]: bad split")
                    if left <= idx or right <= idx or left >= len(nodes) or right >= len(nodes):
                        raise ValueError(f"{v3_path}[{cls}].tree[{t_idx}][{idx}]: invalid DAG edge")
        validated.append(m)
    return validated


def render_v3_gbdt_c(m: dict) -> str:
    tree_strs = []
    for t in m["trees"]:
        node_strs = []
        for n in t["nodes"]:
            feat = int(n["feature"])
            if feat == ML_LEAF:
                node_strs.append(f"{{{{.leaf_q10 = {int(n['leaf_q10'])}}}, {ML_LEAF}, 0, 0}}")
            else:
                node_strs.append(
                    f"{{{{.threshold = {int(n['threshold'])}}}, {feat}, {int(n['left'])}, {int(n['right'])}}}"
                )
        tree_strs.append("{.nodes = {" + ", ".join(node_strs) + "}}")
    return (
        f"{{.cls = {int(m['cls'])}, .n_trees = {int(m['n_trees'])}, "
        f".base_score_q10 = {int(m['base_score_q10'])}, "
        f".tau_sus_q10 = {int(m['tau_sus_q10'])}, .tau_atk_q10 = {int(m['tau_atk_q10'])}, "
        f".cusum_indiff_q10 = {int(m['cusum_indiff_q10'])}, "
        f".cusum_pos_cap = {int(m['cusum_pos_cap'])}, .cusum_neg_cap = {int(m['cusum_neg_cap'])}, "
        f".cusum_sus = {int(m['cusum_sus'])}, .cusum_atk = {int(m['cusum_atk'])}, "
        f".cusum_max = {int(m['cusum_max'])}, .trees = " + c_array(tree_strs) + "}"
    )


def load_and_validate(pc_path: Path, prop_path: Path | None) -> tuple[dict, dict | None]:
    pc_data = json.loads(resolve_json_path(pc_path).read_text())
    if pc_data.get("ready", True):
        classes = pc_data.get("per_class", [])
        if len(classes) != C_N:
            raise ValueError(f"expected {C_N} per_class entries, got {len(classes)}")
        validated_pc = []
        format5 = classes[0]["dt"].get("format", 0) == E13_FORMAT5
        active_formats = set()
        for cls, entry in enumerate(classes):
            e13_format = entry["dt"].get("format", 0)
            if (type(e13_format) is not int or e13_format not in (0, 1, 3, E13_FORMAT5)
                    or format5 != (e13_format == E13_FORMAT5)):
                raise ValueError(f"per_class[{cls}].dt: unsupported format {e13_format}")
            masked = E13_MASKED if format5 else ()
            dt = validate_tree(entry["dt"], ML_INPUTS, 2, f"per_class[{cls}].dt", masked)
            dt["format"] = e13_format
            rf_list = entry.get("rf", [])
            rf_count = int(entry.get("rf_count", len(rf_list)))
            if rf_count != len(rf_list) or rf_count > ML_RF_TREES:
                raise ValueError(f"per_class[{cls}]: invalid rf_count {rf_count}")
            if any(tree.get("format", 0) != 0 for tree in rf_list):
                raise ValueError(f"per_class[{cls}]: RF tree has unexpected format metadata")
            rf = [validate_tree(t, ML_INPUTS, 2, f"per_class[{cls}].rf[{i}]", masked)
                  for i, t in enumerate(rf_list)]
            if any(not tree["count"] for tree in rf):
                raise ValueError(f"per_class[{cls}]: empty RF tree")
            mlp_ready = int(entry.get("mlp_ready", 1))
            if mlp_ready not in (0, 1):
                raise ValueError(f"per_class[{cls}]: invalid mlp_ready {mlp_ready}")
            if dt["count"] or rf_count or mlp_ready:
                active_formats.add(e13_format)
            mlp = validate_per_class_mlp(entry["mlp"], f"per_class[{cls}].mlp", e13_format)
            validated_pc.append({"dt": dt, "rf_count": rf_count, "rf": rf, "mlp_ready": mlp_ready, "mlp": mlp})
        if len(active_formats) > 1:
            raise ValueError("mixed formats in the active per-class bank")
        pc_validated = {"ready": True, "per_class": validated_pc}
    else:
        pc_validated = {"ready": False, "per_class": []}

    prop_validated = None
    if prop_path is not None:
        prop_data = json.loads(resolve_json_path(prop_path).read_text())
        if "proposal" in prop_data and isinstance(prop_data["proposal"], dict):
            prop_data = prop_data["proposal"]
        if prop_data.get("ready", True):
            dt = validate_tree(prop_data["prop_dt"], ML_PROP_INPUTS, ML_PROP_CLASSES, "prop_dt")
            prop_format = int(prop_data["prop_dt"].get("format", 0))
            if prop_format not in (0, 1):
                raise ValueError(f"prop_dt: unsupported format {prop_format}")
            dt["format"] = prop_format
            rf_list = prop_data.get("prop_rf", [])
            rf_count = int(prop_data.get("prop_rf_count", len(rf_list)))
            if rf_count != len(rf_list) or rf_count > ML_PROP_RF_TREES:
                raise ValueError(f"invalid prop_rf_count {rf_count}")
            rf = [validate_tree(t, ML_PROP_INPUTS, ML_PROP_CLASSES, f"prop_rf[{i}]") for i, t in enumerate(rf_list)]
            mlp_ready = int(prop_data.get("prop_mlp_ready", 1))
            if mlp_ready not in (0, 1):
                raise ValueError(f"invalid prop_mlp_ready {mlp_ready}")
            mlp = validate_prop_mlp(prop_data["prop_mlp"], "prop_mlp", prop_format)
            prop_validated = {
                "ready": True, "prop_dt": dt, "prop_rf_count": rf_count,
                "prop_rf": rf, "prop_mlp_ready": mlp_ready, "prop_mlp": mlp,
            }
    return pc_validated, prop_validated


def generate_header(pc_validated: dict, prop_validated: dict | None, name="lapis_default_ml", v3_validated: list[dict] | None = None) -> str:
    lines = [
        "/* Generated from canonical structured JSON model metadata. */",
        f"static const struct lapis_ml_bank {name} = {{",
        ".per_class = {",
    ]
    if pc_validated["ready"]:
        for cls, entry in enumerate(pc_validated["per_class"]):
            lines.extend([
                f"[{cls}] = {{.dt = " + render_tree_c(entry["dt"]) + ",",
                f".rf_count = {entry['rf_count']}, .rf = " + c_array(render_tree_c(t) for t in entry["rf"]) + ",",
                f".mlp_ready = {entry['mlp_ready']}, .mlp = " + render_pc_mlp_c(entry["mlp"]) + "},",
            ])
    lines.append("},")
    if prop_validated and prop_validated["ready"]:
        lines.extend([
            ".prop_dt = " + render_tree_c(prop_validated["prop_dt"]) + ",",
            f".prop_rf_count = {prop_validated['prop_rf_count']}, .prop_rf = " +
            c_array(render_tree_c(t) for t in prop_validated["prop_rf"]) + ",",
            f".prop_mlp_ready = {prop_validated['prop_mlp_ready']}, .prop_mlp = " +
            render_prop_mlp_c(prop_validated["prop_mlp"]) + ",",
        ])
    if v3_validated is not None:
        lines.append(".v3_ready = 1,")
        lines.append(".v3_gbdt = {")
        for cls, m in enumerate(v3_validated):
            lines.append(f"[{cls}] = " + render_v3_gbdt_c(m) + ",")
        lines.append("},")
    lines.append("};\n")
    return "\n".join(lines)


def pack_tree(tree: dict) -> bytes:
    buf = bytearray(struct.pack("<II", tree["count"], tree.get("format", 0)))
    for i in range(MAX_NODES):
        if i < len(tree["nodes"]):
            n = tree["nodes"][i]
            buf.extend(struct.pack("<QBBBBI", n["threshold"], n["feature"], n["left"], n["right"], n["label"], 0))
        else:
            buf.extend(b"\x00" * 16)
    return bytes(buf)


def pack_binary_bank(pc_validated: dict, prop_validated: dict | None) -> bytes:
    buf = bytearray()
    for cls in range(C_N):
        entry = pc_validated["per_class"][cls]
        buf.extend(struct.pack("<II", entry["rf_count"], entry["mlp_ready"]))
        buf.extend(pack_tree(entry["dt"]))
        for i in range(ML_RF_TREES):
            t = entry["rf"][i] if i < len(entry["rf"]) else {"count": 0, "nodes": []}
            buf.extend(pack_tree(t))
        m = entry["mlp"]
        buf.extend(struct.pack(f"<{ML_INPUTS}i{ML_HIDDEN}i{ML_HIDDEN}ii", *m["scale"], *m["bias"], *m["output"], m["intercept"]))
        for i in range(ML_HIDDEN):
            buf.extend(struct.pack(f"<{ML_INPUTS}h", *m["weight"][i]))
    if prop_validated is not None:
        buf.extend(pack_tree(prop_validated["prop_dt"]))
        for i in range(ML_PROP_RF_TREES):
            t = prop_validated["prop_rf"][i] if i < len(prop_validated["prop_rf"]) else {"count": 0, "nodes": []}
            buf.extend(pack_tree(t))
        pm = prop_validated["prop_mlp"]
        buf.extend(struct.pack(
            f"<{ML_PROP_INPUTS}I{ML_PROP_INPUTS}I{ML_PROP_INPUTS}I{ML_PROP_HIDDEN}i{ML_PROP_CLASSES}i",
            *pm["clip"], *pm["mean"], *pm["scale"], *pm["bias"], *pm["intercept"],
        ))
        for i in range(ML_PROP_HIDDEN):
            buf.extend(struct.pack(f"<{ML_PROP_INPUTS}h", *pm["weight"][i]))
        for k in range(ML_PROP_CLASSES):
            buf.extend(struct.pack(f"<{ML_PROP_HIDDEN}h", *pm["output"][k]))
        buf.extend(struct.pack("<II", prop_validated["prop_rf_count"], prop_validated["prop_mlp_ready"]))
        buf.extend(b"\x00" * 4)  # align the bank to the u64 tree fields
    return bytes(buf)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pc", type=Path)
    parser.add_argument("proposal", type=Path, nargs="?")
    parser.add_argument("output", type=Path)
    parser.add_argument("--v3", type=Path, default=None, help="Optional ABI 12 Mono-GBDT JSON bank input")
    parser.add_argument("--export-json", type=Path, default=None, help="Optional combined canonical JSON bank output")
    parser.add_argument("--export-binary", type=Path, default=None, help="Optional raw binary lapis_ml_bank output")
    args = parser.parse_args()

    pc_validated, prop_validated = load_and_validate(args.pc, args.proposal)
    v3_validated = validate_v3_bank(args.v3) if args.v3 else None
    args.output.write_text(generate_header(pc_validated, prop_validated, v3_validated=v3_validated))
    if args.export_json:
        combined = {"schema": "lapis-ml-bank-v10", "per_class": pc_validated["per_class"]}
        if prop_validated:
            combined["proposal"] = prop_validated
        args.export_json.write_text(json.dumps(combined, indent=2) + "\n")
    if args.export_binary:
        args.export_binary.write_bytes(pack_binary_bank(pc_validated, prop_validated))


if __name__ == "__main__":
    main()

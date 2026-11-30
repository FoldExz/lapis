#!/usr/bin/env python3
"""Translate canonical structured JSON model metadata into ABI 10 bank data with full DAG/Q14 validation."""

import argparse
import hashlib
import ipaddress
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
    if type(data.get("abi")) is not int or data["abi"] != 12 or data.get("schema") != "lapis-ml-v3-gbdt-v1":
        raise ValueError(f"{v3_path}: unsupported experimental v3 bank schema")
    if data.get("ready") is not True or len(models) != C_N:
        raise ValueError(f"{v3_path}: expected {C_N} v3_gbdt models")
    validated = []
    for cls, m in enumerate(models):
        if type(m.get("cls")) is not int or m["cls"] != cls:
            raise ValueError(f"{v3_path}: expected cls={cls}, got {m['cls']}")
        limit = 1 << 24
        fields = ("base_score_q10", "tau_sus_q10", "tau_atk_q10", "cusum_indiff_q10",
                  "cusum_pos_cap", "cusum_neg_cap", "cusum_sus", "cusum_atk", "cusum_max")
        for field in fields:
            if type(m.get(field)) is not int or not -limit <= m[field] <= limit:
                raise ValueError(f"{v3_path}[{cls}]: invalid {field}")
        if (m["tau_sus_q10"] > m["tau_atk_q10"] or m["cusum_pos_cap"] < 0 or m["cusum_neg_cap"] < 0
                or not 0 < m["cusum_sus"] <= m["cusum_atk"] <= m["cusum_max"]):
            raise ValueError(f"{v3_path}[{cls}]: invalid thresholds or CUSUM limits")
        validate_v3_trees(m, f"{v3_path}[{cls}]")
        validated.append(m)
    return validated


def validate_v3_trees(m: dict, ctx: str) -> None:
    trees = m["trees"]
    n_trees = m.get("n_trees")
    if type(n_trees) is not int or n_trees != len(trees) or not 1 <= n_trees <= V3_GBDT_MAX_TREES:
        raise ValueError(f"{ctx}: invalid n_trees {n_trees}")
    for t_idx, t in enumerate(trees):
        nodes = t["nodes"]
        if not 1 <= len(nodes) <= V3_GBDT_MAX_NODES:
            raise ValueError(f"{ctx}.tree[{t_idx}]: bad node count {len(nodes)}")
        depths = [1] + [0] * (len(nodes) - 1)
        for idx, n in enumerate(nodes):
            feat, left, right = (n.get(field) for field in ("feature", "left", "right"))
            if any(type(value) is not int for value in (feat, left, right)):
                raise ValueError(f"{ctx}.tree[{t_idx}][{idx}]: non-integer node")
            if depths[idx] > 4:
                raise ValueError(f"{ctx}.tree[{t_idx}][{idx}]: too deep")
            if feat == ML_LEAF:
                leaf = n.get("leaf_q10")
                if left != 0 or right != 0 or type(leaf) is not int or not -32768 <= leaf <= 32767:
                    raise ValueError(f"{ctx}.tree[{t_idx}][{idx}]: bad leaf")
            else:
                thr = n.get("threshold")
                if not 0 <= feat < V3_N_FEATS or type(thr) is not int or not 0 <= thr <= 16384:
                    raise ValueError(f"{ctx}.tree[{t_idx}][{idx}]: bad split")
                if left <= idx or right <= idx or left >= len(nodes) or right >= len(nodes):
                    raise ValueError(f"{ctx}.tree[{t_idx}][{idx}]: invalid DAG edge")
                if depths[idx]:
                    depths[left] = max(depths[left], depths[idx] + 1)
                    depths[right] = max(depths[right], depths[idx] + 1)


def validate_v3_monotone(tree: dict) -> None:
    """Check monotonicity on the integer domain, including quantized splits."""
    leaves = []
    nodes = tree["nodes"]

    def visit(idx, lower, upper):
        node = nodes[idx]
        feature = node["feature"]
        if feature == ML_LEAF:
            leaves.append((lower, upper, node["leaf_q10"]))
            return
        split = node["threshold"]
        for child, lo, hi in (
            (node["left"], lower[feature], min(upper[feature], split)),
            (node["right"], max(lower[feature], split + 1), upper[feature]),
        ):
            if lo <= hi:
                visit(child, lower[:feature] + [lo] + lower[feature + 1:],
                      upper[:feature] + [hi] + upper[feature + 1:])

    visit(0, [0] * V3_N_FEATS, [16384] * V3_N_FEATS)
    for low, high, value in leaves:
        for other_low, other_high, other_value in leaves:
            if value <= other_value:
                continue
            if any(low[f] <= other_high[f] and all(
                    low[j] <= other_high[j] and other_low[j] <= high[j]
                    for j in range(V3_N_FEATS) if j != f) for f in range(V3_N_FEATS)):
                raise ValueError("v3 shadow tree is not nondecreasing on the Q14 domain")


def load_v3_shadow(path: Path) -> dict:
    raw = path.read_bytes()
    data = json.loads(raw)
    if (data.get("schema") != "lapis-v3-shadow-arp-v2" or data.get("abi") != 12
            or data.get("observer_schema") != 5 or data.get("feature_schema") != 2
            or data.get("role") != "arp-gateway"):
        raise ValueError("expected the ABI 12 ARP gateway shadow bank")
    scope, baseline, model = (data[key] for key in ("scope", "baseline", "model"))

    def bounded(container, key, lo, hi):
        value = container[key]
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError(f"invalid v3 shadow {key}")
        return value

    bank = {key: bounded(scope, key, 1, 0xffffffff) for key in ("outside_if", "inside_if", "l3_rate")}
    if bank["outside_if"] == bank["inside_if"] or bank["l3_rate"] < 2:
        raise ValueError("invalid v3 shadow interfaces or L3 rate")
    for key in ("gateway_ip", "protected_ip", "peer_ip"):
        ip = ipaddress.IPv4Address(scope[key])
        if ip.is_unspecified or ip.is_multicast:
            raise ValueError(f"invalid v3 shadow {key}")
        bank[key] = int(ip)
    if bank["gateway_ip"] == bank["peer_ip"]:
        raise ValueError("v3 shadow peer must differ from gateway")
    mac = bytes.fromhex(scope["peer_mac"].replace(":", ""))
    if len(mac) != 6 or not any(mac) or mac[0] & 1:
        raise ValueError("invalid v3 shadow peer MAC")
    bank["peer_mac"] = int.from_bytes(mac, "big")
    for key in ("min_packets", "min_burst_packets", "min_transactions"):
        bank[key] = bounded(data, key, 1, 0xffffffff)
    for key in ("base_pps", "base_nonest_pps"):
        bank[key] = bounded(baseline, key, 0, 0xffffffff)
    for key in ("base_unmatched", "base_open", "base_churn", "base_spray", "base_top8", "base_burst"):
        bank[key] = bounded(baseline, key, 0, 16384)
    size = baseline["base_size"]
    if len(size) != 8 or any(type(v) is not int or not 0 <= v <= 16384 for v in size) or sum(size) != 16384:
        raise ValueError("invalid v3 shadow histogram")
    bank["base_size"] = size
    bounded(model, "cls", 0, 0)
    for key in ("base_score_q10", "tau_sus_q10", "tau_atk_q10"):
        bounded(model, key, -(1 << 24), 1 << 24)
    if model["tau_sus_q10"] >= model["tau_atk_q10"]:
        raise ValueError("unordered v3 shadow thresholds")
    validate_v3_trees(model, str(path))
    for tree in model["trees"]:
        validate_v3_monotone(tree)
    bank["model"] = model
    bank["model_hash"] = list(hashlib.sha256(raw).digest())
    return bank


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
    cusum = ("cusum_indiff_q10", "cusum_pos_cap", "cusum_neg_cap", "cusum_sus", "cusum_atk", "cusum_max")
    return (
        f"{{.cls = {int(m['cls'])}, .n_trees = {int(m['n_trees'])}, "
        f".base_score_q10 = {int(m['base_score_q10'])}, "
        f".tau_sus_q10 = {int(m['tau_sus_q10'])}, .tau_atk_q10 = {int(m['tau_atk_q10'])}, "
        + "".join(f".{key} = {m[key]}, " for key in cusum if key in m)
        + ".trees = " + c_array(tree_strs) + "}"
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


def generate_header(pc_validated: dict, prop_validated: dict | None, name="lapis_default_ml",
                    v3_validated: list[dict] | None = None, v3_shadow: dict | None = None) -> str:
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
    if v3_shadow is not None:
        lines.extend([".v3_shadow = {", ".observer_schema = 5, .feature_schema = 2, .role = 1,"])
        params = []
        for key, value in v3_shadow.items():
            if key == "model":
                rendered = render_v3_gbdt_c(value)
            elif isinstance(value, list):
                rendered = c_array(value)
            elif key in ("peer_ip", "gateway_ip", "protected_ip"):
                rendered = f"(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ ? __builtin_bswap32({value}U) : {value}U)"
            else:
                rendered = f"{value}ULL" if key == "peer_mac" else str(value)
            entry = f".{key} = {rendered},"
            if key == "l3_rate" or key.startswith(("base_", "min_")):
                params.append(entry)
            else:
                lines.append(entry)
        lines.extend([".params = {", *params, "},", "},"])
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
    parser.add_argument("--v3-shadow", type=Path, help="Scoped ABI 12 ARP gateway shadow bank")
    parser.add_argument("--export-json", type=Path, default=None, help="Optional combined canonical JSON bank output")
    parser.add_argument("--export-binary", type=Path, default=None, help="Optional raw binary lapis_ml_bank output")
    args = parser.parse_args()

    pc_validated, prop_validated = load_and_validate(args.pc, args.proposal)
    v3_validated = validate_v3_bank(args.v3) if args.v3 else None
    v3_shadow = load_v3_shadow(args.v3_shadow) if args.v3_shadow else None
    if args.v3_shadow and args.export_binary:
        parser.error("--v3-shadow requires the ABI 12 generated header")
    args.output.write_text(generate_header(pc_validated, prop_validated, v3_validated=v3_validated, v3_shadow=v3_shadow))
    if args.export_json:
        combined = {"schema": "lapis-ml-bank-v10", "per_class": pc_validated["per_class"]}
        if prop_validated:
            combined["proposal"] = prop_validated
        args.export_json.write_text(json.dumps(combined, indent=2) + "\n")
    if args.export_binary:
        args.export_binary.write_bytes(pack_binary_bank(pc_validated, prop_validated))


if __name__ == "__main__":
    main()

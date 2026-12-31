"""S8.2 offline macro parity and OOD evaluation executor."""

from __future__ import annotations

import json
import time
from pathlib import Path

from experiments.benchmarks import engine_names
from experiments.benchmarks.campaign import manifest

from ..base import RunContext, ScenarioExecutor
from ..runtime import (
    _MACRO_ENGINE_INDEX,
    _MACRO_REPORT_NAMES,
    _is_macro_only_engine,
    labutil,
)


def _classification_from_layer1_summary(summary: dict) -> dict:
    """Reconstruct exact binary observation vectors from measured eval_layer1 TP/TN/FP/FN counts."""
    tp = int(summary.get("tp", 0))
    tn = int(summary.get("tn", 0))
    fp = int(summary.get("fp", 0))
    fn = int(summary.get("fn", 0))
    if tp + tn + fp + fn <= 0:
        raise ValueError("eval_layer1 summary has zero observations")
    labels = [1] * (tp + fn) + [0] * (tn + fp)
    preds = [1] * tp + [0] * fn + [0] * tn + [1] * fp
    out = {"labels": labels, "predictions": preds, "is_aggregate_counts": True}
    if summary.get("roc_auc") is not None:
        out["roc_auc"] = float(summary["roc_auc"])
    if summary.get("pr_auc") is not None:
        out["pr_auc"] = float(summary["pr_auc"])
    return out



def _exec_s8_2(protocol, run, handle, cfg, runner, work_dir, monotonic=time.monotonic):
    parity_json = work_dir / "parity.json"
    layer1_dir = work_dir / "layer1"
    ood_manifest = cfg.get("ood_pcap_manifest")
    if ood_manifest is not None and not Path(ood_manifest).is_file():
        raise RuntimeError(f"S8.2 external OOD PCAP manifest not found: {ood_manifest}")
    p_cmd = [
        "python3", str(manifest.ROOT / "ml/pipelines/macro/verify_parity.py"),
        "--kernel",
        "--allow-no-pcap",
        "--out-json", str(parity_json),
    ]
    l_cmd = [
        "python3", str(manifest.ROOT / "ml/pipelines/macro/eval_layer1.py"),
        "--out-dir", str(layer1_dir),
    ]
    if ood_manifest is not None:
        l_cmd.extend(["--ood-pcap-manifest", str(ood_manifest)])
    else:
        l_cmd.append("--allow-no-pcap")
    p_res = runner.run(p_cmd, timeout=300)
    l_res = runner.run(l_cmd, timeout=300)
    if p_res.returncode != 0 or l_res.returncode != 0:
        raise RuntimeError(f"S8.2 offline parity/layer1 failed (parity_rc={p_res.returncode}, layer1_rc={l_res.returncode})")
    if not parity_json.is_file():
        raise RuntimeError("S8.2 verify_parity.py did not produce parity.json")
    p_obj = json.loads(parity_json.read_text(encoding="utf-8"))
    track_a = p_obj["track_a"]
    kernel = track_a.get("kernel_bpf") or {}
    kernel_ok = (track_a["python_vs_host_c_mismatches"] == 0 and kernel.get("mismatches") == 0
                 and kernel.get("v4_parity_steps", 0) == track_a["total_steps"] > 0)
    metrics_json = layer1_dir / "metrics.json"
    if not metrics_json.is_file():
        raise RuntimeError("S8.2 eval_layer1.py did not produce metrics.json")
    l_obj = json.loads(metrics_json.read_text(encoding="utf-8"))
    _, macro_name = engine_names.LAPIS_ENGINE_SPECS.get(run["engine"], ("macro-only", "rule"))
    eng_key = _MACRO_REPORT_NAMES[_MACRO_ENGINE_INDEX[macro_name]]
    ood_manifest = cfg.get("ood_pcap_manifest")
    if ood_manifest is not None:
        ood_path = Path(ood_manifest)
        if not ood_path.is_file():
            raise RuntimeError(f"S8.2 external OOD PCAP manifest not found: {ood_path}")
        suite_ood = l_obj.get("suite_1d_real_pcaps") or {}
        eng_summary = suite_ood.get(eng_key)
        if not isinstance(eng_summary, dict) or not {"tp", "tn", "fp", "fn"} <= eng_summary.keys():
            raise RuntimeError(f"S8.2 missing external OOD PCAP confusion counts for {eng_key} (no synthetic fallback)")
        evaluation_scope = "cross_dataset_ood_pcap"
        ood_sha256 = labutil.sha256_file(ood_path)
        fixed_corpus_warning = False
    else:
        suite_ood = l_obj.get("suite_1b_unseen_attacks")
        if not isinstance(suite_ood, dict):
            raise RuntimeError("S8.2 metrics.json missing suite_1b_unseen_attacks (no silent fallback to suite_1a_in_dist)")
        eng_summary = suite_ood.get(eng_key)
        if not isinstance(eng_summary, dict):
            raise RuntimeError(f"S8.2 metrics.json missing suite_1b_unseen_attacks summary for {eng_key}")
        evaluation_scope = "synthetic_unseen_attacks"
        ood_sha256 = None
        fixed_corpus_warning = True
    macro_cls = _classification_from_layer1_summary(eng_summary)
    # C2-P0-7: S8.2 evaluates offline Layer-1 macro parity/OOD only; Tier-2 micro is not executed.
    micro_cls = {
        "status": "N/A",
        "applicable": False,
        "reason": "macro_only_engine" if _is_macro_only_engine(run["engine"]) else "offline_macro_layer1_only",
    }
    return {
        "observations": {
            "kernel_evidence": kernel_ok,
            "evaluation_scope": evaluation_scope,
            "ood_manifest_sha256": ood_sha256,
            "fixed_corpus_warning": fixed_corpus_warning,
            "metrics_json_sha256": labutil.sha256_file(metrics_json),
            "parity_rc": p_res.returncode,
            "layer1_rc": l_res.returncode,
            "layer1_engine": eng_key,
        },
        "extra_measurements": {
            "classification": {
                "macro_epoch": macro_cls,
                "micro_source": micro_cls,
            },
        },
        "omit_default_packet_security": True,
    }



class S82OfflineOodExecutor(ScenarioExecutor):
    scenario_id = "S8.2"

    def execute(self, ctx: RunContext) -> dict:
        return _exec_s8_2(
            ctx.protocol, ctx.run, ctx.handle, ctx.cfg, ctx.runner, ctx.work_dir,
            monotonic=ctx.monotonic,
        )

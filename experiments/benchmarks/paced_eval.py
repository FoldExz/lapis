#!/usr/bin/env python3
"""Paired 3-VM RFC 9411 evaluation harness comparing LAPIS-R+ vs v4A-HST.

Orchestrates Node 1 (paced_gen.py + 7-protocol benign/probes.py), Node 2
(lapis_run + 1 Hz v4_state / NIC / softnet / procfs telemetry), and Node 3
(node3_service.py snapshots) over synchronized 60s warmup -> 300-600s sustain
-> 60s recovery runs.

Supports completely offline `--dry-run` (zero SSH, XDP, or build calls).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import fcntl
import json
import math
import os
from pathlib import Path
import shlex
import statistics
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node1"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "node2"))
sys.path.insert(0, str(ROOT))

import env  # noqa: E402
import lapis_controller as lc  # noqa: E402
import paced_gen as v4gen  # noqa: E402
from experiments.benchmarks import breaking_point as bp  # noqa: E402
from labutil import read_host_metrics, read_proc_tree_stats, save  # noqa: E402

V4_ENGINE_PATHS = ("lapis_r_plus", "v4_dt", "v4_rf", "v4_mlp", "v4a_hst", "v4a_loda")
V4_ENGINE_NAMES = (
    "lapis-r-plus",
    "lapis-v4-dt",
    "lapis-v4-rf",
    "lapis-v4-mlp",
    "lapis-v4a-hst",
    "lapis-v4a-loda",
)
V4_ENGINE_CLI_MAP = {
    "lapis-r-plus": "r-plus",
    "lapis-v4-dt": "dt",
    "lapis-v4-rf": "rf",
    "lapis-v4-mlp": "mlp",
    "lapis-v4a-hst": "hst",
    "lapis-v4a-loda": "loda",
}
V4_ENGINE_PATH_BY_NAME = dict(zip(V4_ENGINE_NAMES, V4_ENGINE_PATHS))
DEFAULT_ENGINES = V4_ENGINE_NAMES
PAIRED_SHADOW_ENGINE = "lapis-v4-shadow"
VALID_LAPIS_MODELS = ("r", "dt", "rf", "mlp", "prop-dt", "prop-rf", "prop-mlp")
CLASS_NAMES = ("arp", "icmp", "tcp", "udp", "dns")

# Exact little-endian layout of struct v4_cls_state (712 bytes) from src/include/macro_detector.h
_NORM_STRUCT = struct.Struct("<I5i5I8HB3x")     # 64 B
_HST_STRUCT = struct.Struct("<128H128HHH")      # 516 B
_HEAD_STRUCT = struct.Struct("<I4BI")           # 12 B: cusum, mode, calm, shadow_mode, abstained, pad
_DIAG_STRUCT = struct.Struct("<Q10I10I5I5B7x")  # 120 B
V4_CLS_STATE_SIZE = (
    _NORM_STRUCT.size + _HST_STRUCT.size + _HEAD_STRUCT.size + _DIAG_STRUCT.size
)
assert V4_CLS_STATE_SIZE == 712


def unpack_v4_cls_state(raw: bytes) -> dict:
    """Decode one 712-byte struct v4_cls_state entry from BPF map v4_state."""
    if len(raw) != V4_CLS_STATE_SIZE:
        raise ValueError(f"expected {V4_CLS_STATE_SIZE} bytes for v4_cls_state, got {len(raw)}")
    off = 0
    norm_u = _NORM_STRUCT.unpack_from(raw, off)
    off += _NORM_STRUCT.size
    hst_u = _HST_STRUCT.unpack_from(raw, off)
    off += _HST_STRUCT.size
    head_u = _HEAD_STRUCT.unpack_from(raw, off)
    off += _HEAD_STRUCT.size
    diag_u = _DIAG_STRUCT.unpack_from(raw, off)

    return {
        "norm": {
            "ready_wins": norm_u[0],
            "mu": list(norm_u[1:6]),
            "mad": list(norm_u[6:11]),
            "sz_hist": list(norm_u[11:19]),
            "initialized": norm_u[19],
        },
        "hst": {
            "seen_cur": hst_u[256],
            "total_ref": hst_u[257],
        },
        "cusum": head_u[0],
        "mode": head_u[1],
        "calm": head_u[2],
        "shadow_mode": head_u[3],
        "abstained": head_u[4],
        "diag": {
            "r_pps": diag_u[0],
            "raw10": list(diag_u[1:11]),
            "z10": list(diag_u[11:21]),
            "pool_tot": diag_u[21],
            "r_score": diag_u[22],
            "a_score": diag_u[23],
            "fused": diag_u[24],
            "cusum": diag_u[25],
            "mode": diag_u[26],
            "abstained": diag_u[27],
            "ver_overload": diag_u[28],
            "allow_attack": diag_u[29],
            "updated": diag_u[30],
        },
    }


def _decode_bpftool_bytes(val) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, list):
        out = bytearray()
        for item in val:
            if isinstance(item, str):
                out.append(int(item, 16) if item.startswith(("0x", "0X")) else int(item, 16))
            else:
                out.append(int(item) & 0xFF)
        return bytes(out)
    raise ValueError(f"unsupported bpftool byte list: {type(val).__name__}")


def parse_bpftool_v4_state(json_text: str) -> list[dict]:
    """Parse `bpftool map dump name v4_state -j` into paired LAPIS-R+ (0..4) & v4A-HST (5..9) records."""
    entries = json.loads(json_text) if json_text.strip() else []
    records = []
    for item in entries:
        if "formatted" in item and isinstance(item["formatted"], dict) and "value" in item["formatted"]:
            fmt = item["formatted"]
            idx = int(fmt["key"])
            val = fmt["value"]
            diag = val.get("diag") or {}
            norm = val.get("norm") or {}
            decoded = {
                "norm": {"mu": list(norm.get("mu", [0] * 5)), "mad": list(norm.get("mad", [512] * 5))},
                "cusum": int(val.get("cusum", 0)),
                "mode": int(val.get("mode", 0)),
                "abstained": int(val.get("abstained", 0)),
                "diag": {
                    "r_pps": int(diag.get("r_pps", 0)),
                    "raw10": list(diag.get("raw10", [0] * 10)),
                    "z10": list(diag.get("z10", [0] * 10)),
                    "pool_tot": int(diag.get("pool_tot", 0)),
                    "r_score": int(diag.get("r_score", 0)),
                    "a_score": int(diag.get("a_score", 0)),
                    "fused": int(diag.get("fused", 0)),
                    "cusum": int(diag.get("cusum", 0)),
                    "mode": int(diag.get("mode", 0)),
                    "abstained": int(diag.get("abstained", 0)),
                    "ver_overload": int(diag.get("ver_overload", 0)),
                    "allow_attack": int(diag.get("allow_attack", 0)),
                    "updated": int(diag.get("updated", 0)),
                },
            }
        else:
            key_b = _decode_bpftool_bytes(item["key"])
            idx = struct.unpack_from("<I", key_b, 0)[0] if len(key_b) >= 4 else key_b[0]
            val_b = _decode_bpftool_bytes(item["value"])
            decoded = unpack_v4_cls_state(val_b)

        eng_idx = idx // 5
        engine_path = V4_ENGINE_PATHS[eng_idx] if 0 <= eng_idx < len(V4_ENGINE_PATHS) else f"v4_eng_{eng_idx}"
        cls_id = idx % 5
        d = decoded["diag"]
        records.append({
            "idx": idx,
            "cls": cls_id,
            "cls_name": CLASS_NAMES[cls_id],
            "engine_path": engine_path,
            "abstained": int(d["abstained"]),
            "r_pps": int(d["r_pps"]),
            "raw10": d["raw10"],
            "z10": d["z10"],
            "pool_tot": int(d["pool_tot"]),
            "r_score": int(d["r_score"]),
            "a_score": int(d["a_score"]),
            "fused": int(d["fused"]),
            "cusum": int(d["cusum"]),
            "mode": int(d["mode"]),
            "ver_overload": int(d["ver_overload"]),
            "allow_attack": int(d["allow_attack"]),
            "updated": int(d["updated"]),
            "norm_mu0": int(decoded["norm"]["mu"][0]),
            "norm_mad0": int(decoded["norm"]["mad"][0]),
        })
    return records


def parse_bpftool_v4_loss(json_text: str) -> int | None:
    """Parse `bpftool map dump name v4_loss -j` entry 0 (__u64) into an integer count or None."""
    if not json_text or not json_text.strip():
        return None
    try:
        entries = json.loads(json_text)
    except json.JSONDecodeError:
        return None
    if not isinstance(entries, list) or not entries:
        return None
    for item in entries:
        if not isinstance(item, dict):
            continue
        if "formatted" in item and isinstance(item["formatted"], dict) and "value" in item["formatted"]:
            fmt = item["formatted"]
            if int(fmt.get("key", 0)) == 0:
                return int(fmt["value"])
        key_raw = item.get("key")
        if isinstance(key_raw, int):
            idx = key_raw
        elif isinstance(key_raw, list):
            key_b = _decode_bpftool_bytes(key_raw)
            idx = struct.unpack_from("<I", key_b, 0)[0] if len(key_b) >= 4 else key_b[0]
        else:
            continue
        if idx != 0:
            continue
        val_raw = item.get("value")
        if isinstance(val_raw, int):
            return val_raw
        if isinstance(val_raw, list):
            val_b = _decode_bpftool_bytes(val_raw)
            if len(val_b) >= 8:
                return int(struct.unpack_from("<Q", val_b, 0)[0])
    return None


def _read_v4_loss(runner: lc.Runner) -> int | None:
    """Dump BPF map v4_loss via bpftool; return None if unreadable."""
    dump = runner.run(["sudo", "-n", "/usr/sbin/bpftool", "map", "dump", "name", "v4_loss", "-j"], timeout=5)
    if dump.returncode != 0:
        return None
    return parse_bpftool_v4_loss(dump.stdout)


def evaluate_run_validity(metrics: dict) -> tuple[bool, list[str]]:
    """Enforce mandatory hard validity guards; any breach invalidates the run."""
    reasons = []
    if float(metrics.get("rx_to_xdp_gap_pkts") or 0) > 0:
        reasons.append(f"rx_to_xdp_gap_pkts={metrics['rx_to_xdp_gap_pkts']} > 0")
    if float(metrics.get("n2_softnet_drop_tot") or 0) > 0:
        reasons.append(f"n2_softnet_drop_tot={metrics['n2_softnet_drop_tot']} > 0")
    if float(metrics.get("xdp_aborted") or 0) > 0:
        reasons.append(f"xdp_aborted={metrics['xdp_aborted']} > 0")
    if "v4_loss" in metrics and metrics["v4_loss"] is None:
        reasons.append("v4_loss=unreadable")
    elif float(metrics.get("v4_loss") or 0) > 0:
        reasons.append(f"v4_loss={metrics['v4_loss']} > 0")
    if metrics.get("gen_returncode") not in (None, 0):
        reasons.append(f"gen_returncode={metrics['gen_returncode']} != 0")
    if metrics.get("ben_returncode") not in (None, 0):
        reasons.append(f"ben_returncode={metrics['ben_returncode']} != 0")

    target_pps = float(metrics.get("target_pps") or 0)
    achieved_pps = metrics.get("achieved_pps")
    if target_pps <= 0:
        reasons.append(f"target_pps={target_pps} <= 0")
    elif achieved_pps is not None:
        drift_ratio = abs(float(achieved_pps) - target_pps) / target_pps
        if drift_ratio > 0.05:
            reasons.append(f"offered_load_drift={drift_ratio * 100:.2f}% > 5.0%")

    if float(metrics.get("abstained_frac") or 0.0) > 0.05:
        reasons.append(f"abstained_frac={metrics['abstained_frac']:.3f} > 0.05")
    if float(metrics.get("benign_generator_miss_pct") or 0.0) > 2.0:
        reasons.append(f"benign_generator_miss_pct={metrics['benign_generator_miss_pct']:.2f}% > 2.0%")

    return (len(reasons) == 0), reasons


def summarize_v4_epochs(
    epochs: list[dict],
    timeline: list[dict],
    *,
    target_cls: int = 2,
    recovery_cooldown_s: float = 12.0,
) -> dict:
    """Compute phase-separated detection metrics for one engine_path across all 5 classes."""
    tl_by_t = {row["t_s"]: row for row in timeline}
    has_attack_regime = any(bool(row.get("is_attack_gt")) for row in timeline)
    rec_ts = [row["t_s"] for row in timeline if row.get("phase") == "recovery" and row.get("t_s") is not None]
    if rec_ts:
        recovery_start_t = min(rec_ts)
    else:
        ep_rec_ts = [e["t_s"] for e in epochs if e.get("phase") == "recovery" and e.get("t_s") is not None]
        recovery_start_t = min(ep_rec_ts) if ep_rec_ts else None

    phases = {}
    for phase in ("warmup", "sustain", "recovery"):
        all_rows = [e for e in epochs if e.get("phase") == phase]
        all_active = [e for e in all_rows if not e.get("abstained")]
        rows = [e for e in all_rows if e.get("cls") == target_cls]
        total = len(rows)
        abstained = sum(1 for e in rows if e.get("abstained"))
        active = [e for e in rows if not e.get("abstained")]
        n_act = len(active)
        atk_cnt = sum(1 for e in active if e.get("mode", 0) == 2)
        sus_cnt = sum(1 for e in active if e.get("mode", 0) == 1)
        ge_sus_cnt = sum(1 for e in active if e.get("mode", 0) >= 1)

        gt_atk_rows = [e for e in active if tl_by_t.get(e.get("t_s"), {}).get("is_attack_gt")]
        # Evaluate benign ATTACK FPR across ALL 5 classes (0..4):
        #  - Benign regimes: all 5 classes across warmup, sustain, and recovery.
        #  - Attack regimes:
        #      * non-target classes (cls != target_cls) across ALL phases;
        #      * target_cls during warmup and post-cooldown recovery (t >= recovery_start + grace);
        #      * exclude target_cls during sustain (covers pulsing_on_off_evasion 4s OFF slots
        #        where Page's CUSUM + hysteresis intentionally hold M_ATTACK) and during the
        #        initial recovery CUSUM/hysteresis cooldown grace window.
        all_ben_rows = []
        for e in all_active:
            t_s = e.get("t_s")
            is_atk_gt = bool(tl_by_t.get(t_s, {}).get("is_attack_gt"))
            if not has_attack_regime:
                if not is_atk_gt:
                    all_ben_rows.append(e)
            elif e.get("cls") != target_cls:
                all_ben_rows.append(e)
            elif phase == "warmup":
                if not is_atk_gt:
                    all_ben_rows.append(e)
            elif phase == "recovery":
                if (
                    recovery_start_t is not None
                    and t_s is not None
                    and float(t_s) >= float(recovery_start_t) + float(recovery_cooldown_s)
                    and not is_atk_gt
                ):
                    all_ben_rows.append(e)

        per_class_fpr = {}
        for cls_id in range(len(CLASS_NAMES)):
            cls_ben = [e for e in all_ben_rows if e.get("cls") == cls_id]
            if cls_ben:
                per_class_fpr[CLASS_NAMES[cls_id]] = round(
                    100.0 * sum(1 for e in cls_ben if e.get("mode", 0) == 2) / len(cls_ben), 3
                )
        max_cls_fpr = max(per_class_fpr.values()) if per_class_fpr else 0.0
        target_cls_fpr = per_class_fpr.get(CLASS_NAMES[target_cls], 0.0)
        all_ben_fpr = (
            round(100.0 * sum(1 for e in all_ben_rows if e.get("mode", 0) == 2) / len(all_ben_rows), 3)
            if all_ben_rows else 0.0
        )

        first_sus = next((e["t_s"] for e in active if e.get("mode", 0) >= 1), None)
        first_atk = next((e["t_s"] for e in active if e.get("mode", 0) == 2), None)

        rec_atk_cooldown_s = None
        rec_norm_cooldown_s = None
        if phase == "recovery" and active and recovery_start_t is not None:
            rec_atk_cooldown_s = round(
                max(
                    (
                        float(e["t_s"]) - float(recovery_start_t) + 1.0
                        for e in active
                        if e.get("t_s") is not None and e.get("mode", 0) == 2
                    ),
                    default=0.0,
                ),
                2,
            )
            rec_norm_cooldown_s = round(
                max(
                    (
                        float(e["t_s"]) - float(recovery_start_t) + 1.0
                        for e in active
                        if e.get("t_s") is not None and e.get("mode", 0) > 0
                    ),
                    default=0.0,
                ),
                2,
            )

        phases[phase] = {
            "samples": total,
            "active_samples": n_act,
            "all_classes_samples": len(all_rows),
            "all_classes_active_samples": len(all_active),
            "abstained_frac": round(abstained / max(1, total), 4),
            "attack_pct": round(100.0 * atk_cnt / max(1, n_act), 2) if n_act else 0.0,
            "suspect_pct": round(100.0 * sus_cnt / max(1, n_act), 2) if n_act else 0.0,
            "ge_suspect_pct": round(100.0 * ge_sus_cnt / max(1, n_act), 2) if n_act else 0.0,
            "attack_fpr_pct": all_ben_fpr,
            "max_class_attack_fpr_pct": max_cls_fpr,
            "target_cls_attack_fpr_pct": target_cls_fpr,
            "per_class_attack_fpr_pct": per_class_fpr,
            "attack_recall_pct": round(100.0 * sum(1 for e in gt_atk_rows if e.get("mode", 0) == 2) / max(1, len(gt_atk_rows)), 2) if gt_atk_rows else None,
            "ge_suspect_recall_pct": round(100.0 * sum(1 for e in gt_atk_rows if e.get("mode", 0) >= 1) / max(1, len(gt_atk_rows)), 2) if gt_atk_rows else None,
            "first_suspect_s": first_sus,
            "first_attack_s": first_atk,
            "recovery_attack_cooldown_s": rec_atk_cooldown_s,
            "recovery_normal_cooldown_s": rec_norm_cooldown_s,
        }
    return phases


def evaluate_v4_promotion_gates(rows: list[dict]) -> dict:
    """Evaluate docs/architecture/macro_detection_spec.md §7.2 promotion criteria across ALL repeats & classes."""
    invalid_runs = [r["run_id"] for r in rows if not r.get("valid", False)]

    ramp_regimes = ("low_and_slow_ramp", "verified_udp_slow_ramp")
    hst_rows = [r for r in rows if r.get("engine") == "lapis-v4a-hst"]
    rplus_rows = [r for r in rows if r.get("engine") == "lapis-r-plus"]

    # 1. ATTACK FPR <= 0.1% across all benign strata & all 5 classes (0..4) & all repeats:
    #    - Benign regimes: warmup, sustain, recovery (all 5 classes).
    #    - Attack regimes: warmup (all 5 classes), sustain (non-target classes only),
    #      recovery (non-target classes + target_cls after CUSUM/hysteresis cooldown grace).
    hst_benign_fprs = []
    for r in hst_rows:
        ph = r.get("phases") or {}
        for pname in ("warmup", "sustain", "recovery"):
            if pname in ph:
                pinfo = ph[pname]
                hst_benign_fprs.append(float(pinfo.get("attack_fpr_pct", 0.0)))
                if pinfo.get("max_class_attack_fpr_pct") is not None:
                    hst_benign_fprs.append(float(pinfo["max_class_attack_fpr_pct"]))
    max_hst_fpr = max(hst_benign_fprs) if hst_benign_fprs else 0.0
    fpr_ok = max_hst_fpr <= 0.1

    # 2. Zero benign SR regression AND latency SLO parity/no-regression vs LAPIS-R+ across all repeats
    rplus_by_key = {(r["regime"], r.get("repeat", 1)): r for r in rplus_rows}
    hst_by_key = {(r["regime"], r.get("repeat", 1)): r for r in hst_rows}
    sr_regressions = []
    latency_regressions = []
    for key, hr in hst_by_key.items():
        rr = rplus_by_key.get(key)
        if not rr:
            continue
        reg, rep = key
        h_ben = hr.get("benign") or {}
        r_ben = rr.get("benign") or {}
        hsr = h_ben.get("min_sr_pct")
        rsr = r_ben.get("min_sr_pct")
        if hsr is not None and rsr is not None and float(hsr) + 1e-9 < float(rsr):
            sr_regressions.append({
                "regime": reg, "repeat": rep,
                "v4a_hst_sr": hsr, "lapis_r_plus_sr": rsr,
            })
        h_p95, r_p95 = h_ben.get("max_p95_ms"), r_ben.get("max_p95_ms")
        if h_p95 is not None and r_p95 is not None:
            p95_limit = max(float(r_p95) * 1.25 + 1.0, float(r_p95) + 2.0)
            if float(h_p95) > p95_limit:
                latency_regressions.append({
                    "regime": reg, "repeat": rep, "metric": "max_p95_ms",
                    "v4a_hst_ms": h_p95, "lapis_r_plus_ms": r_p95, "limit_ms": round(p95_limit, 3),
                })
        h_p99, r_p99 = h_ben.get("max_p99_ms"), r_ben.get("max_p99_ms")
        if h_p99 is not None and r_p99 is not None:
            p99_limit = max(float(r_p99) * 1.25 + 2.0, float(r_p99) + 5.0)
            if float(h_p99) > p99_limit:
                latency_regressions.append({
                    "regime": reg, "repeat": rep, "metric": "max_p99_ms",
                    "v4a_hst_ms": h_p99, "lapis_r_plus_ms": r_p99, "limit_ms": round(p99_limit, 3),
                })
    sr_ok = len(sr_regressions) == 0
    latency_ok = len(latency_regressions) == 0

    # 3. Multi-repeat aggregation across BOTH ramp regimes: zero regressions on either, strict aggregate advantage
    ramp_regressions = []
    early_advantages = []
    for reg in ramp_regimes:
        reg_keys = sorted(k for k in hst_by_key if k[0] == reg and k in rplus_by_key)
        if not reg_keys:
            continue
        reg_regs = []
        h_recs, r_recs = [], []
        h_atk_recs, r_atk_recs = [], []
        h_firsts, r_firsts = [], []
        for key in reg_keys:
            _, rep = key
            hr, rr = hst_by_key[key], rplus_by_key[key]
            h_sus = (hr.get("phases") or {}).get("sustain", {})
            r_sus = (rr.get("phases") or {}).get("sustain", {})
            h_first = h_sus.get("first_suspect_s")
            r_first = r_sus.get("first_suspect_s")
            h_rec = h_sus.get("ge_suspect_recall_pct")
            r_rec = r_sus.get("ge_suspect_recall_pct")
            h_atk = h_sus.get("attack_recall_pct")
            r_atk = r_sus.get("attack_recall_pct")
            h_rec_v = float(h_rec) if h_rec is not None else 0.0
            r_rec_v = float(r_rec) if r_rec is not None else 0.0
            h_recs.append(h_rec_v)
            r_recs.append(r_rec_v)
            if h_atk is not None and r_atk is not None:
                h_atk_recs.append(float(h_atk))
                r_atk_recs.append(float(r_atk))
            if h_first is not None:
                h_firsts.append(float(h_first))
            if r_first is not None:
                r_firsts.append(float(r_first))

            regressed = False
            if h_rec_v + 1e-9 < r_rec_v:
                regressed = True
            if h_atk is not None and r_atk is not None and float(h_atk) + 1e-9 < float(r_atk):
                regressed = True
            if r_first is not None and (h_first is None or float(h_first) > float(r_first)):
                regressed = True
            if regressed:
                entry = {
                    "regime": reg, "repeat": rep,
                    "hst_first_suspect_s": h_first, "rplus_first_suspect_s": r_first,
                    "hst_ge_sus_recall_pct": h_rec_v, "rplus_ge_sus_recall_pct": r_rec_v,
                    "hst_attack_recall_pct": h_atk, "rplus_attack_recall_pct": r_atk,
                }
                reg_regs.append(entry)
                ramp_regressions.append(entry)

        mean_h_rec = sum(h_recs) / len(h_recs)
        mean_r_rec = sum(r_recs) / len(r_recs)
        mean_h_first = (sum(h_firsts) / len(h_firsts)) if len(h_firsts) == len(reg_keys) else None
        mean_r_first = (sum(r_firsts) / len(r_firsts)) if len(r_firsts) == len(reg_keys) else None
        earlier_first = (
            len(h_firsts) == len(reg_keys)
            and (mean_r_first is None or mean_h_first < mean_r_first)
        )
        higher_rec = mean_h_rec > mean_r_rec + 1e-9
        if not reg_regs and (earlier_first or higher_rec):
            early_advantages.append({
                "regime": reg,
                "repeats": len(reg_keys),
                "hst_mean_first_suspect_s": round(mean_h_first, 2) if mean_h_first is not None else None,
                "rplus_mean_first_suspect_s": round(mean_r_first, 2) if mean_r_first is not None else None,
                "hst_mean_ge_sus_recall_pct": round(mean_h_rec, 2),
                "rplus_mean_ge_sus_recall_pct": round(mean_r_rec, 2),
            })

    ramp_no_regression_ok = len(ramp_regressions) == 0

    # 4. Cron size shift explicit check (0% ATTACK, SUSPECT trade-off documented)
    cron_hst = [r for r in hst_rows if r.get("regime") == "legitimate_cron_size_shift"]
    cron_audit = [
        {
            "run_id": r["run_id"],
            "repeat": r.get("repeat", 1),
            "sustain_attack_pct": ((r.get("phases") or {}).get("sustain") or {}).get("attack_pct", 0.0),
            "sustain_suspect_pct": ((r.get("phases") or {}).get("sustain") or {}).get("suspect_pct", 0.0),
            "benign_p95_ms": (r.get("benign") or {}).get("max_p95_ms"),
            "benign_p99_ms": (r.get("benign") or {}).get("max_p99_ms"),
        }
        for r in cron_hst
    ]

    passed = (
        len(invalid_runs) == 0
        and fpr_ok
        and sr_ok
        and latency_ok
        and ramp_no_regression_ok
        and (len(early_advantages) > 0 or not rows)
    )
    return {
        "promote_v4a_hst": bool(passed and rows),
        "invalid_runs": invalid_runs,
        "max_hst_benign_attack_fpr_pct": round(max_hst_fpr, 3),
        "fpr_gate_pass": fpr_ok,
        "sr_regressions": sr_regressions,
        "sr_gate_pass": sr_ok,
        "latency_regressions": latency_regressions,
        "latency_gate_pass": latency_ok,
        "ramp_regressions": ramp_regressions,
        "ramp_no_regression_pass": ramp_no_regression_ok,
        "early_warning_advantages": early_advantages,
        "cron_size_shift_audit": cron_audit,
    }


def _phase_plan(regime: str, engine: str, repeat: int, args, start_mono_ns: int | None = None) -> dict:
    t0 = start_mono_ns if start_mono_ns is not None else 1_000_000_000_000
    w_ns = int(round(args.warmup_s * 1_000_000_000))
    s_ns = int(round(args.sustain_s * 1_000_000_000))
    r_ns = int(round(args.recovery_s * 1_000_000_000))
    return {
        "regime": regime,
        "engine": engine,
        "repeat": repeat,
        "start_mono_ns": t0,
        "warmup_end_ns": t0 + w_ns,
        "sustain_end_ns": t0 + w_ns + s_ns,
        "recovery_end_ns": t0 + w_ns + s_ns + r_ns,
        "utc_iso": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target_pps": args.pps,
        "warmup_s": args.warmup_s,
        "sustain_s": args.sustain_s,
        "recovery_s": args.recovery_s,
        "l3_rate": args.l3_rate,
    }


def _phase_for_elapsed(elapsed_s: float, args) -> str:
    if elapsed_s < args.warmup_s:
        return "warmup"
    if elapsed_s < args.warmup_s + args.sustain_s:
        return "sustain"
    return "recovery"


def _engine_lapis_args(engine: str, *, v4_enforce: bool = False) -> list[str]:
    if engine == PAIRED_SHADOW_ENGINE:
        # ABI 10 6-way paired-shadow: lapis_run enforces --model r while v4_state[0..29]
        # evaluates all 6 engines simultaneously on identical 10 features.
        return ["--enforce", "--model", "r", "--v4-engine", "shadow"]
    if engine in V4_ENGINE_CLI_MAP:
        if v4_enforce:
            return ["--enforce", "--model", "r", "--v4-engine", V4_ENGINE_CLI_MAP[engine]]
        return ["--enforce", "--model", "r", "--v4-engine", "shadow"]
    if engine == "lapis-r":
        return ["--enforce", "--model", "r"]
    model = engine.replace("lapis-", "")
    if model not in VALID_LAPIS_MODELS:
        raise ValueError(f"unsupported lapis_run model {model!r} (expected one of {VALID_LAPIS_MODELS})")
    return ["--enforce", "--model", model]


def _build_benign_job_and_cfg(regime: str, run_id: str, seed: int, args) -> tuple[dict, dict]:
    total_s = args.warmup_s + args.sustain_s + args.recovery_s
    benign_job = {
        "id": run_id,
        "arm": "control",
        "profile": "control",
        "phase_seconds": int(round(total_s)),
        "benign_pattern": "diurnal" if regime == "legitimate_diurnal_drift" else "steady",
        "benign_scale": 1,
        "benign_sources": 8,
        "seed": seed,
    }
    extra_cfg: dict = {}
    if regime == "legitimate_cron_size_shift":
        cron_fields = {
            "cron_shift_at_s": float(args.warmup_s),
            "cron_udp_bytes": 1200,
            "cron_http_choice": ["/large.bin", 65536],
        }
        benign_job.update(cron_fields)
        extra_cfg.update(cron_fields)
    elif regime == "legitimate_diurnal_drift":
        diurnal_fields = {
            "diurnal_warmup_s": float(args.warmup_s),
            "diurnal_sustain_s": float(args.sustain_s),
            "diurnal_recovery_s": float(args.recovery_s),
        }
        benign_job.update(diurnal_fields)
        extra_cfg.update(diurnal_fields)
    return benign_job, extra_cfg


def extract_paired_rows_from_summary(summary: dict) -> list[dict]:
    """Expand one shadow-first run summary into paired comparison rows for all present v4 engines."""
    paired = summary.get("paired_shadow") or {}
    present = [(en, ep) for en, ep in zip(V4_ENGINE_NAMES, V4_ENGINE_PATHS) if ep in paired]
    if not present:
        return [summary]
    out = []
    for eng_name, shadow_key in present:
        row = dict(summary)
        row["run_id"] = f"{summary['regime']}__{eng_name}__r{summary.get('repeat', 1)}"
        row["engine"] = eng_name
        row["source_run_id"] = summary["run_id"]
        row["phases"] = paired[shadow_key]
        out.append(row)
    return out


def _run_dry_single(cfg: dict, regime: str, engine: str, repeat: int, seed: int, args, run_dir: Path, runner: lc.DryRunner) -> dict:
    run_id = f"{regime}__{engine}__r{repeat}"
    run_dir.mkdir(parents=True, exist_ok=True)
    total_s = args.warmup_s + args.sustain_s + args.recovery_s
    timeline = v4gen.build_regime_timeline(
        regime,
        pps=args.pps,
        peak_pps=args.peak_pps,
        warmup_s=args.warmup_s,
        sustain_s=args.sustain_s,
        recovery_s=args.recovery_s,
        l3_rate=args.l3_rate,
        seed=seed,
    )
    plan = _phase_plan(regime, engine, repeat, args)
    save(run_dir / "phase_plan.json", plan)
    benign_job, extra_cfg = _build_benign_job_and_cfg(regime, run_id, seed, args)
    save(run_dir / "benign-job.json", benign_job)
    if extra_cfg:
        save(run_dir / "benign-cfg.json", extra_cfg)

    # Record exact commands that live Phase B would run via DryRunner
    v4_enf = bool(getattr(args, "v4_enforce", False) and engine in V4_ENGINE_CLI_MAP)
    lapis_cmd = [
        "sudo", "-n", cfg["lapis_run"], cfg["lapis_obj"],
        cfg["outside"], cfg["inside"], str(run_dir / "lapis-events.jsonl"),
        *_engine_lapis_args(engine, v4_enforce=v4_enf), "--seconds", str(int(total_s + 5)),
    ]
    runner.popen(lapis_cmd)
    runner.run([
        "ssh", "-o", "BatchMode=yes", "--", cfg["node1"],
        shlex.join([
            "sudo", "-n", "python3", f"{cfg['remote_dir']}/paced_gen.py",
            "--regime", regime, "--pps", str(args.pps),
            "--warmup-s", str(args.warmup_s), "--sustain-s", str(args.sustain_s), "--recovery-s", str(args.recovery_s),
            "--l3-rate", str(args.l3_rate), "--seed", str(seed),
            "--iface", cfg["node1_iface"], "--dst-mac", cfg["dst_mac"],
            "--isolated-confirmed", "--out", f"/tmp/v4-gen-{run_id}.json",
        ]),
    ])

    mean_target = sum(r["target_pps"] for r in timeline) / max(1, len(timeline))
    summary = {
        "run_id": run_id,
        "regime": regime,
        "engine": engine,
        "repeat": repeat,
        "seed": seed,
        "dry_run": True,
        "enforced_dataplane_model": engine if v4_enf else "r",
        "shadow_first_mode": not v4_enf,
        "target_pps": round(mean_target, 2),
        "achieved_pps": round(mean_target, 2),
        "offered_pps_drift_pct": 0.0,
        "rx_to_xdp_gap_pkts": 0,
        "n2_softnet_drop_tot": 0,
        "xdp_aborted": 0,
        "v4_loss": 0,
        "gen_returncode": 0,
        "ben_returncode": 0,
        "abstained_frac": 0.0,
        "benign_generator_miss_pct": 0.0,
        "benign": {"min_sr_pct": 100.0, "max_p95_ms": 1.0, "max_p99_ms": 2.0},
        "phases": {},
        "paired_shadow": {ep: {} for ep in V4_ENGINE_PATHS},
        "valid": True,
        "abort_reasons": [],
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    save(run_dir / "summary.json", summary)
    return summary


def _poll_1hz_metrics(
    timeline: list[dict],
    total_s: float,
    args,
    poll_done_fn,
    sample_fn,
    *,
    mono=time.monotonic,
    sleep=time.sleep,
) -> None:
    """Deadline-scheduled 1 Hz polling anchored to t0 so bpftool latency causes zero drift."""
    t0 = mono()
    prev_mono = t0
    end_mono = t0 + float(total_s) + 2.0
    step = 0
    max_t_idx = max(0, len(timeline) - 1)
    while mono() < end_mono:
        if poll_done_fn():
            break
        next_tick = t0 + float(step + 1)
        if next_tick > end_mono:
            break
        rem = next_tick - mono()
        if rem > 0.0:
            sleep(rem)
        cur_mono = mono()
        dt = max(1e-3, cur_mono - prev_mono)
        elapsed = cur_mono - t0
        t_s = min(max_t_idx, max(0, int(round(elapsed))))
        if 0 <= t_s < len(timeline):
            ph = timeline[t_s]["phase"]
        else:
            ph = _phase_for_elapsed(float(t_s), args)
        sample_fn(t_s, ph, dt, elapsed)
        prev_mono = cur_mono
        step = max(step + 1, int(mono() - t0))


def _run_live_single(
    cfg: dict,
    regime: str,
    engine: str,
    repeat: int,
    seed: int,
    args,
    run_dir: Path,
    runner: lc.Runner,
    *,
    mono=time.monotonic,
    sleep=time.sleep,
) -> dict:
    run_id = f"{regime}__{engine}__r{repeat}"
    run_dir.mkdir(parents=True, exist_ok=True)
    total_s = args.warmup_s + args.sustain_s + args.recovery_s
    timeline = v4gen.build_regime_timeline(
        regime,
        pps=args.pps,
        peak_pps=args.peak_pps,
        warmup_s=args.warmup_s,
        sustain_s=args.sustain_s,
        recovery_s=args.recovery_s,
        l3_rate=args.l3_rate,
        seed=seed,
    )
    target_cls = 3 if regime == "verified_udp_slow_ramp" else 2

    lc.recover_between_passes(cfg, runner)
    n3_before = bp._node3_snapshot(runner, cfg["node3"], cfg["node3_state"])

    # Sync Node 1 generator and common files
    remote_testbed_root = str(Path(cfg["remote_dir"]).parent)
    runner.put(cfg["node1"], ROOT / "experiments/testbed/common/benchmark_metrics.py", f"{remote_testbed_root}/common/benchmark_metrics.py")
    runner.put(cfg["node1"], ROOT / "experiments/testbed/node1/paced_gen.py", f"{cfg['remote_dir']}/paced_gen.py")
    runner.put(cfg["node1"], ROOT / "experiments/testbed/node1/benign/defaults.py", f"{cfg['remote_dir']}/benign/defaults.py")
    runner.put(cfg["node1"], ROOT / "experiments/testbed/node1/benign/policy.py", f"{cfg['remote_dir']}/benign/policy.py")
    runner.put(cfg["node1"], ROOT / "experiments/testbed/node1/benign/probes.py", f"{cfg['remote_dir']}/benign/probes.py")

    added_aliases = []
    alias_pool = v4gen.SAFE_LAB_IPS[:8] if regime == "verified_udp_slow_ramp" else v4gen.CROWD_BENIGN_IPS
    for ip in alias_pool:
        r = runner.ssh(cfg["node1"], ["sudo", "-n", "ip", "addr", "add", f"{ip}/24", "dev", cfg["node1_iface"]])
        if r.returncode == 0:
            added_aliases.append(ip)
    # Clear stale spoofed-MAC ARP entries on Node 2 outside interface from prior raw-frame runs
    runner.run(["sudo", "-n", "ip", "neigh", "flush", "dev", cfg["outside"]], timeout=5)

    remote_job = f"/tmp/v4-benign-job-{run_id}.json"
    remote_ben_cfg = f"/tmp/v4-benign-cfg-{run_id}.json"
    remote_ben_out = f"/tmp/v4-benign-out-{run_id}.json"
    remote_atk_out = f"/tmp/v4-gen-out-{run_id}.json"
    benign_job, extra_cfg = _build_benign_job_and_cfg(regime, run_id, seed, args)
    save(run_dir / "benign-job.json", benign_job)
    runner.put(cfg["node1"], run_dir / "benign-job.json", remote_job)
    if extra_cfg:
        save(run_dir / "benign-cfg.json", extra_cfg)
        runner.put(cfg["node1"], run_dir / "benign-cfg.json", remote_ben_cfg)

    v4_enf = bool(getattr(args, "v4_enforce", False) and engine in V4_ENGINE_CLI_MAP)
    lapis_log = run_dir / "lapis-events.jsonl"
    lapis_log.unlink(missing_ok=True)
    lapis_cmd = [
        "sudo", "-n", cfg["lapis_run"], cfg["lapis_obj"],
        cfg["outside"], cfg["inside"], str(lapis_log),
        *_engine_lapis_args(engine, v4_enforce=v4_enf), "--seconds", str(int(total_s + 5)),
    ]
    start_out = bp._read_iface_stats(cfg["outside"])
    proc_lapis = runner.popen(lapis_cmd, stderr_path=run_dir / "lapis-stderr.txt")
    timeseries = []
    v4_epochs = []
    p_gen = None
    p_ben = None
    gen_rc = None
    ben_rc = None
    v4_loss_start = None
    v4_loss_end = None
    plan = _phase_plan(regime, engine, repeat, args, start_mono_ns=time.monotonic_ns())
    save(run_dir / "phase_plan.json", plan)

    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if proc_lapis.poll() is not None:
                raise RuntimeError(f"lapis_run exited early ({proc_lapis.returncode})")
            if lapis_log.exists() and lapis_log.stat().st_size > 0:
                break
            time.sleep(0.2)

        v4_loss_start = _read_v4_loss(runner)

        gen_argv = [
            "sudo", "-n", "taskset", "-c", "0,1", "python3", f"{cfg['remote_dir']}/paced_gen.py",
            "--regime", regime, "--pps", str(args.pps),
            "--warmup-s", str(args.warmup_s), "--sustain-s", str(args.sustain_s), "--recovery-s", str(args.recovery_s),
            "--l3-rate", str(args.l3_rate), "--seed", str(seed),
            "--iface", cfg["node1_iface"], "--dst-mac", cfg["dst_mac"],
            "--isolated-confirmed", "--out", remote_atk_out,
        ]
        if args.peak_pps is not None:
            gen_argv += ["--peak-pps", str(args.peak_pps)]
        p_gen = subprocess.Popen(["ssh", "-o", "BatchMode=yes", "--", cfg["node1"], shlex.join(gen_argv)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ben_argv = [
            "sudo", "-n", "taskset", "-c", "2,3", "python3", f"{cfg['remote_dir']}/node1_gen.py", "benign",
            "--job", remote_job, "--out", remote_ben_out, "--isolated-confirmed",
        ]
        if extra_cfg:
            ben_argv += ["--benign-cfg", remote_ben_cfg]
        p_ben = subprocess.Popen(["ssh", "-o", "BatchMode=yes", "--", cfg["node1"], shlex.join(ben_argv)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        prev_h = read_host_metrics()
        prev_out = bp._read_iface_stats(cfg["outside"])
        prev_in = bp._read_iface_stats(cfg["inside"])
        prev_sn = bp._read_softnet()
        prev_loss = v4_loss_start if v4_loss_start is not None else 0

        def _poll_done() -> bool:
            return p_gen.poll() is not None and p_ben.poll() is not None

        def _sample_once(t_s: int, ph: str, dt: float, _elapsed: float) -> None:
            nonlocal prev_h, prev_out, prev_in, prev_sn, prev_loss
            cur_h = read_host_metrics()
            cur_out = bp._read_iface_stats(cfg["outside"])
            cur_in = bp._read_iface_stats(cfg["inside"])
            cur_sn = bp._read_softnet()
            cd = bp._cpu_delta_pct(prev_h["cpu"], cur_h["cpu"])
            timeseries.append({
                "t_s": t_s,
                "phase": ph,
                "dt": round(dt, 4),
                "outside_rx_pps": round((cur_out["rx_packets"] - prev_out["rx_packets"]) / dt, 1),
                "outside_rx_pkts_delta": cur_out["rx_packets"] - prev_out["rx_packets"],
                "outside_rx_drop_s": cur_out["rx_dropped"] - prev_out["rx_dropped"],
                "inside_tx_pps": round((cur_in["tx_packets"] - prev_in["tx_packets"]) / dt, 1),
                "softnet_drop_s": cur_sn["dropped"] - prev_sn["dropped"],
                "softnet_squeeze_s": cur_sn["time_squeeze"] - prev_sn["time_squeeze"],
                "n2_cpu_pct": cd["cpu_pct"],
                "n2_softirq_pct": cd["softirq_pct"],
                "n2_steal_pct": cd["steal_pct"],
                "n2_mem_pct": bp._mem_used_pct(cur_h["mem"]),
            })
            cur_loss = _read_v4_loss(runner)
            loss_delta = (cur_loss - prev_loss) if (cur_loss is not None and cur_loss >= prev_loss) else None
            if cur_loss is not None:
                prev_loss = cur_loss
            dump = runner.run(["sudo", "-n", "/usr/sbin/bpftool", "map", "dump", "name", "v4_state", "-j"], timeout=5)
            if dump.returncode == 0 and dump.stdout.strip():
                try:
                    for rec in parse_bpftool_v4_state(dump.stdout):
                        rec["t_s"] = t_s
                        rec["phase"] = ph
                        rec["v4_loss"] = loss_delta
                        v4_epochs.append(rec)
                except (ValueError, KeyError, json.JSONDecodeError):
                    pass
            prev_h, prev_out, prev_in, prev_sn = cur_h, cur_out, cur_in, cur_sn

        _poll_1hz_metrics(timeline, total_s, args, _poll_done, _sample_once, mono=mono, sleep=sleep)

        _, gen_err = p_gen.communicate(timeout=30)
        _, ben_err = p_ben.communicate(timeout=30)
        gen_rc = p_gen.returncode
        ben_rc = p_ben.returncode
        if gen_rc != 0 and gen_err:
            (run_dir / "gen-stderr.txt").write_text(gen_err)
        if ben_rc != 0 and ben_err:
            (run_dir / "benign-stderr.txt").write_text(ben_err)
        v4_loss_end = _read_v4_loss(runner)
        pstats = read_proc_tree_stats(proc_lapis.pid)
        if pstats:
            save(run_dir / "engine-proc.json", pstats)
    finally:
        for p in (p_gen, p_ben):
            if p is not None and p.poll() is None:
                p.terminate()
        bp._stop_proc(runner, proc_lapis)
        if lapis_log.exists():
            runner.run(["sudo", "-n", "chmod", "a+r", str(lapis_log)], timeout=5)
        end_out = bp._read_iface_stats(cfg["outside"])
        for ip in added_aliases:
            runner.ssh(cfg["node1"], ["sudo", "-n", "ip", "addr", "del", f"{ip}/24", "dev", cfg["node1_iface"]])

    n3_after = bp._node3_snapshot(runner, cfg["node3"], cfg["node3_state"])
    save(run_dir / "node3.json", {"before": n3_before, "after": n3_after})

    with (run_dir / "timeseries.jsonl").open("w") as f:
        for row in timeseries:
            f.write(json.dumps(row) + "\n")
    with (run_dir / "v4_epochs.jsonl").open("w") as f:
        for row in v4_epochs:
            f.write(json.dumps(row) + "\n")

    runner.ssh(cfg["node1"], ["sudo", "-n", "chmod", "a+r", remote_atk_out, remote_ben_out])
    runner.get(cfg["node1"], remote_atk_out, run_dir / "attack.json")
    runner.get(cfg["node1"], remote_ben_out, run_dir / "benign.json")
    atk_data = json.loads((run_dir / "attack.json").read_text()) if (run_dir / "attack.json").exists() else {}
    ben_summary = bp._summarize_benign(run_dir / "benign.json")
    ben_raw = json.loads((run_dir / "benign.json").read_text()) if (run_dir / "benign.json").exists() else {}
    ops = ben_raw.get("operations") or []
    ben_miss_pct = round(100.0 * sum(1 for o in ops if o.get("outcome") == "generator_miss") / max(1, len(ops)), 2) if ops else 0.0

    lapis_stats = bp._parse_lapis_jsonl(lapis_log)
    nic_rx_tot = max(0, int(end_out["rx_packets"]) - int(start_out["rx_packets"]))
    xdp_rx_tot = lapis_stats.get("xdp_rx", 0)
    rx_gap = max(0, nic_rx_tot - int(xdp_rx_tot))
    softnet_drop_tot = sum(r.get("softnet_drop_s", 0) for r in timeseries)
    xdp_aborted = 0
    if lapis_log.exists():
        for ln in lapis_log.read_text().splitlines():
            try:
                rec = json.loads(ln)
                if rec.get("ev") == "verdict":
                    xdp_aborted = int(rec.get("aborted", 0))
            except json.JSONDecodeError:
                pass

    if v4_loss_start is not None and v4_loss_end is not None and v4_loss_end >= v4_loss_start:
        v4_loss_tot = int(v4_loss_end - v4_loss_start)
    else:
        v4_loss_tot = None

    paired_shadow = {}
    epochs_by_path = {}
    for ep in V4_ENGINE_PATHS:
        ep_rows = [e for e in v4_epochs if e.get("engine_path") == ep]
        epochs_by_path[ep] = ep_rows
        paired_shadow[ep] = summarize_v4_epochs(ep_rows, timeline, target_cls=target_cls)

    eng_key = V4_ENGINE_PATH_BY_NAME.get(engine, "lapis_r_plus")
    eng_epochs = epochs_by_path.get(eng_key, [])
    target_epochs = [e for e in eng_epochs if e.get("cls") == target_cls]
    phases = paired_shadow[eng_key]
    abstained_frac = round(sum(1 for e in target_epochs if e.get("abstained")) / max(1, len(target_epochs)), 4)
    all_classes_abstained_frac = round(sum(1 for e in eng_epochs if e.get("abstained")) / max(1, len(eng_epochs)), 4)

    summary = {
        "run_id": run_id,
        "regime": regime,
        "engine": engine,
        "repeat": repeat,
        "seed": seed,
        "dry_run": False,
        "enforced_dataplane_model": engine if v4_enf else "r",
        "shadow_first_mode": not v4_enf,
        "target_pps": atk_data.get("mean_target_pps", args.pps),
        "achieved_pps": atk_data.get("achieved_pps"),
        "offered_pps_drift_pct": atk_data.get("offered_pps_drift_pct"),
        "nic_rx_tot": nic_rx_tot,
        "xdp_rx_tot": int(xdp_rx_tot),
        "rx_to_xdp_gap_pkts": rx_gap,
        "n2_softnet_drop_tot": softnet_drop_tot,
        "xdp_aborted": xdp_aborted,
        "v4_loss": v4_loss_tot,
        "gen_returncode": gen_rc,
        "ben_returncode": ben_rc,
        "abstained_frac": abstained_frac,
        "all_classes_abstained_frac": all_classes_abstained_frac,
        "benign_generator_miss_pct": ben_miss_pct,
        "benign": ben_summary,
        "phases": phases,
        "paired_shadow": paired_shadow,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    valid, reasons = evaluate_run_validity(summary)
    summary["valid"] = valid
    summary["abort_reasons"] = reasons
    save(run_dir / "summary.json", summary)
    return summary


_T_CRIT_95 = {2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365, 9: 2.306, 10: 2.262}


def _stat_summary(vals: list[float]) -> dict | None:
    clean = [float(v) for v in vals if v is not None and math.isfinite(float(v))]
    if not clean:
        return None
    n = len(clean)
    mean_v = statistics.mean(clean)
    med_v = statistics.median(clean)
    std_v = statistics.stdev(clean) if n >= 2 else 0.0
    t_crit = _T_CRIT_95.get(n, 1.96)
    ci95 = (t_crit * std_v / math.sqrt(n)) if n >= 2 else 0.0
    return {
        "n": n,
        "mean": round(mean_v, 3),
        "median": round(med_v, 3),
        "std": round(std_v, 3),
        "ci95": round(ci95, 3),
    }


def aggregate_multi_repeat_stats(rows: list[dict]) -> dict:
    """Compute RFC 9411 run-level mean, median, std, and 95% CI per (regime, engine)."""
    grouped: dict[tuple[str, str], list[dict]] = {}
    for r in rows:
        grouped.setdefault((r["regime"], r["engine"]), []).append(r)
    out: dict[str, dict] = {}
    for (reg, eng), grp in sorted(grouped.items()):
        valid_grp = [r for r in grp if r.get("valid")]
        src = valid_grp if valid_grp else grp
        sus_list = [(r.get("phases") or {}).get("sustain") or {} for r in src]
        rec_list = [(r.get("phases") or {}).get("recovery") or {} for r in src]
        ben_list = [r.get("benign") or {} for r in src]
        max_fprs = []
        for r in src:
            ph = r.get("phases") or {}
            vals = [float((ph.get(p) or {}).get("max_class_attack_fpr_pct", 0.0)) for p in ("warmup", "sustain", "recovery") if p in ph]
            max_fprs.append(max(vals) if vals else 0.0)
        out.setdefault(reg, {})[eng] = {
            "runs": len(grp),
            "valid_runs": len(valid_grp),
            "benign_sr_pct": _stat_summary([b.get("min_sr_pct") for b in ben_list]),
            "benign_p95_ms": _stat_summary([b.get("max_p95_ms") for b in ben_list]),
            "benign_p99_ms": _stat_summary([b.get("max_p99_ms") for b in ben_list]),
            "achieved_pps": _stat_summary([r.get("achieved_pps") for r in src]),
            "sustain_atk_pct": _stat_summary([s.get("attack_pct") for s in sus_list]),
            "sustain_ge_sus_pct": _stat_summary([s.get("ge_suspect_pct") for s in sus_list]),
            "first_sus_s": _stat_summary([s.get("first_suspect_s") for s in sus_list]),
            "first_atk_s": _stat_summary([s.get("first_attack_s") for s in sus_list]),
            "max_class_fpr_pct": _stat_summary(max_fprs),
            "recovery_atk_cooldown_s": _stat_summary([rc.get("recovery_attack_cooldown_s") for rc in rec_list]),
            "recovery_norm_cooldown_s": _stat_summary([rc.get("recovery_normal_cooldown_s") for rc in rec_list]),
        }
    return out


def render_comparison_markdown(rows: list[dict], gates: dict, agg: dict | None = None) -> str:
    mode_desc = (
        "Active Enforcement (`lapis_run --enforce --v4-engine <eng>`)"
        if any(not r.get("shadow_first_mode", True) for r in rows)
        else "6-Way Paired-Shadow (`lapis_run --enforce --model r --v4-engine shadow`, `v4_state[0..29]`)"
    )
    lines = [
        "# LAPIS v4 6-Engine RFC 9411 Evaluation Report",
        "",
        f"- **Evaluation Mode**: {mode_desc}",
        f"- **Promotion Decision (`v4A-HST`)**: `{'PROMOTE' if gates.get('promote_v4a_hst') else 'HOLD / DO NOT PROMOTE'}`",
        f"- **FPR Gate (`<= 0.1%`, all 5 classes)**: `{gates.get('max_hst_benign_attack_fpr_pct')}%` (`{'PASS' if gates.get('fpr_gate_pass') else 'FAIL'}`)",
        f"- **Benign SR Regression Gate**: `{'PASS' if gates.get('sr_gate_pass') else 'FAIL'}`",
        f"- **Benign Latency SLO Gate (P95/P99)**: `{'PASS' if gates.get('latency_gate_pass', True) else 'FAIL'}`",
        f"- **Ramp No-Regression Gate (Both Ramps, All Repeats)**: `{'PASS' if gates.get('ramp_no_regression_pass', True) else 'FAIL'}`",
        f"- **Invalid Runs**: `{len(gates.get('invalid_runs', []))}`",
        "",
    ]
    if agg:
        lines += [
            "## Multi-Repeat Statistical Summary (Mean ± 95% CI / Median)",
            "",
            "| Regime | Engine | Valid | Benign SR% | P95 (ms) | Sustain ATK% | Sustain >=SUS% | 1st SUS (s) | Max FPR% |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        def _fmt(s):
            if not s:
                return "-"
            return f"{s['mean']:.2f}±{s['ci95']:.2f}" if s["n"] >= 2 else f"{s['mean']:.2f}"
        for reg, by_eng in agg.items():
            for eng in V4_ENGINE_NAMES:
                if eng not in by_eng:
                    continue
                st = by_eng[eng]
                lines.append(
                    f"| {reg} | {eng} | {st['valid_runs']}/{st['runs']} | "
                    f"{_fmt(st['benign_sr_pct'])} | {_fmt(st['benign_p95_ms'])} | "
                    f"{_fmt(st['sustain_atk_pct'])} | {_fmt(st['sustain_ge_sus_pct'])} | "
                    f"{_fmt(st['first_sus_s'])} | {_fmt(st['max_class_fpr_pct'])} |"
                )
        lines.append("")

    lines += [
        "## Per-Run Details",
        "",
        "| Run ID | Engine | Regime | Valid | Target PPS | Achieved PPS | Sustain ATK% | Sustain >=SUS% | Benign SR% | P95 (ms) |",
        "|---|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        sus = (r.get("phases") or {}).get("sustain") or {}
        ben = r.get("benign") or {}
        lines.append(
            f"| {r['run_id']} | {r['engine']} | {r['regime']} | {r.get('valid')} | "
            f"{r.get('target_pps', '-')} | {r.get('achieved_pps', '-')} | "
            f"{sus.get('attack_pct', '-')} | {sus.get('ge_suspect_pct', '-')} | "
            f"{ben.get('min_sr_pct', '-')} | {ben.get('max_p95_ms', '-')} |"
        )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--engines", nargs="+", default=list(DEFAULT_ENGINES))
    p.add_argument("--paired-shadow", action="store_true",
                   help="Run one shadow-first lapis_run per (regime, repeat) and extract paired rows for all 6 v4 engines")
    p.add_argument("--v4-enforce", action="store_true",
                   help="Run each selected engine with active v4 enforcement (lapis_run --v4-engine <eng>)")
    p.add_argument("--resume", action="store_true",
                   help="Skip runs whose run_dir/summary.json already exists and is valid=True")
    p.add_argument("--regimes", nargs="+", default=list(v4gen.REGIMES))
    p.add_argument("--pps", type=float, default=2000.0)
    p.add_argument("--peak-pps", type=float, default=None)
    p.add_argument("--warmup-s", type=float, default=60.0)
    p.add_argument("--sustain-s", type=float, default=300.0)
    p.add_argument("--recovery-s", type=float, default=60.0)
    p.add_argument("--l3-rate", type=int, default=1000)
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--seed-base", type=int, default=7001)
    p.add_argument("--runs-dir", type=Path, default=ROOT / "experiments/results/macro_eval" / "paced_eval")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--isolated-confirmed", action="store_true")
    return p


def main(argv=None, runner=None) -> int:
    args = build_parser().parse_args(argv)
    if args.pps <= 0:
        raise SystemExit("--pps must be > 0")
    total_s = float(args.warmup_s) + float(args.sustain_s) + float(args.recovery_s)
    if total_s > v4gen.MAX_TOTAL_DURATION_S:
        raise SystemExit(
            f"warmup_s+sustain_s+recovery_s={total_s:g}s exceeds probes.py 900s maximum"
        )
    if args.paired_shadow and args.v4_enforce:
        raise SystemExit("--paired-shadow and --v4-enforce cannot be combined")
    engines_to_run = [PAIRED_SHADOW_ENGINE] if args.paired_shadow else list(args.engines)
    for eng in engines_to_run:
        _engine_lapis_args(eng, v4_enforce=bool(args.v4_enforce))
    for reg in args.regimes:
        v4gen.validate_params(
            reg, pps=args.pps, peak_pps=args.peak_pps,
            warmup_s=args.warmup_s, sustain_s=args.sustain_s, recovery_s=args.recovery_s,
            l3_rate=args.l3_rate,
        )

    if not args.dry_run:
        if os.geteuid() == 0:
            raise SystemExit("Do NOT run as root; run as normal user with cached sudo (`sudo -v`).")
        if not args.isolated_confirmed:
            raise SystemExit("Refusing live run without --isolated-confirmed")

    cfg = lc.validate_cfg({
        "node1": env.get_env("LAPIS_NODE1_SSH", "node1"),
        "node3": env.get_env("LAPIS_NODE3_SSH", "node3"),
        "node1_iface": env.get_env("LAPIS_NODE1_IFACE", "ens21"),
        "outside": env.get_env("LAPIS_NODE2_OUTSIDE_IF", "ens18"),
        "inside": env.get_env("LAPIS_NODE2_INSIDE_IF", "ens20"),
        "dst_mac": env.get_env("LAPIS_NODE2_OUTSIDE_MAC", "bc:24:11:62:80:25"),
        "remote_dir": env.get_env("LAPIS_REMOTE_DIR", str(ROOT / "experiments" / "testbed" / "node1")),
        "lapis_obj": env.get_env("LAPIS_OBJ", str(ROOT / "build" / "lapis.bpf.o")),
        "lapis_run": env.get_env("LAPIS_RUN_BIN", str(ROOT / "build" / "lapis_run")),
        "node3_state": env.get_env("LAPIS_NODE3_STATE", "/run/lapis-node3.json"),
    })

    args.runs_dir.mkdir(parents=True, exist_ok=True)
    lock_path = args.runs_dir / ".v4_paced_eval.lock"
    with open(lock_path, "a") as lock_f:
        try:
            fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit(f"Another v4_paced_eval.py run holds {lock_path}")

        if runner is None:
            runner = lc.DryRunner() if args.dry_run else lc.Runner()

        manifest = {
            "campaign": args.runs_dir.name,
            "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "dry_run": bool(args.dry_run),
            "paired_shadow": bool(args.paired_shadow or engines_to_run == [PAIRED_SHADOW_ENGINE]),
            "v4_enforce": bool(args.v4_enforce),
            "resume": bool(args.resume),
            "engines": engines_to_run,
            "regimes": list(args.regimes),
            "pps": args.pps,
            "peak_pps": args.peak_pps,
            "warmup_s": args.warmup_s,
            "sustain_s": args.sustain_s,
            "recovery_s": args.recovery_s,
            "l3_rate": args.l3_rate,
            "repeats": args.repeats,
            "seed_base": args.seed_base,
        }
        save(args.runs_dir / "manifest.json", manifest)

        rows = []
        for rep in range(1, args.repeats + 1):
            seed = args.seed_base + rep - 1
            for reg in args.regimes:
                for eng in engines_to_run:
                    run_id = f"{reg}__{eng}__r{rep}"
                    run_dir = args.runs_dir / run_id
                    sum_path = run_dir / "summary.json"
                    row = None
                    if args.resume and sum_path.exists():
                        try:
                            cached = json.loads(sum_path.read_text())
                            expected_shadow = not bool(args.v4_enforce and eng in V4_ENGINE_CLI_MAP)
                            if (
                                cached.get("valid") is True
                                and cached.get("regime") == reg
                                and cached.get("engine") == eng
                                and int(cached.get("repeat", 0)) == rep
                                and bool(cached.get("shadow_first_mode", True)) == expected_shadow
                                and bool(cached.get("dry_run", False)) == bool(args.dry_run)
                            ):
                                row = cached
                                print(f"[resume] Skipping completed valid run: {run_id}", flush=True)
                        except (OSError, json.JSONDecodeError, ValueError):
                            row = None
                    if row is None:
                        if args.dry_run:
                            row = _run_dry_single(cfg, reg, eng, rep, seed, args, run_dir, runner)
                        else:
                            row = _run_live_single(cfg, reg, eng, rep, seed, args, run_dir, runner)
                    if eng == PAIRED_SHADOW_ENGINE:
                        rows.extend(extract_paired_rows_from_summary(row))
                    else:
                        rows.append(row)
                    # Incremental checkpoint of aggregate report
                    gates_cur = evaluate_v4_promotion_gates(rows)
                    agg_cur = aggregate_multi_repeat_stats(rows)
                    save(args.runs_dir / "comparison_report.json", {
                        "manifest": manifest, "runs": rows, "promotion_gates": gates_cur, "multi_repeat_stats": agg_cur,
                    })
                    (args.runs_dir / "comparison_report.md").write_text(
                        render_comparison_markdown(rows, gates_cur, agg_cur)
                    )

        gates = evaluate_v4_promotion_gates(rows)
        agg = aggregate_multi_repeat_stats(rows)
        report = {"manifest": manifest, "runs": rows, "promotion_gates": gates, "multi_repeat_stats": agg}
        save(args.runs_dir / "comparison_report.json", report)
        (args.runs_dir / "comparison_report.md").write_text(render_comparison_markdown(rows, gates, agg))
        print(json.dumps({
            "dry_run": bool(args.dry_run),
            "runs": len(rows),
            "valid_runs": sum(1 for r in rows if r.get("valid")),
            "promote_v4a_hst": gates["promote_v4a_hst"],
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())

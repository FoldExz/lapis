#!/usr/bin/env python3
"""LAPIS 0.x Layer 1 Comprehensive ML & Long-Term Stability Benchmark (6 Engines).

Evaluates all 6 in-kernel engines via compiled Host C (include/lapis/ml/macro_detector.h, bit-exact
0-mismatch verified against Linux 6.8 eBPF t_macro_step across 384,192 steps):
  0: LAPIS-R+  (Rule-Based baseline on 10 v4 features)
  1: v4-DT     (Supervised Decision Tree, trained on train+val only)
  2: v4-RF     (Supervised Random Forest, trained on train+val only)
  3: v4-MLP    (Supervised Q14 MLP, trained on train+val only)
  4: v4A-HST   (Unsupervised Online 4-D Shape HS-Trees)
  5: v4A-LODA  (Unsupervised Online 4-D Shape LODA)

Suites:
  1A. In-Distribution Holdout (seen attack strata, Precision/Recall/F1/FPR/ROC-AUC/PR-AUC/TTD)
  1B. Unseen Attack Strata (subtle_multi_feat_10g, pulsing_rt3, multi_dport_rt1) + Stress Audit
  1C. Cross-Scale Sweep (100 pps .. 10 Mpps, 6 orders of magnitude, zero retrain)
  1D. Bidirectional PCAP replay (captured traces and labeled synthetic fixtures, zero retrain)
  1E. Simulated Drift and Stability: permanent benign shift, ultra-slow boiling-frog,
      adversarial pre-attack shape-staging (strict gate vs auto-rebaseline ablation), and
      HST axis-aligned vs LODA oblique blind-spot probes.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import math
import pathlib
import random
import shutil
import statistics
import sys
import tempfile
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "macro"))
sys.path.insert(0, str(ROOT / "experiments" / "testbed" / "common"))

from workload_corpus import (  # type: ignore
    ATTACK_STRATA_BY_CLASS,
    BENIGN_STRATA,
    HELD_OUT_ATTACK_STRATA,
    PcapV3Extractor,
    STRATUM_CLASSES,
    build_split_episodes,
    discover_pcap_pairs,
    generate_episode,
)
from observation_spec import (  # type: ignore
    CLS_NAMES,
    C_ARP,
    C_DNS,
    C_ICMP,
    C_N,
    C_TCP,
    C_UDP,
    DEFAULT_FLOOR_PPS,
    L_NS,
    M_ATTACK,
    M_NORMAL,
    M_SUSPECT,
    V3Observation,
)
from verify_parity import (  # type: ignore
    CMacroClsState,
    CMacroObs,
    CanonicalHST,
    CanonicalLODA,
    CanonicalNorm,
    DEFAULT_GATE0_DIR,
    DETERMINISTIC_ENGINES,
    ONLINE_ML_ENGINES,
    SUPERVISED_ML_ENGINES,
    MACRO_ARP_MIN_FLOOR_PPS,
    MACRO_ENG_DT,
    MACRO_ENG_HST,
    MACRO_ENG_LODA,
    MACRO_ENG_MLP,
    MACRO_ENG_N,
    MACRO_ENG_NAMES,
    MACRO_ENG_RF,
    MACRO_ENG_R_PLUS,
    build_stress_episodes,
    compile_host_lib,
    fill_c_obs,
    get_stress_generator,
    load_gate0_modules,
    obs_dict_from_v3,
    macro_extract_shared10_int,
    macro_protocol_risk_score_int,
)

BENIGN_PCAP_SCENARIOS = {"control", "benign_crowd", "benign_imperfect", "benign_burst"}
PCAP_TARGET_CLASS = {
    "arp": C_ARP,
    "dns": C_DNS,
    "icmp": C_ICMP,
    "syn": C_TCP,
    "ack": C_TCP,
    "rst": C_TCP,
    "pulsing": C_TCP,
    "udp": C_UDP,
    "udpslow": C_UDP,
    "udpamp": C_UDP,
}


def step_host_c(
    lib: ctypes.CDLL,
    c_st: CMacroClsState,
    c_obs: CMacroObs,
    obs_d: Dict[str, Any],
    engine: int,
    reset: bool,
) -> Tuple[int, int, int, int]:
    """Run one bit-exact Host C macro_mode_step; return (mode, fused, r_score, a_score)."""
    if reset:
        lib.macro_host_reset(ctypes.byref(c_st))
    fill_c_obs(c_obs, obs_d)
    m = int(lib.macro_host_step(ctypes.byref(c_st), ctypes.byref(c_obs), engine))
    return m, int(c_st.diag.fused), int(c_st.diag.r_score), int(c_st.diag.a_score)


def compute_binary_metrics(
    y_true: List[int],
    modes: List[int],
    scores: List[int],
    ttd_sus: List[Optional[float]],
    ttd_atk: List[Optional[float]],
    *,
    attack_horizons: Optional[List[float]] = None,
) -> Dict[str, Any]:
    y = np.asarray(y_true, dtype=np.int64)
    m = np.asarray(modes, dtype=np.int64)
    s = np.asarray(scores, dtype=np.float64) / 1000.0
    p_atk = (m == M_ATTACK).astype(np.int64)
    p_sus = (m >= M_SUSPECT).astype(np.int64)

    ben = y == 0
    atk = y == 1
    has_ben = bool(ben.any())
    has_atk = bool(atk.any())
    fpr_atk = float(p_atk[ben].mean()) * 100.0 if has_ben else None
    fpr_sus = float(p_sus[ben].mean()) * 100.0 if has_ben else None
    prec_atk = float(precision_score(y, p_atk, zero_division=0)) * 100.0 if has_atk else None
    rec_atk = float(recall_score(y, p_atk, zero_division=0)) * 100.0 if has_atk else None
    f1_atk = float(f1_score(y, p_atk, zero_division=0)) * 100.0 if has_atk else None
    rec_sus = float(recall_score(y, p_sus, zero_division=0)) * 100.0 if has_atk else None
    f1_sus = float(f1_score(y, p_sus, zero_division=0)) * 100.0 if has_atk else None

    roc = float(roc_auc_score(y, s)) if (has_ben and has_atk) else None
    pr = float(average_precision_score(y, s)) if (has_ben and has_atk) else None

    det_sus = [v for v in ttd_sus if v is not None]
    det_atk = [v for v in ttd_atk if v is not None]
    n_atk_ep = len(ttd_atk)

    horizons = list(attack_horizons) if attack_horizons is not None else []
    ttd_sus_restricted = (
        round(statistics.mean(v if v is not None else h for v, h in zip(ttd_sus, horizons)), 2)
        if horizons and len(horizons) == len(ttd_sus)
        else None
    )
    ttd_atk_restricted = (
        round(statistics.mean(v if v is not None else h for v, h in zip(ttd_atk, horizons)), 2)
        if horizons and len(horizons) == len(ttd_atk)
        else None
    )
    det_sus_mean = round(statistics.mean(det_sus), 2) if det_sus else None
    det_atk_mean = round(statistics.mean(det_atk), 2) if det_atk else None

    return {
        "tp": int(np.count_nonzero(p_atk[atk])),
        "tn": int(np.count_nonzero(p_atk[ben] == 0)),
        "fp": int(np.count_nonzero(p_atk[ben])),
        "fn": int(np.count_nonzero(p_atk[atk] == 0)),
        "n_benign": int(ben.sum()),
        "n_attack": int(atk.sum()),
        "fpr_undefined_reason": None if has_ben else "empty_benign_denominator",
        "recall_undefined_reason": None if has_atk else "empty_attack_denominator",
        "precision_atk_pct": round(prec_atk, 3) if prec_atk is not None else None,
        "recall_atk_pct": round(rec_atk, 3) if rec_atk is not None else None,
        "f1_atk_pct": round(f1_atk, 3) if f1_atk is not None else None,
        "fpr_atk_pct": round(fpr_atk, 4) if fpr_atk is not None else None,
        "recall_ge_sus_pct": round(rec_sus, 3) if rec_sus is not None else None,
        "f1_ge_sus_pct": round(f1_sus, 3) if f1_sus is not None else None,
        "fpr_ge_sus_pct": round(fpr_sus, 4) if fpr_sus is not None else None,
        "roc_auc": round(roc, 5) if roc is not None else None,
        "pr_auc": round(pr, 5) if pr is not None else None,
        "attack_episodes": n_atk_ep,
        "ep_detected_sus_pct": round(100.0 * len(det_sus) / max(1, n_atk_ep), 2) if n_atk_ep else None,
        "ep_detected_atk_pct": round(100.0 * len(det_atk) / max(1, n_atk_ep), 2) if n_atk_ep else None,
        "ttd_sus_mean_s": det_sus_mean,
        "ttd_atk_mean_s": det_atk_mean,
        "ttd_sus_detected_only_mean_s": det_sus_mean,
        "ttd_atk_detected_only_mean_s": det_atk_mean,
        "ttd_sus_restricted_mean_s": ttd_sus_restricted,
        "ttd_atk_restricted_mean_s": ttd_atk_restricted,
        "ttd_undetected_sus_count": sum(1 for v in ttd_sus if v is None),
        "ttd_undetected_atk_count": sum(1 for v in ttd_atk if v is None),
        "ttd_horizon_mean_s": round(statistics.mean(horizons), 2) if horizons else None,
    }


def eval_episode_set(
    lib: ctypes.CDLL,
    episodes: List[List[Tuple[V3Observation, int, dict]]],
    *,
    scenario_filter: Optional[Any] = None,
) -> Dict[str, Dict[str, Any]]:
    c_st = CMacroClsState()
    c_obs = CMacroObs()
    out: Dict[str, Dict[str, Any]] = {}

    for eng in range(MACRO_ENG_N):
        y_all: List[int] = []
        m_all: List[int] = []
        s_all: List[int] = []
        holdoff: List[bool] = []
        ttd_sus: List[Optional[float]] = []
        ttd_atk: List[Optional[float]] = []
        attack_horizons: List[float] = []
        valid_eval = idle_eval = invalid_eval = 0
        by_sc: Dict[str, Dict[str, List[int]]] = defaultdict(lambda: {"y": [], "m": [], "s": []})

        for ep in episodes:
            ep_has_atk = any(lbl == 1 and meta.get("phase") == "eval" for _, lbl, meta in ep)
            ep_sc = next((meta.get("scenario", "unknown") for _, lbl, meta in ep if meta.get("phase") == "eval"), "unknown")
            if scenario_filter is not None and not scenario_filter(ep_sc, ep_has_atk):
                continue

            atk_elapsed_s = 0.0
            in_atk = False
            det_s: Optional[float] = None
            det_a: Optional[float] = None
            first = True
            for w_idx, (obs, lbl, meta) in enumerate(ep):
                od = obs_dict_from_v3(obs)
                m, fused, r_sc, a_sc = step_host_c(lib, c_st, c_obs, od, eng, first)
                first = False
                if meta.get("phase") == "eval":
                    if not obs.valid:
                        invalid_eval += 1
                    elif obs.off_pkts < 4:
                        idle_eval += 1
                    else:
                        valid_eval += 1
                    sc = meta.get("scenario", "unknown")
                    y_all.append(int(lbl))
                    m_all.append(m)
                    s_all.append(fused)
                    holdoff.append(bool(meta.get("is_hysteresis_holdoff")))
                    by_sc[sc]["y"].append(int(lbl))
                    by_sc[sc]["m"].append(m)
                    by_sc[sc]["s"].append(fused)
                    dt_s = float(obs.dt_ns) / 1e9 if getattr(obs, "dt_ns", 0) else 1.0
                    # B16: Measure TTD in continuous wall-clock time since attack onset (never pause on OFF windows).
                    if lbl == 1 and not in_atk:
                        in_atk = True
                        atk_elapsed_s = 0.0
                    if in_atk:
                        if lbl == 1:
                            if det_s is None and m >= M_SUSPECT:
                                det_s = atk_elapsed_s
                            if det_a is None and m == M_ATTACK:
                                det_a = atk_elapsed_s
                        atk_elapsed_s += dt_s
            if ep_has_atk:
                ttd_sus.append(det_s)
                ttd_atk.append(det_a)
                attack_horizons.append(atk_elapsed_s)

        summary = compute_binary_metrics(
            y_all, m_all, s_all, ttd_sus, ttd_atk, attack_horizons=attack_horizons,
        )
        summary["valid_eval_windows"] = valid_eval
        summary["idle_eval_windows"] = idle_eval
        summary["invalid_eval_windows"] = invalid_eval
        episode_benign = (np.asarray(y_all) == 0) & ~np.asarray(holdoff, dtype=bool)
        attacks = np.asarray(m_all) == M_ATTACK
        summary["window_strict_fpr_pct"] = summary["fpr_atk_pct"]
        summary["episode_hysteresis_fpr_pct"] = (
            round(float(attacks[episode_benign].mean()) * 100, 4) if episode_benign.any() else None
        )
        summary["hysteresis_holdoff_windows"] = sum(holdoff)
        per_sc = {}
        for sc, d in sorted(by_sc.items()):
            yy = np.asarray(d["y"])
            mm = np.asarray(d["m"])
            if (yy == 1).any():
                per_sc[sc] = {
                    "n": len(yy),
                    "atk_recall_pct": round(100.0 * float((mm[yy == 1] == M_ATTACK).mean()), 2),
                    "ge_sus_recall_pct": round(100.0 * float((mm[yy == 1] >= M_SUSPECT).mean()), 2),
                }
            else:
                per_sc[sc] = {
                    "n": len(yy),
                    "atk_fpr_pct": round(100.0 * float((mm == M_ATTACK).mean()), 3),
                    "ge_sus_fpr_pct": round(100.0 * float((mm >= M_SUSPECT).mean()), 3),
                }
        summary["per_scenario"] = per_sc
        out[MACRO_ENG_NAMES[eng]] = summary
    return out


def eval_stress_suite(lib: ctypes.CDLL, s_mod: Any) -> Dict[str, Dict[str, Any]]:
    stress_seqs = build_stress_episodes(s_mod)
    c_st = CMacroClsState()
    c_obs = CMacroObs()
    results: Dict[str, Dict[str, Any]] = {}
    for name, seq in stress_seqs.items():
        results[name] = {}
        for eng in range(MACRO_ENG_N):
            first = True
            mu0_base = None
            eval_modes = []
            eval_lbls = []
            first_sus = None
            first_atk = None
            for w_idx, (obs, lbl) in enumerate(seq):
                od = obs_dict_from_v3(obs)
                m, _f, _r, _a = step_host_c(lib, c_st, c_obs, od, eng, first)
                first = False
                if w_idx == 29:
                    mu0_base = int(c_st.norm.mu[0])
                if w_idx >= 30:
                    eval_modes.append(m)
                    eval_lbls.append(int(lbl))
                    if first_sus is None and m >= M_SUSPECT:
                        first_sus = w_idx - 30
                    if first_atk is None and m == M_ATTACK:
                        first_atk = w_idx - 30
            mu0_end = int(c_st.norm.mu[0])
            drift_x = round(2.0 ** ((mu0_end - (mu0_base or mu0_end)) / 1024.0), 2)
            n_ev = max(1, len(eval_modes))
            results[name][MACRO_ENG_NAMES[eng]] = {
                "atk_pct": round(100.0 * sum(1 for x in eval_modes if x == M_ATTACK) / n_ev, 2),
                "ge_sus_pct": round(100.0 * sum(1 for x in eval_modes if x >= M_SUSPECT) / n_ev, 2),
                "first_sus_s": first_sus,
                "first_atk_s": first_atk,
                "mu0_drift_x": drift_x,
            }
    return results


def eval_cross_scale_suite(lib: ctypes.CDLL) -> Dict[str, Dict[str, Any]]:
    """Explicit 6-decade cross-scale sweep: 100 pps .. 10 Mpps (zero retrain)."""
    scales = (100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000)
    out: Dict[str, Dict[str, Any]] = {}
    for rate in scales:
        rng = random.Random(90000 + rate)
        eps: List[List[Tuple[V3Observation, int, dict]]] = []
        ep_id = 0
        for workload in BENIGN_STRATA:
            for cls in STRATUM_CLASSES[workload]:
                ep_id += 1
                floor_p = max(10, min(rate // 3, DEFAULT_FLOOR_PPS[cls] * max(1, rate // 10_000)))
                l3_r = max(floor_p * 2, int(round(rate * rng.uniform(0.8, 2.0))))
                eps.append(generate_episode(
                    seed=950000 + (rate // 100) * 17 + ep_id,
                    cls=cls, workload=workload, base_pps=rate,
                    l3_rate=l3_r, floor_pps=floor_p,
                    attack_type=None, n_warmup=15, n_eval=15,
                ))
                for atk in ATTACK_STRATA_BY_CLASS[cls][:2]:
                    ep_id += 1
                    eps.append(generate_episode(
                        seed=960000 + (rate // 100) * 17 + ep_id,
                        cls=cls, workload=workload, base_pps=rate,
                        l3_rate=l3_r, floor_pps=floor_p,
                        attack_type=atk, n_warmup=15, n_eval=15,
                    ))
        res = eval_episode_set(lib, eps)
        out[f"{rate}_pps"] = {
            eng: {
                "fpr_atk_pct": d["fpr_atk_pct"],
                "recall_atk_pct": d["recall_atk_pct"],
                "f1_atk_pct": d["f1_atk_pct"],
                "roc_auc": d["roc_auc"],
                "pr_auc": d["pr_auc"],
                "ttd_atk_mean_s": d["ttd_atk_mean_s"],
            }
            for eng, d in res.items()
        }
    return out


def _load_ood_pcap_manifest(manifest_path: pathlib.Path) -> List[Tuple[str, str, Optional[bool], Optional[int], List[Any]]]:
    """Load external bidirectional OOD PCAP pairs from a JSON manifest (supports v2/custom testbed IPs)."""
    doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_dir = manifest_path.parent
    default_tb = dict(doc.get("testbed") or {})
    cls_by_name = {}
    for idx, name in enumerate(CLS_NAMES):
        low = name.lower()
        cls_by_name[low] = idx
        if low.startswith("c_"):
            cls_by_name[low[2:]] = idx
    loaded = []
    for idx, entry in enumerate(doc.get("captures") or []):
        sc = str(entry.get("scenario") or f"ood_{idx}")
        origin = str(entry.get("origin") or "external_ood_manifest")
        ing = pathlib.Path(entry["ingress"])
        egr = pathlib.Path(entry["egress"])
        if not ing.is_absolute():
            ing = (base_dir / ing).resolve()
        if not egr.is_absolute():
            egr = (base_dir / egr).resolve()
        if not ing.is_file() or not egr.is_file():
            raise RuntimeError(f"OOD manifest entry {sc!r} missing bidirectional PCAP pair ({ing}, {egr})")
        tb = dict(default_tb)
        tb.update(entry.get("testbed") or {})
        if "allow_prefixes" in tb and isinstance(tb["allow_prefixes"], list):
            tb["allow_prefixes"] = tuple(tb["allow_prefixes"])
        lbl = entry.get("label")
        if lbl is None:
            explicit_benign = None
        else:
            lbl_norm = str(lbl).strip().lower()
            if lbl_norm not in ("benign", "attack"):
                raise ValueError(f"OOD manifest entry {sc!r} has invalid label {lbl!r} (expected 'benign' or 'attack')")
            explicit_benign = lbl_norm == "benign"
        tcls_raw = entry.get("target_class")
        if tcls_raw is None:
            explicit_tcls = None
        elif isinstance(tcls_raw, int) and not isinstance(tcls_raw, bool) and 0 <= tcls_raw < C_N:
            explicit_tcls = tcls_raw
        elif isinstance(tcls_raw, str) and tcls_raw.strip().lower() in cls_by_name:
            explicit_tcls = cls_by_name[tcls_raw.strip().lower()]
        else:
            raise ValueError(f"OOD manifest entry {sc!r} has invalid target_class {tcls_raw!r}")
        wins = PcapV3Extractor(**tb).replay_timed_pair(ing, egr)
        loaded.append((sc, origin, explicit_benign, explicit_tcls, wins))
    if not any(w for *_, w in loaded):
        raise RuntimeError(f"No complete bidirectional PCAP windows in {manifest_path}")
    return loaded


def eval_real_pcap_suite(
    lib: ctypes.CDLL,
    directory: pathlib.Path,
    allow_no_pcap: bool = False,
    ood_manifest: Optional[pathlib.Path] = None,
) -> Dict[str, Any]:
    """Replay paired PCAPs with the frozen model and report trace provenance."""
    cls_by_name = {}
    for idx, name in enumerate(CLS_NAMES):
        low = name.lower()
        cls_by_name[low] = idx
        if low.startswith("c_"):
            cls_by_name[low[2:]] = idx
    if ood_manifest is not None:
        pcap_windows = [
            (sc, origin, explicit_benign, ({explicit_tcls} if explicit_tcls is not None else None), None, wins)
            for sc, origin, explicit_benign, explicit_tcls, wins in _load_ood_pcap_manifest(ood_manifest)
        ]
    else:
        pcap_windows = []
        for sc, origin, ingress, egress in discover_pcap_pairs(directory, allow_no_pcap):
            active_wins: Optional[set[int]] = None
            explicit_tcls_set: Optional[set[int]] = None
            fix_meta_path = ingress.parents[1] / "fixture.json"
            if fix_meta_path.is_file():
                try:
                    fix_meta = json.loads(fix_meta_path.read_text(encoding="utf-8"))
                    if isinstance(fix_meta.get("active_windows"), list):
                        active_wins = {int(w) for w in fix_meta["active_windows"]}
                    if isinstance(fix_meta.get("target_classes"), list) and fix_meta["target_classes"]:
                        parsed_tcls = {
                            cls_by_name[str(c).strip().lower()]
                            for c in fix_meta["target_classes"]
                            if str(c).strip().lower() in cls_by_name
                        }
                        if parsed_tcls:
                            explicit_tcls_set = parsed_tcls
                except (OSError, ValueError, TypeError):
                    pass
            pcap_windows.append((
                sc, origin, None, explicit_tcls_set, active_wins,
                PcapV3Extractor().replay_timed_pair(ingress, egress),
            ))
        if not any(wins for *_, wins in pcap_windows) and not allow_no_pcap:
            raise RuntimeError(f"No complete PCAP windows in {directory}")

    c_st = CMacroClsState()
    c_obs = CMacroObs()
    per_engine: Dict[str, Any] = {}

    for eng in range(MACRO_ENG_N):
        ename = MACRO_ENG_NAMES[eng]
        ben_w = ben_fp_atk = ben_fp_sus = 0
        atk_tp = atk_fn = 0
        ben_idle_alert_atk = 0
        invalid_skipped = idle_skipped = 0
        atk_scenarios_total = atk_scenarios_det_atk = atk_scenarios_det_sus = 0
        atk_scenarios_unmapped_target = 0
        sc_details: Dict[str, Any] = {}

        for sc, origin, explicit_benign, explicit_tcls_set, active_wins, wins in pcap_windows:
            is_benign = (
                explicit_benign if explicit_benign is not None
                else (sc in BENIGN_PCAP_SCENARIOS or sc.startswith("benign") or sc == "control")
            )
            target_cls_set = explicit_tcls_set
            if target_cls_set is None:
                for k_prefix, cid in PCAP_TARGET_CLASS.items():
                    if sc.startswith(k_prefix):
                        target_cls_set = {cid}
                        break

            per_cls_max: Dict[str, int] = {}
            per_cls_pos_max: Dict[str, int] = {}
            per_cls_atk_cnt: Dict[str, int] = {}
            per_cls_sus_cnt: Dict[str, int] = {}
            per_cls_total: Dict[str, int] = {}
            first_atk_t: Optional[int] = None
            first_sus_t: Optional[int] = None

            for cls in range(C_N):
                first = True
                max_m = 0
                pos_max_m = 0
                atk_c = sus_c = tot_c = 0
                for w_idx, (_s, _e, classes) in enumerate(wins):
                    obs = classes.get(cls)
                    if obs is None:
                        continue
                    od = obs_dict_from_v3(obs)
                    m, _f, _r, _a = step_host_c(lib, c_st, c_obs, od, eng, first)
                    first = False
                    if not obs.valid:
                        invalid_skipped += 1
                        continue
                    is_pos_win = (
                        (not is_benign)
                        and (target_cls_set is None or cls in target_cls_set)
                        and (active_wins is None or w_idx in active_wins)
                    )
                    if obs.off_pkts < 4:
                        idle_skipped += 1
                        if not is_pos_win and m == M_ATTACK:
                            ben_idle_alert_atk += 1
                        continue
                    tot_c += 1
                    if m > max_m:
                        max_m = m
                    if is_pos_win and m > pos_max_m:
                        pos_max_m = m
                    if is_pos_win and m == M_ATTACK:
                        atk_c += 1
                        if first_atk_t is None or w_idx < first_atk_t:
                            first_atk_t = w_idx
                    elif m == M_ATTACK:
                        atk_c += 1
                    if is_pos_win and m >= M_SUSPECT:
                        sus_c += 1
                        if first_sus_t is None or w_idx < first_sus_t:
                            first_sus_t = w_idx
                    elif m >= M_SUSPECT:
                        sus_c += 1
                    if not is_pos_win:
                        if is_benign or active_wins is not None:
                            ben_w += 1
                            if m == M_ATTACK:
                                ben_fp_atk += 1
                            if m >= M_SUSPECT:
                                ben_fp_sus += 1
                    else:
                        if m == M_ATTACK:
                            atk_tp += 1
                        else:
                            atk_fn += 1
                if tot_c > 0:
                    cname = CLS_NAMES[cls]
                    per_cls_max[cname] = max_m
                    per_cls_pos_max[cname] = pos_max_m
                    per_cls_atk_cnt[cname] = atk_c
                    per_cls_sus_cnt[cname] = sus_c
                    per_cls_total[cname] = tot_c

            if not is_benign:
                atk_scenarios_total += 1
                if target_cls_set is None:
                    atk_scenarios_unmapped_target += 1
                tgt_max = (
                    max((per_cls_pos_max.get(CLS_NAMES[c], 0) for c in target_cls_set), default=0)
                    if target_cls_set is not None else max(per_cls_pos_max.values(), default=0)
                )
                if tgt_max == M_ATTACK:
                    atk_scenarios_det_atk += 1
                if tgt_max >= M_SUSPECT:
                    atk_scenarios_det_sus += 1

            sc_details[sc] = {
                "trace_origin": origin,
                "is_benign": is_benign,
                "target_class": (
                    CLS_NAMES[next(iter(target_cls_set))]
                    if target_cls_set and len(target_cls_set) == 1
                    else (sorted(CLS_NAMES[c] for c in target_cls_set) if target_cls_set else None)
                ),
                "detection_basis": "target_class" if target_cls_set is not None else "any_class_unmapped",
                "max_mode_by_cls": per_cls_max,
                "atk_windows_by_cls": per_cls_atk_cnt,
                "ge_sus_windows_by_cls": per_cls_sus_cnt,
                "total_windows_by_cls": per_cls_total,
                "target_first_sus_w": first_sus_t,
                "target_first_atk_w": first_atk_t,
            }

        per_engine[ename] = {
            "tp": atk_tp,
            "tn": ben_w - ben_fp_atk,
            "fp": ben_fp_atk,
            "fn": atk_fn,
            "benign_windows": ben_w,
            "benign_atk_fp": ben_fp_atk,
            "benign_atk_fpr_pct": round(100.0 * ben_fp_atk / ben_w, 3) if ben_w > 0 else None,
            "benign_ge_sus_fp": ben_fp_sus,
            "benign_ge_sus_fpr_pct": round(100.0 * ben_fp_sus / ben_w, 3) if ben_w > 0 else None,
            "benign_fpr_undefined_reason": None if ben_w > 0 else "empty_benign_denominator",
            "benign_idle_held_atk_windows": ben_idle_alert_atk,
            "invalid_windows_excluded": invalid_skipped,
            "idle_windows_excluded": idle_skipped,
            "attack_scenarios_total": atk_scenarios_total,
            "attack_scenarios_unmapped_target": atk_scenarios_unmapped_target,
            "attack_scenarios_det_atk": atk_scenarios_det_atk,
            "attack_scenarios_det_ge_sus": atk_scenarios_det_sus,
            "scenarios": sc_details,
        }
    return per_engine


def run_adaptation_ablation(
    seq: List[V3Observation],
    *,
    use_loda: bool,
    auto_rebaseline_w: Optional[int],
) -> Dict[str, Any]:
    """Drive strict-gate vs auto-rebaseline ablation through shared CanonicalV4Controller (S17)."""
    from ml.pipelines.macro.verify_parity import CanonicalMacroController, MACRO_ENG_HST, MACRO_ENG_LODA

    ctrl = CanonicalMacroController(
        engine=MACRO_ENG_LODA if use_loda else MACRO_ENG_HST,
        auto_rebaseline_w=auto_rebaseline_w,
    )
    modes: List[int] = []
    abstained_cnt = 0
    for obs in seq:
        od = obs_dict_from_v3(obs)
        m = ctrl.step(od)
        modes.append(m)
        abstained_cnt += int(ctrl.abstained)
    n = len(modes)
    tail_n = min(60, n)
    return {
        "n_windows": n,
        "abstained_windows": abstained_cnt,
        "final_mode": ctrl.mode,
        "final_cusum": ctrl.cusum,
        "atk_pct": round(100.0 * sum(1 for x in modes if x == M_ATTACK) / n, 2) if n else None,
        "ge_sus_pct": round(100.0 * sum(1 for x in modes if x >= M_SUSPECT) / n, 2) if n else None,
        "final_60s_sus_pct": (
            round(100.0 * sum(1 for x in modes[-tail_n:] if x >= M_SUSPECT) / tail_n, 2)
            if tail_n > 0 else None
        ),
        "first_sus_after_410": next((i - 410 for i, x in enumerate(modes[410:], 410) if x >= M_SUSPECT), None) if n > 410 else None,
        "first_atk_after_410": next((i - 410 for i, x in enumerate(modes[410:], 410) if x == M_ATTACK), None) if n > 410 else None,
    }


def eval_long_term_stability_suite(lib: ctypes.CDLL, s_mod: Any) -> Dict[str, Any]:
    """Suite 1E: Long-term 1-10 year stability, poisoning, auto-rebaseline ablation, and blind spots."""
    gen = get_stress_generator(s_mod)
    c_st = CMacroClsState()
    c_obs = CMacroObs()
    out: Dict[str, Any] = {}

    # 1. Permanent Benign Shift (30s warmup + 3600s = 1h permanent migration to backup/video profile)
    perm_seq = [gen.make_tcp(3000, 0.0, sz_profile="api", top8_frac=0.10, l3_rate=15000) for _ in range(30)]
    perm_seq += [gen.make_tcp(4500, 0.0, sz_profile="backup", top8_frac=0.65, l3_rate=15000) for _ in range(3600)]
    perm_res = {}
    for eng in range(MACRO_ENG_N):
        first = True
        atk_c = sus_c = 0
        last_60_sus = 0
        for i, obs in enumerate(perm_seq):
            m, _f, _r, _a = step_host_c(lib, c_st, c_obs, obs_dict_from_v3(obs), eng, first)
            first = False
            if i >= 30:
                if m == M_ATTACK:
                    atk_c += 1
                if m >= M_SUSPECT:
                    sus_c += 1
                if i >= 3630 - 60 and m >= M_SUSPECT:
                    last_60_sus += 1
        perm_res[MACRO_ENG_NAMES[eng]] = {
            "post_shift_atk_pct": round(100.0 * atk_c / 3600.0, 3),
            "post_shift_ge_sus_pct": round(100.0 * sus_c / 3600.0, 2),
            "locked_at_1h": last_60_sus >= 55,
        }
    out["1_permanent_benign_shift_3600s"] = perm_res

    # 2. Ultra-Slow Boiling-Frog Poisoning (+0.1%/s verified UDP over 1800s)
    bf_seq = [gen.make_udp(1000, 0.0, l3_rate=4000) for _ in range(60)]
    rate = 1000.0
    for w in range(1800):
        rate = min(8000.0, rate * 1.0012)  # +0.12%/s ultra-slow
        frac = max(0.0, (rate - 1000.0) / rate)
        bf_seq.append(gen.make_udp(int(rate), frac, l3_rate=4000))
    bf_res = {}
    for eng in range(MACRO_ENG_N):
        first = True
        mu0_base = None
        f_sus = f_atk = None
        for i, obs in enumerate(bf_seq):
            m, _f, _r, _a = step_host_c(lib, c_st, c_obs, obs_dict_from_v3(obs), eng, first)
            first = False
            if i == 59:
                mu0_base = int(c_st.norm.mu[0])
            if i >= 60:
                if f_sus is None and m >= M_SUSPECT:
                    f_sus = i - 60
                if f_atk is None and m == M_ATTACK:
                    f_atk = i - 60
        mu0_end = int(c_st.norm.mu[0])
        bf_res[MACRO_ENG_NAMES[eng]] = {
            "first_sus_s": f_sus,
            "first_atk_s": f_atk,
            "mu0_drift_x": round(2.0 ** ((mu0_end - (mu0_base or mu0_end)) / 1024.0), 2),
        }
    out["2_ultra_slow_verified_udp_1800s"] = bf_res

    # 3. Auto-Rebaseline Ablation: Strict Poison-Safe Gate vs Damped Auto-Rebaseline (W_shift=300s)
    #    Shared CanonicalMacroController validity/idle/scoring path (S17).
    # Adversarial Pre-Attack Shape Staging:
    # 60s normal UDP (1000 pps, small) -> 350s shape-staging (1500 pps < l3_rate=4000, flood packet size, r_score=0)
    # -> 150s verified UDP flood ramp (1500 -> 6000 pps, same flood packet size!)
    staging_seq = [gen.make_udp(1000, 0.0, l3_rate=4000) for _ in range(60)]
    staging_seq += [gen.make_udp(1500, 0.50, l3_rate=4000) for _ in range(350)]
    r_st = 1500.0
    for _ in range(150):
        r_st = min(7000.0, r_st * 1.015)
        staging_seq.append(gen.make_udp(int(r_st), 0.75, l3_rate=4000))

    ablation = {}
    for name, is_loda in (("v4A-HST", False), ("v4A-LODA", True)):
        ablation[name] = {
            "permanent_shift_strict_gate": run_adaptation_ablation(perm_seq[:930], use_loda=is_loda, auto_rebaseline_w=None),
            "permanent_shift_auto_rebaseline_300s": run_adaptation_ablation(perm_seq[:930], use_loda=is_loda, auto_rebaseline_w=300),
            "adversarial_staging_strict_gate": run_adaptation_ablation(staging_seq, use_loda=is_loda, auto_rebaseline_w=None),
            "adversarial_staging_auto_rebaseline_300s": run_adaptation_ablation(staging_seq, use_loda=is_loda, auto_rebaseline_w=300),
        }
    out["3_stability_plasticity_ablation"] = ablation

    # 4. Partition / Projection Blind-Spot Probe (HST axis-aligned vs LODA oblique)
    # Warm up on normal 4-D shape near (0, 0, 0, 0), then probe oblique low-amplitude shifts
    hst = CanonicalHST()
    loda = CanonicalLODA()
    rng = random.Random(77)
    for _ in range(64):
        v = [rng.randint(0, 800), rng.randint(0, 800), rng.randint(0, 400), rng.randint(0, 800)]
        hst.update(v)
        loda.update(v)
    probes = {
        "benign_in_dist": [400, 400, 200, 400],
        "mild_single_axis_open_1800": [1800, 300, 100, 300],
        "mild_oblique_2d_1400_1400": [1400, 1400, 100, 200],
        "mild_oblique_4d_1300_all": [1300, 1300, 1300, 1300],
        "strong_single_axis_sz_4000": [200, 200, 4000, 200],
        "anti_corr_oblique_2400_0": [2400, 0, 0, 2400],
    }
    out["4_partition_blind_spot_probes"] = {
        pname: {"v4A-HST_a_score": hst.score(vec), "v4A-LODA_a_score": loda.score(vec)}
        for pname, vec in probes.items()
    }
    return out


def _fmt_opt(val: Any, spec: str) -> str:
    return format(val, spec) if val is not None else "N/A"


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "# LAPIS 0.x Layer 1 Evaluation Report (6 Engines, Apples-to-Apples)",
        "",
        "All six engines evaluated with the production C controller (`include/lapis/ml/macro_detector.h`).",
        "",
        "## Suite 1A: In-Distribution Holdout (Seen Attack Families)",
        "",
        "| Engine | Prec% | Recall% | F1% | FPR (ATK)% | FPR (>=SUS)% | ROC-AUC | PR-AUC | TTD_SUS (s) | TTD_ATK (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for eng in MACRO_ENG_NAMES:
        d = report["suite_1a_in_dist"][eng]
        lines.append(
            f"| {eng} | {_fmt_opt(d['precision_atk_pct'], '.2f')} | {_fmt_opt(d['recall_atk_pct'], '.2f')} | {_fmt_opt(d['f1_atk_pct'], '.2f')} | "
            f"{_fmt_opt(d['fpr_atk_pct'], '.4f')} | {_fmt_opt(d['fpr_ge_sus_pct'], '.3f')} | {d['roc_auc']} | {d['pr_auc']} | "
            f"{d['ttd_sus_mean_s']} | {d['ttd_atk_mean_s']} |"
        )

    lines += [
        "",
        "## Suite 1B: Unseen Attack Strata (`subtle_multi_feat_10g`, `pulsing_rt3`, `multi_dport_rt1`)",
        "",
        "| Engine | Prec% | Recall% | F1% | FPR (ATK)% | ROC-AUC | PR-AUC | TTD_SUS (s) | TTD_ATK (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for eng in MACRO_ENG_NAMES:
        d = report["suite_1b_unseen_attacks"][eng]
        lines.append(
            f"| {eng} | {_fmt_opt(d['precision_atk_pct'], '.2f')} | {_fmt_opt(d['recall_atk_pct'], '.2f')} | {_fmt_opt(d['f1_atk_pct'], '.2f')} | "
            f"{_fmt_opt(d['fpr_atk_pct'], '.4f')} | {d['roc_auc']} | {d['pr_auc']} | "
            f"{d['ttd_sus_mean_s']} | {d['ttd_atk_mean_s']} |"
        )

    lines += [
        "",
        "## Suite 1D: Bidirectional PCAP Replay Without Retraining",
        "",
        "| Engine | Benign Windows | Benign ATK FP | Benign ATK FPR% | Benign >=SUS FPR% | Attack Scenarios Det (ATK) | Attack Scenarios Det (>=SUS) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for eng in MACRO_ENG_NAMES:
        d = report["suite_1d_real_pcaps"][eng]
        lines.append(
            f"| {eng} | {d['benign_windows']} | {d['benign_atk_fp']} | {_fmt_opt(d['benign_atk_fpr_pct'], '.3f')} | "
            f"{_fmt_opt(d['benign_ge_sus_fpr_pct'], '.3f')} | {d['attack_scenarios_det_atk']}/{d['attack_scenarios_total']} | "
            f"{d['attack_scenarios_det_ge_sus']}/{d['attack_scenarios_total']} |"
        )

    lines += [
        "",
        "## Suite 1E: Simulated Drift and Stability",
        "",
        "### Permanent Benign Shift (3,600s) & Ultra-Slow Verified UDP (1,800s)",
        "",
        "| Engine | PermShift ATK% | PermShift >=SUS% | Locked @ 1h? | UltraSlow 1st_SUS (s) | UltraSlow 1st_ATK (s) | Drift |",
        "|---|---:|---:|:---:|---:|---:|---:|",
    ]
    p1 = report["suite_1e_long_term"]["1_permanent_benign_shift_3600s"]
    p2 = report["suite_1e_long_term"]["2_ultra_slow_verified_udp_1800s"]
    for eng in MACRO_ENG_NAMES:
        lines.append(
            f"| {eng} | {p1[eng]['post_shift_atk_pct']:.3f} | {p1[eng]['post_shift_ge_sus_pct']:.2f} | "
            f"{p1[eng]['locked_at_1h']} | {p2[eng]['first_sus_s']} | {p2[eng]['first_atk_s']} | {p2[eng]['mu0_drift_x']}x |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=pathlib.Path, default=ROOT / "experiments" / "results" / "macro_eval" / "layer1_6engines")
    ap.add_argument("--gate0-dir", type=pathlib.Path, default=DEFAULT_GATE0_DIR)
    ap.add_argument("--pcap-dir", type=pathlib.Path, default=ROOT / "experiments/results/pcap_calibration_fixtures")
    ap.add_argument("--ood-pcap-manifest", type=pathlib.Path, default=None)
    ap.add_argument("--allow-no-pcap", action="store_true")
    args = ap.parse_args()

    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="lapis_macro_layer1_"))
    try:
        lib = compile_host_lib(tmp_root)
        _g_mod, s_mod = load_gate0_modules(args.gate0_dir)
        stress_source = "legacy_gate0" if s_mod is not None else "builtin_synthetic"
        holdout_eps = build_split_episodes("holdout", seed_base=3003)

        print("[Layer1] Running Suite 1A (In-Distribution Holdout)...")
        s1a = eval_episode_set(lib, holdout_eps, scenario_filter=lambda sc, is_atk: (not is_atk) or (sc not in HELD_OUT_ATTACK_STRATA))

        print(f"[Layer1] Running Suite 1B (Unseen Attacks + Stress Audit [{stress_source}])...")
        s1b_unseen = eval_episode_set(lib, holdout_eps, scenario_filter=lambda sc, is_atk: (not is_atk) or (sc in HELD_OUT_ATTACK_STRATA))
        s1b_stress = eval_stress_suite(lib, s_mod)

        print("[Layer1] Running Suite 1C (Cross-Scale 100 pps .. 10 Mpps)...")
        s1c = eval_cross_scale_suite(lib)

        print("[Layer1] Running Suite 1D (PCAP Replay, Zero Retrain)...")
        s1d = eval_real_pcap_suite(lib, args.pcap_dir, args.allow_no_pcap, args.ood_pcap_manifest)

        print(f"[Layer1] Running Suite 1E (Simulated Drift & Stability [{stress_source}])...")
        s1e = eval_long_term_stability_suite(lib, s_mod)

        report = {
            "metadata": {
                "stress_generator": stress_source,
                "engine_tracks": {
                    "deterministic": list(DETERMINISTIC_ENGINES),
                    "adaptive_inline_ml": list(ONLINE_ML_ENGINES),
                    "supervised_ml_reference": list(SUPERVISED_ML_ENGINES),
                },
            },
            "suite_1a_in_dist": s1a,
            "suite_1b_unseen_attacks": s1b_unseen,
            "suite_1b_stress_audit": s1b_stress,
            "suite_1c_cross_scale": s1c,
            "suite_1d_real_pcaps": s1d,
            "suite_1e_long_term": s1e,
        }
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "metrics.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        md = render_markdown(report)
        (args.out_dir / "report.md").write_text(md, encoding="utf-8")
        print(md)
        print(f"[Layer1] Saved to {args.out_dir}")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())


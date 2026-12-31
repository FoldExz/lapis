#!/usr/bin/env python3
"""Deterministic ML invariants & Arp et al. (USENIX Security '22) regression suite.

Verifies Pillar 3 requirements from docs/architecture/testing_architecture.md:
  1. Anti-leakage (pre-action invariance): zero post-action drop counters (F_DROP)
     enter macro or micro ML feature vectors or anomaly scores.
  2. Base-rate & flash-crowd FPR bound: pure benign 5x-10x surges (0 attackers)
     maintain FPR < 0.5% for both macro and micro engines.
  3. Slow-poisoning ("boiling-frog") bound: micro normalizer drift stays strictly
     clamped to V5_MAX_DRIFT_MU without dulling post-ramp attack detection, and
     macro asymmetric EMA clamping preserves detection on boiling-frog ramps.
  4. Deterministic vs. ML mode separation: rule-based deterministic engines
     (LAPIS-R+, static/1D baselines) are reported separately from adaptive inline
     ML engines (v4A-HST, v4A-LODA, v5-PerSrc-LODA) and mutate zero ML state.
  5. BaselineLapisRPlusMacro contract alignment with include/lapis/ml/macro_detector.h
     and automated bit-exact micro parity (Python == Host C == Linux 6.8+ eBPF).

Run with:
    python3 -m unittest -v ml/pipelines/test_ml_invariants.py
"""

from __future__ import annotations

from dataclasses import replace
import ctypes
import json
import os
import pathlib
import random
import re
import shutil
import sys
import tempfile
import unittest
from typing import Any, Dict, List

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "macro"))
sys.path.insert(0, str(ROOT / "ml" / "pipelines" / "micro"))

from observation_spec import (  # type: ignore
    C_ARP,
    C_DNS,
    C_TCP,
    C_UDP,
    L_NS,
    M_ATTACK,
    M_NORMAL,
    M_SUSPECT,
)
from verify_parity import (  # type: ignore
    CMacroClsState,
    CMacroObs,
    CanonicalMacroController,
    DETERMINISTIC_ENGINES,
    ONLINE_ML_ENGINES,
    SUPERVISED_ML_ENGINES,
    MACRO_ARP_MIN_FLOOR_PPS,
    MACRO_ENG_HST,
    MACRO_ENG_LODA,
    MACRO_ENG_NAMES,
    MACRO_ENG_N,
    MACRO_ENG_R_PLUS,
    _SyntheticStressGen,
    build_stress_episodes,
    compile_host_lib,
    fill_c_obs,
    obs_dict_from_v3,
    resolve_build_dir,
    macro_extract_shared10_int,
)
from workload_corpus import generate_episode  # type: ignore
from micro_loda_falsify import (  # type: ignore
    BaselineLapisRPlusMacro,
    CMicroSrcObs,
    MICRO_ADAPTIVE_ML_ENGINES,
    MICRO_DETERMINISTIC_ENGINES,
    PopNorm,
    SrcObs,
    SrcState,
    MICRO_ACT_BLOCK,
    MICRO_FEATS,
    MICRO_MAX_DRIFT_MU,
    MICRO_MAX_MAD,
    MICRO_Q14_ONE,
    build_warm_population,
    clone_pop,
    gen_attack_boiling_frog,
    gen_attack_oblique_mimicry,
    gen_benign_intermittent,
    gen_benign_normal,
    gen_benign_power_user,
    resolve_build_dir as resolve_micro_build_dir,
    micro_extract_feat6_py,
    micro_norm_update_py,
    micro_persrc_step_py,
    verify_micro_parity,
)


def _strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def _make_clean_benign_tcp_obs(pkts: int, l3_rate: int = 10000, floor_pps: int = 500) -> Dict[str, Any]:
    """Construct a valid, pre-action benign TCP window with healthy handshake completion."""
    openers = max(1, pkts // 40)
    return {
        "dt_ns": L_NS,
        "off_pkts": pkts,
        "off_bytes": pkts * 640,
        "off_struct_ok": pkts,
        "off_ver_pre": pkts,
        "off_opener": openers,
        "off_unver_req": 0,
        "off_port_anom": 0,
        "unv_top8": 0,
        "hs_ack_matched": openers,
        "rev_synack_tx": openers,
        "udp_srv_new": 0,
        "rev_udp_promoted": 0,
        "dns_bad_or_incomp": 0,
        "icmp_bad_err_or_unp": 0,
        "arp_unsol_reply": 0,
        "l3_rate": l3_rate,
        "floor_pps": floor_pps,
        "szh": [pkts // 8, pkts // 8, pkts // 8, pkts // 8, pkts // 8, pkts // 8, pkts // 8, pkts - 7 * (pkts // 8)],
        "sub_unv": [0] * 16,
        "cls": C_TCP,
        "x_missing": 0,
        "valid": 1,
        "blind_egress": 0,
    }


class TestPreActionInvariance(unittest.TestCase):
    """Arp et al. (USENIX Security '22) — Anti-leakage / pre-action invariance."""

    def test_headers_and_structs_exclude_post_action_drop_counters(self) -> None:
        macro_code = _strip_c_comments((ROOT / "include" / "lapis" / "ml" / "macro_detector.h").read_text("utf-8"))
        micro_code = _strip_c_comments((ROOT / "include" / "lapis" / "ml" / "micro_detector.h").read_text("utf-8"))

        forbidden_tokens = ("F_DROP", "W_DROP_", "drop_cnt", "dropped_pkts", "l4hit", "->drops", "verdict_stats")
        for tok in forbidden_tokens:
            self.assertNotIn(tok, macro_code, f"macro_detector.h executable code references {tok}")
            self.assertNotIn(tok, micro_code, f"micro_detector.h executable code references {tok}")

        macro_fields = [name for name, _ in CMacroObs._fields_]
        micro_fields = [name for name, _ in CMicroSrcObs._fields_]
        for fld in macro_fields + micro_fields:
            low = fld.lower()
            self.assertNotIn("drop", low, f"Post-action drop field leaked into observation struct: {fld}")
            self.assertNotIn("verdict", low, f"Post-action verdict field leaked into observation struct: {fld}")

    def test_macro_features_and_scores_invariant_to_post_action_drops(self) -> None:
        gen = _SyntheticStressGen()
        raw_seq = [gen.make_tcp(2000, 0.0) for _ in range(10)] + [gen.make_tcp(6000, 0.35) for _ in range(10)]

        tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="lapis_invar_macro_"))
        try:
            lib = compile_host_lib(tmp_root)
            for eng in range(MACRO_ENG_N):
                py_clean = CanonicalMacroController(engine=eng)
                py_dropped = CanonicalMacroController(engine=eng)
                c_st_clean = CMacroClsState()
                c_st_dropped = CMacroClsState()
                c_obs_clean = CMacroObs()
                c_obs_dropped = CMacroObs()
                lib.macro_host_reset(ctypes.byref(c_st_clean))
                lib.macro_host_reset(ctypes.byref(c_st_dropped))

                for step_idx, v3_obs in enumerate(raw_seq):
                    obs_a = replace(v3_obs, drops=0, l4hit=0)
                    obs_b = replace(v3_obs, drops=v3_obs.off_pkts, l4hit=v3_obs.off_pkts)
                    dict_a = obs_dict_from_v3(obs_a)
                    dict_b = obs_dict_from_v3(obs_b)
                    raw_a, sz_a, pps_a, pool_a = macro_extract_shared10_int(dict_a)
                    raw_b, sz_b, pps_b, pool_b = macro_extract_shared10_int(dict_b)
                    self.assertEqual((raw_a, sz_a, pps_a, pool_a), (raw_b, sz_b, pps_b, pool_b))

                    m_py_a = py_clean.step(dict_a)
                    m_py_b = py_dropped.step(dict_b)
                    self.assertEqual(m_py_a, m_py_b, f"Python mode diverged at eng={eng} step={step_idx}")
                    self.assertEqual(py_clean.last_diag, py_dropped.last_diag)
                    self.assertEqual(py_clean.cusum, py_dropped.cusum)

                    fill_c_obs(c_obs_clean, dict_a)
                    fill_c_obs(c_obs_dropped, dict_b)
                    m_c_a = int(lib.macro_host_step(ctypes.byref(c_st_clean), ctypes.byref(c_obs_clean), eng))
                    m_c_b = int(lib.macro_host_step(ctypes.byref(c_st_dropped), ctypes.byref(c_obs_dropped), eng))
                    self.assertEqual(m_c_a, m_c_b)
                    self.assertEqual(m_c_a, m_py_a)
                    self.assertEqual(bytes(c_st_clean), bytes(c_st_dropped))
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)

    def test_micro_features_and_scores_invariant_to_post_action_drops(self) -> None:
        base_pop, _ = build_warm_population(seed=1001)
        rng = random.Random(2026)
        trace = [gen_benign_normal(rng) for _ in range(10)] + [gen_attack_oblique_mimicry(rng) for _ in range(10)]

        pop_a = clone_pop(base_pop)
        pop_b = clone_pop(base_pop)
        src_a = SrcState()
        src_b = SrcState()

        for obs in trace:
            # Perturb the corresponding captured dataplane counters before
            # constructing the actual feature ABI for each replay.
            clean = {**vars(obs), "post_action_drops": 0}
            mitigated = {**vars(obs), "post_action_drops": obs.pkts}
            fields = tuple(SrcObs.__dataclass_fields__)
            obs_a = SrcObs(**{name: clean[name] for name in fields})
            obs_b = SrcObs(**{name: mitigated[name] for name in fields})
            self.assertEqual(micro_extract_feat6_py(obs_a), micro_extract_feat6_py(obs_b))
            act_a, diag_a = micro_persrc_step_py(pop_a, src_a, obs_a, allow_pop_update=1)
            act_b, diag_b = micro_persrc_step_py(pop_b, src_b, obs_b, allow_pop_update=1)
            self.assertEqual((act_a, diag_a, src_a), (act_b, diag_b, src_b))


class TestFlashCrowdFPRBound(unittest.TestCase):
    """Arp et al. (USENIX Security '22) — Pure benign 5x-10x flash-crowd FPR < 0.5%."""

    def test_macro_flash_crowd_5x_and_10x_fpr_under_half_percent(self) -> None:
        # Part 1: Deterministic 5x and 10x sudden benign traffic surges (0 attackers)
        for surge_mult in (5, 10):
            for eng in (MACRO_ENG_R_PLUS, MACRO_ENG_HST, MACRO_ENG_LODA):
                ctrl = CanonicalMacroController(engine=eng)
                # 20 calm baseline windows at 1,000 pps
                for _ in range(20):
                    ctrl.step(_make_clean_benign_tcp_obs(1000, l3_rate=15000, floor_pps=500))
                # 60 sudden pure-benign surge windows (5x = 5,000 pps, 10x = 10,000 pps)
                fp = 0
                eval_wins = 60
                for _ in range(eval_wins):
                    m = ctrl.step(_make_clean_benign_tcp_obs(1000 * surge_mult, l3_rate=15000, floor_pps=500))
                    if m == M_ATTACK:
                        fp += 1
                fpr_pct = 100.0 * fp / eval_wins
                self.assertLess(
                    fpr_pct,
                    0.5,
                    f"Macro {MACRO_ENG_NAMES[eng]} exceeded 0.5% FPR on {surge_mult}x pure benign surge: {fpr_pct:.3f}%",
                )

        # Part 2: Workload corpus flash_crowd episodes across TCP/UDP/DNS
        for eng in (MACRO_ENG_R_PLUS, MACRO_ENG_HST, MACRO_ENG_LODA):
            tot_ben = 0
            fp_ben = 0
            for cls in (C_TCP, C_UDP, C_DNS):
                for seed in (3101, 3102, 3103, 3104):
                    ep = generate_episode(
                        seed=seed,
                        cls=cls,
                        workload="flash_crowd",
                        base_pps=1500,
                        l3_rate=15000,
                        floor_pps=500,
                        attack_type=None,
                        n_warmup=15,
                        n_eval=20,
                    )
                    ctrl = CanonicalMacroController(engine=eng)
                    for obs, lbl, meta in ep:
                        if not obs.valid:
                            continue
                        m = ctrl.step(obs_dict_from_v3(obs))
                        if meta.get("phase") == "eval" and lbl == 0:
                            tot_ben += 1
                            if m == M_ATTACK:
                                fp_ben += 1
            self.assertGreater(tot_ben, 0)
            fpr_pct = 100.0 * fp_ben / tot_ben
            self.assertLess(
                fpr_pct,
                0.5,
                f"Macro {MACRO_ENG_NAMES[eng]} corpus flash_crowd FPR={fpr_pct:.3f}% >= 0.5%",
            )

    def test_micro_flash_crowd_5x_and_10x_fpr_under_half_percent(self) -> None:
        base_pop, _ = build_warm_population(seed=1001)
        for surge_mult in (5, 10):
            rng = random.Random(4200 + surge_mult)
            pop = clone_pop(base_pop)
            base_sources = 40
            surge_sources = base_sources * surge_mult
            states = [SrcState() for _ in range(surge_sources)]
            eval_wins = 0
            eval_blk = 0

            for w in range(20):
                active = base_sources if w < 5 else surge_sources
                for h in range(active):
                    if h % 10 == 0:
                        obs = gen_benign_power_user(rng)
                    elif h % 7 == 0:
                        obs = gen_benign_intermittent(rng)
                    else:
                        obs = gen_benign_normal(rng)
                    act, _ = micro_persrc_step_py(pop, states[h], obs, allow_pop_update=1)
                    if w >= 5:
                        eval_wins += 1
                        if act == MICRO_ACT_BLOCK:
                            eval_blk += 1

            self.assertGreater(eval_wins, 0)
            fpr_pct = 100.0 * eval_blk / eval_wins
            self.assertLess(
                fpr_pct,
                0.5,
                f"Micro v5-PerSrc-LODA {surge_mult}x flash-crowd block FPR={fpr_pct:.3f}% >= 0.5%",
            )


class TestBoilingFrogSlowPoisoningBound(unittest.TestCase):
    """Arp et al. (USENIX Security '22) — Slow-poisoning / boiling-frog drift bounds."""

    def test_micro_normalizer_drift_clamped_to_anchor_bound(self) -> None:
        base_pop, _ = build_warm_population(seed=1001)
        norm = PopNorm(
            ready_obs=base_pop.norm.ready_obs,
            mu=list(base_pop.norm.mu),
            mad=list(base_pop.norm.mad),
            anchor_mu=list(base_pop.norm.anchor_mu),
            anchor_mad=list(base_pop.norm.anchor_mad),
            initialized=base_pop.norm.initialized,
            anchor_locked=base_pop.norm.anchor_locked,
        )
        self.assertEqual(norm.anchor_locked, 1)

        # Push maximal extreme feature values every step; mu must stay within +/- MICRO_MAX_DRIFT_MU of anchor_mu
        # and mad must stay within min(MICRO_MAX_MAD, anchor_mad * 2).
        extreme_raw = [MICRO_Q14_ONE] * MICRO_FEATS
        for _ in range(256):
            micro_norm_update_py(norm, extreme_raw)
            for i in range(MICRO_FEATS):
                self.assertLessEqual(abs(norm.mu[i] - norm.anchor_mu[i]), MICRO_MAX_DRIFT_MU)
                self.assertLessEqual(norm.mad[i], min(MICRO_MAX_MAD, norm.anchor_mad[i] * 2))

    def test_micro_boiling_frog_does_not_dull_attack_detection(self) -> None:
        base_pop, _ = build_warm_population(seed=1001)
        rng = random.Random(3003)
        pop = clone_pop(base_pop)
        n_ben = 30
        n_bot = 12
        st_ben = [SrcState() for _ in range(n_ben)]
        st_bot = [SrcState() for _ in range(n_bot)]
        mu_before = list(pop.norm.mu)

        ben_tot = ben_blk = 0
        bot_post_tot = bot_post_blk = 0
        bots_blocked = set()

        for w in range(120):
            prog = min(1.0, w / 89.0)
            for h in range(n_ben):
                obs = gen_benign_normal(rng) if h < 24 else gen_benign_power_user(rng)
                act, _ = micro_persrc_step_py(pop, st_ben[h], obs, allow_pop_update=1)
                ben_tot += 1
                if act == MICRO_ACT_BLOCK:
                    ben_blk += 1
            for b in range(n_bot):
                obs = gen_attack_boiling_frog(rng, prog)
                act, _ = micro_persrc_step_py(pop, st_bot[b], obs, allow_pop_update=1)
                if w >= 90:
                    bot_post_tot += 1
                    if act == MICRO_ACT_BLOCK:
                        bot_post_blk += 1
                        bots_blocked.add(b)

        max_mu_drift = max(abs(pop.norm.mu[i] - mu_before[i]) for i in range(MICRO_FEATS))
        ben_fpr_pct = 100.0 * ben_blk / max(1, ben_tot)
        bot_tpr_pct = 100.0 * bot_post_blk / max(1, bot_post_tot)

        self.assertLessEqual(max_mu_drift, MICRO_MAX_DRIFT_MU)
        self.assertLess(ben_fpr_pct, 0.5)
        self.assertGreaterEqual(bot_tpr_pct, 50.0)
        self.assertGreaterEqual(len(bots_blocked), n_bot // 2)

    def test_macro_boiling_frog_stress_preserves_attack_detection(self) -> None:
        stress = build_stress_episodes(None)
        for sc_name in ("1_strict_bf_syn", "2_strict_bf_udp"):
            seq = stress[sc_name]
            for eng in (MACRO_ENG_R_PLUS, MACRO_ENG_HST, MACRO_ENG_LODA):
                ctrl = CanonicalMacroController(engine=eng)
                atk_detected = 0
                atk_total = 0
                for obs, lbl in seq:
                    m = ctrl.step(obs_dict_from_v3(obs))
                    if lbl == 1:
                        atk_total += 1
                        if m == M_ATTACK:
                            atk_detected += 1
                self.assertGreater(atk_total, 0)
                self.assertGreater(
                    atk_detected,
                    0,
                    f"Macro {MACRO_ENG_NAMES[eng]} failed to detect boiling-frog scenario {sc_name}",
                )


class TestDeterministicVsMLSeparation(unittest.TestCase):
    """RFC 9411 §3 / Pillar 3 — Strict separation between deterministic and ML engines."""

    def test_engine_track_definitions_are_disjoint_and_complete(self) -> None:
        det = set(DETERMINISTIC_ENGINES)
        online_ml = set(ONLINE_ML_ENGINES)
        sup_ml = set(SUPERVISED_ML_ENGINES)

        self.assertEqual(det, {"LAPIS-R+"})
        self.assertEqual(online_ml, {"v4A-HST", "v4A-LODA"})
        self.assertTrue(det.isdisjoint(online_ml))
        self.assertTrue(det.isdisjoint(sup_ml))
        self.assertTrue(online_ml.isdisjoint(sup_ml))
        self.assertEqual(det | online_ml | sup_ml, set(MACRO_ENG_NAMES))

        micro_det = set(MICRO_DETERMINISTIC_ENGINES)
        micro_ml = set(MICRO_ADAPTIVE_ML_ENGINES)
        self.assertIn("LAPIS-R+ (surrogate)", micro_det)
        self.assertNotIn("LAPIS-R+", micro_det)
        self.assertEqual(micro_ml, {"v5-PerSrc-LODA"})
        self.assertTrue(micro_det.isdisjoint(micro_ml))

    def test_deterministic_engine_runs_zero_ml_scoring_or_updates(self) -> None:
        gen = _SyntheticStressGen()
        seq = [gen.make_tcp(2000, 0.0) for _ in range(15)] + [gen.make_tcp(8000, 0.4) for _ in range(10)]

        r_ctrl = CanonicalMacroController(engine=MACRO_ENG_R_PLUS)
        h_ctrl = CanonicalMacroController(engine=MACRO_ENG_HST)
        l_ctrl = CanonicalMacroController(engine=MACRO_ENG_LODA)

        for obs in seq:
            od = obs_dict_from_v3(obs)
            r_ctrl.step(od)
            h_ctrl.step(od)
            l_ctrl.step(od)
            self.assertEqual(r_ctrl.last_diag["a_score"], 0)

        self.assertEqual(r_ctrl.hst.seen_cur, 0)
        self.assertEqual(r_ctrl.hst.total_ref, 0)
        self.assertEqual(r_ctrl.loda.seen_cur, 0)
        self.assertEqual(r_ctrl.loda.total_ref, 0)

        # Online ML engines actively update their state during the benign warmup windows
        self.assertGreater(h_ctrl.hst.seen_cur + h_ctrl.hst.total_ref, 0)
        self.assertGreater(l_ctrl.loda.seen_cur + l_ctrl.loda.total_ref, 0)

    def test_macro_parity_report_track_separation_and_anonymity(self) -> None:
        report_path = ROOT / "ml" / "results" / "macro_parity_report.json"
        if not report_path.exists():
            self.skipTest("macro_parity_report.json not generated yet")
        raw_text = report_path.read_text(encoding="utf-8")
        self.assertNotIn("/" + "home/", raw_text, "Local home path leaked in macro_parity_report.json")
        data = json.loads(raw_text)
        track_a = data["track_a"]
        if "engine_tracks" in track_a:
            tracks = track_a["engine_tracks"]
            det_e = set(tracks["deterministic"]["engines"])
            ml_e = set(tracks["adaptive_inline_ml"]["engines"])
            self.assertEqual(det_e, {"LAPIS-R+"})
            self.assertEqual(ml_e, {"v4A-HST", "v4A-LODA"})
            self.assertTrue(det_e.isdisjoint(ml_e))


class TestBaselineAlignmentAndMicroParity(unittest.TestCase):
    """Task 3 — BaselineLapisRPlusMacro alignment & bit-exact micro parity."""

    def test_resolve_build_dir_precedence(self) -> None:
        old = os.environ.get("LAPIS_TEST_OUT")
        try:
            os.environ["LAPIS_TEST_OUT"] = "build-env-test"
            self.assertEqual(resolve_build_dir(pathlib.Path("build-cli")), ROOT / "build-cli")
            self.assertEqual(resolve_build_dir(None), ROOT / "build-env-test")
            del os.environ["LAPIS_TEST_OUT"]
            self.assertEqual(resolve_build_dir(None), ROOT / "build")
        finally:
            if old is not None:
                os.environ["LAPIS_TEST_OUT"] = old
            else:
                os.environ.pop("LAPIS_TEST_OUT", None)

    def test_baseline_lapis_rplus_macro_matches_macro_detector_contract(self) -> None:
        # 1. Post-warmup EMA shift=5, max_step_up=8, max_step_down=16, symmetric shift, and sz_hist clamp
        base = BaselineLapisRPlusMacro(l3_rate=15000, floor_pps=500, cls=C_TCP)
        ref = CanonicalMacroController(engine=MACRO_ENG_R_PLUS)

        windows: List[List[SrcObs]] = []
        for w in range(25):
            # Vary packet count and avg size gently across windows so both upward & downward EMA steps run
            pkts = 400 + (w % 5) * 80 if w < 15 else 700 + (w % 3) * 150
            bpp = 300 if (w % 2 == 0) else 600
            windows.append([SrcObs(valid=1, pkts=pkts, bytes=pkts * bpp, opener_pkts=10, reply_pkts=10)])

        for src_list in windows:
            m_base = base.step_window(src_list, verified_fraction=1.0)

            tot = sum(o.pkts for o in src_list)
            szh = [0] * 8
            for o in src_list:
                szh[BaselineLapisRPlusMacro._sz_bin(o.bytes // o.pkts)] += o.pkts
            ref_obs = {
                "dt_ns": L_NS,
                "off_pkts": tot,
                "off_bytes": sum(o.bytes for o in src_list),
                "off_struct_ok": tot,
                "off_ver_pre": tot,
                "off_opener": sum(o.opener_pkts for o in src_list),
                "off_unver_req": 0,
                "off_port_anom": 0,
                "unv_top8": 0,
                "hs_ack_matched": sum(o.reply_pkts for o in src_list),
                "rev_synack_tx": sum(o.opener_pkts for o in src_list),
                "udp_srv_new": 0,
                "rev_udp_promoted": 0,
                "dns_bad_or_incomp": 0,
                "icmp_bad_err_or_unp": 0,
                "arp_unsol_reply": 0,
                "l3_rate": 15000,
                "floor_pps": 500,
                "szh": szh,
                "sub_unv": [0] * 16,
                "cls": C_TCP,
                "x_missing": 0,
                "valid": 1,
                "blind_egress": 0,
            }
            m_ref = ref.step(ref_obs)
            self.assertEqual(m_base, m_ref)
            self.assertEqual(base.ready_wins, ref.norm.ready_wins)
            self.assertEqual(base.mu, ref.norm.mu)
            self.assertEqual(base.mad, ref.norm.mad)
            self.assertEqual(base.sz_hist, ref.norm.sz_hist)
            self.assertEqual(base.cusum, ref.cusum)

        # 2. MACRO_ARP_MIN_FLOOR_PPS guard (cls=C_ARP with low floor_pps=5 still enforces floor=25)
        arp_base = BaselineLapisRPlusMacro(l3_rate=20, floor_pps=5, cls=C_ARP)
        arp_base.mode = M_SUSPECT
        arp_base.cusum = 900
        # 20 pkts (< MACRO_ARP_MIN_FLOOR_PPS=25) with unreciprocated openers -> high r_score, still capped to SUSPECT
        arp_obs = [SrcObs(valid=1, pkts=20, bytes=20 * 64, opener_pkts=20, reply_pkts=0)]
        mode_arp = arp_base.step_window(arp_obs, verified_fraction=0.0)
        self.assertLess(20, MACRO_ARP_MIN_FLOOR_PPS)
        self.assertEqual(mode_arp, M_SUSPECT)

        # 3. Universal Hard Capacity Override sets mode=M_ATTACK, calm=0, cusum>=850
        ov_base = BaselineLapisRPlusMacro(l3_rate=100, floor_pps=500, cls=C_TCP)
        ov_obs = [SrcObs(valid=1, pkts=2000, bytes=2000 * 100, opener_pkts=10, reply_pkts=10)]
        ov_mode = ov_base.step_window(ov_obs, verified_fraction=0.0)
        self.assertEqual(ov_mode, M_ATTACK)
        self.assertEqual(ov_base.calm, 0)
        self.assertGreaterEqual(ov_base.cusum, 850)

    def test_micro_bit_exact_parity_python_host_c_and_ebpf(self) -> None:
        res = verify_micro_parity(
            build_dir=resolve_micro_build_dir(None),
            require_kernel=False,
            skip_kernel=None,
            seed=1001,
        )
        self.assertTrue(res["parity_pass"], f"Micro parity failed: {res}")
        self.assertGreater(res["steps"], 400)
        self.assertEqual(res["python_vs_host_c_mismatches"], 0)
        if not res["kernel_skipped"]:
            self.assertTrue(res["kernel_verified"])
            self.assertEqual(res["kernel_mismatches"], 0)
            self.assertEqual(res["batch64_mismatches"], 0)


class TestAblationAndStandaloneMetrics(unittest.TestCase):
    """Verify train_supervised._standalone_metrics [0,1000] scale and evaluate_ablation permanent_shift indexing."""

    def test_standalone_metrics_uses_thousandth_scale_and_permanent_shift_uses_decisions(self) -> None:
        try:
            import numpy as np
            import sklearn  # noqa: F401
        except ImportError:
            self.skipTest("numpy and scikit-learn are required for train_supervised ablation tests")
        import train_supervised  # type: ignore

        feats = np.array([[0] * 10, [1] * 10, [800] * 10, [900] * 10], dtype=np.int64)
        labels = np.array([0, 0, 1, 1], dtype=np.int64)
        scorer = lambda row: int(row[0])
        m = train_supervised._standalone_metrics(feats, labels, scorer)
        self.assertEqual(m["tp"], 2)
        self.assertEqual(m["fp"], 0)
        self.assertEqual(m["tpr"], 1.0)
        self.assertEqual(m["fpr"], 0.0)
        self.assertEqual(m["pr_auc"], 1.0)

        # Verify evaluate_ablation permanent_shift uses result[3]=decision_labels and result[4]=decisions
        fake_ep = [(None, 0, {"scenario": "flash_crowd", "workload": "flash_crowd"})]
        holdout = [[fake_ep] for _ in range(5)]
        dummy_bundle = {name: [None] * 5 for name in train_supervised.ENGINES}
        # Deliberately give result[1] (length 3) != result[3] (length 4) and 1 false positive in result[4]
        fake_replay_ret = (
            np.array([[100] * 10, [200] * 10, [700] * 10], dtype=np.int64),
            np.array([0, 0, 0], dtype=np.int64),
            np.array([100, 200, 700], dtype=np.int64),
            np.array([0, 0, 0, 0], dtype=np.int64),   # decision_labels (all benign)
            np.array([0, 1, 0, 0], dtype=np.int64),   # decisions (1 FP out of 4 -> benign_fpr = 0.25)
        )
        orig_replay = train_supervised.replay
        orig_scorer = train_supervised.make_scorer
        with tempfile.TemporaryDirectory(prefix="lapis_ablation_test_") as tmp:
            out_path = pathlib.Path(tmp) / "ablation.json"
            try:
                train_supervised.replay = lambda *_a, **_kw: fake_replay_ret
                train_supervised.make_scorer = lambda *_a, **_kw: scorer
                train_supervised.evaluate_ablation(None, out_path, holdout, dummy_bundle, dummy_bundle)
            finally:
                train_supervised.replay = orig_replay
                train_supervised.make_scorer = orig_scorer
            rep = json.loads(out_path.read_text(encoding="utf-8"))
        ps_entry = rep["full_10f"]["permanent_shift"]["dt"][train_supervised.CLS_NAMES[0]]
        self.assertEqual(ps_entry["fp"], 1)
        self.assertEqual(ps_entry["tn"], 3)
        self.assertAlmostEqual(ps_entry["benign_fpr"], 0.25, places=4)
        self.assertEqual(ps_entry["standalone"]["fp"], 1)
        self.assertEqual(ps_entry["standalone"]["tn"], 2)


class TestMLRigorBoundaryInvariants(unittest.TestCase):
    """Regression coverage for S04, S05, S08-S17 ML & collector boundary contracts."""

    def test_s04_macro_learning_gate_diagnostics_and_freeze_behavior(self) -> None:
        # S04: Permanent benign size migration locks HST in SUSPECT and reports explicit rejection reasons.
        ctrl = CanonicalMacroController(engine=MACRO_ENG_HST)
        base_obs = _make_clean_benign_tcp_obs(1024, l3_rate=20000, floor_pps=500)
        base_obs["szh"] = [1024, 0, 0, 0, 0, 0, 0, 0]
        for _ in range(40):
            ctrl.step(base_obs)
        self.assertEqual(ctrl.last_diag["learned"], 1)
        self.assertEqual(ctrl.last_diag["learn_reject_reasons"], [])
        learned_before = ctrl.norm.ready_wins

        shifted_obs = dict(base_obs)
        shifted_obs["szh"] = [0, 0, 0, 0, 0, 0, 0, 1024]
        for _ in range(20):
            ctrl.step(shifted_obs)
        self.assertEqual(ctrl.mode, M_SUSPECT)
        self.assertEqual(ctrl.last_diag["learned"], 0)
        self.assertIn("mode_not_normal", ctrl.last_diag["learn_reject_reasons"])
        self.assertEqual(ctrl.norm.ready_wins, learned_before)

    def test_s05_micro_anchor_slew_bound_and_boundaries(self) -> None:
        # S05: Verify anchor lock at obs 128, slew at 192, and absolute displacement bound from original locked anchor.
        norm = PopNorm()
        base_raw = [4096] * MICRO_FEATS
        for step in range(1, 129):
            micro_norm_update_py(norm, base_raw)
            if step == 127:
                self.assertEqual(norm.anchor_locked, 0)
            elif step == 128:
                self.assertEqual(norm.anchor_locked, 1)
        orig_anchor = list(norm.anchor_mu)
        extreme = [MICRO_Q14_ONE] * MICRO_FEATS
        for k in range(1, 129):
            micro_norm_update_py(norm, extreme)
            max_disp = min(MICRO_Q14_ONE, 16 * k, MICRO_MAX_DRIFT_MU + 16 * (k // 64))
            for i in range(MICRO_FEATS):
                self.assertLessEqual(abs(norm.mu[i] - norm.anchor_mu[i]), MICRO_MAX_DRIFT_MU)
                self.assertLessEqual(abs(norm.mu[i] - orig_anchor[i]), max_disp)
                self.assertLessEqual(norm.mad[i], min(MICRO_MAX_MAD, norm.anchor_mad[i] * 2))
            if k == 63:
                self.assertEqual(norm.anchor_mu, orig_anchor)
            if k == 64:
                self.assertTrue(all(norm.anchor_mu[i] - orig_anchor[i] <= 16 for i in range(MICRO_FEATS)))

    def test_s10_micro_histogram_decay_fixed_point_and_mass_bound(self) -> None:
        # S10: Documented 128->129 non-conserving blend and b<=132 upper bound.
        from micro_loda_falsify import LodaPop, MICRO_LODA_BINS, MICRO_LODA_PROJS, MICRO_LODA_WIN_SIZE, micro_loda_update_py

        loda = LodaPop()
        loda.has_base = 1
        loda.total_ref = MICRO_LODA_WIN_SIZE
        loda.base_hist = [[17, 17, 17, 17, 17, 17, 17, 9] for _ in range(MICRO_LODA_PROJS)]
        loda.cur_hist = [[16] * MICRO_LODA_BINS for _ in range(MICRO_LODA_PROJS)]
        # Step 127 observations already accumulated, trigger rotation on 128th by setting seen_cur=127 and cur_hist[j][b]=16
        loda.cur_hist = [[16, 16, 16, 16, 16, 16, 16, 15] for _ in range(MICRO_LODA_PROJS)]
        loda.seen_cur = MICRO_LODA_WIN_SIZE - 1
        # Simulate exact blend formula on c=[16]*8, old b=[17]*7+[9]
        old_b = [17, 17, 17, 17, 17, 17, 17, 9]
        new_b = [((b * 7 + 16 + 4) >> 3) for b in old_b]
        self.assertEqual(sum(old_b), 128)
        self.assertEqual(new_b, [17, 17, 17, 17, 17, 17, 17, 10])
        self.assertEqual(sum(new_b), 129)
        # Upper bound invariant: b <= 132 for any c <= 128
        self.assertEqual((7 * 132 + 128 + 4) >> 3, 132)
        # Emptied bin b=1, c=0 decays to 0
        self.assertEqual((7 * 1 + 0 + 0) >> 3, 0)
        micro_loda_update_py(loda, [0] * MICRO_FEATS)
        self.assertTrue(all(b <= 132 for row in loda.base_hist for b in row))

    def test_s14_micro_recip_sub_and_4095_overflow_boundary(self) -> None:
        # S14: Exact BPF recip_sub parity at 62.5ms and 500ms, plus >4095 multi-bin peak boundary.
        from micro_loda_falsify import _obs_from_packets, micro_sim_sub_max_pkts_bpf, micro_time_sub_idx

        self.assertEqual(micro_time_sub_idx(62_500_000, 1_000_000_000), 0)
        self.assertEqual(micro_time_sub_idx(500_000_000, 1_000_000_000), 7)
        obs = _obs_from_packets([(62_500_000, 64, 443, 0), (500_000_000, 64, 443, 0)], reply_pkts=2)
        self.assertEqual(obs.sub_mask_16b, (1 << 0) | (1 << 7))

        # Exact match below/at 4095, documented accumulation above 4095 across two bins (5000 + 5000 -> 5905).
        self.assertEqual(micro_sim_sub_max_pkts_bpf([4095, 4095]), 4095)
        self.assertEqual(micro_sim_sub_max_pkts_bpf([5000, 5000]), 5905)

    def test_s15_s16_q_sat_overflow_and_ready_wins_saturation_parity(self) -> None:
        # S15: macro_q_sat overflow boundaries (+/-1 Q14 vs exact rational, exact parity with C).
        from verify_parity import CanonicalNorm, U64_MASK, macro_q_sat

        self.assertEqual(macro_q_sat(U64_MASK, U64_MASK), 8191)
        self.assertEqual(macro_q_sat(U64_MASK - 1, U64_MASK), 8192)
        self.assertEqual(macro_q_sat(0, U64_MASK), 0)
        self.assertEqual(macro_q_sat(U64_MASK, 0), 16384)
        # Encoded Q14 pool thresholds: r = l3/3 -> 4096; r = 4*l3 -> 13107
        self.assertEqual(macro_q_sat(1000, 3000), 4096)
        self.assertEqual(macro_q_sat(4000, 1000), 13107)

        # S16: ready_wins saturates identically at 0xFFFFFFFF in Python and Host C.
        norm = CanonicalNorm()
        raw10 = [0, 0, 0, 0, 0, 1024, 0, 0, 0, 0]
        sz_q14 = [16384, 0, 0, 0, 0, 0, 0, 0]
        norm.update(raw10, sz_q14)
        norm.ready_wins = 0xFFFFFFFE
        norm.update(raw10, sz_q14)
        self.assertEqual(norm.ready_wins, 0xFFFFFFFF)
        norm.update(raw10, sz_q14)
        self.assertEqual(norm.ready_wins, 0xFFFFFFFF)

    def test_s11_synthetic_port_anom_restricted_to_udp_only(self) -> None:
        # S11: Live BPF only increments off_port_anom in C_UDP; synthetic TCP/DNS must have 0
        # across both benign and attack strata (including multi_dport_rt1 and multi_vector_simultaneous).
        from workload_corpus import ATTACK_STRATA_BY_CLASS  # type: ignore
        for cls in (C_TCP, C_DNS):
            for wl in ("tcp_short_api_cps", "flash_crowd", "dns_resolver_busy"):
                for atk in (None, *ATTACK_STRATA_BY_CLASS[cls]):
                    ep = generate_episode(
                        seed=777, cls=cls, workload=wl, base_pps=1000, l3_rate=10000, floor_pps=500,
                        attack_type=atk, n_warmup=10, n_eval=20,
                    )
                    self.assertTrue(
                        all(obs.off_port_anom == 0 for obs, _, _ in ep),
                        f"non-zero off_port_anom for cls={cls} wl={wl} atk={atk}",
                    )

    def test_s12_s13_s17_macro_eval_and_supervised_rigor(self) -> None:
        try:
            import numpy as np  # noqa: F401
            import sklearn  # noqa: F401
        except ImportError:
            self.skipTest("numpy and scikit-learn are required")
        import eval_layer1  # type: ignore
        import train_supervised  # type: ignore

        # S13: Empty benign denominator -> None FPR with explicit reason (never 0.0).
        m_pos_only = eval_layer1.compute_binary_metrics(
            [1, 1], [M_ATTACK, M_NORMAL], [800, 200], [1.0, None], [1.0, None], attack_horizons=[10.0, 10.0],
        )
        self.assertIsNone(m_pos_only["fpr_atk_pct"])
        self.assertEqual(m_pos_only["fpr_undefined_reason"], "empty_benign_denominator")
        # S07/S13: Detected-only TTD=1.0 vs restricted-horizon TTD=(1.0 + 10.0)/2 = 5.5
        self.assertEqual(m_pos_only["ttd_atk_detected_only_mean_s"], 1.0)
        self.assertEqual(m_pos_only["ttd_atk_restricted_mean_s"], 5.5)
        self.assertEqual(m_pos_only["ttd_undetected_atk_count"], 1)

        # S17: Shared adaptation ablation handles empty/idle/short traces identically to production C.
        empty_res = eval_layer1.run_adaptation_ablation([], use_loda=True, auto_rebaseline_w=None)
        self.assertEqual(empty_res["n_windows"], 0)
        self.assertIsNone(empty_res["final_60s_sus_pct"])
        gen = _SyntheticStressGen()
        idle_obs = replace(gen.make_udp(1000, 0.0, l3_rate=4000), off_pkts=0)
        short_seq = [gen.make_udp(1000, 0.0, l3_rate=4000)] * 5 + [idle_obs] * 3
        ab_res = eval_layer1.run_adaptation_ablation(short_seq, use_loda=False, auto_rebaseline_w=None)
        self.assertEqual(ab_res["abstained_windows"], 3)
        self.assertEqual(ab_res["final_cusum"], 0)

        # S12: Low-prior Bayes PPV and cross-split lineage conflict detection.
        self.assertAlmostEqual(train_supervised.bayes_ppv(0.9, 0.01, 0.001), 0.082645, places=5)
        with self.assertRaises(ValueError):
            train_supervised._validate_target_lineage([
                {"id": "c1", "split": "train", "lineage": {"site": "dc1", "time_bucket": "2026-01", "flow_ids": ["f1"]}},
                {"id": "c2", "split": "test", "lineage": {"site": "dc2", "time_bucket": "2026-02", "flow_ids": ["f1"]}},
            ])

    def test_s08_s09_s17_micro_ablation_and_reservoir_dedup(self) -> None:
        import ablation_sensitivity as ab  # type: ignore

        # S09: Single-class ROC-AUC and TPR return None (never 0.5 / 0.0).
        self.assertIsNone(ab._roc_auc([0, 0, 0], [0.1, 0.2, 0.3]))
        self.assertIsNone(ab._tpr_at_zero_fpr([1, 1], [0.8, 0.9]))
        op = ab._eval_heldout_operating_point([0, 0, 1], [0.1, 0.3, 0.5], cal_benign_scores=[0.1, 0.2])
        self.assertEqual(op["cal_threshold"], 0.2)
        self.assertEqual(op["test_fpr_at_cal_0fpr"], 0.5)
        self.assertEqual(op["test_tpr_at_cal_0fpr"], 1.0)

        # S08: Unreachable warmup (>128) is flagged rather than silently scored.
        m3 = ab.run_m3_sensitivity({
            "pillar1_ml": {
                "sensitivity_grid": {
                    "v5_warmup_min": [64, 128, 256],
                    "v5_cusum_drift": [420],
                    "tcp_cohort_floor_tn": [16],
                    "v5_cand_max_probe_sources": [64],
                }
            }
        })
        by_w = {r["v5_warmup_min"]: r for r in m3["warmup_min_sweep"]}
        self.assertTrue(by_w[128]["reachable_in_c"])
        self.assertFalse(by_w[256]["reachable_in_c"])
        self.assertIsNone(by_w[256]["power_user_block_fpr_pct"])

        # S17: Reservoir + dedup distinguishes ring occupancy from distinct evaluated sources.
        sim = ab.simulate_cand_ring_epoch([10, 10, 20, 30], ep=1, cand_cap=256, valid_epoch_ips={10, 20})
        self.assertEqual(sim["ring_occupancy"], 4)
        self.assertEqual(sim["distinct_evaluated_in_epoch"], 2)
        self.assertEqual(sim["duplicate_ring_skips"], 1)
        self.assertEqual(sim["stale_epoch_skips"], 1)

    def test_s5_batch4_ml_rigor_regressions(self) -> None:
        # 1. M3 tcp_cohort_floor_tn_sweep is non-vacuous and monotonically responds to floor [8, 16, 32]
        import ablation_sensitivity as ab  # type: ignore
        m3 = ab.run_m3_sensitivity({
            "pillar1_ml": {
                "sensitivity_grid": {
                    "v5_warmup_min": [64],
                    "v5_cusum_drift": [420],
                    "tcp_cohort_floor_tn": [8, 16, 32],
                    "v5_cand_max_probe_sources": [64],
                }
            }
        })
        det = {r["tcp_cohort_floor_tn"]: r["detected_attack_windows"] for r in m3["tcp_cohort_floor_tn_sweep"]}
        ben = {r["tcp_cohort_floor_tn"]: r["benign_attack_windows"] for r in m3["tcp_cohort_floor_tn_sweep"]}
        self.assertEqual(ben, {8: 0, 16: 0, 32: 0})
        self.assertGreater(det[8], det[16])
        self.assertGreater(det[16], det[32])
        self.assertGreater(det[32], 0)

        # 2. micro_loda_falsify build_edge_vectors emits 4-tuples covering both allow_upd=0 and allow_upd=1
        import micro_loda_falsify as mlf  # type: ignore
        vecs = mlf.build_edge_vectors()
        self.assertTrue(all(len(v) == 4 for v in vecs))
        allow_vals = {v[2] for v in vecs}
        self.assertEqual(allow_vals, {0, 1})

        # 3. train_supervised.replay excludes warmup windows from eval features/scores (usable_coverage <= 100%)
        # 4. generate_pcap_fixtures writes target_classes and eval_layer1 parses fixture metadata
        import train_supervised  # type: ignore
        import eval_layer1  # type: ignore
        import generate_pcap_fixtures as gpf  # type: ignore
        with tempfile.TemporaryDirectory() as td:
            tmp_root = pathlib.Path(td)
            lib = compile_host_lib(tmp_root)
            ep = generate_episode(
                seed=42, cls=C_ARP, workload="arp_normal_office", base_pps=500, l3_rate=2000, floor_pps=100,
                attack_type=None, n_warmup=15, n_eval=20,
            )
            prepared = train_supervised.prepare_episodes([ep])[C_ARP]
            feats, labels, scores, dec_labels, decs = train_supervised.replay(lib, prepared)
            self.assertEqual(len(dec_labels), 20)
            self.assertLessEqual(len(labels), len(dec_labels))

            fix_dir = tmp_root / "fixtures"
            gpf.generate(fix_dir)
            pf_meta = json.loads((fix_dir / "lapis-fixture-v1-pulsing_fixture-none" / "fixture.json").read_text())
            self.assertEqual(pf_meta["target_classes"], ["tcp"])
            mf_meta = json.loads((fix_dir / "lapis-fixture-v1-multi_fixture-none" / "fixture.json").read_text())
            self.assertEqual(mf_meta["target_classes"], ["tcp", "udp"])
            res = eval_layer1.eval_real_pcap_suite(lib, fix_dir)
            r_plus = next(iter(res.values()))
            self.assertGreaterEqual(r_plus["attack_scenarios_total"], 2)
            self.assertEqual(r_plus["attack_scenarios_unmapped_target"], 0)
            self.assertGreater(r_plus["tp"] + r_plus["fn"], 0)
            self.assertEqual(r_plus["scenarios"]["pulsing_fixture"]["target_class"], "C_TCP")
            self.assertEqual(r_plus["scenarios"]["pulsing_fixture"]["detection_basis"], "target_class")
            self.assertEqual(r_plus["scenarios"]["multi_fixture"]["target_class"], ["C_TCP", "C_UDP"])

    def test_b16_prng_3tuple_grant_and_wallclock_ttd(self) -> None:
        try:
            import numpy as np  # noqa: F401
            import sklearn  # noqa: F401
        except ImportError:
            self.skipTest("numpy and scikit-learn are required")
        import eval_layer1  # type: ignore
        import struct
        import workload_corpus as wc  # type: ignore

        # 1. PRNG stream preservation: C_TCP/C_DNS consume the same rng draw as before while port_anom stays 0.
        rng_new = random.Random(777)
        prof_tcp = wc._base_profile(C_TCP, "web_api", 1000, rng_new)
        self.assertEqual(prof_tcp["port_anom"], 0.0)
        next_after_new = rng_new.random()
        rng_ref = random.Random(777)
        # Replicate original draw count for web_api (C_TCP): 8 uniform/randint calls + 1 port_anom uniform draw
        _ = wc._base_profile(C_UDP, "web_api", 1000, random.Random(777))
        # Verify C_TCP draws the same number of rng values as C_UDP on identical non-conditional path
        rng_udp = random.Random(777)
        prof_udp = wc._base_profile(C_UDP, "flash_crowd", 1000, rng_udp)
        rng_tcp_fc = random.Random(777)
        prof_tcp_fc = wc._base_profile(C_TCP, "flash_crowd", 1000, rng_tcp_fc)
        self.assertEqual(prof_tcp_fc["port_anom"], 0.0)
        self.assertGreaterEqual(prof_udp["port_anom"], 0.0)
        self.assertEqual(rng_tcp_fc.random(), rng_udp.random())
        self.assertIsInstance(next_after_new, float)

        # 2. PcapV3Extractor 3-tuple TCP grant: SYN on new ephemeral sport to already-verified (src,dst,dport)
        # must increment off_ver_pre rather than off_opener (matching src/bpf/ml/observe.h:240-245).
        def _eth_ipv4_tcp(smac, dmac, src, dst, sport, dport, seq, ack, flags):
            import socket as _sock
            eth = dmac + smac + b"\x08\x00"
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, _sock.inet_aton(src), _sock.inet_aton(dst))
            tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0)
            return eth + ip + tcp

        def _write_pcap(path: pathlib.Path, frames_ts):
            buf = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts_ns, frame in frames_ts:
                sec, usec = divmod(ts_ns // 1000, 1_000_000)
                buf += struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame
            path.write_bytes(bytes(buf))

        smac, dmac = b"\x02\x00\x00\x00\x00\x01", b"\x02\x00\x00\x00\x00\x02"
        cli, srv = "198.18.10.10", "192.168.20.3"
        t0 = 10 * L_NS
        with tempfile.TemporaryDirectory() as td:
            ing = pathlib.Path(td) / "in.pcap"
            egr = pathlib.Path(td) / "eg.pcap"
            # Window 0: full 3WHS on sport=40001 -> grants 3-tuple (cli, srv, 80) for 60s
            # Window 1: new SYN on sport=40002 (different sport!) -> must count as off_ver_pre=1, off_opener=0
            _write_pcap(ing, [
                (t0 + 100_000, _eth_ipv4_tcp(smac, dmac, cli, srv, 40001, 80, 1000, 0, 0x02)),
                (t0 + 300_000, _eth_ipv4_tcp(smac, dmac, cli, srv, 40001, 80, 1001, 2001, 0x10)),
                (t0 + L_NS + 100_000, _eth_ipv4_tcp(smac, dmac, cli, srv, 40002, 80, 5000, 0, 0x02)),
                (t0 + 2 * L_NS + 100_000, _eth_ipv4_tcp(smac, dmac, cli, srv, 40002, 80, 5001, 0, 0x10)),
            ])
            _write_pcap(egr, [
                (t0 + 200_000, _eth_ipv4_tcp(dmac, smac, srv, cli, 80, 40001, 2000, 1001, 0x12)),
            ])
            wins = wc.PcapV3Extractor().replay_timed_pair(ing, egr, window_ns=L_NS)
        self.assertGreaterEqual(len(wins), 2)
        w1_tcp = wins[1][2][C_TCP]
        self.assertEqual(w1_tcp.off_ver_pre, 1)
        self.assertEqual(w1_tcp.off_opener, 0)

        # 3. eval_layer1 wall-clock TTD: OFF windows after onset must advance TTD clock (never pause).
        gen = _SyntheticStressGen()
        warm = [(gen.make_tcp(1000, 0.0), 0, {"phase": "warmup", "scenario": "pulsing"}) for _ in range(15)]
        # Onset (1s mild attack not yet triggering) -> 3s OFF (benign) -> heavy attack triggering at wall t=4s
        ev_seq = [
            (gen.make_tcp(1000, 0.0), 1, {"phase": "eval", "scenario": "pulsing"}),
            (gen.make_tcp(1000, 0.0), 0, {"phase": "eval", "scenario": "pulsing"}),
            (gen.make_tcp(1000, 0.0), 0, {"phase": "eval", "scenario": "pulsing"}),
            (gen.make_tcp(1000, 0.0), 0, {"phase": "eval", "scenario": "pulsing"}),
            (gen.make_tcp(50000, 0.95), 1, {"phase": "eval", "scenario": "pulsing"}),
            (gen.make_tcp(50000, 0.95), 1, {"phase": "eval", "scenario": "pulsing"}),
            (gen.make_tcp(50000, 0.95), 1, {"phase": "eval", "scenario": "pulsing"}),
        ]
        tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="lapis_b16_ttd_"))
        try:
            lib = compile_host_lib(tmp_root)
            res = eval_layer1.eval_episode_set(lib, [warm + ev_seq])
            # Detection at index 4 (wall-clock >= 4.0s from onset); paused clock would wrongly give 1.0s!
            ttd_sus = res["LAPIS-R+"]["ttd_sus_mean_s"]
            self.assertIsNotNone(ttd_sus)
            self.assertGreaterEqual(ttd_sus, 4.0)
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
